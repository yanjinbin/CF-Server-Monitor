import { checkAuth, hasAppPasswordAccess, simpleAuthResponse } from '../middleware/auth.js';
import { createSuccessResponse } from '../utils/errors.js';
import { normalizeVisibilityMode } from '../utils/settings.js';

const SUBSCRIPTION_CACHE_TTL_MS = 15 * 60 * 1000;
const FETCH_TIMEOUT_MS = 8000;
const SUBSCRIPTION_USER_AGENT = 'clash-verge/v2.0.0';

const subscriptionCache = new Map();

export function clearSubscriptionCache() {
  subscriptionCache.clear();
}

export function parseSubscriptionUserinfo(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') {
    return null;
  }

  const fields = {};
  for (const part of headerValue.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim().toLowerCase();
    const rawValue = trimmed.slice(eqIndex + 1).trim();
    if (!rawValue) {
      fields[key] = null;
      continue;
    }
    const parsed = Number(rawValue);
    fields[key] = Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : null;
  }

  const total = fields.total;
  if (typeof total !== 'number' || total <= 0) {
    return null;
  }

  const upload = typeof fields.upload === 'number' ? fields.upload : 0;
  const download = typeof fields.download === 'number' ? fields.download : 0;
  const used = upload + download;
  const remaining = Math.max(0, total - used);
  const expire = typeof fields.expire === 'number' && fields.expire > 0 ? fields.expire : null;

  return {
    upload,
    download,
    used,
    total,
    remaining,
    expire
  };
}

function normalizeConfiguredSubscriptions(env) {
  const items = [];
  const seenIds = new Set();

  if (env && typeof env.SUBSCRIPTIONS_JSON === 'string' && env.SUBSCRIPTIONS_JSON.trim()) {
    try {
      const parsed = JSON.parse(env.SUBSCRIPTIONS_JSON);
      if (Array.isArray(parsed)) {
        for (const entry of parsed) {
          if (!entry || typeof entry !== 'object') continue;
          const id = typeof entry.id === 'string' ? entry.id.trim() : '';
          const name = typeof entry.name === 'string' ? entry.name.trim() : '';
          const url = typeof entry.url === 'string' ? entry.url.trim() : '';
          if (!id || !name || !url || seenIds.has(id)) continue;
          seenIds.add(id);
          items.push({
            id,
            name,
            url,
            plan: typeof entry.plan === 'string' && entry.plan.trim() ? entry.plan.trim() : undefined,
            type: entry.type === 'traffic_pack' || entry.type === 'expiring' ? entry.type : undefined
          });
        }
      }
    } catch {
      // Ignore malformed JSON so the endpoint stays available for other entries.
    }
  }

  const sakuraUrl = env && typeof env.SAKURACAT_SUB_URL === 'string' ? env.SAKURACAT_SUB_URL.trim() : '';
  if (sakuraUrl && !seenIds.has('sakuracat')) {
    seenIds.add('sakuracat');
    items.unshift({
      id: 'sakuracat',
      name: 'SakuraCat',
      url: sakuraUrl,
      type: 'traffic_pack'
    });
  }

  return items;
}

async function fetchSubscriptionHeader(url, fetchImpl) {
  const tryRequest = async (method) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const response = await fetchImpl(url, {
        method,
        redirect: 'follow',
        signal: controller.signal,
        headers: {
          'User-Agent': SUBSCRIPTION_USER_AGENT
        }
      });
      const header = response.headers.get('subscription-userinfo');
      if (response.body && typeof response.body.cancel === 'function') {
        response.body.cancel().catch(() => {});
      }
      return { ok: response.ok, status: response.status, header };
    } finally {
      clearTimeout(timer);
    }
  };

  const headResult = await tryRequest('HEAD');
  if (headResult.ok && headResult.header) {
    return headResult.header;
  }

  if (headResult.status === 405 || (headResult.ok && !headResult.header)) {
    const getResult = await tryRequest('GET');
    if (getResult.ok && getResult.header) {
      return getResult.header;
    }
  }

  return null;
}

async function resolveSubscriptionEntry(entry, fetchImpl, nowMs) {
  const cacheKey = `${entry.id}:${entry.url}`;
  const cached = subscriptionCache.get(cacheKey);
  if (cached && nowMs - cached.fetchedAt < SUBSCRIPTION_CACHE_TTL_MS) {
    return { ...cached.payload, cached: true };
  }

  try {
    const rawHeader = await fetchSubscriptionHeader(entry.url, fetchImpl);
    const parsed = parseSubscriptionUserinfo(rawHeader);
    if (!parsed) {
      throw new Error('missing_userinfo');
    }

    const payload = {
      id: entry.id,
      name: entry.name,
      ...(entry.plan ? { plan: entry.plan } : {}),
      type: entry.type || (parsed.expire ? 'expiring' : 'traffic_pack'),
      ok: true,
      upload: parsed.upload,
      download: parsed.download,
      used: parsed.used,
      total: parsed.total,
      remaining: parsed.remaining,
      expire: parsed.expire,
      updatedAt: new Date(nowMs).toISOString()
    };

    subscriptionCache.set(cacheKey, { fetchedAt: nowMs, payload });
    return { ...payload, cached: false };
  } catch {
    if (cached) {
      return { ...cached.payload, cached: true, stale: true };
    }
    return {
      id: entry.id,
      name: entry.name,
      ...(entry.plan ? { plan: entry.plan } : {}),
      type: entry.type || 'traffic_pack',
      ok: false,
      error: 'fetch_failed',
      updatedAt: new Date(nowMs).toISOString()
    };
  }
}

export async function handleSubscriptionsAPI(request, env, sys, options = {}) {
  const isLoggedIn = await checkAuth(request, env, sys);
  const canViewPrivate = isLoggedIn || hasAppPasswordAccess(request, sys);

  if (sys.is_public !== 'true' && !canViewPrivate) {
    return simpleAuthResponse();
  }

  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  const visibility = normalizeVisibilityMode(sys?.subscriptions_visibility);
  if (visibility === 'hidden') {
    return createSuccessResponse(
      {
        items: [],
        hidden: true,
        updatedAt: new Date(nowMs).toISOString()
      },
      { 'Cache-Control': 'no-store' }
    );
  }
  if (visibility === 'admin_only' && !canViewPrivate) {
    return simpleAuthResponse();
  }

  const fetchImpl = options.fetchImpl || fetch;
  const configured = normalizeConfiguredSubscriptions(env);

  const items = await Promise.all(
    configured.map((entry) => resolveSubscriptionEntry(entry, fetchImpl, nowMs))
  );

  const cacheControl = sys.is_public === 'true' && visibility === 'public'
    ? 'public, max-age=300'
    : 'private, no-store';

  return createSuccessResponse(
    {
      items,
      updatedAt: new Date(nowMs).toISOString()
    },
    { 'Cache-Control': cacheControl }
  );
}
