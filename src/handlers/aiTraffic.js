import { checkAuth, hasAppPasswordAccess, simpleAuthResponse } from '../middleware/auth.js';
import {
  createBadRequestResponse,
  createSuccessResponse,
  createUnauthorizedResponse
} from '../utils/errors.js';
import { normalizeVisibilityMode } from '../utils/settings.js';

export const ALLOWED_AI_GROUPS = Object.freeze([
  'Antigravity专用',
  'Claude专用',
  'OpenAI专用'
]);

const ALLOWED_AI_GROUP_SET = new Set(ALLOWED_AI_GROUPS);
const HOUR_MS = 3600 * 1000;
const DAY_MS = 24 * HOUR_MS;
const HOURLY_RETENTION_DAYS = 35;
const REQUEST_ID_RETENTION_MS = 24 * HOUR_MS;
const ONLINE_THRESHOLD_MS = 15 * 60 * 1000;
const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_REPORT_UPDATES = 2000;
const TOP_HOSTS_LIMIT = 8;
const QUERY_CACHE_TTL_MS = 30 * 1000;
const DB_BATCH_CHUNK_SIZE = 80;

const RANGE_WINDOW_HOURS = Object.freeze({
  day: 24,
  week: 7 * 24,
  month: 30 * 24,
  all: null
});

const initializedDbs = new WeakSet();
const queryCache = new Map();

export function clearAiTrafficCache() {
  queryCache.clear();
}

export function floorToHour(tsMs) {
  return Math.floor(tsMs / HOUR_MS) * HOUR_MS;
}

export function floorToDay(tsMs) {
  return Math.floor(tsMs / DAY_MS) * DAY_MS;
}

function normalizeTimestampMs(value, fallback) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return num < 10_000_000_000 ? Math.floor(num * 1000) : Math.floor(num);
}

function normalizeHost(domain, ip) {
  for (const candidate of [domain, ip]) {
    if (typeof candidate !== 'string') continue;
    const cleaned = candidate.trim().toLowerCase().slice(0, 253);
    if (cleaned) return cleaned;
  }
  return '(unknown)';
}

function normalizeSource(value) {
  if (typeof value !== 'string') return 'r5c';
  const cleaned = value.trim().replace(/[^0-9A-Za-z._-]/g, '').slice(0, 64);
  return cleaned || 'r5c';
}

function normalizeAgentVersion(value) {
  if (typeof value !== 'string') return '';
  return value.trim().replace(/[^0-9A-Za-z.+_-]/g, '').slice(0, 64);
}

function normalizeRequestId(value) {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, 128);
}

function normalizeNonNegativeInt(value) {
  if (value === null || value === undefined || value === '') return null;
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return null;
  return Math.floor(num);
}

function getExpectedSecret(env) {
  const dedicated = typeof env?.AI_TRAFFIC_TOKEN === 'string' ? env.AI_TRAFFIC_TOKEN.trim() : '';
  if (dedicated) return dedicated;
  return typeof env?.API_SECRET === 'string' ? env.API_SECRET.trim() : '';
}

function extractBearerToken(request) {
  const auth = request.headers.get('Authorization') || '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match && match[1] ? match[1].trim() : '';
}

function isAuthorizedAgentRequest(request, env) {
  const expected = getExpectedSecret(env);
  if (!expected) return false;
  const token = extractBearerToken(request);
  return Boolean(token) && token === expected;
}

async function parseAgentJsonBody(request) {
  const declaredLength = Number(request.headers.get('Content-Length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_REQUEST_BYTES) {
    return { error: 'payload_too_large' };
  }

  try {
    const encoding = (request.headers.get('Content-Encoding') || '').trim().toLowerCase();
    let text;
    if (encoding === 'gzip') {
      if (!request.body) return { error: 'invalid_json' };
      const decompressed = request.body.pipeThrough(new DecompressionStream('gzip'));
      text = await new Response(decompressed).text();
    } else {
      text = await request.text();
    }
    const data = JSON.parse(text);
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return { error: 'invalid_payload' };
    }
    return { data };
  } catch {
    return { error: 'invalid_json' };
  }
}

export function matchAllowedAiGroup(update) {
  if (Array.isArray(update?.chains)) {
    for (const c of update.chains) {
      if (typeof c !== 'string') continue;
      const trimmed = c.trim();
      if (ALLOWED_AI_GROUP_SET.has(trimmed)) return trimmed;
    }
  }
  if (typeof update?.chain === 'string') {
    const trimmed = update.chain.trim();
    if (ALLOWED_AI_GROUP_SET.has(trimmed)) return trimmed;
  }
  return null;
}

export async function ensureAiTrafficSchema(db) {
  if (!db || initializedDbs.has(db)) return;

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS ai_traffic_hourly (
      hour_ts INTEGER NOT NULL,
      proxy_group TEXT NOT NULL,
      host TEXT NOT NULL,
      upload INTEGER NOT NULL DEFAULT 0,
      download INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (hour_ts, proxy_group, host)
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS ai_traffic_daily (
      day_ts INTEGER NOT NULL,
      proxy_group TEXT NOT NULL,
      host TEXT NOT NULL,
      upload INTEGER NOT NULL DEFAULT 0,
      download INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (day_ts, proxy_group, host)
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS ai_traffic_meta (
      source TEXT PRIMARY KEY,
      last_reported_at INTEGER NOT NULL,
      agent_version TEXT NOT NULL DEFAULT ''
    )
  `).run();

  await db.prepare(`
    CREATE TABLE IF NOT EXISTS ai_traffic_requests (
      request_id TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL
    )
  `).run();

  initializedDbs.add(db);
}

export function aggregateNekoUpdates(rawUpdates, nowMs) {
  const hourlyMap = new Map();
  const dailyMap = new Map();
  let accepted = 0;
  let ignored = 0;

  for (const raw of rawUpdates) {
    if (!raw || typeof raw !== 'object') {
      ignored += 1;
      continue;
    }

    const group = matchAllowedAiGroup(raw);
    if (!group) {
      ignored += 1;
      continue;
    }

    const upload = normalizeNonNegativeInt(raw.upload ?? 0);
    const download = normalizeNonNegativeInt(raw.download ?? 0);
    if (upload === null || download === null || (upload === 0 && download === 0)) {
      ignored += 1;
      continue;
    }

    const ts = normalizeTimestampMs(raw.timestampMs ?? raw.ts ?? raw.timestamp, nowMs);
    const hourTs = floorToHour(ts);
    const dayTs = floorToDay(ts);
    const host = normalizeHost(raw.domain, raw.ip);

    const hKey = `${hourTs}\0${group}\0${host}`;
    const existingHour = hourlyMap.get(hKey);
    if (existingHour) {
      existingHour.upload += upload;
      existingHour.download += download;
    } else {
      hourlyMap.set(hKey, { hourTs, group, host, upload, download });
    }

    const dKey = `${dayTs}\0${group}\0${host}`;
    const existingDay = dailyMap.get(dKey);
    if (existingDay) {
      existingDay.upload += upload;
      existingDay.download += download;
    } else {
      dailyMap.set(dKey, { dayTs, group, host, upload, download });
    }

    accepted += 1;
  }

  return {
    hourly: Array.from(hourlyMap.values()),
    daily: Array.from(dailyMap.values()),
    accepted,
    ignored
  };
}

// POST /api/agent/report (neko-agent wire protocol, gzip JSON + Bearer auth)
export async function handleNekoAgentReport(request, env, options = {}) {
  if (!isAuthorizedAgentRequest(request, env)) {
    return createUnauthorizedResponse('Invalid agent token');
  }

  const parsed = await parseAgentJsonBody(request);
  if (parsed.error === 'payload_too_large') {
    return new Response(JSON.stringify({ error: 'Payload too large' }), {
      status: 413,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  }
  if (parsed.error) {
    return createBadRequestResponse('Invalid JSON payload');
  }

  const data = parsed.data;
  const rawUpdates = data.updates === undefined ? [] : data.updates;
  if (!Array.isArray(rawUpdates)) {
    return createBadRequestResponse('updates must be an array');
  }
  if (rawUpdates.length > MAX_REPORT_UPDATES) {
    return createBadRequestResponse(`updates exceeds limit (${MAX_REPORT_UPDATES})`);
  }

  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  const source = normalizeSource(data.agentId || data.hostname || 'r5c');
  const agentVersion = normalizeAgentVersion(data.agentVersion || data.version || '');
  const requestId = normalizeRequestId(data.requestId);

  await ensureAiTrafficSchema(env.DB);

  if (requestId) {
    const existing = await env.DB.prepare(`
      SELECT 1 AS seen FROM ai_traffic_requests WHERE request_id = ?
    `).bind(requestId).first();
    if (existing) {
      return createSuccessResponse(
        { ok: true, duplicate: true, accepted: 0, ignored: 0 },
        { 'Cache-Control': 'no-store' }
      );
    }
  }

  const { hourly, daily, accepted, ignored } = aggregateNekoUpdates(rawUpdates, nowMs);

  const statements = [];
  if (requestId) {
    statements.push(
      env.DB.prepare(`
        INSERT OR IGNORE INTO ai_traffic_requests (request_id, created_at)
        VALUES (?, ?)
      `).bind(requestId, nowMs)
    );
  }

  for (const row of hourly) {
    statements.push(
      env.DB.prepare(`
        INSERT INTO ai_traffic_hourly (hour_ts, proxy_group, host, upload, download, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(hour_ts, proxy_group, host) DO UPDATE SET
          upload = upload + excluded.upload,
          download = download + excluded.download,
          updated_at = excluded.updated_at
      `).bind(row.hourTs, row.group, row.host, row.upload, row.download, nowMs)
    );
  }

  for (const row of daily) {
    statements.push(
      env.DB.prepare(`
        INSERT INTO ai_traffic_daily (day_ts, proxy_group, host, upload, download, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(day_ts, proxy_group, host) DO UPDATE SET
          upload = upload + excluded.upload,
          download = download + excluded.download,
          updated_at = excluded.updated_at
      `).bind(row.dayTs, row.group, row.host, row.upload, row.download, nowMs)
    );
  }

  statements.push(
    env.DB.prepare(`
      INSERT INTO ai_traffic_meta (source, last_reported_at, agent_version)
      VALUES (?, ?, ?)
      ON CONFLICT(source) DO UPDATE SET
        last_reported_at = excluded.last_reported_at,
        agent_version = CASE
          WHEN excluded.agent_version != '' THEN excluded.agent_version
          ELSE ai_traffic_meta.agent_version
        END
    `).bind(source, nowMs, agentVersion)
  );

  for (let i = 0; i < statements.length; i += DB_BATCH_CHUNK_SIZE) {
    await env.DB.batch(statements.slice(i, i + DB_BATCH_CHUNK_SIZE));
  }

  clearAiTrafficCache();

  return createSuccessResponse(
    {
      ok: true,
      accepted,
      ignored,
      source,
      reportedAt: nowMs
    },
    { 'Cache-Control': 'no-store' }
  );
}

// POST /api/agent/heartbeat (neko-agent wire protocol)
export async function handleNekoAgentHeartbeat(request, env, options = {}) {
  if (!isAuthorizedAgentRequest(request, env)) {
    return createUnauthorizedResponse('Invalid agent token');
  }

  const parsed = await parseAgentJsonBody(request);
  if (parsed.error === 'payload_too_large') {
    return new Response(JSON.stringify({ error: 'Payload too large' }), {
      status: 413,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  }
  if (parsed.error) {
    return createBadRequestResponse('Invalid JSON payload');
  }

  const data = parsed.data;
  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  const source = normalizeSource(data.hostname || data.agentId || 'r5c');
  const agentVersion = normalizeAgentVersion(data.agentVersion || data.version || '');

  await ensureAiTrafficSchema(env.DB);
  await env.DB.prepare(`
    INSERT INTO ai_traffic_meta (source, last_reported_at, agent_version)
    VALUES (?, ?, ?)
    ON CONFLICT(source) DO UPDATE SET
      last_reported_at = excluded.last_reported_at,
      agent_version = CASE
        WHEN excluded.agent_version != '' THEN excluded.agent_version
        ELSE ai_traffic_meta.agent_version
      END
  `).bind(source, nowMs, agentVersion).run();

  clearAiTrafficCache();

  return createSuccessResponse(
    { ok: true, source, reportedAt: nowMs },
    { 'Cache-Control': 'no-store' }
  );
}

// POST /api/agent/config & /api/agent/policy-state (neko-agent noop ack so its md5 dedup caches it)
export async function handleNekoAgentNoop(request, env) {
  if (!isAuthorizedAgentRequest(request, env)) {
    return createUnauthorizedResponse('Invalid agent token');
  }
  return createSuccessResponse({ ok: true }, { 'Cache-Control': 'no-store' });
}

// GET /api/ai-traffic?range=day|week|month|all
export async function handleAiTrafficQuery(request, env, sys, options = {}) {
  const isPublic = sys?.is_public === 'true';
  const visibility = normalizeVisibilityMode(sys?.ai_traffic_visibility);
  let canViewPrivate = false;
  if (!isPublic || visibility === 'admin_only') {
    const isLoggedIn = await checkAuth(request, env, sys);
    const hasAppAccess = hasAppPasswordAccess(request, sys);
    canViewPrivate = isLoggedIn || hasAppAccess;
  }

  if (!isPublic && !canViewPrivate) {
    return simpleAuthResponse();
  }
  if (visibility === 'admin_only' && !canViewPrivate) {
    return simpleAuthResponse();
  }

  const url = new URL(request.url);
  const range = (url.searchParams.get('range') || 'day').trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(RANGE_WINDOW_HOURS, range)) {
    return createBadRequestResponse('Invalid range parameter (expected day|week|month|all)');
  }

  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  if (visibility === 'hidden') {
    return createSuccessResponse(
      {
        range,
        hidden: true,
        groups: [],
        total: {
          upload: 0,
          download: 0,
          total: 0,
          uploadRatio: 0
        },
        source: null,
        agentVersion: '',
        lastReportedAt: null,
        online: false,
        updatedAt: new Date(nowMs).toISOString()
      },
      { 'Cache-Control': 'no-store' }
    );
  }
  const bypassCache = url.searchParams.get('refresh') === '1';
  if (!bypassCache) {
    const cached = queryCache.get(range);
    if (cached && nowMs - cached.cachedAt < QUERY_CACHE_TTL_MS) {
      return createSuccessResponse(cached.payload, {
        'Cache-Control': 'no-store',
        'X-Cache': 'HIT'
      });
    }
  }

  await ensureAiTrafficSchema(env.DB);

  const windowHours = RANGE_WINDOW_HOURS[range];
  let rowsResult;
  if (windowHours === null) {
    rowsResult = await env.DB.prepare(`
      SELECT proxy_group, host, SUM(upload) AS upload, SUM(download) AS download
      FROM ai_traffic_daily
      GROUP BY proxy_group, host
    `).all();
  } else {
    const cutoff = floorToHour(nowMs) - (windowHours - 1) * HOUR_MS;
    rowsResult = await env.DB.prepare(`
      SELECT proxy_group, host, SUM(upload) AS upload, SUM(download) AS download
      FROM ai_traffic_hourly
      WHERE hour_ts >= ?
      GROUP BY proxy_group, host
    `).bind(cutoff).all();
  }

  const metaRow = await env.DB.prepare(`
    SELECT source, last_reported_at, agent_version
    FROM ai_traffic_meta
    ORDER BY last_reported_at DESC
    LIMIT 1
  `).first();

  const groupBuckets = new Map(
    ALLOWED_AI_GROUPS.map(name => [name, { name, upload: 0, download: 0, hosts: [] }])
  );

  for (const row of rowsResult?.results || []) {
    const bucket = groupBuckets.get(row.proxy_group);
    if (!bucket) continue;
    const upload = Number(row.upload) || 0;
    const download = Number(row.download) || 0;
    const total = upload + download;
    bucket.upload += upload;
    bucket.download += download;
    if (total > 0) {
      bucket.hosts.push({
        host: row.host || '(unknown)',
        upload,
        download,
        total
      });
    }
  }

  let totalUpload = 0;
  let totalDownload = 0;
  const groups = ALLOWED_AI_GROUPS.map(name => {
    const bucket = groupBuckets.get(name);
    const total = bucket.upload + bucket.download;
    totalUpload += bucket.upload;
    totalDownload += bucket.download;
    bucket.hosts.sort((a, b) => b.total - a.total || a.host.localeCompare(b.host));
    return {
      name,
      upload: bucket.upload,
      download: bucket.download,
      total,
      uploadRatio: total > 0 ? Number((bucket.upload / total).toFixed(4)) : 0,
      topHosts: bucket.hosts.slice(0, TOP_HOSTS_LIMIT)
    };
  });

  const combinedTotal = totalUpload + totalDownload;
  const lastReportedAt = metaRow ? Number(metaRow.last_reported_at) || null : null;
  const online = lastReportedAt !== null && (nowMs - lastReportedAt) <= ONLINE_THRESHOLD_MS;

  const payload = {
    range,
    groups,
    total: {
      upload: totalUpload,
      download: totalDownload,
      total: combinedTotal,
      uploadRatio: combinedTotal > 0 ? Number((totalUpload / combinedTotal).toFixed(4)) : 0
    },
    source: metaRow?.source || null,
    agentVersion: metaRow?.agent_version || '',
    lastReportedAt,
    online,
    updatedAt: new Date(nowMs).toISOString()
  };

  queryCache.set(range, { cachedAt: nowMs, payload });

  return createSuccessResponse(payload, {
    'Cache-Control': 'no-store',
    'X-Cache': 'MISS'
  });
}

export async function cleanupOldAiTrafficHourly(db, nowMs = Date.now()) {
  if (!db) return { deleted: 0, deletedRequests: 0 };
  await ensureAiTrafficSchema(db);
  const hourlyCutoff = floorToHour(nowMs) - HOURLY_RETENTION_DAYS * DAY_MS;
  const reqCutoff = nowMs - REQUEST_ID_RETENTION_MS;

  const hourlyRes = await db.prepare(`
    DELETE FROM ai_traffic_hourly WHERE hour_ts < ?
  `).bind(hourlyCutoff).run();

  const reqRes = await db.prepare(`
    DELETE FROM ai_traffic_requests WHERE created_at < ?
  `).bind(reqCutoff).run();

  clearAiTrafficCache();
  return {
    deleted: Number(hourlyRes?.meta?.changes) || 0,
    deletedRequests: Number(reqRes?.meta?.changes) || 0
  };
}
