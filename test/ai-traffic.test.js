import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { createPasskeyTestDb } from './passkey-d1.js';
import {
  ALLOWED_AI_GROUPS,
  cleanupOldAiTrafficHourly,
  clearAiTrafficCache,
  floorToHour,
  handleAiTrafficQuery,
  handleNekoAgentHeartbeat,
  handleNekoAgentNoop,
  handleNekoAgentReport
} from '../src/handlers/aiTraffic.js';

const HOUR_MS = 3600 * 1000;
const DAY_MS = 24 * HOUR_MS;
const BASE_NOW = Date.UTC(2026, 11, 20, 12, 30, 0);

function makeAgentRequest(path, body, { token = '', gzip = true } = {}) {
  const jsonText = JSON.stringify(body);
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload = jsonText;
  if (gzip) {
    headers['Content-Encoding'] = 'gzip';
    payload = gzipSync(Buffer.from(jsonText, 'utf8'));
  }
  return new Request(`https://monitor.example${path}`, {
    method: 'POST',
    headers,
    body: payload
  });
}

test('neko-agent endpoints reject missing or invalid Bearer token', async () => {
  const db = await createPasskeyTestDb();
  try {
    clearAiTrafficCache();
    const env = { DB: db, API_SECRET: 'topsecret' };

    const r1 = await handleNekoAgentReport(
      makeAgentRequest('/api/agent/report', { updates: [] }),
      env
    );
    assert.equal(r1.status, 401);

    const r2 = await handleNekoAgentHeartbeat(
      makeAgentRequest('/api/agent/heartbeat', { agentId: 'r5c' }, { token: 'wrong' }),
      env
    );
    assert.equal(r2.status, 401);

    const r3 = await handleNekoAgentNoop(
      makeAgentRequest('/api/agent/config', {}, { token: 'wrong' }),
      env
    );
    assert.equal(r3.status, 401);

    const r4 = await handleNekoAgentNoop(
      makeAgentRequest('/api/agent/config', {}, { token: 'topsecret' }),
      env
    );
    assert.equal(r4.status, 200);
  } finally {
    db.close();
  }
});

test('handleNekoAgentReport decodes gzip payload, filters strictly to 3 AI groups, and deduplicates requestId', async () => {
  const db = await createPasskeyTestDb();
  try {
    clearAiTrafficCache();
    const env = { DB: db, API_SECRET: 'topsecret' };
    const sys = { is_public: 'true' };
    const h0 = floorToHour(BASE_NOW);

    const reportBody = {
      backendId: 1,
      requestId: 'req-001',
      agentId: 'r5c',
      agentVersion: '1.3.2',
      protocolVersion: 1,
      updates: [
        {
          domain: 'Daily-Cloudcode-PA.googleapis.com',
          ip: '142.250.1.1',
          chain: '🇺🇸 LA',
          chains: ['🇺🇸 LA', 'Antigravity专用'],
          upload: 300,
          download: 100,
          timestampMs: h0 + 10_000
        },
        {
          domain: 'api.anthropic.com',
          chains: ['🇺🇸 LA', 'Claude专用'],
          upload: 500,
          download: 200,
          timestampMs: h0 + 20_000
        },
        {
          domain: '',
          ip: '104.18.32.47',
          chains: ['OpenAI专用'],
          upload: 50,
          download: 150,
          timestampMs: h0 + 30_000
        },
        {
          domain: 'rr1.googlevideo.com',
          chains: ['🇺🇸 LA', '📺 油管'],
          upload: 1000,
          download: 999999,
          timestampMs: h0 + 40_000
        },
        {
          domain: 'partial.example.com',
          chains: ['Claude专用-备用'],
          upload: 999,
          download: 999,
          timestampMs: h0 + 50_000
        }
      ]
    };

    const res1 = await handleNekoAgentReport(
      makeAgentRequest('/api/agent/report', reportBody, { token: 'topsecret', gzip: true }),
      env,
      { nowMs: BASE_NOW }
    );
    assert.equal(res1.status, 200);
    const body1 = await res1.json();
    assert.equal(body1.ok, true);
    assert.equal(body1.accepted, 3);
    assert.equal(body1.ignored, 2);

    // Retry with identical requestId must be deduplicated without double-counting
    const dupRes = await handleNekoAgentReport(
      makeAgentRequest('/api/agent/report', reportBody, { token: 'topsecret', gzip: true }),
      env,
      { nowMs: BASE_NOW + 5000 }
    );
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).duplicate, true);

    // New batch in same hour accumulates
    const res2 = await handleNekoAgentReport(
      makeAgentRequest(
        '/api/agent/report',
        {
          backendId: 1,
          requestId: 'req-002',
          agentId: 'r5c',
          agentVersion: '1.3.2',
          updates: [
            {
              domain: 'daily-cloudcode-pa.googleapis.com',
              chains: ['Antigravity专用'],
              upload: 700,
              download: 400,
              timestampMs: h0 + 60_000
            },
            {
              domain: 'play.googleapis.com',
              chains: ['Antigravity专用'],
              upload: 100,
              download: 50,
              timestampMs: h0 + 70_000
            }
          ]
        },
        { token: 'topsecret', gzip: false }
      ),
      env,
      { nowMs: BASE_NOW + 5 * 60 * 1000 }
    );
    assert.equal(res2.status, 200);

    const queryRes = await handleAiTrafficQuery(
      new Request('https://monitor.example/api/ai-traffic?range=day'),
      env,
      sys,
      { nowMs: BASE_NOW + 5 * 60 * 1000 }
    );
    assert.equal(queryRes.status, 200);
    const payload = await queryRes.json();

    assert.equal(payload.range, 'day');
    assert.equal(payload.online, true);
    assert.equal(payload.source, 'r5c');
    assert.equal(payload.agentVersion, '1.3.2');
    assert.deepEqual(payload.groups.map(g => g.name), [...ALLOWED_AI_GROUPS]);

    const ag = payload.groups[0];
    assert.equal(ag.upload, 1100);
    assert.equal(ag.download, 550);
    assert.equal(ag.total, 1650);
    assert.equal(ag.topHosts[0].host, 'daily-cloudcode-pa.googleapis.com');
    assert.equal(ag.topHosts[0].upload, 1000);
    assert.equal(ag.topHosts[0].download, 500);

    const oa = payload.groups[2];
    assert.equal(oa.topHosts[0].host, '104.18.32.47');

    assert.equal(payload.total.upload, 1650);
    assert.equal(payload.total.download, 900);
    assert.equal(payload.total.total, 2550);
  } finally {
    db.close();
  }
});

test('handleAiTrafficQuery supports day, week, month, and all across 35-day hourly cleanup', async () => {
  const db = await createPasskeyTestDb();
  try {
    clearAiTrafficCache();
    const env = { DB: db, API_SECRET: 'secret' };
    const sys = { is_public: 'true' };

    const hNow = floorToHour(BASE_NOW);
    const ingestRes = await handleNekoAgentReport(
      makeAgentRequest(
        '/api/agent/report',
        {
          backendId: 1,
          requestId: 'req-ranges',
          agentId: 'r5c',
          updates: [
            { domain: 'api.anthropic.com', chains: ['Claude专用'], upload: 100, download: 50, timestampMs: hNow },
            { domain: 'api.anthropic.com', chains: ['Claude专用'], upload: 200, download: 100, timestampMs: hNow - 3 * DAY_MS },
            { domain: 'api.anthropic.com', chains: ['Claude专用'], upload: 400, download: 200, timestampMs: hNow - 15 * DAY_MS },
            { domain: 'api.anthropic.com', chains: ['Claude专用'], upload: 800, download: 400, timestampMs: hNow - 50 * DAY_MS }
          ]
        },
        { token: 'secret', gzip: true }
      ),
      env,
      { nowMs: BASE_NOW }
    );
    assert.equal(ingestRes.status, 200);

    const cleanup = await cleanupOldAiTrafficHourly(db, BASE_NOW + 2 * DAY_MS);
    assert.equal(cleanup.deleted, 1);
    assert.equal(cleanup.deletedRequests, 1);

    const fetchRange = async (range) => {
      const res = await handleAiTrafficQuery(
        new Request(`https://monitor.example/api/ai-traffic?range=${range}&refresh=1`),
        env,
        sys,
        { nowMs: BASE_NOW }
      );
      assert.equal(res.status, 200);
      const data = await res.json();
      return data.groups.find(g => g.name === 'Claude专用');
    };

    assert.equal((await fetchRange('day')).total, 150);
    assert.equal((await fetchRange('week')).total, 450);
    assert.equal((await fetchRange('month')).total, 1050);
    assert.equal((await fetchRange('all')).total, 2250);
  } finally {
    db.close();
  }
});

test('heartbeat updates online status and private sites block unauthenticated queries', async () => {
  const db = await createPasskeyTestDb();
  try {
    clearAiTrafficCache();
    const env = { DB: db, API_SECRET: 'secret', AI_TRAFFIC_TOKEN: 'neko-only-token' };

    // Dedicated AI_TRAFFIC_TOKEN takes precedence over API_SECRET
    const wrongTok = await handleNekoAgentHeartbeat(
      makeAgentRequest('/api/agent/heartbeat', { hostname: 'NanoPi-R5C' }, { token: 'secret' }),
      env,
      { nowMs: BASE_NOW }
    );
    assert.equal(wrongTok.status, 401);

    const okHb = await handleNekoAgentHeartbeat(
      makeAgentRequest('/api/agent/heartbeat', { hostname: 'NanoPi-R5C', agentVersion: '1.3.2' }, { token: 'neko-only-token' }),
      env,
      { nowMs: BASE_NOW }
    );
    assert.equal(okHb.status, 200);

    const privateRes = await handleAiTrafficQuery(
      new Request('https://monitor.example/api/ai-traffic?range=day'),
      env,
      { is_public: 'false' }
    );
    assert.equal(privateRes.status, 401);

    const onlineRes = await handleAiTrafficQuery(
      new Request('https://monitor.example/api/ai-traffic?range=day&refresh=1'),
      env,
      { is_public: 'true' },
      { nowMs: BASE_NOW + 10 * 60 * 1000 }
    );
    const onlineBody = await onlineRes.json();
    assert.equal(onlineBody.online, true);
    assert.equal(onlineBody.source, 'NanoPi-R5C');

    const offlineRes = await handleAiTrafficQuery(
      new Request('https://monitor.example/api/ai-traffic?range=day&refresh=1'),
      env,
      { is_public: 'true' },
      { nowMs: BASE_NOW + 20 * 60 * 1000 }
    );
    assert.equal((await offlineRes.json()).online, false);
  } finally {
    db.close();
  }
});
