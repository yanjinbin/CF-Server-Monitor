import assert from 'node:assert/strict';
import test, { after } from 'node:test';
import { Miniflare } from 'miniflare';

import { handleAdminAPI } from '../src/handlers/admin.js';
import { handleAiTrafficQuery, clearAiTrafficCache } from '../src/handlers/aiTraffic.js';
import { handleServerAPI, handleServersAPI } from '../src/handlers/dashboard.js';
import { handleSubscriptionsAPI, clearSubscriptionCache } from '../src/handlers/subscriptions.js';
import { generateToken } from '../src/middleware/auth.js';
import { clearAllCaches } from '../src/utils/cache.js';
import { isModuleVisible, normalizeVisibilityMode } from '../src/utils/settings.js';

const miniflare = new Miniflare({
  modules: true,
  script: 'export default { fetch() { return new Response("OK"); } }',
  d1Databases: {
    DB: 'module-visibility-test'
  }
});
const db = await miniflare.getD1Database('DB');

await db.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)').run();
await db.prepare(`CREATE TABLE IF NOT EXISTS servers (
  id TEXT PRIMARY KEY,
  name TEXT,
  server_group TEXT DEFAULT 'Default',
  region TEXT DEFAULT '',
  tags TEXT DEFAULT '',
  note TEXT DEFAULT '',
  price TEXT DEFAULT '',
  billing_cycle TEXT DEFAULT 'month',
  auto_renewal TEXT DEFAULT '0',
  currency TEXT DEFAULT '¥',
  expire_date TEXT DEFAULT '',
  traffic_limit TEXT DEFAULT '',
  traffic_calc_type TEXT DEFAULT 'total',
  "interface" TEXT DEFAULT '',
  reset_day INTEGER DEFAULT 1,
  collect_interval INTEGER DEFAULT 0,
  report_interval INTEGER DEFAULT 60,
  wss_report_interval INTEGER DEFAULT 2,
  connection_mode TEXT DEFAULT 'auto',
  ping_mode TEXT DEFAULT 'tcp',
  auto_update TEXT DEFAULT '0',
  custom_ct TEXT DEFAULT '',
  custom_cu TEXT DEFAULT '',
  custom_cm TEXT DEFAULT '',
  custom_bd TEXT DEFAULT '',
  node_1 TEXT DEFAULT '',
  node_2 TEXT DEFAULT '',
  node_3 TEXT DEFAULT '',
  node_4 TEXT DEFAULT '',
  rx_correction REAL DEFAULT NULL,
  tx_correction REAL DEFAULT NULL,
  offline_notify_disabled TEXT DEFAULT '0',
  is_hidden TEXT DEFAULT '0',
  sort_order INTEGER DEFAULT 0,
  history_partition_id INTEGER DEFAULT 0,
  timestamp INTEGER DEFAULT 0
)`).run();
await db.prepare(`CREATE TABLE IF NOT EXISTS latest_metrics (
  server_id TEXT PRIMARY KEY,
  timestamp INTEGER DEFAULT 0,
  cpu REAL DEFAULT 0
)`).run();

after(async () => {
  await miniflare.dispose();
});

const JWT_SECRET = 'v'.repeat(32);
const BASE_SYS = {
  is_public: 'true',
  password: 'hashed-password',
  jwt_secret: JWT_SECRET,
  show_price: 'true',
  show_expire: 'true',
  show_tf: 'true',
  show_three_net_details: 'false',
  servers_visibility: 'public',
  subscriptions_visibility: 'public',
  ai_traffic_visibility: 'public'
};

test('normalizeVisibilityMode and isModuleVisible enforce three states', () => {
  assert.equal(normalizeVisibilityMode('public'), 'public');
  assert.equal(normalizeVisibilityMode('ADMIN_ONLY'), 'admin_only');
  assert.equal(normalizeVisibilityMode('hidden'), 'hidden');
  assert.equal(normalizeVisibilityMode('unknown'), 'public');

  assert.equal(isModuleVisible('public', false), true);
  assert.equal(isModuleVisible('public', true), true);
  assert.equal(isModuleVisible('admin_only', false), false);
  assert.equal(isModuleVisible('admin_only', true), true);
  assert.equal(isModuleVisible('hidden', false), false);
  assert.equal(isModuleVisible('hidden', true), false);
});

test('subscriptions visibility respects admin_only and hidden without upstream fetch', async () => {
  clearSubscriptionCache();
  let fetchCount = 0;
  const mockFetch = async () => {
    fetchCount += 1;
    return new Response(null, {
      status: 200,
      headers: {
        'subscription-userinfo': 'upload=10; download=20; total=100; expire='
      }
    });
  };
  const env = {
    API_SECRET: 'secret',
    SAKURACAT_SUB_URL: 'https://sub.example/secret'
  };

  // admin_only rejects unauthenticated visitor without calling upstream
  const guestRes = await handleSubscriptionsAPI(
    new Request('https://monitor.example/api/subscriptions'),
    env,
    { ...BASE_SYS, subscriptions_visibility: 'admin_only' },
    { fetchImpl: mockFetch, nowMs: 1_700_000_000_000 }
  );
  assert.equal(guestRes.status, 401);
  assert.equal(fetchCount, 0);

  // admin_only allows authenticated admin and disables public caching
  const token = await generateToken(env, BASE_SYS);
  const adminRes = await handleSubscriptionsAPI(
    new Request('https://monitor.example/api/subscriptions', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, subscriptions_visibility: 'admin_only' },
    { fetchImpl: mockFetch, nowMs: 1_700_000_000_000 }
  );
  assert.equal(adminRes.status, 200);
  assert.equal(adminRes.headers.get('Cache-Control'), 'private, no-store');
  const adminBody = await adminRes.json();
  assert.equal(adminBody.items.length, 1);
  assert.equal(fetchCount, 1);

  // hidden returns empty payload even for authenticated admin
  const hiddenRes = await handleSubscriptionsAPI(
    new Request('https://monitor.example/api/subscriptions', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, subscriptions_visibility: 'hidden' },
    { fetchImpl: mockFetch, nowMs: 1_700_000_000_000 }
  );
  assert.equal(hiddenRes.status, 200);
  const hiddenBody = await hiddenRes.json();
  assert.equal(hiddenBody.hidden, true);
  assert.deepEqual(hiddenBody.items, []);
  assert.equal(fetchCount, 1);
});

test('ai-traffic query respects admin_only and hidden modes', async () => {
  clearAiTrafficCache();
  const env = { DB: db, API_SECRET: 'secret' };
  const token = await generateToken(env, BASE_SYS);

  const guestAdminOnly = await handleAiTrafficQuery(
    new Request('https://monitor.example/api/ai-traffic?range=day'),
    env,
    { ...BASE_SYS, ai_traffic_visibility: 'admin_only' }
  );
  assert.equal(guestAdminOnly.status, 401);

  const adminAllowed = await handleAiTrafficQuery(
    new Request('https://monitor.example/api/ai-traffic?range=day&refresh=1', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, ai_traffic_visibility: 'admin_only' }
  );
  assert.equal(adminAllowed.status, 200);
  const allowedBody = await adminAllowed.json();
  assert.equal(allowedBody.groups.length, 3);

  const hiddenAdmin = await handleAiTrafficQuery(
    new Request('https://monitor.example/api/ai-traffic?range=day&refresh=1', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, ai_traffic_visibility: 'hidden' }
  );
  assert.equal(hiddenAdmin.status, 200);
  const hiddenBody = await hiddenAdmin.json();
  assert.equal(hiddenBody.hidden, true);
  assert.deepEqual(hiddenBody.groups, []);
});

test('servers visibility gates /api/servers and /api/server while toggle_hidden updates single server', async () => {
  clearAllCaches();
  const serverId = '11111111-2222-4333-8444-555555555555';
  await db.prepare('DELETE FROM servers').run();
  await db.prepare('INSERT INTO servers (id, name, is_hidden, sort_order) VALUES (?, ?, ?, ?)')
    .bind(serverId, 'Tokyo-01', '0', 0)
    .run();

  const env = { DB: db, API_SECRET: 'secret' };
  const token = await generateToken(env, BASE_SYS);

  // admin_only hides servers from guest without 401 crash and blocks direct /api/server lookup
  const guestListRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers'),
    env,
    { ...BASE_SYS, servers_visibility: 'admin_only' }
  );
  assert.equal(guestListRes.status, 200);
  const guestList = await guestListRes.json();
  assert.deepEqual(guestList.servers, []);
  assert.equal(guestList.sysConfig.show_servers, false);

  const guestDetailRes = await handleServerAPI(
    new Request(`https://monitor.example/api/server?id=${serverId}`),
    env,
    { ...BASE_SYS, servers_visibility: 'admin_only' }
  );
  assert.equal(guestDetailRes.status, 404);

  // admin can see servers under admin_only
  const adminListRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, servers_visibility: 'admin_only' }
  );
  const adminList = await adminListRes.json();
  assert.equal(adminList.servers.length, 1);
  assert.equal(adminList.sysConfig.show_servers, true);

  // hidden hides servers even for admin on dashboard APIs
  const hiddenListRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, servers_visibility: 'hidden' }
  );
  const hiddenList = await hiddenListRes.json();
  assert.deepEqual(hiddenList.servers, []);
  assert.equal(hiddenList.sysConfig.show_servers, false);

  // toggle_hidden flips a single server's is_hidden flag
  const toggleRes = await handleAdminAPI(
    new Request('https://monitor.example/admin/api', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({ action: 'toggle_hidden', id: serverId, is_hidden: '1' })
    }),
    env,
    BASE_SYS,
    null,
    { waitUntil() {} }
  );
  assert.equal(toggleRes.status, 200);
  const toggleData = await toggleRes.json();
  assert.equal(toggleData.is_hidden, '1');

  const row = await db.prepare('SELECT is_hidden FROM servers WHERE id = ?').bind(serverId).first();
  assert.equal(row.is_hidden, '1');

  // hidden server is filtered on dashboard APIs regardless of login state
  const publicGuestRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers'),
    env,
    { ...BASE_SYS, servers_visibility: 'public' }
  );
  const publicGuest = await publicGuestRes.json();
  assert.deepEqual(publicGuest.servers, []);

  const publicAdminRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, servers_visibility: 'public' }
  );
  const publicAdmin = await publicAdminRes.json();
  assert.deepEqual(publicAdmin.servers, []);

  const hiddenDetailAdminRes = await handleServerAPI(
    new Request(`https://monitor.example/api/server?id=${serverId}`, {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, servers_visibility: 'public' }
  );
  assert.equal(hiddenDetailAdminRes.status, 404);

  // toggling back to 0 makes it visible again immediately
  const unhideRes = await handleAdminAPI(
    new Request('https://monitor.example/admin/api', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({ action: 'toggle_hidden', id: serverId, is_hidden: '0' })
    }),
    env,
    BASE_SYS,
    null,
    { waitUntil() {} }
  );
  assert.equal(unhideRes.status, 200);
  const restoredRes = await handleServersAPI(
    new Request('https://monitor.example/api/servers', {
      headers: { Authorization: `Bearer ${token}` }
    }),
    env,
    { ...BASE_SYS, servers_visibility: 'public' }
  );
  assert.equal((await restoredRes.json()).servers.length, 1);
});
