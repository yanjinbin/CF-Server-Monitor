import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearSubscriptionCache,
  handleSubscriptionsAPI,
  parseSubscriptionUserinfo
} from '../src/handlers/subscriptions.js';

test('parseSubscriptionUserinfo parses permanent traffic pack with empty expire', () => {
  const parsed = parseSubscriptionUserinfo(
    'upload=10120062987; download=45683333825; total=107374182400; expire='
  );
  assert.deepEqual(parsed, {
    upload: 10120062987,
    download: 45683333825,
    used: 55803396812,
    total: 107374182400,
    remaining: 51570785588,
    expire: null
  });
});

test('parseSubscriptionUserinfo parses expiring subscription and clamps remaining to 0', () => {
  const parsed = parseSubscriptionUserinfo(
    'upload=600; download=500; total=1000; expire=1800000000'
  );
  assert.deepEqual(parsed, {
    upload: 600,
    download: 500,
    used: 1100,
    total: 1000,
    remaining: 0,
    expire: 1800000000
  });
});

test('parseSubscriptionUserinfo returns null on missing or invalid total', () => {
  assert.equal(parseSubscriptionUserinfo(''), null);
  assert.equal(parseSubscriptionUserinfo('upload=10; download=20; total=0; expire='), null);
  assert.equal(parseSubscriptionUserinfo('invalid-header'), null);
});

test('handleSubscriptionsAPI blocks unauthenticated requests when site is private', async () => {
  clearSubscriptionCache();
  const req = new Request('https://monitor.example/api/subscriptions');
  const res = await handleSubscriptionsAPI(
    req,
    { SAKURACAT_SUB_URL: 'https://secret.example/sub?token=abc123' },
    { is_public: 'false' }
  );
  assert.equal(res.status, 401);
});

test('handleSubscriptionsAPI fetches, caches, and strips secret URL from response', async () => {
  clearSubscriptionCache();
  let fetchCount = 0;
  const mockFetch = async (url, init) => {
    fetchCount += 1;
    assert.equal(init.method, 'HEAD');
    assert.match(init.headers['User-Agent'], /clash/i);
    assert.equal(url, 'https://secret.example/sub?token=supersecret');
    return new Response(null, {
      status: 200,
      headers: {
        'subscription-userinfo': 'upload=100; download=200; total=1000; expire='
      }
    });
  };

  const req = new Request('https://monitor.example/api/subscriptions');
  const env = { SAKURACAT_SUB_URL: 'https://secret.example/sub?token=supersecret' };
  const sys = { is_public: 'true' };

  const res1 = await handleSubscriptionsAPI(req, env, sys, {
    fetchImpl: mockFetch,
    nowMs: 1_700_000_000_000
  });
  assert.equal(res1.status, 200);
  const bodyText1 = await res1.text();
  assert.doesNotMatch(bodyText1, /supersecret/);
  assert.doesNotMatch(bodyText1, /secret\.example/);

  const body1 = JSON.parse(bodyText1);
  assert.equal(body1.items.length, 1);
  assert.equal(body1.items[0].id, 'sakuracat');
  assert.equal(body1.items[0].name, 'SakuraCat');
  assert.equal(body1.items[0].type, 'traffic_pack');
  assert.equal(body1.items[0].remaining, 700);
  assert.equal(body1.items[0].cached, false);
  assert.equal(fetchCount, 1);

  const res2 = await handleSubscriptionsAPI(req, env, sys, {
    fetchImpl: mockFetch,
    nowMs: 1_700_000_060_000
  });
  const body2 = await res2.json();
  assert.equal(body2.items[0].cached, true);
  assert.equal(fetchCount, 1);
});

test('handleSubscriptionsAPI falls back cleanly without leaking URL on upstream error', async () => {
  clearSubscriptionCache();
  const mockFetch = async () => {
    throw new Error('network failed for https://secret.example/sub?token=leakme');
  };

  const req = new Request('https://monitor.example/api/subscriptions');
  const res = await handleSubscriptionsAPI(
    req,
    { SAKURACAT_SUB_URL: 'https://secret.example/sub?token=leakme' },
    { is_public: 'true' },
    { fetchImpl: mockFetch, nowMs: 1_700_000_000_000 }
  );

  assert.equal(res.status, 200);
  const text = await res.text();
  assert.doesNotMatch(text, /leakme/);
  const data = JSON.parse(text);
  assert.equal(data.items[0].ok, false);
  assert.equal(data.items[0].error, 'fetch_failed');
});
