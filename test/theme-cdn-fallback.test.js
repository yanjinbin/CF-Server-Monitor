import test from 'node:test';
import assert from 'node:assert/strict';

import { serveFrontend } from '../src/handlers/frontend.js';
import { buildCspHeader } from '../src/utils/csp.js';

test('theme proxy falls back to jsDelivr when raw.githubusercontent.com returns 503', async (t) => {
  const originalFetch = globalThis.fetch;
  const requestedUrls = [];
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  globalThis.fetch = async (url) => {
    const target = String(url);
    requestedUrls.push(target);
    if (target.startsWith('https://raw.githubusercontent.com/')) {
      return new Response('Backend.max_conn reached', { status: 503 });
    }
    if (target.startsWith('https://cdn.jsdelivr.net/gh/')) {
      if (target.endsWith('/index.html')) {
        return new Response('<!doctype html><html><head></head><body>ok</body></html>', { status: 200 });
      }
      if (target.endsWith('/assets/app.js')) {
        return new Response('console.log("ok");', { status: 200 });
      }
    }
    return new Response('not found', { status: 404 });
  };

  const commit = 'a'.repeat(40);
  const settings = {
    theme_url: `https://github.com/owner/theme/tree/${commit}/dist`,
    site_title: 'Monitor'
  };

  const indexRes = await serveFrontend(
    new Request('https://monitor.example.com/'),
    {},
    settings
  );
  assert.equal(indexRes.status, 200);
  assert.match(await indexRes.text(), /ok/);

  const assetRes = await serveFrontend(
    new Request('https://monitor.example.com/assets/app.js'),
    {},
    settings
  );
  assert.equal(assetRes.status, 200);
  assert.equal(await assetRes.text(), 'console.log("ok");');
  assert.ok(
    requestedUrls.includes(`https://cdn.jsdelivr.net/gh/owner/theme@${commit}/dist/assets/app.js`),
    `expected jsDelivr fallback URL, got: ${requestedUrls.join(', ')}`
  );
});

test('CSP connect-src allows jsDelivr', () => {
  const csp = buildCspHeader();
  assert.match(csp, /connect-src [^;]*https:\/\/cdn\.jsdelivr\.net/);
});
