import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  createMirageGuardApp,
  MemoryStateStore,
} from '../packages/core/dist/index.js';

test('multi-domain passthroughOrigin forwards multiple domains to their own origins without UPSTREAM_URL', async () => {
  const seenOrigins = [];
  const mockOriginFetch = async (req) => {
    const url = new URL(req.url);
    seenOrigins.push(`${url.hostname}${url.pathname}`);

    if (url.hostname === 'site1.example' && url.pathname === '/pricing') {
      return new Response('<html><head></head><body>Site 1 Pricing</body></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      });
    }
    if (url.hostname === 'site2.example' && url.pathname === '/status') {
      return new Response(JSON.stringify({ site: 2, ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    // Site 1 legitimately serves /v1/models; Site 2 returns 404 for /v1/models
    if (url.hostname === 'site1.example' && url.pathname === '/v1/models') {
      return new Response(JSON.stringify({ realSite1Models: ['model-a'] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ error: 'not_found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const store = new MemoryStateStore();
  const { app, config } = createMirageGuardApp(
    {
      passthroughOrigin: true,
      originFetch: mockOriginFetch,
      adminToken: 'multi-domain-admin-secret-2026',
      tarpit: { enabled: false },
    },
    store,
  );

  // Breadcrumbs must default to false in passthroughOrigin mode (no HTML mutation)
  assert.equal(config.injectBreadcrumbs, false);

  // Legitimate requests to 2 distinct domains reach their respective origins untouched
  const r1 = await app.fetch(
    new Request('https://site1.example/pricing', {
      headers: { 'X-Forwarded-For': '198.51.100.10' },
    }),
  );
  assert.equal(r1.status, 200);
  const html1 = await r1.text();
  assert.ok(html1.includes('Site 1 Pricing'));
  assert.equal(html1.includes('/api/internal/openapi.json'), false);

  const r2 = await app.fetch(
    new Request('https://site2.example/status', {
      headers: { 'X-Forwarded-For': '198.51.100.11' },
    }),
  );
  assert.equal(r2.status, 200);
  assert.deepEqual(await r2.json(), { site: 2, ok: true });

  // Ambiguous lure /v1/models: Site 1 serves real 200; Site 2 returns 404 -> trapped by MirageGuard!
  const m1 = await app.fetch(
    new Request('https://site1.example/v1/models', {
      headers: { 'X-Forwarded-For': '198.51.100.12' },
    }),
  );
  assert.equal(m1.status, 200);
  assert.deepEqual(await m1.json(), { realSite1Models: ['model-a'] });

  const m2 = await app.fetch(
    new Request('https://site2.example/v1/models', {
      headers: { 'X-Forwarded-For': '198.51.100.13' },
    }),
  );
  assert.equal(m2.status, 200);
  const m2Json = await m2.json();
  assert.equal(m2Json.object, 'list');

  // Cross-domain honeytoken correlation: steal token on site1.example, replay on site2.example
  const envRes = await app.fetch(
    new Request('https://site1.example/.env.bak', {
      headers: { 'X-Forwarded-For': '203.0.113.50' },
    }),
  );
  const envText = await envRes.text();
  const apiKey = envText
    .match(new RegExp(`${config.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
    ?.trim();
  assert.ok(apiKey);

  await new Promise((r) => setTimeout(r, 100));

  const pivotRes = await app.fetch(
    new Request('https://site2.example/api/internal/openapi.json', {
      headers: { 'X-Forwarded-For': '203.0.113.99', 'X-Api-Key': apiKey },
    }),
  );
  assert.equal(pivotRes.status, 200);

  const sess = await store.getSessionByIp('203.0.113.50');
  assert.ok(sess);
  assert.equal(sess.classification, 'CONFIRMED_AI_AGENT');
  assert.ok(sess.relatedIps.includes('203.0.113.99'));

  // Overview mode reports cloudflare-passthrough
  const ovRes = await app.fetch(
    new Request('https://site1.example/__mirage/api/overview', {
      headers: { Authorization: 'Bearer multi-domain-admin-secret-2026' },
    }),
  );
  const ov = await ovRes.json();
  assert.equal(ov.config.mode, 'passthrough-origin');
});

test('Cloudflare Worker 1-click package builds @mirageguard/core before deploy and supports PASSTHROUGH_ORIGIN=auto', () => {
  const rootPkg = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8'),
  );
  assert.ok(
    typeof rootPkg.scripts?.deploy === 'string' &&
      rootPkg.scripts.deploy.includes('@mirageguard/core') &&
      rootPkg.scripts.deploy.includes('wrangler deploy'),
    'Root package.json deploy script must compile @mirageguard/core before running wrangler deploy',
  );

  const rootWrangler = fs.readFileSync(
    path.resolve(process.cwd(), 'wrangler.toml'),
    'utf8',
  );
  assert.ok(rootWrangler.includes('main = "apps/cloudflare-worker/src/index.ts"'));
  assert.equal(
    /^\s*\[vars\]/m.test(rootWrangler),
    false,
    'Root wrangler.toml must not define [vars] so Cloudflare 1-click wizard shows zero clutter fields',
  );

  const pkg = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'apps/cloudflare-worker/package.json'), 'utf8'),
  );
  assert.ok(
    typeof pkg.scripts?.deploy === 'string' && pkg.scripts.deploy.includes('build:core'),
    'Cloudflare Worker deploy script must compile @mirageguard/core before running wrangler deploy',
  );

  const workerSrc = fs.readFileSync(
    path.resolve(process.cwd(), 'apps/cloudflare-worker/src/index.ts'),
    'utf8',
  );
  assert.ok(workerSrc.includes('PASSTHROUGH_ORIGIN'));
  assert.ok(workerSrc.includes('.workers.dev'));
  assert.ok(
    workerSrc.includes('https://sh0ckfr.github.io/MirageGuard/feed.json'),
    'Worker must default FEED_URL in code when wrangler.toml has no [vars]',
  );

  const readme = fs.readFileSync(path.resolve(process.cwd(), 'README.md'), 'utf8');
  assert.ok(
    readme.includes('https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard)'),
    'Deploy to Cloudflare button must target the monorepo root so @mirageguard/core workspace resolves',
  );
});
