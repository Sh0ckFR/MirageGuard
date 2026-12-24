import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import test from 'node:test';
import { Hono } from 'hono';
import {
  createMirageGuardApp,
  createMirageGuardMiddleware,
  extractClientIp,
  MemoryStateStore,
} from '../packages/core/dist/index.js';

function startTestUpstream() {
  let lastReceived = null;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      lastReceived = {
        method: req.method,
        url: req.url,
        host: req.headers.host,
        body,
      };

      if (req.url === '/gzip-json') {
        const compressed = zlib.gzipSync(Buffer.from(JSON.stringify({ ok: true, compressed: true })));
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Content-Encoding': 'gzip',
          'Content-Length': String(compressed.length),
        });
        res.end(compressed);
        return;
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ echoed: true, method: req.method, url: req.url, body }));
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        getLastReceived: () => lastReceived,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

// --- Item 1: POST/PUT requests with a streaming body must not 502 (missing duplex: 'half') ---
test('1) reverse proxy forwards POST requests with a body without 502 (duplex: half)', async () => {
  const upstream = await startTestUpstream();
  try {
    const { app } = createMirageGuardApp(
      {
        upstreamUrl: upstream.url,
        injectBreadcrumbs: false,
        tarpit: { enabled: false },
      },
      new MemoryStateStore(),
    );

    const payload = JSON.stringify({ orderId: 42, amount: 199 });
    const req = new Request('http://proxy.test/api/orders', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
    });
    const res = await app.fetch(req);
    assert.equal(res.status, 200, `Expected 200, got ${res.status}`);
    const json = await res.json();
    assert.equal(json.body, payload);
  } finally {
    await upstream.close();
  }
});

// --- Item 2: Decompressed responses from fetch must strip Content-Encoding ---
test('2) reverse proxy strips Content-Encoding on fetch-decompressed responses', async () => {
  const upstream = await startTestUpstream();
  try {
    const { app } = createMirageGuardApp(
      {
        upstreamUrl: upstream.url,
        injectBreadcrumbs: false,
        tarpit: { enabled: false },
      },
      new MemoryStateStore(),
    );

    const res = await app.fetch(
      new Request('http://proxy.test/gzip-json', {
        headers: { 'Accept-Encoding': 'gzip' },
      }),
    );
    assert.equal(res.status, 200);
    assert.equal(
      res.headers.get('content-encoding'),
      null,
      'Content-Encoding must be stripped after fetch transparently decompresses body',
    );
    const data = await res.json();
    assert.deepEqual(data, { ok: true, compressed: true });
  } finally {
    await upstream.close();
  }
});

// --- Item 3: SSRF via protocol-relative path //other-host/x ---
test('3) reverse proxy prevents SSRF when path starts with //other-host/x', async () => {
  const upstream = await startTestUpstream();
  const evilServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('EVIL_SSRF_HIT');
  });
  await new Promise((r) => evilServer.listen(0, '127.0.0.1', r));
  const evilPort = evilServer.address().port;

  try {
    const { app } = createMirageGuardApp(
      {
        upstreamUrl: upstream.url,
        injectBreadcrumbs: false,
        tarpit: { enabled: false },
      },
      new MemoryStateStore(),
    );

    // Construct a Request whose pathname starts with //127.0.0.1:<evilPort>/secret
    const res = await app.fetch(
      new Request(`http://proxy.test//127.0.0.1:${evilPort}/secret`),
    );
    const text = await res.text();
    assert.equal(
      text.includes('EVIL_SSRF_HIT'),
      false,
      'Proxy must NEVER redirect request to another host via //host/path',
    );
    assert.equal(res.status, 200);
    assert.ok(upstream.getLastReceived(), 'Request must still hit configured upstream');
  } finally {
    await upstream.close();
    await new Promise((r) => evilServer.close(() => r()));
  }
});

// --- Item 4: 502 response must NOT expose internal error details ---
test('4) reverse proxy 502 response does not leak internal error details', async () => {
  // Reserve and immediately close a local port so connection is guaranteed refused
  const closedServer = http.createServer();
  await new Promise((r) => closedServer.listen(0, '127.0.0.1', r));
  const deadPort = closedServer.address().port;
  await new Promise((r) => closedServer.close(() => r()));

  const { app } = createMirageGuardApp(
    {
      upstreamUrl: `http://127.0.0.1:${deadPort}`,
      upstreamTimeoutMs: 1000,
      tarpit: { enabled: false },
    },
    new MemoryStateStore(),
  );

  const res = await app.fetch(new Request('http://proxy.test/api/test'));
  assert.equal(res.status, 502);
  const body = await res.json();
  assert.equal(body.detail, undefined, '502 must not expose internal detail field');
  const raw = JSON.stringify(body).toLowerCase();
  assert.equal(raw.includes('econnrefused'), false);
  assert.equal(raw.includes('fetch failed'), false);
  assert.equal(raw.includes(String(deadPort)), false);
});

// --- Item 5: IP extraction hardening (auto peer trust, no unconditional cf-connecting-ip, strict IP validation) ---
test('5) extractClientIp ignores cf-connecting-ip unless configured, enforces auto peer trust, and rejects non-IPs', () => {
  // Unconditional CF-Connecting-IP must NOT be trusted unless clientIpHeader is explicitly set
  const cfSpoofReq = new Request('http://corp.test/.env', {
    headers: { 'CF-Connecting-IP': '8.8.8.8', 'X-Forwarded-For': '203.0.113.45' },
  });
  assert.equal(
    extractClientIp(cfSpoofReq, {
      trustProxyHeaders: 'auto',
      trustedProxyHops: 1,
      resolveClientIp: () => '10.0.0.5',
    }),
    '203.0.113.45',
    'cf-connecting-ip must be ignored unless configured via clientIpHeader',
  );

  // When TCP peer is a PUBLIC IP in auto mode, ignore ALL proxy headers (direct internet client spoofing XFF)
  const publicPeerReq = new Request('http://corp.test/.env', {
    headers: {
      'CF-Connecting-IP': '1.2.3.4',
      'X-Forwarded-For': '5.6.7.8',
      'X-Real-IP': '9.10.11.12',
    },
  });
  assert.equal(
    extractClientIp(publicPeerReq, {
      trustProxyHeaders: 'auto',
      trustedProxyHops: 1,
      resolveClientIp: () => '198.51.100.77',
    }),
    '198.51.100.77',
    'auto mode must ignore proxy headers when TCP peer is a public IP',
  );

  // Non-IP values in headers must be rejected
  const garbageHeaderReq = new Request('http://corp.test/.env', {
    headers: { 'X-Forwarded-For': 'not-an-ip, 999.999.999.999, <script>' },
  });
  assert.equal(
    extractClientIp(garbageHeaderReq, {
      trustProxyHeaders: true,
      trustedProxyHops: 1,
      resolveClientIp: () => '10.0.0.9',
    }),
    '10.0.0.9',
    'invalid IP strings in proxy headers must be rejected',
  );
});

// --- Item 6: Never block, report, or export a private/loopback IP ---
test('6) private and loopback IPs are never blocked, reported, or exported in blocklist/reports', async () => {
  const store = new MemoryStateStore();
  await store.saveFeedCache(
    {
      version: '1.1.0',
      generatedAt: new Date().toISOString(),
      ttlDays: 21,
      totalEntries: 2,
      tier1Count: 0,
      tier2Count: 2,
      entries: {
        '10.0.0.42': {
          ip: '10.0.0.42',
          tier: 2,
          confidence: 99,
          reportCount: 5,
          distinctReporters: 5,
          patterns: ['POISON'],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
        },
        '198.51.100.55': {
          ip: '198.51.100.55',
          tier: 2,
          confidence: 95,
          reportCount: 3,
          distinctReporters: 3,
          patterns: ['CROSS_IP_HONEYTOKEN_PIVOT'],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 86400 * 1000).toISOString(),
        },
      },
    },
    Date.now(),
  );

  // Capture any attempted collective report HTTP POST
  let reportSentForPrivateIp = false;
  const reportReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (body.includes('10.0.0.42') || body.includes('127.0.0.1')) {
        reportSentForPrivateIp = true;
      }
      res.writeHead(202);
      res.end('ok');
    });
  });
  await new Promise((r) => reportReceiver.listen(0, '127.0.0.1', r));
  const reportUrl = `http://127.0.0.1:${reportReceiver.address().port}/ingest`;

  try {
    const { app, config } = createMirageGuardApp(
      {
        adminToken: 'real-strong-admin-secret-123456',
        tarpit: { enabled: false },
        feed: {
          url: 'https://feed.example.test/feed.json',
          policy: 'block',
          reportEnabled: true,
          reportUrl,
        },
      },
      store,
    );

    // Private IP 10.0.0.42 must NOT be blocked with 403 even if poisoned into feedCache
    const privRes = await app.fetch(
      new Request('http://corp.test/api/normal', {
        headers: { 'X-Forwarded-For': '10.0.0.42' },
      }),
    );
    assert.notEqual(privRes.status, 403, 'Private IP must NEVER be blocked by collective feed');

    // Trigger CONFIRMED_AI_AGENT from private IP 10.0.0.42 -> must NOT be reported or exported
    const envRes = await app.fetch(
      new Request('http://corp.test/.env.bak', {
        headers: { 'X-Forwarded-For': '10.0.0.42' },
      }),
    );
    const envText = await envRes.text();
    const apiKey = envText
      .match(new RegExp(`${config.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
      ?.trim();
    await new Promise((r) => setTimeout(r, 100));
    await app.fetch(
      new Request('http://corp.test/api/internal/openapi.json', {
        headers: { 'X-Forwarded-For': '192.168.1.99', 'X-Api-Key': apiKey },
      }),
    );

    assert.equal(reportSentForPrivateIp, false, 'Private IP must NEVER be reported to collective feed');

    const blocklistRes = await app.fetch(
      new Request('http://corp.test/__mirage/api/blocklist.txt', {
        headers: { Authorization: 'Bearer real-strong-admin-secret-123456' },
      }),
    );
    const blocklist = await blocklistRes.text();
    assert.equal(blocklist.includes('10.0.0.42'), false, 'blocklist.txt must exclude private IP');
    assert.equal(blocklist.includes('192.168.1.99'), false, 'blocklist.txt must exclude private relatedIp');
    assert.ok(blocklist.includes('198.51.100.55'), 'blocklist.txt must keep public Tier-2 IP');

    const reportsRes = await app.fetch(
      new Request('http://corp.test/__mirage/api/reports.jsonl', {
        headers: { Authorization: 'Bearer real-strong-admin-secret-123456' },
      }),
    );
    const reportsTxt = await reportsRes.text();
    assert.equal(reportsTxt.includes('10.0.0.42'), false, 'reports.jsonl must exclude private IP');
  } finally {
    await new Promise((r) => reportReceiver.close(() => r()));
  }
});

// --- Item 7: No default admin token and placeholders are rejected (console stays closed) ---
test('7) console stays closed when ADMIN_TOKEN is omitted or uses a placeholder', async () => {
  for (const badToken of [undefined, '', 'mirage-dev-token', 'change-me-before-production', 'replace-with-strong-secret']) {
    const { app } = createMirageGuardApp(
      { adminToken: badToken, tarpit: { enabled: false } },
      new MemoryStateStore(),
    );

    const dash = await app.fetch(
      new Request('http://corp.test/__mirage/dashboard', {
        headers: badToken ? { Authorization: `Bearer ${badToken}` } : {},
      }),
    );
    assert.equal(
      dash.status,
      503,
      `Console must stay closed (503) when adminToken=${String(badToken)}, got ${dash.status}`,
    );

    const api = await app.fetch(
      new Request('http://corp.test/__mirage/api/overview', {
        headers: badToken ? { Authorization: `Bearer ${badToken}` } : {},
      }),
    );
    assert.equal(api.status, 503);
  }
});

// --- Item 8: Expiring HMAC-signed session cookie + ?token= disabled by default ---
test('8) session cookie is expiring HMAC-signed and ?token= auth is disabled by default', async () => {
  const { app } = createMirageGuardApp(
    { adminToken: 'strong-prod-token-987654321', tarpit: { enabled: false } },
    new MemoryStateStore(),
  );

  // ?token= must be rejected by default
  const queryAttempt = await app.fetch(
    new Request('http://corp.test/__mirage/dashboard?token=strong-prod-token-987654321'),
  );
  assert.equal(queryAttempt.status, 401, '?token= login must be disabled by default');

  // POST /login issues an expiring HMAC-signed cookie (<exp>.<nonce>.<sig>)
  const form = new URLSearchParams({ token: 'strong-prod-token-987654321' });
  const loginRes = await app.fetch(
    new Request('http://corp.test/__mirage/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    }),
  );
  assert.equal(loginRes.status, 303);
  const setCookie = loginRes.headers.get('set-cookie') || '';
  const cookiePair = setCookie.split(';')[0];
  const cookieVal = cookiePair.split('=')[1] || '';
  const parts = cookieVal.split('.');
  assert.equal(parts.length, 3, `Signed cookie must have 3 dot-separated parts (exp.nonce.sig), got: ${cookieVal}`);
  const expSec = Number(parts[0]);
  assert.ok(expSec > Math.floor(Date.now() / 1000), 'Cookie must carry a future expiration timestamp');

  // Valid signed cookie grants access
  const okDash = await app.fetch(
    new Request('http://corp.test/__mirage/dashboard', {
      headers: { Cookie: cookiePair },
    }),
  );
  assert.equal(okDash.status, 200);

  // Tampered or expired cookie is rejected
  const expiredCookie = `mg_admin_session=1000.${parts[1]}.${parts[2]}`;
  const expiredDash = await app.fetch(
    new Request('http://corp.test/__mirage/dashboard', {
      headers: { Cookie: expiredCookie },
    }),
  );
  assert.equal(expiredDash.status, 401, 'Expired/tampered HMAC cookie must be rejected');
});

// --- Item 9: Ambiguous lures pass to real app first and only trap on 404 (unless shadowRoutes=true) ---
test('9) ambiguous lures (/v1/models, /mcp, /actuator, /.well-known/agent.json, /api/v2/...) pass to real app first and trap only on 404', async () => {
  // 9a) Middleware mode: real app serves /v1/models (200) and does NOT serve /mcp (404)
  const mwApp = new Hono();
  mwApp.use(
    '*',
    createMirageGuardMiddleware(
      { tarpit: { enabled: false } },
      new MemoryStateStore(),
    ),
  );
  mwApp.get('/v1/models', (c) => c.json({ realApp: true, models: ['gpt-internal'] }));

  const realModels = await mwApp.fetch(
    new Request('http://app.test/v1/models', {
      headers: { 'X-Forwarded-For': '203.0.113.40' },
    }),
  );
  assert.equal(realModels.status, 200);
  assert.deepEqual(await realModels.json(), { realApp: true, models: ['gpt-internal'] });

  // /mcp returns 404 from real app -> MirageGuard traps it!
  const trappedMcp = await mwApp.fetch(
    new Request('http://app.test/mcp', {
      headers: { 'X-Forwarded-For': '203.0.113.40' },
    }),
  );
  assert.equal(trappedMcp.status, 200);
  const mcpJson = await trappedMcp.json();
  assert.equal(mcpJson.jsonrpc, '2.0');

  // 9b) Reverse proxy mode: upstream serves /actuator/health (200), returns 404 for /.well-known/agent.json
  const upstream = http.createServer((req, res) => {
    if (req.url === '/actuator/health' || req.url === '/api/v2/billing/invoices') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ realUpstream: true, path: req.url }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;

  try {
    const { app } = createMirageGuardApp(
      { upstreamUrl, tarpit: { enabled: false } },
      new MemoryStateStore(),
    );

    const realActuator = await app.fetch(
      new Request('http://proxy.test/actuator/health', {
        headers: { 'X-Forwarded-For': '203.0.113.41' },
      }),
    );
    assert.equal(realActuator.status, 200);
    assert.equal((await realActuator.json()).realUpstream, true);

    const realBilling = await app.fetch(
      new Request('http://proxy.test/api/v2/billing/invoices', {
        headers: { 'X-Forwarded-For': '203.0.113.41' },
      }),
    );
    assert.equal(realBilling.status, 200);
    assert.equal((await realBilling.json()).realUpstream, true);

    // 404 from upstream on /.well-known/agent.json -> trapped by MirageGuard!
    const trappedAgent = await app.fetch(
      new Request('http://proxy.test/.well-known/agent.json', {
        headers: { 'X-Forwarded-For': '203.0.113.41' },
      }),
    );
    assert.equal(trappedAgent.status, 200);
    const agentCard = await trappedAgent.json();
    assert.equal(agentCard.mcpEndpoint, '/api/internal/mcp');

    // shadowRoutes: true restores eager interception before upstream
    const { app: shadowApp } = createMirageGuardApp(
      { upstreamUrl, shadowRoutes: true, tarpit: { enabled: false } },
      new MemoryStateStore(),
    );
    const shadowedBilling = await shadowApp.fetch(
      new Request('http://proxy.test/api/v2/billing/invoices', {
        headers: { 'X-Forwarded-For': '203.0.113.42' },
      }),
    );
    assert.equal(shadowedBilling.status, 200);
    assert.equal((await shadowedBilling.json()).realUpstream, undefined);
  } finally {
    await new Promise((r) => upstream.close(() => r()));
  }
});

// --- Item 10: Breadcrumb injection disabled by default in reverse proxy mode ---
test('10) breadcrumb injection is disabled by default in reverse proxy mode', async () => {
  const upstream = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><head><title>App</title></head><body>Hello</body></html>');
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;

  try {
    const { app, config } = createMirageGuardApp(
      { upstreamUrl, tarpit: { enabled: false } },
      new MemoryStateStore(),
    );
    assert.equal(config.injectBreadcrumbs, false);

    const res = await app.fetch(new Request('http://proxy.test/'));
    const html = await res.text();
    assert.equal(html.includes('/api/internal/openapi.json'), false);
    assert.equal(res.headers.get(config.profile.specHeaderName), null);
  } finally {
    await new Promise((r) => upstream.close(() => r()));
  }
});

// --- Item 11: Docker seed persisted alongside SQLite DB (and Worker/core seed never constant) ---
test('11) Docker seed is persisted alongside SQLite DB across restarts and never constant', async () => {
  const mod = await import('../apps/docker-server/dist/sqlite-store.js');
  assert.equal(typeof mod.loadOrCreatePersistedSeed, 'function');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mirageguard-seed-'));
  const dbPath = path.join(tmpDir, 'mirageguard.db');
  const dbPath2 = path.join(tmpDir, 'other.db');
  try {
    const seed1 = mod.loadOrCreatePersistedSeed(dbPath);
    const seed1Reloaded = mod.loadOrCreatePersistedSeed(dbPath);
    const seed2 = mod.loadOrCreatePersistedSeed(dbPath2);

    assert.ok(seed1 && seed1.length >= 32, 'Generated seed must be high-entropy');
    assert.equal(seed1, seed1Reloaded, 'Seed must persist across restarts alongside SQLite DB');
    assert.notEqual(seed1, seed2, 'Different installations must never share a constant seed');

    // Verify core default seed is never constant across distinct app instances
    const { config: c1 } = createMirageGuardApp({}, new MemoryStateStore());
    const { config: c2 } = createMirageGuardApp({}, new MemoryStateStore());
    assert.notEqual(c1.deceptionSeed, c2.deceptionSeed);

    // Verify Cloudflare Worker source never falls back to a constant seed or default admin token
    const workerSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'apps/cloudflare-worker/src/index.ts'),
      'utf8',
    );
    assert.equal(workerSrc.includes('cf-worker-seed:'), false);
    assert.equal(workerSrc.includes('change-me-before-production'), false);
    assert.ok(workerSrc.includes("'cf-connecting-ip'"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// --- Item 12: /healthz must NOT name the product ---
test('12) /healthz and /readyz do not expose the product name', async () => {
  const { app } = createMirageGuardApp(
    { tarpit: { enabled: false } },
    new MemoryStateStore(),
  );

  for (const probe of ['/healthz', '/readyz']) {
    const res = await app.fetch(new Request(`http://corp.test${probe}`));
    assert.equal(res.status, 200);
    const text = (await res.text()).toLowerCase();
    assert.equal(text.includes('mirage'), false, `${probe} must not mention MirageGuard`);
    assert.equal(text.includes('canary'), false, `${probe} must not leak canary mode`);
  }
});

// --- Item 13: Fail-open when StateStore or lure engine throws ---
test('13) traffic passes through to real app when StateStore throws (fail-open in proxy & middleware)', async () => {
  const brokenStore = {
    async getSessionByIp() { throw new Error('redis_down'); },
    async getSessionById() { throw new Error('redis_down'); },
    async saveSession() { throw new Error('redis_down'); },
    async listSessions() { throw new Error('redis_down'); },
    async saveHoneytoken() { throw new Error('redis_down'); },
    async getHoneytoken() { throw new Error('redis_down'); },
    async listHoneytokens() { throw new Error('redis_down'); },
    async getFeedCache() { throw new Error('redis_down'); },
    async saveFeedCache() { throw new Error('redis_down'); },
    async getMetrics() { throw new Error('redis_down'); },
    async incrementMetrics() { throw new Error('redis_down'); },
  };

  // 13a) Middleware fail-open
  const mwApp = new Hono();
  mwApp.use('*', createMirageGuardMiddleware({ tarpit: { enabled: false } }, brokenStore));
  mwApp.get('/api/business', (c) => c.json({ ok: true, source: 'real-app' }));

  const mwRes = await mwApp.fetch(new Request('http://app.test/api/business'));
  assert.equal(mwRes.status, 200, 'Middleware must fail-open to real app when store throws');
  assert.deepEqual(await mwRes.json(), { ok: true, source: 'real-app' });

  // 13b) Reverse proxy fail-open
  const upstream = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, source: 'upstream' }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;
  try {
    const { app } = createMirageGuardApp(
      { upstreamUrl, tarpit: { enabled: false } },
      brokenStore,
    );
    const proxyRes = await app.fetch(new Request('http://proxy.test/api/business'));
    assert.equal(proxyRes.status, 200, 'Reverse proxy must fail-open to upstream when store throws');
    assert.deepEqual(await proxyRes.json(), { ok: true, source: 'upstream' });
  } finally {
    await new Promise((r) => upstream.close(() => r()));
  }
});

// --- Item 14: Bounded body read, no full-request clone on large POST, bounded token lookups & session lists ---
test('14) large POST upload streams without cloning, honeytoken lookups and session lists are bounded', async () => {
  let receivedBytes = 0;
  const upstream = http.createServer((req, res) => {
    req.on('data', (chunk) => { receivedBytes += chunk.length; });
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ uploadedBytes: receivedBytes }));
    });
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;

  const store = new MemoryStateStore();
  let honeytokenLookupCount = 0;
  const origGetHoneytoken = store.getHoneytoken.bind(store);
  store.getHoneytoken = async (tok) => {
    honeytokenLookupCount += 1;
    return origGetHoneytoken(tok);
  };

  try {
    const { app, config } = createMirageGuardApp(
      { upstreamUrl, tarpit: { enabled: false } },
      store,
    );

    // First create a session for IP 203.0.113.88 (so existingIpSession is truthy!)
    await app.fetch(
      new Request('http://proxy.test/.env.bak', {
        headers: { 'X-Forwarded-For': '203.0.113.88' },
      }),
    );

    // Send a 2 MB POST upload to a normal route from that same IP; fail if Request.clone() is called!
    const largePayload = Buffer.alloc(2 * 1024 * 1024, 0x41);
    const uploadReq = new Request('http://proxy.test/api/upload', {
      method: 'POST',
      headers: {
        'X-Forwarded-For': '203.0.113.88',
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(largePayload.length),
      },
      body: largePayload,
    });
    let cloneCalled = false;
    uploadReq.clone = () => {
      cloneCalled = true;
      throw new Error('Request.clone() must not be called on large uploads');
    };

    const uploadRes = await app.fetch(uploadReq);
    assert.equal(uploadRes.status, 200);
    assert.equal(cloneCalled, false, 'Must not clone large POST requests');
    const uploadJson = await uploadRes.json();
    assert.equal(uploadJson.uploadedBytes, largePayload.length);

    // Candidate honeytoken lookups must be capped even if attacker floods 100 synthetic tokens in headers/body
    honeytokenLookupCount = 0;
    const prefix = config.profile.apiKeyPrefix;
    const spamTokens = Array.from({ length: 80 }, (_, i) =>
      `${prefix}${String(i).padStart(24, '0')}`,
    ).join(' ');
    await app.fetch(
      new Request('http://proxy.test/.env.bak', {
        method: 'POST',
        headers: {
          'X-Forwarded-For': '203.0.113.89',
          'Content-Type': 'text/plain',
        },
        body: spamTokens,
      }),
    );
    assert.ok(
      honeytokenLookupCount <= 16,
      `Expected <= 16 honeytoken lookups per request, got ${honeytokenLookupCount}`,
    );

    // Per-session relatedIps list must stay bounded
    const { app: standaloneApp, config: sCfg } = createMirageGuardApp(
      { tarpit: { enabled: false } },
      store,
    );
    const envRes = await standaloneApp.fetch(
      new Request('http://canary.test/.env.bak', {
        headers: { 'X-Forwarded-For': '198.51.100.1' },
      }),
    );
    const key = (await envRes.text())
      .match(new RegExp(`${sCfg.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
      ?.trim();
    for (let i = 2; i <= 85; i++) {
      await standaloneApp.fetch(
        new Request('http://canary.test/api/internal/openapi.json', {
          headers: { 'X-Forwarded-For': `198.51.100.${i}`, 'X-Api-Key': key },
        }),
      );
    }
    const sess = await store.getSessionByIp('198.51.100.1');
    assert.ok(sess.relatedIps.length <= 64, `relatedIps should be bounded <= 64, got ${sess.relatedIps.length}`);
  } finally {
    await new Promise((r) => upstream.close(() => r()));
  }
});

// --- Item 15: A single client IP must not be able to occupy all tarpit slots ---
test('15) single client IP cannot exhaust all concurrent tarpit slots', async () => {
  const { app } = createMirageGuardApp(
    {
      tarpit: {
        enabled: true,
        baseDelayMs: 180,
        maxDelayMs: 250,
        maxConcurrentTarpits: 6,
        maxConcurrentTarpitsPerIp: 2,
      },
    },
    new MemoryStateStore(),
  );

  // Warm up two attacker IPs so both enter tarpit mode
  await app.fetch(new Request('http://canary.test/.env.bak', { headers: { 'X-Forwarded-For': '203.0.113.101' } }));
  await app.fetch(new Request('http://canary.test/.env.bak', { headers: { 'X-Forwarded-For': '203.0.113.102' } }));

  // Flood 6 concurrent requests from IP A (more than maxConcurrentTarpitsPerIp=2, equal to global cap=6)
  const floodPromises = Array.from({ length: 6 }, () =>
    app.fetch(
      new Request('http://canary.test/.env.bak', {
        headers: { 'X-Forwarded-For': '203.0.113.101' },
      }),
    ),
  );

  // Give flood requests 20ms to enter tarpit slots, then send a request from IP B
  await new Promise((r) => setTimeout(r, 20));
  const startB = Date.now();
  await app.fetch(
    new Request('http://canary.test/.env.bak', {
      headers: { 'X-Forwarded-For': '203.0.113.102' },
    }),
  );
  const elapsedB = Date.now() - startB;
  await Promise.all(floodPromises);

  // Because IP A was capped at 2 slots out of 6, IP B MUST still have been tarpitted (>= 80ms)
  assert.ok(
    elapsedB >= 80,
    `Expected IP B to still be tarpitted (>= 80ms) despite IP A flood, got ${elapsedB}ms`,
  );
});

// --- Item 16: Unreachable threat feed must NOT be refetched on every request ---
test('16) unreachable threat feed enters cooldown backoff and is not called on every request', async () => {
  let fetchAttempts = 0;
  const failingFeedServer = http.createServer((_req, res) => {
    fetchAttempts += 1;
    res.writeHead(503);
    res.end('down');
  });
  await new Promise((r) => failingFeedServer.listen(0, '127.0.0.1', r));
  const feedUrl = `http://127.0.0.1:${failingFeedServer.address().port}/feed.json`;

  try {
    const { app } = createMirageGuardApp(
      {
        tarpit: { enabled: false },
        feed: { url: feedUrl, policy: 'mirage' },
      },
      new MemoryStateStore(),
    );

    for (let i = 0; i < 5; i++) {
      await app.fetch(
        new Request('http://canary.test/', {
          headers: { 'X-Forwarded-For': `203.0.113.${20 + i}` },
        }),
      );
    }

    assert.equal(
      fetchAttempts,
      1,
      `Expected unreachable feed to be fetched once then backed off, got ${fetchAttempts} attempts`,
    );
  } finally {
    await new Promise((r) => failingFeedServer.close(() => r()));
  }
});
