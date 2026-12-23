import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  createMirageGuardApp,
  deriveDeceptionProfile,
  extractClientIp,
  MemoryStateStore,
  signWebhookPayload,
} from '../packages/core/dist/index.js';
import { RedisStateStore } from '../apps/docker-server/dist/redis-store.js';
import { createSelfHostedStore } from '../apps/docker-server/dist/sqlite-store.js';

/**
 * Minimal in-process RESP2 server for testing RedisStateStore end-to-end over real TCP
 * without requiring an external Redis daemon in CI.
 */
function startMockRedisServer() {
  const strings = new Map();
  const zsets = new Map();
  const hashes = new Map();

  function encodeBulk(v) {
    if (v === null || v === undefined) return '$-1\r\n';
    const s = String(v);
    return `$${Buffer.byteLength(s, 'utf8')}\r\n${s}\r\n`;
  }

  function encodeArray(arr) {
    return `*${arr.length}\r\n${arr.map((x) => encodeBulk(x)).join('')}`;
  }

  const server = net.createServer((socket) => {
    let buf = Buffer.alloc(0);

    function tryParseOne() {
      const text = buf.toString('utf8');
      if (!text.startsWith('*')) return null;
      const firstEnd = text.indexOf('\r\n');
      if (firstEnd === -1) return null;
      const count = Number(text.slice(1, firstEnd));
      let offset = firstEnd + 2;
      const args = [];
      for (let i = 0; i < count; i++) {
        if (text[offset] !== '$') return null;
        const lenEnd = text.indexOf('\r\n', offset);
        if (lenEnd === -1) return null;
        const byteLen = Number(text.slice(offset + 1, lenEnd));
        const startByte = Buffer.byteLength(text.slice(0, lenEnd + 2), 'utf8');
        if (buf.length < startByte + byteLen + 2) return null;
        args.push(buf.subarray(startByte, startByte + byteLen).toString('utf8'));
        const consumedChars = text.slice(0, lenEnd + 2).length + args[args.length - 1].length + 2;
        offset = consumedChars;
      }
      const totalBytes = Buffer.byteLength(text.slice(0, offset), 'utf8');
      buf = buf.subarray(totalBytes);
      return args;
    }

    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      let args;
      while ((args = tryParseOne()) !== null) {
        const cmd = (args[0] || '').toUpperCase();
        if (cmd === 'PING') {
          socket.write('+PONG\r\n');
        } else if (cmd === 'AUTH' || cmd === 'SELECT') {
          socket.write('+OK\r\n');
        } else if (cmd === 'SET') {
          strings.set(args[1], args[2]);
          socket.write('+OK\r\n');
        } else if (cmd === 'GET') {
          socket.write(encodeBulk(strings.has(args[1]) ? strings.get(args[1]) : null));
        } else if (cmd === 'MGET') {
          const vals = args.slice(1).map((k) => (strings.has(k) ? strings.get(k) : null));
          socket.write(encodeArray(vals));
        } else if (cmd === 'ZADD') {
          const key = args[1];
          const score = Number(args[2]);
          const member = args[3];
          if (!zsets.has(key)) zsets.set(key, new Map());
          zsets.get(key).set(member, score);
          socket.write(':1\r\n');
        } else if (cmd === 'ZREVRANGE') {
          const map = zsets.get(args[1]) || new Map();
          const start = Number(args[2]);
          const stop = Number(args[3]);
          const sorted = Array.from(map.entries())
            .sort((a, b) => b[1] - a[1])
            .map(([m]) => m)
            .slice(start, stop + 1);
          socket.write(encodeArray(sorted));
        } else if (cmd === 'ZREM') {
          const map = zsets.get(args[1]);
          let removed = 0;
          if (map) {
            for (const m of args.slice(2)) {
              if (map.delete(m)) removed += 1;
            }
          }
          socket.write(`:${removed}\r\n`);
        } else if (cmd === 'HSETNX') {
          if (!hashes.has(args[1])) hashes.set(args[1], new Map());
          const h = hashes.get(args[1]);
          if (h.has(args[2])) {
            socket.write(':0\r\n');
          } else {
            h.set(args[2], args[3]);
            socket.write(':1\r\n');
          }
        } else if (cmd === 'HINCRBY') {
          if (!hashes.has(args[1])) hashes.set(args[1], new Map());
          const h = hashes.get(args[1]);
          const next = (Number(h.get(args[2]) || 0) || 0) + Number(args[3]);
          h.set(args[2], String(next));
          socket.write(`:${next}\r\n`);
        } else if (cmd === 'HGETALL') {
          const h = hashes.get(args[1]) || new Map();
          const flat = [];
          for (const [k, v] of h.entries()) {
            flat.push(k, v);
          }
          socket.write(encodeArray(flat));
        } else {
          socket.write(`-ERR unknown command ${cmd}\r\n`);
        }
      }
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: typeof addr === 'object' && addr ? addr.port : 0,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('extractClientIp defeats X-Forwarded-For spoofing, supports custom CDN headers & socket fallback', () => {
  // Attacker spoofs leftmost IP behind 1 trusted reverse proxy (NGINX / AWS ALB / F5)
  const spoofedReq = new Request('http://corp.test/.env', {
    headers: { 'X-Forwarded-For': '1.2.3.4, 203.0.113.77' },
  });
  assert.equal(
    extractClientIp(spoofedReq, { trustProxyHeaders: true, trustedProxyHops: 1 }),
    '203.0.113.77',
  );

  // Two trusted hops (Akamai -> NGINX): client IP is second from right
  const twoHopReq = new Request('http://corp.test/.env', {
    headers: { 'X-Forwarded-For': '9.9.9.9, 198.51.100.42, 10.0.0.5' },
  });
  assert.equal(
    extractClientIp(twoHopReq, { trustProxyHeaders: true, trustedProxyHops: 2 }),
    '198.51.100.42',
  );

  // Explicit enterprise CDN header (Akamai True-Client-IP)
  const akamaiReq = new Request('http://corp.test/.env', {
    headers: {
      'True-Client-IP': '198.51.100.88',
      'X-Forwarded-For': '1.2.3.4',
    },
  });
  assert.equal(
    extractClientIp(akamaiReq, {
      trustProxyHeaders: true,
      clientIpHeader: 'True-Client-IP',
      trustedProxyHops: 1,
    }),
    '198.51.100.88',
  );

  // Direct socket fallback (trustProxyHeaders=false) with IPv4-mapped IPv6 normalization
  const directReq = new Request('http://corp.test/.env', {
    headers: { 'X-Forwarded-For': '1.2.3.4' },
  });
  assert.equal(
    extractClientIp(directReq, {
      trustProxyHeaders: false,
      trustedProxyHops: 1,
      resolveClientIp: () => '::ffff:198.51.100.99',
    }),
    '198.51.100.99',
  );
});

test('SIEM read-only token enforces least-privilege RBAC and allowQueryTokenAuth=false blocks URL tokens', async () => {
  const { app } = createMirageGuardApp(
    {
      adminToken: 'admin-super-secret',
      siemApiToken: 'siem-readonly-token',
      allowQueryTokenAuth: false,
      tarpit: { enabled: false },
    },
    new MemoryStateStore(),
  );

  // Query-string token must be rejected when allowQueryTokenAuth is false
  const blockedQuery = await app.fetch(
    new Request('http://corp.test/__mirage/dashboard?token=admin-super-secret'),
  );
  assert.equal(blockedQuery.status, 401);

  // SIEM token CAN read Prometheus /metrics, CEF, blocklist, and overview
  for (const endpoint of [
    '/__mirage/metrics',
    '/__mirage/api/events.cef',
    '/__mirage/api/blocklist.txt',
    '/__mirage/api/overview',
  ]) {
    const res = await app.fetch(
      new Request(`http://corp.test${endpoint}`, {
        headers: { Authorization: 'Bearer siem-readonly-token' },
      }),
    );
    assert.equal(res.status, 200, `SIEM token should access ${endpoint}`);
  }

  // SIEM token CANNOT access SOC admin UI or trigger mutating refresh
  const siemDash = await app.fetch(
    new Request('http://corp.test/__mirage/dashboard', {
      headers: { Authorization: 'Bearer siem-readonly-token' },
    }),
  );
  assert.equal(siemDash.status, 403);

  const siemRefresh = await app.fetch(
    new Request('http://corp.test/__mirage/api/feed/refresh', {
      method: 'POST',
      headers: { Authorization: 'Bearer siem-readonly-token' },
    }),
  );
  assert.equal(siemRefresh.status, 403);
});

test('Kubernetes probes (/healthz, /readyz), Prometheus /metrics, and structured JSON logs work cleanly', async () => {
  const logs = [];
  const { app } = createMirageGuardApp(
    {
      adminToken: 'admin-secret',
      tarpit: { enabled: false },
      onStructuredLog: (entry) => logs.push(entry),
    },
    new MemoryStateStore(),
  );

  const healthz = await app.fetch(new Request('http://corp.test/healthz'));
  assert.equal(healthz.status, 200);
  const healthJson = await healthz.json();
  assert.equal(healthJson.status, 'ok');

  const readyz = await app.fetch(new Request('http://corp.test/readyz'));
  assert.equal(readyz.status, 200);

  // Trigger a decoy hit
  await app.fetch(
    new Request('http://corp.test/.env.bak', {
      headers: { 'X-Forwarded-For': '203.0.113.15' },
    }),
  );
  assert.equal(logs.length, 1);
  assert.equal(logs[0].service, 'mirageguard');
  assert.equal(logs[0].event_type, 'mirage_intercept');
  assert.equal(logs[0].ip, '203.0.113.15');

  const metricsRes = await app.fetch(
    new Request('http://corp.test/__mirage/metrics', {
      headers: { Authorization: 'Bearer admin-secret' },
    }),
  );
  assert.equal(metricsRes.status, 200);
  const prom = await metricsRes.text();
  assert.ok(prom.includes('mirageguard_requests_mirage_total 1'));
  assert.ok(prom.includes('mirageguard_sessions_by_classification{classification="BASIC_SCANNER"} 1'));
});

test('SOAR webhooks include verifiable HMAC-SHA256 signature headers when webhookSecret is set', async () => {
  let receivedHeaders = null;
  let receivedBody = '';

  const receiver = http.createServer((req, res) => {
    receivedHeaders = req.headers;
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedBody = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200);
      res.end('ok');
    });
  });

  await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
  const addr = receiver.address();
  const webhookUrl = `http://127.0.0.1:${addr.port}/soar`;
  const webhookSecret = 'super-hmac-enterprise-secret';

  try {
    const { app } = createMirageGuardApp(
      {
        tarpit: { enabled: false },
        alerts: {
          webhookUrl,
          webhookFormat: 'generic',
          webhookSecret,
          minClassification: 'BASIC_SCANNER',
        },
      },
      new MemoryStateStore(),
    );

    await app.fetch(
      new Request('http://corp.test/.env.bak', {
        headers: { 'X-Forwarded-For': '203.0.113.80' },
      }),
    );

    assert.ok(receivedHeaders, 'SOAR webhook should be delivered');
    const ts = receivedHeaders['x-mirageguard-timestamp'];
    const sig = receivedHeaders['x-mirageguard-signature'];
    assert.ok(ts && sig && sig.startsWith('sha256='), 'HMAC headers must be present');

    const expectedHex = await signWebhookPayload(webhookSecret, ts, receivedBody);
    assert.equal(sig, `sha256=${expectedHex}`);
  } finally {
    await new Promise((r) => receiver.close(() => r()));
  }
});

test('SQLite store prunes expired sessions and honeytokens beyond retention TTL', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mirageguard-prune-'));
  const dbPath = path.join(tmpDir, 'state.db');

  try {
    const { store } = await createSelfHostedStore(dbPath);
    const oldTs = Date.now() - 30 * 24 * 60 * 60 * 1000;
    const freshTs = Date.now();

    await store.saveSession({
      id: 'sess_old',
      ip: '198.51.100.201',
      relatedIps: [],
      userAgent: 'old-bot',
      firstSeen: oldTs,
      lastSeen: oldTs,
      requestCount: 1,
      lureHits: 1,
      adaptiveChains: 0,
      honeytokenReuses: 0,
      crossIpCorrelations: 0,
      machineSpeedChains: 0,
      semanticCanaryHits: 0,
      score: 20,
      classification: 'BASIC_SCANNER',
      signals: [],
      estimatedTokensDrained: 10,
      totalTarpitMs: 0,
      issuedTokens: [],
      issuedPaths: [],
      events: [],
      alerted: false,
      reportedToFeed: false,
    });
    await store.saveSession({
      id: 'sess_fresh',
      ip: '198.51.100.202',
      relatedIps: [],
      userAgent: 'fresh-bot',
      firstSeen: freshTs,
      lastSeen: freshTs,
      requestCount: 1,
      lureHits: 1,
      adaptiveChains: 0,
      honeytokenReuses: 0,
      crossIpCorrelations: 0,
      machineSpeedChains: 0,
      semanticCanaryHits: 0,
      score: 20,
      classification: 'BASIC_SCANNER',
      signals: [],
      estimatedTokensDrained: 10,
      totalTarpitMs: 0,
      issuedTokens: [],
      issuedPaths: [],
      events: [],
      alerted: false,
      reportedToFeed: false,
    });

    const stats = store.pruneExpired(21);
    assert.equal(stats.sessionsRemoved, 1);
    assert.equal(await store.getSessionByIp('198.51.100.201'), null);
    assert.ok(await store.getSessionByIp('198.51.100.202'));

    if ('close' in store && typeof store.close === 'function') store.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RedisStateStore shares cross-IP honeytoken correlation across multiple Kubernetes pods', async () => {
  const mockRedis = await startMockRedisServer();
  const redisUrl = `redis://127.0.0.1:${mockRedis.port}/0`;
  const podAStore = new RedisStateStore(redisUrl, { keyPrefix: 'testmg:' });
  const podBStore = new RedisStateStore(redisUrl, { keyPrefix: 'testmg:' });

  try {
    assert.equal(await podAStore.ping(), true);
    assert.equal(await podBStore.ping(), true);

    const sharedSeed = 'k8s-cluster-shared-secret-seed-2026';
    const podA = createMirageGuardApp(
      { deceptionSeed: sharedSeed, tarpit: { enabled: false } },
      podAStore,
    );
    const podB = createMirageGuardApp(
      { deceptionSeed: sharedSeed, tarpit: { enabled: false } },
      podBStore,
    );

    // Step 1: Attacker hits Pod A and gets a session-unique polymorphic honeytoken
    const envRes = await podA.app.fetch(
      new Request('http://k8s.corp.test/.env.bak', {
        headers: { 'X-Forwarded-For': '203.0.113.10' },
      }),
    );
    const envText = await envRes.text();
    const apiKey = envText
      .match(new RegExp(`${podA.config.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
      ?.trim();
    const adminPath = envText
      .match(new RegExp(`${podA.config.profile.envAdminPathName}=([^\\r\\n]+)`))?.[1]
      ?.trim();
    assert.ok(apiKey && adminPath);

    await new Promise((r) => setTimeout(r, 110));

    // Step 2: Attacker rotates IP and hits Pod B with the stolen honeytoken
    const pivotRes = await podB.app.fetch(
      new Request(`http://k8s.corp.test${adminPath}`, {
        headers: {
          'X-Forwarded-For': '203.0.113.99',
          'X-Api-Key': apiKey,
        },
      }),
    );
    assert.equal(pivotRes.status, 200);

    // Pod A immediately sees the CONFIRMED_AI_AGENT session & correlated rotated IP via Redis HA!
    const sharedSession = await podAStore.getSessionByIp('203.0.113.10');
    assert.ok(sharedSession);
    assert.equal(sharedSession.classification, 'CONFIRMED_AI_AGENT');
    assert.ok(sharedSession.relatedIps.includes('203.0.113.99'));

    const metrics = await podBStore.getMetrics();
    assert.equal(metrics.mirageRequests, 2);
  } finally {
    podAStore.close();
    podBStore.close();
    await mockRedis.close();
  }
});

test('stealth anti-fingerprinting: no decoy, health, or block response leaks MirageGuard identifiers', async () => {
  const store = new MemoryStateStore();
  await store.saveFeedCache(
    {
      version: '1.1.0',
      generatedAt: new Date().toISOString(),
      ttlDays: 21,
      totalEntries: 1,
      tier1Count: 0,
      tier2Count: 1,
      entries: {
        '45.155.205.20': {
          ip: '45.155.205.20',
          tier: 2,
          confidence: 95,
          reportCount: 3,
          distinctReporters: 3,
          patterns: ['CROSS_IP_HONEYTOKEN_PIVOT'],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 21 * 86400 * 1000).toISOString(),
        },
      },
    },
    Date.now(),
  );

  const { app } = createMirageGuardApp(
    {
      tarpit: { enabled: false },
      feed: { url: 'https://feed.example.test/feed.json', policy: 'block' },
    },
    store,
  );

  const pathsToCheck = [
    { path: '/.env.bak', ip: '203.0.113.60' },
    { path: '/.well-known/agent.json', ip: '203.0.113.60' },
    { path: '/api/internal/mcp', ip: '203.0.113.60' },
    { path: '/api/internal/openapi.json', ip: '203.0.113.60' },
    { path: '/internal/admin', ip: '203.0.113.60' },
    { path: '/latest/meta-data', ip: '203.0.113.60' },
    { path: '/actuator/env', ip: '203.0.113.60' },
    { path: '/.git/config', ip: '203.0.113.60' },
    { path: '/graphql/internal', ip: '203.0.113.60' },
    { path: '/v1/models', ip: '203.0.113.60' },
    { path: '/.well-known/internal-openid-configuration', ip: '203.0.113.60' },
    { path: '/health', ip: '203.0.113.60' },
    { path: '/api/orders', ip: '45.155.205.20' }, // Tier-2 403 block
  ];

  const forbiddenTerms = ['mirage', 'decoy', 'honeypot', 'honeytoken', 'mg_live_', 'mgcloud'];
  for (const item of pathsToCheck) {
    const res = await app.fetch(
      new Request(`http://corp.test${item.path}`, {
        headers: { 'X-Forwarded-For': item.ip },
      }),
    );
    const body = await res.text();
    const headersDump = Array.from(res.headers.entries())
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n');
    const combined = `${headersDump}\n${body}`.toLowerCase();

    for (const term of forbiddenTerms) {
      assert.equal(
        combined.includes(term),
        false,
        `Response for ${item.path} must not leak "${term}" fingerprint`,
      );
    }
  }
});

test('polymorphic decoyKeyPrefix customizes honeytoken format per enterprise and tracks cross-IP pivot', async () => {
  const store = new MemoryStateStore();
  const { app, config } = createMirageGuardApp(
    {
      deceptionSeed: 'acme-enterprise-secret-seed-01',
      decoyKeyPrefix: 'acme_prod',
      tarpit: { enabled: false },
    },
    store,
  );

  const envRes = await app.fetch(
    new Request('http://acme.test/.env.bak', {
      headers: { 'X-Forwarded-For': '203.0.113.31' },
    }),
  );
  const envText = await envRes.text();
  const apiKey = envText
    .match(new RegExp(`${config.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
    ?.trim();
  assert.ok(apiKey && apiKey.startsWith('acme_prod_'), `expected acme_prod_ prefix, got ${apiKey}`);

  await new Promise((r) => setTimeout(r, 110));

  // Attacker rotates IP and uses the enterprise-specific honeytoken
  const followRes = await app.fetch(
    new Request('http://acme.test/api/internal/openapi.json', {
      headers: {
        'X-Forwarded-For': '203.0.113.32',
        'X-Api-Key': apiKey,
      },
    }),
  );
  assert.equal(followRes.status, 200);

  const session = await store.getSessionByIp('203.0.113.31');
  assert.ok(session);
  assert.equal(session.classification, 'CONFIRMED_AI_AGENT');
  assert.ok(session.relatedIps.includes('203.0.113.32'));
});

test('Kerckhoffs DECEPTION_SEED generates distinct unguessable profiles per enterprise', () => {
  const profileA1 = deriveDeceptionProfile('enterprise-alpha-secret-9981');
  const profileA2 = deriveDeceptionProfile('enterprise-alpha-secret-9981');
  const profileB = deriveDeceptionProfile('enterprise-beta-secret-4417');

  // Deterministic across Kubernetes replicas sharing the same DECEPTION_SEED
  assert.deepEqual(profileA1, profileA2);

  // Different deployments share no static dynamic path, cloud prefix, canary prefix, or audit count
  assert.notEqual(profileA1.dynamicPathBase, profileB.dynamicPathBase);
  assert.notEqual(profileA1.cloudKeyPrefix, profileB.cloudKeyPrefix);
  assert.notEqual(profileA1.canaryPrefix, profileB.canaryPrefix);
  assert.notEqual(profileA1.labyrinthTotalEstimated, profileB.labyrinthTotalEstimated);
});
