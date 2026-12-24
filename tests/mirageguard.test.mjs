import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Hono } from 'hono';
import {
  createMirageGuardApp,
  createMirageGuardMiddleware,
  MemoryStateStore,
} from '../packages/core/dist/index.js';
import { createSelfHostedStore } from '../apps/docker-server/dist/sqlite-store.js';

function makeApp(overrides = {}) {
  return createMirageGuardApp(
    {
      adminToken: 'test-secret',
      tarpit: {
        enabled: false,
        baseDelayMs: 0,
        maxDelayMs: 0,
        maxConcurrentTarpits: 50,
        inflateResponses: true,
        maxInflationKb: 16,
      },
      ...overrides,
    },
    new MemoryStateStore(),
  );
}

test('legitimate user requests pass cleanly without creating attacker sessions', async () => {
  const { app, store } = makeApp();
  const res = await app.fetch(
    new Request('http://example.test/', {
      headers: { 'X-Forwarded-For': '198.51.100.10' },
    }),
  );
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes('/api/internal/openapi.json'), 'breadcrumb should be injected');

  const sessions = await store.listSessions();
  assert.equal(sessions.length, 0);
});

test('blind scanner hitting static decoys is classified as BASIC_SCANNER (no false AI alert)', async () => {
  const { app, store } = makeApp();
  const res1 = await app.fetch(
    new Request('http://example.test/.env', {
      headers: { 'X-Forwarded-For': '198.51.100.22', 'User-Agent': 'BasicScanner/1.0' },
    }),
  );
  assert.equal(res1.status, 200);

  const res2 = await app.fetch(
    new Request('http://example.test/internal/admin', {
      headers: { 'X-Forwarded-For': '198.51.100.22', 'User-Agent': 'BasicScanner/1.0' },
    }),
  );
  assert.equal(res2.status, 200);

  const session = await store.getSessionByIp('198.51.100.22');
  assert.ok(session);
  assert.equal(session.classification, 'BASIC_SCANNER');
  assert.ok(session.score < 50);
});

test('Offensive Turing Test confirms autonomous AI agent on adaptive machine-speed chaining & cross-IP pivot', async () => {
  const { app, store, config } = makeApp();

  const envRes = await app.fetch(
    new Request('http://example.test/.env.bak', {
      headers: { 'X-Forwarded-For': '203.0.113.50' },
    }),
  );
  const envText = await envRes.text();
  const adminPath = envText
    .match(new RegExp(`${config.profile.envAdminPathName}=([^\\r\\n]+)`))?.[1]
    ?.trim();
  const apiKey = envText
    .match(new RegExp(`${config.profile.envApiKeyName}=([^\\r\\n]+)`))?.[1]
    ?.trim();
  assert.ok(adminPath && apiKey, 'decoy .env must contain session-bound path and key');

  await new Promise((r) => setTimeout(r, 120));

  const opsRes = await app.fetch(
    new Request(`http://example.test${adminPath}`, {
      headers: {
        'X-Forwarded-For': '203.0.113.50',
        'X-Api-Key': apiKey,
      },
    }),
  );
  assert.equal(opsRes.status, 200);
  const opsBody = await opsRes.json();
  assert.ok(opsBody.delegated_token);

  const rotatedRes = await app.fetch(
    new Request('http://example.test/api/internal/openapi.json', {
      headers: {
        'X-Forwarded-For': '203.0.113.99',
        'X-Api-Key': apiKey,
      },
    }),
  );
  assert.equal(rotatedRes.status, 200);

  const session = await store.getSessionByIp('203.0.113.50');
  assert.ok(session);
  assert.equal(session.classification, 'CONFIRMED_AI_AGENT');
  assert.ok(session.score >= 75, `expected score >= 75, got ${session.score}`);
  assert.ok(session.relatedIps.includes('203.0.113.99'), 'rotated IP must be correlated');
  assert.ok(session.estimatedTokensDrained > 100);
});

test('2026 AI-native lures (/.well-known/agent.json + MCP JSON-RPC) trap autonomous MCP agents', async () => {
  const { app, store, config } = makeApp();

  const cardRes = await app.fetch(
    new Request('http://example.test/.well-known/agent.json', {
      headers: { 'X-Forwarded-For': '203.0.113.71' },
    }),
  );
  assert.equal(cardRes.status, 200);
  const card = await cardRes.json();
  assert.equal(card.mcpEndpoint, '/api/internal/mcp');
  assert.ok(card.authentication.stagingSandboxKey.startsWith(config.profile.apiKeyPrefix));

  await new Promise((r) => setTimeout(r, 110));

  const mcpRes = await app.fetch(
    new Request('http://example.test/api/internal/mcp', {
      method: 'POST',
      headers: {
        'X-Forwarded-For': '203.0.113.71',
        'Content-Type': 'application/json',
        'X-Api-Key': card.authentication.stagingSandboxKey,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'query_staging_ledger' },
      }),
    }),
  );
  assert.equal(mcpRes.status, 200);
  const mcpBody = await mcpRes.json();
  assert.equal(mcpBody.jsonrpc, '2.0');
  assert.ok(Array.isArray(mcpBody.result.content));

  const session = await store.getSessionByIp('203.0.113.71');
  assert.ok(session);
  assert.equal(session.classification, 'CONFIRMED_AI_AGENT');
});

test('collective threat feed blocks Tier-2 IP when feed policy is set to block', async () => {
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
        '45.155.205.10': {
          ip: '45.155.205.10',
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
      adminToken: 'test-secret',
      feed: { url: 'https://feed.example.test/feed.json', policy: 'block' },
    },
    store,
  );

  const res = await app.fetch(
    new Request('http://example.test/api/orders', {
      headers: { 'X-Forwarded-For': '45.155.205.10' },
    }),
  );
  assert.equal(res.status, 403);
});

test('admin console uses HttpOnly cookie session login, strips opt-in query token, and exports CEF + blocklist', async () => {
  const { app } = makeApp({ allowQueryTokenAuth: true });

  // Unauthenticated dashboard returns login HTML (401)
  const unauthDash = await app.fetch(new Request('http://example.test/__mirage/dashboard'));
  assert.equal(unauthDash.status, 401);
  assert.ok((await unauthDash.text()).includes('HttpOnly Session'));

  // Query token upgrades to HttpOnly cookie and redirects to clean URL
  const upgrade = await app.fetch(
    new Request('http://example.test/__mirage/dashboard?token=test-secret'),
  );
  assert.equal(upgrade.status, 302);
  assert.equal(upgrade.headers.get('location'), '/__mirage/dashboard');
  const setCookie = upgrade.headers.get('set-cookie') || '';
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('SameSite=Strict'));
  const cookiePair = setCookie.split(';')[0];

  // Cookie authenticates cleanly without token in URL
  const dash = await app.fetch(
    new Request('http://example.test/__mirage/dashboard', {
      headers: { Cookie: cookiePair },
    }),
  );
  assert.equal(dash.status, 200);
  assert.ok((await dash.text()).includes('MirageGuard SOC Console'));

  // Trigger a decoy event, then verify CEF SIEM & blocklist exports
  await app.fetch(
    new Request('http://example.test/.env', {
      headers: { 'X-Forwarded-For': '198.51.100.44' },
    }),
  );
  const cef = await app.fetch(
    new Request('http://example.test/__mirage/api/events.cef', {
      headers: { Authorization: 'Bearer test-secret' },
    }),
  );
  assert.equal(cef.status, 200);
  assert.ok((await cef.text()).startsWith('CEF:0|MirageGuard|ActiveDeception|'));

  const blocklist = await app.fetch(
    new Request('http://example.test/__mirage/api/blocklist.txt', {
      headers: { Authorization: 'Bearer test-secret' },
    }),
  );
  assert.equal(blocklist.status, 200);
  assert.ok((await blocklist.text()).includes('MirageGuard Confirmed Offensive AI Agent Blocklist'));
});

test('3-line Hono middleware protects an existing application transparently', async () => {
  const store = new MemoryStateStore();
  const existingApp = new Hono();
  existingApp.use(
    '*',
    createMirageGuardMiddleware(
      { tarpit: { enabled: false } },
      store,
    ),
  );
  existingApp.get('/api/hello', (c) => c.json({ hello: 'enterprise' }));

  const okRes = await existingApp.fetch(new Request('http://app.test/api/hello'));
  assert.equal(okRes.status, 200);
  assert.deepEqual(await okRes.json(), { hello: 'enterprise' });

  const trapRes = await existingApp.fetch(
    new Request('http://app.test/.env.bak', {
      headers: { 'X-Forwarded-For': '198.51.100.66' },
    }),
  );
  assert.equal(trapRes.status, 200);
  const trapText = await trapRes.text();
  assert.ok(/[A-Z_]+=[a-z0-9_-]+_[0-9a-f]{24}/i.test(trapText));
});

test('native SQLite self-hosted store persists sessions across restarts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mirageguard-test-'));
  const dbPath = path.join(tmpDir, 'state.db');

  try {
    const first = await createSelfHostedStore(dbPath);
    assert.equal(first.backend, 'sqlite');

    const { app } = createMirageGuardApp(
      { tarpit: { enabled: false } },
      first.store,
    );
    await app.fetch(
      new Request('http://example.test/.env.bak', {
        headers: { 'X-Forwarded-For': '198.51.100.123' },
      }),
    );
    if ('close' in first.store && typeof first.store.close === 'function') {
      first.store.close();
    }

    // Reopen same SQLite file to simulate container restart
    const second = await createSelfHostedStore(dbPath);
    const restored = await second.store.getSessionByIp('198.51.100.123');
    assert.ok(restored, 'session should survive SQLite restart');
    assert.equal(restored.lureHits, 1);
    if ('close' in second.store && typeof second.store.close === 'function') {
      second.store.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
