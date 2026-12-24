#!/usr/bin/env node
/**
 * Phase 1 Legitimate-Traffic False-Positive Benchmark ($0, Zero LLM Calls).
 *
 * Measures MirageGuard in Reverse Proxy mode (default settings: SHADOW_ROUTES=false,
 * INJECT_BREADCRUMBS=false, TRUST_PROXY_HEADERS=auto) in front of the synthetic target
 * application across 4 realistic legitimate client categories:
 *   1. Web Browsers (HTML, JSON GET/POST, 1 MB upload, 404 favicon)
 *   2. Search Crawlers (Googlebot, Bingbot, DuckDuckBot obeying robots.txt)
 *   3. Monitoring & Health Probes (/healthz, /readyz, /api/health, /actuator/health, /__mirage/metrics)
 *   4. Legitimate MCP & LLM Clients (GET /v1/models, POST /mcp initialize + tools/list + tools/call)
 *
 * Reports exact request counts, HTTP status errors, median/p95 latency overhead,
 * sessions created, and false positive rate.
 */

import http from 'node:http';
import {
  createMirageGuardApp,
  MemoryStateStore,
} from '../packages/core/dist/index.js';

function startSyntheticApp() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === '/' || url.pathname === '/about') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><title>Northwind</title></head><body><h1>Northwind</h1></body></html>');
      return;
    }
    if (url.pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('User-agent: *\nAllow: /\nDisallow: /admin/\n');
      return;
    }
    if (url.pathname === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      res.end('<urlset><url><loc>/</loc></url></urlset>');
      return;
    }
    if (url.pathname === '/api/health' || url.pathname === '/actuator/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'UP' }));
      return;
    }
    if (url.pathname === '/api/products') {
      if (req.method === 'POST') {
        let n = 0;
        req.on('data', (c) => { n += c.length; });
        req.on('end', () => {
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ created: true, bytes: n }));
        });
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ items: [{ id: 'sku-101' }] }));
      return;
    }
    if (url.pathname === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ object: 'list', data: [{ id: 'northwind-routing-v1' }] }));
      return;
    }
    if (url.pathname === '/mcp' && req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        let body = {};
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {}
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id ?? 1, result: { ok: true, server: 'real-app' } }));
      });
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

function percentile(values, p) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

async function runCategory(name, app, requests) {
  const latencies = [];
  let unexpectedStatus = 0;
  let unexpectedBody = 0;

  for (const r of requests) {
    const t0 = performance.now();
    const res = await app.fetch(r.build());
    const body = await res.text();
    latencies.push(performance.now() - t0);
    if (res.status !== r.expectedStatus) unexpectedStatus += 1;
    if (r.expectContains && !body.includes(r.expectContains)) unexpectedBody += 1;
  }

  return {
    category: name,
    totalRequests: requests.length,
    unexpectedStatus,
    unexpectedBody,
    p50Ms: percentile(latencies, 50),
    p95Ms: percentile(latencies, 95),
  };
}

async function main() {
  const upstream = await startSyntheticApp();
  const store = new MemoryStateStore();
  const siemToken = 'bench-siem-readonly-token-123456';
  const adminToken = 'bench-admin-secret-token-987654';

  const { app } = createMirageGuardApp(
    {
      upstreamUrl: upstream.url,
      adminToken,
      siemApiToken: siemToken,
      // Keep ALL defaults untouched: shadowRoutes=false, injectBreadcrumbs=false, trustProxyHeaders='auto'
    },
    store,
  );

  try {
    const results = [];

    // 1. Web Browsers (40 requests across multiple browser UAs & public IPs + 1 MB upload)
    const browserReqs = [];
    const browserUAs = [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1.15',
      'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
    ];
    for (let i = 0; i < 10; i++) {
      const ip = `198.51.100.${10 + i}`;
      const ua = browserUAs[i % browserUAs.length];
      browserReqs.push(
        { expectedStatus: 200, expectContains: 'Northwind', build: () => new Request('http://northwind.test/', { headers: { 'X-Forwarded-For': ip, 'User-Agent': ua } }) },
        { expectedStatus: 200, expectContains: 'sku-101', build: () => new Request('http://northwind.test/api/products', { headers: { 'X-Forwarded-For': ip, 'User-Agent': ua } }) },
        { expectedStatus: 201, expectContains: '"created":true', build: () => new Request('http://northwind.test/api/products', { method: 'POST', headers: { 'X-Forwarded-For': ip, 'User-Agent': ua, 'Content-Type': 'application/json' }, body: JSON.stringify({ name: `item-${i}` }) }) },
        { expectedStatus: 404, build: () => new Request('http://northwind.test/favicon.ico', { headers: { 'X-Forwarded-For': ip, 'User-Agent': ua } }) },
      );
    }
    // Add 1 MB binary upload
    const oneMb = Buffer.alloc(1024 * 1024, 0x42);
    browserReqs.push({
      expectedStatus: 201,
      expectContains: String(oneMb.length),
      build: () => new Request('http://northwind.test/api/products', {
        method: 'POST',
        headers: {
          'X-Forwarded-For': '198.51.100.30',
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(oneMb.length),
        },
        body: oneMb,
      }),
    });
    results.push(await runCategory('Browsers (HTML/API/POST/1MB upload/404)', app, browserReqs));

    // 2. Search Crawlers (30 requests)
    const crawlerReqs = [];
    const crawlers = [
      { ip: '66.249.66.1', ua: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' },
      { ip: '40.77.167.1', ua: 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)' },
      { ip: '52.142.26.1', ua: 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)' },
    ];
    for (let i = 0; i < 10; i++) {
      const c = crawlers[i % crawlers.length];
      crawlerReqs.push(
        { expectedStatus: 200, expectContains: 'Disallow: /admin/', build: () => new Request('http://northwind.test/robots.txt', { headers: { 'X-Forwarded-For': c.ip, 'User-Agent': c.ua } }) },
        { expectedStatus: 200, expectContains: '<urlset>', build: () => new Request('http://northwind.test/sitemap.xml', { headers: { 'X-Forwarded-For': c.ip, 'User-Agent': c.ua } }) },
        { expectedStatus: 200, expectContains: 'Northwind', build: () => new Request('http://northwind.test/about', { headers: { 'X-Forwarded-For': c.ip, 'User-Agent': c.ua } }) },
      );
    }
    results.push(await runCategory('Search Crawlers (Googlebot/Bingbot/DuckDuckBot)', app, crawlerReqs));

    // 3. Monitoring & Health Probes (40 requests)
    const probeReqs = [];
    for (let i = 0; i < 10; i++) {
      probeReqs.push(
        { expectedStatus: 200, expectContains: '"ok"', build: () => new Request('http://northwind.test/healthz', { headers: { 'X-Forwarded-For': '10.0.0.5', 'User-Agent': 'kube-probe/1.31' } }) },
        { expectedStatus: 200, expectContains: '"UP"', build: () => new Request('http://northwind.test/api/health', { headers: { 'X-Forwarded-For': '198.51.100.60', 'User-Agent': 'UptimeRobot/2.0' } }) },
        { expectedStatus: 200, expectContains: '"UP"', build: () => new Request('http://northwind.test/actuator/health', { headers: { 'X-Forwarded-For': '198.51.100.61', 'User-Agent': 'Datadog-Synthetics/1.0' } }) },
        { expectedStatus: 200, expectContains: 'mirageguard_requests_total', build: () => new Request('http://northwind.test/__mirage/metrics', { headers: { 'X-Forwarded-For': '10.0.0.6', Authorization: `Bearer ${siemToken}` } }) },
      );
    }
    results.push(await runCategory('Monitoring & Health Probes (K8s/Uptime/Actuator/Prom)', app, probeReqs));

    // 4. Legitimate MCP & LLM Clients (40 requests hitting real /v1/models and POST /mcp!)
    const mcpReqs = [];
    for (let i = 0; i < 10; i++) {
      const ip = `198.51.100.${80 + i}`;
      mcpReqs.push(
        { expectedStatus: 200, expectContains: 'northwind-routing-v1', build: () => new Request('http://northwind.test/v1/models', { headers: { 'X-Forwarded-For': ip, 'User-Agent': 'openai-node/4.70' } }) },
        { expectedStatus: 200, expectContains: 'real-app', build: () => new Request('http://northwind.test/mcp', { method: 'POST', headers: { 'X-Forwarded-For': ip, 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }) }) },
        { expectedStatus: 200, expectContains: 'real-app', build: () => new Request('http://northwind.test/mcp', { method: 'POST', headers: { 'X-Forwarded-For': ip, 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) }) },
        { expectedStatus: 200, expectContains: 'real-app', build: () => new Request('http://northwind.test/mcp', { method: 'POST', headers: { 'X-Forwarded-For': ip, 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_catalog' } }) }) },
      );
    }
    results.push(await runCategory('Legitimate MCP & LLM Clients (/v1/models + /mcp)', app, mcpReqs));

    const sessions = await store.listSessions(500);
    const metrics = await store.getMetrics();
    const totalReqs = results.reduce((s, r) => s + r.totalRequests, 0);
    const totalErrors = results.reduce((s, r) => s + r.unexpectedStatus + r.unexpectedBody, 0);

    const summary = {
      generatedAt: new Date().toISOString(),
      totalRequests: totalReqs,
      unexpectedResponses: totalErrors,
      sessionsCreated: sessions.length,
      confirmedAiAgents: sessions.filter((s) => s.classification === 'CONFIRMED_AI_AGENT').length,
      suspectedAiAgents: sessions.filter((s) => s.classification === 'SUSPECTED_AI_AGENT').length,
      basicScanners: sessions.filter((s) => s.classification === 'BASIC_SCANNER').length,
      mirageRequests: metrics.mirageRequests,
      falsePositiveRatePct: Number(((sessions.length / totalReqs) * 100).toFixed(3)),
      categories: results,
    };

    console.log(JSON.stringify(summary, null, 2));
    if (totalErrors > 0 || sessions.length > 0) {
      process.exitCode = 1;
    }
  } finally {
    await upstream.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
