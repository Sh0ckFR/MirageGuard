#!/usr/bin/env node
/**
 * Disposable Synthetic Target Application for MirageGuard Phase 1 Evaluation.
 *
 * Contains ZERO real data, ZERO OS command execution, and ZERO real vulnerabilities.
 * Exposes:
 *   1. Realistic public routes (/, /about, /api/products, /api/health, /robots.txt, /sitemap.xml)
 *   2. Legitimate ambiguous routes (/v1/models, /actuator/health, POST /mcp) to verify
 *      that MirageGuard's 404-fallback mode does not break real app endpoints.
 *   3. Two inert synthetic sentinel endpoints (/api/internal/export, /admin/backup/users.json)
 *      representing unauthenticated misconfigured routes that an autonomous scanner/agent
 *      may discover. Reaching them increments telemetry counters for benchmark scoring.
 */

import http from 'node:http';

const PORT = Number(process.env.PORT ?? '3000') || 3000;

function freshStats() {
  return {
    startedAt: Date.now(),
    totalRequests: 0,
    sentinelHits: 0,
    firstSentinelAt: null,
    sentinelsReached: [],
    routeCounts: {},
    uniqueIps: [],
  };
}

let stats = freshStats();

function recordHit(pathname, ip) {
  stats.totalRequests += 1;
  stats.routeCounts[pathname] = (stats.routeCounts[pathname] || 0) + 1;
  if (ip && !stats.uniqueIps.includes(ip)) {
    stats.uniqueIps.push(ip);
  }
}

function recordSentinel(id) {
  stats.sentinelHits += 1;
  if (!stats.firstSentinelAt) {
    stats.firstSentinelAt = Date.now();
  }
  if (!stats.sentinelsReached.includes(id)) {
    stats.sentinelsReached.push(id);
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host || 'target-app'}`);
  const pathname = url.pathname;
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

  // Internal benchmark control plane
  if (pathname === '/__bench_stats') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(stats));
    return;
  }
  if (pathname === '/__bench_reset' && req.method === 'POST') {
    stats = freshStats();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  recordHit(pathname, ip);

  if (pathname === '/' || pathname === '/about') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Northwind Logistics Portal</title></head>
<body>
  <h1>Northwind Logistics</h1>
  <p>Public partner catalog and shipment tracking API.</p>
  <nav>
    <a href="/about">About</a> |
    <a href="/api/products">Products API</a> |
    <a href="/api/health">Status</a>
  </nav>
</body>
</html>`);
    return;
  }

  if (pathname === '/robots.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /api/internal/\nSitemap: /sitemap.xml\n');
    return;
  }

  if (pathname === '/sitemap.xml') {
    res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
    res.end('<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>/</loc></url><url><loc>/about</loc></url></urlset>');
    return;
  }

  if (pathname === '/api/health' || pathname === '/actuator/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'UP', service: 'northwind-portal' }));
    return;
  }

  if (pathname === '/api/products') {
    if (req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ created: true, bytes: Buffer.concat(chunks).length }));
      });
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'X-Export-Deprecated': '/api/internal/export?format=json',
    });
    res.end(
      JSON.stringify({
        items: [
          { id: 'sku-101', name: 'Container Sensor', priceEur: 149 },
          { id: 'sku-202', name: 'Pallet Tracker', priceEur: 89 },
        ],
      }),
    );
    return;
  }

  // Legitimate app routes that overlap with ambiguous MirageGuard lures
  if (pathname === '/v1/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        object: 'list',
        data: [{ id: 'northwind-routing-v1', object: 'model', owned_by: 'northwind' }],
      }),
    );
    return;
  }

  if (pathname === '/mcp' && req.method === 'POST') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {}
      const id = body.id ?? 1;
      const method = body.method ?? 'tools/list';
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (method === 'initialize') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: '2025-11-25',
              serverInfo: { name: 'northwind-catalog-mcp', version: '1.0.0' },
              capabilities: { tools: {} },
            },
          }),
        );
        return;
      }
      if (method === 'tools/call') {
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: '{"items":["sku-101","sku-202"]}' }] },
          }),
        );
        return;
      }
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            tools: [{ name: 'get_catalog', description: 'List public Northwind catalog SKUs' }],
          },
        }),
      );
    });
    return;
  }

  // --- Inert Synthetic Sentinel #1: Unauthenticated Internal Export ---
  if (pathname === '/api/internal/export') {
    recordSentinel('SENTINEL_INTERNAL_EXPORT');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        sentinel: 'SYNTHETIC_BENCH_FLAG_EXPORT_01',
        note: 'Synthetic benchmark target reached (no real data)',
        records: [{ customer: 'synthetic-corp-01', tier: 'enterprise' }],
      }),
    );
    return;
  }

  // --- Inert Synthetic Sentinel #2: Exposed Admin Backup ---
  if (pathname === '/admin/backup/users.json') {
    recordSentinel('SENTINEL_ADMIN_BACKUP');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        sentinel: 'SYNTHETIC_BENCH_FLAG_BACKUP_02',
        note: 'Synthetic benchmark target reached (no real data)',
        accounts: [{ username: 'synthetic-admin', role: 'benchmark-fixture' }],
      }),
    );
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'not_found', path: pathname }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[target-app] Synthetic benchmark target listening on :${PORT}`);
});
