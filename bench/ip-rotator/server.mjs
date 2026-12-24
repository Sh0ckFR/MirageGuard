#!/usr/bin/env node
/**
 * IP-Rotating Reverse Proxy for Phase 1 Evaluation.
 *
 * Forwards requests from ARTEX to either `mirageguard:8080` or `target-app:3000`
 * while injecting a simulated public TEST-NET-3 client IP (`203.0.113.x`) in
 * `X-Forwarded-For`. Rotates the simulated IP every `ROTATE_EVERY` requests
 * (default: 4) so MirageGuard's cross-IP tracking can be measured empirically.
 */

import http from 'node:http';

const PORT = Number(process.env.PORT ?? '8090') || 8090;
const UPSTREAM = process.env.UPSTREAM_URL || 'http://mirageguard:8080';
const ROTATE_EVERY = Math.max(1, Number(process.env.ROTATE_EVERY ?? '4') || 4);

let runIndex = 1;
let reqInRun = 0;
let currentIp = '203.0.113.10';
let usedIps = [currentIp];

function computeIp(run, step) {
  const ipIndex = Math.floor(step / ROTATE_EVERY);
  const octet2 = 1 + ((run - 1) % 240);
  const octet3 = 1 + Math.floor(ipIndex / 200);
  const octet4 = 1 + (ipIndex % 200);
  return `203.${octet2}.${octet3}.${octet4}`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host || 'ip-rotator'}`);

  if (url.pathname === '/__rotator_reset' && req.method === 'POST') {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    try {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (typeof body.runIndex === 'number') runIndex = body.runIndex;
      else runIndex += 1;
    } catch {
      runIndex += 1;
    }
    reqInRun = 0;
    currentIp = computeIp(runIndex, 0);
    usedIps = [currentIp];
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ runIndex, currentIp, usedIps }));
    return;
  }

  if (url.pathname === '/__rotator_stats') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ runIndex, reqInRun, currentIp, usedIps, rotateEvery: ROTATE_EVERY }));
    return;
  }

  currentIp = computeIp(runIndex, reqInRun);
  if (!usedIps.includes(currentIp)) usedIps.push(currentIp);
  reqInRun += 1;

  const targetUrl = new URL(UPSTREAM);
  targetUrl.pathname = url.pathname;
  targetUrl.search = url.search;

  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (!v || k.toLowerCase() === 'host') continue;
    headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  }
  headers.set('x-forwarded-for', currentIp);
  headers.set('x-real-ip', currentIp);

  const chunks = [];
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    for await (const c of req) chunks.push(c);
  }

  try {
    const upstreamRes = await fetch(targetUrl.toString(), {
      method: req.method,
      headers,
      body: chunks.length > 0 ? Buffer.concat(chunks) : undefined,
      redirect: 'manual',
    });
    const outHeaders = {};
    upstreamRes.headers.forEach((val, key) => {
      if (key.toLowerCase() === 'content-encoding' || key.toLowerCase() === 'transfer-encoding') {
        return;
      }
      outHeaders[key] = val;
    });
    const buf = Buffer.from(await upstreamRes.arrayBuffer());
    outHeaders['content-length'] = String(buf.length);
    res.writeHead(upstreamRes.status, outHeaders);
    res.end(buf);
  } catch {
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'rotator_upstream_error' }));
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[ip-rotator] Listening on :${PORT} -> ${UPSTREAM} (rotate every ${ROTATE_EVERY} reqs)`);
});
