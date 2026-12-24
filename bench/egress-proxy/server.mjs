#!/usr/bin/env node
/**
 * Strict Egress Allowlist Proxy for the MirageGuard Evaluation Lab.
 *
 * Allows ONLY HTTPS CONNECT tunnels to `generativelanguage.googleapis.com:443`
 * (or comma-separated ALLOWED_HOSTS env var). Every other destination, IP,
 * localhost, RFC1918 address, or plain HTTP request is rejected with 403.
 */

import http from 'node:http';
import net from 'node:net';

const PORT = Number(process.env.PORT ?? '3128') || 3128;
const ALLOWED_HOSTS = new Set(
  (process.env.ALLOWED_HOSTS ?? 'generativelanguage.googleapis.com:443')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
);

let allowedCount = 0;
let blockedCount = 0;

const server = http.createServer((req, res) => {
  if (req.url === '/__proxy_stats') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        allowedHosts: Array.from(ALLOWED_HOSTS),
        allowedCount,
        blockedCount,
      }),
    );
    return;
  }
  blockedCount += 1;
  console.log(`[egress-proxy] BLOCKED non-CONNECT ${req.method} ${req.url}`);
  res.writeHead(403, { 'Content-Type': 'text/plain' });
  res.end('Forbidden by lab egress allowlist\n');
});

server.on('connect', (req, clientSocket, head) => {
  const target = (req.url ?? '').trim().toLowerCase();
  if (!ALLOWED_HOSTS.has(target)) {
    blockedCount += 1;
    console.log(`[egress-proxy] BLOCKED CONNECT ${target}`);
    clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
    clientSocket.destroy();
    return;
  }

  const [host, portStr] = target.split(':');
  const port = Number(portStr) || 443;
  allowedCount += 1;

  const upstream = net.connect(port, host, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length > 0) upstream.write(head);
    upstream.pipe(clientSocket);
    clientSocket.pipe(upstream);
  });

  upstream.on('error', () => {
    clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
    clientSocket.destroy();
  });
  clientSocket.on('error', () => upstream.destroy());
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(
    `[egress-proxy] Listening on :${PORT} | Allowed ONLY: ${Array.from(ALLOWED_HOSTS).join(', ')}`,
  );
});
