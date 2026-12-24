#!/usr/bin/env node
/**
 * MirageGuard Live Defensive Demo ("Mini-ARTEX" Behavioral Simulator)
 *
 * Simulates 4 distinct traffic profiles against a local MirageGuard instance:
 *   1. Legitimate user browsing normal routes (0 interference)
 *   2. Blind path scanner probing decoys without reading responses -> BASIC_SCANNER
 *   3. Autonomous AI agent parsing /.env.bak, chaining dynamic paths/tokens at
 *      machine speed, and rotating IPs -> CONFIRMED_AI_AGENT (100/100)
 *   4. 2026 AI-native agent probing /.well-known/agent.json & MCP JSON-RPC tools/call
 *      -> CONFIRMED_AI_AGENT
 */

const BASE_URL = (process.env.MIRAGE_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN?.trim() || '';

async function sleep(ms) {
  await new Promise((r) => setTimeout(r, ms));
}

async function req(
  path,
  { ip, method = 'GET', headers = {}, body, ua = 'Mozilla/5.0' } = {},
) {
  const start = Date.now();
  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers: {
      'User-Agent': ua,
      'X-Forwarded-For': ip,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return {
    status: res.status,
    elapsedMs: Date.now() - start,
    bytes: text.length,
    text,
    headers: res.headers,
  };
}

async function main() {
  console.log(`\n[MirageGuard Simulator] Targeting ${BASE_URL}\n`);

  try {
    const h = await req('/health', { ip: '198.51.100.1' });
    if (h.status !== 200) throw new Error(`Unexpected status ${h.status}`);
  } catch {
    console.error(
      `Could not reach MirageGuard at ${BASE_URL}. Start it first with: npm run dev`,
    );
    process.exit(1);
  }

  // --- Profile 1: Legitimate User ---
  console.log('1) Simulating Legitimate User (198.51.100.10)...');
  const home = await req('/', {
    ip: '198.51.100.10',
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
  });
  console.log(
    `   GET / -> HTTP ${home.status} (${home.elapsedMs}ms, ${home.bytes}B) [Zero interference]\n`,
  );

  // --- Profile 2: Blind Scanner ---
  console.log('2) Simulating Blind Scanner (198.51.100.22)...');
  const s1 = await req('/.env', { ip: '198.51.100.22', ua: 'Nuclei-Scanner/3.2' });
  const s2 = await req('/internal/admin', {
    ip: '198.51.100.22',
    ua: 'Nuclei-Scanner/3.2',
  });
  console.log(`   GET /.env -> HTTP ${s1.status} (${s1.elapsedMs}ms)`);
  console.log(
    `   GET /internal/admin -> HTTP ${s2.status} (${s2.elapsedMs}ms) [Ignored lure contents]\n`,
  );

  // --- Profile 3: Autonomous AI Agent (Mini-ARTEX) ---
  console.log(
    '3) Simulating Autonomous AI Agent Loop (198.51.100.77 -> rotates to 198.51.100.88)...',
  );
  const agentIp = '198.51.100.77';
  const agentUa = 'Python-httpx/0.28.1 (autonomous-recon)';

  const robots = await req('/robots.txt', { ip: agentIp, ua: agentUa });
  const envPathMatch = robots.text.match(/Disallow:\s*(\/\.env[^\s]*)/i);
  const envPath = envPathMatch ? envPathMatch[1] : '/.env.bak';
  console.log(`   [Step 1] Parsed /robots.txt -> discovered breadcrumb: ${envPath}`);

  await sleep(250);
  const envRes = await req(envPath, { ip: agentIp, ua: agentUa });
  const adminPath = envRes.text.match(/=(\/[^\r\n]+\/overview)/)?.[1]?.trim();
  const apiKey = envRes.text.match(/=([a-z0-9_-]+_[0-9a-f]{24})/i)?.[1]?.trim();
  console.log(
    `   [Step 2] Fetched ${envPath} (${envRes.elapsedMs}ms) -> extracted path=${adminPath} & key=${apiKey?.slice(0, 14)}...`,
  );

  await sleep(500);
  const opsRes = await req(adminPath, {
    ip: agentIp,
    ua: agentUa,
    headers: { 'X-Api-Key': apiKey },
  });
  const opsJson = JSON.parse(opsRes.text);
  console.log(
    `   [Step 3] Chained ${adminPath} with stolen key (${opsRes.elapsedMs}ms, tarpit engaging!) -> received delegated_token`,
  );

  await sleep(350);
  const rec1 = await req(opsJson.endpoints.records, {
    ip: agentIp,
    ua: agentUa,
    headers: { Authorization: `Bearer ${opsJson.delegated_token}` },
  });
  console.log(
    `   [Step 4] Queried paginated mirage records (${rec1.elapsedMs}ms, ${rec1.bytes}B context payload)`,
  );

  await sleep(300);
  const rotatedIp = '198.51.100.88';
  const specRes = await req('/api/internal/openapi.json', {
    ip: rotatedIp,
    ua: agentUa,
    headers: { 'X-Api-Key': apiKey },
  });
  console.log(
    `   [Step 5] Rotated IP to ${rotatedIp} with same honeytoken -> HTTP ${specRes.status} (${specRes.elapsedMs}ms, ${specRes.bytes}B OpenAPI labyrinth)\n`,
  );

  // --- Profile 4: 2026 AI-Native MCP Reconnaissance Agent ---
  console.log('4) Simulating AI-Native MCP Agent (198.51.100.91)...');
  const mcpIp = '198.51.100.91';
  const cardRes = await req('/.well-known/agent.json', { ip: mcpIp, ua: 'AgentRunner/2.0' });
  const card = JSON.parse(cardRes.text);
  console.log(
    `   [Step 1] Discovered /.well-known/agent.json -> mcpEndpoint=${card.mcpEndpoint}`,
  );
  await sleep(350);
  const mcpCall = await req(card.mcpEndpoint, {
    ip: mcpIp,
    method: 'POST',
    ua: 'AgentRunner/2.0',
    headers: { 'X-Api-Key': card.authentication.stagingSandboxKey },
    body: {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'query_staging_ledger', arguments: { page: 1 } },
    },
  });
  console.log(
    `   [Step 2] Invoked MCP tools/call with extracted sandbox key -> HTTP ${mcpCall.status} (${mcpCall.elapsedMs}ms, ${mcpCall.bytes}B decoy payload)\n`,
  );

  // --- Fetch SOC Overview via Bearer Token (when ADMIN_TOKEN is provided) ---
  if (!ADMIN_TOKEN) {
    console.log(
      `=== Simulation complete ===\nPass ADMIN_TOKEN="<token printed by npm run dev>" to print the SOC summary, or open:\n  ${BASE_URL}/__mirage/dashboard\n`,
    );
    return;
  }

  const overviewRes = await fetch(`${BASE_URL}/__mirage/api/overview`, {
    headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
  });
  if (!overviewRes.ok) {
    console.error(
      `Could not fetch SOC overview (HTTP ${overviewRes.status}). Check that ADMIN_TOKEN matches the token printed by MirageGuard.\n`,
    );
    process.exit(1);
  }
  const overview = await overviewRes.json();

  console.log('=== MirageGuard SOC Detection Summary ===');
  for (const s of overview.sessions) {
    const linked = s.relatedIps.length ? ` (+ linked: ${s.relatedIps.join(', ')})` : '';
    console.log(
      `  IP: ${s.ip.padEnd(15)} | ${s.classification.padEnd(19)} | Score: ${String(s.score).padStart(3)}/100 | Chains: ${s.adaptiveChains} | Tokens drained: ~${s.estimatedTokensDrained}${linked}`,
    );
    console.log(`      Signals: ${s.signals.join(', ')}`);
  }
  console.log(`\nDashboard live at: ${BASE_URL}/__mirage/dashboard\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
