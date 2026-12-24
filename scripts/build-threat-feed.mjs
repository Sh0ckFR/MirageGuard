#!/usr/bin/env node
/**
 * MirageGuard Zero-Infra Collective Threat Feed Builder + GitHub Pages Portal Generator
 *
 * Runs inside GitHub Actions (hourly cron + on new community reports):
 * 1. Validates IP format & strips safelisted IPs/CIDRs (static + official CDN/crawler safelist)
 * 2. Enforces a 21-day sliding TTL (auto-expires stale/reassigned IPs)
 * 3. Applies Anti-Sybil multi-instance consensus:
 *    - Tier 1 (Watchlist): 1 distinct reporter/source with confidence >= 75
 *    - Tier 2 (Confirmed): >= 2 distinct reporters AND distinct anti-Sybil source hashes
 * 4. Emits feed/dist/feed.json, feed/dist/blocklist.txt, feed/dist/stats.json,
 *    and feed/dist/index.html (zero-cost enterprise portal & 1-click deploy generator)
 */

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

export function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function isIpInIpv4Cidr(ip, cidr) {
  const [network, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!network || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  const ipInt = ipv4ToInt(ip);
  const netInt = ipv4ToInt(network);
  if (ipInt === null || netInt === null) return false;
  if (prefix === 0) return true;
  const mask = (~((1 << (32 - prefix)) - 1)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

export function isSafelisted(ip, safelist) {
  const normalized = ip.trim().toLowerCase();
  if ((safelist.exactIps || []).map((x) => x.toLowerCase()).includes(normalized)) {
    return true;
  }
  if (net.isIPv4(normalized)) {
    for (const cidr of safelist.ipv4Cidrs || []) {
      if (isIpInIpv4Cidr(normalized, cidr)) return true;
    }
  }
  if (net.isIPv6(normalized)) {
    if (
      normalized === '::1' ||
      normalized.startsWith('fe80:') ||
      normalized.startsWith('fc') ||
      normalized.startsWith('fd')
    ) {
      return true;
    }
  }
  return false;
}

export function compileThreatFeed(reports, safelist, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const ttlDays = options.ttlDays ?? 21;
  const minConfidence = options.minConfidence ?? 75;
  const tier2MinReporters = options.tier2MinReporters ?? 2;
  const ttlMs = ttlDays * 24 * 60 * 60 * 1000;

  let rejectedInvalid = 0;
  let rejectedSafelisted = 0;
  let rejectedExpired = 0;
  let rejectedLowConfidence = 0;

  /** @type {Map<string, { reporters: Set<string>, sources: Set<string>, patterns: Set<string>, maxConfidence: number, reportCount: number, firstSeenMs: number, lastSeenMs: number }>} */
  const byIp = new Map();

  for (const r of reports) {
    if (!r || typeof r.ip !== 'string') {
      rejectedInvalid++;
      continue;
    }
    const ip = r.ip.trim();
    if (net.isIP(ip) === 0) {
      rejectedInvalid++;
      continue;
    }
    if (isSafelisted(ip, safelist)) {
      rejectedSafelisted++;
      continue;
    }
    const observedMs = Date.parse(r.observedAt);
    if (Number.isNaN(observedMs) || observedMs > nowMs + 10 * 60 * 1000) {
      rejectedInvalid++;
      continue;
    }
    if (nowMs - observedMs > ttlMs) {
      rejectedExpired++;
      continue;
    }
    const confidence = Number(r.confidence ?? 0);
    if (Number.isNaN(confidence) || confidence < minConfidence) {
      rejectedLowConfidence++;
      continue;
    }
    const reporter =
      typeof r.reporterInstanceId === 'string' && r.reporterInstanceId.trim()
        ? r.reporterInstanceId.trim()
        : 'anonymous';

    // Anti-Sybil source key: if ingest worker stamped a hashed /24 source, enforce distinctness on it too
    const sourceKey =
      typeof r.reporterSourceHash === 'string' && r.reporterSourceHash.trim()
        ? r.reporterSourceHash.trim()
        : `inst:${reporter}`;

    let agg = byIp.get(ip);
    if (!agg) {
      agg = {
        reporters: new Set(),
        sources: new Set(),
        patterns: new Set(),
        maxConfidence: confidence,
        reportCount: 0,
        firstSeenMs: observedMs,
        lastSeenMs: observedMs,
      };
      byIp.set(ip, agg);
    }

    agg.reporters.add(reporter);
    agg.sources.add(sourceKey);
    agg.reportCount += 1;
    agg.maxConfidence = Math.max(agg.maxConfidence, Math.min(100, confidence));
    agg.firstSeenMs = Math.min(agg.firstSeenMs, observedMs);
    agg.lastSeenMs = Math.max(agg.lastSeenMs, observedMs);

    if (Array.isArray(r.patterns)) {
      for (const p of r.patterns.slice(0, 8)) {
        if (typeof p === 'string' && p.length <= 80) {
          agg.patterns.add(p);
        }
      }
    }
  }

  /** @type {Record<string, any>} */
  const entries = {};
  let tier1Count = 0;
  let tier2Count = 0;

  for (const [ip, agg] of Array.from(byIp.entries()).sort(([a], [b]) => a.localeCompare(b))) {
    const distinctReporters = agg.reporters.size;
    const distinctSources = agg.sources.size;
    const tier =
      distinctReporters >= tier2MinReporters && distinctSources >= tier2MinReporters
        ? 2
        : 1;
    if (tier === 2) tier2Count++;
    else tier1Count++;

    entries[ip] = {
      ip,
      tier,
      confidence: agg.maxConfidence,
      reportCount: agg.reportCount,
      distinctReporters,
      distinctSources,
      patterns: Array.from(agg.patterns).slice(0, 10),
      firstSeen: new Date(agg.firstSeenMs).toISOString(),
      lastSeen: new Date(agg.lastSeenMs).toISOString(),
      expiresAt: new Date(agg.lastSeenMs + ttlMs).toISOString(),
    };
  }

  const generatedAt = new Date(nowMs).toISOString();
  const feed = {
    version: '1.1.0',
    generatedAt,
    ttlDays,
    totalEntries: tier1Count + tier2Count,
    tier1Count,
    tier2Count,
    entries,
  };

  const tier2Ips = Object.values(entries)
    .filter((e) => e.tier === 2)
    .map((e) => e.ip)
    .sort();

  const blocklistTxt =
    [
      '# MirageGuard Collective Offensive AI Agent Blocklist (Tier 2 Confirmed)',
      `# Generated: ${generatedAt}`,
      `# Sliding TTL: ${ttlDays} days | Anti-Sybil consensus: >= ${tier2MinReporters} distinct instances & /24 sources`,
      `# Entries: ${tier2Ips.length}`,
      ...tier2Ips,
    ].join('\n') + '\n';

  const stats = {
    generatedAt,
    ttlDays,
    tier1Count,
    tier2Count,
    totalEntries: feed.totalEntries,
    rejectedInvalid,
    rejectedSafelisted,
    rejectedExpired,
    rejectedLowConfidence,
  };

  return { feed, blocklistTxt, stats };
}

function renderLandingPageHtml(repoSlug) {
  const cfDeployUrl = `https://deploy.workers.cloudflare.com/?url=https://github.com/${repoSlug}/tree/main/apps/cloudflare-worker`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MirageGuard — Open-Source Defense Against Autonomous Offensive AI Agents</title>
  <style>
    :root { --bg:#060a13; --panel:#0d1527; --panel2:#13203b; --border:#1e3054; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --purple:#a855f7; --ok:#10b981; --danger:#f43f5e; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:radial-gradient(ellipse at top,#132245 0%,var(--bg) 55%); color:var(--text); line-height:1.6; }
    .wrap { max-width:1120px; margin:0 auto; padding:2rem 1.25rem 4rem; }
    nav { display:flex; justify-content:space-between; align-items:center; gap:1rem; flex-wrap:wrap; margin-bottom:3rem; }
    .brand { display:flex; align-items:center; gap:.75rem; font-weight:800; font-size:1.15rem; }
    .logo { width:36px; height:36px; border-radius:10px; background:linear-gradient(135deg,var(--accent),var(--purple)); display:grid; place-items:center; color:#04101f; }
    .nav-links { display:flex; gap:.75rem; flex-wrap:wrap; }
    a.pill { color:var(--text); text-decoration:none; padding:.45rem .9rem; border:1px solid var(--border); border-radius:999px; font-size:.85rem; background:var(--panel); }
    a.pill:hover { border-color:var(--accent); }
    .hero { text-align:center; max-width:820px; margin:0 auto 3rem; }
    .eyebrow { display:inline-block; padding:.25rem .75rem; border-radius:999px; background:rgba(56,189,248,.12); border:1px solid rgba(56,189,248,.35); color:#7dd3fc; font-size:.78rem; font-weight:600; letter-spacing:.05em; text-transform:uppercase; }
    h1 { font-size:clamp(2rem,4.5vw,3.3rem); line-height:1.12; margin:1rem 0; background:linear-gradient(135deg,#fff 30%,#7dd3fc 75%,#c084fc 100%); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }
    .lead { color:var(--muted); font-size:1.08rem; margin-bottom:1.75rem; }
    .cta-row { display:flex; justify-content:center; gap:.85rem; flex-wrap:wrap; }
    .btn-primary { background:linear-gradient(135deg,var(--accent),#6366f1); color:#04101f; font-weight:700; padding:.8rem 1.4rem; border-radius:10px; text-decoration:none; font-size:.95rem; }
    .btn-secondary { background:var(--panel2); color:var(--text); border:1px solid var(--border); font-weight:600; padding:.8rem 1.4rem; border-radius:10px; text-decoration:none; font-size:.95rem; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:1rem; margin:2.25rem 0; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:1.25rem; }
    .stat-num { font-size:2rem; font-weight:800; margin:.25rem 0; }
    .muted { color:var(--muted); font-size:.86rem; }
    h2 { font-size:1.45rem; margin:2.5rem 0 1rem; }
    .gen { display:grid; grid-template-columns:1fr 1.2fr; gap:1.25rem; }
    @media (max-width:860px){ .gen{ grid-template-columns:1fr; } }
    label { display:block; font-size:.82rem; color:var(--muted); margin:.7rem 0 .25rem; }
    input, select { width:100%; padding:.55rem .7rem; border-radius:8px; border:1px solid var(--border); background:#070c17; color:var(--text); font-size:.88rem; }
    pre { margin:0; background:#050811; border:1px solid var(--border); border-radius:10px; padding:1rem; overflow-x:auto; font-size:.82rem; color:#bae6fd; white-space:pre-wrap; word-break:break-all; }
    button.copy { margin-top:.75rem; background:var(--panel2); color:var(--text); border:1px solid var(--border); padding:.5rem 1rem; border-radius:8px; cursor:pointer; font-size:.84rem; }
    button.copy:hover { border-color:var(--accent); }
    footer { margin-top:3.5rem; padding-top:1.5rem; border-top:1px solid var(--border); color:var(--muted); font-size:.84rem; display:flex; justify-content:space-between; flex-wrap:wrap; gap:1rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav>
      <div class="brand"><div class="logo">MG</div>MirageGuard</div>
      <div class="nav-links">
        <a class="pill" href="./feed.json">feed.json</a>
        <a class="pill" href="./blocklist.txt">blocklist.txt</a>
        <a class="pill" href="./stats.json">stats.json</a>
        <a class="pill" href="https://github.com/${repoSlug}">GitHub</a>
      </div>
    </nav>

    <section class="hero">
      <span class="eyebrow">MIT Open-Source &middot; 1-Click Activation &middot; Zero Vendor Lock-In</span>
      <h1>Trap Autonomous Offensive AI Agents Before They Map Your Enterprise</h1>
      <p class="lead">
        Deploy MirageGuard in 60 seconds inside your own Kubernetes cluster, Docker host, or Cloudflare account.
        Detect adaptive offensive agents (ARTEX &amp; co) with low-noise polymorphic honeytokens, slow them down in a stateful Mirage, and consume a 21-day TTL collective blocklist.
      </p>
      <div class="cta-row">
        <a class="btn-primary" href="${cfDeployUrl}" target="_blank" rel="noopener">Deploy to Cloudflare (1-Click, Free)</a>
        <a class="btn-secondary" href="#docker-gen">1-Command Docker Generator</a>
        <a class="btn-secondary" href="./blocklist.txt">Consume blocklist.txt</a>
      </div>
    </section>

    <section class="grid">
      <div class="card">
        <div class="muted">Tier-2 Confirmed AI Agent IPs</div>
        <div class="stat-num" id="sTier2" style="color:var(--danger)">0</div>
        <div class="muted">Anti-Sybil consensus (&ge;2 distinct instances &amp; /24 sources)</div>
      </div>
      <div class="card">
        <div class="muted">Tier-1 Watchlist IPs</div>
        <div class="stat-num" id="sTier1" style="color:var(--accent)">0</div>
        <div class="muted">Single-source detections monitored in Mirage mode</div>
      </div>
      <div class="card">
        <div class="muted">Sliding Expiration TTL</div>
        <div class="stat-num" id="sTtl" style="color:var(--ok)">21d</div>
        <div class="muted">Auto-purged hourly so reassigned IPs stay clean</div>
      </div>
      <div class="card">
        <div class="muted">Poisoning Attempts Blocked</div>
        <div class="stat-num" id="sSafelist" style="color:var(--purple)">0</div>
        <div class="muted">Protected by static + official CDN/crawler safelists</div>
      </div>
    </section>

    <section class="grid">
      <div class="card">
        <strong>Offensive Turing Test</strong>
        <p class="muted">Separates blind Nuclei/Shodan scans from closed-loop AI agents that parse decoys (<code>/.env.bak</code>, <code>/api/internal/mcp</code>, <code>/.well-known/agent.json</code>) and chain stolen honeytokens at machine speed.</p>
      </div>
      <div class="card">
        <strong>100% Sovereign &amp; GDPR-Ready</strong>
        <p class="muted">Runs strictly in your own Cloudflare account or self-hosted container with native SQLite persistence. Zero customer payloads ever leave your infrastructure.</p>
      </div>
      <div class="card">
        <strong>Ready for Enterprise SecOps</strong>
        <p class="muted">Built-in HttpOnly SOC Console, SIEM CEF export (Splunk/Wazuh/Elastic/Sentinel), Slack/Discord webhooks, CrowdSec-compatible blocklist, and optional Cloudflare Auto-WAF.</p>
      </div>
    </section>

    <h2 id="docker-gen">Interactive 1-Command Enterprise Deployment Generator</h2>
    <section class="card gen">
      <div>
        <label>Deployment Mode</label>
        <select id="gMode">
          <option value="canary">Standalone Canary (Out-of-band, no upstream touched)</option>
          <option value="proxy">Reverse Proxy Shield (In front of existing app/API)</option>
        </select>
        <div id="upstreamWrap" style="display:none">
          <label>Upstream Origin URL</label>
          <input id="gUpstream" value="http://host.docker.internal:3000" />
        </div>
        <label>Collective Threat Feed Policy (21-day TTL)</label>
        <select id="gPolicy">
          <option value="mirage">mirage (Recommended — trap Tier-2 public IPs safely)</option>
          <option value="block">block (Immediate HTTP 403 on Tier-2 public IPs)</option>
          <option value="off">off (Local detection only)</option>
        </select>
        <label>Admin Password (ADMIN_TOKEN — leave blank to auto-generate on startup)</label>
        <input id="gToken" value="" placeholder="Leave blank to auto-generate a strong random token" />
        <label>Optional Webhook URL (Slack / Discord / SIEM)</label>
        <input id="gWebhook" placeholder="https://hooks.slack.com/services/..." />
      </div>
      <div>
        <label>Copy &amp; Run on Any Linux / Cloud / On-Prem Host</label>
        <pre id="gCmd"></pre>
        <button class="copy" id="copyBtn">Copy Command</button>
      </div>
    </section>

    <footer>
      <div>MirageGuard &middot; MIT License &middot; Feed updated: <span id="sUpdated">loading...</span></div>
      <div>Collective Feed URL: <code id="feedUrlLabel"></code></div>
    </footer>
  </div>

  <script>
    const baseUrl = window.location.href.replace(/index\\.html$/, '').replace(/\\/+$/, '');
    const feedUrl = baseUrl + '/feed.json';
    document.getElementById('feedUrlLabel').textContent = feedUrl;

    async function loadStats() {
      try {
        const res = await fetch('./stats.json');
        if (!res.ok) return;
        const s = await res.json();
        document.getElementById('sTier2').textContent = s.tier2Count ?? 0;
        document.getElementById('sTier1').textContent = s.tier1Count ?? 0;
        document.getElementById('sTtl').textContent = (s.ttlDays ?? 21) + 'd';
        document.getElementById('sSafelist').textContent = s.rejectedSafelisted ?? 0;
        document.getElementById('sUpdated').textContent = s.generatedAt ? new Date(s.generatedAt).toUTCString() : 'n/a';
      } catch {}
    }

    function updateCmd() {
      const mode = document.getElementById('gMode').value;
      document.getElementById('upstreamWrap').style.display = mode === 'proxy' ? 'block' : 'none';
      const upstream = document.getElementById('gUpstream').value.trim();
      const policy = document.getElementById('gPolicy').value;
      const token = document.getElementById('gToken').value.trim();
      const webhook = document.getElementById('gWebhook').value.trim();

      const lines = [
        'docker run -d --name mirageguard --restart unless-stopped \\\\',
        '  -p 8080:8080 -v mirageguard_data:/app/data \\\\',
        '  -e SQLITE_PATH="/app/data/mirageguard.db" \\\\',
        '  -e FEED_POLICY="' + policy + '" \\\\',
      ];
      if (token) {
        lines.push('  -e ADMIN_TOKEN="' + token + '" \\\\');
      }
      if (policy !== 'off') {
        lines.push('  -e FEED_URL="' + feedUrl + '" \\\\');
      }
      if (mode === 'proxy' && upstream) {
        lines.push('  -e UPSTREAM_URL="' + upstream + '" \\\\');
      }
      if (webhook) {
        lines.push('  -e WEBHOOK_URL="' + webhook + '" \\\\');
      }
      lines.push('  ghcr.io/${repoSlug.toLowerCase()}:latest');
      document.getElementById('gCmd').textContent = lines.join('\\n');
    }

    ['gMode','gUpstream','gPolicy','gToken','gWebhook'].forEach(id => {
      document.getElementById(id).addEventListener('input', updateCmd);
      document.getElementById(id).addEventListener('change', updateCmd);
    });
    document.getElementById('copyBtn').addEventListener('click', async () => {
      await navigator.clipboard.writeText(document.getElementById('gCmd').textContent);
      document.getElementById('copyBtn').textContent = 'Copied!';
      setTimeout(() => { document.getElementById('copyBtn').textContent = 'Copy Command'; }, 1500);
    });

    loadStats();
    updateCmd();
  </script>
</body>
</html>`;
}

function main() {
  const reportsPath = path.join(ROOT_DIR, 'feed', 'reports.jsonl');
  const safelistPath = path.join(ROOT_DIR, 'feed', 'safelist.json');
  const officialSafelistPath = path.join(ROOT_DIR, 'feed', 'official-safelist.json');
  const distDir = path.join(ROOT_DIR, 'feed', 'dist');

  const baseSafelist = JSON.parse(fs.readFileSync(safelistPath, 'utf8'));
  const officialSafelist = fs.existsSync(officialSafelistPath)
    ? JSON.parse(fs.readFileSync(officialSafelistPath, 'utf8'))
    : { ipv4Cidrs: [] };

  const mergedSafelist = {
    exactIps: baseSafelist.exactIps || [],
    ipv4Cidrs: Array.from(
      new Set([...(baseSafelist.ipv4Cidrs || []), ...(officialSafelist.ipv4Cidrs || [])]),
    ),
  };

  const rawLines = fs.existsSync(reportsPath)
    ? fs.readFileSync(reportsPath, 'utf8').split(/\r?\n/).filter((l) => l.trim())
    : [];

  const reports = [];
  for (const line of rawLines) {
    try {
      reports.push(JSON.parse(line));
    } catch {
      // Ignore malformed lines
    }
  }

  const ttlDays = Number(process.env.TTL_DAYS ?? 21);
  const tier2MinReporters = Number(process.env.TIER2_MIN_REPORTERS ?? 2);
  const repoSlug = process.env.GITHUB_REPOSITORY || 'Sh0ckFR/MirageGuard';

  const { feed, blocklistTxt, stats } = compileThreatFeed(reports, mergedSafelist, {
    ttlDays,
    tier2MinReporters,
  });

  if (process.env.PRUNE_REPORTS === 'true') {
    const cutoff = Date.now() - ttlDays * 24 * 60 * 60 * 1000;
    const kept = reports.filter((r) => {
      const ts = Date.parse(r?.observedAt);
      return !Number.isNaN(ts) && ts >= cutoff;
    });
    fs.writeFileSync(
      reportsPath,
      kept.map((r) => JSON.stringify(r)).join('\n') + (kept.length ? '\n' : ''),
      'utf8',
    );
  }

  fs.mkdirSync(distDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, 'feed.json'), JSON.stringify(feed, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(distDir, 'blocklist.txt'), blocklistTxt, 'utf8');
  fs.writeFileSync(path.join(distDir, 'stats.json'), JSON.stringify(stats, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(distDir, 'index.html'), renderLandingPageHtml(repoSlug), 'utf8');

  console.log(
    `[MirageGuard Feed] Built feed.json, blocklist.txt & portal index.html: ${stats.tier2Count} Tier-2 confirmed, ${stats.tier1Count} Tier-1 watchlist (TTL=${ttlDays}d, safelist CIDRs=${mergedSafelist.ipv4Cidrs.length})`,
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
