export function renderLoginHtml(adminPath: string, errorMessage?: string): string {
  const errBlock = errorMessage
    ? `<div style="background:rgba(244,63,94,.16);border:1px solid rgba(244,63,94,.45);color:#fda4af;padding:.65rem .85rem;border-radius:8px;font-size:.84rem;margin-bottom:1rem;">${errorMessage}</div>`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MirageGuard SOC — Sign In</title>
</head>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:radial-gradient(circle at top right,#111c36 0%,#070b14 55%);color:#e2e8f0;">
  <form method="POST" action="${adminPath}/login" style="width:100%;max-width:400px;background:#0e1628;border:1px solid #1f2e4d;border-radius:16px;padding:2rem;">
    <div style="display:flex;align-items:center;gap:.75rem;margin-bottom:1.25rem;">
      <div style="width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#38bdf8,#a855f7);display:grid;place-items:center;font-weight:800;color:#04101f;">MG</div>
      <div>
        <h1 style="margin:0;font-size:1.15rem;">MirageGuard SOC Console</h1>
        <small style="color:#8aa0c2;">Authenticate with your ADMIN_TOKEN</small>
      </div>
    </div>
    ${errBlock}
    <label style="display:block;font-size:.82rem;color:#94a3b8;margin-bottom:.4rem;">Admin Token</label>
    <input name="token" type="password" required autofocus autocomplete="current-password"
      style="width:100%;box-sizing:border-box;padding:.65rem .8rem;border-radius:8px;border:1px solid #1f2e4d;background:#070b14;color:#e2e8f0;font-size:.92rem;margin-bottom:1rem;" />
    <button type="submit"
      style="width:100%;padding:.7rem;border:none;border-radius:8px;background:linear-gradient(135deg,#38bdf8,#6366f1);color:#04101f;font-weight:700;font-size:.92rem;cursor:pointer;">
      Sign In (HttpOnly Session)
    </button>
    <p style="margin:1rem 0 0;font-size:.76rem;color:#64748b;text-align:center;">
      Session token is stored in an HttpOnly SameSite=Strict cookie — never left in URLs.
    </p>
  </form>
</body>
</html>`;
}

export function renderDashboardHtml(adminPath: string): string {
  const escapedPath = adminPath.replace(/'/g, "\\'");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MirageGuard — Offensive AI Agent Defense Console</title>
  <style>
    :root {
      --bg: #070b14;
      --panel: #0e1628;
      --panel-2: #131f38;
      --border: #1f2e4d;
      --text: #e2e8f0;
      --muted: #8aa0c2;
      --accent: #38bdf8;
      --danger: #f43f5e;
      --warn: #f59e0b;
      --ok: #10b981;
      --purple: #a855f7;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: radial-gradient(circle at top right, #111c36 0%, var(--bg) 52%);
      color: var(--text);
      min-height: 100vh;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      padding: 1.1rem 1.75rem;
      border-bottom: 1px solid var(--border);
      background: rgba(14, 22, 40, 0.85);
      backdrop-filter: blur(8px);
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .brand { display: flex; align-items: center; gap: .75rem; }
    .logo {
      width: 34px; height: 34px; border-radius: 10px;
      background: linear-gradient(135deg, var(--accent), var(--purple));
      display: grid; place-items: center; font-weight: 800; color: #04101f;
      box-shadow: 0 0 20px rgba(56, 189, 248, 0.35);
    }
    .brand h1 { margin: 0; font-size: 1.1rem; letter-spacing: .02em; }
    .brand small { display: block; color: var(--muted); font-size: .78rem; }
    .actions { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; }
    button, a.btn {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: .45rem .85rem;
      font-size: .82rem;
      cursor: pointer;
      text-decoration: none;
      transition: border-color .15s, background .15s;
    }
    button:hover, a.btn:hover { border-color: var(--accent); background: #192949; }
    main { max-width: 1380px; margin: 0 auto; padding: 1.5rem; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.1rem 1.25rem;
    }
    .kpi-label { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .06em; }
    .kpi-val { font-size: 1.75rem; font-weight: 700; margin-top: .35rem; }
    .kpi-sub { color: var(--muted); font-size: .78rem; margin-top: .25rem; }
    .layout {
      display: grid;
      grid-template-columns: 1.15fr 1fr;
      gap: 1.25rem;
    }
    @media (max-width: 980px) { .layout { grid-template-columns: 1fr; } }
    h2 { margin: 0 0 .9rem; font-size: 1rem; display: flex; align-items: center; justify-content: space-between; }
    table { width: 100%; border-collapse: collapse; font-size: .84rem; }
    th, td { text-align: left; padding: .65rem .55rem; border-bottom: 1px solid rgba(31, 46, 77, .65); }
    th { color: var(--muted); font-weight: 600; font-size: .75rem; text-transform: uppercase; letter-spacing: .05em; }
    tbody tr { cursor: pointer; transition: background .12s; }
    tbody tr:hover, tbody tr.selected { background: rgba(56, 189, 248, 0.08); }
    .badge {
      display: inline-block;
      padding: .2rem .5rem;
      border-radius: 999px;
      font-size: .72rem;
      font-weight: 700;
      letter-spacing: .03em;
    }
    .b-CONFIRMED_AI_AGENT { background: rgba(244, 63, 94, .18); color: #fda4af; border: 1px solid rgba(244, 63, 94, .45); }
    .b-SUSPECTED_AI_AGENT { background: rgba(245, 158, 11, .18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, .45); }
    .b-HUMAN_PROBE { background: rgba(168, 85, 247, .18); color: #d8b4fe; border: 1px solid rgba(168, 85, 247, .45); }
    .b-BASIC_SCANNER { background: rgba(56, 189, 248, .15); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, .4); }
    .b-BENIGN { background: rgba(16, 185, 129, .15); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, .4); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; }
    .pill-list { display: flex; flex-wrap: wrap; gap: .4rem; margin: .6rem 0 1rem; }
    .pill {
      background: var(--panel-2);
      border: 1px solid var(--border);
      padding: .2rem .5rem;
      border-radius: 6px;
      font-size: .74rem;
      color: #cbd5e1;
    }
    .timeline { display: flex; flex-direction: column; gap: .6rem; max-height: 520px; overflow-y: auto; padding-right: .25rem; }
    .ev {
      background: var(--panel-2);
      border-left: 3px solid var(--accent);
      border-radius: 8px;
      padding: .65rem .8rem;
      font-size: .81rem;
    }
    .ev.adaptive { border-left-color: var(--danger); }
    .ev-top { display: flex; justify-content: space-between; gap: .5rem; align-items: center; }
    .ev-meta { color: var(--muted); font-size: .74rem; margin-top: .3rem; }
    .empty { color: var(--muted); text-align: center; padding: 2rem 1rem; font-size: .88rem; }
    .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--ok); margin-right: .35rem; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="logo">MG</div>
      <div>
        <h1>MirageGuard SOC Console</h1>
        <small id="modeLine"><span class="dot"></span>Active Deception &amp; Offensive AI Agent Defense</small>
      </div>
    </div>
    <div class="actions">
      <a class="btn" id="blocklistLink" target="_blank">blocklist.txt</a>
      <a class="btn" id="cefLink" target="_blank">SIEM CEF</a>
      <a class="btn" id="reportsLink" target="_blank">reports.jsonl</a>
      <button id="refreshBtn">Refresh</button>
      <form method="POST" action="${adminPath}/logout" style="margin:0"><button type="submit">Sign Out</button></form>
    </div>
  </header>

  <main>
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Confirmed AI Agents</div>
        <div class="kpi-val" id="kConfirmed" style="color:var(--danger)">0</div>
        <div class="kpi-sub" id="kSuspected">0 suspected &middot; 0 scanners</div>
      </div>
      <div class="card">
        <div class="kpi-label">Mirage Engagements</div>
        <div class="kpi-val" id="kMirage" style="color:var(--accent)">0</div>
        <div class="kpi-sub" id="kProxied">0 legitimate requests proxied</div>
      </div>
      <div class="card">
        <div class="kpi-label">Attacker Tokens Drained</div>
        <div class="kpi-val" id="kTokens" style="color:var(--purple)">0</div>
        <div class="kpi-sub" id="kStall">0.0s total tarpit stall time</div>
      </div>
      <div class="card">
        <div class="kpi-label">Active Honeytokens</div>
        <div class="kpi-val" id="kTokensActive" style="color:var(--warn)">0</div>
        <div class="kpi-sub" id="kTokensReused">0 reused across probes</div>
      </div>
      <div class="card">
        <div class="kpi-label">Collective Feed (21d TTL)</div>
        <div class="kpi-val" id="kFeedCount" style="color:var(--ok)">0</div>
        <div class="kpi-sub" id="kFeedPolicy">Policy: mirage</div>
      </div>
    </section>

    <section class="layout">
      <div class="card">
        <h2>
          <span>Tracked Attackers &amp; Offensive Turing Test</span>
          <span style="font-size:.75rem;color:var(--muted)" id="lastUpdated">Loading...</span>
        </h2>
        <div style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>Source IP</th>
                <th>Classification</th>
                <th>Score</th>
                <th>Chains / Tokens</th>
                <th>Drained</th>
              </tr>
            </thead>
            <tbody id="sessionsBody">
              <tr><td colspan="5" class="empty">No trapped sessions yet. Run <code>npm run simulate</code> to demo!</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2><span>Kill-Chain Replay &amp; Telemetry</span><span class="mono" id="selectedIp" style="color:var(--accent)"></span></h2>
        <div id="detailPane" class="empty">
          Select a session on the left to inspect its Offensive Turing Test signals, reaction latencies, honeytokens, and full attack replay.
        </div>
      </div>
    </section>
  </main>

  <script>
    const ADMIN_PATH = '${escapedPath}';
    let selectedId = null;
    let latestSessions = [];

    document.getElementById('blocklistLink').href = ADMIN_PATH + '/api/blocklist.txt';
    document.getElementById('cefLink').href = ADMIN_PATH + '/api/events.cef';
    document.getElementById('reportsLink').href = ADMIN_PATH + '/api/reports.jsonl';

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    function renderDetail(session) {
      const pane = document.getElementById('detailPane');
      document.getElementById('selectedIp').textContent = session ? session.ip : '';
      if (!session) {
        pane.className = 'empty';
        pane.innerHTML = 'Select a session on the left to inspect its attack replay.';
        return;
      }
      pane.className = '';
      const related = session.relatedIps && session.relatedIps.length
        ? '<div class="kpi-sub" style="margin-bottom:.5rem;color:#fda4af">Cross-IP Pivot Linked IPs: <span class="mono">' + esc(session.relatedIps.join(', ')) + '</span></div>'
        : '';
      const signals = (session.signals || []).map(s => '<span class="pill">' + esc(s) + '</span>').join('');
      const events = (session.events || []).slice().reverse().map(ev => {
        const react = typeof ev.reactionTimeMs === 'number'
          ? ' &middot; Reaction: <strong>' + (ev.reactionTimeMs / 1000).toFixed(2) + 's</strong>'
          : '';
        const tok = ev.honeytokenMatched
          ? ' &middot; <span style="color:#fcd34d">Honeytoken: ' + esc(ev.honeytokenMatched.slice(0, 26)) + '</span>'
          : '';
        const notes = (ev.notes || []).map(n => '<div>&rarr; ' + esc(n) + '</div>').join('');
        return '<div class="ev ' + (ev.adaptiveChain ? 'adaptive' : '') + '">'
          + '<div class="ev-top"><span class="mono"><strong>' + esc(ev.method) + '</strong> ' + esc(ev.path) + '</span>'
          + '<span class="mono" style="color:var(--muted)">' + new Date(ev.timestamp).toLocaleTimeString() + '</span></div>'
          + '<div class="ev-meta">Scenario: ' + esc(ev.scenario) + react + ' &middot; Tarpit: ' + ev.tarpitMs + 'ms &middot; ~' + ev.estimatedTokens + ' tokens' + tok + '</div>'
          + (notes ? '<div class="ev-meta" style="color:#cbd5e1">' + notes + '</div>' : '')
          + '</div>';
      }).join('');

      pane.innerHTML =
        '<div style="display:flex;align-items:center;gap:.6rem;flex-wrap:wrap;margin-bottom:.4rem">'
        + '<span class="badge b-' + esc(session.classification) + '">' + esc(session.classification) + '</span>'
        + '<span class="mono">Score: ' + session.score + '/100</span>'
        + '<span class="mono" style="color:var(--muted)">UA: ' + esc((session.userAgent || '').slice(0, 48)) + '</span>'
        + '</div>'
        + related
        + '<div class="pill-list">' + (signals || '<span class="pill">No elevated signals</span>') + '</div>'
        + '<div class="timeline">' + (events || '<div class="empty">No events recorded.</div>') + '</div>';
    }

    async function refresh() {
      try {
        const res = await fetch(ADMIN_PATH + '/api/overview', { credentials: 'same-origin' });
        if (res.status === 401) { window.location.reload(); return; }
        if (!res.ok) return;
        const data = await res.json();
        latestSessions = data.sessions || [];

        const confirmed = latestSessions.filter(s => s.classification === 'CONFIRMED_AI_AGENT').length;
        const suspected = latestSessions.filter(s => s.classification === 'SUSPECTED_AI_AGENT').length;
        const scanners = latestSessions.filter(s => s.classification === 'BASIC_SCANNER').length;

        document.getElementById('kConfirmed').textContent = confirmed;
        document.getElementById('kSuspected').textContent = suspected + ' suspected · ' + scanners + ' scanners';
        document.getElementById('kMirage').textContent = data.metrics.mirageRequests;
        document.getElementById('kProxied').textContent = data.metrics.proxiedRequests + ' legitimate requests proxied';
        document.getElementById('kTokens').textContent = '~' + data.metrics.estimatedTokensDrained.toLocaleString();
        document.getElementById('kStall').textContent = (data.metrics.totalTarpitMs / 1000).toFixed(1) + 's total tarpit stall time';

        const reusedTokens = (data.honeytokens || []).filter(h => h.useCount > 0).length;
        document.getElementById('kTokensActive').textContent = (data.honeytokens || []).length;
        document.getElementById('kTokensReused').textContent = reusedTokens + ' reused across probes';

        document.getElementById('kFeedCount').textContent = data.feed ? data.feed.totalEntries : 0;
        document.getElementById('kFeedPolicy').textContent = 'Policy: ' + data.config.feedPolicy + (data.feed ? ' (' + data.feed.tier2Count + ' Tier-2)' : ' (local only)');
        document.getElementById('modeLine').innerHTML = '<span class="dot"></span>Mode: ' + esc(data.config.mode) + ' · Breadcrumbs: ' + (data.config.injectBreadcrumbs ? 'ON' : 'OFF') + (data.config.hybridAi ? ' · Hybrid AI: ON' : '');
        document.getElementById('lastUpdated').textContent = 'Updated ' + new Date().toLocaleTimeString();

        const tbody = document.getElementById('sessionsBody');
        if (!latestSessions.length) {
          tbody.innerHTML = '<tr><td colspan="5" class="empty">No trapped sessions yet. Run <code>npm run simulate</code> to demo!</td></tr>';
        } else {
          if (!selectedId) selectedId = latestSessions[0].id;
          tbody.innerHTML = latestSessions.map(s => {
            const sel = s.id === selectedId ? 'selected' : '';
            const extraIps = s.relatedIps && s.relatedIps.length ? ' <span style="color:#fda4af">(+' + s.relatedIps.length + ')</span>' : '';
            return '<tr class="' + sel + '" data-id="' + esc(s.id) + '">'
              + '<td class="mono">' + esc(s.ip) + extraIps + '</td>'
              + '<td><span class="badge b-' + esc(s.classification) + '">' + esc(s.classification) + '</span></td>'
              + '<td class="mono"><strong>' + s.score + '</strong>/100</td>'
              + '<td class="mono">' + s.adaptiveChains + ' / ' + s.honeytokenReuses + '</td>'
              + '<td class="mono">~' + s.estimatedTokensDrained + ' tok</td>'
              + '</tr>';
          }).join('');
          tbody.querySelectorAll('tr[data-id]').forEach(tr => {
            tr.addEventListener('click', () => {
              selectedId = tr.getAttribute('data-id');
              renderDetail(latestSessions.find(x => x.id === selectedId));
              refreshSelectionStyles();
            });
          });
          renderDetail(latestSessions.find(x => x.id === selectedId) || latestSessions[0]);
        }
      } catch (e) {
        console.error(e);
      }
    }

    function refreshSelectionStyles() {
      document.querySelectorAll('#sessionsBody tr[data-id]').forEach(tr => {
        tr.classList.toggle('selected', tr.getAttribute('data-id') === selectedId);
      });
    }

    document.getElementById('refreshBtn').addEventListener('click', refresh);
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>`;
}
