# MirageGuard

**Enterprise-grade open-source active deception proxy, offensive AI agent detector, tarpit, and zero-infrastructure collective threat feed — built to neutralize autonomous offensive AI agents (ARTEX, HexStrike, CyberStrikeAI & co).**

> **1-click enterprise activation. Zero backend infrastructure to host. 100% sovereign (your traffic never leaves your own Cloudflare account or Docker host).**

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/YOUR_ORG/MirageGuard/tree/main/apps/cloudflare-worker)

---

## Why Enterprises Deploy MirageGuard

Autonomous multi-agent offensive frameworks compress intrusions from weeks into hours by chaining automated reconnaissance, credential harvesting, and API/MCP exploitation at machine speed. Traditional WAFs only return `403` (pushing the agent to pivot elsewhere), while static honeypots are quickly fingerprinted and skipped by LLM reasoning loops.

**MirageGuard flips the economics of autonomous AI attacks:**

1. **The Offensive Turing Test (~0% False Positives)**
   - Exposes zero-false-positive decoys across **classic & 2026 AI-native enterprise surfaces**: `/.env.bak`, `/api/internal/openapi.json`, `/api/internal/mcp` (JSON-RPC 2.0 MCP server lure), `/.well-known/agent.json`, `/v1/models`, `/.git/config`, `/actuator/env`.
   - **Blind scanners** (Shodan, Nuclei) probe decoys and move on → `BASIC_SCANNER` (no alert fatigue).
   - **Autonomous AI agents** parse the decoy, extract the **session-unique honeytoken & dynamic internal path**, and chain them within seconds → mathematically proven **`CONFIRMED_AI_AGENT`**.
2. **Stateful Mirage Labyrinth, Bounded Tarpit & Token Drain**
   - Traps confirmed agents inside a coherent stateful labyrinth (near-miss internal APIs, MCP tool calls, sprawling OpenAPI 3.1 specs, infinite paginated audit logs) with optional **Cloudflare Workers AI** hybrid responses.
   - Anti-DoS concurrency-capped progressive **tarpit** breaks machine-speed velocity while draining the attacker's LLM context window and token budget.
3. **Cross-IP Honeytoken Pivot Correlation**
   - Every synthetic credential (`mg_live_...`, `MGCLOUD...`, JWTs) is bound to the originating session. Rotating IPs or spawning parallel sub-agents with extracted tokens automatically links all attacker IPs.
4. **Zero-Infra Collective Threat Feed (21-Day Sliding TTL, Anti-Sybil)**
   - Powered 100% by **GitHub Actions + GitHub Pages** (`0` servers, `$0` hosting).
   - **Anti-Poisoning**: static safelist + automated sync of official **Cloudflare, Googlebot, and Bingbot** IP ranges.
   - **Anti-Sybil Consensus**: promotion to Tier 2 (`blocklist.txt`) requires `>= 2` distinct instances **and** distinct hashed `/24` reporting subnets.
   - **21-Day Auto-Expiration**: reassigned/dynamic IPs are purged automatically every hour.
5. **Ready for Enterprise SecOps**
   - Built-in **SOC Console** with `HttpOnly; SameSite=Strict` cookie auth (tokens never stay in URLs).
   - Native **SIEM CEF** export (`/__mirage/api/events.cef` for Splunk, Wazuh, QRadar, Elastic, Sentinel), **Slack/Discord** webhooks, CrowdSec/WAF-ready `blocklist.txt`, and optional **Cloudflare Account Auto-WAF**.

---

## Quickstart (Test Locally in 30 Seconds)

Requires Node.js >= 20 (Node 22.5+ enables automatic zero-dependency SQLite persistence).

```bash
npm install
npm run build
npm run dev
```

1. Open the SOC Console: `http://localhost:8080/__mirage/dashboard` (sign in with `mirage-dev-token`).
2. In a second terminal, run the **Mini-ARTEX Behavioral Simulator** (tests a legitimate user, blind scanner, IP-rotating AI agent, and 2026 MCP agent):

```bash
npm run simulate
```

---

## Enterprise Deployment Options

### 1. 1-Click Deploy on Cloudflare Workers (Free Tier, 0 Infra)

Deploys directly into **your own Cloudflare account** (100k req/day free tier, Cloudflare KV 21-day TTL, optional Workers AI free neurons):

1. Click **Deploy to Cloudflare Workers** above (or `cd apps/cloudflare-worker && npx wrangler deploy`).
2. Set your secret: `npx wrangler secret put ADMIN_TOKEN`.
3. Choose **Standalone Canary** (`UPSTREAM_URL=""`, zero prod impact) or **Reverse Proxy Shield** (`UPSTREAM_URL="https://origin.company.com"`).

### 2. 1-Command Self-Hosted Docker (Native SQLite Persistence)

```bash
docker compose up -d
```

Or run directly:

```bash
docker run -d --name mirageguard --restart unless-stopped \
  -p 8080:8080 -v mirageguard_data:/app/data \
  -e SQLITE_PATH="/app/data/mirageguard.db" \
  -e ADMIN_TOKEN="replace-with-strong-secret" \
  -e UPSTREAM_URL="http://your-internal-app:3000" \
  -e FEED_POLICY="mirage" \
  -e WEBHOOK_URL="https://hooks.slack.com/services/..." \
  -e WEBHOOK_FORMAT="slack" \
  mirageguard:latest
```

### 3. 3-Line Embedded Middleware (Hono / Edge / Node Apps)

```ts
import { Hono } from 'hono';
import { createMirageGuardMiddleware } from '@mirageguard/core';

const app = new Hono();
app.use('*', createMirageGuardMiddleware({ feed: { policy: 'mirage' } }));
```

---

## Documentation & Security Review

- [ARCHITECTURE.md](ARCHITECTURE.md) — Deep dive into the Offensive Turing Test, WinterCG core, SQLite/KV storage, and GitOps collective threat feed.
- [SECURITY.md](SECURITY.md) — Data sovereignty, GDPR, fail-open uptime guarantees, anti-DoS tarpit caps, and anti-Sybil feed hardening.

---

## Monorepo Layout

| Path | Description |
| :--- | :--- |
| `packages/core` | WinterCG core engine (Hono, classic + 2026 AI-native MCP/Agent lures, honeytokens, Offensive Turing Test, tarpit, CEF/Slack/Discord/Auto-WAF, SOC Console, 3-line middleware) |
| `apps/cloudflare-worker` | 1-click Cloudflare Workers adapter (KV 21d TTL store + optional Workers AI hybrid responder) |
| `apps/docker-server` | Self-hosted Docker/Node server with zero-dependency native `node:sqlite` persistence |
| `apps/feed-ingest-worker` | Optional free-tier stateless Cloudflare Worker relay with `/24` anti-Sybil hashing |
| `scripts/build-threat-feed.mjs` | Zero-dependency feed compiler + GitHub Pages Enterprise Portal generator |
| `scripts/refresh-official-safelist.mjs` | Syncs official Cloudflare, Googlebot, and Bingbot safelist CIDRs |
| `scripts/simulate-artex.mjs` | Live behavioral simulator (Legitimate User vs Scanner vs Mini-ARTEX vs MCP Agent) |
| `tests/` | Automated test suite covering detection, MCP lures, cookie auth, CEF, middleware, SQLite persistence, and anti-Sybil consensus |

---

## Build, Typecheck & Test

```bash
npm run build
npm run typecheck
npm test
npm run feed:build
```

## License

MIT — see [LICENSE](LICENSE).
