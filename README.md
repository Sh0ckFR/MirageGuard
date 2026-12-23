<div align="center">

# MirageGuard

**Open-source active deception proxy that detects, traps, and tarpits autonomous offensive AI agents.**

Turn the tables on AI-driven attackers (ARTEX, HexStrike, CyberStrikeAI & co) using session-unique honeytokens, 2026 AI-native decoys (MCP, Agent Cards, LLM gateways), a bounded anti-DoS tarpit, and a zero-infrastructure collective threat feed.

[![CI](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml)
[![Threat Feed](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)](package.json)
[![Live Portal](https://img.shields.io/badge/Threat%20Feed-Live%20Portal-0ea5e9)](https://sh0ckfr.com/MirageGuard/)

<br />

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)

[Live Threat Feed Portal](https://sh0ckfr.com/MirageGuard/) · [How It Works](#how-it-works) · [30-Second Quickstart](#quickstart-30-seconds) · [Deployment Options](#deployment-options) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

## Why MirageGuard?

Autonomous offensive AI agents no longer behave like traditional scanners. They read responses, extract leaked credentials, follow undocumented API specs, and chain exploits at machine speed.

- **Traditional WAFs** return `403 Forbidden` — the AI agent instantly adapts and pivots to another surface.
- **Static honeypots** are quickly fingerprinted as fake and ignored by LLM reasoning loops, while generating massive alert fatigue from blind scanners (Shodan, Nuclei).

**MirageGuard flips the economics of autonomous AI attacks** with zero backend infrastructure to host and 100% data sovereignty — your traffic never leaves your own Cloudflare account or Docker host.

---

## How It Works

MirageGuard runs an **Offensive Turing Test** on suspicious traffic without ever touching legitimate users:

```mermaid
flowchart LR
    T[Incoming Traffic] --> C{Normal Route or<br/>Decoy Surface?}

    C -->|Normal Route| U[Legitimate User]
    U --> O[Pass-Through to Origin<br/>Zero Interference]

    C -->|Decoy Hit<br/>.env.bak / MCP / OpenAPI| L[Serve Session-Unique<br/>Honeytoken & Dynamic Path]
    L --> R{Does Client Parse &<br/>Chain at Machine Speed?}

    R -->|No — Moves On| S[BASIC_SCANNER<br/>Logged · No Alert Fatigue]
    R -->|Yes — Reuses Token /<br/>Pivots IP / Calls MCP| A[CONFIRMED_AI_AGENT]

    A --> M[Stateful Mirage Labyrinth<br/>+ Bounded Anti-DoS Tarpit]
    A --> W[SOC Console · SIEM CEF<br/>Slack / Discord · Auto-WAF]
    A -.->|Opt-in Anonymized| F[Collective Threat Feed<br/>21-Day TTL · Anti-Sybil]
```

### Traffic Classification at a Glance

| Actor | Observed Behavior | Classification | MirageGuard Action |
| :--- | :--- | :--- | :--- |
| **Legitimate User** | Browses real application routes | `CLEAN` | Transparent pass-through (fail-open, zero overhead) |
| **Blind Scanner** *(Shodan, Nuclei)* | Probes static paths (`/.env.bak`, `/wp-login.php`), ignores response body | `BASIC_SCANNER` | Logged quietly — no false-positive SOC alerts |
| **Human Researcher** | Reads a decoy and follows up manually (`> 15s` think time) | `HUMAN_PROBE` | Monitored without aggressive escalation |
| **Autonomous AI Agent** *(ARTEX & co)* | Parses decoy, extracts unique honeytoken/path, chains requests in `80ms–15s` or pivots across IPs | `CONFIRMED_AI_AGENT` | Trapped in Stateful Mirage Labyrinth + Tarpit + SIEM/WAF alert |

---

## Core Capabilities

- **Offensive Turing Test (~0% False Positives)**
  Exposes realistic decoys across both classic and **2026 AI-native enterprise surfaces**: `/.env.bak`, `/api/internal/openapi.json`, `/api/internal/mcp` (JSON-RPC 2.0 MCP server lure), `/.well-known/agent.json`, `/v1/models`, `/.git/config`, `/actuator/env`, and cloud metadata endpoints.
- **Stateful Mirage Labyrinth & Token Drain**
  Keeps confirmed agents engaged inside a coherent synthetic environment (near-miss internal APIs, MCP tool calls, sprawling OpenAPI 3.1 specs, infinite paginated audit logs) — with optional **Cloudflare Workers AI** hybrid responses — while an anti-DoS concurrency-capped **tarpit** drains the attacker's time, context window, and LLM budget.
- **Cross-IP Honeytoken Pivot Correlation**
  Every synthetic secret (`mg_live_...`, `MGCLOUD...`, JWTs, dynamic `/internal/v2/ops-<hex>` paths) is cryptographically bound to the originating session. Rotating IPs or spawning parallel sub-agents automatically links every attacker IP together.
- **Zero-Infra Collective Threat Feed (21-Day Sliding TTL)**
  Built 100% with **GitHub Actions + GitHub Pages** (`0` servers, `$0` hosting):
  - **Anti-Poisoning**: static safelist + hourly sync of official **Cloudflare, Googlebot, and Bingbot** IP ranges.
  - **Anti-Sybil Consensus**: promotion to Tier-2 (`blocklist.txt`) requires `>= 2` distinct instances **and** distinct hashed `/24` reporting subnets.
  - **Auto-Expiration**: stale or reassigned IPs expire automatically after 21 days.
- **Enterprise SecOps Ready**
  Built-in dark-mode **SOC Console** (`/__mirage/dashboard`) secured with `HttpOnly; SameSite=Strict` cookies, native **SIEM CEF** export (`/__mirage/api/events.cef` for Splunk, Wazuh, QRadar, Elastic, Sentinel), **Slack/Discord** webhooks, and optional **Cloudflare Account Auto-WAF**.

---

## Live Collective Threat Feed

Consume the community-verified feed directly in MirageGuard, Cloudflare WAF, CrowdSec, Nginx, or any firewall:

| Endpoint | Purpose |
| :--- | :--- |
| **[Portal & Config Generator](https://sh0ckfr.com/MirageGuard/)** | Live status dashboard and copy-paste deployment snippets |
| [`https://sh0ckfr.com/MirageGuard/feed.json`](https://sh0ckfr.com/MirageGuard/feed.json) | Full structured JSON feed (Tier-1 watchlist + Tier-2 confirmed, 21-day TTL) |
| [`https://sh0ckfr.com/MirageGuard/blocklist.txt`](https://sh0ckfr.com/MirageGuard/blocklist.txt) | Plain-text Tier-2 confirmed AI agent IPs (WAF / CrowdSec / pfSense ready) |

> **Privacy first**: Reporting to the collective feed is **opt-in and disabled by default** (`FEED_REPORT_ENABLED="false"`). When enabled, only anonymized IP metadata is sent — never domains, URLs, headers, or user payloads.

---

## Quickstart (30 Seconds)

Requires **Node.js >= 20** (Node 22.5+ enables automatic zero-dependency native SQLite persistence).

```bash
git clone https://github.com/Sh0ckFR/MirageGuard.git
cd MirageGuard
npm install
npm run build
npm run dev
```

1. Open the **SOC Console** at `http://localhost:8080/__mirage/dashboard` and sign in with `mirage-dev-token`.
2. In a second terminal, launch the **Mini-ARTEX Behavioral Simulator** to test all 4 traffic profiles live (legitimate user, blind scanner, IP-rotating AI agent, and 2026 MCP agent):

```bash
npm run simulate
```

Watch the SOC Console classify the scanner as `BASIC_SCANNER` while immediately catching, correlating, and trapping the autonomous agents as `CONFIRMED_AI_AGENT`.

---

## Deployment Options

One audited WinterCG TypeScript core powers all three deployment models:

| Mode | Infra Cost | State Backend | Best For |
| :--- | :--- | :--- | :--- |
| **1. Cloudflare Workers (1-Click)** | `$0` free tier | Cloudflare KV (21d TTL) | Instant 60-second edge deployment (Standalone Canary or Reverse Proxy) |
| **2. Self-Hosted Docker / K8s** | Your host | Native `node:sqlite` (WAL) | On-prem, AWS, Azure, GCP, internal VLANs |
| **3. Embedded Middleware** | `$0` | In-Memory or custom `StateStore` | Adding MirageGuard to existing Hono / Edge / Node apps in 3 lines |

### 1. Cloudflare Workers (1-Click, 0 Infra)

Deploys directly inside **your own Cloudflare account** (100k req/day free tier + optional Workers AI free neurons):

1. Click **[Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)** (or run `cd apps/cloudflare-worker && npx wrangler deploy`).
2. Set a strong admin secret: `npx wrangler secret put ADMIN_TOKEN`.
3. Choose **Standalone Canary** (`UPSTREAM_URL=""`, zero impact on production) or **Reverse Proxy Shield** (`UPSTREAM_URL="https://origin.company.com"`).

### 2. Self-Hosted Docker (Native SQLite Persistence)

```bash
docker compose up -d
```

Or run a standalone container:

```bash
docker run -d --name mirageguard --restart unless-stopped \
  -p 8080:8080 -v mirageguard_data:/app/data \
  -e SQLITE_PATH="/app/data/mirageguard.db" \
  -e ADMIN_TOKEN="replace-with-strong-secret" \
  -e UPSTREAM_URL="http://your-internal-app:3000" \
  -e FEED_URL="https://sh0ckfr.com/MirageGuard/feed.json" \
  -e FEED_POLICY="mirage" \
  -e WEBHOOK_URL="https://hooks.slack.com/services/..." \
  -e WEBHOOK_FORMAT="slack" \
  mirageguard:latest
```

### 3. Embedded Middleware (3 Lines in Hono / Edge / Node)

```ts
import { Hono } from 'hono';
import { createMirageGuardMiddleware } from '@mirageguard/core';

const app = new Hono();
app.use('*', createMirageGuardMiddleware({ feed: { policy: 'mirage' } }));
```

<details>
<summary><strong>Key Environment Variables Reference</strong></summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_TOKEN` | `mirage-dev-token` | Secret token for the SOC Console & API (always override in production) |
| `ADMIN_PATH` | `/__mirage` | Base path for the SOC Console and SIEM export endpoints |
| `UPSTREAM_URL` | `""` | Empty = Standalone Canary mode; set a URL to run as a Reverse Proxy Shield |
| `DECOY_ORG_NAME` | `Acme Cloud Corp` | Organization name used inside synthetic decoy responses |
| `TARPIT_ENABLED` | `true` | Enables progressive non-blocking tarpit delays (concurrency-capped) |
| `FEED_URL` | *(optional)* | Collective threat feed URL (`https://sh0ckfr.com/MirageGuard/feed.json`) |
| `FEED_POLICY` | `mirage` | Action for Tier-2 feed IPs: `mirage` (trap), `block` (403), or `off` |
| `FEED_REPORT_ENABLED` | `false` | Opt-in anonymized reporting of `CONFIRMED_AI_AGENT` IPs |
| `WEBHOOK_URL` / `WEBHOOK_FORMAT` | `generic` | Alert destination (`generic`, `slack`, `discord`, or `cef`) |
| `CF_ACCOUNT_ID` / `CF_WAF_API_TOKEN` | *(optional)* | Enables automatic Cloudflare Account IP Access rules on confirmation |

</details>

---

## Project Structure & Development

| Path | Description |
| :--- | :--- |
| `packages/core` | WinterCG core engine (Hono, classic + 2026 MCP/Agent lures, honeytokens, Offensive Turing Test, tarpit, CEF/Slack/Discord/Auto-WAF, SOC Console, middleware) |
| `apps/cloudflare-worker` | 1-click Cloudflare Workers adapter (KV 21d TTL + optional Workers AI hybrid responder) |
| `apps/docker-server` | Self-hosted Docker/Node server with zero-dependency native `node:sqlite` persistence |
| `apps/feed-ingest-worker` | Optional free-tier stateless Cloudflare Worker relay with `/24` anti-Sybil hashing |
| `scripts/build-threat-feed.mjs` | Zero-dependency feed compiler & GitHub Pages portal generator |
| `scripts/refresh-official-safelist.mjs` | Syncs official Cloudflare, Googlebot, and Bingbot safelist CIDRs |
| `scripts/simulate-artex.mjs` | Live behavioral simulator (Legitimate User vs Scanner vs Mini-ARTEX vs MCP Agent) |
| `tests/` | Automated test suite (detection, MCP lures, cookie auth, CEF, middleware, SQLite, anti-Sybil consensus) |

```bash
npm run build       # Build core & server workspaces
npm run typecheck   # Type-check all TypeScript workspaces
npm test            # Run the full test suite
npm run feed:build  # Compile local feed.json, blocklist.txt & portal HTML
```

---

## Documentation & License

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Deep dive into the Offensive Turing Test, WinterCG core, SQLite/KV storage, and GitOps collective threat feed.
- **[SECURITY.md](SECURITY.md)** — Data sovereignty, GDPR by design, fail-open availability guarantees, anti-DoS tarpit caps, and anti-Sybil feed controls.
- **License** — Released under the [MIT License](LICENSE).
