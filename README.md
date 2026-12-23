<div align="center">

# MirageGuard

**Open-source active deception proxy that detects, traps, and tarpits autonomous offensive AI agents.**

Built for startups and Fortune 500 enterprises alike — deployable **with or without Cloudflare** (Kubernetes HA + Redis, Docker + SQLite, NGINX/F5/ALB Selective Canary, Cloudflare Workers, or 3-line Hono middleware).

[![CI](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml)
[![Docker GHCR](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml)
[![Threat Feed](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)](package.json)
[![Live Portal](https://img.shields.io/badge/Threat%20Feed-GitHub%20Pages-0ea5e9)](https://sh0ckfr.github.io/MirageGuard/)

<br />

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)

[Live Threat Feed Portal](https://sh0ckfr.github.io/MirageGuard/) · [How It Works](#how-it-works) · [30-Second Quickstart](#quickstart-30-seconds) · [Enterprise & K8s Deployment](#deployment-options) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

## Why MirageGuard?

Autonomous offensive AI agents (ARTEX, HexStrike, CyberStrikeAI & co) no longer behave like traditional scanners. They read responses, extract leaked credentials, follow undocumented API specs, invoke MCP tools, and chain exploits at machine speed.

- **Traditional WAFs** return `403 Forbidden` — the AI agent instantly adapts and pivots to another surface.
- **Static honeypots** are quickly fingerprinted as fake and ignored by LLM reasoning loops, while creating alert fatigue from blind scanners (Shodan, Nuclei).

**MirageGuard flips the economics of autonomous AI attacks** with zero vendor lock-in, zero SaaS backend to trust, and 100% data sovereignty — your traffic never leaves your own Kubernetes cluster, on-prem datacenter, Docker host, or Cloudflare account.

---

## How It Works

MirageGuard runs an **Offensive Turing Test** on suspicious traffic without ever touching legitimate users:

```mermaid
flowchart TD
    IN(["Incoming Request"]) --> ROUTE{"Normal route or decoy?"}

    ROUTE -->|"Normal route"| USER["Legitimate User\nPass-through to origin · Zero friction"]
    ROUTE -->|"Decoy hit\n/.env.bak · /mcp · /openapi.json"| DECOY["Serve Session-Unique Honeytoken\n& Dynamic Internal Path"]

    DECOY --> TEST{"Offensive Turing Test\nParses & chains at machine speed?"}

    TEST -->|"No · Moves on"| SCAN["BASIC_SCANNER\nLogged quietly · No alert fatigue"]
    TEST -->|"Yes · Reuses token,\npivots IP, or calls MCP"| AGENT["CONFIRMED_AI_AGENT"]

    AGENT --> TRAP["Stateful Mirage Labyrinth\n+ Anti-DoS Tarpit"]
    AGENT --> SOC["SOC · Prometheus · CEF\nHMAC SOAR · Auto-WAF"]
    AGENT -.->|"Opt-in anonymized"| FEED["Collective Threat Feed\n21-Day TTL · Anti-Sybil"]

    classDef entry fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    classDef decision fill:#1e293b,stroke:#94a3b8,stroke-width:1.5px,color:#f8fafc
    classDef ok fill:#052e16,stroke:#22c55e,stroke-width:2px,color:#dcfce7
    classDef decoy fill:#172554,stroke:#60a5fa,stroke-width:2px,color:#dbeafe
    classDef warn fill:#451a03,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef danger fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#fee2e2
    classDef action fill:#1e1b4b,stroke:#818cf8,stroke-width:1.5px,color:#e0e7ff

    class IN entry
    class ROUTE,TEST decision
    class USER ok
    class DECOY decoy
    class SCAN warn
    class AGENT danger
    class TRAP,SOC,FEED action
```

### Traffic Classification at a Glance

| Actor | Observed Behavior | Classification | MirageGuard Action |
| :--- | :--- | :--- | :--- |
| **Legitimate User** | Browses real application routes | `CLEAN` | Transparent pass-through (zero interference) |
| **Blind Scanner** *(Shodan, Nuclei)* | Probes static paths (`/.env.bak`, `/wp-login.php`), ignores response body | `BASIC_SCANNER` | Logged quietly — no false-positive SOC alerts |
| **Human Researcher** | Reads a decoy and follows up manually (`> 15s` think time) | `HUMAN_PROBE` | Monitored without aggressive escalation |
| **Autonomous AI Agent** *(ARTEX & co)* | Parses decoy, extracts unique honeytoken/path, chains requests in `80ms–15s` or pivots across IPs | `CONFIRMED_AI_AGENT` | Trapped in Stateful Mirage Labyrinth + Tarpit + SIEM/SOAR/WAF alert |

---

## Core Capabilities

- **Offensive Turing Test (~0% False Positives)**
  Exposes realistic decoys across classic and **2026 AI-native enterprise surfaces**: `/.env.bak`, `/api/internal/openapi.json`, `/api/internal/mcp` (JSON-RPC 2.0 MCP server lure), `/.well-known/agent.json`, `/v1/models`, `/.git/config`, `/actuator/env`, and cloud metadata endpoints.
- **Stateful Mirage Labyrinth & Token Drain**
  Keeps confirmed agents engaged inside a coherent synthetic environment (near-miss internal APIs, MCP tool calls, sprawling OpenAPI 3.1 specs, infinite paginated audit logs) — with optional **Cloudflare Workers AI** hybrid responses — while an anti-DoS concurrency-capped **tarpit** drains the attacker's time, context window, and LLM budget.
- **Cross-IP & Cross-Replica Honeytoken Correlation**
  Every synthetic secret (`mg_live_...`, `MGCLOUD...`, JWTs, dynamic `/internal/v2/ops-<hex>` paths) is bound to the originating session. Rotating IPs or hitting different Kubernetes pods (backed by **Redis HA** or **Cloudflare KV**) automatically links every attacker IP together.
- **Zero-Infra Collective Threat Feed (21-Day Sliding TTL)**
  Hosted directly on **GitHub Actions + GitHub Pages** (`0` servers, `$0` hosting, zero personal domain dependency):
  - **Anti-Poisoning**: static safelist + hourly sync of official **Cloudflare, Googlebot, and Bingbot** IP ranges.
  - **Anti-Sybil Consensus**: promotion to Tier-2 (`blocklist.txt`) requires `>= 2` distinct instances **and** distinct hashed `/24` reporting subnets.
  - **Auto-Expiration**: stale or reassigned IPs expire automatically after 21 days.
- **Enterprise SecOps & Observability Built-In**
  - **Anti-Spoofing IP Extraction**: right-to-left `TRUSTED_PROXY_HOPS` parsing for `X-Forwarded-For`, custom CDN headers (`True-Client-IP`, `X-Azure-ClientIP`), and raw TCP socket fallback.
  - **Least-Privilege SOC Auth**: separate read-only `SIEM_API_TOKEN` (telemetry/metrics only) vs `ADMIN_TOKEN` (`HttpOnly; SameSite=Strict` cookies, optional `ALLOW_QUERY_TOKEN_AUTH="false"`).
  - **Full Telemetry Stack**: Prometheus `/__mirage/metrics`, structured JSON audit logs on `stdout` (Splunk/Elastic/Datadog/FluentBit), ArcSight **SIEM CEF** (`/__mirage/api/events.cef`), **HMAC-SHA256 signed SOAR webhooks** (`X-MirageGuard-Signature`), Slack/Discord, and optional Cloudflare Auto-WAF.
  - **Hardened Runtime**: non-root multi-arch (`amd64`/`arm64`) Docker image on GHCR, `PodSecurity: restricted` Kubernetes manifests, `/healthz` & `/readyz` probes, and graceful `SIGTERM` shutdown.

---

## Live Collective Threat Feed

Hosted on **GitHub Pages** for long-term stability and zero personal-domain dependency — ready for MirageGuard, Cloudflare WAF, AWS WAF, CrowdSec, NGINX, or pfSense:

| Endpoint | Purpose |
| :--- | :--- |
| **[Portal & Config Generator](https://sh0ckfr.github.io/MirageGuard/)** | Live status dashboard and copy-paste deployment snippets |
| [`https://sh0ckfr.github.io/MirageGuard/feed.json`](https://sh0ckfr.github.io/MirageGuard/feed.json) | Full structured JSON feed (Tier-1 watchlist + Tier-2 confirmed, 21-day TTL) |
| [`https://sh0ckfr.github.io/MirageGuard/blocklist.txt`](https://sh0ckfr.github.io/MirageGuard/blocklist.txt) | Plain-text Tier-2 confirmed AI agent IPs (WAF / CrowdSec / pfSense ready) |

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

---

## Deployment Options

One audited WinterCG TypeScript core powers every deployment topology — **no Cloudflare account required**:

| Mode | Cloud / Infra | State Backend | Best For |
| :--- | :--- | :--- | :--- |
| **1. Kubernetes HA + Selective Canary** | Any K8s / OpenShift / On-Prem / AWS / Azure / GCP | **Redis HA** (zero-dep TCP/TLS, 21d TTL) | Large enterprises (CAC 40 / Fortune 500) behind F5, NGINX, Akamai, or ALB |
| **2. Self-Hosted Docker** | Any Linux host / VM | **Native `node:sqlite`** (WAL + 21d auto-prune) or Redis | Single-node or air-gapped sovereign deployments |
| **3. Cloudflare Workers (1-Click)** | Cloudflare Edge (`$0` free tier) | **Cloudflare KV** (21d TTL) + optional Workers AI | Instant 60-second edge deployment |
| **4. Embedded Middleware** | Any Hono / Edge / Node app | In-Memory or custom `StateStore` | Protecting an existing SaaS app in 3 lines |

### 1. Enterprise Kubernetes HA + NGINX/F5 Selective Canary *(Zero Cloudflare Required)*

Deploy multi-replica hardened non-root pods (`ghcr.io/sh0ckfr/mirageguard:latest`) with shared Redis state and Prometheus scraping:

```bash
kubectl create namespace mirageguard
kubectl -n mirageguard create secret generic mirageguard-secrets \
  --from-literal=ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=SIEM_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=WEBHOOK_SECRET="$(openssl rand -hex 32)" \
  --from-literal=REDIS_URL="redis://redis.mirageguard.svc.cluster.local:6379/0"

kubectl apply -f deploy/k8s/deployment.yaml
```

Then route **only decoy paths** from your existing **NGINX / OpenResty / F5 / ALB / Ingress** to MirageGuard using [deploy/nginx/selective-canary.conf](deploy/nginx/selective-canary.conf) — 100% of legitimate production traffic never touches MirageGuard.

### 2. Self-Hosted Docker (SQLite or HA Redis)

```bash
# Single node with persistent native SQLite (21-day auto-pruning):
docker compose up -d

# Multi-node HA mode with Redis:
REDIS_URL="redis://redis:6379/0" docker compose --profile ha up -d
```

Or pull the multi-arch non-root image directly from GHCR:

```bash
docker run -d --name mirageguard --restart unless-stopped \
  -p 8080:8080 -v mirageguard_data:/app/data \
  -e ADMIN_TOKEN="replace-with-strong-secret" \
  -e SIEM_API_TOKEN="replace-with-readonly-siem-secret" \
  -e ALLOW_QUERY_TOKEN_AUTH="false" \
  -e TRUSTED_PROXY_HOPS="1" \
  -e FEED_URL="https://sh0ckfr.github.io/MirageGuard/feed.json" \
  -e FEED_POLICY="mirage" \
  ghcr.io/sh0ckfr/mirageguard:latest
```

### 3. Cloudflare Workers (1-Click, `$0` Free Tier)

1. Click **[Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)** (or run `cd apps/cloudflare-worker && npx wrangler deploy`).
2. Set your secret: `npx wrangler secret put ADMIN_TOKEN`.
3. Choose **Standalone Canary** (`UPSTREAM_URL=""`) or **Reverse Proxy Shield** (`UPSTREAM_URL="https://origin.company.com"`).

### 4. Embedded Middleware (3 Lines in Hono / Edge / Node)

```ts
import { Hono } from 'hono';
import { createMirageGuardMiddleware } from '@mirageguard/core';

const app = new Hono();
app.use('*', createMirageGuardMiddleware({ feed: { policy: 'mirage' } }));
```

<details>
<summary><strong>Enterprise Environment Variables Reference</strong></summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_TOKEN` | `mirage-dev-token` | Full admin token for SOC Console & mutating APIs (always override in prod) |
| `SIEM_API_TOKEN` | *(optional)* | Least-privilege **read-only** token (only `/metrics`, `/api/events.cef`, `/api/blocklist.txt`, `/api/overview`) |
| `ALLOW_QUERY_TOKEN_AUTH` | `true` | Set `"false"` in strict prod to completely disable `?token=` login upgrades |
| `ADMIN_PATH` | `/__mirage` | Base path for SOC Console, SIEM exports, and Prometheus `/metrics` |
| `UPSTREAM_URL` | `""` | Empty = Standalone Canary / Selective Routing mode; set URL for Reverse Proxy mode |
| `REDIS_URL` | *(optional)* | Enables multi-replica HA `RedisStateStore` (`redis://` or `rediss://` TLS) |
| `SQLITE_PATH` | `./data/mirageguard.db` | Persistent native `node:sqlite` database path (used when `REDIS_URL` is empty) |
| `RETENTION_DAYS` | `21` | Automatic TTL pruning window for sessions & honeytokens (SQLite & Redis) |
| `TRUST_PROXY_HEADERS` | `true` | Set `"false"` to ignore proxy headers and use raw TCP socket IP |
| `CLIENT_IP_HEADER` | *(optional)* | Explicit trusted CDN header (e.g. `True-Client-IP` for Akamai, `X-Azure-ClientIP`) |
| `TRUSTED_PROXY_HOPS` | `1` | Trusted hops counted from the **right** of `X-Forwarded-For` to defeat IP spoofing |
| `STRUCTURED_LOGS` | `true` *(Docker)* | Emits single-line JSON audit events on `stdout` for Splunk/Elastic/Datadog |
| `TARPIT_ENABLED` | `true` | Enables progressive non-blocking tarpit delays (concurrency-capped via `TARPIT_MAX_CONCURRENT`) |
| `FEED_URL` | `https://sh0ckfr.github.io/MirageGuard/feed.json` | Collective threat feed URL (fail-open if unreachable or air-gapped) |
| `FEED_POLICY` | `mirage` | Action for Tier-2 feed IPs: `mirage` (trap), `block` (403), or `off` |
| `FEED_REPORT_ENABLED` | `false` | Opt-in anonymized reporting of `CONFIRMED_AI_AGENT` IPs |
| `WEBHOOK_URL` / `WEBHOOK_FORMAT` | `generic` | Alert destination (`generic`, `slack`, `discord`, or `cef`) |
| `WEBHOOK_SECRET` | *(optional)* | Signs outgoing SOAR webhooks with HMAC-SHA256 (`X-MirageGuard-Signature`) |
| `CF_ACCOUNT_ID` / `CF_WAF_API_TOKEN` | *(optional)* | Enables automatic Cloudflare Account IP Access rules on confirmation |

</details>

---

## Project Structure & Development

| Path | Description |
| :--- | :--- |
| `packages/core` | WinterCG core engine (Hono, classic + 2026 MCP/Agent lures, honeytokens, Offensive Turing Test, tarpit, Prometheus `/metrics`, HMAC webhooks, CEF/Slack/Discord/Auto-WAF, SOC Console, middleware) |
| `apps/docker-server` | Enterprise self-hosted Docker/K8s server with zero-dependency **Redis HA** & native **`node:sqlite`** (21d auto-pruning), JSON stdout logs, and graceful shutdown |
| `apps/cloudflare-worker` | 1-click Cloudflare Workers adapter (KV 21d TTL + optional Workers AI hybrid responder) |
| `apps/feed-ingest-worker` | Optional free-tier stateless Cloudflare Worker relay with `/24` anti-Sybil hashing |
| `deploy/k8s/deployment.yaml` | Production Kubernetes manifests (`PodSecurity: restricted`, non-root, `readOnlyRootFilesystem`, probes, `NetworkPolicy`, Prometheus) |
| `deploy/nginx/selective-canary.conf` | Zero-risk NGINX/F5/Ingress *Selective Canary Routing* template |
| `scripts/` | Collective feed compiler (`build-threat-feed.mjs`), official CDN/crawler safelist sync (`refresh-official-safelist.mjs`), and live Mini-ARTEX simulator (`simulate-artex.mjs`) |
| `tests/` | Automated test suite (detection, MCP lures, cookie & SIEM RBAC, XFF anti-spoofing, Prometheus, HMAC webhooks, SQLite TTL, Redis HA multi-pod correlation, anti-Sybil feed) |

```bash
npm run build       # Build core & server workspaces
npm run typecheck   # Type-check all TypeScript workspaces
npm test            # Run the full test suite (16 tests)
npm run feed:build  # Compile local feed.json, blocklist.txt & portal HTML
```

---

## Documentation & License

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Deep dive into the Offensive Turing Test, WinterCG core, Redis HA / SQLite / KV storage, and GitOps collective threat feed.
- **[SECURITY.md](SECURITY.md)** — Data sovereignty, GDPR by design, XFF anti-spoofing, least-privilege SIEM RBAC, HMAC webhook signing, and anti-Sybil feed controls.
- **License** — Released under the [MIT License](LICENSE).
