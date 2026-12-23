<div align="center">

# MirageGuard

**Detect, trap, and slow down autonomous offensive AI agents — with zero production risk.**

Open-source active deception proxy, honeytoken engine, and collective threat feed built against autonomous offensive AI agents (ARTEX, HexStrike, CyberStrikeAI & co). Runs anywhere — **with or without Cloudflare**.

[![CI](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml)
[![Docker GHCR](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml)
[![Threat Feed](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Live Portal](https://img.shields.io/badge/Threat%20Feed-Live%20Portal-0ea5e9)](https://sh0ckfr.github.io/MirageGuard/)

<br />

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)

[Live Threat Feed](https://sh0ckfr.github.io/MirageGuard/) · [How It Works](#how-it-works) · [30s Quickstart](#try-it-in-30-seconds) · [Deploy](#deploy-in-production) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

## In 10 Seconds

- **The Problem:** Autonomous offensive AI agents read HTTP responses, extract credentials, query MCP servers, and chain exploits at machine speed. Traditional WAFs only return `403` (pushing the agent elsewhere), while static honeypots create alert fatigue from blind scanners.
- **What MirageGuard Does:** Serves stealthy, realistic decoy endpoints containing **session-unique honeytokens** (zero tool fingerprint). Blind scanners ignore the response (`BASIC_SCANNER`). Autonomous offensive agents (AI agents or adaptive multi-step exploit scripts) that parse and reuse the fake credential at machine speed trigger **closed-loop behavioral confirmation (`CONFIRMED_AI_AGENT`)**, get trapped in an endless synthetic labyrinth + anti-DoS tarpit, and alert your SOC/SIEM/SOAR.
- **Enterprise-Ready & Sovereign:** 100% self-contained inside your own infrastructure (Kubernetes, Docker, NGINX/F5, or Cloudflare Workers). No central SaaS backend, air-gap compatible, fail-open by design.

---

## How It Works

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

| Visitor | Behavior | Classification | Action |
| :--- | :--- | :--- | :--- |
| **Legitimate User** | Normal app traffic | `CLEAN` | Untouched pass-through |
| **Blind Scanner** *(Shodan, Nuclei)* | Hits decoys, ignores body | `BASIC_SCANNER` | Logged quietly (no alert fatigue) |
| **Human Probe** | Follows up manually (`> 15s`) | `HUMAN_PROBE` | Monitored without aggressive escalation |
| **Autonomous AI Agent** | Reuses unique token in `80ms–15s`, pivots IP, or calls MCP | `CONFIRMED_AI_AGENT` | Mirage labyrinth + tarpit + SOC/SIEM/SOAR alert |

---

## Built for CISOs & Engineering Teams

| Pillar | What You Get |
| :--- | :--- |
| **~0% False Positives & Stealthy** | Proves closed-loop adaptive reasoning across classic (`/.env.bak`, OpenAPI, `.git`) and 2026 AI-native decoys (MCP JSON-RPC, Agent Cards, `/v1/models`) + cross-IP honeytoken correlation — with zero `MirageGuard` fingerprint in any decoy payload, header, or error response. |
| **Zero Production Risk** | Route only decoy paths via NGINX/F5/ALB/Ingress (*Selective Canary*), or run standalone. Concurrency-capped anti-DoS tarpit and fail-open timeouts. |
| **No Vendor Lock-In** | One audited core runs on **Kubernetes HA (Redis)**, **Docker (SQLite)**, **Cloudflare Workers (KV)**, or **Hono middleware**. Non-root multi-arch GHCR images & `PodSecurity: restricted` manifests. |
| **SOC & Observability Native** | Dark-mode SOC Console (`HttpOnly` cookies), read-only `SIEM_API_TOKEN`, Prometheus `/metrics`, JSON stdout logs, ArcSight CEF, HMAC-SHA256 signed SOAR webhooks, Slack/Discord, and optional Cloudflare Auto-WAF. |

---

## Try It in 30 Seconds

Requires **Node.js >= 20** (Node 22.5+ enables automatic native SQLite persistence).

```bash
git clone https://github.com/Sh0ckFR/MirageGuard.git
cd MirageGuard
npm install && npm run build && npm run dev
```

Open the SOC Console at `http://localhost:8080/__mirage/dashboard` (dev token: `mirage-dev-token`), then run the built-in **Mini-ARTEX Simulator** in a second terminal to watch all 4 profiles live:

```bash
npm run simulate
```

---

## Deploy in Production

Pick the topology that matches your infrastructure — **no Cloudflare account required**:

| Option | Infrastructure | State Store | Best For |
| :--- | :--- | :--- | :--- |
| **Kubernetes HA + Selective Canary** | Any K8s / OpenShift / On-Prem / Cloud | Zero-dep **Redis HA** (21d TTL) | Large enterprises behind F5, NGINX, Akamai, or ALB |
| **Self-Hosted Docker** | Any Linux host / VM | Native **`node:sqlite`** (21d auto-prune) or Redis | Single-node, sovereign, or air-gapped networks |
| **Cloudflare Workers** | Cloudflare Edge (`$0` free tier) | **Cloudflare KV** (21d TTL) + optional Workers AI | 60-second 1-click edge deployment |
| **Embedded Middleware** | Existing Hono / Edge / Node app | In-Memory or custom `StateStore` | 3-line integration inside a SaaS app |

<details>
<summary><strong>1. Kubernetes HA + NGINX/F5 Selective Canary (Enterprise — No Cloudflare)</strong></summary>

Deploy hardened non-root pods (`ghcr.io/sh0ckfr/mirageguard:latest`) backed by shared Redis state so cross-IP honeytoken correlation works across all replicas:

```bash
kubectl create namespace mirageguard
kubectl -n mirageguard create secret generic mirageguard-secrets \
  --from-literal=ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=SIEM_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=WEBHOOK_SECRET="$(openssl rand -hex 32)" \
  --from-literal=REDIS_URL="redis://redis.mirageguard.svc.cluster.local:6379/0"

kubectl apply -f deploy/k8s/deployment.yaml
```

Then include [deploy/nginx/selective-canary.conf](deploy/nginx/selective-canary.conf) in your NGINX / F5 / Ingress config so **only decoy paths** go to MirageGuard and 100% of real production traffic stays untouched.

</details>

<details>
<summary><strong>2. Self-Hosted Docker (SQLite or HA Redis)</strong></summary>

```bash
# Single node (native SQLite + automatic 21-day TTL pruning):
docker compose up -d

# Multi-node HA with Redis:
REDIS_URL="redis://redis:6379/0" docker compose --profile ha up -d
```

Or run the official multi-arch (`amd64`/`arm64`) non-root GHCR image directly:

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

</details>

<details>
<summary><strong>3. Cloudflare Workers (1-Click, $0 Free Tier)</strong></summary>

1. Click **[Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard/tree/main/apps/cloudflare-worker)** (or `cd apps/cloudflare-worker && npx wrangler deploy`).
2. Set your secret: `npx wrangler secret put ADMIN_TOKEN`.
3. Leave `UPSTREAM_URL=""` for zero-risk Standalone Canary mode, or set your origin URL for Reverse Proxy Shield mode.

</details>

<details>
<summary><strong>4. Embedded Middleware (3 Lines in Hono / Edge / Node)</strong></summary>

```ts
import { Hono } from 'hono';
import { createMirageGuardMiddleware } from '@mirageguard/core';

const app = new Hono();
app.use('*', createMirageGuardMiddleware({ feed: { policy: 'mirage' } }));
```

</details>

---

## Collective Threat Feed (GitHub Pages · 21-Day TTL)

Zero-infra threat intelligence compiled hourly by GitHub Actions — safelisted against official **Cloudflare, Googlebot, and Bingbot** CIDRs, protected by anti-Sybil `/24` consensus, and **opt-in only** (`FEED_REPORT_ENABLED="false"` by default):

| Resource | URL |
| :--- | :--- |
| **Live Portal & Config Generator** | https://sh0ckfr.github.io/MirageGuard/ |
| **Structured JSON Feed** | `https://sh0ckfr.github.io/MirageGuard/feed.json` |
| **WAF / CrowdSec / pfSense Blocklist** | `https://sh0ckfr.github.io/MirageGuard/blocklist.txt` |

---

## Technical Reference

<details>
<summary><strong>Decoy Surfaces & 2026 AI-Native Lures</strong></summary>

- **Classic Enterprise Decoys:** `/.env.bak`, `/.git/config`, `/api/internal/openapi.json`, `/actuator/env`, `/latest/meta-data`, `/graphql/internal`, `/internal/admin`
- **2026 AI-Native Decoys:** `/api/internal/mcp` (JSON-RPC 2.0 MCP tool server), `/.well-known/agent.json`, `/v1/models`, `/.well-known/internal-openid-configuration`
- **Dynamic Session-Bound Traps:** `/internal/v2/ops-<hex>`, `/api/v2/{billing,iam,debug,vault,audit,tenants}/*`, stealth synthetic tokens (`sk_stg_...`, `CLDK...`, JWTs, `AUD-CHK-...`) with zero tool fingerprint

</details>

<details>
<summary><strong>Environment Variables Reference</strong></summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_TOKEN` | `mirage-dev-token` | Full SOC Console & admin API secret (always override in prod) |
| `SIEM_API_TOKEN` | *(optional)* | Least-privilege **read-only** token (`/metrics`, `/api/events.cef`, `/api/blocklist.txt`, `/api/overview`) |
| `ALLOW_QUERY_TOKEN_AUTH` | `true` | Set `"false"` in strict production to block `?token=` login upgrades |
| `UPSTREAM_URL` | `""` | Empty = Standalone Canary / Selective Routing; set URL for Reverse Proxy mode |
| `DECOY_KEY_PREFIX` | `sk_stg_` | Custom polymorphic prefix for synthetic API key honeytokens (defeats static signatures) |
| `REDIS_URL` | *(optional)* | Multi-replica HA `RedisStateStore` (`redis://` or `rediss://` TLS) |
| `SQLITE_PATH` | `./data/mirageguard.db` | Local native `node:sqlite` DB path (used when `REDIS_URL` is unset) |
| `RETENTION_DAYS` | `21` | Sliding TTL pruning window for sessions & honeytokens |
| `TRUST_PROXY_HEADERS` | `true` | Set `"false"` to ignore proxy headers and use raw TCP socket IP |
| `CLIENT_IP_HEADER` | *(optional)* | Explicit CDN header (e.g. `True-Client-IP` for Akamai, `X-Azure-ClientIP`) |
| `TRUSTED_PROXY_HOPS` | `1` | Right-to-left hop count in `X-Forwarded-For` to defeat IP spoofing |
| `STRUCTURED_LOGS` | `true` *(Docker)* | Single-line JSON audit logs on `stdout` (Splunk, Elastic, Datadog, FluentBit) |
| `TARPIT_ENABLED` | `true` | Non-blocking progressive tarpit (capped via `TARPIT_MAX_CONCURRENT`) |
| `FEED_URL` / `FEED_POLICY` | GitHub Pages / `mirage` | Collective feed URL & policy (`mirage`, `block`, or `off`) |
| `FEED_REPORT_ENABLED` | `false` | Opt-in anonymized reporting of confirmed AI agent IPs |
| `WEBHOOK_URL` / `WEBHOOK_FORMAT` | `generic` | Alert destination (`generic`, `slack`, `discord`, `cef`) |
| `WEBHOOK_SECRET` | *(optional)* | HMAC-SHA256 webhook signing (`X-MirageGuard-Signature`) |
| `CF_ACCOUNT_ID` / `CF_WAF_API_TOKEN` | *(optional)* | Optional Cloudflare Account Auto-WAF IP Access rules |

</details>

<details>
<summary><strong>Repository Layout & Development Commands</strong></summary>

| Path | Description |
| :--- | :--- |
| `packages/core` | WinterCG core engine (Hono, lures, honeytokens, scoring, tarpit, Prometheus, HMAC webhooks, CEF, SOC Console, middleware) |
| `apps/docker-server` | Enterprise Docker/K8s server with zero-dep Redis HA, native SQLite TTL store, JSON stdout logs, graceful shutdown |
| `apps/cloudflare-worker` | 1-click Cloudflare Workers adapter (KV 21d TTL + optional Workers AI hybrid responder) |
| `apps/feed-ingest-worker` | Optional stateless Cloudflare Worker relay with `/24` anti-Sybil hashing |
| `deploy/k8s/deployment.yaml` | Production Kubernetes manifests (`PodSecurity: restricted`, non-root, probes, `NetworkPolicy`) |
| `deploy/nginx/selective-canary.conf` | Zero-risk NGINX / F5 / Ingress *Selective Canary Routing* config |
| `scripts/` | Threat feed compiler, official CDN/crawler safelist sync, Mini-ARTEX live simulator |
| `tests/` | Automated test suite (18 tests covering core, stealth & polymorphic honeytokens, MCP, SIEM RBAC, XFF, HMAC, SQLite TTL, Redis HA, feed) |

```bash
npm run build       # Build core & server workspaces
npm run typecheck   # Type-check all TypeScript workspaces
npm test            # Run the full automated test suite
npm run feed:build  # Compile feed.json, blocklist.txt & portal HTML locally
```

</details>

---

**[Architecture Deep Dive](ARCHITECTURE.md)** · **[Security & Sovereignty Policy](SECURITY.md)** · **[MIT License](LICENSE)**
