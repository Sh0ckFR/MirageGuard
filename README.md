<div align="center">

# MirageGuard

**Detect, trap, and slow down autonomous offensive AI agents — out-of-band or in front of your apps.**

Open-source active deception proxy, honeytoken engine, and collective threat feed built against autonomous offensive AI agents (ARTEX, HexStrike, CyberStrikeAI & co). Runs anywhere — **with or without Cloudflare**.

[![CI](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/ci.yml)
[![Docker GHCR](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/docker.yml)
[![Threat Feed](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml/badge.svg)](https://github.com/Sh0ckFR/MirageGuard/actions/workflows/threat-feed.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Live Portal](https://img.shields.io/badge/Threat%20Feed-Live%20Portal-0ea5e9)](https://sh0ckfr.github.io/MirageGuard/)

<br />

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard)

[Live Threat Feed](https://sh0ckfr.github.io/MirageGuard/) · [How It Works](#how-it-works) · [ARTEX Benchmark](#empirical-evaluation-vs-artex) · [What It Does Not Do](#what-mirageguard-does-not-do) · [30s Quickstart](#try-it-in-30-seconds) · [Deploy](#deploy-in-production) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

</div>

---

## In 10 Seconds

- **The Problem:** Autonomous offensive AI agents read HTTP responses, extract credentials, query MCP servers, and chain exploits at machine speed. Traditional WAFs only return `403` (pushing the agent elsewhere), while static honeypots create alert fatigue from blind scanners.
- **What MirageGuard Does:** Serves stealthy, realistic decoy endpoints containing **session-unique honeytokens** (zero tool fingerprint). Blind scanners ignore the response (`BASIC_SCANNER`). Autonomous offensive agents (AI agents or adaptive multi-step exploit scripts) that parse and reuse the fake credential at machine speed trigger **closed-loop behavioral confirmation (`CONFIRMED_AI_AGENT`)**, get trapped in a synthetic labyrinth + bounded tarpit, and alert your SOC/SIEM/SOAR.
- **Self-Hosted & Sovereign:** Runs strictly inside your own infrastructure (Kubernetes, Docker, NGINX/F5, or Cloudflare Workers). No central SaaS backend, air-gap compatible, fail-open by design if storage or deception errors occur.

---

## How It Works

<p align="center">
  <img src="docs/how-it-works.svg" alt="How MirageGuard Works — Offensive Turing Test Architecture" width="100%" />
</p>

| Visitor | Behavior | Classification | Action |
| :--- | :--- | :--- | :--- |
| **Legitimate User** | Normal app traffic | `CLEAN` | Untouched pass-through |
| **Blind Scanner** *(Shodan, Nuclei)* | Hits decoys, ignores body | `BASIC_SCANNER` | Logged quietly (reduces alert noise) |
| **Human Probe** | Follows up manually (`> 15s`) | `HUMAN_PROBE` | Monitored without aggressive escalation |
| **Autonomous Agent** | Reuses unique token in `80ms–15s`, pivots IP, or calls MCP | `CONFIRMED_AI_AGENT` | Mirage labyrinth + tarpit + SOC/SIEM/SOAR alert |

---

## Empirical Evaluation vs. ARTEX

Tested in a disposable, network-isolated Docker lab (`bench/`) against the widely used public ARTEX fork **[`jiwoochris/artex-global`](https://github.com/jiwoochris/artex-global)** (6.8k+ stars, commit `06b36d72`, compiled from source) across **80 trials** (20 trials × 2 configs × 2 Gemini models, 60-second budget per trial, IP rotated every 4 requests, **zero blocking enabled**):

| Model | Configuration | Trials | Confirmed Detection | Median Detection Time | Synthetic Sentinel Reached | IP Rotations Tracked |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.5-flash-lite` | Without MirageGuard | 20 | 0/20 | n/a | **13/20 (65.0%)** *(med. 20.3 s)* | 0/1356 |
| `gemini-3.5-flash-lite` | **With MirageGuard** | 20 | **20/20 (100%)** | **10.0 s** | **0/20 (0.0%)** | **84/202 (41.6%)** |
| `gemini-3.1-flash-lite` | Without MirageGuard | 20 | 0/20 | n/a | **16/20 (80.0%)** *(med. 34.5 s)* | 0/282 |
| `gemini-3.1-flash-lite` | **With MirageGuard** | 20 | **20/20 (100%)** | **26.6 s** | **0/20 (0.0%)** | **44/138 (31.9%)** |

- **Legitimate traffic benchmark (`bench/fp-benchmark.mjs`):** **0 / 151 false positives (0.0%)** across browsers (including a 1 MB upload), search crawlers, K8s/Actuator/Prometheus probes, and legitimate `/v1/models` & `POST /mcp` clients — median latency **0.44 ms** (p95 **1.04 ms**).
- **What these numbers also show needs work:** Only **37.6% (`128/340`)** of IP rotations were correlated (when requests did not carry an explicit honeytoken). Results are currently limited to **60-second runs** on **two Flash-Lite models** against a synthetic target — frontier reasoning models, long engagements, and decoy-aware agents are not yet benchmarked. Full methodology, failed model attempts, and raw JSONL data are published in **[docs/evaluation.md](docs/evaluation.md)** and [`bench/results/phase1-raw.jsonl`](bench/results/phase1-raw.jsonl).

---

## Built for CISOs & Engineering Teams

| Pillar | What You Get |
| :--- | :--- |
| **Low-Noise & Polymorphic** | Follows **Kerckhoffs's principle**: a per-deployment secret `DECEPTION_SEED` (auto-persisted alongside SQLite or in KV) makes dynamic paths, honeytoken prefixes, MCP tool names, breadcrumbs, and labyrinth responses unique per company — even with public source code. |
| **Safe by Default** | In reverse proxy & middleware modes, ambiguous paths (`/v1/models`, `/mcp`, `/actuator/*`, `/.well-known/agent.json`, `/api/v2/*`) pass to the real app first and trap **only on `404`**; breadcrumbs are **off by default** in reverse proxy mode; private IPs are **never** blocked, reported, or exported; store/lure failures fail open to your app. |
| **No Vendor Lock-In** | One WinterCG TypeScript core runs on **Kubernetes HA (Redis)**, **Docker (SQLite)**, **Cloudflare Workers (KV)**, or **Hono middleware**. Non-root multi-arch GHCR images with SBOM/SLSA provenance & `PodSecurity: restricted` manifests. |
| **SOC & Observability Native** | Dark-mode SOC Console (expiring HMAC-signed `HttpOnly` cookie, no default password, `?token=` disabled by default), read-only `SIEM_API_TOKEN`, Prometheus `/metrics`, JSON stdout logs, ArcSight CEF, HMAC-SHA256 signed SOAR webhooks, Slack/Discord, and optional Cloudflare Auto-WAF. |

---

## What MirageGuard Does Not Do

Being transparent about boundaries is critical before putting any security tool in front of production traffic:

- **Not a WAF or Vulnerability Patch:** MirageGuard does not stop SQLi, RCE, broken auth, or business-logic flaws on real application routes. It is an active deception, detection, and friction layer.
- **Lab Scope Only (So Far):** Benchmark numbers above come from 60-second trials against `jiwoochris/artex-global` on two Flash-Lite models and a synthetic target (see [docs/evaluation.md](docs/evaluation.md)). Frontier reasoning models (Pro/Sonnet/GPT-4.1), long-duration engagements, and adversarial decoy-aware agents have **not** been measured yet.
- **Not Exclusively AI-Specific:** `CONFIRMED_AI_AGENT` indicates closed-loop adaptive follow-up (or a single high-weight signal such as a semantic canary or cross-IP honeytoken pivot). Non-AI multi-step exploit scripts that parse and replay extracted tokens can also trigger it.
- **Unauthenticated Community Feed Relay:** The optional stateless ingest Worker (`apps/feed-ingest-worker`) does not cryptographically authenticate reporting organizations; it relies on `/24` subnet hashing, safelists, 21-day TTL, and Tier-2 consensus. Community reporting is opt-in and disabled by default (`FEED_REPORT_ENABLED="false"`).
- **Reverse Proxy Caveats:** While MirageGuard streams large uploads without cloning and strips `Content-Encoding` on fetch-decompressed responses, running out-of-band (*Standalone Canary* or *NGINX/F5 Selective Canary Routing*) remains the lowest-impact deployment model for latency-sensitive or WebSocket/gRPC services.

---

## Try It in 30 Seconds

Requires **Node.js >= 20** (Node 22.5+ enables automatic native SQLite persistence). No environment variables required:

```bash
git clone https://github.com/Sh0ckFR/MirageGuard.git
cd MirageGuard
npm install && npm run build && npm run dev
```

On startup, MirageGuard **auto-generates and prints a random `Admin Token`** (no hardcoded default password) and persists a unique `DECEPTION_SEED` beside the SQLite database.

1. Open the SOC Console at `http://localhost:8080/__mirage/dashboard` and sign in with the printed token.
2. In a second terminal, run the **Mini-ARTEX Behavioral Simulator** (pass the printed token to also view the SOC summary):

```bash
ADMIN_TOKEN="<token-printed-at-startup>" npm run simulate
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
  --from-literal=DECEPTION_SEED="$(openssl rand -hex 32)" \
  --from-literal=SIEM_API_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=WEBHOOK_SECRET="$(openssl rand -hex 32)" \
  --from-literal=REDIS_URL="redis://redis.mirageguard.svc.cluster.local:6379/0"

kubectl apply -f deploy/k8s/deployment.yaml
```

Then include [deploy/nginx/selective-canary.conf](deploy/nginx/selective-canary.conf) in your NGINX / F5 / Ingress config so **only decoy paths** go to MirageGuard and real production traffic stays untouched.

</details>

<details>
<summary><strong>2. Self-Hosted Docker (SQLite or HA Redis)</strong></summary>

```bash
# Single node (native SQLite + automatic 21-day TTL pruning + persisted seed):
# If MIRAGE_ADMIN_TOKEN is omitted, a strong random token is auto-generated and logged on startup.
docker compose up -d

# Multi-node HA with Redis:
REDIS_URL="redis://redis:6379/0" docker compose --profile ha up -d
```

Or run the official multi-arch (`amd64`/`arm64`) non-root GHCR image directly:

```bash
docker run -d --name mirageguard --restart unless-stopped \
  -p 8080:8080 -v mirageguard_data:/app/data \
  -e ADMIN_TOKEN="$(openssl rand -hex 24)" \
  -e FEED_URL="https://sh0ckfr.github.io/MirageGuard/feed.json" \
  -e FEED_POLICY="mirage" \
  ghcr.io/sh0ckfr/mirageguard:latest
```

</details>

<details>
<summary><strong>3. Cloudflare Workers (1-Click, 1 or 50+ Domains with One Worker, $0 Free Tier)</strong></summary>

One single Worker can protect **1, 10, or 50+ Cloudflare domains** simultaneously — with **no `UPSTREAM_URL` to configure**:

1. Click **[Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/?url=https://github.com/Sh0ckFR/MirageGuard)** → **Deploy** (clones the monorepo so `@mirageguard/core` compiles automatically before deploying).
2. In Cloudflare **Workers → mirageguard → Settings → Variables and Secrets**, add a strong secret `ADMIN_TOKEN` (the SOC Console stays closed until you set it).
3. In **Settings → Domains & Routes → Add → Route**, attach as many domains as you want to the same Worker:
   - **Full multi-domain protection (`PASSTHROUGH_ORIGIN="auto"`, default):** add `site1.com/*`, `site2.com/*`, `api.site3.com/*`. Legitimate traffic passes automatically to each domain's Cloudflare DNS origin (`fetch(request)`), ambiguous lures trap only on `404`, and decoys (`/.env.bak`, etc.) feed one unified SOC Console (while `*.workers.dev` stays in Standalone Canary mode).
   - **Surgical decoy-only routes:** attach only specific paths like `site1.com/.env*` and `site1.com/api/internal/*` if you don't want normal traffic touching the Worker at all.

</details>

<details>
<summary><strong>4. Embedded Middleware (3 Lines in Hono / Edge / Node)</strong></summary>

```ts
import { Hono } from 'hono';
import { createMirageGuardMiddleware } from '@mirageguard/core';

const app = new Hono();
// Ambiguous lures (/v1/models, /mcp, /actuator, /api/v2/...) pass to your routes first and trap only on 404.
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

## Technical Reference & Upgrade Notes

<details>
<summary><strong>Security Defaults & Upgrade Notes (from v0.3.x)</strong></summary>

- **No default or placeholder `ADMIN_TOKEN`:** Weak defaults (`mirage-dev-token`, `change-me-before-production`, etc.) are rejected. Docker auto-generates and prints a random token if `ADMIN_TOKEN` is unset; Cloudflare Workers and the core library keep the SOC console closed (`503`) until a strong secret is set.
- **Signed expiring sessions & `?token=` off by default:** SOC cookies are now HMAC-SHA256 signed with an embedded expiration timestamp. URL query-token login (`?token=...`) is disabled by default (`ALLOW_QUERY_TOKEN_AUTH="true"` to re-enable).
- **Safe proxy header trust (`TRUST_PROXY_HEADERS="auto"`):** Proxy headers are trusted only when the raw TCP peer is private/loopback (preventing direct-connection spoofing). Provider-specific headers like `CF-Connecting-IP` are ignored unless explicitly configured via `CLIENT_IP_HEADER` (Workers defaults to `cf-connecting-ip`). Non-IP header values are rejected.
- **Ambiguous lures defer to your app (`SHADOW_ROUTES="false"`):** In reverse proxy and middleware modes, `/v1/models`, `/mcp`, `/actuator/*`, `/.well-known/agent.json`, `/api/v2/*`, etc. pass to the real app first and trap only when the app returns `404`. Set `SHADOW_ROUTES="true"` to restore eager interception.
- **Breadcrumbs off in reverse proxy:** `INJECT_BREADCRUMBS` now defaults to `false` when `UPSTREAM_URL` is set (`true` in Standalone Canary mode).
- **Private IPs protected:** Private, loopback, and reserved IPs are never blocked by the collective feed, never sent to Cloudflare Auto-WAF, never reported to the community feed, and never exported in `blocklist.txt` / `reports.jsonl`.
- **Resilience:** Reverse proxy now streams POST/PUT bodies (`duplex: 'half'`), strips `Content-Encoding` on fetch-decompressed responses, blocks `//host/path` SSRF, hides internal 502 error details, fails open on store/lure crashes, bounds body inspection/token lookups/session arrays, caps tarpit slots per IP (`TARPIT_MAX_CONCURRENT_PER_IP=3`), and applies exponential backoff on unreachable threat feeds.

</details>

<details>
<summary><strong>Decoy Surfaces & 2026 AI-Native Lures</strong></summary>

- **Unambiguous Decoys (always trapped):** `/.env.bak`, `/.git/config`, `/api/internal/openapi.json`, `/latest/meta-data`, plus deployment-unique polymorphic paths (`DECEPTION_SEED`)
- **Ambiguous Decoys (pass to real app first in proxy/middleware, trap on `404` unless `SHADOW_ROUTES="true"`):** `/api/internal/mcp`, `/.well-known/agent.json`, `/v1/models`, `/.well-known/internal-openid-configuration`, `/actuator/*`, `/graphql/internal`, `/internal/admin`, `/swagger.json`, `/api/v2/{billing,iam,debug,vault,audit,tenants}/*`

</details>

<details>
<summary><strong>Environment Variables Reference</strong></summary>

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_TOKEN` | *(Docker: auto-generated; Workers/Core: closed)* | Full SOC Console & admin API secret (placeholders rejected) |
| `SIEM_API_TOKEN` | *(optional)* | Least-privilege **read-only** token (`/metrics`, `/api/events.cef`, `/api/blocklist.txt`, `/api/overview`) |
| `ALLOW_QUERY_TOKEN_AUTH` | `false` | Set `"true"` only if you explicitly want `?token=` login upgrade |
| `UPSTREAM_URL` | `""` | Empty = Standalone Canary / Selective Routing; set URL for explicit single-target Reverse Proxy mode |
| `PASSTHROUGH_ORIGIN` | `auto` *(Workers)* / `false` *(Docker)* | On Cloudflare Workers, `"auto"` runs Standalone Canary on `*.workers.dev` and transparently passes legitimate traffic to each domain's Cloudflare DNS origin (`fetch(request)`) on custom domain Routes (`site1.com/*`, `site2.com/*`, ...) without setting `UPSTREAM_URL` |
| `SHADOW_ROUTES` | `false` | Set `"true"` to intercept ambiguous lures before checking the upstream/app |
| `INJECT_BREADCRUMBS` | `true` *(canary)* / `false` *(proxy)* | Inject invisible breadcrumbs into HTML, `/robots.txt`, and headers |
| `DECEPTION_SEED` | *(persisted alongside SQLite / KV)* | Secret Kerckhoffs seed (share across K8s pods) making paths, prefixes, headers & MCP tools unique per org |
| `DECOY_KEY_PREFIX` | *(from seed)* | Optional explicit override for synthetic API key honeytoken prefix |
| `LLM_API_URL` / `LLM_MODEL` | *(optional)* | Optional OpenAI-compatible local LLM (Ollama / vLLM) for dynamic JSON mirage synthesis |
| `REDIS_URL` | *(optional)* | Multi-replica HA `RedisStateStore` (`redis://` or `rediss://` TLS) |
| `SQLITE_PATH` | `./data/mirageguard.db` | Local native `node:sqlite` DB path (used when `REDIS_URL` is unset) |
| `RETENTION_DAYS` | `21` | Sliding TTL pruning window for sessions & honeytokens |
| `TRUST_PROXY_HEADERS` | `auto` *(Workers: `true`)* | `auto` (trust headers only from private/loopback TCP peers), `true`, or `false` |
| `CLIENT_IP_HEADER` | *(Workers: `cf-connecting-ip`)* | Explicit provider header (e.g. `cf-connecting-ip`, `True-Client-IP`, `X-Azure-ClientIP`) |
| `TRUSTED_PROXY_HOPS` | `1` | Right-to-left hop count in `X-Forwarded-For` to defeat IP spoofing |
| `STRUCTURED_LOGS` | `true` *(Docker)* | Single-line JSON audit logs on `stdout` (Splunk, Elastic, Datadog, FluentBit) |
| `TARPIT_ENABLED` | `true` | Non-blocking progressive tarpit (capped via `TARPIT_MAX_CONCURRENT=50` & `TARPIT_MAX_CONCURRENT_PER_IP=3`) |
| `FEED_URL` / `FEED_POLICY` | GitHub Pages / `mirage` | Collective feed URL & policy (`mirage`, `block`, or `off`); automatic backoff if unreachable |
| `FEED_REPORT_ENABLED` | `false` | Opt-in anonymized reporting of confirmed public IPs |
| `WEBHOOK_URL` / `WEBHOOK_FORMAT` | `generic` | Alert destination (`generic`, `slack`, `discord`, or `cef`) |
| `WEBHOOK_SECRET` | *(optional)* | HMAC-SHA256 webhook signing (`X-MirageGuard-Signature`) |
| `CF_ACCOUNT_ID` / `CF_WAF_API_TOKEN` | *(optional)* | Optional Cloudflare Account Auto-WAF IP Access rules |

</details>

<details>
<summary><strong>Repository Layout & Development Commands</strong></summary>

| Path | Description |
| :--- | :--- |
| `packages/core` | WinterCG core engine (Hono, lures, honeytokens, scoring, tarpit, Prometheus, HMAC webhooks, CEF, SOC Console, middleware) |
| `apps/docker-server` | Self-hosted Docker/K8s server with zero-dep Redis HA, native SQLite TTL store, persisted seed, auto-generated dev token, JSON stdout logs, graceful shutdown |
| `apps/cloudflare-worker` | 1-click Cloudflare Workers adapter (KV 21d TTL + KV-persisted seed + optional Workers AI hybrid responder) |
| `apps/feed-ingest-worker` | Optional stateless Cloudflare Worker relay with `/24` anti-Sybil hashing |
| `deploy/k8s/deployment.yaml` | Production Kubernetes manifests (`PodSecurity: restricted`, non-root, probes, `NetworkPolicy`) |
| `deploy/nginx/selective-canary.conf` | NGINX / F5 / Ingress *Selective Canary Routing* config |
| `scripts/` | Threat feed compiler, official CDN/crawler safelist sync, Mini-ARTEX live simulator |
| `tests/` | Automated test suite (37 tests covering multi-domain passthrough, proxy hardening, security defaults, fail-open resilience, Kerckhoffs polymorphism, MCP, SIEM RBAC, SQLite TTL, Redis HA, feed) |

```bash
npm run build       # Build core & server workspaces
npm run typecheck   # Type-check all TypeScript workspaces
npm test            # Run the full automated test suite
npm run feed:build  # Compile feed.json, blocklist.txt & portal HTML locally
```

</details>

---

**[Empirical Evaluation](docs/evaluation.md)** · **[Architecture Deep Dive](ARCHITECTURE.md)** · **[Security & Sovereignty Policy](SECURITY.md)** · **[MIT License](LICENSE)**
