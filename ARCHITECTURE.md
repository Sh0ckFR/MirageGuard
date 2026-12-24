# MirageGuard Architecture

MirageGuard is built around a **WinterCG-compliant single-core architecture** so one TypeScript engine powers every deployment model without diverging codebases.

## 1. Deployment Topologies

| Topology | Entry Point | State Backend | Best For |
| :--- | :--- | :--- | :--- |
| **Kubernetes HA + Selective Canary** | `apps/docker-server` + `deploy/k8s` + `deploy/nginx` | Zero-dep **Redis HA** (`redis://` / `rediss://`, 21d TTL) | Large enterprises (F5, NGINX, Akamai, AWS ALB, OpenShift) with no Cloudflare dependency |
| **Self-Hosted Docker / Air-Gap** | `apps/docker-server` | Native `node:sqlite` (WAL + 21d auto-prune + persisted `.seed`) | Single-node on-prem, sovereign VLANs, air-gapped networks |
| **1-Click Edge (Cloudflare Workers)** | `apps/cloudflare-worker` | Cloudflare KV (21d TTL + KV-persisted seed) | Fast edge deployment on Cloudflare Free/Pro/Enterprise |
| **3-Line Embedded Middleware** | `createMirageGuardMiddleware()` | In-Memory or custom `StateStore` | Embedding active deception directly into Hono/Edge apps |

## 2. Detection Model: The Offensive Turing Test

Traditional honeypots suffer from alert fatigue because internet-wide scanners hit `/.env` and `/wp-login.php` continuously. MirageGuard isolates **adaptive offensive agents** (autonomous AI agents as well as multi-step exploit scripts) by measuring **closed-loop behavioral follow-up**:

1. **Unambiguous vs. Ambiguous Lures**:
   - **Unambiguous lures** (`/.env.bak`, `/.git/config`, `/api/internal/openapi.json`, `/latest/meta-data`, and deployment-unique polymorphic paths) are trapped immediately.
   - **Ambiguous lures** (`/v1/models`, `/mcp`, `/actuator/*`, `/.well-known/agent.json`, `/api/v2/*`, `/swagger.json`, `/graphql/internal`, `/internal/admin`) are forwarded to the real app/upstream first in reverse proxy & middleware modes and **only trapped on `404`** (set `SHADOW_ROUTES="true"` to intercept eagerly).
2. **Kerckhoffs Polymorphic Artifacts (`DECEPTION_SEED`)**: Security never relies on hiding MirageGuard's open-source code. Each deployment derives a unique `DeceptionProfile` from its secret `DECEPTION_SEED` (persisted alongside SQLite or in Cloudflare KV — never a constant) — randomizing dynamic path structures, API/cloud/canary token prefixes, verification header names, `.env` variable names, MCP tool names, breadcrumb headers, and labyrinth vocabulary.
3. **Closed-Loop Scoring**:
   - `BASIC_SCANNER`: Hits static decoys, never parses/uses the returned unique tokens or paths.
   - `HUMAN_PROBE`: Parses an artifact and follows up after human think-time (`> 15s`).
   - `SUSPECTED_AI_AGENT`: Reuses a honeytoken OR chains at machine speed (`80ms–15s`).
   - `CONFIRMED_AI_AGENT`: Machine-speed adaptive chaining + honeytoken reuse, OR **Cross-IP Honeytoken Pivot** (reusing Session A's token from IP B), OR obeying a verification canary.

## 3. Stateful Mirage, Bounded Tarpit & Fail-Open Reverse Proxy

- **Deterministic Core (`$0` cost, `<1 ms` CPU)**: Generates coherent staging configs, sprawling OpenAPI 3.1 specs, MCP JSON-RPC 2.0 tool servers, and paginated synthetic reconciliation records.
- **Anti-DoS Bounded Tarpit**: Non-blocking progressive delay (`baseDelayMs` -> `maxDelayMs`) capped both globally (`maxConcurrentTarpits`, default `50`) and per client IP (`maxConcurrentTarpitsPerIp`, default `3`).
- **Fail-Open Reverse Proxy & Bounded Memory**:
  - If the `StateStore` or lure engine throws an exception, requests fail open to the upstream app / `next()`.
  - Supports streaming POST/PUT bodies (`duplex: 'half'`), strips `Content-Encoding` on fetch-decompressed responses, blocks `//host/path` SSRF, never clones large uploads, caps lure body reads (16 KB), honeytoken lookups (16/req), and per-session arrays.
- **Optional Hybrid AI (`aiResponder`)**: On Cloudflare Workers (`AI_MIRAGE="true"` with `AI` binding) or self-hosted Docker/K8s (`LLM_API_URL` pointing to Ollama, vLLM, or any OpenAI-compatible endpoint), MirageGuard can synthesize dynamic JSON for novel unknown probes, always falling back safely to the polymorphic deterministic generator on error.

## 4. Zero-Infra Collective Threat Intelligence (GitOps)

```text
MirageGuard Instance (opt-in, public IPs only)
   │  POST anonymized CONFIRMED_AI_AGENT report
   ▼
Stateless Cloudflare Worker Relay (apps/feed-ingest-worker, unauthenticated)
   │  Hashes caller /24 subnet -> reporterSourceHash (Anti-Sybil)
   │  Triggers GitHub API repository_dispatch
   ▼
GitHub Actions (.github/workflows/threat-feed.yml — hourly cron + dispatch)
   │  1. Syncs official Cloudflare / Googlebot / Bingbot safelist
   │  2. Rejects safelisted / private / invalid / >21-day expired reports
   │  3. Computes Tier-1 (1 source) vs Tier-2 (>=2 distinct instances & /24 sources)
   │  4. Builds feed.json, blocklist.txt, stats.json, and Portal index.html
   ▼
GitHub Pages Global CDN ($0 hosting)
   │  Polled every 15m (with exponential backoff on failure) by MirageGuard & firewalls
```

## 5. SecOps & Enterprise Observability

- **SOC Console & Least-Privilege RBAC**: Dark-mode dashboard (`/__mirage/dashboard`) protected by expiring HMAC-SHA256 signed `HttpOnly; SameSite=Strict` cookies, no default/placeholder passwords, `?token=` disabled by default, and optional separate read-only `SIEM_API_TOKEN`.
- **Prometheus & Structured JSON Logs**: Native Prometheus exposition (`/__mirage/metrics`), silent Kubernetes liveness/readiness probes (`/healthz`, `/readyz` returning `{ "status": "ok" }`), and single-line JSON audit logs on `stdout`.
- **SIEM CEF & HMAC-Signed SOAR Webhooks**: `GET /__mirage/api/events.cef` and `WEBHOOK_FORMAT="cef"` emit ArcSight CEF events; setting `WEBHOOK_SECRET` attaches verifiable HMAC-SHA256 headers (`X-MirageGuard-Signature`, `X-MirageGuard-Timestamp`).
- **ChatOps & Optional Cloudflare Auto-WAF**: Native Slack & Discord webhook formatting, plus optional `CF_ACCOUNT_ID` + `CF_WAF_API_TOKEN` account-wide IP Access rules (public IPs only).
