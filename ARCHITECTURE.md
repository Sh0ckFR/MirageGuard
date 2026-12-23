# MirageGuard Architecture

MirageGuard is built around a **WinterCG-compliant single-core architecture** so one audited TypeScript engine powers every enterprise deployment model without diverging codebases.

## 1. Deployment Topologies

| Topology | Entry Point | State Backend | Best For |
| :--- | :--- | :--- | :--- |
| **Kubernetes HA + Selective Canary** | `apps/docker-server` + `deploy/k8s` + `deploy/nginx` | Zero-dep **Redis HA** (`redis://` / `rediss://`, 21d TTL) | Large enterprises (F5, NGINX, Akamai, AWS ALB, OpenShift) with zero Cloudflare dependency |
| **Self-Hosted Docker / Air-Gap** | `apps/docker-server` | Native `node:sqlite` (WAL + 21d auto-prune) | Single-node on-prem, sovereign VLANs, air-gapped networks |
| **1-Click Edge (Cloudflare Workers)** | `apps/cloudflare-worker` | Cloudflare KV (21d TTL) | Instant 60s deployment on Cloudflare Free/Pro/Enterprise |
| **3-Line Embedded Middleware** | `createMirageGuardMiddleware()` | In-Memory or custom `StateStore` | SaaS developers embedding protection directly into Hono/Edge apps |

## 2. Detection Model: The Offensive Turing Test

Traditional honeypots suffer from alert fatigue because internet-wide scanners hit `/.env` and `/wp-login.php` continuously. MirageGuard isolates **autonomous offensive AI agents** (such as ARTEX, HexStrike, and CyberStrikeAI) by measuring **closed-loop reasoning**:

1. **Zero-False-Positive Lures**: Paths never requested by normal users (`/.env.bak`, `/api/internal/openapi.json`, `/api/internal/mcp`, `/.well-known/agent.json`, `/v1/models`, `/.git/config`, `/actuator/env`).
2. **Kerckhoffs Polymorphic Artifacts (`DECEPTION_SEED`)**: Security never relies on hiding MirageGuard's open-source code. Each deployment derives a unique `DeceptionProfile` from its secret `DECEPTION_SEED` — randomizing dynamic path structures, API/cloud/canary token prefixes, verification header names, `.env` variable names, MCP tool names, breadcrumb headers, and labyrinth vocabulary with zero static fingerprints across installations.
3. **Closed-Loop Proof**:
   - `BASIC_SCANNER`: Hits static decoys, never parses/uses the returned unique tokens or paths.
   - `HUMAN_PROBE`: Parses an artifact and follows up after human think-time (`> 15s`).
   - `SUSPECTED_AI_AGENT`: Reuses a honeytoken OR chains at machine speed (`80ms–15s`).
   - `CONFIRMED_AI_AGENT`: Machine-speed adaptive chaining + honeytoken reuse, OR **Cross-IP Honeytoken Pivot** (reusing Session A's token from IP B), OR obeying an audit verification marker.

## 3. Stateful Mirage, Tarpit & Optional Hybrid AI

- **Deterministic Core ($0 cost, <1 ms CPU)**: Generates coherent staging configs, sprawling OpenAPI 3.1 specs, MCP JSON-RPC 2.0 tool servers, and paginated synthetic reconciliation records.
- **Anti-DoS Bounded Tarpit**: Non-blocking progressive delay (`baseDelayMs` → `maxDelayMs`) capped at `maxConcurrentTarpits` concurrent slots.
- **Optional Hybrid AI (`aiResponder`)**: On Cloudflare Workers (`AI_MIRAGE="true"` with `AI` binding) or self-hosted Docker/K8s (`LLM_API_URL` pointing to Ollama, vLLM, or any OpenAI-compatible endpoint), MirageGuard can synthesize dynamic JSON for novel unknown probes, always falling back safely to the polymorphic deterministic generator on error.

## 4. Zero-Infra Collective Threat Intelligence (GitOps)

```text
Enterprise MirageGuard Instance (opt-in)
   │  POST anonymized CONFIRMED_AI_AGENT report
   ▼
Stateless Cloudflare Worker Relay (apps/feed-ingest-worker, $0 free tier)
   │  Hashes caller /24 subnet -> reporterSourceHash (Anti-Sybil)
   │  Triggers GitHub API repository_dispatch
   ▼
GitHub Actions (.github/workflows/threat-feed.yml — hourly cron + dispatch)
   │  1. Syncs official Cloudflare / Googlebot / Bingbot safelist
   │  2. Rejects safelisted / invalid / >21-day expired reports
   │  3. Computes Tier-1 (1 source) vs Tier-2 (>=2 distinct instances & /24 sources)
   │  4. Builds feed.json, blocklist.txt, stats.json, and Portal index.html
   ▼
GitHub Pages Global CDN ($0 hosting)
   │  Polled every 15m by MirageGuard instances & firewalls (Cloudflare WAF, CrowdSec, Nginx, pfSense)
```

## 5. SecOps & Enterprise Observability

- **SOC Console & Least-Privilege RBAC**: Built-in dark-mode dashboard (`/__mirage/dashboard`) protected by `HttpOnly; SameSite=Strict` cookies, with optional separate read-only `SIEM_API_TOKEN` for automated telemetry scraping and `ALLOW_QUERY_TOKEN_AUTH="false"` lockout.
- **Prometheus & Structured JSON Logs**: Native Prometheus exposition (`/__mirage/metrics`), Kubernetes liveness/readiness probes (`/healthz`, `/readyz`), and single-line JSON audit logs on `stdout` for Splunk, Elastic, Datadog, and FluentBit.
- **SIEM CEF & HMAC-Signed SOAR Webhooks**: `GET /__mirage/api/events.cef` and `WEBHOOK_FORMAT="cef"` emit ArcSight CEF events; setting `WEBHOOK_SECRET` attaches verifiable HMAC-SHA256 headers (`X-MirageGuard-Signature`, `X-MirageGuard-Timestamp`) for Cortex XSOAR, Sentinel Playbooks, Tines, AWS WAF, or F5 automation.
- **ChatOps & Optional Cloudflare Auto-WAF**: Native Slack & Discord webhook formatting, plus optional `CF_ACCOUNT_ID` + `CF_WAF_API_TOKEN` account-wide IP Access rules.
