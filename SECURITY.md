# Security Policy & Operational Guarantees

MirageGuard is designed for **sovereign, low-impact deployment** with defensive defaults, fail-open request handling, and resistance to feed poisoning and fingerprinting.

## 1. Data Sovereignty & GDPR by Design

- **Zero Central SaaS Backend**: MirageGuard executes strictly inside your own Kubernetes cluster, self-hosted container, or Cloudflare account. Customer traffic, headers, cookies, and application payloads never leave your infrastructure.
- **Opt-In Anonymized Collective Reporting**: Collective threat sharing (`FEED_REPORT_ENABLED`) is **disabled by default**. When enabled, MirageGuard transmits only `{ ip, confidence, classification, patterns, adaptiveChains, honeytokenReuses, reporterInstanceId, observedAt }` for **public IPs only** — never domains, URLs, credentials, user data, or private/internal IPs.

## 2. Production Availability & Safe Defaults

- **Standalone Canary & Selective Routing**: Deploy MirageGuard out-of-band (`UPSTREAM_URL=""`) or behind NGINX/F5/Ingress routing only decoy paths so legitimate production traffic never traverses MirageGuard.
- **Ambiguous Routes Defer to Your App (`SHADOW_ROUTES="false"`)**: In reverse proxy and middleware modes, paths that legitimate apps might serve (`/v1/models`, `/mcp`, `/actuator/*`, `/.well-known/agent.json`, `/api/v2/*`, `/swagger.json`, `/graphql/internal`, `/internal/admin`) are forwarded to your application first and only trapped if the application returns `404`.
- **Breadcrumbs Off in Reverse Proxy Mode**: `INJECT_BREADCRUMBS` defaults to `false` when `UPSTREAM_URL` is configured so proxied HTML/headers are not modified unless explicitly opted in.
- **Fail-Open Resilience**:
  - If the `StateStore` (Redis/SQLite/KV) or deception engine throws an error, MirageGuard fails open and forwards the request to the upstream application / `next()`.
  - Upstream fetches enforce configurable timeouts (`upstreamTimeoutMs`, default 10s), support streaming POST/PUT bodies (`duplex: 'half'`), strip `Content-Encoding` on fetch-decompressed responses, block protocol-relative SSRF (`//other-host/x`), and never expose internal error details in `502` responses.
  - Large uploads are streamed directly without calling `Request.clone()`. Body inspection on lure routes is strictly capped at 16 KB, honeytoken lookups at 16 per request, and per-session lists (`relatedIps`, `issuedTokens`, `issuedPaths`, `signals`, `events`) are bounded.
  - Collective Threat Feed fetches (`feed.json`) are cached, deduplicated in-flight, fail-open, and backed off exponentially when unreachable so offline/air-gapped deployments never stall per request.
- **Anti-DoS Tarpit Protection**: Active tarpit delays are bounded both globally (`maxConcurrentTarpits`, default `50`) and per client IP (`maxConcurrentTarpitsPerIp`, default `3`), preventing a single client from starving tarpit slots or exhausting server sockets.

## 3. Admin Console, Client IP & Webhook Hardening

- **Anti-Fingerprinting & Kerckhoffs Polymorphism**: MirageGuard never relies on security-by-obscurity. Every deployment derives unique dynamic paths, honeytoken prefixes, verification headers, MCP tool names, and breadcrumb headers from its secret `DECEPTION_SEED` (persisted alongside SQLite or in Cloudflare KV — never a constant). Health probes (`/healthz`, `/readyz`) return only `{ "status": "ok" }` with no product name.
- **Anti-Spoofing Client IP Extraction**:
  - `TRUST_PROXY_HEADERS` defaults to `auto`: proxy headers are trusted **only** when the raw TCP peer IP is private/loopback (direct internet clients cannot spoof headers).
  - Provider-specific headers (`CF-Connecting-IP`, `True-Client-IP`, `X-Azure-ClientIP`) are ignored unless explicitly configured via `CLIENT_IP_HEADER` (Workers defaults to `cf-connecting-ip`).
  - `X-Forwarded-For` is parsed right-to-left using `TRUSTED_PROXY_HOPS` (default `1`), and all non-IP strings are rejected.
- **Private IP Protection**: Private (RFC1918, ULA), loopback, CGNAT, link-local, and reserved IPs are **never** blocked by the collective feed, never submitted to Cloudflare Auto-WAF, never reported to the community feed, and never exported in `blocklist.txt` or `reports.jsonl`.
- **No Default Passwords & Signed Expiring Sessions**:
  - Weak defaults and placeholders (`mirage-dev-token`, `change-me-before-production`, etc.) are rejected. Docker auto-generates and prints a random token on startup if `ADMIN_TOKEN` is unset; Cloudflare Workers and the core library keep the SOC console closed (`503`) until a strong secret is set.
  - Constant-time token verification (`constantTimeEqual`), expiring HMAC-SHA256 signed `HttpOnly; SameSite=Strict` session cookies (`Secure` on HTTPS), `?token=` URL login disabled by default (`ALLOW_QUERY_TOKEN_AUTH="false"`), and optional least-privilege read-only `SIEM_API_TOKEN`.
- **Signed SOAR Webhooks**: Setting `WEBHOOK_SECRET` signs every outbound webhook payload with HMAC-SHA256 (`X-MirageGuard-Timestamp` + `X-MirageGuard-Signature: sha256=...`).
- **Container & Kubernetes Hardening**: Official GHCR Docker images run as non-root `USER node`, include SBOM + GitHub SLSA Build Provenance attestations, and ship manifests compatible with Kubernetes `PodSecurity: restricted`.

## 4. Anti-Poisoning & Anti-Sybil Collective Feed Controls

To prevent malicious actors from poisoning the community blocklist:

1. **Static + Dynamic Official Safelist**: Private networks (RFC1918), loopback, link-local, public DNS resolvers, and official published ranges for **Cloudflare, Googlebot, and Bingbot** are automatically stripped and can never enter `feed.json` or `blocklist.txt`.
2. **Anti-Sybil Consensus**: Promotion to **Tier 2** (`blocklist.txt`) requires confirmation from **>= 2 distinct `reporterInstanceId`s AND >= 2 distinct hashed `/24` reporting subnets** (`reporterSourceHash`).
3. **21-Day Sliding TTL**: Entries not re-observed within 21 days are automatically expired every hour by GitHub Actions, protecting dynamic/reassigned IP pools.
4. **Mirage-First Default Policy**: `FEED_POLICY="mirage"` traps known Tier-2 public IPs on non-root paths without issuing hard `403` errors to legitimate users sharing NATs.

## 5. Known Limitations & Non-Goals

- MirageGuard is **not a WAF** and does not protect against vulnerabilities in real application endpoints.
- Detection accuracy has not yet been empirically measured against live offensive AI agents in production; current verification covers automated unit/integration tests and the built-in behavioral simulator.
- A single high-weight signal (such as a semantic canary or cross-IP honeytoken pivot) is sufficient to reach `CONFIRMED_AI_AGENT`, and adaptive non-AI scripts that parse and replay extracted honeytokens will also trigger that classification.
- The optional community feed ingest relay (`apps/feed-ingest-worker`) is unauthenticated and relies on `/24` subnet hashing, safelists, and consensus rather than cryptographic organization attestation.

## 6. Reporting a Vulnerability

If you discover a security vulnerability in MirageGuard, please open a private GitHub Security Advisory on this repository rather than a public issue. Include reproduction steps and affected component (`packages/core`, `apps/cloudflare-worker`, `apps/docker-server`, or `scripts/build-threat-feed.mjs`).
