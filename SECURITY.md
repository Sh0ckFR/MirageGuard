# Security Policy & Enterprise Trust Guarantees

MirageGuard is designed for **zero-friction, high-trust enterprise deployment** where production uptime, data sovereignty, and resistance to feed poisoning are non-negotiable.

## 1. Data Sovereignty & GDPR by Design

- **Zero Central SaaS Backend**: MirageGuard executes strictly inside the enterprise's own Cloudflare account or self-hosted container. Customer traffic, headers, cookies, and application payloads never leave your infrastructure.
- **Opt-In Anonymized Collective Reporting**: Collective threat sharing (`FEED_REPORT_ENABLED`) is **disabled by default**. When enabled, MirageGuard transmits only `{ ip, confidence, classification, patterns, adaptiveChains, honeytokenReuses, reporterInstanceId, observedAt }` — never domains, URLs, credentials, or user data.

## 2. Production Availability Guarantees (Zero-Risk Operations)

- **Standalone Canary Mode**: Enterprises can deploy MirageGuard with `UPSTREAM_URL=""` completely out-of-band (zero impact on production traffic paths).
- **Reverse Proxy Fail-Safe**:
  - Upstream fetches enforce configurable timeouts (`upstreamTimeoutMs`, default 10s).
  - Large responses (`> 512 KB`) and non-HTML binary streams are passed through without buffering.
  - Collective Threat Feed fetches (`feed.json`) are cached and fail-open if GitHub Pages is unreachable.
- **Anti-DoS Tarpit Protection**: Active tarpit sleeps are strictly bounded by `maxConcurrentTarpits` (default `50`). Under connection floods, MirageGuard sheds artificial latency while keeping Mirage responses and detection active, preventing attackers from turning the tarpit into a self-DoS.

## 3. Admin Console Hardening

- Constant-time token verification (`constantTimeEqual`).
- Browser sessions authenticate into an **`HttpOnly; SameSite=Strict`** cookie (`Secure` on HTTPS). Query-string tokens (`?token=...`) are immediately upgraded to an `HttpOnly` cookie and stripped via redirect so secrets do not linger in browser history or referrers.
- Always configure a high-entropy `ADMIN_TOKEN` (minimum 32 random characters) via `wrangler secret put ADMIN_TOKEN` or Docker secrets before exposing MirageGuard to the internet.

## 4. Anti-Poisoning & Anti-Sybil Collective Feed Controls

To prevent malicious actors from poisoning the community blocklist:

1. **Static + Dynamic Official Safelist**: Private networks (RFC1918), loopback, link-local, public DNS resolvers, and official published ranges for **Cloudflare, Googlebot, and Bingbot** are automatically stripped and can never enter `feed.json` or `blocklist.txt`.
2. **Anti-Sybil Consensus**: Promotion to **Tier 2** (`blocklist.txt`) requires confirmation from **≥ 2 distinct `reporterInstanceId`s AND ≥ 2 distinct hashed `/24` reporting subnets** (`reporterSourceHash`).
3. **21-Day Sliding TTL**: Entries not re-observed within 21 days are automatically expired every hour by GitHub Actions, protecting dynamic/reassigned IP pools.
4. **Mirage-First Default Policy**: `FEED_POLICY="mirage"` traps known Tier-2 IPs on non-root paths without issuing hard `403` errors to legitimate users sharing NATs.

## 5. Reporting a Vulnerability

If you discover a security vulnerability in MirageGuard, please open a private GitHub Security Advisory on this repository rather than a public issue. Include reproduction steps and affected component (`packages/core`, `apps/cloudflare-worker`, `apps/docker-server`, or `scripts/build-threat-feed.mjs`).
