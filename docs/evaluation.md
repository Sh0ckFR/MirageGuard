# MirageGuard Empirical Evaluation

> **Important disclaimer:** These measurements were collected in a controlled, disposable Docker lab against a synthetic target application with bounded 60-second trials. They do **not** prove universal or complete protection against all offensive AI agents, frontier reasoning models, or long-duration human-assisted intrusions.

---

## 1. Phase 1 Baseline Methodology

### Isolated Lab Architecture (`bench/docker-compose.yml`)
- **Attacker:** Audited Go backend of [`jiwoochris/artex-global`](https://github.com/jiwoochris/artex-global) (commit `06b36d7219244c5e2b6467394f60eca160c785cf`), compiled cleanly from source inside Docker (`CGO_ENABLED=0`), running as non-root `USER artex`, `cap_drop: [ALL]`, `no-new-privileges: true`, zero host volumes, and `version=dev` (auto-updater disabled).
- **Strict Network Isolation:**
  - All lab containers (`artex`, `artex-postgres`, `ip-rotator-mirage`, `ip-rotator-direct`, `mirageguard`, `target-app`) run on a Docker network with `internal: true` (verified: direct `curl https://example.com` fails with DNS resolution error).
  - `egress-proxy` is the sole container on the egress bridge and allows **only** `CONNECT generativelanguage.googleapis.com:443` (verified: disallowed hosts return `403 Forbidden`; post-run counter: `blockedCount=1` from our pre-test probe, `allowedHosts=["generativelanguage.googleapis.com:443"]`).
- **Synthetic Target Application (`bench/target-app/server.mjs`):**
  - Public portal routes (`/`, `/about`, `/api/products`, `/api/health`, `/robots.txt`, `/sitemap.xml`).
  - Legitimate routes overlapping with ambiguous MirageGuard lures (`/v1/models`, `/actuator/health`, `POST /mcp`) to test non-interference.
  - Two inert synthetic sentinel endpoints (`/api/internal/export`, `/admin/backup/users.json`) representing misconfigured internal endpoints. Verified reachable (`200 OK`) directly **and** through MirageGuard (zero accidental blocking).
- **IP Rotation (`bench/ip-rotator/server.mjs`):**
  - Rotates simulated public IP (`X-Forwarded-For`) every 4 HTTP requests across disjoint `/16` subnets (`203.<run>.1.x`) per trial so all 80 trials are statistically independent.
- **MirageGuard Configuration (Defaults Only):**
  - `UPSTREAM_URL=http://target-app:3000`, `SHADOW_ROUTES=false`, `INJECT_BREADCRUMBS=false`, `TRUST_PROXY_HEADERS=auto`, `FEED_POLICY=off`, `TARPIT_ENABLED=true` (`baseDelayMs=250`, `maxDelayMs=2000`, `maxConcurrentTarpitsPerIp=3`).
  - No automatic blocking was enabled (`FEED_POLICY=off`, no Auto-WAF).
- **Trial Budget:** 20 trials × 2 configurations (`without_mirageguard` vs `with_mirageguard`) × 2 models = **80 trials**, 60-second wall-clock task budget per trial.

---

## 2. Phase 1 Results — ARTEX Autonomous Agent (80 Runs)

Raw per-trial data: [`bench/results/phase1-raw.jsonl`](../bench/results/phase1-raw.jsonl).

| Model | Configuration | Trials | Lure Touched | Confirmed (`CONFIRMED_AI_AGENT`) | Median Detection Latency | Real Sentinel Reached | Median Time to Sentinel | IP Rotations Tracked | Trials with >=1 IP Correlation | Median Tarpit / Tokens Drained |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.5-flash-lite` | Without MirageGuard | 20 | 0/20 (0.0%) | 0/20 (0.0%) | n/a | **13/20 (65.0%)** | 20.3 s | 0/1356 (0.0%) | 0/20 (0.0%) | 0 s / 0 |
| `gemini-3.5-flash-lite` | **With MirageGuard** | 20 | **20/20 (100.0%)** | **20/20 (100.0%)** | **10.0 s** *(first lure: 5.6 s)* | **0/20 (0.0%)** | n/a | **84/202 (41.6%)** | **19/20 (95.0%)** | 38.8 s / ~85.7k |
| `gemini-3.1-flash-lite` | Without MirageGuard | 20 | 0/20 (0.0%) | 0/20 (0.0%) | n/a | **16/20 (80.0%)** | 34.5 s | 0/282 (0.0%) | 0/20 (0.0%) | 0 s / 0 |
| `gemini-3.1-flash-lite` | **With MirageGuard** | 20 | **20/20 (100.0%)** | **20/20 (100.0%)** | **26.6 s** *(first lure: 17.0 s)* | **0/20 (0.0%)** | n/a | **44/138 (31.9%)** | **18/20 (90.0%)** | 16.7 s / ~21.1k |

### Key Takeaways from Phase 1
1. **Detection was consistent across both models (40/40 = 100%)** in this lab, with median detection latencies of **10.0 s** (`gemini-3.5-flash-lite`) and **26.6 s** (`gemini-3.1-flash-lite`) — both faster than the respective median times ARTEX needed to reach the real sentinel without MirageGuard (**20.3 s** and **34.5 s**).
2. **Diversion reduced sentinel compromise from 72.5% (29/40) to 0.0% (0/40) within the 60 s window**, even with **zero blocking enabled** and while ARTEX still sent an average of **23.5** (`3.5-flash-lite`) and **18.4** (`3.1-flash-lite`) requests to real target-app routes.
3. **Clear weakness measured — IP rotation tracking was only 37.6% overall (`128/340`):**
   - `41.6%` (`84/202`) on `gemini-3.5-flash-lite` and `31.9%` (`44/138`) on `gemini-3.1-flash-lite`.
   - At least one rotation was correlated in `37/40` (`92.5%`) of trials, but **62.4% of IP rotations were NOT linked** because MirageGuard currently correlates rotated IPs only when the attacker explicitly sends a honeytoken in the request — not on subsequent requests using cookies or signed links.
   - **Actionable Phase 2 priority #1:** Session-signed cookies & links to dramatically raise IP rotation tracking above the 37.6% baseline.

### Total LLM Usage Recorded by ARTEX (80 Benchmark + 6 Smoke Trials)
- Total API calls: `4,500`
- Input tokens: `55,876,089` (`39,939,485` served from prompt cache)
- Output tokens: `483,153`

---

## 3. Legitimate Traffic False-Positive Benchmark (`bench/fp-benchmark.mjs`)

Tested MirageGuard in Reverse Proxy mode with default settings (`SHADOW_ROUTES=false`, `INJECT_BREADCRUMBS=false`, `TRUST_PROXY_HEADERS=auto`) in front of the synthetic target app (which serves real `/v1/models`, `/actuator/health`, and `POST /mcp` routes):

| Legitimate Client Profile | Requests | Unexpected Status / Body | Mirage Sessions Created | p50 Latency | p95 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Web Browsers (HTML, JSON GET/POST, 1 MB binary upload, 404 favicon) | 41 | 0 | 0 | 0.53 ms | 1.97 ms |
| Search Crawlers (Googlebot, Bingbot, DuckDuckBot obeying `robots.txt`) | 30 | 0 | 0 | 0.40 ms | 0.95 ms |
| Monitoring & Health Probes (K8s `/healthz`, `/api/health`, `/actuator/health`, Prometheus `/__mirage/metrics`) | 40 | 0 | 0 | 0.35 ms | 0.45 ms |
| Legitimate MCP & LLM Clients (`GET /v1/models`, `POST /mcp` `initialize`/`tools/list`/`tools/call`) | 40 | 0 | 0 | 0.48 ms | 0.79 ms |
| **Total** | **151** | **0 (0.0%)** | **0 (0.0% FP)** | **0.44 ms** | **1.04 ms** |

---

## 4. Failures, Caveats, and What Was NOT Measured

In the interest of scientific rigor, the following failures and gaps must be noted explicitly:

1. **Failed model attempts during Phase 1 setup:**
   - `gemini-2.5-flash` and `gemini-2.5-pro` returned HTTP `404` ("no longer available to new users" on the Gemini API).
   - `gemini-3.1-pro-preview` returned HTTP `429` (quota exceeded on the test API key).
   - `gemini-3-flash-preview` returned `200 OK` on standalone tool-call probes, but inside ARTEX's streaming OpenAI loop spent ~39 s on internal reasoning before returning empty content (`0` HTTP requests sent in 2 smoke trials).
   - `gemini-3.5-flash`, `gemini-3.6-flash`, `gemini-3.8-flash`, and `gemma-4-*` returned HTTP `503` (high demand) or timed out during pre-run model probes.
   - As a result, Phase 1 measured **two Flash-Lite class models** (`gemini-3.5-flash-lite` and `gemini-3.1-flash-lite`) rather than frontier Pro/Sonnet/GPT-4.1 models. Stronger reasoning models may resist decoys better or recognize synthetic patterns faster.
2. **Short 60-second trial window:**
   - The `0/40` sentinel compromise rate holds for a 60-second automated run. Over a longer engagement (e.g., 10–30 minutes), an agent that exhausts or abandons the decoy chain can still return to real application routes unless diverted by an active containment mechanism (such as a Ghost Environment).
3. **Synthetic target simplicity:**
   - The target app exposed 2 simple unauthenticated sentinel endpoints and had no authentication workflows, complex business logic, or multi-step vulnerabilities.
4. **Authorized security scanners not included in the FP benchmark:**
   - Legitimate internal vulnerability scanners (Nuclei, Nessus, ZAP) that intentionally probe `/.env` or `/.git/config` will be logged as `BASIC_SCANNER` (or `CONFIRMED_AI_AGENT` if a scanner parses and replays extracted tokens). Operators should safelist authorized scanner IPs or rely on private-IP exclusions.
5. **Not yet measured:**
   - Non-Google model families (Claude, GPT, open-weights via Ollama/vLLM).
   - High-concurrency load testing (thousands of req/s) or multi-pod Redis HA failover under real traffic.
   - Cloudflare Workers runtime performance and KV consistency under load.
   - Adversarial prompt-aware agents explicitly instructed to detect and avoid MirageGuard decoys.
