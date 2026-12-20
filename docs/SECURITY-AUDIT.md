# Security review and operational inventory

Reviewed: 2026-11-29. Baseline: ac74aeb. Method: source review, dedicated service/vhost inspection, unauthenticated read-only probes and 14 existing specs. No brute-force, exploitation or load testing against production.

## Trust model

Internet → Cloudflare → local Nginx → loopback Kemal → Nginx access/error logs → private operator browser. Direct HTTPS Nginx traffic also exists. Log fields and forwarding headers are attacker controlled unless sanitized at their respective boundary. The service reads logs across this VPS, so a telemetry disclosure can reveal requests for other hosted services.

## Findings at baseline

| ID | Priority | Evidence and consequence | Delivery stage |
| --- | --- | --- | --- |
| S01 | High | `client_ip` trusts CF-Connecting-IP, X-Forwarded-For and X-Real-IP; the dedicated vhost does not overwrite these. Forged identities can bypass per-IP login throttling. | 2 |
| S02 | High | IP profiles, user-agent sets, velocity maps and timestamp arrays have no capacity bounds. Unique IP/UA floods can exhaust the 128 MiB service limit. | 3 |
| S03 | High | Open sockets have no session revalidation; logout/24-hour expiry only affects later HTTP requests. Existing sockets can continue receiving logs. Broadcast holds one mutex during socket I/O. | 2–3 |
| S04 | High | Paths/referrers/error messages can contain tokens, passwords and user data; all are sent to browsers and exports without credential redaction. | 2 |
| S05 | Medium | Public allowlist uses arbitrary prefixes (`/health...`, `/login...`); route filters depend on framework route matching. Use a dedicated middleware before static/routing and upgrades. Baseline anonymous `/live` probe returned 403; no anonymous socket disclosure was demonstrated. | 2 |
| S06 | Medium | GET logout mutates state; no explicit write-origin check; health publicly reveals security activity. Login has no aggregate work budget and large form bodies use framework defaults. | 2 |
| S07 | Medium | Authenticated responses lack cache prevention. Shared Nginx CSP allows inline scripts and analytics; private dashboard loads external analytics. | 2, 5 |
| S08 | Medium | CSV quotes are not escaped for every column and attacker-controlled cells can be interpreted as spreadsheet formulae. | 4 |
| S09 | Medium | DEFCON loses severity on the next tick because it retains timestamps without scores. Preseed parses old records as current requests, causing spurious bursts. | 3 |
| S10 | Medium | Reconnection appends the snapshot to existing counters and rows; paused queues and browser ranking maps can grow without bound. Scrubber changes state without showing history. | 5 |
| S11 | Medium | Startup silently chooses another port if 8070 is busy, leaving Nginx pointing at the wrong service. No checked-in deployment/rollback contract. | 3, 6 |
| S12 | Low | Lockfile is ignored, dependency version unconstrained, workflow has no explicit permissions/concurrency; claims of encrypted sessions, WAF enforcement, zero GC pauses and guaranteed latency are unsupported. | 6 |

## Blast radius and detection

Worst case: an operator session or service compromise exposes retained IPs, user agents, request paths and error details across VPS services; privileged service compromise is constrained by the existing dedicated account, loopback-only access, read-only filesystem, no capabilities, log mounts and 128 MiB limit. Actual human/user count and financial loss cannot be quantified from these logs; no invented ALE estimate is appropriate.

Top threats: identity spoofing at the proxy boundary; information disclosure via sessions/telemetry; denial of service through unbounded state and slow sockets. Detection should combine bounded authentication event logs, service restart/memory monitoring and log-source freshness. Browser alerts only run while an operator has the page open; they are not an on-call notification system. There is no evidence of a staffed on-call or a measured current detection time.

## Response and vendors

Use the incident runbook added with operational documentation. Its walkthrough is a local exercise, not evidence of a real external incident response rehearsal. Cloudflare already carries traffic; GitHub hosts source/CI. No new telemetry, enrichment or analytics vendor is needed for this release. Contract/DPA status and regulatory scope cannot be determined from this checkout. Assess the actual data and applicable notification obligations with the owner if an incident occurs.

Verdict at baseline: **mitigate before deploying new functionality**. This is a scoped technical review, not a penetration-test certificate or a claim that every vulnerability is removed.


## Upstream dependency findings

The baseline Kemal 1.11.0 predates published fixes for HEAD/filter authorization bypass, range amplification and rejected-upgrade handling, plus later route-boundary and router WebSocket authorization fixes. Upgraded to the published **1.15.0** tag and locked dependencies. Source: [official Kemal advisories](https://github.com/kemalcr/kemal/security/advisories), [1.15.0 changelog](https://github.com/kemalcr/kemal/blob/v1.15.0/CHANGELOG.md). Affected code paths vary; this review did not attempt to exploit those issues on production.

The browser regression also caught `Referrer-Policy: no-referrer` making form POST Origin opaque in Chromium. Policy is now `same-origin`: same-origin form submissions retain a verifiable origin, external navigations receive no referrer. Write requests still reject absent, null and foreign origins. Rejected upgrades close their connection. Login only accepts URL-encoded forms; the app has no upload surface. Report fields escape HTML and Markdown delimiters.


## Operational delivery finding

S13 — **High operational risk:** the host webhook pulled source and restarted the previously compiled binary. Runtime HTML/static files were read directly from the mutable Git checkout, allowing mixed frontend/backend versions during builds or pulls. The release workflow now builds/tests before selecting an immutable commit directory, switches a symlink atomically, verifies liveness and restores the prior release on failure. The dedicated unit reads that release; only the Crystal webhook path invokes the new preparation script.

## Verification and residual scope

The upgraded implementation has parser/security specs, JavaScript logic regressions, an isolated HTTP/WebSocket runner and real Chromium interaction/layout checks. Private responses are no-store/noindex; the operator frontend has no analytics script. Event state, profiles, login identities, sessions, client queues and socket messages have explicit bounds. The eight-viewer cap and bounded ingestion queue are sized conservatively for this service's existing 128 MiB sandbox, not a benchmark guarantee.

Remaining work is explicit: this is a single-admin, in-memory, heuristic observer, without MFA/SSO, a durable security audit stream, server-side paging/notifications, long-term history or host-wide penetration testing. Query values are redacted, but arbitrary path segments and log text cannot be guaranteed free of sensitive data. Rate limits trade distributed login availability against bounded bcrypt work. The installed Crystal 1.18.2 toolchain remains unchanged for other VPS projects; toolchain upgrades should be tested separately. Contract/regulatory status and real incident exercises are not established by code changes.


## Incident-workspace follow-up (3.1)

The new workspace derives clusters locally from at most 1,000 already-authorized retained events. It introduces no incident-write API or persistent notes store. The only server route policy change is the exact static asset allowlist entry for `/incidents.js`. Triage/notes are bounded to 200 in-tab entries of 1,000 characters; detailed captured evidence is limited to 100 requests and summary timelines to 60 buckets. Displayed evidence and notes use DOM text/value APIs, never HTML interpolation.

Default summary exports omit IPs, URL paths/query keys, absolute event times, user agents, referrers, notes and incident identifiers; methods/signatures are reduced to known labels to avoid leaking arbitrary log text. Detailed exports are an explicit separate action and still may contain sensitive paths or notes. Summaries are not a guarantee of anonymity or cryptographic evidence provenance. Browser regressions exercise malicious-looking notes, no note persistence in localStorage, immutable open snapshots, summary/private export separation, reopening resolved clusters, keyboard focus with collapsed details and 28 panel/viewport combinations. Invalid calendar dates are rejected before correlation rather than normalized by JavaScript into another date.


## Round 2 security review and remediation (4.0)

Reviewed: 2026-12-20. Baseline: `5b35485`. Method: full source review, live Nginx/webhook/service header inspection, empirical PCRE2 backtracking test, static template audit and automated HTTP/WebSocket/Chromium/MFA regressions.

| ID | Priority | Evidence and remediation | Status |
| --- | --- | --- | --- |
| R2-01 | Medium | Per-address login throttling allowed IPv6 hosts rotating addresses within a `/64` to bypass limits and exhaust the global bcrypt budget. Fixed via `SecurityPolicy.throttle_key` grouping IPv6 by `/64` and unwrapping IPv4-mapped IPv6 addresses. | Fixed (`a7a324e`) |
| R2-02 | Medium | Full rate-limiter table (4,096 entries) returned a blanket 60s lockout to every new IP. Fixed by pruning expired entries first and falling back to the aggregate login CPU budget instead of blind denial. | Fixed (`a7a324e`) |
| R2-03 | Medium | Single-factor password authentication only. Added optional RFC 6238 TOTP (`ADMIN_TOTP_SECRET`) with dedicated `__Host-crystal-mfa` challenge cookie (5 min TTL, 5 max attempts) and monotonic anti-replay step tracking. | Fixed (`d68d57d`) |
| R2-04 | Medium | No durable authentication audit trail or active session visibility/revocation. Added bounded mode-`0600` JSONL `auth-audit.jsonl` in `STATE_DIR`, opaque session IDs (tokens never exposed), and selective/other/all session revocation that disconnects matching WebSockets immediately. | Fixed (`d68d57d`) |
| R2-05 | Low | `/live` checked `MAX_VIEWERS` before session validation, letting anonymous requests distinguish full vs available capacity. Reordered authentication ahead of the capacity check. | Fixed (`a7a324e`) |
| R2-06 | Low | Re-login did not invalidate a pre-existing session cookie; username comparison was not constant-time. Added session rotation on authentication and `Crypto::Subtle.constant_time_compare` after bcrypt always executes. | Fixed (`a7a324e`) |
| R2-07 | Low | CSP allowed `style-src 'unsafe-inline'` due to five static `style="display:none;"` attributes; COOP/CORP/Origin-Agent-Cluster headers were absent. Replaced attributes with `hidden`, tightened CSP to `style-src 'self'`, and added `COOP`/`CORP: same-origin`, `Origin-Agent-Cluster: ?1` and `X-Permitted-Cross-Domain-Policies: none`. | Fixed (`a7a324e`) |
| R2-08 | Low | Dedicated Nginx vhost duplicated CSP, `X-Robots-Tag`, framing, referrer and cache headers, and hardcoded `robots.txt` to `Disallow: /`. Moved ownership of per-route headers (including `no-transform`) to the application; vhost now sets HSTS and strips untrusted forwarding headers only. | Fixed (repo config updated; activated after release deploy) |
| R2-09 | Low | Signature engine missed Shellshock, Log4Shell (including nested `${lower:}`/`${::-}` obfuscations), SSRF cloud metadata probes, XSS, PHP stream wrappers, SSTI and modern scanners, and did not inspect Referer/User-Agent payloads. Extracted `src/detection.cr` (12 rules) with benign false-positive specs and `/api/rules`. | Fixed (`646d5c9`) |
| R2-10 | Low | Seeded IP profiles recorded wall-clock `Time.utc` instead of log timestamps; fallback error-log timestamps used inconsistent formatting; report host was hardcoded; global 429 response returned plain text. All fixed. | Fixed (`a7a324e`) |
| — | Info | Empirical PCRE2 backtracking check on `SQLI_REGEX` with 1–8 KB repeated `select ` and `/*` payloads completed in <= 0.5 ms (linear/JIT fast). No ReDoS confirmed. | Verified non-issue |

### Public surface boundary (4.0)

Unauthenticated `GET /` serves `src/landing.html` and `GET /demo` serves `src/demo.html` (`public/demo.js`) using documentation-range synthetic data only. Static checks (`scripts/check_static.py`) and browser assertions enforce zero `/api/` or `/live` calls from public templates, zero inline executable scripts/styles, and `noindex` on every private template. Persistent trend storage (`trends.json`, mode `0600`) retains integer counters only with zero IPs, paths, query keys or user agents.

