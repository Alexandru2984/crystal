# Crystal Traffic 4.0

A self-hosted Nginx traffic telemetry and passive threat radar built with Crystal, Kemal and self-hosted Chart.js. Unauthenticated visitors see a public product landing page (`/`) and an interactive synthetic live demo (`/demo`). Authenticated operators get a private real-time operations workspace without sending logs to any analytics or enrichment service.

## Public surface (zero real telemetry)

- `/` (unauthenticated): indexable product showcase with SEO metadata, Open Graph/Twitter cards, SVG social preview (`/og-image.svg`), JSON-LD, architecture overview and security posture.
- `/demo`: browser-only live simulator using RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::x`) with scenario buttons (SQLi, Log4Shell, Shellshock, Path Traversal, 5xx spike), live incident correlation and client intelligence. Makes zero `/api/` or `/live` requests.
- `/robots.txt` and `/sitemap.xml`: generated dynamically from `APP_ORIGIN`; allow `/` and `/demo`, disallow `/api/`, `/live`, `/login` and `/login/mfa`.

## Operator workspace (authenticated)

- **Overview & Trends**: live RPS throughput, status/method charts, plus a stacked status timeline (`Retained`, `1h`, `24h`, `7d`, `30d`). Persistent trends store integer aggregate counters only (`trends.json`, mode `0600`) — zero IPs, paths, query keys or user agents written to disk.
- **Requests**: live WebSocket stream, structured search (`status:5xx path:/api`, `ip:192.0.2.1`, `method:POST score:75`, `bot:true`, `endpoint:/api/orders`, `tag:Log4Shell`), saved browser-local views, CSV/JSON exports and a **Request detail drawer** (click any row) with one-click JSON copy and pivot filters.
- **Radar**: DEFCON monitor, live signature feed, flagged sources and an interactive **12-rule detection catalog** (`Command Injection`, `Shellshock`, `Log4Shell` with bounded JNDI deobfuscation, `Path Traversal`, `SQLi`, `PHP Wrapper`, `SSRF Probe`, `XSS`, `SSTI`, `Scanner Tool`, `Velocity Burst`, `Sensitive Probe`).
- **Incidents**: correlation by source/endpoint, local triage and notes, captured timelines, privacy-minimized summary JSON/Markdown and explicit private evidence bundles. See [incident workspace guide](docs/INCIDENT-WORKSPACE.md).
- **Analytics**: top IPs, endpoints, user agents, referrers and **Client Intelligence** (browsers, operating systems, device classes, AI bots, search bots, CLI tools and scanners).
- **Investigate**: endpoint error analysis, source health/retention metadata, 32-IP watchlist, configurable alert inbox, opt-in desktop notifications and unread badge in page title.
- **Access (Security Center)**: optional RFC 6238 TOTP two-factor status + browser-verified enrollment helper, active operator session list with selective/global revocation (immediately disconnects matching WebSockets), and a bounded mode-`0600` authentication audit log.
- **UX & Themes**: Command palette (`Ctrl+K` / `Cmd+K`), keyboard shortcuts overlay (`?`), tab keys `1`–`8`, URL hash deep links, pause/resume/replay scrubber, five themes (`Auto`, `Nordic Midnight`, `Cyberpunk Neon`, `Matrix Terminal`, `Daylight Light`), reduced motion and responsive layouts from 320 px upward.

Detection is passive. A signature match does not prove compromise, a successful attack or blocked traffic. The software is not an enforcing WAF. No guaranteed latency, memory use, throughput or zero-GC claim is made.

## Security and retention

- **Auth**: bcrypt (cost 12+), constant-time username comparison, opaque `__Host-crystal` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`, 24h absolute / 60m idle TTL), session rotation on re-login, optional RFC 6238 TOTP (`ADMIN_TOTP_SECRET`) with dedicated `__Host-crystal-mfa` challenge cookie and anti-replay step guard.
- **Rate limiting**: IPv6 `/64` grouping (unwrapping IPv4-mapped addresses), bounded table with pruning (no blind global lockout on full map) and aggregate bcrypt work budget.
- **Headers & CSP**: app is the single source of `Content-Security-Policy` (`script-src 'self'; style-src 'self'` — zero `'unsafe-inline'`), `COOP`/`CORP: same-origin`, `Origin-Agent-Cluster: ?1`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy`, `Cache-Control: ... no-transform` and per-route `X-Robots-Tag`. The dedicated Nginx vhost adds HSTS only.
- **Proxy & privacy**: Nginx overwrites `X-Real-IP` with `$remote_addr` and strips `CF-Connecting-IP`; Crystal trusts `X-Real-IP` only from loopback peers. All write routes and socket handshakes check `APP_ORIGIN`. `/live` checks authentication before revealing viewer capacity. Query **values** are redacted before storage, broadcast and export.
- **Bounds**: 1,000 requests, 200 threats, 100 server errors, 1,024 LRU IP profiles (10 paths / 16 UAs each), 8 viewers, 32 queued outgoing frames per viewer, 4 KiB incoming WS limit, 512-record ingestion queue. Persistent files in `STATE_DIR` (`trends.json`, `auth-audit.jsonl`) are atomic, bounded and mode `0600`.

See the [audit](docs/SECURITY-AUDIT.md), [roadmap](docs/ROADMAP.md), [operations and rollback guide](docs/OPERATIONS.md), and [incident runbook](docs/INCIDENT-RESPONSE.md).

## Development and verification

Requires Crystal 1.18.2+, Shards, Python 3 and Node 24 for development checks. Production is a compiled Crystal binary with static assets; Node is not a runtime dependency.

```bash
cd traffic-analyzer
shards install --production
npm ci --ignore-scripts
crystal tool format --check src/*.cr spec/*.cr
crystal spec
npm test
npm run check
mkdir -p bin
crystal build src/analyzer.cr --release --no-debug -o bin/analyzer
npx playwright install chromium
cd ..
python3 scripts/check_static.py
python3 scripts/test_deploy.py
python3 scripts/verify.py --binary traffic-analyzer/bin/analyzer --browser
```

To generate a TOTP secret for `/etc/traffic-analyzer/app.env`:

```bash
./traffic-analyzer/bin/analyzer --generate-totp
```

`scripts/verify.py` starts isolated loopback servers with synthetic logs and fixture credentials, verifying public landing/demo isolation, SEO headers, strict CSP, session rotation, IPv6 `/64` throttling, Security Center revocation, rules catalog, trends API, full 2FA/TOTP challenge + anti-replay + persistent `0600` audit, live tailing, logout revocation and responsive Chromium layouts (320/390/768/1440 px).

## Deployment and CI

`scripts/deploy.sh` installs locked shards, runs specs and JS tests, builds a release into `.releases/<sha>`, verifies HTTP/WebSocket behavior, switches `.releases/current` atomically and restarts `traffic-analyzer.service`, rolling back automatically if health checks fail.

GitHub Actions runs formatting, Crystal specs, JS tests/checks, static CSP/SEO/vhost checks, deployment regressions, release build and full browser regressions using commit-pinned actions and read-only permissions.
