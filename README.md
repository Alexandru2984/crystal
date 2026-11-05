# Crystal Traffic Analyzer & Threat Radar v2.1

A blazing-fast, sub-millisecond real-time Nginx traffic telemetry and **Intrusion Detection System (IDS / Threat Radar)** built entirely with **Crystal**, **Kemal**, and **WebSockets**.

Designed for high-throughput production environments behind **Nginx**, **Cloudflare Tunnels**, and systemd sandboxing.

---

## What Makes it Stand Out? (Leveraging Crystal's Superpowers)

### 🛡️ Heuristic Threat Detection Engine (Mini-IDS / WAF in Crystal)
Crystal runs at bare-metal C speed with zero GC pauses during evaluation. Every incoming Nginx access log line is analyzed in sub-milliseconds:
- **SQL Injection (SQLi):** `UNION SELECT`, `' OR 1=1`, `information_schema`, `sleep()`, hex encodings.
- **Path Traversal & LFI:** `../`, `%2e%2e%2f`, `/etc/passwd`, `/etc/shadow`, `win.ini`.
- **Sensitive Config & Admin Probes:** `.env`, `.git/`, `.aws/`, `wp-config.php`, `wp-login.php`, `xmlrpc.php`, `phpmyadmin`, `id_rsa`, `actuator/health`, `telescope`, `solr/`, `cgi-bin`.
- **Command Injection:** `;cat /etc/passwd`, `|id`, `$(whoami)`, `bash -i`, `nc -e`, `curl http`.
- **Velocity Burst / DoS Heuristic:** Sliding window rate tracking (>25 req/5s per IP) automatically flags velocity anomalies.
- **Dynamic Threat Scoring:** Every request receives a score (0–100) and an intrusion tag.

### 🚨 Real-Time DEFCON Threat Level Monitor
Server-wide security threat level dynamically calculated based on attack frequency and severity over rolling 60-second windows:
- **DEFCON 5:** All Clear (0 threats)
- **DEFCON 4:** Guarded (minor crawler/scanner probing)
- **DEFCON 3:** Elevated (multiple sensitive file targets)
- **DEFCON 2:** Substantial (active SQLi, Traversal or Command Injection attacks)
- **DEFCON 1:** Critical (high-velocity DoS burst or coordinated multi-vector intrusion)

### ⚡ Communicating Sequential Processes (CSP) via Crystal Channels
- Tail fibers read directly from `/var/log/nginx/` and pass raw log lines into typed `Channel(Tuple(String, Bool))` instances.
- A concurrent pool of worker fibers processes regex parsing, threat evaluation, and IP profile updates simultaneously without blocking log ingestion.
- Sub-millisecond broadcast latency to all connected WebSocket clients.

### 🔍 Interactive IP Intelligence & Inspector Modal
- Click **any IP** in the stream, rankings, or threat feed to open a cyberpunk inspection modal:
  - Total requests, error rate percentage, threat count, and max threat score.
  - Interactive timeline of recently accessed endpoints.
  - List of User-Agent strings used by the IP (detects spoofing / tool rotation).
  - One-click links to external intelligence: **AbuseIPDB**, **IPInfo**, and quick-filter feed by this IP.
- Dedicated REST endpoint: `GET /api/ip/:ip`.

### ⏱️ Time Machine & History Replay
- Memory ring buffer increased to **1,000 events** (< 15MB RAM).
- Frontend timeline scrubber slider allows operators to step back in time.
- **Replay mode:** Plays back captured events sequentially at 10x speed to re-evaluate how an attack or traffic spike unfolded.

### 📝 Automated Incident Report Generator
- Single-click **"Generate Report"** compiles a Markdown security post-mortem report directly from the Crystal engine:
  - Executive summary (processed requests, unique IPs, hostile IPs).
  - Breakdown of detected attack signatures.
  - Ranked list of top attacking IPs with timestamps and threat tags.
  - Ready to copy to clipboard or download as `.md` for post-mortems and incident response tickets.
- Dedicated endpoint: `GET /api/report`.

### 🎨 Themes & Cyberpunk Audio Soundscape
- **3 Built-in Themes:**
  1. *Cyberpunk Neon* (Neon violet & cyan glassmorphism)
  2. *Matrix Terminal* (Phosphor green `#00ff66` on pure black `#050805`)
  3. *Nordic Midnight* (Arctic icy blue `#38bdf8` on deep navy `#0b1120`)
- **Web Audio API Synth:** Zero external MP3/WAV files. Real-time synthesizer plays distinct audio cues:
  - Discrete blip on 2xx requests
  - Warning chime on 4xx/5xx errors
  - Red alert klaxon when a critical threat is intercepted or DEFCON drops to Level 1–2!

---

## Security Hardening
- **CSP Compliant (Self-Hosted):** Chart.js vendored locally (`/public/vendor/chart.umd.min.js`), completely satisfying strict Nginx CSP (`script-src 'self'`).
- **Rate-Limited Authentication:** In-memory sliding window rate limiter on `POST /login` (max 5 failed attempts per 10 minutes with cooldown).
- **Secure Encrypted Sessions:** 256-bit cryptographically secure random tokens with 24-hour TTL, automatic background pruning, `SameSite=Strict`, `HttpOnly`, and `Secure` cookie attributes.
- **Origin Validation:** Cross-Site WebSocket Hijacking (CSWSH) protection.
- **Loopback Binding:** Kemal listens only on `127.0.0.1:8070` behind Nginx.
- **Isolated Systemd Service:** Sandboxed under `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `MemoryMax=128M`.

---

## Test Suite & CI

Run unit tests locally:
```bash
cd traffic-analyzer
crystal spec
```
All 14 unit specs validate log parsing, threat signatures, velocity tracking, DEFCON calculations, session managers, and ring buffers in < 5ms!

Automated GitHub Actions workflow: [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
