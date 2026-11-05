# Crystal Traffic Analyzer — Real-Time Nginx Telemetry & Security Dashboard

A blazing-fast, sub-millisecond real-time Nginx traffic monitor and security dashboard built with **Crystal**, **Kemal**, and **WebSockets**.

Designed for production environments behind **Nginx**, **Cloudflare Tunnels**, and systemd sandboxing.

---

## Key Features

### ⚡ Real-Time Engine & Telemetry
- **Zero-Overhead Log Streaming:** Asynchronous fiber-based tailing of `/var/log/nginx/access.log` and `error.log`.
- **In-Memory Ring Buffer:** Retains the last 300 access events and 50 error events in RAM. New WebSocket clients receive an instant batch init payload with zero shell spawns or disk thrashing.
- **WebSocket Heartbeat:** 30-second ping/pong cycle maintaining persistent connections through Cloudflare Tunnels and proxy timeouts.
- **Bandwidth Tracking:** Live KB/s rate and cumulative MB/GB data transfer calculations.
- **Bot & Scanner Detection:** Real-time identification of crawlers (Googlebot, Bingbot, Yandex) and security tools (curl, python, nmap, sqlmap, masscan, zgrab).

### 🛡️ Hardened Security Architecture
- **CSP Compliant (Self-Hosted):** Chart.js vendored locally to eliminate third-party CDN latency, tracking, and Content-Security-Policy violations.
- **Rate-Limited Authentication:** In-memory sliding window rate limiting on `POST /login` (max 5 failed attempts per 10 minutes with cooldown) protecting against bcrypt CPU exhaustion DoS.
- **Secure Encrypted Sessions:** Cryptographically secure 256-bit random tokens with 24-hour TTL, automatic background pruning, `SameSite=Strict`, `HttpOnly`, and `Secure` cookie attributes.
- **Cross-Site WebSocket Hijacking (CSWSH) Defense:** Explicit allowed-origins enforcement matching `crystal.micutu.com` and loopback.
- **Loopback Binding:** Kemal binds exclusively to `127.0.0.1` behind reverse proxy.
- **Dead Socket Pruning:** Proactive detection and eviction of stale sockets on write failure to prevent memory leaks and exception loops.

### 🎨 Modern Responsive UI / UX
- **Cyberpunk Dark Slate Theme:** Clean glassmorphism styling, vibrant neon status indicators, and high-contrast typography.
- **Full Mobile Responsiveness:** Adaptive layouts optimized for mobile smartphones, tablets, and wide monitors.
- **Live Stream Table:** Interactive real-time log table with method badges (GET, POST, PUT, DELETE, HEAD), status codes (2xx, 3xx, 4xx, 5xx), response sizes, and client IPs.
- **Interactive Controls:**
  - **Pause / Resume:** Freeze the live feed with one click or the `Spacebar` to analyze an event without losing incoming data.
  - **Instant Search / Filtering:** Filter live stream by IP, path, status code (e.g. `404`, `500`), method, or bot keyword.
  - **Export Data:** One-click instant export of telemetry to **JSON** or **CSV**.
  - **Audio Alert Synthesizer:** Toggleable Web Audio API alert chime on 5xx server errors.
- **Deep Analytics:** Top Client IPs, Top Request Endpoints, Top User Agents, and Top Referrers with visual percentage bars.
- **Nginx Error Monitor:** Dedicated real-time view of server errors with severity badges, client IPs, and target hosts.

---

## Architecture Overview

```
[ Visitor / Client Browser ]
             │
             ▼ HTTPS / WSS
   [ Cloudflare / Edge ]
             │
             ▼ Cloudflare Tunnel / Public IP
   [ Nginx Reverse Proxy (crystal.micutu.com) ]
             │
             ▼ HTTP / WS (127.0.0.1:8070)
  ┌──────────────────────────────────────────────────┐
  │ Crystal Traffic Analyzer (Kemal)                 │
  │                                                  │
  │  • Rate Limiter & Bcrypt Auth (POST /login)      │
  │  • Session Manager (24h TTL, Auto-Prune)         │
  │  • Ring Buffer (300 Access / 50 Error events)    │
  │  • WebSocket Hub (Heartbeat + Origin Check)      │
  │  • Nginx Log Parser (Combined & Error regexes)   │
  └──────────────────────────────────────────────────┘
             │                               │
             ▼ tail -F                       ▼ tail -F
    /var/log/nginx/access.log       /var/log/nginx/error.log
```

---

## Setup & Compilation

### Requirements
- **Crystal:** >= 1.18.0
- **Shards:** Kemal 1.11.0
- **Nginx:** Readable access & error logs (e.g., via `adm` group membership)

### Build Instructions
```bash
cd traffic-analyzer

# Install dependencies
shards install

# Run unit tests
crystal spec

# Compile optimized release binary
crystal build src/analyzer.cr --release -o bin/analyzer
```

### Running as a Service
The application runs as an isolated systemd service:
```bash
sudo systemctl status traffic-analyzer.service
sudo systemctl restart traffic-analyzer.service
```

Environment variables are loaded from `/etc/traffic-analyzer/app.env`:
```env
ADMIN_USER=admin
ADMIN_PASS_HASH=$2a$11$...
PORT=8070
```

---

## Test Suite & CI

Run the unit test suite locally:
```bash
cd traffic-analyzer
crystal spec
```

Automated GitHub Actions CI (`.github/workflows/ci.yml`) validates:
1. Syntax and dependency installation via Shards.
2. Full unit test execution across log parsers, rate limiters, session managers, and ring buffers.
3. Release binary compilation.
