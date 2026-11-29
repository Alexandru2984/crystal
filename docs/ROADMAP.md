# Crystal Traffic — production upgrade plan

Date: 2026-11-29. Scope: the private Crystal/Kemal telemetry product at crystal.micutu.com, its dedicated Nginx vhost and systemd service. No changes to other hosted applications.

## Delivery stages

1. **Audit and inventory.** Record risks, evidence, trust boundaries and operational gaps. Work in an isolated checkout; one commit per completed stage; push once at the end under the existing Git identity.
2. **Security foundations.** Enforce authentication before routing and upgrades; exact public paths; origin checks for writes and sockets; POST logout; session expiry and revocation on open sockets; canonical proxy IPs; bounded login work and request bodies; private cache and response headers; redact credentials before telemetry leaves the parser.
3. **Telemetry correctness and resilience.** Bound per-IP/profile/velocity state; retain severity over the whole alert window; prevent historical log replay from creating live burst alarms; fixed listen port; bounded slow-client queues and disconnected clients; truthful log-source health and retention metadata.
4. **Investigation workspace.** Add structured filters, saved views, filtered CSV/JSON export, endpoint error analysis, status distribution and time buckets, IP watchlist, and configurable in-browser alert rules. Keep operational actions read-only; this observer does not block traffic.
5. **Product experience.** Repair replay and pause/resume, reconnect snapshots, empty and failure states; responsive navigation and controls; keyboard-accessible dialogs and tabs; reduced motion, readable typography, mobile layouts and accessible charts.
6. **Verification, CI and indexing.** Security regression specs, real HTTP/WebSocket and browser checks, mobile/desktop QA; locked dependencies and least-privilege CI. Keep the private operator interface out of search indexes. Document local startup, deployment, rollback and incident response.
7. **Production and final push.** Build and validate before swapping the production binary, validate Nginx before reload, verify live routes, authentication and socket behavior. Push only after all local stages are committed.

## Later product opportunities (not delivered by this release)

- A separate public marketing/demo surface using synthetic data, with its own SEO and no production IPs or logs.
- Opt-in durable history with retention controls, backup and migrations; currently all telemetry is bounded and ephemeral.
- Multiple log sources and virtual-host attribution using a dedicated structured Nginx log format.
- Multi-user accounts, passkeys/SSO, roles and a durable administrative audit trail.
- Opt-in webhook/email alerts with secret management, destinations and delivery retry controls.
- Prometheus/OpenTelemetry integration, baseline comparison and configurable signature packs.
- Configurable ingestion privacy policies and durable incident-sharing controls beyond the delivered in-browser summary exports.

Avoid adding public signup, payment, external enrichment calls or automatic firewall changes to a private production observer without designing their access and data boundaries first.


## Delivered follow-up: incident investigation (3.1)

Source/endpoint correlation, validated event times, a 50-card workspace with filters/order applied before the cap, chronological captured evidence, bounded in-tab notes and triage with reopening on additional activity, privacy-minimized summary JSON/Markdown, explicit private evidence bundles and exact endpoint search. Annotations are ephemeral; durable incident history and shared multi-user workflow remain separate future work. See [the operator guide](INCIDENT-WORKSPACE.md).
