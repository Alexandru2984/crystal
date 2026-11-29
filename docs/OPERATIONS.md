# Operations, deployment and rollback

## Production contract

- Public origin: `https://crystal.micutu.com`; existing Cloudflare Tunnel forwards to Nginx. Nginx listens on HTTP/HTTPS and forwards only this vhost to loopback `127.0.0.1:8070`.
- Keep the existing centrally maintained Cloudflare real-IP allowlist. The dedicated vhost overwrites X-Real-IP/X-Forwarded-For with `$remote_addr` and removes incoming CF-Connecting-IP before forwarding to Crystal. Never trust arbitrary forwarding headers at the application boundary.
- Dedicated account `crystaltraffic`, supplementary `adm` for read-only Nginx logs. Existing systemd restrictions, capability removal, filesystem protection, local-only network access, 32-task and 128 MiB limits remain in place.
- Runtime files: `/home/micu/crystal/.releases/<commit>/`; `current` selects the active release. Release directories must be traversable by the service account (0755), and the service mounts only the release tree read-only. Build caches and releases are ignored by Git.
- Secrets: `/etc/traffic-analyzer/app.env`, owned by root, mode 0600. The root-owned systemd manager injects it; the application never serves or copies it into a release. The legacy checkout `.env` is not read by the application and should not be used as deployment configuration.

`APP_ORIGIN` must be the exact browser origin, without a path/trailing slash. Local testing permits HTTP only on loopback. Missing credentials or an invalid bcrypt hash prevent startup. Set `PORT=8070`; occupied ports fail startup instead of drifting away from Nginx.

## Preparing credentials

Generate a bcrypt hash by passing a password through stdin, then place the hash in the root-only environment file. Do not put a password or the real environment file in Git, a command-line argument or a deployment log.

```bash
read -rs -p 'Operator password: ' crystal_admin_password
printf '%s' "$crystal_admin_password" | crystal eval 'require "crypto/bcrypt/password"; puts Crypto::Bcrypt::Password.create(STDIN.gets_to_end, cost: 12)'
unset crystal_admin_password
```

Configure `ADMIN_USER`, `ADMIN_PASS_HASH`, `APP_ORIGIN` and optionally the documented port/log paths. Prefer a long unique password; bcrypt only supports the first 72 bytes and the login endpoint rejects longer inputs.

## First migration from the legacy layout

1. Before updating checkout files, preserve the running binary, `public/`, and `src/index.html` / `src/login.html` together in `.releases/legacy-<baseline>`. Set `.releases/current` to this directory. No environment file belongs in a release.
2. Back up the dedicated Nginx vhost and systemd unit outside the repo, owned by root. Install `deploy/traffic-analyzer.service`, run `systemctl daemon-reload` and restart the legacy release once. This decouples live assets from later Git changes.
3. Install `deploy/crystal.micutu.com.conf` in the existing vhost path; preserve this host's certificate paths. Run `nginx -t` successfully before reloading Nginx. No shared proxy/snippet changes are necessary.
4. Fast-forward the checkout to the validated code and run `scripts/deploy.sh --skip-pull` as the repository owner. This prepares and tests the new release before activation. Existing browser sessions need a fresh login after a restart.
5. Verify health on loopback and through the public origin; verify anonymous APIs and WebSockets are refused. Authentication/browser regressions run against synthetic credentials in isolation; do not brute-force the production account.

## Later deployments

Run `scripts/deploy.sh` as the repository owner. It accepts only an optional `--skip-pull`, refuses modified tracked files, serializes concurrent deploys, uses checkout-local caches and skips a SHA already selected by `current`. It requires passwordless permission to restart **this service**; source installation/build steps run as the repository owner. Node is needed for deployment-time logic tests, not by the live service.

The existing host webhook previously only pulled Git and restarted the stale compiled binary. Its Crystal-specific path must call the repository deployment script **after** its existing authenticated/allowlisted pull and **before** the generic systemd restart case:

```bash
if [[ "$hook_id" == crystal ]]; then
    exec "$workdir/scripts/deploy.sh" --skip-pull
fi
```

Keep the webhook's existing authentication, repository allowlist and all other targets unchanged. The current deployment script also reruns local gates; a push is not treated as evidence that remote CI has passed. If additional external approval/gating is required later, integrate it deliberately.

## Rollback

Record the previous `readlink .releases/current` value before any manual switch. A deployment that fails its live health check automatically restores it and restarts the service. Keep the original legacy release and the previous known-good release.

For a manual rollback, as the repository owner:

```bash
# Substitute the previously recorded directory name after inspecting .releases/.
ln -s -- '<previous-release-directory>' .releases/current.rollback
mv -Tf -- .releases/current.rollback .releases/current
sudo systemctl restart traffic-analyzer.service
curl --fail --silent http://127.0.0.1:8070/health
```

Rolling back a security fix reintroduces its original risk; use restricted ingress while resolving a broken security release. Do not reset/force-push Git history to perform an operational rollback. Shared Nginx configuration is outside application rollback; restore only the backed-up dedicated vhost, test it and reload if needed.

## Monitoring and limits

Use systemd state/restart count/memory, source health, freshness of live ingestion and `auth_failure`/`Login blocked` events together. Zero recent events can mean a quiet source; readable files alone do not prove ingestion is healthy. Check log rotation and Nginx log format when rejected-line counts grow. This parser supports Nginx combined access logs; it does not identify vhosts from that format.

Track unexpected service restarts or sustained memory near 128 MiB with the host's monitoring. High-cardinality profiles are evicted instead of growing forever. Up to eight operator sockets are permitted; the ninth is refused. Slow clients lose their connection instead of blocking ingestion and resynchronize on reconnect. The browser renders at most 200 request rows, holds 1,000 events and queues at most 2,000 while paused; overflow causes a server resync.

Health `/health` reports liveness only. `/api/overview` requires authentication and reports source readability, last parsed record and bounded retention. No durable audit sink, external pager, SSO/MFA, long-term history or backup of telemetry is configured. The frontend manifest does not provide offline caching; do not cache private telemetry in a service worker.


## Cloudflare response transformations

The dedicated vhost sends `Cache-Control: no-store, private, no-transform` and replaces the upstream Cache-Control header with that policy. Public-browser verification found Cloudflare injecting both a JavaScript Detection bootstrap and Web Analytics beacon into the otherwise script-free login page; strict CSP correctly blocked them. `no-transform` requests preservation of the origin response, avoiding those injections without allowing inline/third-party scripts. See [Cloudflare origin cache-control](https://developers.cloudflare.com/cache/concepts/cache-control/) and [Web Analytics setup](https://developers.cloudflare.com/web-analytics/get-started/). This does not alter the zone-wide configuration or other hostnames. Recheck the public browser after changing Cloudflare features or response rules.
