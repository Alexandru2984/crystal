#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$repo_root"
if [[ "${1:-}" != "" && "${1:-}" != "--skip-pull" ]]; then
  printf 'Usage: scripts/deploy.sh [--skip-pull]\n' >&2
  exit 64
fi
# Keep caches in the checkout: the webhook runs with a protected home directory.
export CRYSTAL_CACHE_DIR="$repo_root/.build-cache/crystal"
export SHARDS_CACHE_PATH="$repo_root/.build-cache/shards"
mkdir -p -- "$repo_root/.releases" "$CRYSTAL_CACHE_DIR" "$SHARDS_CACHE_PATH"
exec 9>"$repo_root/.deploy.lock"
flock -n 9 || { printf 'A Crystal deployment is already running.\n' >&2; exit 75; }
if [[ "${1:-}" != --skip-pull ]]; then
  git pull --ff-only origin main
fi
if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  printf 'Refusing deployment with modified tracked files.\n' >&2
  exit 65
fi
release_id=$(git rev-parse HEAD)
previous=$(readlink "$repo_root/.releases/current" || true)
release="$repo_root/.releases/$release_id"
healthy() {
  systemctl is-active --quiet traffic-analyzer.service &&
    curl --fail --silent --max-time 2 http://127.0.0.1:8070/health |
      python3 -c 'import json,sys; body=sys.stdin.read(); sys.exit(0 if body and json.loads(body)=={"status":"ok"} else 1)'
}
if [[ "$previous" == "$release_id" && -x "$release/bin/analyzer" ]]; then
  if ! healthy; then
    printf 'Selected release is unhealthy; refusing to skip deployment checks.\n' >&2
    exit 1
  fi
  printf 'Release %s is already active and healthy.\n' "$release_id"
  exit 0
fi
staging=$(mktemp -d "$repo_root/.releases/.prepare-XXXXXX")
chmod 0755 -- "$staging"
activated=0
restart_service() {
  # Under webhook-deploy@crystal.service, NoNewPrivileges blocks sudo while polkit
  # authorizes passwordless systemctl restart for this unit; fall back to sudo locally.
  if ! systemctl --no-ask-password restart -- traffic-analyzer.service; then
    sudo -n systemctl restart -- traffic-analyzer.service
  fi
}
cleanup() {
  result=$?
  if [[ $result != 0 && $activated == 1 && -n "$previous" ]]; then
    printf 'Deployment failed; restoring previous release %s.\n' "$previous" >&2
    ln -s -- "$previous" "$repo_root/.releases/current.rollback"
    mv -Tf -- "$repo_root/.releases/current.rollback" "$repo_root/.releases/current"
    restart_service
  fi
  rm -rf -- "$staging"
  exit "$result"
}
trap cleanup EXIT
cd -- "$repo_root/traffic-analyzer"
shards install --production
crystal spec
node --test test/core.test.cjs
mkdir -p -- "$staging/bin" "$staging/src"
crystal build src/analyzer.cr --release --no-debug -o "$staging/bin/analyzer"
python3 "$repo_root/scripts/verify.py" --binary "$staging/bin/analyzer"
cp -a -- public "$staging/public"
cp -- src/*.html "$staging/src/"
cd -- "$repo_root"
# A failed earlier activation may have left an unused release at the same SHA.
if [[ -d "$release" ]]; then
  mv -- "$release" "$release.replaced-$(date -u +%Y%m%dT%H%M%SZ)"
fi
mv -- "$staging" "$release"
ln -s -- "$release_id" "$repo_root/.releases/current.next"
mv -Tf -- "$repo_root/.releases/current.next" "$repo_root/.releases/current"
activated=1
restart_service
for attempt in {1..30}; do
  if healthy; then
    printf 'Activated and verified release %s.\n' "$release_id"
    activated=0
    exit 0
  fi
  sleep 1
done
printf 'Production health check did not pass.\n' >&2
exit 1
