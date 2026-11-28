#!/usr/bin/env bash
# Deploy a built TONpayment stack to production with backup, rollback tags and smoke
# tests. Runs ON the production host as root. Usage:
#   deploy-prod.sh <version> [engine|web|all]
# <version> is stored in TON_VERSION and verified through GET /version.
set -euo pipefail
VERSION="${1:?usage: deploy-prod.sh <version> [engine|web|all]}"
WHAT="${2:-engine}"
ROOT=/opt/tonpayment
WEBROOT=/opt/tonpayment-web
TS="$(date +%Y%m%dT%H%M%S)"
BACKUP="/root/backups/tonpayment/deploy-$TS"
umask 077
mkdir -p "$BACKUP"

say() { printf '\n== %s ==\n' "$*"; }
fail() { echo "DEPLOY FAILED: $*" >&2; echo "Rollback: /opt/tonpayment/scripts/rollback-prod.sh $TS" >&2; exit 1; }

say "backup database + compose files"
cp -a "$ROOT/docker-compose.prod.yml" "$BACKUP/engine-compose.yml"
[ -f "$WEBROOT/docker-compose.yml" ] && cp -a "$WEBROOT/docker-compose.yml" "$BACKUP/web-compose.yml"
docker exec tonpay-postgres pg_dump -U ton -d tonpayment --no-owner --clean --if-exists | gzip -9 > "$BACKUP/db.sql.gz"
gzip -t "$BACKUP/db.sql.gz" || fail "database dump is corrupt"
sha256sum "$BACKUP"/* > "$BACKUP/SHA256SUMS"

say "tag current images for rollback ($TS)"
docker tag tonpay-api:latest "tonpay-api:rollback-$TS" 2>/dev/null || true
docker tag tonpayment-web:latest "tonpayment-web:rollback-$TS" 2>/dev/null || true

if [ "$WHAT" = "engine" ] || [ "$WHAT" = "all" ]; then
  say "build engine"
  cd "$ROOT"
  TON_VERSION="$VERSION" docker compose -f docker-compose.prod.yml build tonpay-api || fail "engine build"
  say "start engine"
  TON_VERSION="$VERSION" docker compose -f docker-compose.prod.yml up -d tonpay-api || fail "engine up"
  say "wait for readiness"
  ok=0
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 3 http://127.0.0.1:8092/readyz >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  [ "$ok" = 1 ] || fail "engine /readyz never became ready"
  say "smoke: version, public fee, health"
  curl -fsS http://127.0.0.1:8092/version | grep -q "\"version\":\"$VERSION\"" || fail "GET /version does not report $VERSION"
  curl -fsS http://127.0.0.1:8092/v1/fee | grep -q '"feeBps"' || fail "GET /v1/fee"
  curl -fsS http://127.0.0.1:8092/healthz | grep -q '"ok":true' || fail "GET /healthz"
fi

if [ "$WHAT" = "web" ] || [ "$WHAT" = "all" ]; then
  say "build web"
  cd "$WEBROOT"
  docker compose build tonpayment || fail "web build"
  say "start web"
  docker compose up -d tonpayment || fail "web up"
  say "wait for web health"
  ok=0
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 3 http://127.0.0.1:8091/healthz >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  [ "$ok" = 1 ] || fail "web /healthz never became ready"
  curl -fsS http://127.0.0.1:8091/readyz | grep -q '"ready":true' || fail "web /readyz"
fi

say "deployed $WHAT version=$VERSION"
echo "BACKUP=$BACKUP"
echo "ROLLBACK_TAG=$TS"
