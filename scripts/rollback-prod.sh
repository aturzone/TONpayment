#!/usr/bin/env bash
# Roll one deploy back to the images tagged by deploy-prod.sh (rollback-<tag>).
set -euo pipefail
TAG="${1:?usage: rollback-prod.sh <rollback-tag> [engine|web|all]}"
WHAT="${2:-all}"
docker image inspect "tonpay-api:rollback-$TAG" >/dev/null 2>&1 || { echo "no such engine tag: rollback-$TAG" >&2; exit 1; }
docker tag "tonpay-api:rollback-$TAG" tonpay-api:latest
if docker image inspect "tonpayment-web:rollback-$TAG" >/dev/null 2>&1; then
  docker tag "tonpayment-web:rollback-$TAG" tonpayment-web:latest
fi
if [ "$WHAT" = "engine" ] || [ "$WHAT" = "all" ]; then
  cd /opt/tonpayment && docker compose -f docker-compose.prod.yml up -d tonpay-api
fi
if [ "$WHAT" = "web" ] || [ "$WHAT" = "all" ]; then
  if docker image inspect "tonpayment-web:rollback-$TAG" >/dev/null 2>&1; then
    cd /opt/tonpayment-web && docker compose up -d tonpayment
  fi
fi
echo "rolled back to $TAG"
