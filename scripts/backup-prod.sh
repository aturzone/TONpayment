#!/usr/bin/env bash
# Nightly verified backup of the payment ledger + deployment config. Keeps 14 days.
set -euo pipefail
TS="$(date +%Y%m%d)"
DIR="/root/backups/tonpayment/nightly-$TS"
umask 077
mkdir -p "$DIR"
docker exec tonpay-postgres pg_dump -U ton -d tonpayment --no-owner --clean --if-exists | gzip -9 > "$DIR/db.sql.gz"
gzip -t "$DIR/db.sql.gz"
cp -a /opt/tonpayment/docker-compose.prod.yml "$DIR/engine-compose.yml"
cp -a /opt/tonpayment/.env "$DIR/engine.env"
cp -a /opt/tonpayment-web/docker-compose.yml "$DIR/web-compose.yml" 2>/dev/null || true
cp -a /etc/nginx/sites-enabled/tonpayment.net "$DIR/nginx-site.conf"
cp -aL /etc/letsencrypt/live/tonpayment.net/cert.pem "$DIR/cert.pem" 2>/dev/null || true
sha256sum "$DIR"/* > "$DIR/SHA256SUMS"
find /root/backups/tonpayment -maxdepth 1 -type d -name 'nightly-*' -mtime +14 -exec rm -rf {} +
echo "$(date -Is) backup ok $DIR"
