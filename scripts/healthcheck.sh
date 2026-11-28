#!/usr/bin/env bash
# Liveness/readiness monitor for the payment stack. Runs from cron every 5 minutes.
# Alerts the admin Telegram chat on the first failure and again on recovery, so a
# flapping check does not spam. Also alerts when the disk is nearly full.
set -u
STATE_FILE=/var/lib/tonpayment-health.state
mkdir -p /var/lib
now="$(date -Is)"
fail=""
check() {
  local name="$1" url="$2" code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 "$url" 2>/dev/null || echo 000)"
  [ "$code" = "200" ] || fail="$fail ${name}=${code}"
}
check engine_ready  http://127.0.0.1:8092/readyz
check engine_health http://127.0.0.1:8092/healthz
check web_ready     http://127.0.0.1:8091/readyz
check public_web    https://tonpayment.net/healthz
check public_api    https://tonpayment.net/v1/fee
disk="$(df --output=pcent / | tail -1 | tr -dc '0-9')"
[ "${disk:-0}" -lt 90 ] || fail="$fail disk=${disk}%"

# TLS certificate expiry (Let's Encrypt renews ~30 days out; 14 days means renewal
# has been failing for a while).
cert_days=""
if [ -r /etc/letsencrypt/live/tonpayment.net/cert.pem ]; then
  end="$(openssl x509 -in /etc/letsencrypt/live/tonpayment.net/cert.pem -noout -enddate 2>/dev/null | cut -d= -f2)"
  if [ -n "$end" ]; then
    cert_days="$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))"
    [ "$cert_days" -ge 14 ] || fail="$fail tls_expiry=${cert_days}d"
  fi
fi

# Nightly backup freshness: a missed/stale backup is a silent disaster.
latest_backup="$(ls -1d /root/backups/tonpayment/nightly-* 2>/dev/null | tail -1 || true)"
backup_age=""
if [ -n "$latest_backup" ] && [ -n "$(find "$latest_backup" -name db.sql.gz -mmin -2160 2>/dev/null)" ]; then
  backup_age="$(( ( $(date +%s) - $(stat -c %Y "$latest_backup/db.sql.gz") ) / 3600 ))h"
else
  fail="$fail backup_stale"
fi
state="$(cat "$STATE_FILE" 2>/dev/null || echo ok)"
alert() {
  # shellcheck disable=SC1091
  set -a; . /opt/tonpayment/.env; set +a
  [ -n "${TON_TELEGRAM_BOT_TOKEN:-}" ] || return 0
  local chat="${TON_TELEGRAM_CHAT_ID:-}"
  if [ -z "$chat" ]; then
    # The admin bot binds its alert group at runtime (/setup), not via env; read the
    # bound chat id from the bot state table so alerts still work.
    chat="$(docker exec tonpay-postgres psql -U ton -d tonpayment -tAc \
      "select value from telegram_bot_state where key='chat_id'" 2>/dev/null | tr -d '[:space:]')"
  fi
  [ -n "$chat" ] || return 0
  curl -s --max-time 8 -X POST "https://api.telegram.org/bot${TON_TELEGRAM_BOT_TOKEN}/sendMessage" \
    -d "chat_id=${chat}" --data-urlencode "text=$1" >/dev/null 2>&1 || true
}
if [ -n "$fail" ]; then
  echo "$now FAIL:$fail"
  if [ "$state" != "fail" ]; then
    echo fail > "$STATE_FILE"
    alert "🚨 TONpayment health check failing:${fail} (host $(hostname))"
  fi
else
  echo "$now ok disk=${disk}% tls=${cert_days:-?}d backup_age=${backup_age:-?}"
  if [ "$state" = "fail" ]; then
    echo ok > "$STATE_FILE"
    alert "✅ TONpayment health check recovered (host $(hostname))"
  fi
fi
