#!/usr/bin/env bash
# Non-destructive restore drill: extracts the latest encrypted restic snapshot into a temporary
# 0700 directory, verifies Stalwart RocksDB CURRENT manifest and restored project config files,
# and removes the scratch directory on exit. Never prints secret values.
set -euo pipefail

if [ -f /etc/sovereign-mail/mail-stack.env ]; then
  # shellcheck source=/dev/null
  . /etc/sovereign-mail/mail-stack.env
fi

PROJECT_NAME="${1:-${PROJECT_NAME:?set PROJECT_NAME or populate /etc/sovereign-mail/mail-stack.env}}"
export RESTIC_PASSWORD_FILE="/etc/sovereign-mail/restic-password"
export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-/var/backups/sovereign-mail}"
export RESTIC_CACHE_DIR="/var/cache/restic"
export XDG_CACHE_HOME="/var/cache/restic"

SCRATCH="$(mktemp -d)"
chmod 0700 "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

restic restore latest --cache-dir /var/cache/restic --tag "$PROJECT_NAME" --target "$SCRATCH" --quiet

STALWART_TAR="$(find "$SCRATCH" -name stalwart-data.tar -print -quit)"
if [ -z "$STALWART_TAR" ]; then
  echo "ERROR: stalwart-data.tar missing from restored snapshot" >&2
  exit 1
fi
D="$(dirname "$STALWART_TAR")"

FILE_COUNT="$(tar -tf "$D/stalwart-data.tar" | grep -c . || true)"
CURRENT_PRESENT="$(tar -tf "$D/stalwart-data.tar" | grep -cE '^(\./)?CURRENT$' || true)"
echo "stalwart: ${FILE_COUNT} files, CURRENT present: ${CURRENT_PRESENT}"

CONFIG_PRESENT=0
if [ -f "$D/project-files.tar" ]; then
  CONFIG_PRESENT="$(tar -tf "$D/project-files.tar" | grep -cE '^(\./)?config\.json$' || true)"
  SAFE_LIST="$(tar -tf "$D/project-files.tar" | grep -vE '^(\./)?(secrets|\.env)' | tr '\n' ' ' | cut -c1-200)"
  echo "config: ok (config.json present: ${CONFIG_PRESENT}; items: ${SAFE_LIST})"
else
  echo "ERROR: project-files.tar missing from restored snapshot" >&2
  exit 1
fi

if [ -f "$D/host-frontdoor.tar" ]; then
  CADDY_PRESENT="$(tar -tf "$D/host-frontdoor.tar" | grep -cE '^(\./)?Caddyfile$' || true)"
  echo "frontdoor: Caddyfile present: ${CADDY_PRESENT}"
fi

[ "$CURRENT_PRESENT" = "1" ] && [ "$CONFIG_PRESENT" = "1" ]
