#!/usr/bin/env bash
# Nightly consistent encrypted backup of a Sovereign Mail mail-stack project:
#   1. Ensures /var/cache/restic exists (0700 root:root) so restic logs zero cache warnings.
#   2. Prunes rotated stalwart.log.* files older than 30 days (Gate 5).
#   3. Briefly stops running mail containers (stalwart, bulwark) (~10s) with an EXIT trap so they
#      ALWAYS restart, archiving RocksDB stalwart-data + project configs/secrets + host-frontdoor
#      Caddyfile into a 0700 staging folder.
#   4. Backs up and prunes (--keep-daily 14 --keep-weekly 8 --keep-monthly 6) against local restic
#      (/var/backups/sovereign-mail) AND optional Cloudflare R2 mirror (/etc/sovereign-mail/backup-r2.env).
set -euo pipefail

if [ -f /etc/sovereign-mail/mail-stack.env ]; then
  # shellcheck source=/dev/null
  . /etc/sovereign-mail/mail-stack.env
fi

PROJECT_NAME="${1:-${PROJECT_NAME:?set PROJECT_NAME or populate /etc/sovereign-mail/mail-stack.env}}"
P="/opt/projects/${PROJECT_NAME}"
FRONTDOOR="/opt/projects/host-frontdoor"
STAGE="/var/backups/sovereign-mail-stage-${PROJECT_NAME}"
LOCAL_REPO="${RESTIC_REPOSITORY:-/var/backups/sovereign-mail}"

export RESTIC_PASSWORD_FILE="/etc/sovereign-mail/restic-password"
export RESTIC_CACHE_DIR="/var/cache/restic"
export XDG_CACHE_HOME="/var/cache/restic"

install -d -m 0700 -o root -g root /var/backups /var/cache/restic
rm -rf "$STAGE"
install -d -m 0700 -o root -g root "$STAGE"

RUNNING_MAIL=()
restart_mail() {
  if [ "${#RUNNING_MAIL[@]}" -gt 0 ]; then
    (cd "$P" && docker compose start "${RUNNING_MAIL[@]}" >/dev/null 2>&1 || true)
  fi
  rm -rf "$STAGE"
}
trap restart_mail EXIT

cd "$P"

# Prune rotated Stalwart logs older than 30 days (Gate 5)
STALWART_VOL="/var/lib/docker/volumes/${PROJECT_NAME}_stalwart-data/_data"
if [ -d "$STALWART_VOL/logs" ]; then
  find "$STALWART_VOL/logs" -name 'stalwart.log.*' -type f -mtime +30 -delete || true
fi

# 1. Brief (~10s) consistent stop of running mail containers (covered by EXIT trap above)
for svc in stalwart bulwark; do
  if docker compose ps --status running --services 2>/dev/null | grep -qx "$svc"; then
    RUNNING_MAIL+=("$svc")
  fi
done
if [ "${#RUNNING_MAIL[@]}" -gt 0 ]; then
  docker compose stop "${RUNNING_MAIL[@]}" >/dev/null 2>&1
fi

tar -C "$STALWART_VOL" -cf "$STAGE/stalwart-data.tar" .
chmod 0600 "$STAGE/stalwart-data.tar"

if [ "${#RUNNING_MAIL[@]}" -gt 0 ]; then
  docker compose start "${RUNNING_MAIL[@]}" >/dev/null 2>&1
  RUNNING_MAIL=()
fi

# 2. Archive mail-stack configuration & secrets + host-frontdoor Caddyfile
PROJECT_ITEMS=()
for item in compose.yaml config.json certs secrets .env; do
  [ -e "$P/$item" ] && PROJECT_ITEMS+=("$item")
done
tar -C "$P" -cf "$STAGE/project-files.tar" "${PROJECT_ITEMS[@]}"
chmod 0600 "$STAGE/project-files.tar"

if [ -d "$FRONTDOOR" ]; then
  FD_ITEMS=()
  for item in Caddyfile compose.yaml .env; do
    [ -e "$FRONTDOOR/$item" ] && FD_ITEMS+=("$item")
  done
  if [ "${#FD_ITEMS[@]}" -gt 0 ]; then
    tar -C "$FRONTDOOR" -cf "$STAGE/host-frontdoor.tar" "${FD_ITEMS[@]}"
    chmod 0600 "$STAGE/host-frontdoor.tar"
  fi
fi

# 3. Push to local encrypted restic repository + prune
export RESTIC_REPOSITORY="$LOCAL_REPO"
install -d -m 0700 -o root -g root "$LOCAL_REPO"
restic cat config >/dev/null 2>&1 || restic init --quiet
restic backup --quiet --cache-dir /var/cache/restic --tag "$PROJECT_NAME" "$STAGE"
restic forget --quiet --cache-dir /var/cache/restic --tag "$PROJECT_NAME" \
  --keep-daily 14 --keep-weekly 8 --keep-monthly 6 --prune

# 4. Optional Cloudflare R2 off-site encrypted mirror (/etc/sovereign-mail/backup-r2.env)
# Expected keys in /etc/sovereign-mail/backup-r2.env (root:root, mode 0600):
#   R2_RESTIC_REPOSITORY="s3:https://<cf-account-id>.r2.cloudflarestorage.com/<bucket-name>"
#   AWS_ACCESS_KEY_ID="<r2-access-key-id>"
#   AWS_SECRET_ACCESS_KEY="<r2-secret-access-key>"
#   AWS_DEFAULT_REGION="auto"
if [ -s /etc/sovereign-mail/backup-r2.env ]; then
  mode="$(stat -c '%a' /etc/sovereign-mail/backup-r2.env)"
  if [ "$mode" != "600" ]; then
    echo "ERROR: /etc/sovereign-mail/backup-r2.env must be mode 600 (found $mode)" >&2
    exit 1
  fi
  (
    set -a
    # shellcheck source=/dev/null
    . /etc/sovereign-mail/backup-r2.env
    set +a
    export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-auto}"
    export RESTIC_REPOSITORY="${R2_RESTIC_REPOSITORY:?R2_RESTIC_REPOSITORY missing in /etc/sovereign-mail/backup-r2.env}"
    restic cat config >/dev/null 2>&1 || restic init --quiet
    restic backup --quiet --cache-dir /var/cache/restic --tag "$PROJECT_NAME" "$STAGE"
    restic forget --quiet --cache-dir /var/cache/restic --tag "$PROJECT_NAME" \
      --keep-daily 14 --keep-weekly 8 --keep-monthly 6 --prune
  )
  echo "r2-mirror: synced (${PROJECT_NAME})"
fi

restic snapshots --compact --cache-dir /var/cache/restic --tag "$PROJECT_NAME" | tail -n 3
