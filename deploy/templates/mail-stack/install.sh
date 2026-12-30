#!/usr/bin/env bash
# Parameterized Sovereign Mail mail-stack installer (Stalwart v1.3.2 + Bulwark 1.24.0).
# Idempotent: never overwrites existing secret values.
# Enforces Gate 6 least-privilege permissions with ZERO world bits:
#   - /etc/sovereign-mail -> root:root 0700
#   - /etc/sovereign-mail/*, $DEST/.env, $DEST/compose.yaml -> root:root 0600
#   - $DEST/secrets -> root:2100 (mailsecrets) 0750
#   - $DEST/secrets/ses-smtp-password -> root:2100 0640 (sole container-mounted secret, read-only in stalwart)
#   - host-only secrets ($DEST/secrets/stalwart-admin, $DEST/secrets/bulwark-session-secret, etc.) -> root:root 0600
#
# Usage:
#   sudo PROJECT_NAME=mail-acme MAIL_DOMAIN=acme.example bash install.sh
#   # or positional:
#   sudo bash install.sh <project-name> <mail-domain>
set -euo pipefail

PROJECT_NAME="${1:-${PROJECT_NAME:-}}"
MAIL_DOMAIN="${2:-${MAIL_DOMAIN:-}}"

if [ -z "$PROJECT_NAME" ] || [ -z "$MAIL_DOMAIN" ]; then
  echo "Usage: sudo bash install.sh <project-name> <mail-domain>" >&2
  exit 1
fi
if [[ ! "$PROJECT_NAME" =~ ^[a-z0-9][a-z0-9_-]{1,48}$ ]]; then
  echo "ERROR: invalid PROJECT_NAME: $PROJECT_NAME" >&2
  exit 1
fi
if [[ ! "$MAIL_DOMAIN" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]]; then
  echo "ERROR: invalid MAIL_DOMAIN: $MAIL_DOMAIN" >&2
  exit 1
fi

MAIL_HOST="${MAIL_HOST:-mail.${MAIL_DOMAIN}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="/opt/projects/${PROJECT_NAME}"

# 1. Ensure dedicated secrets group 2100 (mailsecrets) exists and enforce directory permissions
getent group 2100 >/dev/null 2>&1 || groupadd -g 2100 mailsecrets
install -d -m 0700 -o root -g root /etc/sovereign-mail /var/cache/restic
install -d -m 0755 -o root -g root /opt/projects "$DEST" "$DEST/certs"
install -d -m 0750 -o root -g 2100 "$DEST/secrets"

# 2. Record active mail-stack coordinates in /etc/sovereign-mail/mail-stack.env (0600 root:root) for systemd timers
(
  umask 077
  cat > /etc/sovereign-mail/mail-stack.env <<EOF
PROJECT_NAME=${PROJECT_NAME}
MAIL_DOMAIN=${MAIL_DOMAIN}
MAIL_HOST=${MAIL_HOST}
EOF
)
chown root:root /etc/sovereign-mail/mail-stack.env
chmod 0600 /etc/sovereign-mail/mail-stack.env

# 3. Copy config & helper scripts (backing up existing compose.yaml per Gate 8 before updating)
if [ -f "$DEST/compose.yaml" ]; then
  cp -p "$DEST/compose.yaml" "$DEST/compose.yaml.bak-$(date +%F-%H%M%S)"
  chmod 0600 "$DEST"/compose.yaml.bak-* 2>/dev/null || true
fi

# Render compose.yaml from compose.yaml.tmpl while leaving runtime ${...} variables intact for Docker Compose
sed "s|^name: \${PROJECT_NAME}|name: ${PROJECT_NAME}|" "$SCRIPT_DIR/compose.yaml.tmpl" > "$DEST/compose.yaml"
chown root:root "$DEST/compose.yaml"
chmod 0600 "$DEST/compose.yaml"

install -m 0644 -o root -g root "$SCRIPT_DIR/config.json" "$DEST/config.json"
if [ -f "$SCRIPT_DIR/.env.example" ]; then
  install -m 0644 -o root -g root "$SCRIPT_DIR/.env.example" "$DEST/.env.example"
fi
for helper in cert-sync.sh backup.sh restore-test.sh apply-baseline.sh dkim-via-ses.sh; do
  if [ -f "$SCRIPT_DIR/$helper" ]; then
    install -m 0700 -o root -g root "$SCRIPT_DIR/$helper" "$DEST/$helper"
  fi
done

# 4. Generate missing secrets idempotently with umask 077
gen_secret() {
  local target="$1" group="$2" mode="$3"
  if [ ! -s "$target" ]; then
    (umask 077; openssl rand -base64 32 | tr -d '/+=\r\n' > "$target"; echo >> "$target")
  fi
  chown "root:$group" "$target"
  chmod "$mode" "$target"
}

# Placeholder file for ses-smtp-password (0640 root:2100) so Docker bind-mount never auto-creates a directory before SES is wired
if [ ! -e "$DEST/secrets/ses-smtp-password" ]; then
  (umask 077; : > "$DEST/secrets/ses-smtp-password")
fi
chown root:2100 "$DEST/secrets/ses-smtp-password"
chmod 0640 "$DEST/secrets/ses-smtp-password"

# Host-only secrets: strictly root:root 0600 (never mounted into containers)
gen_secret "$DEST/secrets/stalwart-admin" root 0600
gen_secret "$DEST/secrets/bulwark-session-secret" root 0600
gen_secret "/etc/sovereign-mail/restic-password" root 0600

# Enforce zero world bits across /etc/sovereign-mail/* and $DEST/secrets/*
chown root:root /etc/sovereign-mail
chmod 0700 /etc/sovereign-mail
for kf in /etc/sovereign-mail/*; do
  [ -f "$kf" ] || continue
  chown root:root "$kf"
  chmod 0600 "$kf"
done

chown root:2100 "$DEST/secrets"
chmod 0750 "$DEST/secrets"
for f in "$DEST/secrets"/*; do
  [ -e "$f" ] || continue
  base="$(basename "$f")"
  case "$base" in
    ses-smtp-password)
      chown root:2100 "$f" && chmod 0640 "$f"
      ;;
    *)
      chown root:root "$f" && chmod 0600 "$f"
      ;;
  esac
done

# 5. Initialize .env (0600 root:root) if not yet present
if [ ! -s "$DEST/.env" ]; then
  (
    umask 077
    cat > "$DEST/.env" <<EOF
PROJECT_NAME=${PROJECT_NAME}
MAIL_DOMAIN=${MAIL_DOMAIN}
MAIL_HOST=${MAIL_HOST}
STALWART_ADMIN_USER=sysadmin@${MAIL_HOST}
APP_NAME="Sovereign Mail"
BULWARK_EXTERNAL_URL=
BULWARK_OAUTH_ENABLED=false
BULWARK_OIDC_CLIENT_ID=bulwark-webmail
BULWARK_OIDC_CLIENT_SECRET=
BULWARK_SESSION_SECRET=$(tr -d '\r\n' < "$DEST/secrets/bulwark-session-secret")
EOF
  )
fi
chown root:root "$DEST/.env"
chmod 0600 "$DEST/.env"

echo "Installed ${PROJECT_NAME} (${MAIL_HOST}) in ${DEST} (0700/0600 root:root + 0750/0640 root:2100, zero world bits)."
