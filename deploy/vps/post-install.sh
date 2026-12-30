#!/usr/bin/env bash
# Sovereign Mail first-boot bootstrap: install operator SSH public key into /root/.ssh/authorized_keys.
# Fails closed if no valid SSH public key is supplied — NEVER hardcode a literal key in this script.
#
# Usage:
#   ssh root@<VPS_IP> 'bash -s -- "<ssh-ed25519-pubkey>"' < deploy/vps/post-install.sh
#   # or with SOVEREIGN_MAIL_SSH_PUBKEY exported on the remote shell:
#   SOVEREIGN_MAIL_SSH_PUBKEY="<ssh-ed25519-pubkey>" bash deploy/vps/post-install.sh
set -euo pipefail

PUBKEY="${1:-${SOVEREIGN_MAIL_SSH_PUBKEY:-}}"
if [ -z "$PUBKEY" ]; then
  echo "ERROR: SSH public key required via $1 or SOVEREIGN_MAIL_SSH_PUBKEY (refusing empty key)." >&2
  exit 1
fi

if [[ ! "$PUBKEY" =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+ ]]; then
  echo "ERROR: Expected an Ed25519 SSH public key (ssh-ed25519 or sk-ssh-ed25519@openssh.com)." >&2
  exit 1
fi

install -d -m 0700 -o root -g root /root/.ssh
touch /root/.ssh/authorized_keys
chown root:root /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys

grep -qxF "$PUBKEY" /root/.ssh/authorized_keys 2>/dev/null || printf '%s\n' "$PUBKEY" >> /root/.ssh/authorized_keys
echo "sovereign-mail-first-boot-ok"
