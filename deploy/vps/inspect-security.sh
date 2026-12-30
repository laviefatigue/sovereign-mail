#!/usr/bin/env bash
# Read-only security posture inspection of a Sovereign Mail VPS. Never prints secret material.
# Usage: ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'sudo bash -s' < deploy/vps/inspect-security.sh
set -euo pipefail

echo "--- sshd effective"
sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|maxauthtries|x11forwarding|allowusers) '

echo "--- login users with interactive shells"
awk -F: '$7 !~ /(nologin|false|sync)$/ {print $1 ":" $7}' /etc/passwd

echo "--- authorized key comments (key material omitted)"
for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -r "$ak" ] && awk -v f="$ak" 'NF>=3 {print f ": " $1 " " $NF}' "$ak"
done

echo "--- unattended-upgrades & reboot state"
systemctl is-active unattended-upgrades 2>/dev/null || true
cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true
test -f /var/run/reboot-required && echo "reboot-required" || echo "no-reboot-required"

echo "--- memory, swap & disk headroom"
free -m
swapon --show || true
df -h /

echo "--- fail2ban status (sshd)"
systemctl is-active fail2ban 2>/dev/null || true
fail2ban-client status sshd 2>/dev/null || true

echo "--- nftables table inet sovereign_mail"
nft list table inet sovereign_mail 2>/dev/null || echo "table inet sovereign_mail missing"

echo "--- listening TCP sockets"
ss -tlnp

echo "--- secret directory & file modes (modes/owners only, zero contents)"
for p in /etc/sovereign-mail /etc/sovereign-mail/* /opt/projects/host-frontdoor/.env /opt/projects/*/.env /opt/projects/*/secrets /opt/projects/*/secrets/*; do
  [ -e "$p" ] && stat -c '%a %U:%G %n' "$p"
done

echo "--- running docker containers & memory limits"
if command -v docker >/dev/null 2>&1; then
  docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'
fi
