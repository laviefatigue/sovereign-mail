#!/usr/bin/env bash
# Sovereign Mail Stage A: Harden a fresh Ubuntu 24.04 LTS VPS. Idempotent: safe to re-run.
# Usage: ssh root@<VPS_IP> 'bash -s -- [ADMIN_USER]' < deploy/vps/harden.sh
set -euo pipefail

ADMIN="${1:-mailops}"
if [[ ! "$ADMIN" =~ ^[a-z_][a-z0-9_-]{0,30}$ ]]; then
  echo "ERROR: invalid admin username: $ADMIN" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
step() { echo "== $*"; }

step "1/6 APT security updates & unattended-upgrades"
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confold upgrade >/dev/null
apt-get -y -qq install unattended-upgrades fail2ban nftables ca-certificates curl dnsutils python3 >/dev/null

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now unattended-upgrades >/dev/null

step "2/6 2 GB swapfile (OOM buffer during container updates & restic runs)"
if ! swapon --show | grep -q .; then
  if [ ! -f /swapfile ]; then
    fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  fi
  chown root:root /swapfile
  chmod 0600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
else
  [ -f /swapfile ] && chown root:root /swapfile && chmod 0600 /swapfile
fi
if [ -f /swapfile ] && ! grep -qE '^/swapfile[[:space:]]' /etc/fstab; then
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

step "3/6 Dedicated non-root admin user ($ADMIN) with Ed25519 SSH key"
if [ ! -s /root/.ssh/authorized_keys ] && [ ! -s "/home/$ADMIN/.ssh/authorized_keys" ]; then
  echo "ERROR: no SSH public key found in /root/.ssh/authorized_keys or /home/$ADMIN/.ssh/authorized_keys." >&2
  echo "Run post-install.sh first so disabling root/password login cannot lock you out." >&2
  exit 1
fi

id "$ADMIN" >/dev/null 2>&1 || adduser --disabled-password --gecos '' "$ADMIN" >/dev/null
usermod -aG sudo "$ADMIN"
install -d -m 0700 -o "$ADMIN" -g "$ADMIN" "/home/$ADMIN/.ssh"
if [ -s /root/.ssh/authorized_keys ] && [ ! -s "/home/$ADMIN/.ssh/authorized_keys" ]; then
  install -m 0600 -o "$ADMIN" -g "$ADMIN" /root/.ssh/authorized_keys "/home/$ADMIN/.ssh/authorized_keys"
fi
chown "$ADMIN:$ADMIN" "/home/$ADMIN/.ssh/authorized_keys"
chmod 0600 "/home/$ADMIN/.ssh/authorized_keys"

echo "$ADMIN ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$ADMIN"
chmod 0440 "/etc/sudoers.d/90-$ADMIN"
visudo -cf "/etc/sudoers.d/90-$ADMIN" >/dev/null

step "4/6 SSHD lockdown (Ed25519/pubkey only, root disabled, AllowUsers $ADMIN)"
cat > /etc/ssh/sshd_config.d/00-sovereign-mail.conf <<EOF
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
X11Forwarding no
AllowUsers $ADMIN
EOF
# 00-sovereign-mail.conf sorts before cloud-init overrides; OpenSSH first-match-wins enforces these values.
sshd -t
systemctl reload ssh

step "5/6 Fail2Ban SSH jail (Ubuntu 24.04 ssh.service systemd journalmatch fix + nftables)"
cat > /etc/fail2ban/jail.d/sovereign-mail.conf <<'EOF'
[sshd]
enabled = true
banaction = nftables
backend = systemd
# Ubuntu 24.04 names the unit ssh.service (not sshd.service, which silently matches 0 log lines).
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd
maxretry = 5
findtime = 10m
bantime = 1h
EOF
systemctl enable --now fail2ban >/dev/null
systemctl restart fail2ban

step "6/6 Perimeter firewall (nftables table inet sovereign_mail: default-drop + SES-only SMTP egress)"
EXT="${SOVEREIGN_MAIL_EXT_IF:-$(ip route show default | awk '{print $5; exit}')}"
if [ -z "$EXT" ]; then
  echo "ERROR: could not detect default network interface; set SOVEREIGN_MAIL_EXT_IF explicitly." >&2
  exit 1
fi

cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
# Replace only table inet sovereign_mail so Docker's NAT/filter tables are never flushed on reload.
table inet sovereign_mail
delete table inet sovereign_mail
table inet sovereign_mail {
  set ses_smtp4 { type ipv4_addr; flags interval; }
  set ses_smtp6 { type ipv6_addr; flags interval; }

  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
    # Public surface: SSH (22), inbound SMTP MX (25), TLS-ALPN-01 cert owner (443).
    # Legacy submission/IMAP ports (465, 587, 993) are intentionally never opened.
    tcp dport { 22, 25, 443 } accept
  }

  chain forward {
    type filter hook forward priority 0; policy accept;
    # Docker-published ports traverse forward after DNAT (bypassing input): restrict external NIC strictly to { 25, 443 }.
    iifname "$EXT" ct state new ct original proto-dst != { 25, 443 } drop
    # Container outbound SMTP egress lock: allow only dynamically refreshed Amazon SES regional IPs.
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } ip daddr @ses_smtp4 accept
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } ip6 daddr @ses_smtp6 accept
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } reject
  }

  chain output {
    type filter hook output priority 0; policy accept;
    # Host outbound SMTP egress lock: allow only dynamically refreshed Amazon SES regional IPs.
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } ip daddr @ses_smtp4 accept
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } ip6 daddr @ses_smtp6 accept
    oifname "$EXT" tcp dport { 25, 465, 587, 2525 } reject
  }
}
EOF

nft -c -f /etc/nftables.conf
systemctl enable nftables >/dev/null
# Load our table directly instead of 'systemctl restart nftables', whose stop step flushes Docker tables.
nft -f /etc/nftables.conf

step "Stage A hardening complete"
