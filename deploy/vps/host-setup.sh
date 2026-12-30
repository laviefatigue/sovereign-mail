#!/usr/bin/env bash
# Sovereign Mail Stage B: Hostname + OIDC loopback safeguard, official Docker Engine, nftables reload,
# locked /etc/sovereign-mail directory, and minimal /etc/sovereign-mail/ports.registry. Idempotent.
#
# Usage:
#   sudo bash host-setup.sh <hostname-fqdn> [mail-project-name] [--ack-oidc-loopback]
set -euo pipefail

NAME="${1:?usage: sudo bash host-setup.sh <hostname-fqdn> [mail-project-name] [--ack-oidc-loopback]}"
PROJECT_NAME="${2:-mail-example}"
ACK_FLAG="${3:-}"
if [ "$PROJECT_NAME" = "--ack-oidc-loopback" ]; then
  PROJECT_NAME="mail-example"
  ACK_FLAG="--ack-oidc-loopback"
fi

export DEBIAN_FRONTEND=noninteractive
step() { echo "== $*"; }

# Safeguard against the Bulwark / OIDC server-side loopback trap:
# Setting the VPS OS hostname to mail.<domain> and mapping '127.0.1.1 mail.<domain> mail' in /etc/hosts
# aligns FCrDNS + sudo hostname resolution, BUT any container that inherits or resolves mail.<domain>
# to loopback during server-side HTTPS OIDC discovery (https://mail.<domain>/.well-known/openid-configuration)
# will fail unless its compose service sets:
#   extra_hosts: ["mail.<domain>:host-gateway"]
# (as deploy/templates/mail-stack/compose.yaml.tmpl does for the bulwark webmail service).
if [[ "$NAME" =~ ^mail\..+\..+ ]]; then
  echo "WARNING [OIDC Loopback Trap]: Hostname '$NAME' matches mail.<domain>." >&2
  echo "  Mapping 127.0.1.1 -> $NAME in /etc/hosts requires containers performing server-side HTTPS OIDC" >&2
  echo "  discovery against https://$NAME (such as Bulwark webmail) to declare:" >&2
  echo "    extra_hosts: [\"$NAME:host-gateway\"]" >&2
  if [ "$ACK_FLAG" != "--ack-oidc-loopback" ] && [ "${ALLOW_MAIL_HOSTNAME_LOOPBACK:-0}" != "1" ]; then
    echo "ERROR: Refusing to map 127.0.1.1 -> $NAME without explicit acknowledgement." >&2
    echo "Re-run with '--ack-oidc-loopback' (or ALLOW_MAIL_HOSTNAME_LOOPBACK=1) once compose extra_hosts is set." >&2
    exit 1
  fi
fi

step "1/4 Hostname ($NAME) & /etc/hosts alignment"
SHORT_NAME="${NAME%%.*}"
hostnamectl set-hostname "$NAME"
if grep -qE '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
  sed -i -E "s|^127\.0\.1\.1[[:space:]].*|127.0.1.1 $NAME $SHORT_NAME|" /etc/hosts
else
  echo "127.0.1.1 $NAME $SHORT_NAME" >> /etc/hosts
fi

step "2/4 Docker Engine (official repository) & daemon hardening"
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck source=/dev/null
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get -y -qq install docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
fi

install -d -m 0755 /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "log-driver": "local",
  "log-opts": { "max-size": "20m", "max-file": "5" },
  "live-restore": true,
  "userland-proxy": false
}
EOF
systemctl enable --now docker >/dev/null
systemctl restart docker

# Ensure shared internal frontdoor network exists before projects come up.
docker network inspect frontdoor >/dev/null 2>&1 || docker network create frontdoor >/dev/null

step "3/4 Reload nftables table inet sovereign_mail alongside Docker tables"
if [ -f /etc/nftables.conf ]; then
  nft -c -f /etc/nftables.conf
  nft -f /etc/nftables.conf
fi

step "4/4 Locked /etc/sovereign-mail (0700), mailsecrets group (2100) & minimal /etc/sovereign-mail/ports.registry"
getent group 2100 >/dev/null 2>&1 || groupadd -g 2100 mailsecrets
install -d -m 0700 -o root -g root /etc/sovereign-mail
install -d -m 0755 -o root -g root /opt/sovereign-mail-host /opt/projects

cat > /etc/sovereign-mail/ports.registry <<EOF
# port  proto  owner           public  purpose
22      tcp    host            yes     SSH (admin user, Ed25519 key only)
25      tcp    $PROJECT_NAME   yes     SMTP inbound MX (STARTTLS)
443     tcp    host-frontdoor  yes     TLS-ALPN-01 cert owner (public HTTP returns 404)
8080    tcp    $PROJECT_NAME   local   Stalwart JMAP/admin API (127.0.0.1 loopback only)
EOF
chown root:root /etc/sovereign-mail/ports.registry
chmod 0600 /etc/sovereign-mail/ports.registry

step "Stage B host setup complete"
