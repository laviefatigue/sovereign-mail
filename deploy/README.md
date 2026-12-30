# Sovereign Mail Deployment Kit (100% Upstream Stack)

Copy-pasteable, zero-secret deployment scripts, Docker Compose templates, and read-only Node.js verifiers for standing up a commercial-grade self-hosted mail stack with **zero custom application code**:

- **Inbound MX & Headless JMAP Mail Store:** `stalwartlabs/stalwart:v1.3.2` (`0.0.0.0:25` + `127.0.0.1:8080`; legacy `465/587/993` never published)
- **Webmail UI:** `ghcr.io/bulwarkmail/webmail:1.24.0` (zero host ports, zero telemetry, internal JMAP + `extra_hosts` OIDC loopback fix)
- **TLS-ALPN-01 & Internal Reverse Proxy:** `caddy:2.10-alpine` (`0.0.0.0:443` dark `HTTP 404` public origin + unpublished internal `:8088` Bulwark & `:8089` Stalwart Admin OAuth scope shim)
- **Zero Trust Edge:** `cloudflare/cloudflared:2025.4.0` outbound-only tunnel behind **Cloudflare Access** on obscure subdomains
- **Outbound Delivery & Backups:** **Amazon SES** regional SMTP relay (locked via `nftables`) + nightly encrypted **`restic`** snapshots mirrored to **Cloudflare R2**

For the straight-line Phase 0–6 execution order, follow **[PLAYBOOK.md](../PLAYBOOK.md)**. For the full architectural rationale, [measured production benchmarks](../ops/production-field-report.md), and deep-dive walkthroughs, read the **[8-Chapter Field Research Journal](../guide/01-architecture-and-costs.md)**.

---

## 1. Directory Layout & Guide Crosswalk

| Path | Purpose | Companion Guide Chapters |
|---|---|---|
| [`deploy/vps/`](vps/harden.sh) | Stage A & Stage B Ubuntu 24.04 LTS hardening: Ed25519-only SSHD, Ubuntu 24.04 `fail2ban` `ssh.service` fix, `nftables` `table inet sovereign_mail` default-drop + Docker `forward` guard + SES egress lock, 2 GB `/swapfile`, Docker daemon hardening, minimal `/etc/sovereign-mail/ports.registry` (`22, 25, 443` public + `8080` local), 15-min SES IP refresher timer, and read-only port/posture inspectors. | [Ch. 01 — Architecture & Costs](../guide/01-architecture-and-costs.md)<br>[Ch. 02 — Hostinger VPS Hardening](../guide/02-hostinger-vps-hardening.md) |
| [`deploy/templates/host-frontdoor/`](templates/host-frontdoor/compose.yaml) | Single owner of TCP `:443` (`caddy:2.10-alpine`) keeping Let's Encrypt TLS-ALPN-01 renewals alive while returning `HTTP 404` to public HTTP traffic, plus outbound-only `cloudflared` fronting unpublished internal listeners `:8088` (Bulwark webmail, admin paths blocked `404`) and `:8089` (Stalwart Admin with `/api/discover/*` full-scope override). | [Ch. 03 — Stalwart + Bulwark Stack](../guide/03-stalwart-and-bulwark-stack.md)<br>[Ch. 04 — Cloudflare DNS, Tunnel & Access](../guide/04-cloudflare-dns-tunnel-access.md) |
| [`deploy/templates/mail-stack/`](templates/mail-stack/compose.yaml.tmpl) | Parameterized upstream mail project: `stalwartlabs/stalwart:v1.3.2` + always-on `ghcr.io/bulwarkmail/webmail:1.24.0`, least-privilege secret installer (`install.sh`), local JMAP baseline configurator (`apply-baseline.sh`), change-gated TLS cert sync (`cert-sync.sh`), SES Easy DKIM helper (`dkim-via-ses.sh`), `EXIT`-trapped `restic` + R2 backup (`backup.sh`), and non-destructive restore drill (`restore-test.sh`). | [Ch. 03 — Stalwart + Bulwark Stack](../guide/03-stalwart-and-bulwark-stack.md)<br>[Ch. 05 — Amazon SES & Hygiene](../guide/05-amazon-ses-and-hygiene.md)<br>[Ch. 06 — Backups & Rebuild](../guide/06-backups-and-rebuild.md) |
| [`deploy/verify/`](verify/README.md) | Five zero-dependency read-only Node.js verifiers (`check-vps-security.mjs`, `check-webmail.mjs`, `check-backup.mjs`, `check-identity.mjs`, `check-aws.mjs`). Zero secrets printed; exits `0` iff 100% PASS. | [Ch. 07 — 8-Gate Security Checklist](../guide/07-8-gate-security-checklist.md)<br>[Ch. 08 — Field Notes & Traps](../guide/08-field-notes-and-traps.md) |
| [`deploy/hostinger/`](hostinger/hapi.mjs) | Read-by-default Hostinger VPS API (`hapi.mjs`) and Cloudflare zone inspector (`cf-zones.mjs`), invoked via environment variables (or your password manager's env wrapper) with tokens held solely in memory. | [Ch. 02 — Hostinger VPS Hardening](../guide/02-hostinger-vps-hardening.md)<br>[Ch. 04 — Cloudflare DNS, Tunnel & Access](../guide/04-cloudflare-dns-tunnel-access.md) |

---

## 2. Runtime & Secret Hygiene Contract

1. **100% Pinned Upstream Images (Never Build on the VPS):** Every container runs an immutable upstream tag (`stalwartlabs/stalwart:v1.3.2`, `ghcr.io/bulwarkmail/webmail:1.24.0`, `caddy:2.10-alpine`, `cloudflare/cloudflared:2025.4.0`) with `restart: unless-stopped` and explicit `mem_limit`. No `build:` directives or compiler toolchains belong on a mail VPS.
2. **Minimal Port Surface:** Only TCP `22` (SSH), `25` (inbound SMTP MX), and `443` (Caddy TLS-ALPN-01, returning `404` on public HTTP) are open externally; `127.0.0.1:8080` is Stalwart's loopback JMAP port. Bulwark and `cloudflared` publish **zero** host ports.
3. **Least-Privilege Secret Modes (Gate 6):**
   - `/etc/sovereign-mail` -> `0700 root:root`; `/etc/sovereign-mail/*` -> `0600 root:root`
   - `/opt/projects/host-frontdoor/.env` & `/opt/projects/<project>/.env` -> `0600 root:root`
   - `/opt/projects/<project>/secrets` -> `0750 root:2100`
   - `/opt/projects/<project>/secrets/ses-smtp-password` -> `0640 root:2100` (sole secret mounted `:ro` into `stalwart`)
   - Host-only secrets (`stalwart-admin`, `bulwark-session-secret`, `ses-smtp-user`) -> `0600 root:root` (never mounted into containers)
4. **Zero Private URLs or Secrets in Git:** Obscure Zero Trust portal hostnames, Cloudflare Tunnel tokens, SES SMTP credentials, and R2 keys live only in Bitwarden, Cloudflare App Launcher, and `0600` VPS files.

---

## 3. Operator Quickstart Flow

```bash
# 1. First boot (as root): install operator Ed25519 public key (never hardcoded)
SOVEREIGN_MAIL_SSH_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)"
ssh root@<vps-ip> "bash -s -- '$SOVEREIGN_MAIL_SSH_PUBKEY'" < deploy/vps/post-install.sh

# 2. Stage A host hardening (unattended-upgrades, 2 GB swap, key-only sshd, Ubuntu 24.04 fail2ban, nftables)
ssh root@<vps-ip> 'bash -s -- mailops' < deploy/vps/harden.sh

# 3. Stage B Docker + 4-port registry (22, 25, 443, local 8080) + SES regional egress allowlist timer
scp -i ~/.ssh/id_ed25519 deploy/vps/host-setup.sh deploy/vps/ses-allow.sh \
  deploy/vps/sovereign-mail-ses-allow.service deploy/vps/sovereign-mail-ses-allow.timer \
  deploy/vps/check-ports.sh deploy/vps/inspect-security.sh mailops@<vps-ip>:/tmp/
ssh -i ~/.ssh/id_ed25519 mailops@<vps-ip> '
  sudo apt-get update -qq &&
  sudo apt-get install -y -qq gettext-base restic >/dev/null &&
  sudo install -d -m 0755 /opt/sovereign-mail-host &&
  sudo install -m 0755 /tmp/ses-allow.sh /tmp/check-ports.sh /tmp/inspect-security.sh /opt/sovereign-mail-host/ &&
  sudo bash /tmp/host-setup.sh mail.<domain> mail-<project> --ack-oidc-loopback &&
  printf "SES_REGION=us-west-2\n" | sudo tee /etc/sovereign-mail/ses.env >/dev/null &&
  sudo chmod 0600 /etc/sovereign-mail/ses.env &&
  sudo install -m 0644 /tmp/sovereign-mail-ses-allow.service /tmp/sovereign-mail-ses-allow.timer /etc/systemd/system/ &&
  sudo systemctl daemon-reload &&
  sudo systemctl enable --now sovereign-mail-ses-allow.timer &&
  sudo /opt/sovereign-mail-host/ses-allow.sh us-west-2
'

# 4. Deploy host-frontdoor (Caddy :443 TLS-ALPN-01 + internal :8088 Bulwark / :8089 Stalwart Admin + cloudflared)
#    Populate /opt/projects/host-frontdoor/.env (root:root, chmod 0600) from .env.example, render Caddyfile with envsubst:
#    export MAIL_DOMAIN="<domain>" STALWART_CONTAINER="mail-<project>-stalwart-1" WEBMAIL_UPSTREAM="bulwark:3000"
#    envsubst '${MAIL_DOMAIN} ${STALWART_CONTAINER} ${WEBMAIL_UPSTREAM}' < Caddyfile.tmpl > /opt/projects/host-frontdoor/Caddyfile
#    sudo docker compose -f /opt/projects/host-frontdoor/compose.yaml up -d

# 5. Deploy mail-stack (Stalwart v1.3.2 + Bulwark 1.24.0, baseline JMAP config, cert-sync timer, nightly restic+R2 backup)
#    Run deploy/templates/mail-stack/install.sh mail-<project> <domain>, start compose, run apply-baseline.sh,
#    and enable sovereign-mail-cert-sync.timer + sovereign-mail-backup.timer.

# 6. Run all 5 read-only verifiers from your workstation (every script must exit 0)
node deploy/verify/check-vps-security.mjs --host mailops@<vps-ip> --mail-host mail.<domain> --project mail-<project>
node deploy/verify/check-identity.mjs     --host mailops@<vps-ip> --mail-host mail.<domain> --project mail-<project>
node deploy/verify/check-webmail.mjs      --host mailops@<vps-ip> --mail-host mail.<domain> --project mail-<project>
node deploy/verify/check-backup.mjs       --host mailops@<vps-ip> --project mail-<project>
node deploy/verify/check-aws.mjs          --config-set <ses-config-set> --notify-domain notify.<domain>
```
