# Sovereign Mail End-to-End Playbook (Phase 0 to Phase 6)

> **If you follow this playbook in order from Phase 0 to Phase 6, you will end up with the exact hardened commercial-grade email stack documented in this research packet — verified by 5 automated read-only scripts.**

No jumping between chapters, no custom application code to compile, and no third-party security SaaS overlays to buy. Every step uses 100% unforked upstream containers and parameterized scripts from [`deploy/`](deploy/README.md). If you want the deeper architectural *why* behind any phase, follow the companion chapter link at the end of that phase; if you want measured production benchmarks, see [`ops/production-field-report.md`](ops/production-field-report.md).

---

## Estimated Time & Stack Summary

- **First-time setup (Phase 0 -> Phase 6):** ~90–120 minutes (mostly DNS propagation and AWS SES verification)
- **Full wipe-and-rebuild from Cloudflare R2 backup:** < 30 minutes
- **Monthly overlay security & backup cost:** **`$0/month`** (beyond your ~`$6–$10/mo` VPS and ~`$0.10/1,000` Amazon SES sends)

| Component | Exact Upstream Image / Service | Role |
|---|---|---|
| **Mail Server & Admin UI** | `stalwartlabs/stalwart:v1.3.2` | Inbound SMTP MX (`0.0.0.0:25`), loopback JMAP/OAuth (`127.0.0.1:8080`), RocksDB storage |
| **Webmail UI** | `ghcr.io/bulwarkmail/webmail:1.24.0` | JMAP-native webmail (zero host ports, zero telemetry, `extra_hosts` OIDC loopback fix) |
| **TLS-ALPN-01 & Internal Proxy** | `caddy:2.10-alpine` | Owns `0.0.0.0:443` (public HTTP returns `404`), serves internal `:8088` (Bulwark) & `:8089` (Stalwart Admin OAuth scope shim) |
| **Zero Trust Edge** | `cloudflare/cloudflared:2025.4.0` + Cloudflare Access | Outbound-only tunnel (zero host ports) behind `Owner` Access policies on obscure random subdomains |
| **Host OS & Guardrails** | Hostinger Ubuntu 24.04 LTS | Authoritative hPanel `PTR`, KVM break-glass, Ed25519 SSH, `fail2ban` (`ssh.service`), `nftables` (`table inet sovereign_mail`) |
| **Transactional Outbound** | Amazon SES (`notify.example.com`) | Shared IP pool + VDM Optimized Shared Delivery, Easy DKIM, custom `MAIL FROM`, SNS -> SQS events |
| **Encrypted Backups** | `restic` + Cloudflare R2 | Nightly ~10s `EXIT`-trapped snapshots locally (`/var/backups/sovereign-mail`) + off-site R2 mirror |

### Placeholders Used Across This Playbook

Substitute your own values consistently as you copy-paste:

- `example.com` — your root domain on Cloudflare DNS
- `mail.example.com` — inbound MX and TLS-ALPN-01 hostname (DNS-only `A` record matching VPS `PTR`)
- `notify.example.com` — outbound Amazon SES transactional subdomain (custom `MAIL FROM`: `bounce.notify.example.com`)
- `mail-example` — Docker Compose mail project directory under `/opt/projects/mail-example`
- `<VPS_IP>` — your Hostinger VPS public IPv4 address
- `<WEBMAIL_SUBDOMAIN>.example.com` — random 12+ char subdomain for Bulwark webmail (e.g., `w8k4m2p9x7q1.example.com`)
- `<ADMIN_SUBDOMAIN>.example.com` — separate random 12+ char subdomain for Stalwart Admin (e.g., `a3n9v5t2r8c6.example.com`)

---

## Phase 0 — Accounts, Domain & Local Prerequisites

Prepare these five items before touching the server:

1. **Hostinger Ubuntu 24.04 LTS VPS:** Provision a clean **Ubuntu 24.04 LTS** instance (e.g., KVM 2: 2 vCPU, ~8 GiB RAM, 96 GB SSD; the entire mail + frontdoor container stack uses only ~235 MiB RAM).
2. **Cloudflare Account (Free Tier) + R2 Enabled:**
   - Add `example.com` as an active zone on Cloudflare DNS (Free).
   - Enable **Cloudflare Zero Trust** (Free plan covers up to 50 users, tunnels, and Access policies).
   - Enable **Cloudflare R2 Object Storage** (Free tier includes 10 GB storage and `$0` egress).
3. **AWS Account with Amazon SES Production Access:**
   - Request SES production access (out of the SES sandbox) in your chosen region (this playbook uses `us-west-2`).
   - Install AWS CLI v2 locally and sign in (`aws login --profile <aws-profile>`).
4. **Local Ed25519 SSH Keypair & Password Manager:**
   - Generate an Ed25519 keypair on your workstation if you do not already have one (`post-install.sh` intentionally rejects legacy RSA keys):
     ```bash
     ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -C "operator@example.com"
     ```
   - Keep a password manager (e.g., Bitwarden) open to store your `restic` repository password, Cloudflare Tunnel token, SES SMTP credentials, and private Zero Trust portal URLs (never commit any of these to git).
5. **Node.js 20+ on Your Local Workstation:**
   - Required to run the 5 zero-dependency read-only verifiers in [`deploy/verify/`](deploy/verify/README.md) from this repository checkout:
     ```bash
     node --version   # v20.x or newer
     ```

- **Done when:** `node --version` prints `v20+`, `~/.ssh/id_ed25519.pub` begins with `ssh-ed25519`, your domain resolves through Cloudflare nameservers, R2 and Zero Trust are active, and your Ubuntu 24.04 VPS has a public IPv4 address.
- **Deep dive:** [01 — Architecture & Real-World Costs](guide/01-architecture-and-costs.md)

---

## Phase 1 — Provision & Harden the Hostinger VPS

Lock down reverse DNS, break-glass access, SSH, `fail2ban`, `nftables`, swap, Docker Engine, and the SES outbound SMTP allowlist before deploying a single container.

### 1.1 Confirm Break-Glass KVM & Set 1:1 FCrDNS (`A == PTR`)

1. In Hostinger **hPanel**, open **VPS -> Browser Terminal / KVM Console** once to confirm out-of-band break-glass access works.
2. In Hostinger **hPanel -> VPS -> Settings / Networking -> PTR Record**, set your IPv4 `PTR` record to `mail.example.com`.
3. In **Cloudflare DNS** for `example.com`, create the matching forward record (**DNS only / grey cloud** — never proxy SMTP hosts):
   - `A` · Name: `mail` · Target: `<VPS_IP>` · Proxy status: **DNS only**

### 1.2 Bootstrap Ed25519 Key & Run Stage A Host Hardening

From your workstation (at the root of this repository), install your Ed25519 public key and run Stage A (`deploy/vps/post-install.sh` and `deploy/vps/harden.sh`):

```bash
# 1. Install your operator Ed25519 key (never hardcoded in scripts)
SOVEREIGN_MAIL_SSH_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)"
ssh root@<VPS_IP> "bash -s -- '$SOVEREIGN_MAIL_SSH_PUBKEY'" < deploy/vps/post-install.sh

# 2. Stage A: unattended-upgrades, 2 GB /swapfile (0600), non-root 'mailops' user,
#    Ed25519-only sshd (00-sovereign-mail.conf), Ubuntu 24.04 fail2ban ssh.service fix,
#    and nftables 'table inet sovereign_mail' (default-drop input + Docker forward guard + SES egress lock)
ssh root@<VPS_IP> 'bash -s -- mailops' < deploy/vps/harden.sh
```

Before closing your terminal, verify non-root key login works:

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'whoami && sudo sshd -T | grep -E "^(permitrootlogin|passwordauthentication|allowusers) "'
```

### 1.3 Run Stage B Docker Setup & Enable `sovereign-mail-ses-allow.timer`

Copy the Stage B helpers from [`deploy/vps/`](deploy/README.md), install `gettext-base` (`envsubst`) + `restic`, configure Docker Engine + the shared `frontdoor` network + `/etc/sovereign-mail/ports.registry`, and enable the 15-minute Amazon SES regional IP refresher:

```bash
scp -i ~/.ssh/id_ed25519 \
  deploy/vps/host-setup.sh \
  deploy/vps/ses-allow.sh \
  deploy/vps/sovereign-mail-ses-allow.service \
  deploy/vps/sovereign-mail-ses-allow.timer \
  deploy/vps/check-ports.sh \
  deploy/vps/inspect-security.sh \
  mailops@<VPS_IP>:/tmp/

ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo apt-get update -qq
sudo apt-get install -y -qq gettext-base restic >/dev/null
sudo install -d -m 0755 /opt/sovereign-mail-host
sudo install -m 0755 /tmp/ses-allow.sh /tmp/check-ports.sh /tmp/inspect-security.sh /opt/sovereign-mail-host/
sudo bash /tmp/host-setup.sh mail.example.com mail-example --ack-oidc-loopback
printf 'SES_REGION=us-west-2\n' | sudo tee /etc/sovereign-mail/ses.env >/dev/null
sudo chown root:root /etc/sovereign-mail/ses.env
sudo chmod 0600 /etc/sovereign-mail/ses.env
sudo install -m 0644 /tmp/sovereign-mail-ses-allow.service /tmp/sovereign-mail-ses-allow.timer /etc/systemd/system/
sudo rm -f /tmp/host-setup.sh /tmp/ses-allow.sh /tmp/sovereign-mail-ses-allow.service /tmp/sovereign-mail-ses-allow.timer /tmp/check-ports.sh /tmp/inspect-security.sh
sudo systemctl daemon-reload
sudo systemctl enable --now sovereign-mail-ses-allow.timer
sudo /opt/sovereign-mail-host/ses-allow.sh us-west-2
REMOTE
```

- **Done when:** Running `ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'sudo /opt/sovereign-mail-host/inspect-security.sh && sudo /opt/sovereign-mail-host/check-ports.sh'` exits `0`, showing `permitrootlogin no`, `passwordauthentication no`, `allowusers mailops`, `fail2ban` active on `ssh.service`, `table inet sovereign_mail` loaded with populated `@ses_smtp4` IPs, `2G` swap active, and only port `22` listening publicly.
- **Deep dive:** [02 — Hostinger VPS Provisioning & Hardening](guide/02-hostinger-vps-hardening.md)

---

## Phase 2 — Stand Up the Dark Frontdoor + Stalwart `v1.3.2` & Bulwark `1.24.0`

Deploy Caddy on `0.0.0.0:443` so Let's Encrypt **TLS-ALPN-01** certificate renewals work while public HTTP requests receive `HTTP 404`, then deploy unforked Stalwart `v1.3.2` + Bulwark `1.24.0` with strict Gate 6 secret permissions.

### 2.1 Upload Deployment Templates to the VPS

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'rm -rf /tmp/sovereign-mail-templates && mkdir -p /tmp/sovereign-mail-templates'
scp -i ~/.ssh/id_ed25519 -r deploy/templates/host-frontdoor deploy/templates/mail-stack mailops@<VPS_IP>:/tmp/sovereign-mail-templates/
```

### 2.2 Deploy `host-frontdoor` (Caddy TLS-ALPN-01 on `:443` + Internal `:8088` / `:8089`)

Render `/opt/projects/host-frontdoor/Caddyfile` from `Caddyfile.tmpl`, create `/opt/projects/host-frontdoor/.env` at `0600 root:root`, and start `caddy` first (we will paste the real `TUNNEL_TOKEN` and start `cloudflared` in Phase 3):

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo install -d -m 0755 -o root -g root /opt/projects/host-frontdoor
sudo install -m 0600 -o root -g root /tmp/sovereign-mail-templates/host-frontdoor/compose.yaml /opt/projects/host-frontdoor/compose.yaml
export MAIL_DOMAIN="example.com" STALWART_CONTAINER="mail-example-stalwart-1" WEBMAIL_UPSTREAM="bulwark:3000"
envsubst '${MAIL_DOMAIN} ${STALWART_CONTAINER} ${WEBMAIL_UPSTREAM}' < /tmp/sovereign-mail-templates/host-frontdoor/Caddyfile.tmpl | sudo tee /opt/projects/host-frontdoor/Caddyfile >/dev/null
sudo chown root:root /opt/projects/host-frontdoor/Caddyfile
sudo chmod 0644 /opt/projects/host-frontdoor/Caddyfile
if [ ! -s /opt/projects/host-frontdoor/.env ]; then
  sudo install -m 0600 -o root -g root /tmp/sovereign-mail-templates/host-frontdoor/.env.example /opt/projects/host-frontdoor/.env
fi
sudo docker compose -f /opt/projects/host-frontdoor/compose.yaml up -d caddy
REMOTE
```

### 2.3 Install `mail-example` (Stalwart `v1.3.2` + Bulwark `1.24.0`) & Enforce Gate 6 Permissions

Run `deploy/templates/mail-stack/install.sh mail-example example.com`. This renders `/opt/projects/mail-example/compose.yaml` from `compose.yaml.tmpl` with:

- `./config.json:/etc/stalwart/config.json:ro` (`{"@type":"RocksDb","path":"/var/lib/stalwart/"}`)
- `./secrets/ses-smtp-password:/run/secrets/ses-smtp-password:ro` (sole secret mounted into `stalwart`, read via `group_add: ["2100"]`)
- `APP_NAME="Sovereign Mail"` in `.env` (plus `extra_hosts: ["mail.example.com:host-gateway"]`, `JMAP_INTERNAL_SERVER_URL="http://stalwart:8080"`, `NO_THIRD_PARTY_TRAFFIC="true"`, `BULWARK_TELEMETRY="false"`)
- Exact Gate 6 permissions with **zero world bits**:
  - `/etc/sovereign-mail` -> `0700 root:root`; `/etc/sovereign-mail/*` -> `0600 root:root`
  - `/opt/projects/host-frontdoor/.env`, `/opt/projects/mail-example/.env`, `/opt/projects/mail-example/compose.yaml` -> `0600 root:root`
  - `/opt/projects/mail-example/secrets` -> `0750 root:2100` (`mailsecrets`)
  - `/opt/projects/mail-example/secrets/ses-smtp-password` -> `0640 root:2100`
  - Host-only secrets (`stalwart-admin`, `bulwark-session-secret`, `ses-smtp-user`) -> `0600 root:root`

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo bash /tmp/sovereign-mail-templates/mail-stack/install.sh mail-example example.com
sudo install -m 0644 /tmp/sovereign-mail-templates/mail-stack/sovereign-mail-cert-sync.service /tmp/sovereign-mail-templates/mail-stack/sovereign-mail-cert-sync.timer /etc/systemd/system/
sudo install -m 0644 /tmp/sovereign-mail-templates/mail-stack/sovereign-mail-backup.service /tmp/sovereign-mail-templates/mail-stack/sovereign-mail-backup.timer /etc/systemd/system/
sudo rm -rf /tmp/sovereign-mail-templates
sudo systemctl daemon-reload
sudo docker compose -f /opt/projects/mail-example/compose.yaml up -d
REMOTE
```

### 2.4 Capture First-Boot Stalwart Admin Secret, Sync TLS Cert & Apply Baseline

Confirm `curl -skI https://mail.example.com/` returns `404` (proving your Phase 1.1 `A mail.example.com` record resolved and Caddy completed Let's Encrypt TLS-ALPN-01 certificate issuance). On its very first boot against an empty RocksDB volume, unforked Stalwart `v1.3.2` also prints a one-time bootstrap `admin` password in its startup log. Wait for Stalwart first-boot readiness and Caddy's issued certificate, capture the bootstrap credential into `/opt/projects/mail-example/secrets/stalwart-admin` (`0600 root:root`), sync the TLS cert, wait for Stalwart to finish restarting, and apply the baseline JMAP configuration (you will create your dedicated TOTP-protected `sysadmin@mail.example.com` account in Phase 3 and store its password in `secrets/stalwart-admin` + Bitwarden):

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
# 1. Wait for Stalwart first-boot RocksDB & HTTP initialization before reading startup logs
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8080/healthz/ready >/dev/null 2>&1 && break
  curl -fsS http://127.0.0.1:8080/jmap/session >/dev/null 2>&1 && break
  sleep 2
done

# 2. Wait for Caddy to finish issuing the TLS-ALPN-01 certificate for mail.example.com
for _ in $(seq 1 30); do
  if sudo docker exec host-frontdoor-caddy-1 test -s /data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/mail.example.com/mail.example.com.crt 2>/dev/null; then
    break
  fi
  curl -skI --resolve mail.example.com:443:127.0.0.1 https://mail.example.com/ >/dev/null 2>&1 || true
  sleep 2
done

# 3. Capture one-time first-boot admin password into 0600 root:root secrets/stalwart-admin
BOOT_PW="$(sudo docker logs mail-example-stalwart-1 2>&1 | sed -n "s/.*account is 'admin' with password '\([^']*\)'.*/\1/p" | tail -n 1)"
if [ -n "$BOOT_PW" ]; then
  sudo bash -c 'umask 077 && printf "%s\n" "$1" > /opt/projects/mail-example/secrets/stalwart-admin && chown root:root /opt/projects/mail-example/secrets/stalwart-admin && chmod 0600 /opt/projects/mail-example/secrets/stalwart-admin' _ "$BOOT_PW"
fi

# 4. Sync TLS certificate into Stalwart, wait for post-restart readiness, then apply baseline
sudo systemctl enable --now sovereign-mail-cert-sync.timer
sudo /opt/projects/mail-example/cert-sync.sh
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8080/healthz/ready >/dev/null 2>&1 && break
  sleep 2
done
sudo /opt/projects/mail-example/apply-baseline.sh
REMOTE
```

- **Done when:**
  - `curl -i https://mail.example.com/` from your workstation returns **`HTTP/2 404`** with a valid Let's Encrypt TLS certificate.
  - `ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'sudo docker ps'` shows `host-frontdoor-caddy-1`, `mail-example-stalwart-1 (healthy)`, and `mail-example-bulwark-1 (healthy)` with **only** `0.0.0.0:25`, `0.0.0.0:443`, and `127.0.0.1:8080` bound.
  - `apply-baseline.sh` prints `apply-baseline: ok (hostname=mail.example.com, domains=3, listeners=[smtp:25,http:8080], ...)`.
- **Deep dive:** [03 — Deploying the Stalwart + Bulwark + Caddy Stack](guide/03-stalwart-and-bulwark-stack.md)

---

## Phase 3 — Wire Cloudflare DNS, Tunnel & Zero Trust Access

Publish your split-role email DNS records, bring up the outbound-only `cloudflared` tunnel on two obscure random subdomains, lock both behind Cloudflare Access, and apply all three Stalwart `v1.3.2` OAuth fixes.

### 3.1 Add Email DNS Records (`mail.example.com` & `notify.example.com`)

In **Cloudflare DNS** for `example.com`, ensure all email records below are **DNS only (grey cloud)**:

| Type | Name | Target / Content | Proxy | Purpose |
|---|---|---|---|---|
| `A` | `mail` | `<VPS_IP>` | **DNS only** | Inbound MX host + ACME TLS-ALPN-01 (matches Hostinger `PTR` 1:1) |
| `MX` | `mail` | `10 mail.example.com` | DNS only | Routes `*@mail.example.com` to Stalwart `:25` |
| `MX` | `@` *(optional)* | `10 mail.example.com` | DNS only | Add if Stalwart will also receive apex mail (`you@example.com`) |
| `TXT` | `mail` | `v=spf1 -all` *(or `v=spf1 include:amazonses.com -all` if relaying)* | DNS only | Strict SPF on `mail.example.com` |
| `TXT` | `_dmarc.mail` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:postmaster@mail.example.com` | DNS only | Strict DMARC on `mail.example.com` |
| `TXT` | `notify` | `v=spf1 -all` | DNS only | Envelope sender uses `bounce.notify.example.com` in Phase 4 |
| `TXT` | `_dmarc.notify` | `v=DMARC1; p=none; sp=none; adkim=s; aspf=s` | DNS only | Advance `p=none` -> `p=quarantine` -> `p=reject` after clean sends |

*(Phase 4 adds the 3 SES Easy DKIM CNAMEs and `bounce.notify.example.com` `MX`/`TXT` records.)*

### 3.2 Create Outbound-Only Cloudflare Tunnel on Two Obscure Random Subdomains

1. Generate **two random 12+ character lowercase alphanumeric labels** (never predictable names like `inbox.`, `webmail.`, or `mail-admin.`) and save both full URLs in Bitwarden.
2. In **Cloudflare Zero Trust -> Networks -> Tunnels**, create a `cloudflared` tunnel (e.g., `example-mail-vps`).
3. Copy the tunnel connector token into `/opt/projects/host-frontdoor/.env` on the VPS (keeping `0600 root:root`) and start `cloudflared`:

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo sed -i 's|^TUNNEL_TOKEN=.*|TUNNEL_TOKEN=<PASTE_TUNNEL_TOKEN_HERE>|' /opt/projects/host-frontdoor/.env
sudo chown root:root /opt/projects/host-frontdoor/.env
sudo chmod 0600 /opt/projects/host-frontdoor/.env
sudo docker compose -f /opt/projects/host-frontdoor/compose.yaml up -d
REMOTE
```
4. On the tunnel's **Public Hostnames** tab, add two HTTPS routes targeting Caddy's unpublished internal listeners over the `frontdoor` Docker network (Cloudflare automatically creates the proxied orange-cloud CNAMEs):
   - `<WEBMAIL_SUBDOMAIN>.example.com` -> Service: **`http://caddy:8088`** *(Bulwark Webmail; `host-frontdoor-caddy-1:8088` is the same container)*
   - `<ADMIN_SUBDOMAIN>.example.com` -> Service: **`http://caddy:8089`** *(Stalwart Admin with `/api/discover/*` full-scope shim)*

### 3.3 Configure Cloudflare Access `Owner` Policies & Narrow Static-Asset Bypass

In **Cloudflare Zero Trust -> Access**:

1. **Access Group (`Owner`):** Create a reusable group named `Owner` matching your exact operator email address(es), using **One-Time PIN** (plus optional SSO).
2. **Application 1 — Webmail (`self_hosted`):**
   - Domain: `<WEBMAIL_SUBDOMAIN>.example.com`
   - Policy: **Allow** `Owner` group · Session duration: **`720h` (30 days)**
   - Cookies: `HttpOnly = on`, `SameSite = Lax` · **Show in App Launcher: `on`**
3. **Application 2 — Stalwart Admin (`self_hosted`):**
   - Domain: `<ADMIN_SUBDOMAIN>.example.com`
   - Policy: **Allow** `Owner` group · Session duration: **`24h`**
   - Cookies: `HttpOnly = on`, `SameSite = Lax` · **Show in App Launcher: `on`**
4. **Application 3 — Narrow Static Login Asset Bypass ONLY (`self_hosted`, hidden from App Launcher):**
   - Because Stalwart `v1.3.2`'s login UI fetches `/ui-l10n-*` and `/branding` with `fetch(..., { credentials: "omit" })`, add a **Bypass (Everyone)** application with **Show in App Launcher: `off`** scoped **strictly** to these two paths on `<ADMIN_SUBDOMAIN>.example.com`:
     - `<ADMIN_SUBDOMAIN>.example.com/ui-l10n-*`
     - `<ADMIN_SUBDOMAIN>.example.com/branding`
   - Keep `/`, `/admin/`, `/login`, and `/api/*` strictly `302`-gated behind the `Owner` policy.

### 3.4 Register Zero Trust Origins & CIMD Admin OAuth Client in Stalwart

Record `BULWARK_EXTERNAL_URL` in `/opt/projects/mail-example/.env` (`0600 root:root`), recreate Bulwark, and register the per-hostname PKCE CIMD OAuth client via `apply-baseline.sh`:

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo sed -i 's|^BULWARK_EXTERNAL_URL=.*|BULWARK_EXTERNAL_URL=https://<WEBMAIL_SUBDOMAIN>.example.com|' /opt/projects/mail-example/.env
sudo chown root:root /opt/projects/mail-example/.env
sudo chmod 0600 /opt/projects/mail-example/.env
sudo docker compose -f /opt/projects/mail-example/compose.yaml up -d
sudo env ZT_ADMIN_HOST=<ADMIN_SUBDOMAIN>.example.com /opt/projects/mail-example/apply-baseline.sh
REMOTE
```

### 3.5 Verify App Launcher Login, Separate Admin Account & Prune Stale Zero Trust Objects

1. Open your **Cloudflare App Launcher** (`https://<your-team>.cloudflareaccess.com`), click your Stalwart Admin tile, sign in, and confirm the dashboard loads past `Loading...` with full settings access (727 permissions + 19 `primaryAccounts` via Caddy `:8089`).
2. Create a dedicated admin-only Stalwart principal `sysadmin@mail.example.com` (disable mail send/receive on it), enable **TOTP 2FA** on `sysadmin@mail.example.com` and on every human mailbox, update `/opt/projects/mail-example/secrets/stalwart-admin` (`0600 root:root`) + Bitwarden if you rotated the admin password, and disable any unused fallback account.
3. Audit **Cloudflare Zero Trust** and delete any dead tunnels, leftover predictable `inbox.` / `webmail.` / `mail-admin.` DNS records, unused Service Tokens, unattached legacy IdPs, and orphaned policies.

- **Done when:** Unauthenticated `curl -I https://<WEBMAIL_SUBDOMAIN>.example.com/` and `curl -I https://<ADMIN_SUBDOMAIN>.example.com/admin/` both return **`HTTP/2 302`** to `cloudflareaccess.com`, `curl -I https://<ADMIN_SUBDOMAIN>.example.com/branding` returns **`HTTP/2 200`**, and both apps launch cleanly from the Cloudflare App Launcher.
- **Deep dive:** [04 — Cloudflare DNS, Tunnel & Zero Trust Access](guide/04-cloudflare-dns-tunnel-access.md)

---

## Phase 4 — Configure Amazon SES Transactional Outbound & Hygiene

Wire `notify.example.com` through Amazon SES shared IP pool + VDM Optimized Shared Delivery, disable dual-DKIM collisions, route bounces/complaints to SNS -> SQS, and verify zero idle dedicated IP pools are billing your account.

### 4.1 Enable Account Suppression, VDM (Full-Object Put!) & Audit Dedicated IP Pools

Run from your workstation using AWS CLI v2 (replace `<aws-profile>` and `us-west-2` if using another SES region):

```bash
# 1. Enable account-level BOUNCE + COMPLAINT suppression
aws sesv2 put-account-suppression-attributes \
  --profile <aws-profile> --region us-west-2 \
  --suppressed-reasons BOUNCE COMPLAINT

# 2. Enable VDM Optimized Shared Delivery WITHOUT engagement open/click tracking
#    (Always pass DashboardAttributes and GuardianAttributes together — partial puts reset VDM!)
aws sesv2 put-account-vdm-attributes \
  --profile <aws-profile> --region us-west-2 \
  --vdm-attributes 'VdmEnabled=ENABLED,DashboardAttributes={EngagementMetrics=DISABLED},GuardianAttributes={OptimizedSharedDelivery=ENABLED}'

# 3. Verify zero unused paid Dedicated IP Pools ($180/yr trap — must return [])
aws sesv2 list-dedicated-ip-pools \
  --profile <aws-profile> --region us-west-2
```

### 4.2 Create Explicit `SES_CONFIG_SET` & SNS -> 14-Day Encrypted SQS Feedback Pipeline

1. Create an encrypted SQS queue (`example-ses-events-queue`, `MessageRetentionPeriod = 1209600` / 14 days) subscribed to an SNS topic (`example-ses-events`) whose topic policy permits `ses.amazonaws.com` `sns:Publish` scoped to your AWS account and SES configuration-set ARN.
2. Create an explicit per-app configuration set (e.g., `example-transactional`) on the **shared IP pool** (no `SendingPoolName`, zero `OPEN`/`CLICK` tracking) with Reputation Metrics enabled, and attach `BOUNCE`, `COMPLAINT`, and `DELIVERY` events to `example-ses-events`:
   ```bash
   aws sesv2 create-configuration-set \
     --profile <aws-profile> --region us-west-2 \
     --configuration-set-name example-transactional \
     --reputation-options ReputationMetricsEnabled=true \
     --sending-options SendingEnabled=true
   ```
3. Attach 5 CloudWatch alarms (bounce warn `2%` / critical `4%`, complaint warn `0.05%` / critical `0.08%`, plus an hourly send ceiling) to a **confirmed** operator SNS email subscription.

### 4.3 Verify `notify.example.com`, Easy DKIM, Custom `MAIL FROM` & `FeedbackForwarding=false`

1. Create the `notify.example.com` domain identity in SES bound to `example-transactional`, publish its **3 Easy DKIM CNAME records** in Cloudflare DNS (**DNS only**), and configure custom `MAIL FROM` `bounce.notify.example.com`:
   ```bash
   aws sesv2 create-email-identity \
     --profile <aws-profile> --region us-west-2 \
     --email-identity notify.example.com \
     --configuration-set-name example-transactional

   aws sesv2 put-email-identity-mail-from-attributes \
     --profile <aws-profile> --region us-west-2 \
     --email-identity notify.example.com \
     --mail-from-domain bounce.notify.example.com \
     --behavior-on-mx-failure USE_DEFAULT_VALUE
   ```
2. Publish the custom `MAIL FROM` records in **Cloudflare DNS** (**DNS only**):
   - `MX` · `bounce.notify` -> `10 feedback-smtp.us-west-2.amazonaws.com`
   - `TXT` · `bounce.notify` -> `v=spf1 include:amazonses.com -all`
3. Turn **off** email feedback forwarding so bounces/complaints flow strictly through SNS -> SQS (no phantom bounce loops):
   ```bash
   aws sesv2 put-email-identity-feedback-attributes \
     --profile <aws-profile> --region us-west-2 \
     --email-identity notify.example.com \
     --no-email-forwarding-enabled
   ```

### 4.4 Wire Stalwart Outbound SES Relay & Disable Dual-DKIM Signing

Create scoped SES SMTP credentials in AWS, save them in Bitwarden, place them on the VPS with exact Gate 6 modes (`ses-smtp-user` `0600 root:root`; `ses-smtp-password` `0640 root:2100`), re-run `apply-baseline.sh`, and run `dkim-via-ses.sh` so Stalwart never triggers `554 Duplicate header 'DKIM-Signature'`:

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
SES_USER='<SES_SMTP_USERNAME>'
SES_PASS='<SES_SMTP_PASSWORD>'
sudo bash -c 'umask 077 && printf "%s\n" "$1" > /opt/projects/mail-example/secrets/ses-smtp-user && chown root:root /opt/projects/mail-example/secrets/ses-smtp-user && chmod 0600 /opt/projects/mail-example/secrets/ses-smtp-user' _ "$SES_USER"
sudo bash -c 'umask 077 && printf "%s\n" "$1" > /opt/projects/mail-example/secrets/ses-smtp-password && chown root:2100 /opt/projects/mail-example/secrets/ses-smtp-password && chmod 0640 /opt/projects/mail-example/secrets/ses-smtp-password' _ "$SES_PASS"
if sudo grep -q '^RELAY_HOST=' /opt/projects/mail-example/.env; then
  sudo sed -i 's|^RELAY_HOST=.*|RELAY_HOST=email-smtp.us-west-2.amazonaws.com|' /opt/projects/mail-example/.env
else
  printf 'RELAY_HOST=email-smtp.us-west-2.amazonaws.com\nRELAY_PORT=587\n' | sudo tee -a /opt/projects/mail-example/.env >/dev/null
fi
sudo chown root:root /opt/projects/mail-example/.env
sudo chmod 0600 /opt/projects/mail-example/.env
sudo env ZT_ADMIN_HOST=<ADMIN_SUBDOMAIN>.example.com /opt/projects/mail-example/apply-baseline.sh
sudo /opt/projects/mail-example/dkim-via-ses.sh
REMOTE
```

### 4.5 Lock Down Any Retired Domains (RFC 7505 Exact 3-Record Footprint)

If you have any retired or unused domains in Cloudflare, delete their old SES identities, DKIM keys, and `A`/`AAAA` records, and leave **only** these 3 DNS records:

- `MX @ -> 0 .` (RFC 7505 Null MX)
- `TXT @ -> v=spf1 -all`
- `TXT _dmarc -> v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s`

- **Done when:** `dkim-via-ses.sh` prints `dkim-via-ses (Stalwart local signing off): True`, `aws sesv2 list-dedicated-ip-pools` returns `"DedicatedIpPools": []`, and `notify.example.com` shows `VerificationStatus: SUCCESS` + `FeedbackForwardingStatus: false`.
- **Deep dive:** [05 — Amazon SES, Deliverability & Cost Hygiene](guide/05-amazon-ses-and-hygiene.md)

---

## Phase 5 — Turn On Encrypted Local + R2 Backups & Drill a Restore

Back up your `restic` encryption key safely off-host, wire Cloudflare R2 off-site mirroring, enable nightly automated snapshots, and prove recovery with a non-destructive restore drill.

### 5.1 Save `/etc/sovereign-mail/restic-password` & Configure `/etc/sovereign-mail/backup-r2.env` (`0600 root:root`)

1. Copy the auto-generated `/etc/sovereign-mail/restic-password` from the VPS into Bitwarden right now (without this key, off-site R2 snapshots cannot be decrypted after a total VPS loss):
   ```bash
   ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'sudo cat /etc/sovereign-mail/restic-password'
   ```
2. In **Cloudflare Dashboard -> R2 Object Storage**, create a private bucket (e.g., `example-mail-backups`) and create a **bucket-scoped R2 API Token** (**Object Read & Write** on that single bucket only).
3. Create `/etc/sovereign-mail/backup-r2.env` on the VPS owned by `root:root` with mode `0600` (`backup.sh` refuses to run if `backup-r2.env` is not `600`):

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo install -m 0600 -o root -g root /dev/null /etc/sovereign-mail/backup-r2.env
sudo tee /etc/sovereign-mail/backup-r2.env >/dev/null <<'EOF'
R2_RESTIC_REPOSITORY="s3:https://<CF_ACCOUNT_ID>.r2.cloudflarestorage.com/example-mail-backups"
AWS_ACCESS_KEY_ID="<R2_ACCESS_KEY_ID>"
AWS_SECRET_ACCESS_KEY="<R2_SECRET_ACCESS_KEY>"
AWS_DEFAULT_REGION="auto"
EOF
sudo chown root:root /etc/sovereign-mail/backup-r2.env
sudo chmod 0600 /etc/sovereign-mail/backup-r2.env
REMOTE
```

### 5.2 Enable `sovereign-mail-backup.timer` & Run Initial `sovereign-mail-backup.service` + `restore-test.sh`

```bash
ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> 'bash -s' <<'REMOTE'
set -euo pipefail
sudo systemctl enable --now sovereign-mail-backup.timer
sudo systemctl start sovereign-mail-backup.service
sudo journalctl -u sovereign-mail-backup.service -n 20 --no-pager
sudo /opt/projects/mail-example/restore-test.sh
REMOTE
```

- **Done when:** `journalctl -u sovereign-mail-backup.service` shows `r2-mirror: synced (mail-example)`, `restore-test.sh` prints `CURRENT present: 1` and `config: ok (config.json present: 1; ...)`, and `systemctl is-active sovereign-mail-backup.timer` prints `active`.
- **Deep dive:** [06 — Encrypted Backups, Restore Drills & VPS Rebuild](guide/06-backups-and-rebuild.md)

---

## Phase 6 — Run the 5-Verifier / 8-Gate Production Sign-Off

Run all 5 zero-dependency read-only verifiers from your workstation. Every script redacts secrets and obscure Zero Trust URLs automatically, and **exits `0` if and only if 100% of checks PASS**:

```bash
# 1. All 8 VPS security gates (SSHD, fail2ban ssh.service, nftables, dark :443, Access 302, ports, mem_limit, Gate 6 modes, FCrDNS)
node deploy/verify/check-vps-security.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example

# 2. Forward/authoritative-reverse FCrDNS, SMTP :25 banner + STARTTLS, :443 TLS, 9/9 DNSBLs (+ optional --decommissioned old-brand.example)
node deploy/verify/check-identity.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example

# 3. Unforked Stalwart v1.3.2 & Bulwark 1.24.0 health, extra_hosts OIDC fix, Access 302 + narrow Bypass 200, :8088/:8089, OAuth scopes
node deploy/verify/check-webmail.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example

# 4. Local + Cloudflare R2 restic snapshot freshness (< 24h), zero cache warnings, and live scratch restore drill
node deploy/verify/check-backup.mjs \
  --host mailops@<VPS_IP> \
  --project mail-example \
  --require-r2

# 5. Amazon SESv2 account health, VDM Optimized Shared Delivery, 0 dedicated IP pools, FeedbackForwarding=false, SNS -> SQS
node deploy/verify/check-aws.mjs \
  --profile <aws-profile> \
  --region us-west-2 \
  --config-set example-transactional \
  --notify-domain notify.example.com
```

- **Done when:** All **5 commands exit `0`** with zero `FAIL` lines. Your commercial-grade self-hosted email stack is live, hardened, backed up off-site, and verified end-to-end.
- **Deep dive & printable checklist:** [07 — The 8-Gate Production Security Checklist](guide/07-8-gate-security-checklist.md) · [08 — Field Notes, All 9 Live Traps & Field Research Arc](guide/08-field-notes-and-traps.md) · [deploy/verify/README.md](deploy/verify/README.md)
