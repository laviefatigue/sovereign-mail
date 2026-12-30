# 07 — The 8-Gate Production Security Checklist

Security only counts when it is **repeatable and verified automatically**. Use this printable checklist before pointing production DNS at a new mail VPS—and after every major change or container upgrade.

Every gate below is enforced automatically by our **5 read-only Node.js verifiers** in [`deploy/verify/`](../deploy/verify/README.md).

---

## Gate 1 — Identity & Host Access

- [ ] Dedicated non-root admin user (e.g., `mailops`) with Ed25519 SSH key; `root` SSH login disabled.
- [ ] Effective SSHD config verified via `sudo sshd -T`:
  - `permitrootlogin no`
  - `passwordauthentication no`
  - `kbdinteractiveauthentication no`
  - `pubkeyauthentication yes`
  - `allowusers <admin-user>`
  - `maxauthtries 3`
- [ ] `fail2ban` active with `banaction = nftables`, `backend = systemd`, and the **Ubuntu 24.04 unit fix** (`journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd`).
- [ ] Hostinger hPanel browser KVM/VNC console verified accessible as break-glass recovery.
- [ ] Separate admin-only Stalwart account (mail send/receive disabled); **TOTP 2FA** enabled on every human mailbox and admin account.
- [ ] *(Optional maximum lockdown)* Tailscale installed and public TCP `22` closed in `nftables`.

---

## Gate 2 — Firewall & Port Surface

- [ ] `nftables` (`table inet sovereign_mail`) enforces `policy drop` on `input`, permitting only loopback, ICMP/ICMPv6, established/related, and TCP `{ 22, 25, 443 }`.
- [ ] `forward` chain drops new external inbound packets on the public NIC outside `{ 25, 443 }` (prevents Docker DNAT bypass).
- [ ] **Outbound SMTP egress lock:** Both `output` and `forward` reject outbound TCP `{ 25, 465, 587, 2525 }` except to dynamically refreshed Amazon SES regional IP sets (`@ses_smtp4` / `@ses_smtp6`).
- [ ] `sovereign-mail-ses-allow.timer` active and refreshing SES IPs every 15 minutes (failing closed on empty DNS).
- [ ] Stalwart `compose.yaml` publishes **only** `0.0.0.0:25:25` and `127.0.0.1:8080:8080` — legacy submission/IMAP ports (`465`, `587`, `993`) are never published.

---

## Gate 3 — Zero Trust & Origin Darkening

- [ ] Webmail (Bulwark) and Stalwart Admin bind **zero** public host ports.
- [ ] `cloudflare/cloudflared` runs outbound-only on internal Docker network `frontdoor` (token stored only in `root:root 0600` `.env`).
- [ ] Webmail and Admin use **two obscure random subdomains** (no predictable `inbox.` or `mail-admin.` DNS records).
- [ ] Literal private portal URLs live **only** in Bitwarden and the Cloudflare App Launcher — never committed to git.
- [ ] Cloudflare Access (`Owner` group, One-Time PIN + optional SSO; `720h` webmail / `24h` admin) returns **`HTTP 302`** on unauthenticated `/`, `/admin/`, `/login`, and `/api/*`.
- [ ] Public `https://mail.example.com:443` returns **`HTTP 404`** to all public IPs while keeping Let's Encrypt **TLS-ALPN-01** renewals active for port-25 STARTTLS sync.
- [ ] Stale Cloudflare Zero Trust tunnels, service tokens, legacy IdPs, and orphaned policies pruned.

---

## Gate 4 — Webmail & OAuth Isolation

- [ ] Bulwark runs pinned `ghcr.io/bulwarkmail/webmail:1.24.0` with `extra_hosts: ["mail.example.com:host-gateway"]`, `JMAP_INTERNAL_SERVER_URL=http://stalwart:8080`, `NO_THIRD_PARTY_TRAFFIC=true`, and `BULWARK_TELEMETRY=false`.
- [ ] Bulwark has **no** `ADMIN_PASSWORD` and **no** `OAUTH_ONLY` set.
- [ ] Internal Caddy `:8088` explicitly returns **`404`** on `/admin*`, `/account*`, `/manage*`, `/webadmin*`, and `/metrics*`.
- [ ] Internal OIDC discovery on `mail.example.com:443` restricted strictly to Docker private CIDRs (`127.0.0.0/8 172.16.0.0/12`).
- [ ] Stalwart `v1.3.2` Admin portal behind Caddy `:8089` overrides `/api/discover/*` with `["openid", "offline_access", "urn:stalwart:oauth:scope:full"]`, has per-hostname CIMD OAuth client registered, and narrows Cloudflare Access Bypass strictly to `/ui-l10n-*` and `/branding`.
- [ ] Bulwark OAuth client (`bulwark-webmail`, if enabled) does **not** hold the `full` admin scope.
- [ ] `STALWART_UPDATE_ROLE_PERMISSIONS` is absent from the running Stalwart container environment.

---

## Gate 5 — Host Maintenance & Memory Guardrails

- [ ] `unattended-upgrades` active (`Update-Package-Lists "1"`, `Unattended-Upgrade "1"`).
- [ ] 2 GB `/swapfile` active (`root:root 0600`, persisted in `/etc/fstab`).
- [ ] Every container in `compose.yaml` declares an explicit `mem_limit` (`1024m` Stalwart, `512m` Bulwark, `256m` Caddy, `128m` cloudflared).
- [ ] Root SSD usage `< 80%`, Docker `local` log driver bounded (`20m x 5`), and rotated `stalwart.log.*` older than 30 days pruned automatically.
- [ ] Zero compilers, build caches, or `docker build` workflows on the runtime VPS (*Ship-Built-Artifacts-Only*).

---

## Gate 6 — Secret Hygiene & Encrypted Backups

- [ ] `/etc/sovereign-mail` directory is `root:root 0700`, and `/etc/sovereign-mail/*`, `mail-example/.env`, `host-frontdoor/.env`, plus host-only files inside `secrets/` (`stalwart-admin`, `bulwark-session-secret`, `ses-smtp-user`) are strictly `root:root 0600`.
- [ ] Mail project `secrets/` directory is `root:2100 0750` and the sole container-mounted secret (`secrets/ses-smtp-password`) is `root:2100 0640` — **zero world bits** anywhere.
- [ ] `/var/cache/restic` exists (`0700 root:root`); zero cache warnings in systemd journal.
- [ ] `sovereign-mail-backup.timer` active; nightly consistent ~10s `EXIT`-trapped snapshots pushed to local `restic` **and** Cloudflare R2 with `14d / 8w / 6m` pruning.
- [ ] `/etc/sovereign-mail/restic-password` backed up safely in Bitwarden.
- [ ] Non-destructive `restore-test.sh` verifies latest snapshot contains intact RocksDB `CURRENT` manifest.

---

## Gate 7 — Mail Identity, SES & DNS Hygiene

- [ ] 1:1 FCrDNS verified across all authoritative reverse nameservers: `A mail.example.com -> <VPS_IP>` matches `PTR <VPS_IP> -> mail.example.com`.
- [ ] Port-25 `STARTTLS` and `:443` certificates valid with `> 14 days` remaining; `sovereign-mail-cert-sync.timer` active; VPS IP clean on DNSBLs.
- [ ] Inbound (`mail.example.com`) split cleanly from transactional outbound (`notify.example.com` + custom `MAIL FROM` `bounce.notify.example.com`).
- [ ] Easy DKIM verified; Stalwart local dual-DKIM disabled on SES-relayed domains (`dkim-via-ses.sh`).
- [ ] Explicit per-app `SES_CONFIG_SET` pinned; `FeedbackForwardingStatus=false` (SESv2) and `ForwardingEnabled=false` (SESv1); Bounce/Complaint/Delivery routed to SNS -> 14-day encrypted SQS; zero `OPEN`/`CLICK` tracking.
- [ ] Account VDM `ENABLED` with `EngagementMetrics=DISABLED` and `OptimizedSharedDelivery=ENABLED`; account suppression `BOUNCE + COMPLAINT`.
- [ ] Zero unused dedicated IP pools (`list-dedicated-ip-pools == []`), zero orphan SES tenants, 1 active key per IAM sender, and 5 CloudWatch alarms on a confirmed SNS alert email.
- [ ] Every decommissioned domain locked to the exact 3 RFC 7505 records (`MX 0 .`, `v=spf1 -all`, `DMARC p=reject`).

---

## Gate 8 — Automated Verification & Rollback

- [ ] Edited host config files backed up before reload (`*.bak-YYYY-MM-DD-*`, `chmod 0600`).
- [ ] All **5 read-only automated verifiers** below exit **`0`** (`100% PASS`):

```bash
# 1. All 8 VPS security gates (SSH, fail2ban, nftables, Tunnel/Access, ports, swap, secrets, FCrDNS, rollback)
node deploy/verify/check-vps-security.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example

# 2. DNS, authoritative FCrDNS, SMTP :25 STARTTLS, 9/9 DNSBLs, and retired-domain RFC 7505 check
node deploy/verify/check-identity.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example \
  --decommissioned old-brand.example

# 3. Unforked Stalwart v1.3.2, Bulwark, Cloudflare Access 302 lock, :8088/:8089, and OAuth clients
node deploy/verify/check-webmail.mjs \
  --host mailops@<VPS_IP> \
  --mail-host mail.example.com \
  --project mail-example

# 4. Local + Cloudflare R2 restic freshness, zero cache warnings, and scratch restore drill
node deploy/verify/check-backup.mjs \
  --host mailops@<VPS_IP> \
  --project mail-example \
  --require-r2

# 5. Amazon SESv2 health, VDM, FeedbackForwarding=false, zero idle dedicated IP pools, SNS->SQS
node deploy/verify/check-aws.mjs \
  --profile <aws-profile> \
  --region us-west-2 \
  --config-set example-transactional \
  --notify-domain notify.example.com
```

See [`deploy/verify/README.md`](../deploy/verify/README.md) for optional flags and zero-secret redaction guarantees.

Next: **[08 — Field Notes, All 9 Live Traps & Field Research Arc](08-field-notes-and-traps.md)** (or run the full linear setup in **[PLAYBOOK.md](../PLAYBOOK.md)**).
