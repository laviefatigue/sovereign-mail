# Anonymized Production Field Report — Live Reference Testbed

- **Environment:** Live production testbed on Hostinger KVM 2 (`Ubuntu 24.04 LTS`, `2 vCPU`, `7.8 GiB RAM`, `96 GB SSD`)
- **Verification Posture:** **8/8 Security Gates PASS**, **5/5 Automated Verifiers PASS** (read-only)
- **Overlay Security & Backup Cost:** **`$0/month`** (native Ubuntu 24.04 `nftables` / `fail2ban` / `unattended-upgrades` + Cloudflare Tunnel + Cloudflare Access Free Tier + Cloudflare R2 Free Tier + Amazon SES pay-per-use shared pool with VDM)
- **Anonymization & Sanitization Notice:** All real domain names in this report are anonymized to `example.com` (`mail.example.com`, `notify.example.com`, `bounce.notify.example.com`). This report intentionally contains **zero** personal domains, **zero** local workstation paths, **zero** secrets, **zero** literal obscure Zero Trust portal URLs (stored exclusively in Bitwarden and the Cloudflare App Launcher), **zero** tunnel tokens, **zero** AWS account IDs or access keys, and **zero** raw VPS IP addresses.

---

## 1. Split-Role Production Topology (100% Upstream Software)

Our live production testbed proved Sovereign Mail's split-role, unforked upstream email stack in real daily operation before we extracted the linear runbook in [`PLAYBOOK.md`](../PLAYBOOK.md), the deep-dive chapters in [`guide/`](../README.md), and the parameterized templates in [`deploy/`](../deploy/README.md):

| Plane | Domain / Surface | Runtime | Notes |
|---|---|---|---|
| **Inbound MX & Mail Store** | `mail.example.com` (`:25`) | Unforked `stalwartlabs/stalwart:v1.3.2` | Headless SMTP/JMAP mail server; JMAP bound strictly to `127.0.0.1:8080`; legacy submission/IMAP ports (`465`, `587`, `993`) closed and unpublished. |
| **Outbound Transactional** | `notify.example.com` | Amazon SESv2 (`us-west-2`) | Easy DKIM + custom `MAIL FROM` (`bounce.notify.example.com`), shared IP pool + VDM Optimized Shared Delivery, `FeedbackForwardingStatus=false`, bounces/complaints routed via SNS -> SQS. |
| **Private Webmail & Admin** | Two obscure random subdomains under `example.com` | Cloudflare Access -> `cloudflared` -> internal Caddy `:8088` (Bulwark) & `:8089` (Stalwart Admin) | `Owner` Access Group (`One-Time PIN` + SSO; 30d webmail / 24h admin); zero public host ports; surfaced as tiles in Cloudflare App Launcher. |
| **TLS-ALPN-01 Front Door** | `mail.example.com` (`:443`) | `caddy:2.10-alpine` | Keeps Let's Encrypt TLS-ALPN-01 renewals alive for port-25 STARTTLS sync while returning `HTTP 404` to all public HTTP requests. |
| **Encrypted Backups** | `/var/backups/sovereign-mail` + Cloudflare R2 | Nightly systemd timer (`restic`) | Brief ~10s `EXIT`-trapped container pause for consistent RocksDB snapshots; `14d / 8w / 6m` retention. |

---

## 2. Measured Host Capacity & Container Footprints

Measured live on the Hostinger KVM 2 Ubuntu 24.04 LTS production testbed:

| Resource | Total | OS + Mail Stack Baseline | Free Safe Headroom |
|---|---:|---:|---:|
| **CPU** | `2 vCPU` | `< 1%` idle | Burst-friendly (**Ship-Built-Artifacts-Only** — never compile on host) |
| **RAM** | `7.8 GiB` (`7,940 MiB`) | `699 MiB` used | **`~6.0 GiB`** (keeping `>= 1 GiB` OS/page-cache reserve) |
| **Swap (`/swapfile`)** | `2.0 GiB` (`2,047 MiB`) | `0 MiB` used | Emergency OOM buffer only (`chmod 0600`) |
| **SSD Disk (`/`)** | `96 GB` | `6 GB` used (`7%`) | **`~75 GB`** (keeping `>= 15%` SSD reserve) |
| **Encrypted `restic` Repo** | Local + R2 | `33 MB` | Grows incrementally with compressed mail state |

### Active Mail & Front-Door Container Footprints (~235 MiB Combined RAM)

| Role | Pinned Image | Live RAM | Image Size | Published Host Ports |
|---|---|---:|---:|---|
| Mail Engine, MX & Admin UI | `stalwartlabs/stalwart:v1.3.2` | `80.5 MiB` | `604 MB` | `0.0.0.0:25`, `127.0.0.1:8080` |
| Webmail UI | `ghcr.io/bulwarkmail/webmail:1.24.0` | `85.8 MiB` | `527 MB` | *none* (internal `frontdoor` via Caddy `:8088`) |
| TLS-ALPN-01 + Internal Proxy | `caddy:2.10-alpine` | `53.4 MiB` | `83.2 MB` | `0.0.0.0:443` (public HTTP -> `404`) |
| Outbound Zero Trust Connector | `cloudflare/cloudflared:2025.4.0` | `15.8 MiB` | `99.4 MB` | *none* (outbound-only tunnel) |
| **Combined Stack Total** | **4 pinned upstream containers** | **`235.5 MiB` (~235 MiB)** | — | **Only `:25` & `:443` public (`:22` SSH on host)** |

---

## 3. Nine Live Production Traps Caught & Codified

Every trap hit during our live production rollout and security audit is documented in detail in [`guide/08-field-notes-and-traps.md`](../guide/08-field-notes-and-traps.md) and codified into [`deploy/`](../deploy/README.md):

1. **Closing TCP `:443` Starves Port-25 STARTTLS Renewals 60 Days Later:**
   - *Fix:* Keep Caddy on `0.0.0.0:443` for Let's Encrypt TLS-ALPN-01 handshakes, return **`HTTP 404`** to all public HTTP requests, allow internal OIDC discovery solely from Docker private CIDRs (`127.0.0.0/8 172.16.0.0/12`), and serve webmail/admin on unpublished internal listeners (`:8088`, `:8089`) behind `cloudflared`.
2. **Ubuntu 24.04 `fail2ban` Silent Zero-Match Bug:**
   - *Fix:* Configure `/etc/fail2ban/jail.d/sovereign-mail.conf` with `banaction = nftables`, `backend = systemd`, and `journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd`.
3. **Docker DNAT Bypassing Host `input` Firewall Rules:**
   - *Fix:* Drop new inbound external packets in `nftables` `forward` outside `{ 25, 443 }` **and** remove legacy submission/IMAP port mappings (`465`, `587`, `993`) from `compose.yaml`.
4. **Unauthorized Direct Outbound SMTP Egress Risk:**
   - *Fix:* Reject outbound TCP `{ 25, 465, 587, 2525 }` in **both** `output` and `forward` chains except to dynamically refreshed Amazon SES regional IPs (`@ses_smtp4` / `@ses_smtp6`, updated every 15 minutes by `sovereign-mail-ses-allow.timer`).
5. **Bulwark Server-Side HTTPS OIDC Loopback Trap (`127.0.1.1`):**
   - *Fix:* Declare `extra_hosts: ["mail.<domain>:host-gateway"]` on Bulwark while keeping internal JMAP on `http://stalwart:8080`; `host-setup.sh` requires explicit `--ack-oidc-loopback` acknowledgement.
6. **Stalwart `v1.3.2` Login Screen Uncredentialed Asset Fetch Behind Cloudflare Access:**
   - *Fix:* Attach a hidden, path-scoped Cloudflare Access `Bypass` policy on the obscure admin subdomain for `/ui-l10n-*` and `/branding` **only**, keeping `/`, `/admin/`, `/login`, and `/api/*` strictly `302`-locked.
7. **Stalwart `v1.3.2` WebUI Admin OAuth Scope Hang (`Loading...`) & Per-Hostname CIMD Client:**
   - *Fix:* Register `https://<admin-host>/admin/oauth-client.json` via JMAP `x:OAuthClient/set` (PKCE + `full` scope) and route Stalwart Admin through internal Caddy `:8089` overriding `/api/discover/*` to advertise `["openid", "offline_access", "urn:stalwart:oauth:scope:full"]` (727 permissions + 19 `primaryAccounts` + refresh token).
8. **Amazon SES Dual-DKIM Rejection, Phantom Bounces, VDM Partial-Put Reset & Unused Dedicated Pool Billing:**
   - *Fix:* Turn off Stalwart local DKIM signing when relaying via SES Easy DKIM (`dkim-via-ses.sh`), enforce `FeedbackForwardingStatus === false` with SNS -> SQS event routing, pass both VDM blocks together on updates, and delete idle dedicated IP pools (**`$180/yr`** saved).
9. **Permissive Secret Modes (`644`/`711`), `restic` Cache Warnings, Live RocksDB Copies & Clean Domain Retirement:**
   - *Fix:* Enforce `root:root` `0700`/`0600` on `/etc/sovereign-mail/*` and `.env`, plus `root:2100` `0750` `secrets/` + `0640` `ses-smtp-password` (host-only secrets `0600` `root:root`), create `/var/cache/restic`, stop stateful mail containers ~10s under an `EXIT` trap for local + R2 `restic` snapshots, and lock retired domains to RFC 7505 Null MX (`0 .`), `v=spf1 -all`, and DMARC `p=reject`.

---

## 4. Playbook, Guide & Verifier Crosswalk

| Production Surface | Where It Lives in Sovereign Mail |
|---|---|
| **End-to-End Execution Runbook (Phase 0 -> Phase 6)** | [`PLAYBOOK.md`](../PLAYBOOK.md) |
| **8-Gate Security SOP & Host Hardening** | [`guide/02-hostinger-vps-hardening.md`](../guide/02-hostinger-vps-hardening.md), [`guide/07-8-gate-security-checklist.md`](../guide/07-8-gate-security-checklist.md), [`deploy/vps/harden.sh`](../deploy/vps/harden.sh), [`deploy/vps/host-setup.sh`](../deploy/vps/host-setup.sh) |
| **Architecture, Container Templates & Zero Trust Edge** | [`guide/01-architecture-and-costs.md`](../guide/01-architecture-and-costs.md), [`guide/03-stalwart-and-bulwark-stack.md`](../guide/03-stalwart-and-bulwark-stack.md), [`guide/04-cloudflare-dns-tunnel-access.md`](../guide/04-cloudflare-dns-tunnel-access.md), [`deploy/README.md`](../deploy/README.md) |
| **Amazon SES Deliverability, Encrypted Backups & Restore Drills** | [`guide/05-amazon-ses-and-hygiene.md`](../guide/05-amazon-ses-and-hygiene.md), [`guide/06-backups-and-rebuild.md`](../guide/06-backups-and-rebuild.md), [`deploy/templates/mail-stack/`](../deploy/templates/mail-stack/compose.yaml.tmpl) |
| **All 9 Live Traps & Field Research Arc** | [`guide/08-field-notes-and-traps.md`](../guide/08-field-notes-and-traps.md) |
| **5 Automated Read-Only Verifiers** | [`deploy/verify/README.md`](../deploy/verify/README.md) (`check-vps-security.mjs`, `check-identity.mjs`, `check-webmail.mjs`, `check-backup.mjs`, `check-aws.mjs`) |
