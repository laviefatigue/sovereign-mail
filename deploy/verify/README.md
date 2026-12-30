# Sovereign Mail Read-Only Verifier Suite

Five zero-dependency Node.js ES module verifiers enforcing the Sovereign Mail 8-gate production posture over BatchMode SSH, DNS, TLS, HTTPS, and AWS CLI for the pure upstream **Stalwart `v1.3.2` + Bulwark `1.24.0` + Caddy `2.10-alpine` + `cloudflared`** stack.

### Security Guarantees
- **100% Read-Only:** Never mutates host files, containers, DNS records, or AWS resources (the backup verifier runs a scratch `mktemp -d` restore drill and cleans up on exit).
- **Zero Secrets Printed:** Passwords and tokens are read server-side into memory only when authenticating local JMAP requests; AWS key IDs, secret keys, R2 endpoints, and obscure Zero Trust portal URLs are automatically redacted from stdout/stderr.
- **Deterministic Exit Code:** Every script exits `0` if and only if **100% of checks PASS** (`1` on any check failure, `2` on invalid CLI arguments).

---

## 1. `check-vps-security.mjs` — 8-Gate VPS Security SOP Verifier

Enforces all 8 production security gates:
1. SSHD Ed25519 lockdown + Ubuntu 24.04 `fail2ban` `_SYSTEMD_UNIT=ssh.service` fix.
2. `nftables` `table inet sovereign_mail` default-drop `input`, Docker DNAT `forward` allowlist (`{ 25, 443 }`), and SES-only SMTP egress lock in `forward` & `output`.
3. Dark public `:443` (`HTTP 404`), Cloudflare Access `302` lock on private Zero Trust origin, outbound `cloudflared` (0 host ports), and internal Caddy `:8088` health.
4. Zero legacy `465/587/993/8088/8089` host ports, `127.0.0.1:8080` loopback JMAP, healthy `stalwart` + `bulwark`, and explicit `mem_limit` on every container.
5. `unattended-upgrades` active, `>= 1 GiB` swap, and `< 80%` root disk usage.
6. Least-privilege secret modes with zero world bits (`/etc/sovereign-mail` `0700 root:root`; `/etc/sovereign-mail/*`, `.env`, and host-only secrets `0600 root:root`; `secrets/` `0750 root:2100`; `ses-smtp-password` `0640 root:2100`) + active `backup` & `ses-allow` timers.
7. 1:1 FCrDNS (`A mail.<domain> == PTR <VPS_IP>`).
8. Rollback snapshot mode hygiene (`0600` on secret-bearing `*.bak*` files).

```bash
node deploy/verify/check-vps-security.mjs \
  --host mailops@<vps-ip> \
  --mail-host mail.<domain> \
  --project mail-<project>
```

Optional flags: `--key ~/.ssh/id_ed25519`, `--admin-user mailops`, `--zt-origin https://<obscure-portal>.<domain>`, `--zt-origin-cmd "<remote-shell-cmd>"`.

---

## 2. `check-backup.mjs` — Encrypted `restic` + Cloudflare R2 & Restore Drill Verifier

Proves the latest encrypted `restic` snapshot is `< 24h` old, `/var/cache/restic` produces zero systemd journal cache warnings, Cloudflare R2 mirror is fresh when `/etc/sovereign-mail/backup-r2.env` is present (or `--require-r2` is passed), `restore-test.sh` verifies Stalwart RocksDB `CURRENT` manifest + restored `config.json`, and `stalwart` + `bulwark` remain healthy.

```bash
node deploy/verify/check-backup.mjs \
  --host mailops@<vps-ip> \
  --project mail-<project> \
  --require-r2
```

---

## 3. `check-identity.mjs` — DNS, Authoritative FCrDNS, SMTP/TLS & DNSBL Verifier

Proves forward `A mail.<domain>`, authoritative `PTR` across every reverse nameserver, IPv6 consistency, external SMTP `:25` banner, TLS certificates (`:443` + `:25` `STARTTLS` `> 14d`), Stalwart `x:SystemSettings/get`, `9/9` DNSBL cleanliness, and optional RFC 7505 Null MX lockdown on retired domains.

```bash
node deploy/verify/check-identity.mjs \
  --host mailops@<vps-ip> \
  --mail-host mail.<domain> \
  --project mail-<project> \
  --decommissioned old-brand.example
```

---

## 4. `check-aws.mjs` — Amazon SESv2, Shared Pool/VDM & SNS/SQS Event Verifier

Proves SESv2 account health (`HEALTHY`, `BOUNCE+COMPLAINT` suppression, VDM `OptimizedSharedDelivery=ENABLED`), zero unused paid dedicated IP pools (unless `--allow-dedicated-pools`), configuration set health, `notify.<domain>` verification + `FeedbackForwardingStatus === false` + custom `MAIL FROM`, and SNS->SQS event policy wiring.

```bash
# Sign in first if needed: aws login --profile <profile>
node deploy/verify/check-aws.mjs \
  --profile <aws-profile> \
  --region us-west-2 \
  --config-set <project>-transactional \
  --notify-domain notify.<domain>
```

---

## 5. `check-webmail.mjs` — Unforked Stalwart `v1.3.2`, Bulwark `1.24.0` & Zero Trust Verifier

Proves unforked `stalwartlabs/stalwart:v1.3.2` health (with `STALWART_UPDATE_ROLE_PERMISSIONS` absent), unforked `ghcr.io/bulwarkmail/webmail:1.24.0` health (zero host ports, `extra_hosts` OIDC loopback fix, `JMAP_INTERNAL_SERVER_URL=http://stalwart:8080`, zero telemetry, no `ADMIN_PASSWORD` or `OAUTH_ONLY`), Cloudflare Access `302` lock on `/`, `/admin/`, `/login`, `/api/*`, narrow Access Bypass `200` on `/branding` and `/ui-l10n-*` (when admin portal is active), internal Caddy `:8088` / `:8089` `/api/discover/*` full-scope override, and `x:OAuthClient/get`.

```bash
node deploy/verify/check-webmail.mjs \
  --host mailops@<vps-ip> \
  --mail-host mail.<domain> \
  --project mail-<project>
```
