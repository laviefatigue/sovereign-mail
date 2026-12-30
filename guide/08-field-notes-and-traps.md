# 08 — Field Notes, All 9 Live Traps & Field Research Arc

This chapter is the heart of the field research packet: every quiet failure mode we hit while taking our live production testbed from a blank Hostinger VPS to an **8/8 passing** commercial-grade mail stack, followed by the chronological story of why we walked away from building a custom email application.

---

## 1. All 9 Verified Production Traps (Symptom -> Root Cause -> Fix -> Verifier)

| # | Trap | Symptom | Root Cause | Verified Fix | Caught Automatically By |
|---|---|---|---|---|---|
| **1** | **Closing TCP `:443` starves port-25 STARTTLS renewals** | Port-25 TLS works on day 1, then silently expires ~60 days later. | Blocking `:443` to hide webmail breaks Caddy's Let's Encrypt **TLS-ALPN-01** challenge, starving `sovereign-mail-cert-sync.timer`. | Keep Caddy on `0.0.0.0:443` for TLS-ALPN-01, return **`HTTP 404`** to all public HTTP requests, allow internal OIDC solely from `127.0.0.0/8 172.16.0.0/12`, and serve webmail/admin on unpublished `:8088`/`:8089` behind `cloudflared`. | [`check-vps-security.mjs`](../deploy/verify/check-vps-security.mjs) & [`check-identity.mjs`](../deploy/verify/check-identity.mjs) |
| **2** | **Ubuntu 24.04 `fail2ban` silent zero-match bug** | `fail2ban` runs green, yet brute-force SSH attempts show `0` bans forever. | Stock `sshd` jail watches `_SYSTEMD_UNIT=sshd.service`, but Ubuntu 24.04 runs OpenSSH as **`ssh.service`**. | Set `banaction = nftables`, `backend = systemd`, and `journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd` in `/etc/fail2ban/jail.d/sovereign-mail.conf`. | [`check-vps-security.mjs`](../deploy/verify/check-vps-security.mjs) |
| **3** | **Docker DNAT bypassing host `input` firewall** | Published container ports stay reachable from the internet even with `input policy drop`. | Docker DNAT routes container traffic through `forward`, bypassing `input` completely. | Enforce `nftables` `forward` drop on external NIC outside `{ 25, 443 }` **and** remove unused `465/587/993` mappings from `compose.yaml`. Never run `systemctl restart nftables` (flushes Docker tables); reload only `table inet sovereign_mail`. | [`check-vps-security.mjs`](../deploy/verify/check-vps-security.mjs) |
| **4** | **Unauthorized direct outbound SMTP egress** | One compromised container or script can blast direct SMTP spam and burn the VPS IP on Spamhaus within minutes. | Default host/Docker egress allows outbound TCP `25/465/587/2525` to any IP. | Reject outbound TCP `{ 25, 465, 587, 2525 }` in **both** `output` and `forward` except to dynamically refreshed Amazon SES regional IPs (`@ses_smtp4`/`@ses_smtp6` via 15-min `ses-allow.sh`). | [`check-vps-security.mjs`](../deploy/verify/check-vps-security.mjs) |
| **5** | **Bulwark server-side OIDC loopback trap (`127.0.1.1`)** | Bulwark fails server-side HTTPS OIDC discovery against `https://mail.<domain>`. | Host `/etc/hosts` maps `127.0.1.1 mail.<domain> mail` (needed for clean hostname/sudo), steering container resolution to loopback instead of Caddy `:443`. | Add `extra_hosts: ["mail.<domain>:host-gateway"]` on Bulwark and set `JMAP_INTERNAL_SERVER_URL=http://stalwart:8080`; `host-setup.sh` guards with `--ack-oidc-loopback`. | [`check-webmail.mjs`](../deploy/verify/check-webmail.mjs) |
| **6** | **Stalwart `v1.3.2` uncredentialed login asset fetch behind Cloudflare Access** | Admin login page renders broken/unlocalized with CORS errors in browser console. | Login UI fetches `/ui-l10n-*` and `/branding` with `fetch(..., { credentials: "omit" })`, stripping `CF_Authorization` and triggering a cross-origin `302`. | Add a hidden, path-scoped Cloudflare Access **Bypass** policy on the obscure admin host for `/ui-l10n-*` and `/branding` **only**; keep `/`, `/admin/`, `/login`, and `/api/*` strictly `302`-locked. | [`check-webmail.mjs`](../deploy/verify/check-webmail.mjs) |
| **7** | **Stalwart `v1.3.2` Admin UI infinite `Loading...` hang (plus per-hostname OAuth client)** | Passing Cloudflare Access + Stalwart login leaves `/admin/` stuck forever on `Loading...` (or failing OAuth redirect on random subdomain). | Upstream `/api/discover/*` advertises `stalwart_required_scopes: ["openid"]`, minting a token with only 2 permissions and 0 `primaryAccounts`; random admin host also needs CIMD client registration. | Register `https://<admin-host>/admin/oauth-client.json` via `x:OAuthClient/set` (PKCE + `full` scope) and front Stalwart Admin with internal Caddy `:8089` overriding `/api/discover/*` to advertise `["openid", "offline_access", "urn:stalwart:oauth:scope:full"]` (727 permissions + 19 `primaryAccounts` + refresh token). | [`check-webmail.mjs`](../deploy/verify/check-webmail.mjs) |
| **8** | **Amazon SES dual-DKIM `554`, phantom bounces, VDM partial-put reset & `$180/yr` idle pool** | Relayed mail bounces with `554 Duplicate header 'DKIM-Signature'`; bounces loop to inbox; VDM silently disables Optimized Shared Delivery; AWS bills `$15/mo` for zero sends. | Stalwart dual-signs Ed25519+RSA alongside SES Easy DKIM; `FeedbackForwarding=true` by default; `put-account-vdm-attributes` replaces the whole object; empty Managed Dedicated IP Pool bills continuously. | Run `dkim-via-ses.sh` to turn off Stalwart local signing; set `FeedbackForwarding=false` with SNS->SQS; always pass both VDM blocks together; delete idle dedicated IP pools (`$180/yr` saved). | [`check-aws.mjs`](../deploy/verify/check-aws.mjs) |
| **9** | **Permissive secret modes (`644/711`), `restic` cache warnings, live RocksDB copies & half-retired domains** | Secrets readable by non-root users; noisy backup logs; risk of corrupt RocksDB backup; spoofing surface on retired domains. | Early scripts used world-readable modes; systemd lacked `/var/cache/restic`; copying live RocksDB risks corruption; retired domains kept old records. | Enforce `0700/0600 root:root` + `0750/0640 root:2100`; create `/var/cache/restic`; stop mail containers ~10s under an `EXIT` trap for local+R2 `restic` + `restore-test.sh`; lock retired domains to RFC 7505 (`MX 0 .`, `SPF -all`, `DMARC p=reject`). | [`check-vps-security.mjs`](../deploy/verify/check-vps-security.mjs), [`check-backup.mjs`](../deploy/verify/check-backup.mjs) & [`check-identity.mjs`](../deploy/verify/check-identity.mjs) |

---

## 2. Why We Walked Away From Building a Custom App (The Field Research Arc)

### 1. The Custom App Detour

Our original goal was straightforward: run commercial-grade, multi-domain email and reliable transactional sending across several projects without paying per-seat SaaS fees every time we added a mailbox or domain.

Because we enjoy building systems, we started by designing a custom Rust application and unified control plane around Stalwart — complete with a 14-crate workspace, a custom webmail/admin wrapper, a policy ledger, and automated setup wizards. On paper, wrapping everything in our own daemon looked tidy.

### 2. Putting It Against Production Reality

Before trusting any custom layer with real mail, we stood up the underlying stack on our live production testbed: an entry-level Hostinger Ubuntu 24.04 VPS, Cloudflare DNS + Tunnel + Zero Trust Access, Cloudflare R2 for encrypted backups, and Amazon SES for transactional outbound delivery. Then we audited every port, systemd unit, TLS renewal path, OAuth redirect, backup archive, and AWS billing line against real internet traffic.

### 3. What Actually Broke (and Why Tutorials Miss It)

None of the real failures had anything to do with lacking a custom application UI. What actually failed were **seams between infrastructure components** that look healthy on day one in generic tutorials:

- Tutorials tell you to hide everything behind Cloudflare Tunnel and close port `443` — which quietly kills Let's Encrypt TLS-ALPN-01 renewals and breaks port-25 STARTTLS two months later.
- Tutorials say `apt install fail2ban` — which runs green on Ubuntu 24.04 while matching zero SSH failures because OpenSSH runs under `ssh.service`, not `sshd.service`.
- Tutorials set `nftables input policy drop` — while Docker DNAT routes container traffic straight around `input` via `forward`.
- Nobody documents what actually happens when you put unforked Stalwart `v1.3.2` behind Cloudflare Access on an obscure subdomain: uncredentialed `/ui-l10n-*` and `/branding` fetches fail CORS, CIMD client verification rejects unregistered hostnames, and `/api/discover/*` asks only for `openid`, stranding the Admin UI on `Loading...` with 2 permissions instead of 727.
- On the AWS side, Stalwart's default dual-DKIM signing collides with SES Easy DKIM (`554 Duplicate header 'DKIM-Signature'`), partial `put-account-vdm-attributes` calls silently wipe `OptimizedSharedDelivery`, and an empty Managed Dedicated IP Pool quietly burns `$180/year` while sending nothing.

### 4. Killing the Custom Code & Keeping the Playbook

Once all nine seams were fixed with small, standard configuration rules — a Caddyfile block, an `extra_hosts` line, a systemd `journalmatch` fix, `nftables` egress sets, and loopback JMAP calls — we looked back at our 14-crate Rust codebase and asked a blunt question: **What is this custom code actually buying us?**

Nothing except future maintenance debt:

- **Unforked upstream containers already cover 100% of daily use.** `stalwartlabs/stalwart:v1.3.2` handles unlimited domains and mailboxes for free; `ghcr.io/bulwarkmail/webmail:1.24.0` provides fast JMAP webmail with zero telemetry; both run together with Caddy and `cloudflared` in ~235 MiB of RAM.
- **Every custom runtime daemon is a liability on a mail host.** Custom auth wrappers and UIs have to be rebuilt, patched, and debugged across upstream upgrades. Unforked upstream images upgrade with a single tag bump.
- **Read-only verifiers beat a control-plane daemon.** Five zero-dependency Node.js scripts that SSH in read-only, check DNS/TLS/OAuth/R2/SES, and exit `0` or `1` give far stronger operational guarantees than another web dashboard sitting on the server.

So we froze and retired the custom Rust app prototype, kept **zero** custom runtime code in the active stack, and turned our field notes into [`PLAYBOOK.md`](../PLAYBOOK.md), this 8-chapter guide, and the verifier suite in [`deploy/verify/`](../deploy/verify/README.md).

---

## 3. Primary Sources Worth Bookmarking

- [Stalwart Mail Server Documentation](https://stalw.art/docs/)
- [Bulwark Webmail (GitHub)](https://github.com/bulwarkmail/webmail)
- [Caddy Automatic HTTPS](https://caddyserver.com/docs/automatic-https) & [RFC 8737 — ACME TLS-ALPN-01](https://datatracker.ietf.org/doc/html/rfc8737)
- [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/), & [Cloudflare R2](https://developers.cloudflare.com/r2/)
- [Amazon SES Developer Guide](https://docs.aws.amazon.com/ses/latest/dg/Welcome.html)
- [RFC 7208 (SPF)](https://datatracker.ietf.org/doc/html/rfc7208), [RFC 7489 (DMARC)](https://datatracker.ietf.org/doc/html/rfc7489), & [RFC 7505 (Null MX)](https://datatracker.ietf.org/doc/html/rfc7505)
- [nftables Wiki](https://wiki.nftables.org/) & [restic Documentation](https://restic.readthedocs.io/)
- [Hostinger PTR / Reverse DNS Guide](https://support.hostinger.com/en/articles/4468582-how-to-set-up-a-ptr-record-for-vps)

Return to **[README — Reading & Setup Map](../README.md)**, execute the straight-line build in **[PLAYBOOK.md](../PLAYBOOK.md)**, or inspect the measured benchmarks in **[ops/production-field-report.md](../ops/production-field-report.md)**.
