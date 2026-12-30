# 01 — Architecture & Real-World Costs

Before touching a single firewall rule or DNS record, it helps to be clear about **why** this stack is shaped the way it is. Most self-hosted email tutorials fail in one of two ways: either they bolt together five legacy daemons (Postfix + Dovecot + Rspamd + Roundcube + certbot) that drift apart on the first OS upgrade, or they expose webmail and admin ports directly to the public internet and hope passwords hold.

We wanted something boring, durable, cheap, and verifiable by script. Here is the exact architecture that survived real daily use on our live production testbed (if you want the straight-line Phase 0–6 execution order first, start at **[PLAYBOOK.md](../PLAYBOOK.md)**).

---

## 1. Why Unforked Stalwart `v1.3.2` + Bulwark `1.24.0` Won

We evaluated three paths: paying per-seat hosted email (Google Workspace / Fastmail), building our own custom web UI + control plane around a mail server, and running **100% unforked upstream open-source containers**.

Upstream won decisively:

1. **Stalwart Community (`stalwartlabs/stalwart:v1.3.2`) gives you multi-domain and unlimited mailboxes for free.** It replaces Postfix, Dovecot, OpenDKIM, and Rspamd with a single Rust binary backed by embedded RocksDB, speaking modern JMAP natively alongside SMTP and built-in OAuth 2.0 / OIDC. Running the official pinned container means security patches are a one-line image bump — never a merge conflict.
2. **Bulwark (`ghcr.io/bulwarkmail/webmail:1.24.0`) is a clean, JMAP-native webmail UI.** It talks directly to Stalwart over internal Docker networking (`http://stalwart:8080`), ships with telemetry switches we can turn off (`NO_THIRD_PARTY_TRAFFIC=true`, `BULWARK_TELEMETRY=false`), and uses ~86 MiB of RAM.
3. **Stalwart's built-in Admin UI handles domain, mailbox, and TLS configuration cleanly** once placed behind Cloudflare Access and our small internal Caddy `:8089` scope shim (covered in [Chapter 04](04-cloudflare-dns-tunnel-access.md)).
4. **Zero custom application maintenance.** Every hour you don't spend maintaining custom mail glue code is an hour you keep for your actual work. *(We tested building a custom Rust app first — [Chapter 08](08-field-notes-and-traps.md) explains why we parked it.)*

---

## 2. The Split-Role Topology: Inbound `mail.` vs. Outbound `notify.`

Trying to make a single $8/month VPS IP earn pristine bulk/transactional sending reputation with Gmail, Outlook, and Yahoo is the classic self-hosted email trap. A brand-new VPS IP starts cold (or worse, inherits a noisy neighbor's history), and a single compromised script on the host can burn that IP's reputation overnight.

Our fix is **strict separation by subdomain and role**:

| Plane | Domain Pattern | Handled By | Why Split? |
|---|---|---|---|
| **Inbound MX & Mailbox Storage** | `mail.example.com` (TCP `:25`) | Stalwart `v1.3.2` on VPS | Receiving mail on port 25 does **not** depend on outbound IP warm-up; you only need valid FCrDNS (`A == PTR`) and working STARTTLS. |
| **Outbound Transactional & Relayed Mail** | `notify.example.com` + `bounce.notify.example.com` | Amazon SES | AWS manages IP reputation, Easy DKIM signing, suppression lists, and feedback loops for pennies per thousand emails. |
| **Webmail UI** | Obscure random subdomain (e.g., `<12-char-random>.example.com`) | Cloudflare Access -> `cloudflared` -> internal Caddy `:8088` -> Bulwark `1.24.0` | Zero public webmail ports on the VPS; Cloudflare Zero Trust challenges unauthenticated traffic before a packet ever touches your host. |
| **Mail Server Admin UI** | Separate obscure random subdomain | Cloudflare Access -> `cloudflared` -> internal Caddy `:8089` -> Stalwart `:8080` | Separate, tighter 24h Access session; never reachable on the raw VPS IP. |
| **TLS-ALPN-01 Certificate Owner** | `mail.example.com` (TCP `:443`) | Caddy `2.10-alpine` | Keeps Let's Encrypt **TLS-ALPN-01** renewals working for port-25 STARTTLS while returning `HTTP 404` to every public HTTP request. |

> **What about apex mail (e.g., `you@example.com`)?**
> You can either point apex `MX example.com -> 10 mail.example.com` directly at Stalwart, or keep apex mail on an existing provider while running dedicated subdomains on Stalwart. Splitting `mail.` and `notify.` keeps both choices clean and non-destructive.

---

## 3. Component & Memory Budget (Measured Live)

Everything in this stack fits effortlessly on a modest VPS. Here are actual measurements from our Hostinger KVM 2 production host (`2 vCPU`, `7.8 GiB RAM`, `96 GB SSD`):

| Container / Layer | Pinned Image | Live RAM | Recommended `mem_limit` | Published Host Ports |
|---|---|---:|---:|---|
| **Mail Engine & MX** | `stalwartlabs/stalwart:v1.3.2` | ~81 MiB | `1024m` | `0.0.0.0:25`, `127.0.0.1:8080` |
| **Webmail UI** | `ghcr.io/bulwarkmail/webmail:1.24.0` | ~86 MiB | `512m` | *none* (internal `frontdoor`) |
| **TLS + Internal Proxy** | `caddy:2.10-alpine` | ~53 MiB | `256m` | `0.0.0.0:443` (public HTTP -> `404`) |
| **Zero Trust Tunnel** | `cloudflare/cloudflared:2025.4.0` | ~16 MiB | `128m` | *none* (outbound-only) |
| **Entire OS + Mail Stack** | Ubuntu 24.04 LTS + Docker | **~699 MiB** | — | **Only `:22`, `:25`, `:443`** |

That leaves **~6.0 GiB of free RAM** (keeping `>= 1 GiB` OS/page-cache reserve) and **~75+ GB of free SSD** (keeping `>= 15%` reserve) on an entry-level VPS.

---

## 4. Realistic Monthly & Annual Costs

You do not need paid security add-ons, paid backup SaaS, or dedicated IPs to run commercial-grade email for a solo business or small team:

| Line Item | Cost | Details |
|---|---:|---|
| **Hostinger VPS (Ubuntu 24.04, 2 vCPU / 8 GB RAM)** | ~$6–$10 / mo | Multi-year promos drop this lower; renews higher—budget realistically. |
| **Cloudflare DNS** | $0 / mo | Authoritative DNS for all domains. |
| **Cloudflare Tunnel + Cloudflare Access** | $0 / mo | Free tier supports up to 50 Zero Trust users, unlimited tunnels, and Access policies. |
| **Cloudflare R2 (Off-Site Encrypted Backups)** | $0 / mo | Free tier covers 10 GB storage + 1M Class A / 10M Class B ops + $0 egress. Our encrypted `restic` repo sits at ~33 MB. |
| **Amazon SES (Shared Pool + VDM)** | ~$0.10 / 1,000 emails | Pay only for what you send. Use the **shared IP pool** with VDM `OptimizedSharedDelivery=ENABLED`. |
| **Firewall, IDS & Backups (`nftables`, `fail2ban`, `restic`)** | $0 / mo | Built into Ubuntu 24.04; zero vendor lock-in. |

### The `$180/year` Cost Trap We Caught
During our AWS SES audit on our live production testbed, we discovered an empty **Managed Dedicated IP Pool** sitting in the AWS account billing **`$15/month` (`$180/year`)** for zero emails sent. Unless you are sending tens of thousands of consistent daily emails and actively warming dedicated IPs, **never** provision a dedicated IP pool. Stay on the shared pool with VDM Optimized Shared Delivery enabled (see [Chapter 05](05-amazon-ses-and-hygiene.md)).

---

## 5. The Ship-Built-Artifacts-Only Discipline

If you decide to co-locate small side projects or static/API services on that remaining 6 GiB of VPS headroom, follow one ironclad operational rule:

> **Your mail VPS is a runtime host, never a build machine.**

Never run `cargo build`, `npm install`, `pnpm build`, or `docker build` on the VPS:
- Compiling eats RAM spikes that trigger the Linux OOM killer—often targeting your database or mail server first.
- Leaving compilers, package caches, and git checkouts on a production mail host expands your disk usage and attack surface.
- Every service you run on the VPS should be a **pinned, immutable pre-built image** (never `:latest`) with an explicit `mem_limit` in `compose.yaml` and **zero new public host ports** (route new web apps through the same outbound `cloudflared` tunnel on the `frontdoor` Docker network).

| Workload Tier | Max Image Size | Required `mem_limit` | Where It Belongs |
|---|---:|---:|---|
| Static sites / edge forms | `< 20 MB` | N/A | **Cloudflare Workers / Pages** (keep off the VPS) |
| Lightweight internal API | `< 150 MB` | `128m–256m` | VPS via `frontdoor` + `cloudflared` |
| Webmail (Bulwark) | `< 550 MB` | `512m` | VPS via `frontdoor` + Caddy `:8088` |
| Mail Store (Stalwart) | `< 650 MB` | `1024m` | VPS (`0.0.0.0:25` + `127.0.0.1:8080`) |

---

## Next Step

With the topology and budgets locked down, head to **[02 — Hostinger VPS Provisioning & Hardening](02-hostinger-vps-hardening.md)** to lock down Ubuntu 24.04 before installing a single container.
