# Sovereign Mail — Commercial-Grade Self-Hosted Email: Field Research Packet & End-to-End Playbook

> **A public-safe field research packet and linear Phase 0–6 runbook for standing up commercial-grade, multi-domain email on a single cheap VPS** — using 100% unforked open-source software, real production measurements, all 9 traps we hit along the way, and 5 automated read-only verifiers.

- **Just take me step-by-step from zero to a working setup:** Start at **[PLAYBOOK.md](PLAYBOOK.md)** (Phase 0 -> Phase 6, ~90–120 minutes first time, < 30 minutes wipe-and-rebuild).
- **Show me the architectural why & every trap in detail:** Read the **[8-Chapter Field Research Journal](guide/01-architecture-and-costs.md)** in `guide/` and the measured benchmarks in **[ops/production-field-report.md](ops/production-field-report.md)**.

---

## Why This Exists

Self-hosted email has a scary reputation for good reason: one bad firewall rule, one missing reverse DNS record, or one accidental open relay and your domain lands on a blocklist before lunch. At the same time, paying per-seat SaaS fees across side projects, brands, and transactional streams adds up fast.

We set out to answer a simple question: **Can a solo operator or small team run genuinely commercial-grade, multi-domain email on a single entry-level VPS using 100% unforked, off-the-shelf open-source software — with Zero Trust protection, clean deliverability, encrypted off-site backups, and `$0/month` in security overlay fees?**

Yes. Every pattern, config template, trap, and automated check in this packet was built, broken, fixed, and verified on our live production testbed, passing **8/8 automated security gates** and **5/5 read-only verifiers**.

---

## How This Came Together

This repository did not start out as a research packet.

We originally wanted multi-domain business email and clean transactional sending without paying per-mailbox SaaS pricing forever. Like a lot of engineers, our first instinct was to build software: we started writing a custom Rust email application and control plane around Stalwart, complete with a multi-crate workspace, custom UI glue, and onboarding automation.

Then we put the actual mail infrastructure against live production reality on a Hostinger Ubuntu 24.04 VPS, Cloudflare DNS + Zero Trust, and Amazon SES. None of the things that actually broke had anything to do with needing a custom app. Instead, we ran into **nine quiet infrastructure failure modes** that standard tutorials rarely warn you about:

- Closing TCP `:443` to hide webmail silently breaks Let's Encrypt TLS-ALPN-01 renewals, starving port-25 STARTTLS ~60 days later.
- Stock `fail2ban` on Ubuntu 24.04 runs green while banning zero SSH attackers because the systemd unit was renamed from `sshd.service` to `ssh.service`.
- Docker DNAT bypasses host `input` drop rules through the `forward` chain unless explicitly guarded.
- Putting unforked Stalwart `v1.3.2` behind Cloudflare Access hits three separate OAuth/CORS snags in a row — including an upstream `/api/discover/*` scope quirk that leaves the Admin UI spinning on `Loading...` with only 2 permissions instead of all 727.
- Dual-DKIM header collisions with Amazon SES (`554 Duplicate header 'DKIM-Signature'`), partial VDM API updates silently turning off Optimized Shared Delivery, and an empty SES Managed Dedicated IP Pool quietly billing `$15/month` (`$180/year`) for zero emails sent.

Fixing and verifying those nine traps made the conclusion obvious: **we did not need or want custom application code in the middle of our mail server.** Unforked `stalwart:v1.3.2` and `bulwarkmail/webmail:1.24.0` already did the job cleanly in ~235 MiB of combined RAM. Every line of custom runtime glue we deleted was one less thing to patch or debug at 2 a.m.

So we retired the custom Rust prototype, kept only the unforked upstream containers, parameterized the host hardening and Docker templates under [`deploy/`](deploy/README.md), wrote five zero-dependency read-only verifiers to prove every gate automatically, and wrote down the entire setup honestly in [`PLAYBOOK.md`](PLAYBOOK.md) and `guide/`.

---

## The Reference Stack (100% Upstream, Unforked)

Nothing here requires maintaining a custom application or patching a mail server:

| Role | Pinned Upstream Software / Provider | Why We Chose It |
|---|---|---|
| **Mail Engine & Admin UI** | [`stalwartlabs/stalwart:v1.3.2`](https://stalw.art/docs/) | Single Rust binary, JMAP-native, RocksDB storage, **multi-domain & unlimited mailboxes free in Community**. |
| **Webmail UI** | [`ghcr.io/bulwarkmail/webmail:1.24.0`](https://github.com/bulwarkmail/webmail) | Clean, fast JMAP webmail; zero telemetry; runs unpublished behind Cloudflare Access. |
| **TLS & Internal Proxy** | [`caddy:2.10-alpine`](https://caddyserver.com/docs/) | Owns `:443` for Let's Encrypt **TLS-ALPN-01** cert renewals (synced to Stalwart `:25` STARTTLS) while returning `HTTP 404` to the public internet. |
| **Zero Trust Edge** | `cloudflare/cloudflared:2025.4.0` + Cloudflare DNS & Access | Outbound-only tunnel with **zero** public webmail/admin host ports, gated by Cloudflare Access (`Owner` group, One-Time PIN / SSO). |
| **VPS Host** | Hostinger Ubuntu 24.04 LTS | Authoritative `PTR`/FCrDNS in hPanel, out-of-band browser KVM break-glass console, `nftables`, `fail2ban`, `restic`. |
| **Transactional Outbound** | Amazon SES (`notify.example.com`) | Clean IP reputation, Easy DKIM, custom `MAIL FROM`, explicit `SES_CONFIG_SET`, SNS -> SQS bounce/complaint handling. |
| **Encrypted Off-Site Backups** | `restic` + Cloudflare R2 | Consistent encrypted nightly snapshots locally + off-site in R2 (`$0/month` up to 10 GB). |

---

## Architecture at a Glance

```text
                          PUBLIC INTERNET
                                 |
        +------------------------+------------------------+
        |                        |                        |
   TCP :25                  TCP :443              HTTPS (Cloudflare Edge)
(Inbound SMTP MX)       (ACME TLS-ALPN-01)       (Obscure Random Subdomains)
        |                        |                        |
        v                        v                        v
+----------------------------------------+    +------------------------+
|        HOSTINGER VPS (Ubuntu 24.04)    |    |   CLOUDFLARE ACCESS    |
|  nftables default-drop (in: 22,25,443) |    | Owner Group (OTP/SSO)  |
|  fail2ban (ssh.service + nftables)     |    | Unauth -> HTTP 302     |
|                                        |    +-----------+------------+
|  +------------------+  +------------+  |                |
|  | Stalwart v1.3.2  |  | Caddy 2.10 |  |      Outbound-only Tunnel
|  | 0.0.0.0:25 (MX)  |  | :443 -> 404|  |        (zero host ports)
|  | 127.0.0.1:8080   |  | (public)   |  |                |
|  +--------+---------+  +-----+------+  |                v
|           ^                  |         |    +------------------------+
|    cert-sync.timer    +------+------+  |    |      cloudflared       |
|   (STARTTLS certs)    |             |  |<---+  (internal 'frontdoor' |
|                       v             v  |    |    Docker network)     |
|               Internal :8088   Internal :8089                        |
|               (unpublished)    (unpublished)                         |
|                     |                |                               |
|                     v                v                               |
|              Bulwark 1.24.0   Stalwart Admin                         |
|              (Webmail UI)     (/api/discover/*                       |
|                                scope fix)                            |
|                                                                      |
|  Outbound SMTP (:25/:465/:587/:2525) REJECTED in output & forward    |
|  EXCEPT dynamically refreshed @ses_smtp4 / @ses_smtp6                |
+----------------------------------+-----------------------------------+
                                   |
                   +---------------+---------------+
                   |                               |
                   v                               v
      +-------------------------+     +-------------------------+
      |   AMAZON SES (Relay)    |     |  CLOUDFLARE R2 + LOCAL  |
      | notify.example.com      |     |  Nightly restic backup  |
      | Easy DKIM + MAIL FROM   |     |  (14d / 8w / 6m prune)  |
      | SNS -> SQS feedback     |     |  Encrypted at rest      |
      +-------------------------+     +-------------------------+
```

---

## Real-World Cost Summary

Measured on our live production testbed (2 vCPU, 7.8 GiB RAM, 96 GB SSD; mail + frontdoor containers use ~235 MiB RAM combined):

| Component | Monthly Cost | Annual Cost | Notes |
|---|---:|---:|---|
| **Hostinger VPS (Ubuntu 24.04)** | ~$6–$10 | ~$72–$120 | Depends on billing cycle; plenty of headroom (`~6 GiB` RAM free after mail stack). |
| **Cloudflare DNS, Tunnel & Access** | **$0** | **$0** | Free tier covers up to 50 Zero Trust seats, tunnels, and Access policies. |
| **Cloudflare R2 Off-Site Backups** | **$0** | **$0** | Free tier includes 10 GB storage + zero egress fees (our encrypted repo is ~33 MB). |
| **Ubuntu `nftables` + `fail2ban` + `restic`** | **$0** | **$0** | Native Linux security stack; zero third-party security SaaS fees. |
| **Amazon SES (Shared Pool + VDM)** | **~$0.10–$1** | **~$1–$12** | `$0.10` per 1,000 emails. **Watch out for the `$180/yr` trap:** we caught an empty Managed Dedicated IP Pool billing `$15/mo` for zero sends and deleted it. |
| **Total (excluding domain registrar)** | **~$6–$11/mo** | **~$73–$132/yr** | Unlimited domains and mailboxes; no per-seat tax. |

---

## Reading & Setup Map

- **Want the straight-line, zero-guesswork build order?** Follow **[PLAYBOOK.md](PLAYBOOK.md)** from Phase 0 to Phase 6.
- **Want the architectural reasoning, security deep dives, and trap breakdowns?** Read the 8-chapter field research journal in order or jump straight to a topic:

1. **[01 — Architecture & Real-World Costs](guide/01-architecture-and-costs.md)** — Why unforked Stalwart + Bulwark beat every alternative, split inbound/outbound topology, real cost math, and our *Ship-Built-Artifacts-Only* VPS rule.
2. **[02 — Hostinger VPS Provisioning & Hardening](guide/02-hostinger-vps-hardening.md)** — Ubuntu 24.04 setup, hPanel `PTR`/FCrDNS, KVM break-glass, Ed25519 SSH, the Ubuntu 24.04 `fail2ban` silent-miss fix, Docker NAT vs. `nftables`, and the SES-only outbound SMTP egress lock.
3. **[03 — Deploying the Stalwart + Bulwark + Caddy Stack](guide/03-stalwart-and-bulwark-stack.md)** — Unforked `stalwart:v1.3.2` + `bulwark:1.24.0`, the `extra_hosts` OIDC loopback fix, keeping `:443` alive for TLS-ALPN-01 while returning public `404`, unpublished `:8088`/`:8089`, and least-privilege secret permissions.
4. **[04 — Cloudflare DNS, Tunnel & Zero Trust Access](guide/04-cloudflare-dns-tunnel-access.md)** — DNS records, outbound `cloudflared`, obscure random subdomains, Access groups, **all 3 verified Stalwart `v1.3.2` + Cloudflare Access OAuth traps**, and Zero Trust hygiene.
5. **[05 — Amazon SES, Deliverability & Cost Hygiene](guide/05-amazon-ses-and-hygiene.md)** — Splitting `mail.` vs. `notify.`, Easy DKIM + custom `MAIL FROM`, explicit `SES_CONFIG_SET`, `FeedbackForwarding=false`, VDM partial-put trap, the `$180/yr` dedicated IP pool audit, and RFC 7505 domain decommissioning.
6. **[06 — Encrypted Backups, Restore Drills & VPS Rebuild](guide/06-backups-and-rebuild.md)** — Consistent ~10s `EXIT`-trapped snapshots, `restic` local + Cloudflare R2, automated `restore-test.sh`, and the full wipe-and-rebuild drill.
7. **[07 — The 8-Gate Production Security Checklist](guide/07-8-gate-security-checklist.md)** — Printable checkbox checklist across all 8 gates plus exact commands for all 5 automated read-only verifiers.
8. **[08 — Field Notes, All 9 Live Traps & Field Research Arc](guide/08-field-notes-and-traps.md)** — Complete symptom -> root cause -> fix -> verifier matrix for every trap we hit, plus the full chronological arc of why we retired our custom Rust control-plane experiment.

---

## Companion Reference & Automation

- **[PLAYBOOK.md](PLAYBOOK.md)** — Linear, copy-paste Phase 0 -> Phase 6 runbook verified against every template and script below.
- **[`deploy/`](deploy/README.md)** — Parameterized host hardening scripts (`deploy/vps/`), Docker Compose + Caddy templates (`deploy/templates/`), Hostinger/Cloudflare inspection helpers (`deploy/hostinger/`), and the **5 zero-dependency read-only verifiers** in [`deploy/verify/`](deploy/verify/README.md):
  - [`check-vps-security.mjs`](deploy/verify/check-vps-security.mjs) — All 8 VPS security gates
  - [`check-identity.mjs`](deploy/verify/check-identity.mjs) — Forward/reverse DNS (FCrDNS), SMTP `:25` STARTTLS, DNSBLs, RFC 7505
  - [`check-webmail.mjs`](deploy/verify/check-webmail.mjs) — Unforked Stalwart `v1.3.2`, Bulwark, Zero Trust `302` lock, `:8088`/`:8089`, OAuth clients
  - [`check-backup.mjs`](deploy/verify/check-backup.mjs) — Local + R2 `restic` freshness, zero cache warnings, non-destructive restore drill
  - [`check-aws.mjs`](deploy/verify/check-aws.mjs) — SESv2 health, VDM, `FeedbackForwarding=false`, SNS->SQS, zero idle dedicated IP pools
- **[`ops/production-field-report.md`](ops/production-field-report.md)** — Anonymized live production field report (measured host capacity, container RAM footprints, and verified 8-gate posture).
