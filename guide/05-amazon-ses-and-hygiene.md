# 05 — Amazon SES, Deliverability & Cost Hygiene

Inbound email on a clean VPS is straightforward; **outbound deliverability** is where self-hosted servers get burned. Routing transactional and relayed outbound mail through **Amazon SES** gives you commercial-grade deliverability for pennies per thousand messages—provided you avoid five common AWS configuration traps we caught and fixed on our live production testbed.

---

## 1. Subdomain Split: `mail.` Inbound vs. `notify.` Outbound

Never mix human mailbox traffic and automated transactional traffic on the same sending domain. Splitting them isolates sender reputation and lets you tighten DMARC cleanly without risking your apex domain:

| Subdomain | Role | MX | SPF | DKIM | DMARC |
|---|---|---|---|---|---|
| `mail.example.com` | Inbound VPS mailboxes (Stalwart `:25`) | `10 mail.example.com` | `v=spf1 -all` *(or SES include if relaying)* | Stalwart **or** SES Easy DKIM *(never both!)* | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:postmaster@mail.example.com` |
| `notify.example.com` | Outbound transactional SES | Optional | `v=spf1 -all` *(envelope uses `bounce.notify.`)* | **SES Easy DKIM** (3 CNAME records) | Progress `p=none` -> `p=quarantine` -> `p=reject` |
| `bounce.notify.example.com` | Custom SES `MAIL FROM` | `10 feedback-smtp.<region>.amazonses.com` | `v=spf1 include:amazonses.com -all` | Inherits `notify.example.com` | Covered by parent `sp=` |

### Trap: Dual-DKIM `554 Duplicate header 'DKIM-Signature'`
By default, Stalwart signs outbound messages with **two** DKIM headers (Ed25519 + RSA). When Stalwart relays outbound mail through Amazon SES Easy DKIM, SES sees duplicate `DKIM-Signature` headers and rejects the message with **`554 Duplicate header 'DKIM-Signature'`**.

- **Exact fix:** Disable Stalwart's local DKIM signing for SES-relayed domains and let Amazon SES Easy DKIM sign cleanly. Run [`deploy/templates/mail-stack/dkim-via-ses.sh`](../deploy/templates/mail-stack/dkim-via-ses.sh), which updates `x:MtaStageData/set` via loopback JMAP (`dkimSignDomain.else = "false"`).

---

## 2. Explicit Per-App `SES_CONFIG_SET` Pinning

Do not send from an unnamed default configuration set, and do not rely solely on a domain identity's default configuration set:

1. **Why default domain config sets bite you:** When multiple apps or workers share a sending domain—or when someone edits the domain identity later—relying on implicit defaults makes it impossible to isolate reputation metrics, pause a single misbehaving app, or prove which workload triggered a bounce spike.
2. **The Clean Pattern:**
   - Create one dedicated configuration set per workload (e.g., `example-transactional`) with **Reputation Metrics enabled** and **Shared IP Pool** (`SendingPoolName` unset).
   - Attach it as the identity's default configuration set **and** pass it explicitly as `SES_CONFIG_SET` on every `SendEmail` API call (or `X-SES-CONFIGURATION-SET` SMTP header).
   - **Never enable `OPEN` or `CLICK` tracking** and never attach a click-tracking domain—link rewriting hurts deliverability and recipient privacy.
3. **Run the Kill-Switch Drill before Go-Live:**
   ```bash
   # Pause sending on the config set and verify SES returns SendingPausedException
   aws sesv2 put-configuration-set-sending-options \
     --configuration-set-name example-transactional --no-sending-enabled

   # Resume sending once confirmed
   aws sesv2 put-configuration-set-sending-options \
     --configuration-set-name example-transactional --sending-enabled
   ```

---

## 3. `FeedbackForwarding=false` & SNS -> SQS Bounce/Complaint Hygiene

By default, Amazon SES forwards bounce and complaint notices straight back to the sender's inbox (`FeedbackForwardingStatus=true`). On a transactional subdomain or automated pipeline, that creates **phantom bounce loops** and buries critical deliverability signals in email noise.

1. **Turn off email feedback forwarding in BOTH SESv2 and SESv1:**
   ```bash
   aws sesv2 put-email-identity-feedback-attributes \
     --email-identity notify.example.com --no-email-forwarding-enabled
   ```
   *(Also verify SESv1 `get-identity-notification-attributes` reports `ForwardingEnabled: false`.)*
2. **Route Bounce, Complaint, and Delivery events programmatically:**
   - Attach an SNS destination on the configuration set targeting a dedicated SNS topic (`example-ses-events`) subscribed to an encrypted **14-day SQS queue**.
   - Scope the SNS topic policy so `ses.amazonaws.com` can `sns:Publish` only when `AWS:SourceAccount` and `AWS:SourceArn` match your exact configuration set and identity ARNs.
3. **Enable Account-Level Suppression List** for both `BOUNCE` and `COMPLAINT` so SES automatically blocks repeat sends to hard-bounced or complaining recipients.
4. **Wire 5 CloudWatch Alarms** to a **confirmed** operator SNS alert email (if you don't click the AWS confirmation link, alarms fire silently into the void):
   - **Bounce rate:** Warn at **`2%`**, Critical at **`4%`** (pause config set immediately)
   - **Complaint rate:** Warn at **`0.05%`**, Critical at **`0.08%`** (pause config set immediately)
   - **Hourly send volume:** Tight ceiling tailored to your app (e.g., `> 20/hour` for a small contact form)

---

## 4. VDM Posture (Watch the Partial-Put Trap!)

Amazon SES **Virtual Deliverability Manager (VDM)** gives you **Optimized Shared Delivery** on the shared IP pool without paying for dedicated IPs. Set:

- `VdmEnabled = ENABLED`
- `DashboardAttributes.EngagementMetrics = DISABLED` *(no open/click tracking)*
- `GuardianAttributes.OptimizedSharedDelivery = ENABLED`

> **Verified Live Trap — Full-Object Replacement:**
> `aws sesv2 put-account-vdm-attributes` **replaces the entire VDM attributes object**. If you run a command to disable `EngagementMetrics` without also specifying `GuardianAttributes={OptimizedSharedDelivery=ENABLED}`, AWS silently turns **off** Optimized Shared Delivery. Always pass both blocks together and verify with `aws sesv2 get-account`:

```bash
aws sesv2 put-account-vdm-attributes \
  --vdm-attributes 'VdmEnabled=ENABLED,DashboardAttributes={EngagementMetrics=DISABLED},GuardianAttributes={OptimizedSharedDelivery=ENABLED}'
```

---

## 5. Dedicated IP Pool & IAM Hygiene (The `$180/year` Savings Audit)

Before finishing AWS setup (and once a quarter thereafter), run three fast hygiene checks:

1. **Delete unused Dedicated IP Pools:**
   ```bash
   aws sesv2 list-dedicated-ip-pools
   ```
   This should return **`[]`** unless you intentionally send high, steady daily volume and actively warm dedicated IPs. On our live production testbed, deleting a single idle Managed Dedicated IP Pool immediately saved **`$15/month ($180/year)`**.
2. **Check for orphan SES tenants & stale identities:**
   Verify `aws sesv2 list-tenants` returns `[]` unless needed, and delete any unverified, failed, or retired domain identities.
3. **Tighten IAM sender credentials:**
   Each sending app should have its own least-privilege IAM user scoped strictly to `ses:SendEmail` / `ses:SendRawEmail` on its specific identity + configuration-set ARN, with **exactly 1 active access key** (delete unused/legacy keys and users).

---

## 6. Decommissioning Retired Domains (RFC 7505 Exact 3-Record Lockdown)

Leaving an old or unused domain sitting around with leftover `MX`, `A`, or DKIM records invites spammers to spoof it and degrades your brand reputation.

Whenever you retire a domain, delete its SES identity, DKIM CNAMEs, `A`/`AAAA` records, and old `MX` records, and lock its DNS down to **exactly three records** per [RFC 7505](https://datatracker.ietf.org/doc/html/rfc7505):

| Type | Name | Value | What It Tells the Internet |
|---|---|---|---|
| `MX` | `@` | `0 .` | **RFC 7505 Null MX:** This domain explicitly does not accept email. |
| `TXT` | `@` | `v=spf1 -all` | No server anywhere is authorized to send mail for this domain. |
| `TXT` | `_dmarc` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` | Reject every forged message for apex and all subdomains. |

Our identity verifier [`deploy/verify/check-identity.mjs`](../deploy/verify/check-identity.mjs) checks retired domains automatically via `--decommissioned old-brand.example`.

---

## Chapter 05 Checklist

- [ ] `mail.example.com` (inbound Stalwart) and `notify.example.com` (outbound SES) cleanly split.
- [ ] Easy DKIM (3 CNAMEs), custom `MAIL FROM` (`bounce.notify.example.com`), SPF `-all`, and DMARC configured; Stalwart local DKIM signing disabled on SES-relayed domains (`dkim-via-ses.sh`).
- [ ] Explicit per-app `SES_CONFIG_SET` pinned and kill-switch pause/resume drill verified.
- [ ] `FeedbackForwardingStatus=false` (SESv2) and `ForwardingEnabled=false` (SESv1); Bounce/Complaint/Delivery routed to SNS -> 14-day encrypted SQS.
- [ ] VDM confirmed `ENABLED` with `EngagementMetrics=DISABLED` and `OptimizedSharedDelivery=ENABLED`; account suppression enabled for `BOUNCE + COMPLAINT`.
- [ ] `list-dedicated-ip-pools` returns `[]`; IAM senders hold exactly 1 active key; all 5 CloudWatch alarms point to a confirmed SNS subscription.
- [ ] Retired domains locked to the exact 3-record RFC 7505 footprint.
- [ ] [`deploy/verify/check-aws.mjs`](../deploy/verify/check-aws.mjs) exits `0`.

Next: **[06 — Encrypted Backups, Restore Drills & VPS Rebuild](06-backups-and-rebuild.md)**.
