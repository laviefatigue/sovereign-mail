# 04 — Cloudflare DNS, Tunnel & Zero Trust Access

Cloudflare sits in front of two completely different things in this stack: **public email DNS** (which stays DNS-only / grey-clouded for SMTP) and **private web portals** (Bulwark webmail and Stalwart Admin, hidden behind outbound-only Cloudflare Tunnel + Cloudflare Access at `$0/month`).

This chapter also documents **all three Stalwart `v1.3.2` + Cloudflare Access OAuth traps** we hit in live production and their exact, verified fixes.

---

## 1. DNS Layout (`mail.` Inbound vs. `notify.` Outbound)

Never proxy SMTP traffic through Cloudflare's orange cloud—Cloudflare's standard proxy only handles HTTP/HTTPS. Keep `A mail.example.com` **DNS-only (grey cloud)**, while tunnel CNAMEs are **proxied (orange cloud)**:

| Type | Name | Target / Value | Proxy | Purpose |
|---|---|---|---|---|
| `A` | `mail.example.com` | `<VPS_IP>` | **DNS only** | Inbound MX host + ACME TLS-ALPN-01 (must match Hostinger `PTR` 1:1) |
| `MX` | `mail.example.com` | `10 mail.example.com` | DNS only | Routes `*@mail.example.com` to Stalwart `:25` |
| `MX` | `@` *(optional)* | `10 mail.example.com` | DNS only | Set only if Stalwart also handles apex mailboxes (`you@example.com`) |
| `TXT` | `mail.example.com` | `v=spf1 -all` *(or include SES if relaying)* | DNS only | Strict SPF policy |
| `TXT` | `_dmarc.mail.example.com` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:postmaster@mail.example.com` | DNS only | Strict DMARC alignment |
| `CNAME` | `3x <token>._domainkey.notify.example.com` | `<token>.dkim.amazonses.com` | DNS only | Amazon SES Easy DKIM (see [Chapter 05](05-amazon-ses-and-hygiene.md)) |
| `MX` | `bounce.notify.example.com` | `10 feedback-smtp.<region>.amazonses.com` | DNS only | Custom SES `MAIL FROM` bounce handling |
| `TXT` | `bounce.notify.example.com` | `v=spf1 include:amazonses.com -all` | DNS only | Authorizes SES envelope sender |
| `TXT` | `_dmarc.notify.example.com` | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` | DNS only | Start `p=none` -> `p=quarantine` -> `p=reject` after verifying clean reports |
| `CNAME` | `<random-webmail-label>.example.com` | `<tunnel-id>.cfargotunnel.com` | **Proxied** | Private Bulwark webmail portal |
| `CNAME` | `<random-admin-label>.example.com` | `<tunnel-id>.cfargotunnel.com` | **Proxied** | Private Stalwart Admin portal |

You can inspect your Cloudflare zones read-only using [`deploy/hostinger/cf-zones.mjs`](../deploy/hostinger/cf-zones.mjs).

---

## 2. Outbound-Only `cloudflared` & Obscure Portal Subdomains

In Cloudflare Zero Trust (**Networks -> Tunnels**), create one remotely managed tunnel (e.g., `example-vps`), copy its token into `/opt/projects/host-frontdoor/.env` (`root:root`, `chmod 0600`), and map **two obscure random subdomains** (never predictable names like `inbox.`, `webmail.`, or `mail-admin.`) to Caddy's internal unpublished listeners over the Docker `frontdoor` network:

| Public Hostname (Obscure Random Label) | Tunnel Service Target |
|---|---|
| `https://<12-char-random-a>.example.com` | `http://caddy:8088` *(or `http://host-frontdoor-caddy-1:8088`, Bulwark Webmail)* |
| `https://<12-char-random-b>.example.com` | `http://caddy:8089` *(or `http://host-frontdoor-caddy-1:8089`, Stalwart Admin)* |

### Portal URL Hygiene
- **Never commit literal private portal hostnames to git.** Store them exclusively in your password manager (e.g., Bitwarden) and surface them as clickable tiles inside the **Cloudflare App Launcher** (`https://<your-team>.cloudflareaccess.com`).
- **Be honest about what obscurity buys you:** Random subdomains stop generic dictionary scanners and credential-stuffing bots, **not** determined adversaries (TLS certificates appear in public Certificate Transparency logs). **Cloudflare Access is the cryptographic gate**—unauthenticated visitors receive `HTTP 302` at Cloudflare's edge before a single packet reaches your VPS.

---

## 3. Cloudflare Access Zero Trust Policy Design

Create one reusable Access Group and two `self_hosted` Access applications:

1. **Reusable Access Group (`Owner`):** Include your exact owner email address(es). Attach **One-Time PIN** (and optional SSO such as Google) as login methods.
2. **Webmail Application (Bulwark):**
   - Domain: `<12-char-random-a>.example.com`
   - Policy: Allow `Owner` group
   - Session duration: **`720h` (30 days)** for comfortable daily email use
   - Cookie flags: `http_only: true`, `same_site: lax`, `app_launcher_visible: true`
3. **Stalwart Admin Application:**
   - Domain: `<12-char-random-b>.example.com`
   - Policy: Allow `Owner` group
   - Session duration: **`24h`** (tighter window for server administration)
   - Cookie flags: `http_only: true`, `same_site: lax`, `app_launcher_visible: true`

---

## 4. All 3 Verified Stalwart `v1.3.2` + Cloudflare Access OAuth Traps

When we put unforked `stalwartlabs/stalwart:v1.3.2`'s Admin UI behind Cloudflare Access on our live production testbed, login failed three different ways in sequence. Here are all three root causes and their exact fixes.

### Trap A — Static Login Assets Sent With `credentials: "omit"`
- **Symptom:** The Stalwart login screen loads broken/unlocalized or throws CORS errors in DevTools.
- **Root cause:** Stalwart `v1.3.2`'s login SPA fetches `/ui-l10n-*` and `/branding` using `fetch(..., { credentials: "omit" })`. That strips the `CF_Authorization` cookie, so Cloudflare Access replies with a cross-origin `HTTP 302` redirect to the Access login domain.
- **Exact fix:** Add a **hidden** (`app_launcher_visible: false`), strictly path-scoped Cloudflare Access **Bypass** application on the obscure admin hostname covering **only** two static paths:
  - `<random-admin-label>.example.com/ui-l10n-*` -> **Bypass** (Everyone)
  - `<random-admin-label>.example.com/branding` -> **Bypass** (Everyone)
  - Every real route (`/`, `/admin/`, `/login`, `/api/*`, `/jmap/*`) stays strictly **`302`-locked** behind your `Owner` Access policy!

### Trap B — Per-Hostname OAuth Client Registration (`x:OAuthClient/set`)
- **Symptom:** OAuth redirect/authorization fails immediately after moving Stalwart Admin onto a random subdomain.
- **Root cause:** Stalwart `v1.3.2` uses Client ID Metadata Documents (CIMD) keyed to the exact admin hostname (`https://<admin-host>/admin/oauth-client.json`). If that client is not registered in Stalwart's OAuth store for the exact obscure hostname, authorization is rejected.
- **Exact fix:** Register the admin OAuth client via loopback JMAP (`http://127.0.0.1:8080/jmap`) using `x:OAuthClient/set` with Stalwart `v1.3.2`'s `String[Boolean]` map schema (PKCE `authorizationCode` + `refreshToken` grants and `full` scope):

```json
{
  "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
  "methodCalls": [[
    "x:OAuthClient/set",
    {
      "accountId": "d333333",
      "create": {
        "admin-portal": {
          "clientId": "https://<random-admin-label>.example.com/admin/oauth-client.json",
          "description": "Zero Trust Stalwart Admin Portal (PKCE CIMD)",
          "redirectUris": { "https://<random-admin-label>.example.com/admin/": true },
          "postLogoutRedirectUris": { "https://<random-admin-label>.example.com/admin/": true },
          "grantTypes": { "authorizationCode": true, "refreshToken": true },
          "scopes": { "full": true }
        }
      }
    },
    "0"
  ]]
}
```

  You can automate this registration idempotently using [`apply-baseline.sh`](../deploy/templates/mail-stack/apply-baseline.sh):

```bash
sudo env ZT_ADMIN_HOST=<random-admin-label>.example.com /opt/projects/mail-example/apply-baseline.sh
```

> **Least-Privilege Check for Bulwark:** If you also register a `bulwark-webmail` OAuth client for Bulwark, scope it strictly to `security` + `settings` (**never** `full`). Our verifier [`check-webmail.mjs`](../deploy/verify/check-webmail.mjs) explicitly fails if `bulwark-webmail` holds the `full` admin scope.

### Trap C — Admin UI Infinite `Loading...` Hang (`/api/discover/*` Scope Bug)
- **Symptom:** You pass Cloudflare Access, complete Stalwart OAuth login cleanly, land on `/admin/`—and the dashboard spins forever on **`Loading...`**.
- **Root cause:** Upstream Stalwart `v1.3.2`'s `/api/discover/*` endpoint advertises `stalwart_required_scopes: ["openid"]`. The Admin SPA obediently requests an `openid`-only token, which mints a session with only **2 login permissions** and **0 `primaryAccounts`**, leaving the UI unable to load settings or domains.
- **Exact fix:** Route the obscure admin subdomain through Caddy's internal unpublished **`:8089`** listener (already included in [Chapter 03](03-stalwart-and-bulwark-stack.md) and [`Caddyfile.tmpl`](../deploy/templates/host-frontdoor/Caddyfile.tmpl)), which intercepts `/api/discover/*` and returns:
  ```json
  "stalwart_required_scopes": [
    "openid",
    "offline_access",
    "urn:stalwart:oauth:scope:full"
  ]
  ```
  With that one header/JSON override in place, PKCE OAuth login immediately mints a real admin token carrying **all 727 admin permissions, 19 `primaryAccounts`, and a refresh token**—zero forks, zero container patches.

---

## 5. Auditing & Pruning Stale Cloudflare Zero Trust Objects

Zero Trust tenants accumulate clutter fast during experiments. Before calling setup finished (and during quarterly reviews), inspect your Cloudflare Zero Trust dashboard and prune:

- **Dead or inactive tunnels** (and their leftover `*.cfargotunnel.com` DNS CNAMEs)
- **Predictable legacy DNS labels** (delete any old `inbox.`, `webmail.`, or `mail-admin.` records once migrated)
- **Unused Service Tokens** (every leftover token is a bypass credential)
- **Legacy Identity Providers (IdPs)** no longer attached to active Access applications
- **Orphaned reusable Access Policies or Groups** that are no longer referenced

---

## Chapter 04 Checklist

- [ ] `A mail.example.com` is **DNS-only (grey cloud)** and matches Hostinger `PTR`.
- [ ] Predictable subdomains (`inbox.`, `mail-admin.`) do not exist; webmail and admin use obscure random subdomains proxied to `<tunnel-id>.cfargotunnel.com`.
- [ ] Literal private portal URLs live **only** in Bitwarden and the Cloudflare App Launcher (never in git).
- [ ] Cloudflare Access enforces `Owner` group (`720h` webmail, `24h` admin); unauthenticated `/`, `/admin/`, `/login`, and `/api/*` return `HTTP 302`.
- [ ] Narrow Access Bypass exists **only** for `/ui-l10n-*` and `/branding` on the admin hostname.
- [ ] Admin CIMD OAuth client registered via `x:OAuthClient/set`; Caddy `:8089` `/api/discover/*` override verified; `bulwark-webmail` does **not** hold `full` scope.
- [ ] Stale tunnels, service tokens, legacy IdPs, and orphaned policies pruned from Cloudflare Zero Trust.

Next: **[05 — Amazon SES, Deliverability & Cost Hygiene](05-amazon-ses-and-hygiene.md)**.
