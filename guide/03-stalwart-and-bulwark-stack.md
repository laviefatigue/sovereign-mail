# 03 — Deploying the Stalwart + Bulwark + Caddy Stack

With the VPS hardened, we deploy two small Docker Compose projects under `/opt/projects/`:

1. **`/opt/projects/host-frontdoor/`** — `caddy:2.10-alpine` + `cloudflare/cloudflared:2025.4.0` (single owner of TCP `:443`, unpublished internal listeners `:8088` and `:8089`, outbound-only Zero Trust tunnel).
2. **`/opt/projects/mail-example/`** — `stalwartlabs/stalwart:v1.3.2` + `ghcr.io/bulwarkmail/webmail:1.24.0` (inbound MX, JMAP mail store, webmail UI, TLS cert sync, nightly backups).

Templates and helper scripts live in [`deploy/templates/`](../deploy/README.md).

---

## 1. Keeping `:443` Alive for TLS-ALPN-01 While Darkening the Public Origin

One of the most subtle traps we hit on our live production testbed was trying to close TCP `443` completely after moving webmail behind Cloudflare Tunnel.

- **The Trap:** Blocking port 443 breaks Caddy's Let's Encrypt **TLS-ALPN-01** challenge. Because Let's Encrypt certificates last 90 days, everything looks fine on day 1—and then ~60 days later, Stalwart's port-25 STARTTLS certificate silently fails to renew.
- **The Verified Fix:** Keep Caddy listening on `0.0.0.0:443` **solely** to renew the Let's Encrypt certificate for `mail.example.com`, while returning **`HTTP 404`** to every public HTTP request. Allow internal OIDC discovery on `mail.example.com` **only** from loopback and Docker private CIDRs (`127.0.0.0/8 172.16.0.0/12`).

### Front-Door `Caddyfile` (Adapted from [`Caddyfile.tmpl`](../deploy/templates/host-frontdoor/Caddyfile.tmpl))

```caddyfile
{
    email postmaster@example.com
    auto_https disable_redirects
}

# 1. Public :443 — keeps Let's Encrypt TLS-ALPN-01 renewals alive for port-25 STARTTLS
#    while keeping the public HTTP surface completely dark (HTTP 404).
mail.example.com {
    @internal_oidc {
        remote_ip 127.0.0.0/8 172.16.0.0/12
        path /.well-known/openid-configuration /.well-known/oauth-authorization-server /.well-known/jmap /auth/* /jmap*
    }
    handle @internal_oidc {
        reverse_proxy mail-example-stalwart-1:8080
    }

    respond 404
}

# 2. Internal unpublished listener :8088 — Bulwark Webmail (reached ONLY via cloudflared)
:8088 {
    @blocked path /admin* /account* /manage* /webadmin* /metrics*
    handle @blocked {
        respond 404
    }

    @jmap_oidc path /.well-known/jmap /jmap /jmap/* /.well-known/openid-configuration /.well-known/oauth-authorization-server
    handle @jmap_oidc {
        reverse_proxy mail-example-stalwart-1:8080
    }

    handle {
        reverse_proxy bulwark:3000
    }
}

# 3. Internal unpublished listener :8089 — Stalwart Admin (reached ONLY via cloudflared)
#    Overrides /api/discover/* to fix Stalwart v1.3.2's openid-only admin "Loading..." hang.
:8089 {
    handle /api/discover/* {
        header Content-Type "application/json; charset=utf-8"
        header Cache-Control "no-store"
        respond `{"issuer":"https://{http.request.host}","authorization_endpoint":"https://{http.request.host}/auth/authorize","token_endpoint":"https://{http.request.host}/auth/token","userinfo_endpoint":"https://{http.request.host}/auth/userinfo","revocation_endpoint":"https://{http.request.host}/auth/revoke","introspection_endpoint":"https://{http.request.host}/auth/introspect","jwks_uri":"https://{http.request.host}/auth/jwks","end_session_endpoint":"https://{http.request.host}/auth/logout","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["EdDSA","ES256","RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true,"scopes_supported":["openid","profile","email","offline_access","urn:stalwart:oauth:scope:full"],"stalwart_required_scopes":["openid","offline_access","urn:stalwart:oauth:scope:full"]}` 200
    }

    handle {
        reverse_proxy mail-example-stalwart-1:8080
    }
}
```

Notice what is **not** in that `Caddyfile`: **zero** literal obscure Zero Trust portal hostnames! Cloudflare Tunnel routes your obscure subdomains directly to `http://caddy:8088` and `http://caddy:8089` (`host-frontdoor-caddy-1` on the internal `frontdoor` network).

### Front-Door `compose.yaml` ([`deploy/templates/host-frontdoor/compose.yaml`](../deploy/templates/host-frontdoor/compose.yaml))

```yaml
name: host-frontdoor
services:
  caddy:
    image: caddy:2.10-alpine
    restart: unless-stopped
    mem_limit: 256m
    ports:
      - "0.0.0.0:443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
      - caddy-config:/config
    networks:
      - frontdoor

  cloudflared:
    image: cloudflare/cloudflared:2025.4.0
    restart: unless-stopped
    mem_limit: 128m
    command: tunnel --no-autoupdate run
    env_file:
      - .env   # root:root chmod 0600, contains TUNNEL_TOKEN=...
    networks:
      - frontdoor

networks:
  frontdoor:
    name: frontdoor

volumes:
  caddy-data: {}
  caddy-config: {}
```

---

## 2. Unforked Stalwart `v1.3.2` + Bulwark `1.24.0` Mail Stack

Here is the minimal, unforked `compose.yaml` for running Stalwart `v1.3.2` alongside Bulwark `1.24.0` (see also [`deploy/templates/mail-stack/compose.yaml.tmpl`](../deploy/templates/mail-stack/compose.yaml.tmpl) and [`deploy/templates/mail-stack/config.json`](../deploy/templates/mail-stack/config.json)):

```yaml
name: mail-example
services:
  stalwart:
    image: stalwartlabs/stalwart:v1.3.2
    restart: unless-stopped
    mem_limit: 1024m
    group_add: ["2100"]
    environment:
      STALWART_RECOVERY_MODE: "${RECOVERY:-0}"
      # IMPORTANT: Never leave STALWART_UPDATE_ROLE_PERMISSIONS set after a major upgrade.
    volumes:
      - ./config.json:/etc/stalwart/config.json:ro
      - stalwart-data:/var/lib/stalwart
      # Scoped secret file mount only: Stalwart never mounts host-only secrets (stalwart-admin, bulwark-session-secret).
      # TLS certs are pushed over loopback JMAP by cert-sync.sh (no ./certs container bind-mount needed).
      - ./secrets/ses-smtp-password:/run/secrets/ses-smtp-password:ro
    ports:
      # Publish ONLY inbound MX (25) and loopback JMAP/admin (127.0.0.1:8080).
      # Legacy submission/IMAP ports (465, 587, 993) are intentionally never published.
      - "0.0.0.0:25:25"
      - "127.0.0.1:8080:8080"
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://127.0.0.1:8080/healthz/ready >/dev/null || curl -fsS http://127.0.0.1:8080/jmap/session >/dev/null"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
    networks:
      - mail
      - frontdoor

  bulwark:
    image: ghcr.io/bulwarkmail/webmail:1.24.0
    restart: unless-stopped
    mem_limit: 512m
    depends_on:
      stalwart:
        condition: service_healthy
    # OIDC LOOPBACK FIX: Routes server-side HTTPS OIDC calls for mail.example.com
    # to Caddy on the Docker host-gateway (:443) instead of failing on 127.0.1.1.
    extra_hosts:
      - "mail.example.com:host-gateway"
    environment:
      APP_NAME: "${APP_NAME:-Sovereign Mail}"
      JMAP_SERVER_URL: "${BULWARK_EXTERNAL_URL:-https://mail.example.com}"
      JMAP_INTERNAL_SERVER_URL: "http://stalwart:8080"
      NO_THIRD_PARTY_TRAFFIC: "true"
      BULWARK_TELEMETRY: "false"
      OAUTH_ENABLED: "${BULWARK_OAUTH_ENABLED:-false}"
      OAUTH_CLIENT_ID: "${BULWARK_OIDC_CLIENT_ID:-bulwark-webmail}"
      OAUTH_CLIENT_SECRET: "${BULWARK_OIDC_CLIENT_SECRET:-}"
      SESSION_SECRET: "${BULWARK_SESSION_SECRET:-}"
      # SECURITY: Never set ADMIN_PASSWORD (keeps Bulwark admin surface disabled)
      # and never set OAUTH_ONLY (keeps standard fallback clean).
    # ZERO host ports: reached exclusively via Caddy :8088 -> cloudflared.
    healthcheck:
      test:
        - CMD-SHELL
        - >-
          wget -qO- http://127.0.0.1:3000/api/health >/dev/null 2>&1 ||
          curl -fsS http://127.0.0.1:3000/api/health >/dev/null 2>&1 ||
          node -e "fetch('http://127.0.0.1:3000/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 15s
    networks:
      - mail
      - frontdoor

networks:
  mail: {}
  frontdoor:
    external: true
    name: frontdoor

volumes:
  stalwart-data: {}
```

### Critical Bulwark & Stalwart Details (Learned the Hard Way)

1. **The `extra_hosts: ["mail.example.com:host-gateway"]` OIDC Loopback Fix:**
   Because the host `/etc/hosts` maps `127.0.1.1 mail.example.com mail`, containers attempting server-side HTTPS OIDC discovery against `https://mail.example.com` can resolve to loopback and fail. Adding `extra_hosts: ["mail.example.com:host-gateway"]` sends Bulwark's HTTPS OIDC request straight to Caddy on `:443`, where Caddy's `@internal_oidc` matcher permits `127.0.0.0/8 172.16.0.0/12` and proxies cleanly to Stalwart.
2. **Internal JMAP stays off public TLS:**
   Setting `JMAP_INTERNAL_SERVER_URL=http://stalwart:8080` keeps all server-to-server JMAP mailbox traffic strictly inside the private Docker network.
3. **Zero telemetry & minimal attack surface on Bulwark:**
   Set `NO_THIRD_PARTY_TRAFFIC=true` and `BULWARK_TELEMETRY=false`. Never set `ADMIN_PASSWORD` (which activates Bulwark's admin route) and never set `OAUTH_ONLY`. Caddy's `:8088` listener also explicitly returns `404` on `/admin*`, `/account*`, `/manage*`, `/webadmin*`, and `/metrics*`.
4. **Separate admin account from daily mail:**
   Create a dedicated admin-only Stalwart account (e.g., `sysadmin@mail.example.com`) with mail sending/receiving disabled, and enable **TOTP 2FA** on every human mailbox and admin account.
5. **Upgrading Stalwart (`v1.0.x` -> `v1.3.2`):**
   If you ever upgrade across major versions using `STALWART_UPDATE_ROLE_PERMISSIONS`, remove that env var immediately afterward so it never remains set in the live container environment.

---

## 3. Syncing Caddy's Let's Encrypt Cert to Stalwart Port-25 STARTTLS

Stalwart needs the fresh TLS certificate Caddy obtains on `:443` so inbound SMTP connections on port `25` negotiate valid `STARTTLS`.

[`deploy/templates/mail-stack/cert-sync.sh`](../deploy/templates/mail-stack/cert-sync.sh) handles this cleanly on a systemd timer ([`sovereign-mail-cert-sync.timer`](../deploy/templates/mail-stack/sovereign-mail-cert-sync.timer) + [`sovereign-mail-cert-sync.service`](../deploy/templates/mail-stack/sovereign-mail-cert-sync.service)):
- Copies `mail.example.com.crt` (`0644`) and `mail.example.com.key` (`0600`) out of Caddy's `/data` volume.
- **Change-gated:** Compares with `cmp -s`. If unchanged, exits immediately without touching Stalwart.
- When renewed, pushes the new certificate into Stalwart via loopback JMAP (`x:Certificate/set` + `x:SystemSettings/set`) and restarts Stalwart once.

---

## 4. Least-Privilege Secret Permissions (Zero World Bits)

Early setup scripts often leave secrets at `0644` or `0711` so containers can read them. Don't do that. Use a dedicated host group (`gid 2100`, `mailsecrets`) combined with `group_add: ["2100"]` on the Stalwart container:

| Path | Owner:Group | Mode | Who Can Read |
|---|---|---:|---|
| `/etc/sovereign-mail/` | `root:root` | `0700` | Host root only |
| `/etc/sovereign-mail/mail-stack.env`, `restic-password`, `backup-r2.env`, `ses.env` | `root:root` | `0600` | Host root only |
| `/opt/projects/host-frontdoor/.env` (Tunnel token) | `root:root` | `0600` | Host root / Compose only |
| `/opt/projects/mail-example/.env`, `compose.yaml` | `root:root` | `0600` | Host root / Compose only |
| `/opt/projects/mail-example/secrets/` | `root:2100` | `0750` | Host root + `gid 2100` |
| `.../secrets/ses-smtp-password` *(sole container-mounted secret)* | `root:2100` | `0640` | Host root + non-root Stalwart via `group_add: ["2100"]` |
| `.../secrets/stalwart-admin`, `bulwark-session-secret`, `ses-smtp-user` *(host-only)* | `root:root` | `0600` | Host root only |

Notice that **no file or directory under `secrets/` or `/etc/sovereign-mail/` ever has world-readable (`o+r`) or world-executable (`o+x`) bits**. [`deploy/templates/mail-stack/install.sh`](../deploy/templates/mail-stack/install.sh) enforces this automatically.

### Two-Command Mail-Stack Bootstrap (Matching [`deploy/README.md`](../deploy/README.md))

```bash
# 1. Install compose.yaml, config.json, helper scripts, and least-privilege secrets
sudo bash deploy/templates/mail-stack/install.sh mail-example example.com

# 2. Start Stalwart + Bulwark and apply the baseline JMAP listeners/domain/OAuth settings
sudo docker compose -f /opt/projects/mail-example/compose.yaml up -d
sudo /opt/projects/mail-example/apply-baseline.sh
```

---

## Chapter 03 Checklist

- [ ] `host-frontdoor` running: `caddy:2.10-alpine` binds `0.0.0.0:443`; `cloudflared` runs with zero host ports.
- [ ] Public `curl -i https://mail.example.com/` returns **`HTTP 404`** (dark public origin).
- [ ] `stalwartlabs/stalwart:v1.3.2` publishes **only** `0.0.0.0:25:25` and `127.0.0.1:8080:8080` (zero `465/587/993`), with `mem_limit: 1024m`.
- [ ] `ghcr.io/bulwarkmail/webmail:1.24.0` has **zero** host ports, `extra_hosts: ["mail.example.com:host-gateway"]`, `JMAP_INTERNAL_SERVER_URL=http://stalwart:8080`, `NO_THIRD_PARTY_TRAFFIC=true`, `BULWARK_TELEMETRY=false`, and no `ADMIN_PASSWORD` or `OAUTH_ONLY`.
- [ ] `sovereign-mail-cert-sync.timer` enabled and port-25 `STARTTLS` presents a valid Let's Encrypt cert for `mail.example.com`.
- [ ] Secret permissions verified: `0700/0600 root:root` for host secrets, `0750/0640 root:2100` for container-read `ses-smtp-password`.

Next: **[04 — Cloudflare DNS, Tunnel & Zero Trust Access](04-cloudflare-dns-tunnel-access.md)**.
