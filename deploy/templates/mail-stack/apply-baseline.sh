#!/usr/bin/env bash
# Upstream Stalwart v1.3.2 baseline configurator over local JMAP (http://127.0.0.1:8080/jmap).
# Idempotent upsert/update with ZERO custom hooks or helper containers:
#   1. Domains (MAIL_DOMAIN, MAIL_HOST, notify.MAIL_DOMAIN, or STALWART_DOMAINS)
#   2. SystemSettings (defaultHostname, defaultDomainId, and synced defaultCertificateId if present)
#   3. Listener hygiene (ONLY smtp on :25 and plain http JMAP/OAuth/WebAdmin on :8080; strips unused https/143/465/587/993 listeners)
#   4. Outbound Amazon SES SMTP relay using /run/secrets/ses-smtp-password + validated STARTTLS (no direct MX fallback)
#   5. Authenticated-only relay & sender-match hygiene + optional Bulwark / Zero Trust Admin OAuthClient registration
set -euo pipefail

if [ -f /etc/sovereign-mail/mail-stack.env ]; then
  # shellcheck source=/dev/null
  . /etc/sovereign-mail/mail-stack.env
fi

PROJECT_NAME="${1:-${PROJECT_NAME:?set PROJECT_NAME or populate /etc/sovereign-mail/mail-stack.env}}"
P="/opt/projects/${PROJECT_NAME}"
if [ -f "$P/.env" ]; then
  set -a
  # shellcheck source=/dev/null
  . "$P/.env"
  set +a
fi

MAIL_DOMAIN="${MAIL_DOMAIN:?set MAIL_DOMAIN}"
MAIL_HOST="${MAIL_HOST:-mail.${MAIL_DOMAIN}}"
ADMIN_USER="${STALWART_ADMIN_USER:-admin}"
DOMAINS_CSV="${STALWART_DOMAINS:-${MAIL_DOMAIN},${MAIL_HOST},notify.${MAIL_DOMAIN}}"
RELAY_HOST="${RELAY_HOST:-}"
RELAY_PORT="${RELAY_PORT:-587}"

# Export OAuth/private-origin env vars so Python reads them from os.environ (never exposed on process argv)
export BULWARK_OIDC_CLIENT_ID="${BULWARK_OIDC_CLIENT_ID:-bulwark-webmail}"
export BULWARK_EXTERNAL_URL="${BULWARK_EXTERNAL_URL:-}"
export ZT_ADMIN_HOST="${ZT_ADMIN_HOST:-}"

SES_USER_FILE="$P/secrets/ses-smtp-user"
if [ -n "$RELAY_HOST" ] && [ "$RELAY_HOST" != "ses-not-configured.invalid" ]; then
  if [ ! -s "$SES_USER_FILE" ] || [ ! -s "$P/secrets/ses-smtp-password" ]; then
    echo "ERROR: RELAY_HOST is set ($RELAY_HOST) but $SES_USER_FILE or $P/secrets/ses-smtp-password is empty." >&2
    exit 1
  fi
fi

python3 - "$P/secrets/stalwart-admin" "$SES_USER_FILE" "$ADMIN_USER" "$MAIL_HOST" "$DOMAINS_CSV" "$RELAY_HOST" "$RELAY_PORT" <<'PY'
import base64, json, os, sys, urllib.parse, urllib.request

(
    secret_path,
    ses_user_path,
    preferred_admin,
    mail_host,
    domains_csv,
    relay_host,
    relay_port_raw,
) = sys.argv[1:8]

pw = open(secret_path, "r", encoding="utf-8").read().strip()
relay_port = int(relay_port_raw or "587")
ses_user = ""
if relay_host and relay_host != "ses-not-configured.invalid" and os.path.exists(ses_user_path):
    ses_user = open(ses_user_path, "r", encoding="utf-8").read().strip()

bulwark_client_id = (os.environ.get("BULWARK_OIDC_CLIENT_ID") or "bulwark-webmail").strip()
bulwark_url = (os.environ.get("BULWARK_EXTERNAL_URL") or "").strip()
zt_admin_host = (os.environ.get("ZT_ADMIN_HOST") or "").strip()


def auth_header(user):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def resolve_session():
    for candidate in (preferred_admin, "admin"):
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:8080/jmap/session",
                headers={"Authorization": auth_header(candidate)},
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                sess = json.load(resp)
            acct = (sess.get("primaryAccounts") or {}).get("urn:stalwart:jmap") or "d333333"
            return candidate, acct
        except Exception:
            continue
    raise RuntimeError("failed to authenticate against http://127.0.0.1:8080/jmap/session")


admin_user, acct_id = resolve_session()


def jmap_call(method, args):
    payload = {
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": [[method, {"accountId": acct_id, **args}, "0"]],
    }
    req = urllib.request.Request(
        "http://127.0.0.1:8080/jmap",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth_header(admin_user)},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.load(resp)
    mname, mbody, _ = data["methodResponses"][0]
    if mname == "error":
        raise RuntimeError(f"{method} failed: {json.dumps(mbody)}")
    return mbody


def get_all(obj_type):
    return jmap_call(f"x:{obj_type}/get", {"ids": None}).get("list") or []


def upsert(obj_type, match_keys, value_obj):
    existing = get_all(obj_type)
    found = next((e for e in existing if all(e.get(k) == value_obj.get(k) for k in match_keys)), None)
    if found:
        sid = found["id"]
        patch = {k: v for k, v in value_obj.items() if k != "@type" and k not in match_keys}
        if patch:
            res = jmap_call(f"x:{obj_type}/set", {"update": {sid: patch}})
            if res.get("notUpdated") or sid not in (res.get("updated") or {}):
                raise RuntimeError(f"update {obj_type}/{sid} refused: {json.dumps(res.get('notUpdated') or res)}")
        return sid, "updated"
    res = jmap_call(f"x:{obj_type}/set", {"create": {"n": value_obj}})
    created = (res.get("created") or {}).get("n")
    if not created:
        raise RuntimeError(f"create {obj_type} refused: {json.dumps(res.get('notCreated'))}")
    return created["id"], "created"


def update_singleton(obj_type, patch):
    res = jmap_call(f"x:{obj_type}/set", {"update": {"singleton": patch}})
    if res.get("notUpdated") or "singleton" not in (res.get("updated") or {}):
        raise RuntimeError(f"update {obj_type}/singleton refused: {json.dumps(res.get('notUpdated') or res)}")


def destroy_ids(obj_type, ids):
    if not ids:
        return
    res = jmap_call(f"x:{obj_type}/set", {"destroy": ids})
    if res.get("notDestroyed"):
        raise RuntimeError(f"destroy {obj_type} refused: {json.dumps(res.get('notDestroyed'))}")


def const_expr(expr):
    return {"match": {}, "else": expr}


# 1. Domains
domains = []
for raw in domains_csv.split(","):
    d = raw.strip().lower().rstrip(".")
    if d and d not in domains:
        domains.append(d)
if not domains:
    raise RuntimeError("at least one domain is required")

domain_ids = []
for d in domains:
    did, _ = upsert(
        "Domain",
        ["name"],
        {
            "name": d,
            "certificateManagement": {"@type": "Manual"},
            "dkimManagement": {"@type": "Automatic"},
            "dnsManagement": {"@type": "Manual"},
            "subAddressing": {"@type": "Enabled"},
        },
    )
    domain_ids.append(did)

# 2. SystemSettings (hostname, primary domain, and existing TLS certificate if already synced)
sys_patch = {
    "defaultHostname": mail_host,
    "defaultDomainId": domain_ids[0],
}
certs = get_all("Certificate")
if certs:
    matching_cert = next(
        (c["id"] for c in certs if mail_host in (c.get("subjectAlternativeNames") or {})),
        certs[0]["id"],
    )
    sys_patch["defaultCertificateId"] = matching_cert
update_singleton("SystemSettings", sys_patch)

# 3. NetworkListener hygiene: keep ONLY inbound SMTP (:25) and local plain-HTTP JMAP/admin (:8080)
upsert("NetworkListener", ["name"], {"name": "smtp", "protocol": "smtp", "bind": {"[::]:25": True}})
upsert("NetworkListener", ["name"], {"name": "http", "protocol": "http", "bind": {"[::]:8080": True}, "useTls": False})
legacy_listener_ids = [
    item["id"]
    for item in get_all("NetworkListener")
    if item.get("name") in {"https", "submission", "submissions", "imap", "imaps", "pop3", "pop3s", "sieve"}
    or item.get("protocol") in {"imap", "pop3", "managesieve"}
]
destroy_ids("NetworkListener", legacy_listener_ids)

# 4. Outbound Amazon SES SMTP relay + validated STARTTLS (never fall back to direct MX delivery)
effective_relay_host = relay_host if relay_host else "ses-not-configured.invalid"
relay_obj = {
    "@type": "Relay",
    "name": "ses",
    "host": effective_relay_host,
    "port": relay_port,
    "protocol": "smtp",
    "implicitTls": False,
    "allowInvalidCerts": False,
}
if ses_user and relay_host and relay_host != "ses-not-configured.invalid":
    relay_obj["authUsername"] = ses_user
    relay_obj["authSecret"] = {"@type": "File", "filePath": "/run/secrets/ses-smtp-password"}
upsert("MtaRoute", ["name"], relay_obj)

direct_mx_ids = [r["id"] for r in get_all("MtaRoute") if r.get("@type") == "Mx"]
destroy_ids("MtaRoute", direct_mx_ids)

upsert(
    "MtaTlsStrategy",
    ["name"],
    {
        "name": "ses-strict",
        "description": "Validated STARTTLS for Amazon SES SMTP relay",
        "startTls": "require",
        "dane": "disable",
        "mtaSts": "disable",
        "allowInvalidCerts": False,
        "tlsTimeout": 60000,
        "mtaStsTimeout": 60000,
    },
)
update_singleton(
    "MtaOutboundStrategy",
    {
        "route": {
            "match": {"0": {"if": "is_local_domain(rcpt_domain)", "then": "'local'"}},
            "else": "'ses'",
        },
        "tls": const_expr("'ses-strict'"),
    },
)

# 5. Remove any stale custom MtaHook objects if present & enforce authenticated relay / sender match
stale_hooks = [h["id"] for h in get_all("MtaHook")]
destroy_ids("MtaHook", stale_hooks)

update_singleton("MtaStageRcpt", {"allowRelaying": const_expr("!is_empty(authenticated_as)")})
update_singleton("MtaStageAuth", {"mustMatchSender": const_expr("true")})

# 6. Optional OAuthClient readiness (Bulwark webmail + Zero Trust Stalwart Admin CIMD client)
oauth_registered = []
if bulwark_url.startswith("https://"):
    origin = bulwark_url.rstrip("/")
    upsert(
        "OAuthClient",
        ["clientId"],
        {
            "clientId": bulwark_client_id,
            "description": "Bulwark Webmail (JMAP/OIDC, non-admin scopes)",
            "redirectUris": {
                f"{origin}/api/auth/callback": True,
                f"{origin}/oauth/callback": True,
            },
            "postLogoutRedirectUris": {f"{origin}/": True},
            "grantTypes": {"authorizationCode": True, "refreshToken": True},
            "scopes": {"security": True, "settings": True},
        },
    )
    oauth_registered.append(bulwark_client_id)

if zt_admin_host:
    host = urllib.parse.urlparse(zt_admin_host).hostname if "://" in zt_admin_host else zt_admin_host.strip().rstrip(".")
    if host:
        admin_base = f"https://{host}/admin/"
        upsert(
            "OAuthClient",
            ["clientId"],
        {
                "clientId": f"{admin_base}oauth-client.json",
                "description": "Zero Trust Stalwart Admin Portal (PKCE CIMD)",
                "redirectUris": {admin_base: True},
                "postLogoutRedirectUris": {admin_base: True},
                "grantTypes": {"authorizationCode": True, "refreshToken": True},
                "scopes": {"full": True},
            },
        )
        oauth_registered.append("zt-admin-cimd(redacted)")

relay_state = f"ses({effective_relay_host}:{relay_port})" if ses_user else "disabled-until-ses-wired"
print(
    f"apply-baseline: ok (hostname={mail_host}, domains={len(domains)}, listeners=[smtp:25,http:8080], "
    f"relay={relay_state}, oauthClients={oauth_registered or 'unchanged'})"
)
PY
