#!/usr/bin/env bash
# Sync Caddy's Let's Encrypt TLS-ALPN-01 certificate for mail.<domain> into headless Stalwart via JMAP.
# Idempotent and change-gated: updates Stalwart and restarts the container ONLY when the certificate changes.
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
PRIMARY="${MAIL_HOST:-mail.${MAIL_DOMAIN}}"
NAMES="$PRIMARY"
CADDY_CONTAINER="${CADDY_CONTAINER:-host-frontdoor-caddy-1}"
ADMIN_USER="${STALWART_ADMIN_USER:-admin}"

install -d -m 0755 -o root -g root "$P/certs"
CHANGED=0

for NAME in $NAMES; do
  SRC="/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/$NAME"
  (umask 077; docker exec "$CADDY_CONTAINER" cat "$SRC/$NAME.crt" > "$P/certs/$NAME.crt.new")
  (umask 077; docker exec "$CADDY_CONTAINER" cat "$SRC/$NAME.key" > "$P/certs/$NAME.key.new")
  chown root:root "$P/certs/$NAME.crt.new" "$P/certs/$NAME.key.new"
  chmod 0644 "$P/certs/$NAME.crt.new"
  chmod 0600 "$P/certs/$NAME.key.new"

  if cmp -s "$P/certs/$NAME.crt.new" "$P/certs/$NAME.crt" 2>/dev/null &&      cmp -s "$P/certs/$NAME.key.new" "$P/certs/$NAME.key" 2>/dev/null; then
    rm -f "$P/certs/$NAME.crt.new" "$P/certs/$NAME.key.new"
  else
    mv "$P/certs/$NAME.crt.new" "$P/certs/$NAME.crt"
    mv "$P/certs/$NAME.key.new" "$P/certs/$NAME.key"
    CHANGED=1
  fi
done

if [ "$CHANGED" = "0" ]; then
  echo "cert-sync: unchanged ($PRIMARY)"
  exit 0
fi

python3 - "$P/certs/$PRIMARY.crt" "$P/certs/$PRIMARY.key" "$P/secrets/stalwart-admin" "$ADMIN_USER" "$PRIMARY" <<'PY'
import base64, json, sys, urllib.request

crt_path, key_path, secret_path, admin_user, hostname = sys.argv[1:6]
crt = open(crt_path, "r", encoding="utf-8").read()
key = open(key_path, "r", encoding="utf-8").read()
pw = open(secret_path, "r", encoding="utf-8").read().strip()

def jmap(user, payload):
    auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    req = urllib.request.Request(
        "http://127.0.0.1:8080/jmap",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)

try:
    cur = jmap(admin_user, {
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": [["x:Certificate/get", {"accountId": "d333333"}, "0"]],
    })
except Exception:
    admin_user = "admin"
    cur = jmap(admin_user, {
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": [["x:Certificate/get", {"accountId": "d333333"}, "0"]],
    })

old_ids = [c["id"] for c in (cur["methodResponses"][0][1].get("list") or [])]
obj = {
    "certificate": {"@type": "Text", "value": crt},
    "privateKey": {"@type": "Text", "secret": key},
}
res = jmap(admin_user, {
    "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
    "methodCalls": [
        ["x:Certificate/set", {"accountId": "d333333", "create": {"n": obj}, "destroy": old_ids}, "0"],
        ["x:SystemSettings/set", {"accountId": "d333333", "update": {"singleton": {
            "defaultCertificateId": "#n",
            "defaultHostname": hostname,
        }}}, "1"],
    ],
})
summary = [
    [m[0], {k: v for k, v in m[1].items() if k in ("created", "notCreated", "updated", "notUpdated", "destroyed", "notDestroyed")}]
    for m in res["methodResponses"]
]
print("cert-sync: updated", json.dumps(summary)[:1200])
PY

if [ "$CHANGED" = "1" ]; then
  (cd "$P" && docker compose restart stalwart >/dev/null 2>&1 || true)
fi
