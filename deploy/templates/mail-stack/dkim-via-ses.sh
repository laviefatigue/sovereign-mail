#!/usr/bin/env bash
# Disable Stalwart's dual ed25519+RSA DKIM signing when outbound mail relays through Amazon SES Easy DKIM.
# Amazon SES signs outbound messages for the verified domain and rejects messages already carrying multiple
# DKIM-Signature headers ("554 Duplicate header 'DKIM-Signature'"). Idempotent: safe to re-run.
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

ADMIN_USER="${STALWART_ADMIN_USER:-admin}"

python3 - "$P/secrets/stalwart-admin" "$ADMIN_USER" <<'PY'
import base64, json, sys, urllib.request

secret_path, admin_user = sys.argv[1:3]
pw = open(secret_path, "r", encoding="utf-8").read().strip()
payload = {
    "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
    "methodCalls": [[
        "x:MtaStageData/set",
        {"accountId": "d333333", "update": {"singleton": {"dkimSignDomain": {"match": {}, "else": "false"}}}},
        "0",
    ]],
}

def call(user):
    auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    req = urllib.request.Request(
        "http://127.0.0.1:8080/jmap",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)

try:
    res = call(admin_user)
except Exception:
    res = call("admin")

r = res["methodResponses"][0][1]
print("dkim-via-ses (Stalwart local signing off):", bool(r.get("updated")), r.get("notUpdated") or "")
PY
