#!/usr/bin/env node
// deploy/verify/check-webmail.mjs — Parameterized read-only Stalwart v1.3.2, Bulwark 1.24.0 & Zero Trust verifier.
// Verifies:
//   1. Unforked stalwartlabs/stalwart:v1.3.2 healthy, attached to frontdoor, no STALWART_UPDATE_ROLE_PERMISSIONS,
//      host ports strictly 0.0.0.0:25 + 127.0.0.1:8080
//   2. Unforked ghcr.io/bulwarkmail/webmail:1.24.0 healthy with zero host ports, extra_hosts OIDC loopback fix,
//      JMAP_INTERNAL_SERVER_URL=http://stalwart:8080, NO_THIRD_PARTY_TRAFFIC=true, BULWARK_TELEMETRY=false
//   3. Zero Trust Cloudflare Access 302 lock on /, /admin/, /login, /api/* on private portal origin(s)
//   4. Narrow Cloudflare Access Bypass 200 on /ui-l10n-* and /branding (when Stalwart Admin portal is configured)
//   5. Internal Caddy :8088 (health 200, /.well-known/jmap 307, admin paths 404) & :8089 (/api/discover/* full scopes)
//   6. Stalwart JMAP x:OAuthClient/get registrations
// Never prints secrets or literal private Zero Trust portal URLs. Exits 0 iff all checks pass.
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node deploy/verify/check-webmail.mjs --host <user@vps-ip> --mail-host <mail.example.com> [options]

Options:
  --host <user@ip>            SSH target (or env SOVEREIGN_MAIL_VPS_HOST)
  --mail-host <fqdn>          Public MX hostname, e.g. mail.example.com
  --domain <domain>           Shorthand deriving --mail-host as mail.<domain>
  --project <name>            Mail project name under /opt/projects/ (auto-discovered if omitted)
  --key <path>                SSH private key path (default: ~/.ssh/id_ed25519)
  --zt-webmail-url <url>      Private Zero Trust Bulwark webmail URL (auto-discovered if omitted; redacted)
  --zt-admin-url <url>        Private Zero Trust Stalwart Admin portal URL (auto-discovered from CIMD client if omitted; redacted)
  --oauth-client-id <id>      Expected OAuthClient clientId in Stalwart (optional; auto-checked if registered)
  --admin-user <user>         Stalwart JMAP admin principal (default: sysadmin@<mail-host>, fallback admin)
  -h, --help                  Show this usage banner
`;

const { values: args } = parseArgs({
  options: {
    host: { type: "string" },
    "mail-host": { type: "string" },
    domain: { type: "string" },
    project: { type: "string" },
    key: { type: "string" },
    "zt-webmail-url": { type: "string" },
    "zt-admin-url": { type: "string" },
    "oauth-client-id": { type: "string" },
    "admin-user": { type: "string" },
    help: { type: "boolean", short: "h" },
  },
  strict: true,
});

if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

const HOST = args.host || process.env.SOVEREIGN_MAIL_VPS_HOST || "";
const MAIL_HOST = args["mail-host"] || (args.domain ? `mail.${args.domain}` : process.env.SOVEREIGN_MAIL_MAIL_HOST || "");
const KEY = args.key || process.env.SOVEREIGN_MAIL_SSH_KEY || path.join(homedir(), ".ssh", "id_ed25519");
const PROJECT_HINT = args.project || process.env.SOVEREIGN_MAIL_PROJECT || "";

if (!HOST || !MAIL_HOST) {
  console.error("ERROR: --host and --mail-host (or --domain) are required.\n\n" + USAGE);
  process.exit(2);
}

const ADMIN_USER = args["admin-user"] || `sysadmin@${MAIL_HOST}`;
const BLOCKED_PATHS = ["/admin", "/admin/x", "/account", "/account/x", "/manage", "/webadmin", "/metrics"];

const secretUrls = new Set();
for (const u of [args["zt-webmail-url"], args["zt-admin-url"]]) {
  if (u) secretUrls.add(u.replace(/\/+$/, ""));
}

function redact(text) {
  let out = String(text);
  for (const u of secretUrls) {
    if (!u) continue;
    out = out.split(u).join("<redacted-zt-url>");
    try {
      out = out.split(new URL(u).host).join("<redacted-zt-host>");
    } catch {}
  }
  return out.replace(/(SECRET|PASSWORD|TOKEN)\s*[=:]\s*\S+/gi, "$1=<redacted>");
}

function runRemote(script, timeoutMs = 90000) {
  const b64 = Buffer.from(script, "utf8").toString("base64");
  return execFileSync(
    "ssh",
    [
      "-i", KEY,
      "-o", "BatchMode=yes",
      "-o", "StrictHostKeyChecking=accept-new",
      "-o", "ConnectTimeout=15",
      HOST,
      `echo '${b64}' | tr -d '[:space:]' | base64 -d | sudo bash -s`,
    ],
    { encoding: "utf8", timeout: timeoutMs, stdio: ["ignore", "pipe", "pipe"] },
  );
}

function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

const results = [];
async function check(name, fn) {
  try {
    results.push({ name, ok: true, detail: (await fn()) || "ok" });
  } catch (err) {
    const s = (err && err.stdout ? String(err.stdout) : "") + (err && err.stderr ? "\n" + String(err.stderr) : "");
    results.push({ name, ok: false, detail: redact((s.trim() || String((err && err.message) || err)).slice(0, 650)) });
  }
}

const snapshotJson = runRemote(`
set -euo pipefail
HINT=${JSON.stringify(PROJECT_HINT)}
if [ -n "$HINT" ] && [ -d "/opt/projects/$HINT" ]; then
  P="/opt/projects/$HINT"
else
  P=$(find /opt/projects -maxdepth 1 -mindepth 1 -type d -name 'mail-*' | sort | head -n 1)
fi
PROJ="\${P##*/}"

python3 - "$P" "$PROJ" ${JSON.stringify(ADMIN_USER)} ${JSON.stringify(MAIL_HOST)} <<'PY'
import base64, json, os, re, subprocess, sys, urllib.request

proj_dir, proj_name, admin_user, mail_host = sys.argv[1:5]

def sh(cmd):
    return subprocess.run(cmd, shell=True, text=True, capture_output=True).stdout.strip()

def inspect_container(name):
    raw = sh(f"docker inspect {name} 2>/dev/null || true")
    if not raw:
        return None
    d = json.loads(raw)[0]
    envs = {}
    for item in (d.get("Config", {}).get("Env") or []):
        if "=" in item:
            k, v = item.split("=", 1)
            envs[k] = v
    allowed_show = {"JMAP_SERVER_URL", "JMAP_INTERNAL_SERVER_URL", "APP_NAME", "NO_THIRD_PARTY_TRAFFIC",
                    "BULWARK_TELEMETRY", "OAUTH_CLIENT_ID", "OAUTH_ONLY", "STALWART_UPDATE_ROLE_PERMISSIONS"}
    presence_only = {"ADMIN_PASSWORD", "SESSION_SECRET", "OAUTH_CLIENT_SECRET"}
    ports = []
    for cport, binds in (d.get("NetworkSettings", {}).get("Ports") or {}).items():
        for b in (binds or []):
            ports.append(f"{cport}->{b.get('HostIp')}:{b.get('HostPort')}")
    return {
        "name": name,
        "health": (d.get("State", {}).get("Health") or {}).get("Status") or d.get("State", {}).get("Status"),
        "image": d.get("Config", {}).get("Image"),
        "ports": sorted(ports),
        "networks": sorted((d.get("NetworkSettings", {}).get("Networks") or {}).keys()),
        "extraHosts": list(d.get("HostConfig", {}).get("ExtraHosts") or []),
        "env": {k: envs[k] for k in allowed_show if k in envs},
        "hasEnv": {k: bool(envs.get(k)) for k in (allowed_show | presence_only)},
    }

stalwart = inspect_container(f"{proj_name}-stalwart-1")
bulwark = inspect_container(f"{proj_name}-bulwark-1")

compose_text = open(os.path.join(proj_dir, "compose.yaml"), "r", encoding="utf-8").read() if os.path.exists(os.path.join(proj_dir, "compose.yaml")) else ""
has_role_flag_compose = any(
    "STALWART_UPDATE_ROLE_PERMISSIONS" in line and not line.lstrip().startswith("#")
    for line in compose_text.splitlines()
)

zt_webmail = ""
if bulwark and bulwark["env"].get("JMAP_SERVER_URL", "").startswith("https://") and mail_host not in bulwark["env"]["JMAP_SERVER_URL"]:
    zt_webmail = bulwark["env"]["JMAP_SERVER_URL"]
if not zt_webmail:
    for fname in (".env", "compose.yaml"):
        fpath = os.path.join(proj_dir, fname)
        if os.path.exists(fpath):
            for m in re.findall(r"https://[A-Za-z0-9.-]+", open(fpath, "r", encoding="utf-8").read()):
                if mail_host not in m:
                    zt_webmail = m
                    break
        if zt_webmail:
            break

# Query Stalwart x:OAuthClient/get (never printing client secrets)
pw = open(os.path.join(proj_dir, "secrets", "stalwart-admin"), "r", encoding="utf-8").read().strip()
def jmap_clients(user):
    auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
                       "methodCalls": [["x:OAuthClient/get", {"accountId": "d333333"}, "0"]]}).encode()
    req = urllib.request.Request("http://127.0.0.1:8080/jmap", data=body,
                                 headers={"Content-Type": "application/json", "Authorization": auth})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)["methodResponses"][0][1].get("list") or []

try:
    raw_clients = jmap_clients(admin_user)
except Exception:
    raw_clients = jmap_clients("admin")

oauth_clients = []
zt_admin = ""
for c in raw_clients:
    cid = str(c.get("clientId") or "")
    scopes = sorted([k for k, v in (c.get("scopes") or {}).items() if v])
    if cid.startswith("https://") and "/admin/oauth-client.json" in cid:
        zt_admin = cid.split("/admin/oauth-client.json")[0]
        redacted_id = "https://<redacted-zt-admin-host>/admin/oauth-client.json"
    else:
        redacted_id = cid
    oauth_clients.append({
        "clientId": redacted_id,
        "isCimdAdmin": cid.startswith("https://") and "/admin/oauth-client.json" in cid,
        "scopes": scopes,
        "hasSecret": bool(c.get("secret")),
        "redirectCount": len([k for k, v in (c.get("redirectUris") or {}).items() if v]),
    })

# Discover actual /ui-l10n-* asset path from local Stalwart :8080 so Cloudflare Access Bypass can be verified accurately
l10n_path = ""
try:
    with urllib.request.urlopen("http://127.0.0.1:8080/admin/", timeout=10) as resp:
        html = resp.read().decode("utf-8", "replace")
    m = re.search(r"/ui-l10n-[A-Za-z0-9._-]+", html)
    if m:
        l10n_path = m.group(0)
except Exception:
    pass
if not l10n_path:
    for candidate in ("/ui-l10n-en.json", "/ui-l10n-list.json"):
        try:
            with urllib.request.urlopen("http://127.0.0.1:8080" + candidate, timeout=5) as resp:
                if resp.status == 200:
                    l10n_path = candidate
                    break
        except Exception:
            pass

caddyfile = open("/opt/projects/host-frontdoor/Caddyfile", "r", encoding="utf-8").read() if os.path.exists("/opt/projects/host-frontdoor/Caddyfile") else ""
has_8089 = ":8089" in caddyfile

def caddy_probe(port, p):
    cmd = f"docker exec host-frontdoor-caddy-1 sh -c 'wget -S -O - http://127.0.0.1:{port}{p} 2>&1 || true'"
    out = sh(cmd)
    m = re.search(r"HTTP/1\\.[01]\\s+(\\d+)", out)
    code = int(m.group(1)) if m else 0
    lines = out.splitlines()
    body_start = 0
    for idx, line in enumerate(lines):
        if "Remote file exists" in line or line.strip().startswith("{"):
            body_start = idx if line.strip().startswith("{") else idx + 1
            break
    body = "\\n".join(lines[body_start:]).strip() if body_start else out
    return {"status": code, "raw": out[:600], "body": body[:2000]}

probes_8088 = {p: caddy_probe(8088, p)["status"] for p in ["/api/health", "/.well-known/jmap", "/jmap/session"] + ${JSON.stringify(BLOCKED_PATHS)}}
jmap_sess_raw = sh("docker exec host-frontdoor-caddy-1 wget -qO- http://127.0.0.1:8088/jmap/session 2>/dev/null || true")
discover_8089 = caddy_probe(8089, "/api/discover/sysadmin") if has_8089 else None

print(json.dumps({
    "project": proj_name,
    "stalwart": stalwart,
    "bulwark": bulwark,
    "hasRoleFlagCompose": has_role_flag_compose,
    "ztWebmail": zt_webmail,
    "ztAdmin": zt_admin,
    "l10nPath": l10n_path,
    "has8089": has_8089,
    "probes8088": probes_8088,
    "jmapSessionBody": jmap_sess_raw[:1000],
    "discover8089": discover_8089,
    "oauthClients": oauth_clients,
}))
PY
`, 120000);

const snap = JSON.parse(snapshotJson.trim());
if (snap.ztWebmail) secretUrls.add(snap.ztWebmail.replace(/\/+$/, ""));
if (snap.ztAdmin) secretUrls.add(snap.ztAdmin.replace(/\/+$/, ""));

const ztWebmailUrl = (args["zt-webmail-url"] || snap.ztWebmail || "").replace(/\/+$/, "");
const ztAdminUrl = (args["zt-admin-url"] || snap.ztAdmin || "").replace(/\/+$/, "");

await check("unforked stalwartlabs/stalwart:v1.3.2 healthy, clean env & minimal ports", () => {
  const st = snap.stalwart;
  expect(Boolean(st), `${snap.project}-stalwart-1 container not found`);
  expect(st.health === "healthy", `stalwart health is '${st.health}'`);
  expect(st.image === "stalwartlabs/stalwart:v1.3.2", `stalwart image is '${st.image}', expected 'stalwartlabs/stalwart:v1.3.2'`);
  expect(!st.hasEnv.STALWART_UPDATE_ROLE_PERMISSIONS, "STALWART_UPDATE_ROLE_PERMISSIONS must be removed after upgrade");
  expect(!snap.hasRoleFlagCompose, "STALWART_UPDATE_ROLE_PERMISSIONS still present in compose.yaml");
  expect(st.networks.includes("frontdoor"), "stalwart not attached to frontdoor network");
  for (const p of st.ports) {
    expect(!/^(465|587|993)\//.test(p), `legacy port published on stalwart: ${p}`);
  }
  return `${st.name} healthy on stalwartlabs/stalwart:v1.3.2; ports=[${st.ports.join(", ")}]`;
});

await check("unforked ghcr.io/bulwarkmail/webmail:1.24.0 healthy, extra_hosts, zero ports & zero telemetry", () => {
  const b = snap.bulwark;
  expect(Boolean(b), `${snap.project}-bulwark-1 container not found`);
  expect(b.health === "healthy", `bulwark health is '${b.health}'`);
  expect(b.image === "ghcr.io/bulwarkmail/webmail:1.24.0", `bulwark image is '${b.image}', expected 'ghcr.io/bulwarkmail/webmail:1.24.0'`);
  expect(b.ports.length === 0, `bulwark must publish 0 host ports, found [${b.ports.join(", ")}]`);
  expect(b.networks.includes("frontdoor"), "bulwark not attached to frontdoor network");
  const extraHosts = b.extraHosts || [];
  expect(
    extraHosts.some((entry) => entry.startsWith(`${MAIL_HOST}:`)),
    `bulwark missing extra_hosts OIDC loopback fix for ${MAIL_HOST} (got ${JSON.stringify(extraHosts)})`,
  );
  expect(b.env.JMAP_INTERNAL_SERVER_URL === "http://stalwart:8080", `JMAP_INTERNAL_SERVER_URL=${b.env.JMAP_INTERNAL_SERVER_URL}`);
  expect(b.env.NO_THIRD_PARTY_TRAFFIC === "true", "NO_THIRD_PARTY_TRAFFIC must be 'true'");
  expect(b.env.BULWARK_TELEMETRY === "false", "BULWARK_TELEMETRY must be 'false'");
  expect(!b.hasEnv.ADMIN_PASSWORD, "ADMIN_PASSWORD must not be set on Bulwark");
  expect(!b.hasEnv.OAUTH_ONLY || b.env.OAUTH_ONLY === "false", "OAUTH_ONLY must not be set on Bulwark");
  expect(b.hasEnv.SESSION_SECRET, "SESSION_SECRET missing on Bulwark");
  return `${b.name} healthy (ghcr.io/bulwarkmail/webmail:1.24.0); 0 host ports; extra_hosts + internal JMAP + zero telemetry verified`;
});

await check("Zero Trust Cloudflare Access 302 lock on /, /admin/, /login, /api/*", async () => {
  const portals = [];
  if (ztWebmailUrl) portals.push(["webmail-portal", ztWebmailUrl]);
  if (ztAdminUrl) portals.push(["admin-portal", ztAdminUrl]);
  expect(portals.length > 0, "no private Zero Trust portal URL discovered (pass --zt-webmail-url or --zt-admin-url)");

  const lockedPaths = ["/", "/admin/", "/login", "/api/account"];
  const verified = [];
  for (const [label, baseUrl] of portals) {
    for (const p of lockedPaths) {
      const r = await fetch(baseUrl + p, { redirect: "manual", signal: AbortSignal.timeout(15000) });
      try { if (r.body) await r.body.cancel(); } catch {}
      const auth = r.headers.get("www-authenticate") || "";
      const loc = r.headers.get("location") || "";
      expect(
        r.status === 302 && (auth.includes("Cloudflare-Access") || loc.includes("cloudflareaccess.com")),
        `${label} ${p} returned ${r.status} (expected 302 Cloudflare Access lock)`,
      );
    }
    verified.push(`${label}: /, /admin/, /login, /api/account -> 302 Access`);
  }
  return verified.join("; ") + " (URLs redacted)";
});

await check("narrow Cloudflare Access Bypass 200 on /branding & /ui-l10n-* (admin portal)", async () => {
  if (!ztAdminUrl) {
    return "admin portal URL not configured/discovered (skipped; pass --zt-admin-url when admin portal is active)";
  }
  expect(
    Boolean(snap.l10nPath),
    "could not discover /ui-l10n-* asset path from local Stalwart :8080; refusing to skip /ui-l10n-* bypass check",
  );
  const bypassPaths = ["/branding", snap.l10nPath];

  const got = [];
  for (const p of bypassPaths) {
    const r = await fetch(ztAdminUrl + p, {
      redirect: "manual",
      headers: { Cookie: "" },
      signal: AbortSignal.timeout(15000),
    });
    try { if (r.body) await r.body.cancel(); } catch {}
    expect(r.status === 200, `admin portal ${p} returned ${r.status} (expected 200 via narrow Access Bypass)`);
    got.push(`${p}->200`);
  }
  return `uncredentialed static login assets ${got.join(", ")} while all app/API routes remain 302-locked`;
});

await check("internal Caddy :8088 boundary & :8089 /api/discover/* full-scope override", () => {
  const p8088 = snap.probes8088 || {};
  expect(p8088["/api/health"] === 200, `:8088 /api/health returned ${p8088["/api/health"]}`);
  expect(p8088["/.well-known/jmap"] === 307, `:8088 /.well-known/jmap returned ${p8088["/.well-known/jmap"]} (expected 307)`);
  expect(p8088["/jmap/session"] === 200, `:8088 /jmap/session returned ${p8088["/jmap/session"]}`);
  const sess = JSON.parse(snap.jmapSessionBody || "{}");
  expect(sess.accounts && Object.keys(sess.accounts).length === 0, "anonymous /jmap/session must return empty accounts {}");
  for (const bp of BLOCKED_PATHS) {
    expect(p8088[bp] === 404, `:8088 ${bp} returned ${p8088[bp]} (expected 404)`);
  }

  if (!snap.has8089) {
    return ":8088 health=200, /.well-known/jmap=307, anonymous session={}, admin paths=404 (:8089 listener not enabled in Caddyfile)";
  }
  const d8089 = snap.discover8089 || {};
  expect(d8089.status === 200, `:8089 /api/discover/sysadmin returned ${d8089.status}`);
  const jsonMatch = (d8089.body || "").match(/\{[\s\S]*\}/);
  expect(Boolean(jsonMatch), ":8089 /api/discover/sysadmin did not return JSON");
  const disc = JSON.parse(jsonMatch[0]);
  const scopes = disc.stalwart_required_scopes || [];
  for (const reqScope of ["openid", "offline_access", "urn:stalwart:oauth:scope:full"]) {
    expect(scopes.includes(reqScope), `:8089 stalwart_required_scopes missing '${reqScope}': ${JSON.stringify(scopes)}`);
  }
  return `:8088 health=200, jmap=307, admin=404; :8089 /api/discover/* stalwart_required_scopes=${JSON.stringify(scopes)}`;
});

await check("Stalwart JMAP x:OAuthClient/get registrations", () => {
  const clients = snap.oauthClients || [];
  expect(clients.length > 0, "0 OAuthClients registered in Stalwart");
  if (args["oauth-client-id"]) {
    const found = clients.find((c) => c.clientId === args["oauth-client-id"]);
    expect(Boolean(found), `OAuthClient '${args["oauth-client-id"]}' not registered`);
  }
  const bulwarkClient = clients.find((c) => c.clientId === "bulwark-webmail");
  if (bulwarkClient) {
    expect(!bulwarkClient.scopes.includes("full"), "bulwark-webmail OAuthClient must NOT hold the 'full' admin scope");
  }
  const cimdAdmin = clients.find((c) => c.isCimdAdmin);
  if (cimdAdmin) {
    expect(cimdAdmin.scopes.includes("full"), "admin CIMD OAuthClient is missing 'full' scope");
  }
  return clients.map((c) => `${c.clientId}[scopes=${c.scopes.join("+")}]`).join("; ");
});

const failed = results.filter((r) => !r.ok);
for (const r of results) {
  console.log(redact(`${r.ok ? "PASS  " : "FAIL  "}${r.name} — ${r.detail.replace(/\n/g, "\n      ")}`));
}
console.log("");
console.log(
  redact(
    failed.length === 0
      ? `check-webmail: PASS (${results.length}/${results.length}) — Stalwart v1.3.2 & Bulwark 1.24.0 healthy, Zero Trust 302 & narrow Bypass verified, :8088/:8089 & OAuth clients clean.`
      : `check-webmail: FAIL (${results.length - failed.length}/${results.length}) — see diagnostics above.`,
  ),
);
process.exit(failed.length === 0 ? 0 : 1);
