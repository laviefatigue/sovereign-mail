#!/usr/bin/env node
// deploy/verify/check-identity.mjs — Parameterized read-only mail DNS, FCrDNS, TLS & DNSBL identity verifier.
// Verifies:
//   1. Forward DNS: A mail.<domain> matches VPS IPv4 across 8.8.8.8 & 1.1.1.1
//   2. Authoritative FCrDNS: PTR == mail.<domain>. at every authoritative NS of the /24 reverse zone
//   3. IPv6 consistency: no AAAA -> clean IPv4-only MX; AAAA present -> IPv6 PTR must match
//   4. Live SMTP port 25 banner starts with "220 mail.<domain>"
//   5. TLS certificates on :443 and :25 STARTTLS match mail.<domain> with > min-cert-days (default 14d) left
//   6. Stalwart JMAP x:SystemSettings/get defaultHostname & defaultCertificateId match mail.<domain>
//   7. 9/9 DNSBLs clean (Spamhaus queried via VPS non-public resolver)
//   8. Optional --decommissioned <domain[,domain...]>: RFC 7505 Null MX (0 .) + SPF -all + DMARC p=reject
// Never prints secrets. Exits 0 iff all checks pass.
import { execFileSync } from "node:child_process";
import dns from "node:dns";
import net from "node:net";
import { homedir } from "node:os";
import path from "node:path";
import tls from "node:tls";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node deploy/verify/check-identity.mjs --host <user@vps-ip> --mail-host <mail.example.com> [options]

Options:
  --host <user@ip>            SSH target (or env SOVEREIGN_MAIL_VPS_HOST)
  --mail-host <fqdn>          Mail MX hostname, e.g. mail.example.com
  --domain <domain>           Shorthand deriving --mail-host as mail.<domain>
  --ip <ipv4>                 Expected VPS IPv4 (defaults to IP in --host or resolved A record)
  --project <name>            Mail project name under /opt/projects/ (auto-discovered if omitted)
  --key <path>                SSH private key path (default: ~/.ssh/id_ed25519)
  --admin-user <user>         Stalwart JMAP admin principal (default: sysadmin@<mail-host>, fallback admin)
  --min-cert-days <days>      Minimum remaining TLS certificate validity in days (default: 14)
  --decommissioned <domains>  Comma-separated retired domain(s) to verify RFC 7505 Null MX + SPF -all + DMARC p=reject
  -h, --help                  Show this usage banner
`;

const { values: args } = parseArgs({
  options: {
    host: { type: "string" },
    "mail-host": { type: "string" },
    domain: { type: "string" },
    ip: { type: "string" },
    project: { type: "string" },
    key: { type: "string" },
    "admin-user": { type: "string" },
    "min-cert-days": { type: "string" },
    decommissioned: { type: "string", multiple: true },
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
const MIN_DAYS = Number(args["min-cert-days"] || "14");
const DECOMMISSIONED = (args.decommissioned || [])
  .flatMap((s) => s.split(","))
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

if (!HOST || !MAIL_HOST) {
  console.error("ERROR: --host and --mail-host (or --domain) are required.\n\n" + USAGE);
  process.exit(2);
}

const HOST_PART = HOST.includes("@") ? HOST.split("@")[1] : HOST;
const ADMIN_USER = args["admin-user"] || `sysadmin@${MAIL_HOST}`;
const DNSBLS = [
  "zen.spamhaus.org",
  "b.barracudacentral.org",
  "bl.spamcop.net",
  "dnsbl-1.uceprotect.net",
  "dnsbl-2.uceprotect.net",
  "dnsbl-3.uceprotect.net",
  "dnsbl.dronebl.org",
  "psbl.surriel.com",
  "all.s5h.net",
];
const PUB_RESOLVERS = ["8.8.8.8", "1.1.1.1"];

function resolverWith(servers) {
  const r = new dns.promises.Resolver({ timeout: 8000, tries: 2 });
  r.setServers(servers);
  return r;
}

function runRemote(script, timeoutMs = 90000, asRoot = false) {
  const b64 = Buffer.from(script, "utf8").toString("base64");
  return execFileSync(
    "ssh",
    [
      "-i", KEY,
      "-o", "BatchMode=yes",
      "-o", "StrictHostKeyChecking=accept-new",
      "-o", "ConnectTimeout=15",
      HOST,
      `echo '${b64}' | tr -d '[:space:]' | base64 -d | ${asRoot ? "sudo bash -s" : "bash -s"}`,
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
    results.push({ name, ok: false, detail: (s.trim() || String((err && err.message) || err)).slice(0, 650) });
  }
}

const IPV4 = args.ip || (/^\d+\.\d+\.\d+\.\d+$/.test(HOST_PART)
  ? HOST_PART
  : (await resolverWith(PUB_RESOLVERS).resolve4(HOST_PART))[0]);
const octets = IPV4.split(".");
const REVZONE = `${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`;
const REV4 = `${octets[3]}.${REVZONE}`;

function certOf(sock) {
  const c = sock.getPeerCertificate();
  sock.destroy();
  const cnArr = (c.subject || {}).CN;
  const cn = Array.isArray(cnArr) ? String(cnArr[0]) : String(cnArr || "");
  const sans = String(c.subjectaltname || "");
  const validTo = new Date(c.valid_to);
  return { cn, sans, daysLeft: Math.round((validTo.getTime() - Date.now()) / 86400000) };
}

function tlsProbe(port, { sni = null, starttls = false } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: IPV4, port });
    let stage = "banner";
    let buf = "";
    let done = false;
    const to = setTimeout(() => fail(new Error("timeout on port " + port)), 20000);
    const fail = (e) => {
      if (!done) {
        done = true;
        clearTimeout(to);
        socket.destroy();
        reject(e);
      }
    };
    const finish = (cert) => {
      if (!done) {
        done = true;
        clearTimeout(to);
        resolve(cert);
      }
    };
    socket.on("error", fail);
    if (!starttls) {
      const t = tls.connect({ socket, servername: sni || undefined, rejectUnauthorized: false }, () => finish(certOf(t)));
      t.on("error", fail);
      return;
    }
    socket.on("data", (d) => {
      buf += d.toString("utf8");
      if (stage === "banner") {
        if (!buf.includes("\r\n")) return;
        if (!buf.startsWith("220")) return fail(new Error("bad SMTP banner: " + buf.trim().slice(0, 120)));
        stage = "ehlo";
        socket.write("EHLO check.identity\r\n");
        buf = "";
        return;
      }
      if (stage === "ehlo") {
        if (!/(^|\r\n)250 [^\r\n]*\r\n$/.test(buf)) return;
        if (!/STARTTLS/i.test(buf)) return fail(new Error("STARTTLS not advertised on port " + port));
        stage = "starttls";
        socket.write("STARTTLS\r\n");
        buf = "";
        return;
      }
      if (!buf.includes("\r\n")) return;
      if (!buf.startsWith("220")) return fail(new Error("STARTTLS refused: " + buf.trim().slice(0, 120)));
      socket.removeAllListeners("data");
      const t = tls.connect({ socket, servername: sni || undefined, rejectUnauthorized: false }, () => finish(certOf(t)));
      t.on("error", fail);
    });
  });
}

function smtpBanner(port) {
  return new Promise((resolve, reject) => {
    const s = net.connect({ host: IPV4, port });
    const to = setTimeout(() => {
      s.destroy();
      reject(new Error("timeout on port " + port));
    }, 15000);
    s.on("error", (e) => {
      clearTimeout(to);
      reject(e);
    });
    s.on("data", (d) => {
      clearTimeout(to);
      s.write("QUIT\r\n");
      s.destroy();
      resolve(d.toString("utf8").split("\r\n")[0]);
    });
  });
}

await check(`forward DNS A ${MAIL_HOST} == ${IPV4} (8.8.8.8 + 1.1.1.1)`, async () => {
  const perSrv = {};
  for (const srv of PUB_RESOLVERS) {
    perSrv[srv] = (await resolverWith([srv]).resolve4(MAIL_HOST)).join(",");
  }
  expect(Object.values(perSrv).every((v) => v.split(",").includes(IPV4)), "A mismatch: " + JSON.stringify(perSrv));
  return Object.entries(perSrv).map(([k, v]) => `${k}=${v}`).join(" ");
});

await check(`authoritative FCrDNS PTR ${IPV4} == ${MAIL_HOST}. across all NS of ${REVZONE}`, async () => {
  let nsPtrs = [];
  let mode = "node-direct";
  try {
    const nsNames = await resolverWith(PUB_RESOLVERS).resolveNs(REVZONE);
    expect(nsNames.length > 0, "no NS records for " + REVZONE);
    for (const name of nsNames) {
      const nsIp = (await resolverWith(PUB_RESOLVERS).resolve4(name))[0];
      const ptr = await resolverWith([nsIp]).resolvePtr(REV4);
      nsPtrs.push(`${name} (${nsIp}) -> ${ptr.join(",")}`);
    }
  } catch {
    mode = "ssh-dig-fallback";
    const out = runRemote(`
for ns in $(dig +short NS ${REVZONE} +time=3 +tries=1); do
  echo "$ns -> $(dig +short PTR ${REV4} @$ns +time=3 +tries=1 | tr '\\n' ' ')"
done
`, 60000, false);
    nsPtrs = out.split("\n").map((l) => l.trim()).filter(Boolean);
  }
  expect(
    nsPtrs.length > 0 &&
      nsPtrs.every((l) => String(l.split("->")[1] || "").trim().replace(/\.+$/, "") === MAIL_HOST),
    "authoritative PTR mismatch: " + JSON.stringify(nsPtrs),
  );
  return `mode=${mode}; ${nsPtrs.join("; ")}`;
});

await check("IPv6 consistency (no AAAA -> IPv4-only MX; AAAA present -> PTR6 must match)", async () => {
  let aaaa = null;
  try {
    aaaa = await resolverWith(["8.8.8.8"]).resolve6(MAIL_HOST);
  } catch (e) {
    if (e.code !== "ENODATA" && e.code !== "ENOTFOUND") throw e;
  }
  if (!aaaa || aaaa.length === 0) {
    return `no AAAA record on ${MAIL_HOST} -> clean IPv4-only MX posture`;
  }
  const out = runRemote(`dig +short PTR -x ${aaaa[0]} @8.8.8.8 +time=3 +tries=1 | tr '\\n' ' '`, 45000, false).trim();
  expect(out.split(/\s+/).map((s) => s.replace(/\.+$/, "")).includes(MAIL_HOST), `IPv6 PTR for ${aaaa[0]} is '${out}', expected ${MAIL_HOST}`);
  return `AAAA ${aaaa.join(",")} -> PTR ${out}`;
});

await check(`live SMTP port 25 banner starts '220 ${MAIL_HOST}'`, async () => {
  let banner;
  try {
    banner = await smtpBanner(25);
  } catch (e) {
    const local = runRemote(
      "python3 -c \"import socket;s=socket.create_connection(('127.0.0.1',25),timeout=10);print(s.recv(256).decode('utf-8','replace').split('\\r\\n')[0])\"",
      45000,
      false,
    ).trim();
    banner = `${local} (vps-local fallback; workstation outbound TCP/25 filtered: ${e.message})`;
  }
  expect(banner.startsWith(`220 ${MAIL_HOST}`), "unexpected SMTP banner: " + banner);
  return banner;
});

await check(`TLS certificates on :443 and :25-STARTTLS match ${MAIL_HOST} (> ${MIN_DAYS}d left)`, async () => {
  const parts = [];
  const c443 = await tlsProbe(443, { sni: MAIL_HOST });
  expect(c443.cn === MAIL_HOST || c443.sans.includes(`DNS:${MAIL_HOST}`), `port 443 cert mismatch: CN=${c443.cn} SAN=${c443.sans}`);
  expect(c443.daysLeft > MIN_DAYS, `port 443 cert expires in ${c443.daysLeft}d (min ${MIN_DAYS}d)`);
  parts.push(`443: CN=${c443.cn} (${c443.daysLeft}d)`);

  try {
    const c25 = await tlsProbe(25, { sni: MAIL_HOST, starttls: true });
    expect(c25.cn === MAIL_HOST || c25.sans.includes(`DNS:${MAIL_HOST}`), `port 25-STARTTLS cert mismatch: CN=${c25.cn}`);
    expect(c25.daysLeft > MIN_DAYS, `port 25-STARTTLS cert expires in ${c25.daysLeft}d (min ${MIN_DAYS}d)`);
    parts.push(`25-STARTTLS: CN=${c25.cn} (${c25.daysLeft}d)`);
  } catch (e) {
    const out = runRemote(
      `echo | timeout 20 openssl s_client -connect 127.0.0.1:25 -starttls smtp -servername ${JSON.stringify(MAIL_HOST)} 2>/dev/null | openssl x509 -noout -subject -enddate -ext subjectAltName`,
      60000,
      false,
    );
    const cn = ((out.match(/CN\s*=\s*([^\s,/]+)/) || [])[1] || "").trim();
    const na = ((out.match(/notAfter=(.*)/) || [])[1] || "").trim();
    const days = Math.round((new Date(na).getTime() - Date.now()) / 86400000);
    expect(cn === MAIL_HOST || out.includes(`DNS:${MAIL_HOST}`), `port 25-STARTTLS local openssl mismatch: CN='${cn}' (${e.message})`);
    expect(days > MIN_DAYS, `port 25-STARTTLS cert expires in ${days}d`);
    parts.push(`25-STARTTLS (vps-local openssl): CN=${cn} (${days}d)`);
  }
  return parts.join("; ");
});

await check("Stalwart JMAP x:SystemSettings/get defaultHostname & defaultCertificateId", () => {
  const out = runRemote(`
set -euo pipefail
HINT=${JSON.stringify(PROJECT_HINT)}
if [ -n "$HINT" ] && [ -d "/opt/projects/$HINT" ]; then
  P="/opt/projects/$HINT"
else
  P=$(find /opt/projects -maxdepth 1 -mindepth 1 -type d -name 'mail-*' | sort | head -n 1)
fi
python3 - "$P/secrets/stalwart-admin" ${JSON.stringify(ADMIN_USER)} <<'PY'
import base64, json, sys, urllib.request
pw = open(sys.argv[1], "r", encoding="utf-8").read().strip()
preferred_user = sys.argv[2]

def call(user):
    auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    body = json.dumps({
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": [
            ["x:SystemSettings/get", {"accountId": "d333333"}, "0"],
            ["x:Certificate/get", {"accountId": "d333333"}, "1"],
        ],
    }).encode()
    req = urllib.request.Request("http://127.0.0.1:8080/jmap", data=body, headers={"Content-Type": "application/json", "Authorization": auth})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)

try:
    d = call(preferred_user)
except Exception:
    d = call("admin")

settings = (d["methodResponses"][0][1].get("list") or [{}])[0]
certs = d["methodResponses"][1][1].get("list") or []
cert_map = {c.get("id"): list((c.get("subjectAlternativeNames") or {}).keys()) for c in certs}
print(json.dumps({
    "defaultHostname": settings.get("defaultHostname"),
    "defaultCertificateId": settings.get("defaultCertificateId"),
    "certSans": cert_map.get(settings.get("defaultCertificateId")) or [],
}))
PY
`, 90000, true);
  const info = JSON.parse(out.trim());
  expect(info.defaultHostname === MAIL_HOST, `defaultHostname is '${info.defaultHostname}', expected '${MAIL_HOST}'`);
  expect(Boolean(info.defaultCertificateId), "defaultCertificateId is empty");
  expect(
    info.certSans.length === 0 || info.certSans.includes(MAIL_HOST),
    `defaultCertificateId ${info.defaultCertificateId} SANs [${info.certSans.join(",")}] do not include ${MAIL_HOST}`,
  );
  return `defaultHostname=${info.defaultHostname}; defaultCertificateId=${info.defaultCertificateId}`;
});

await check(`9/9 DNSBLs clean for ${IPV4}`, () => {
  const revIp = octets.slice().reverse().join(".");
  const out = runRemote(`
VPS_NS=$(resolvectl dns 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' | grep -Ev '^(127\\.|8\\.8\\.|1\\.1\\.|9\\.9\\.)' | head -n 1 || true)
if [ -z "$VPS_NS" ]; then
  VPS_NS=$(awk '/^nameserver/{print $2}' /etc/resolv.conf | grep -Ev '^(127\\.|8\\.8\\.|1\\.1\\.)' | head -n 1 || echo "8.8.8.8")
fi
for z in ${DNSBLS.join(" ")}; do
  case "$z" in zen.spamhaus.org) srv="$VPS_NS" ;; *) srv="8.8.8.8" ;; esac
  full=$(dig ${revIp}."$z" @"$srv" +time=3 +tries=1 2>/dev/null || true)
  st=$(printf '%s\\n' "$full" | grep -o 'status: [A-Z]*' | head -n 1 | cut -d' ' -f2)
  ans=$(printf '%s\\n' "$full" | sed -n '/ANSWER SECTION:/,/^;;/p' | grep -v '^;;' | grep -v '^$' | awk '{print $NF}' | tr '\\n' ' ')
  # Report Spamhaus open-resolver policy refusals (127.255.255.252/254/255) honestly as UNVERIFIED(open-resolver)
  if [ "$z" = "zen.spamhaus.org" ] && printf '%s' "$ans" | grep -qE '^127\\.255\\.255\\.(252|254|255)[[:space:]]*$'; then
    st="UNVERIFIED(open-resolver)"
  fi
  echo "$z|$st|$ans"
done
`, 120000, false);
  const rows = out.split("\n").map((l) => l.trim()).filter((l) => l.includes("|")).map((l) => l.split("|"));
  expect(rows.length === DNSBLS.length, `expected ${DNSBLS.length} DNSBL rows, got ${rows.length}`);
  const bad = rows.filter(([, st, ans]) => !(st === "NXDOMAIN" || (st === "NOERROR" && !(ans || "").trim())));
  expect(
    bad.length === 0,
    "DNSBL listed or unverified: " + bad.map(([z, st, ans]) => `${z}:${st}${ans && ans.trim() ? "(" + ans.trim() + ")" : ""}`).join(", "),
  );
  return rows.map(([z, st]) => `${z}:clean(${st})`).join("; ");
});

for (const retired of DECOMMISSIONED) {
  await check(`decommissioned domain ${retired}: RFC 7505 Null MX + SPF -all + DMARC p=reject`, async () => {
    const r = resolverWith(PUB_RESOLVERS);
    const mx = await r.resolveMx(retired);
    expect(
      mx.length === 1 && mx[0].priority === 0 && (mx[0].exchange === "" || mx[0].exchange === "."),
      `expected RFC 7505 Null MX (0 .), got ${JSON.stringify(mx)}`,
    );
    const txts = (await r.resolveTxt(retired)).map((chunks) => chunks.join(""));
    const spf = txts.filter((t) => /^v=spf1\b/i.test(t));
    expect(spf.length === 1 && spf[0].trim().toLowerCase() === "v=spf1 -all", `expected 'v=spf1 -all', got ${JSON.stringify(spf)}`);

    const dmarcTxts = (await r.resolveTxt(`_dmarc.${retired}`)).map((chunks) => chunks.join(""));
    const dmarc = dmarcTxts.find((t) => /^v=DMARC1\b/i.test(t)) || "";
    expect(/\bp=reject\b/i.test(dmarc), `expected DMARC p=reject on _dmarc.${retired}, got '${dmarc}'`);
    return `MX '0 .'; SPF 'v=spf1 -all'; DMARC '${dmarc}'`;
  });
}

const failed = results.filter((r) => !r.ok);
for (const r of results) {
  console.log(`${r.ok ? "PASS  " : "FAIL  "}${r.name} — ${r.detail.replace(/\n/g, "\n      ")}`);
}
console.log("");
console.log(
  failed.length === 0
    ? `check-identity: PASS (${results.length}/${results.length}) — FCrDNS, SMTP banner, TLS :443/:25-STARTTLS, Stalwart SystemSettings, and DNSBLs clean.`
    : `check-identity: FAIL (${results.length - failed.length}/${results.length}) — see diagnostics above.`,
);
process.exit(failed.length === 0 ? 0 : 1);
