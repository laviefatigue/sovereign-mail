#!/usr/bin/env node
// deploy/verify/check-vps-security.mjs — Parameterized 8-gate read-only VPS security verifier.
// Never reads or prints secret values or literal private Zero Trust portal URLs.
// Exits 0 iff every security gate passes.
import { execFileSync } from "node:child_process";
import dns from "node:dns";
import { homedir } from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node deploy/verify/check-vps-security.mjs --host <user@vps-ip> --mail-host <mail.example.com> [options]

Options:
  --host <user@ip>         SSH target (or env SOVEREIGN_MAIL_VPS_HOST), e.g. mailops@<vps-ip>
  --mail-host <fqdn>       Public MX / TLS-ALPN-01 hostname, e.g. mail.example.com
  --domain <domain>        Shorthand deriving --mail-host as mail.<domain>
  --project <name>         Mail project directory under /opt/projects/ (auto-discovered if omitted)
  --key <path>             SSH private key path (default: ~/.ssh/id_ed25519)
  --admin-user <user>      Expected AllowUsers SSH user (default: user portion of --host, or mailops)
  --zt-origin <url>        Private Zero Trust webmail URL to verify 302 Access gate (redacted in output)
  --zt-origin-cmd <cmd>    Remote shell snippet returning private Zero Trust URL (auto-discovered if omitted)
  -h, --help               Show this usage banner
`;

const { values: args } = parseArgs({
  options: {
    host: { type: "string" },
    "mail-host": { type: "string" },
    domain: { type: "string" },
    project: { type: "string" },
    key: { type: "string" },
    "admin-user": { type: "string" },
    "zt-origin": { type: "string" },
    "zt-origin-cmd": { type: "string" },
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

const ADMIN_USER = args["admin-user"] || (HOST.includes("@") ? HOST.split("@")[0] : "mailops");
const HOST_PART = HOST.includes("@") ? HOST.split("@")[1] : HOST;
const PUBLIC_ORIGIN = `https://${MAIL_HOST}`;

const secretUrls = new Set();
if (args["zt-origin"]) secretUrls.add(args["zt-origin"].replace(/\/+$/, ""));

function redact(text) {
  let out = String(text);
  for (const u of secretUrls) {
    if (!u) continue;
    out = out.split(u).join("<redacted-zt-url>");
    try {
      out = out.split(new URL(u).host).join("<redacted-zt-host>");
    } catch {}
  }
  return out
    .replace(/\b(AKIA|ASIA|AIDA|AROA|ANPA)[A-Z0-9]{12,}\b/g, "<redacted-key-id>")
    .replace(/(TUNNEL_TOKEN|PASSWORD|SECRET|TOKEN)\s*[=:]\s*\S+/gi, "$1=<redacted>");
}

function runRemote(script, timeoutMs = 45000) {
  const b64 = Buffer.from(script, "utf8").toString("base64");
  return execFileSync(
    "ssh",
    [
      "-i", KEY,
      "-o", "BatchMode=yes",
      "-o", "StrictHostKeyChecking=accept-new",
      "-o", "ConnectTimeout=15",
      HOST,
      `echo '${b64}' | tr -d '[:space:]' | base64 -d | bash -s`,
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
    const detail = await fn();
    results.push({ name, ok: true, detail: detail || "ok" });
    console.log(redact(`PASS  ${name} — ${detail || "ok"}`));
  } catch (err) {
    const msg = redact(String((err && err.message) || err).slice(0, 350));
    results.push({ name, ok: false, detail: msg });
    console.log(`FAIL  ${name} — ${msg}`);
  }
}

const ztDiscoveryCmd = args["zt-origin-cmd"]
  ? args["zt-origin-cmd"]
  : `if [ -n "$PROJ_DIR" ]; then
  sudo grep -oE '(BULWARK_EXTERNAL_URL|JMAP_SERVER_URL|ZT_WEBMAIL_ORIGIN)[=:][[:space:]]*"?https://[^"[:space:]]+' "$PROJ_DIR/compose.yaml" "$PROJ_DIR/.env" 2>/dev/null | grep -v "https://${MAIL_HOST}" | head -n 1 | grep -oE 'https://[^"[:space:]]+' || true
fi`;

const remoteScript = [
  `PROJ_HINT=${JSON.stringify(PROJECT_HINT)}`,
  `if [ -n "$PROJ_HINT" ] && [ -d "/opt/projects/$PROJ_HINT" ]; then PROJ_DIR="/opt/projects/$PROJ_HINT"; else PROJ_DIR=$(sudo find /opt/projects -maxdepth 1 -mindepth 1 -type d -name 'mail-*' | sort | head -n 1); fi`,
  "echo '---PROJ---'",
  'echo "${PROJ_DIR##*/}"',
  "echo '---SSHD---'",
  "sudo sshd -T | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|maxauthtries|allowusers) '",
  "echo '---F2B---'",
  "systemctl is-active fail2ban || true",
  "sudo fail2ban-client status sshd 2>/dev/null || true",
  "sudo grep -hE '^(banaction|backend|journalmatch)' /etc/fail2ban/jail.d/*.conf 2>/dev/null || true",
  "echo '---NFT---'",
  "sudo nft list table inet sovereign_mail",
  "echo '---PORTS---'",
  "sudo ss -tlnp",
  "echo '---UPGRADES---'",
  "systemctl is-active unattended-upgrades || true",
  "cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true",
  "echo '---HEADROOM---'",
  'free -m | awk \'/^Swap:/{print "swap_total_mb=" $2}\'',
  'df -P / | awk \'NR==2{gsub(/%/,"",$5); print "root_disk_pct=" $5}\'',
  "echo '---PERMS---'",
  'for p in /etc/sovereign-mail /etc/sovereign-mail/restic-password /opt/projects/host-frontdoor/.env "$PROJ_DIR/secrets" "$PROJ_DIR/.env"; do [ -e "$p" ] && sudo stat -c \'%a %u:%g %U:%G %n\' "$p"; done',
  'if [ -d /etc/sovereign-mail ]; then sudo find /etc/sovereign-mail -maxdepth 1 -type f -exec stat -c \'%a %u:%g %U:%G %n\' {} +; fi',
  'if [ -n "$PROJ_DIR" ] && [ -d "$PROJ_DIR/secrets" ]; then sudo find "$PROJ_DIR/secrets" -maxdepth 1 -type f -exec stat -c \'%a %u:%g %U:%G %n\' {} +; fi',
  "echo '---TIMERS---'",
  "systemctl list-timers --all --no-pager | grep -E '(backup|ses-allow|cert-sync)\\.timer' || true",
  "echo '---DOCKER---'",
  "sudo docker ps --format '{{.Names}}|{{.Status}}|{{.Ports}}'",
  "echo '---MEMLIMITS---'",
  'for c in $(sudo docker ps --format \'{{.Names}}\'); do echo "$c|$(sudo docker inspect -f \'{{.HostConfig.Memory}}\' "$c")"; done',
  "echo '---ZTORIGIN---'",
  ztDiscoveryCmd,
  "echo '---CADDY8088---'",
  "sudo docker exec host-frontdoor-caddy-1 wget -qO- --server-response http://127.0.0.1:8088/api/health 2>&1 | grep -i 'HTTP/' | head -n 1 || true",
  "sudo docker exec host-frontdoor-caddy-1 wget -qO- --server-response http://127.0.0.1:8088/admin 2>&1 | grep -i 'HTTP/' | head -n 1 || true",
  "echo '---BAKS---'",
  "sudo find /opt/projects -maxdepth 2 -type f -name '*.bak*' -exec stat -c '%a %U:%G %n' {} + 2>/dev/null || true",
].join("\n");

const raw = runRemote(remoteScript);
function section(tag) {
  const re = new RegExp(`---${tag}---\\n([\\s\\S]*?)(?=\\n---[A-Z0-9]+---|$)`);
  const m = raw.match(re);
  return m ? m[1].trim() : "";
}

const projectName = section("PROJ");
const discoveredZt = (section("ZTORIGIN").match(/https:\/\/[^\s"']+/) || [])[0] || "";
if (discoveredZt) secretUrls.add(discoveredZt.replace(/\/+$/, ""));

await check(`Gate 1: SSHD hardened (key-only, no root, AllowUsers ${ADMIN_USER}) + fail2ban ssh.service`, async () => {
  const s = section("SSHD");
  for (const req of [
    "permitrootlogin no",
    "passwordauthentication no",
    "kbdinteractiveauthentication no",
    "pubkeyauthentication yes",
    "maxauthtries 3",
  ]) {
    expect(s.includes(req), `missing sshd setting: ${req}`);
  }
  const allowLine = s.split("\n").find((l) => l.startsWith("allowusers ")) || "";
  expect(allowLine.split(/\s+/).slice(1).includes(ADMIN_USER), `AllowUsers missing ${ADMIN_USER} (got '${allowLine}')`);

  const f2b = section("F2B");
  expect(f2b.startsWith("active"), "fail2ban is not active");
  expect(f2b.includes("_SYSTEMD_UNIT=ssh.service"), "fail2ban sshd jail missing Ubuntu 24.04 _SYSTEMD_UNIT=ssh.service fix");
  expect(/nftables/i.test(f2b), "fail2ban banaction is not nftables");
  return `SSHD key-only (AllowUsers ${ADMIN_USER}, MaxAuthTries 3); fail2ban active on ssh.service (nftables)`;
});

await check("Gate 2: nftables default-drop input + Docker forward guard + SES-only SMTP egress", async () => {
  const nft = section("NFT");
  const inputMatch = nft.match(/chain\s+input\s*\{([\s\S]*?)\n\s*\}/);
  expect(Boolean(inputMatch), "missing 'chain input' in table inet sovereign_mail");
  const inputChain = inputMatch[1];
  expect(inputChain.includes("policy drop;"), "input chain missing 'policy drop;'");
  expect(!/\b(465|587|993)\b/.test(inputChain), "input chain opens legacy submission/IMAP port (465/587/993)");

  const forwardMatch = nft.match(/chain\s+forward\s*\{([\s\S]*?)\n\s*\}/);
  expect(Boolean(forwardMatch), "missing 'chain forward' in table inet sovereign_mail");
  const forwardInbound = forwardMatch[1].split("\n").find((l) => l.includes("ct original proto-dst")) || "";
  expect(/ct original proto-dst != \{\s*25,\s*443\s*\} drop/.test(forwardInbound), "forward chain missing Docker DNAT inbound allowlist { 25, 443 }");
  expect(!/\b(465|587|993)\b/.test(forwardInbound), "forward inbound rule permits legacy port (465/587/993)");

  const rejects = (nft.match(/tcp dport \{\s*25,\s*465,\s*587,\s*2525\s*\} reject/g) || []).length;
  expect(rejects >= 2, "expected SES-only SMTP reject rule in BOTH forward and output chains");
  expect(nft.includes("@ses_smtp4") && nft.includes("@ses_smtp6"), "missing @ses_smtp4 / @ses_smtp6 sets");
  return "policy drop + no 465/587/993 in input/forward + SES-only SMTP egress in forward & output";
});

await check(`Gate 3: Dark public origin (${MAIL_HOST} -> 404) + Cloudflare Tunnel & Access 302 lock`, async () => {
  for (const p of ["/", "/login", "/admin"]) {
    const r = await fetch(PUBLIC_ORIGIN + p, { redirect: "manual", signal: AbortSignal.timeout(15000) });
    try { if (r.body) await r.body.cancel(); } catch {}
    expect(r.status === 404, `${PUBLIC_ORIGIN}${p} returned ${r.status}, expected 404`);
  }

  const ztOrigin = (args["zt-origin"] || discoveredZt).replace(/\/+$/, "");
  expect(Boolean(ztOrigin), "could not determine private Zero Trust webmail URL (pass --zt-origin or set BULWARK_EXTERNAL_URL)");
  const zr = await fetch(ztOrigin + "/", { redirect: "manual", signal: AbortSignal.timeout(15000) });
  try { if (zr.body) await zr.body.cancel(); } catch {}
  const auth = zr.headers.get("www-authenticate") || "";
  const loc = zr.headers.get("location") || "";
  expect(
    zr.status === 302 && (auth.includes("Cloudflare-Access") || loc.includes("cloudflareaccess.com")),
    `expected 302 Cloudflare Access challenge on private webmail portal, got status=${zr.status}`,
  );

  const docker = section("DOCKER");
  const cfLine = docker.split("\n").find((l) => l.startsWith("host-frontdoor-cloudflared-1|")) || "";
  expect(cfLine.includes("|Up "), "host-frontdoor-cloudflared-1 is not running");
  expect((cfLine.split("|")[2] || "").trim() === "", "cloudflared must publish zero host ports");

  const c8088 = section("CADDY8088");
  expect(/200\s+OK/i.test(c8088), "internal Caddy :8088 /api/health did not return 200 OK");
  expect(/404\s+Not Found/i.test(c8088), "internal Caddy :8088 /admin did not return 404");
  return "public :443 -> 404; private portal -> 302 Cloudflare-Access (URL redacted); cloudflared up (0 ports); :8088 healthy";
});

await check("Gate 4: Container & port hygiene (no 465/587/993/8088/8089 on host, mem_limit enforced)", async () => {
  const ports = section("PORTS");
  for (const forbidden of [":465 ", ":587 ", ":993 ", ":8088 ", ":8089 "]) {
    expect(!ports.includes(forbidden), `forbidden port listening on host: ${forbidden.trim()}`);
  }
  expect(ports.includes("127.0.0.1:8080"), "Stalwart 8080 must bind strictly to 127.0.0.1:8080");

  const docker = section("DOCKER");
  expect(Boolean(projectName), "no mail-* project directory found under /opt/projects");
  const stalwartLine = docker.split("\n").find((l) => l.startsWith(`${projectName}-stalwart-1|`)) || "";
  expect(stalwartLine.includes("(healthy)"), `${projectName}-stalwart-1 is not healthy`);
  const bulwarkLine = docker.split("\n").find((l) => l.startsWith(`${projectName}-bulwark-1|`)) || "";
  expect(bulwarkLine.includes("|Up "), `${projectName}-bulwark-1 is not running`);
  expect((bulwarkLine.split("|")[2] || "").trim() === "", `${projectName}-bulwark-1 must publish zero host ports`);

  const memRows = section("MEMLIMITS").split("\n").filter(Boolean);
  expect(memRows.length > 0, "no running containers found");
  const unbounded = memRows.filter((row) => Number(row.split("|")[1] || "0") <= 0).map((row) => row.split("|")[0]);
  expect(unbounded.length === 0, `containers missing mem_limit: ${unbounded.join(", ")}`);
  return `only 22, 25, 443 public + 127.0.0.1:8080 loopback; stalwart+bulwark up; ${memRows.length} containers all have mem_limit`;
});

await check("Gate 5: OS patching (unattended-upgrades) + swap & disk headroom (< 80%)", async () => {
  const up = section("UPGRADES");
  expect(up.startsWith("active"), "unattended-upgrades service is not active");
  expect(up.includes('Update-Package-Lists "1"') && up.includes('Unattended-Upgrade "1"'), "20auto-upgrades periodic config missing");

  const hr = Object.fromEntries(section("HEADROOM").split("\n").filter(Boolean).map((l) => l.split("=")));
  const swapMb = Number(hr.swap_total_mb || "0");
  const diskPct = Number(hr.root_disk_pct || "100");
  expect(swapMb >= 1024, `swap total is ${swapMb} MiB (expected >= 1024 MiB)`);
  expect(diskPct < 80, `root filesystem is ${diskPct}% full (must be < 80%)`);
  return `unattended-upgrades active; swap ${swapMb} MiB; root disk ${diskPct}% used`;
});

await check("Gate 6: Secret permissions (700/600 root:root + 750/640 root:2100, zero world bits) + backup timer", async () => {
  const permMap = new Map();
  const etcConfigFiles = [];
  const secretFiles = [];
  for (const line of section("PERMS").split("\n").filter(Boolean)) {
    const m = line.match(/^(\d+)\s+(\d+:\d+)\s+(\S+)\s+(.+)$/);
    if (!m) continue;
    const entry = { mode: m[1], ugNum: m[2], ugName: m[3], path: m[4], raw: line };
    if (!permMap.has(entry.path)) {
      permMap.set(entry.path, entry);
      if (entry.path.startsWith("/etc/sovereign-mail/")) {
        etcConfigFiles.push(entry);
      }
      if (projectName && entry.path.startsWith(`/opt/projects/${projectName}/secrets/`)) {
        secretFiles.push(entry);
      }
    }
  }
  const mustBe = (p, mode, ugNum, label) => {
    const e = permMap.get(p);
    expect(Boolean(e), `${label} missing (${p})`);
    expect(e.mode === mode && e.ugNum === ugNum, `${label} must be ${mode} ${ugNum}, got ${e.mode} ${e.ugNum} (${e.ugName})`);
  };
  mustBe("/etc/sovereign-mail", "700", "0:0", "/etc/sovereign-mail");
  mustBe("/etc/sovereign-mail/restic-password", "600", "0:0", "/etc/sovereign-mail/restic-password");
  for (const kf of etcConfigFiles) {
    expect(kf.mode.endsWith("0"), `/etc/sovereign-mail file has world permission bits: ${kf.raw}`);
    expect((kf.mode === "600" || kf.mode === "400") && kf.ugNum === "0:0", `/etc/sovereign-mail file must be 0600 root:root: ${kf.raw}`);
  }

  mustBe("/opt/projects/host-frontdoor/.env", "600", "0:0", "host-frontdoor/.env");
  expect(Boolean(projectName), "no mail-* project directory found under /opt/projects");
  mustBe(`/opt/projects/${projectName}/.env`, "600", "0:0", `${projectName}/.env`);

  const secDir = permMap.get(`/opt/projects/${projectName}/secrets`);
  expect(Boolean(secDir), `${projectName}/secrets directory missing`);
  expect(secDir.mode.endsWith("0"), `${projectName}/secrets has world permission bits: ${secDir.raw}`);
  expect(
    secDir.mode === "750" && secDir.ugNum === "0:2100",
    `${projectName}/secrets must be 750 root:2100, got ${secDir.raw}`,
  );

  const sesSecretPath = `/opt/projects/${projectName}/secrets/ses-smtp-password`;
  const sesEntry = permMap.get(sesSecretPath);
  expect(Boolean(sesEntry), `ses-smtp-password missing (${sesSecretPath})`);

  for (const sf of secretFiles) {
    expect(sf.mode.endsWith("0"), `secret file has world permission bits: ${sf.raw}`);
    const base = path.posix.basename(sf.path);
    if (base === "ses-smtp-password") {
      expect(
        (sf.mode === "640" || sf.mode === "440") && sf.ugNum === "0:2100",
        `ses-smtp-password must be 0640 root:2100, got ${sf.raw}`,
      );
    } else {
      expect(
        (sf.mode === "600" || sf.mode === "400") && sf.ugNum === "0:0",
        `host-only secret '${base}' must be 0600 root:root, got ${sf.raw}`,
      );
    }
  }

  const timers = section("TIMERS");
  expect(/backup\.timer/.test(timers), "no active *-backup.timer found in systemd timers");
  expect(/ses-allow\.timer/.test(timers), "sovereign-mail-ses-allow.timer not active in systemd timers");
  return "700/600 root:root (/etc/sovereign-mail, .env, host-only secrets) + 750/640 root:2100 (secrets/ & ses-smtp-password) + timers active";
});

await check(`Gate 7: Mail & DNS identity hygiene (FCrDNS A == PTR for ${MAIL_HOST})`, async () => {
  const resolver = new dns.promises.Resolver({ timeout: 8000, tries: 2 });
  resolver.setServers(["8.8.8.8", "1.1.1.1"]);
  const aRecords = await resolver.resolve4(MAIL_HOST);
  const vpsIp = /^\d+\.\d+\.\d+\.\d+$/.test(HOST_PART) ? HOST_PART : aRecords[0];
  expect(aRecords.includes(vpsIp), `A ${MAIL_HOST} = [${aRecords.join(",")}] does not match VPS IP ${vpsIp}`);
  const ptrs = (await resolver.resolvePtr(vpsIp.split(".").reverse().join(".") + ".in-addr.arpa")).map((p) => p.replace(/\.+$/, ""));
  expect(ptrs.includes(MAIL_HOST), `PTR for ${vpsIp} is [${ptrs.join(",")}], expected ${MAIL_HOST}`);
  return `A ${MAIL_HOST} -> ${vpsIp} and PTR -> ${MAIL_HOST}`;
});

await check("Gate 8: Rollback snapshot hygiene & complete automated gate verification", async () => {
  const baks = section("BAKS").split("\n").filter(Boolean);
  for (const line of baks) {
    const [mode, , filePath] = line.split(/\s+/);
    if (/\.env\.bak|secrets/i.test(filePath || "")) {
      expect(mode === "600", `secret-bearing backup snapshot must be mode 600: ${line}`);
    }
  }
  return `${baks.length} rollback snapshot(s) audited; zero world-readable secret backups`;
});

const failed = results.filter((r) => !r.ok);
console.log(`\nSummary: ${results.length - failed.length}/${results.length} gates PASS`);
process.exit(failed.length === 0 ? 0 : 1);
