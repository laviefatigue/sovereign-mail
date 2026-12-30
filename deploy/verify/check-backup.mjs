#!/usr/bin/env node
// deploy/verify/check-backup.mjs — Parameterized read-only encrypted backup & restore drill verifier.
// Verifies:
//   1. Latest local restic snapshot is < max-age-hours (default 24h)
//   2. /var/cache/restic exists and last backup service run logged ZERO cache warnings
//   3. Off-site Cloudflare R2 mirror status (enforced if /etc/sovereign-mail/backup-r2.env exists or --require-r2)
//   4. Non-destructive restore-test.sh exits 0 with RocksDB "CURRENT present: 1" and restored config.json
//   5. Active Stalwart & Bulwark containers are healthy
// Never reads or prints secret material. Exits 0 iff all checks pass.
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node deploy/verify/check-backup.mjs --host <user@vps-ip> [options]

Options:
  --host <user@ip>         SSH target (or env SOVEREIGN_MAIL_VPS_HOST)
  --project <name>         Mail project name under /opt/projects/ (auto-discovered if omitted)
  --key <path>             SSH private key path (default: ~/.ssh/id_ed25519)
  --repo <path>            Local restic repository path (default: /var/backups/sovereign-mail)
  --max-age-hours <num>    Maximum allowed snapshot age in hours (default: 24)
  --require-r2             Fail if Cloudflare R2 mirror (/etc/sovereign-mail/backup-r2.env) is not configured
  -h, --help               Show this usage banner
`;

const { values: args } = parseArgs({
  options: {
    host: { type: "string" },
    project: { type: "string" },
    key: { type: "string" },
    repo: { type: "string" },
    "max-age-hours": { type: "string" },
    "require-r2": { type: "boolean" },
    help: { type: "boolean", short: "h" },
  },
  strict: true,
});

if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

const HOST = args.host || process.env.SOVEREIGN_MAIL_VPS_HOST || "";
const KEY = args.key || process.env.SOVEREIGN_MAIL_SSH_KEY || path.join(homedir(), ".ssh", "id_ed25519");
const REPO = args.repo || "/var/backups/sovereign-mail";
const PROJECT_HINT = args.project || process.env.SOVEREIGN_MAIL_PROJECT || "";
const MAX_AGE_H = Number(args["max-age-hours"] || "24");
const REQUIRE_R2 = Boolean(args["require-r2"]);

if (!HOST) {
  console.error("ERROR: --host is required.\n\n" + USAGE);
  process.exit(2);
}

function redact(text) {
  return String(text)
    .replace(/\b(AKIA|ASIA|AIDA|AROA|ANPA)[A-Z0-9]{12,}\b/g, "<redacted-key-id>")
    .replace(/s3:https:\/\/[^\s"']+/gi, "s3:https://<redacted-r2-endpoint>")
    .replace(/(AWS_SECRET_ACCESS_KEY|RESTIC_PASSWORD)\s*[=:]\s*\S+/gi, "$1=<redacted>");
}

function runRemote(script, timeoutMs = 120000) {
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

function value(out, label) {
  const line = out.split("\n").find((l) => l.startsWith(label + ":"));
  return line === undefined ? null : line.slice(label.length + 1).trim();
}

const results = [];
async function check(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, ok: true, detail: detail || "ok" });
  } catch (err) {
    const cause = err && err.stdout ? String(err.stdout).trim() : String((err && err.message) || err);
    results.push({ name, ok: false, detail: redact(cause.slice(0, 600)) });
  }
}

const projectName = runRemote(`
HINT=${JSON.stringify(PROJECT_HINT)}
if [ -n "$HINT" ] && [ -d "/opt/projects/$HINT" ]; then
  echo "$HINT"
else
  find /opt/projects -maxdepth 1 -mindepth 1 -type d -name 'mail-*' -printf '%f\\n' | sort | head -n 1
fi
`, 30000).trim();

if (!projectName) {
  console.error("ERROR: Could not find a mail project under /opt/projects/ (pass --project <name>).");
  process.exit(1);
}

await check(`local restic snapshot < ${MAX_AGE_H}h (${projectName})`, () => {
  const out = runRemote(`
set -euo pipefail
export RESTIC_PASSWORD_FILE=/etc/sovereign-mail/restic-password
export RESTIC_REPOSITORY=${JSON.stringify(REPO)}
export RESTIC_CACHE_DIR=/var/cache/restic
restic snapshots --json --tag ${JSON.stringify(projectName)} </dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
if not d:
    sys.exit("no-tagged-snapshots")
d.sort(key=lambda s: s["time"], reverse=True)
s=d[0]
print(s["id"])
print(s["time"])'
`, 120000);
  const lines = out.trim().split("\n");
  if (lines.length < 2) throw new Error("unexpected restic output: " + out.slice(0, 200));
  const [id, time] = lines;
  const ageH = (Date.now() - Date.parse(time)) / 36e5;
  if (!(ageH >= 0) || ageH >= MAX_AGE_H) {
    throw new Error(`snapshot ${id.slice(0, 8)} at ${time} is ${ageH.toFixed(1)}h old (limit ${MAX_AGE_H}h)`);
  }
  return `snapshot ${id.slice(0, 8)} at ${time} (${ageH.toFixed(1)}h old)`;
});

await check("/var/cache/restic present + zero cache warnings in backup journal", () => {
  const out = runRemote(`
echo "cache-dir: $([ -d /var/cache/restic ] && echo present || echo missing)"
UNITS=$(systemctl list-unit-files '*-backup.service' --no-legend 2>/dev/null | awk '{print "-u " $1}' | tr '\\n' ' ')
if [ -z "$UNITS" ]; then
  echo "start-line: none"
  echo "warnings: unknown"
  exit 0
fi
J=$(journalctl $UNITS -n 400 --no-pager 2>/dev/null || true)
N=$(printf '%s\\n' "$J" | grep -n 'Starting .*backup\\.service' | tail -n 1 | cut -d: -f1)
if [ -n "$N" ]; then
  SEG=$(printf '%s\\n' "$J" | tail -n +"$N")
  W=$(printf '%s\\n' "$SEG" | grep -Eic 'unable to open cache|without a cache' || true)
  echo "start-line: $N"
  echo "warnings: $W"
else
  echo "start-line: none"
  echo "warnings: unknown"
fi
`, 60000);
  const cache = value(out, "cache-dir");
  const start = value(out, "start-line");
  const warnings = value(out, "warnings");
  if (cache !== "present") throw new Error(`/var/cache/restic missing (cache-dir: ${cache})`);
  if (start === "none") throw new Error("no *-backup.service invocation found in systemd journal");
  if (warnings !== "0") throw new Error(`${warnings} restic cache warning(s) in last backup run`);
  return "/var/cache/restic present; 0 cache warnings in latest backup journal run";
});

await check("Cloudflare R2 off-site mirror status", () => {
  const out = runRemote(`
if [ ! -s /etc/sovereign-mail/backup-r2.env ]; then
  echo "r2-configured: no"
  exit 0
fi
echo "r2-configured: yes"
echo "r2-perms: $(stat -c '%a %U:%G' /etc/sovereign-mail/backup-r2.env)"
set -a
. /etc/sovereign-mail/backup-r2.env
set +a
export AWS_DEFAULT_REGION="\${AWS_DEFAULT_REGION:-auto}"
export RESTIC_PASSWORD_FILE=/etc/sovereign-mail/restic-password
export RESTIC_REPOSITORY="\${R2_RESTIC_REPOSITORY:?missing R2_RESTIC_REPOSITORY}"
export RESTIC_CACHE_DIR=/var/cache/restic
SNAP=$(restic snapshots --json --tag ${JSON.stringify(projectName)} </dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin)
if not d:
    print("none|none")
else:
    d.sort(key=lambda s: s["time"], reverse=True)
    print(d[0]["id"][:8] + "|" + d[0]["time"])')
echo "r2-latest: $SNAP"
`, 120000);
  const configured = value(out, "r2-configured");
  if (configured !== "yes") {
    if (REQUIRE_R2) throw new Error("/etc/sovereign-mail/backup-r2.env missing (--require-r2 set)");
    return "not configured on host (optional; create /etc/sovereign-mail/backup-r2.env or pass --require-r2)";
  }
  const perms = value(out, "r2-perms");
  if (perms !== "600 root:root") throw new Error(`/etc/sovereign-mail/backup-r2.env permissions must be '600 root:root', got '${perms}'`);
  const [snapId, snapTime] = (value(out, "r2-latest") || "|").split("|");
  if (!snapId || snapId === "none") throw new Error("R2 repository has no snapshots tagged " + projectName);
  const ageH = (Date.now() - Date.parse(snapTime)) / 36e5;
  if (!(ageH >= 0) || ageH >= MAX_AGE_H) {
    throw new Error(`R2 snapshot ${snapId} at ${snapTime} is ${ageH.toFixed(1)}h old (limit ${MAX_AGE_H}h)`);
  }
  return `R2 mirror synced: snapshot ${snapId} at ${snapTime} (${ageH.toFixed(1)}h old; 600 root:root)`;
});

await check("restore-test.sh non-destructive drill passes", () => {
  const scriptPath = `/opt/projects/${projectName}/restore-test.sh`;
  const out = runRemote(`
if [ ! -f ${JSON.stringify(scriptPath)} ]; then
  echo "script: missing"
  exit 0
fi
echo "script: ${scriptPath}"
RESTIC_REPOSITORY=${JSON.stringify(REPO)} PROJECT_NAME=${JSON.stringify(projectName)} bash ${JSON.stringify(scriptPath)} 2>&1
echo "restore-rc: $?"
`, 240000);
  if (value(out, "script") === "missing") throw new Error(`${scriptPath} not found`);
  const rc = value(out, "restore-rc");
  if (rc !== "0") throw new Error(`restore-test.sh exited ${rc}:\n${out.slice(0, 400)}`);
  if (!/CURRENT present:\s*1\b/.test(out)) throw new Error("missing 'CURRENT present: 1' in restore-test output");
  if (!/config:\s*ok/i.test(out)) throw new Error("missing 'config: ok' in restore-test output");
  return `${scriptPath} -> exit 0, RocksDB CURRENT present: 1, config.json verified`;
});

await check(`${projectName} mail containers (stalwart + bulwark) healthy`, () => {
  const out = runRemote(
    `docker ps --format '{{.Names}}|{{.Status}}' | grep -E ${JSON.stringify(`^${projectName}-(stalwart|bulwark)-1\\|`)} || true`,
    30000,
  ).trim();
  const rows = out.split("\n").filter(Boolean);
  const stRow = rows.find((r) => r.startsWith(`${projectName}-stalwart-1|`));
  const bwRow = rows.find((r) => r.startsWith(`${projectName}-bulwark-1|`));
  if (!stRow || !/healthy/i.test(stRow)) throw new Error(`stalwart not healthy: ${stRow || "not running"}`);
  if (!bwRow || !/(healthy|Up )/i.test(bwRow)) throw new Error(`bulwark not running/healthy: ${bwRow || "not running"}`);
  return rows.join("; ");
});

const failed = results.filter((r) => !r.ok);
for (const r of results) {
  console.log(redact(`${r.ok ? "PASS  " : "FAIL  "}${r.name} — ${r.detail.replace(/\n/g, "\n      ")}`));
}
console.log("");
console.log(
  failed.length === 0
    ? `check-backup: PASS (${results.length}/${results.length}) — fresh snapshot, clean cache, R2 status verified, green restore-test, healthy Stalwart & Bulwark.`
    : `check-backup: FAIL (${results.length - failed.length}/${results.length}) — see diagnostics above.`,
);
process.exit(failed.length === 0 ? 0 : 1);
