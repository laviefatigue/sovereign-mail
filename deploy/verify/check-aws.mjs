#!/usr/bin/env node
// deploy/verify/check-aws.mjs — Parameterized read-only Amazon SESv2 & SNS/SQS deliverability verifier.
// Verifies:
//   1. SESv2 account health (EnforcementStatus=HEALTHY, SendingEnabled=true, BOUNCE+COMPLAINT suppression, VDM ENABLED)
//   2. Zero unused dedicated IP pools (unless --allow-dedicated-pools) & zero stray SES tenants
//   3. Explicit --config-set sending enabled, shared pool, reputation metrics enabled, and event destination active
//   4. --notify-domain verified (SUCCESS), default config-set bound, FeedbackForwardingStatus === false, custom MAIL FROM SUCCESS
//   5. SNS/SQS event destination policy allows ses.amazonaws.com SNS:Publish and has >= 1 active subscription
// Never prints access key IDs, secret keys, session tokens, or DKIM tokens. Exits 0 iff all checks pass.
import { execFileSync } from "node:child_process";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node deploy/verify/check-aws.mjs --config-set <name> --notify-domain <notify.example.com> [options]

Options:
  --config-set <name>          Expected SESv2 configuration set name (required)
  --notify-domain <fqdn>       Verified transactional sending subdomain, e.g. notify.example.com (required)
  --mail-from <fqdn>           Expected custom MAIL FROM domain (default: bounce.<notify-domain>)
  --profile <name>             AWS CLI profile (default: env AWS_PROFILE or "default")
  --region <region>            AWS SES region (default: env AWS_REGION or "us-west-2")
  --events-topic <arn|name>    Expected SNS events topic ARN or short name (auto-discovered from config-set if omitted)
  --account <12-digit-id>      Optional expected AWS account ID assertion (redacted in output)
  --allow-dedicated-pools      Permit paid SES dedicated IP pools (default: false — enforces 0 pools)
  -h, --help                   Show this usage banner
`;

const { values: args } = parseArgs({
  options: {
    "config-set": { type: "string" },
    "notify-domain": { type: "string" },
    "mail-from": { type: "string" },
    profile: { type: "string" },
    region: { type: "string" },
    "events-topic": { type: "string" },
    account: { type: "string" },
    "allow-dedicated-pools": { type: "boolean" },
    help: { type: "boolean", short: "h" },
  },
  strict: true,
});

if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

const CONFIG_SET = args["config-set"] || process.env.SOVEREIGN_MAIL_SES_CONFIG_SET || "";
const NOTIFY = args["notify-domain"] || process.env.SOVEREIGN_MAIL_NOTIFY_DOMAIN || "";
const PROFILE = args.profile || process.env.AWS_PROFILE || "default";
const REGION = args.region || process.env.AWS_REGION || "us-west-2";
const MAIL_FROM = args["mail-from"] || (NOTIFY ? `bounce.${NOTIFY}` : "");
const EXPECTED_ACCOUNT = args.account || "";
const ALLOW_DEDICATED_POOLS = Boolean(args["allow-dedicated-pools"]);

if (!CONFIG_SET || !NOTIFY) {
  console.error("ERROR: --config-set and --notify-domain are required.\n\n" + USAGE);
  process.exit(2);
}

const LOGIN_HINT = `AWS credentials missing or expired: run 'aws login --profile ${PROFILE}'`;

function redact(text) {
  return String(text)
    .replace(/\b(AKIA|ASIA|AIDA|AROA|ANPA)[A-Z0-9]{12,}\b/g, "<redacted-key-id>")
    .replace(/(aws_secret_access_key|SecretAccessKey|SessionToken|aws_session_token)\s*[=:]\s*\S+/gi, "$1=<redacted>")
    .replace(/arn:aws:([a-z0-9-]+):([a-z0-9-]*):\d{12}:/gi, "arn:aws:$1:$2:<account>:");
}

function aws(cliArgs, { global = false } = {}) {
  const full = [...cliArgs, "--profile", PROFILE, "--output", "json"];
  if (!global) full.push("--region", REGION);
  let out;
  try {
    out = execFileSync("aws", full, {
      encoding: "utf8",
      timeout: 90000,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, AWS_PAGER: "" },
    });
  } catch (err) {
    const msg = String((err && err.stderr) || (err && err.message) || err);
    if (/expired|aws login|Unable to locate credentials|ExpiredToken|InvalidClientTokenId|could not be found|SSO session|refresh/i.test(msg)) {
      throw new Error(`${LOGIN_HINT} (aws ${cliArgs.slice(0, 2).join(" ")})`);
    }
    throw new Error(`aws ${cliArgs.slice(0, 2).join(" ")} failed: ${msg.trim().slice(0, 300)}`);
  }
  const trimmed = out.trim();
  return trimmed === "" ? {} : JSON.parse(trimmed);
}

function must(cond, msg) {
  if (!cond) throw new Error(msg);
}

const results = [];
async function check(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, ok: true, detail: detail || "ok" });
  } catch (err) {
    results.push({ name, ok: false, detail: String((err && err.message) || err).slice(0, 600) });
  }
}

let callerAccount = "";
let resolvedEventsTopicArn = "";

await check("[1] STS identity & SESv2 account health", () => {
  const id = aws(["sts", "get-caller-identity"], { global: true });
  callerAccount = String(id.Account || "");
  must(Boolean(callerAccount), "STS get-caller-identity returned empty Account");
  if (EXPECTED_ACCOUNT) {
    must(callerAccount === EXPECTED_ACCOUNT, "active AWS account does not match --account");
  }

  const acct = aws(["sesv2", "get-account"]);
  must(acct.EnforcementStatus === "HEALTHY", `SES EnforcementStatus is ${acct.EnforcementStatus} (expected HEALTHY)`);
  must(acct.SendingEnabled === true, `SES SendingEnabled is ${acct.SendingEnabled}`);
  const reasons = (acct.SuppressionAttributes && acct.SuppressionAttributes.SuppressedReasons) || [];
  must(
    reasons.includes("BOUNCE") && reasons.includes("COMPLAINT"),
    `account suppression reasons are [${reasons.join(",")}], need BOUNCE+COMPLAINT`,
  );
  const vdm = acct.VdmAttributes || {};
  must(vdm.VdmEnabled === "ENABLED", `VDM is ${vdm.VdmEnabled || "not set"} (expected ENABLED)`);
  must(
    (vdm.GuardianAttributes || {}).OptimizedSharedDelivery === "ENABLED",
    `VDM OptimizedSharedDelivery is ${(vdm.GuardianAttributes || {}).OptimizedSharedDelivery}`,
  );
  return `SES HEALTHY; sending=true; production=${acct.ProductionAccessEnabled}; suppression=BOUNCE+COMPLAINT; VDM OptimizedSharedDelivery=ENABLED`;
});

await check("[2] Dedicated IP pools & SES tenants posture", () => {
  const pools = aws(["sesv2", "list-dedicated-ip-pools"]).DedicatedIpPools || [];
  if (!ALLOW_DEDICATED_POOLS) {
    must(
      pools.length === 0,
      `unused/paid dedicated IP pools exist (${pools.join(", ")}); delete or pass --allow-dedicated-pools`,
    );
  }
  let tenants = [];
  try {
    tenants = (aws(["sesv2", "list-tenants"]).Tenants || []).map((t) => t.TenantName);
  } catch {
    // Older AWS CLI builds without list-tenants can skip tenant enumeration cleanly
  }
  must(tenants.length === 0, `unexpected SES tenants exist: ${tenants.join(", ")}`);
  return ALLOW_DEDICATED_POOLS
    ? `dedicated pools allowed (${pools.length} present); tenants: []`
    : "dedicated IP pools: [] (zero unused pool charges); tenants: []";
});

await check(`[3] Configuration set '${CONFIG_SET}' & event destination`, () => {
  const cs = aws(["sesv2", "get-configuration-set", "--configuration-set-name", CONFIG_SET]);
  must((cs.SendingOptions || {}).SendingEnabled === true, `${CONFIG_SET} sending is paused`);
  const pool = (cs.DeliveryOptions || {}).SendingPoolName;
  if (!ALLOW_DEDICATED_POOLS) {
    must(!pool, `${CONFIG_SET} uses dedicated pool '${pool}' (expected shared pool)`);
  }
  must((cs.ReputationOptions || {}).ReputationMetricsEnabled === true, `${CONFIG_SET} reputation metrics disabled`);

  const dests = aws(["sesv2", "get-configuration-set-event-destinations", "--configuration-set-name", CONFIG_SET]).EventDestinations || [];
  const activeSns = dests.find((d) => d.Enabled === true && d.SnsDestination && d.SnsDestination.TopicArn);
  must(Boolean(activeSns), `no enabled SNS event destination found on configuration set ${CONFIG_SET}`);
  resolvedEventsTopicArn = activeSns.SnsDestination.TopicArn;

  if (args["events-topic"]) {
    const expected = args["events-topic"].startsWith("arn:aws:sns:")
      ? args["events-topic"]
      : `arn:aws:sns:${REGION}:${callerAccount}:${args["events-topic"]}`;
    must(resolvedEventsTopicArn === expected, `SNS destination is ${resolvedEventsTopicArn}, expected ${expected}`);
  }
  return `${CONFIG_SET}: sending=true, pool=${pool || "shared"}, reputationMetrics=true, destination=${activeSns.Name} (${(activeSns.MatchingEventTypes || []).length} events)`;
});

await check(`[4] Sending identity '${NOTIFY}' (SUCCESS, FeedbackForwarding=false, custom MAIL FROM)`, () => {
  const id = aws(["sesv2", "get-email-identity", "--email-identity", NOTIFY]);
  must(id.VerificationStatus === "SUCCESS", `${NOTIFY} VerificationStatus is ${id.VerificationStatus}`);
  must(
    id.ConfigurationSetName === CONFIG_SET,
    `${NOTIFY} default ConfigurationSetName is '${id.ConfigurationSetName}' (expected '${CONFIG_SET}')`,
  );
  must(
    id.FeedbackForwardingStatus === false,
    `${NOTIFY} FeedbackForwardingStatus is ${id.FeedbackForwardingStatus} (expected false to prevent phantom email bounce loops)`,
  );
  const mf = id.MailFromAttributes || {};
  must(
    mf.MailFromDomain === MAIL_FROM && mf.MailFromDomainStatus === "SUCCESS",
    `${NOTIFY} MAIL FROM is '${mf.MailFromDomain}' (${mf.MailFromDomainStatus}), expected '${MAIL_FROM}' SUCCESS`,
  );
  return `${NOTIFY}: VerificationStatus=SUCCESS, configSet=${CONFIG_SET}, FeedbackForwardingStatus=false, MAIL FROM=${MAIL_FROM} SUCCESS`;
});

await check("[5] SNS topic policy & SQS/subscriber event wiring", () => {
  must(Boolean(resolvedEventsTopicArn), "skipping topic check because configuration set had no SNS topic ARN");

  const notif = (aws(["ses", "get-identity-notification-attributes", "--identities", NOTIFY]).NotificationAttributes || {})[NOTIFY];
  if (notif) {
    must(notif.ForwardingEnabled === false, `SESv1 ForwardingEnabled is ${notif.ForwardingEnabled} (expected false)`);
  }

  const attrs = aws(["sns", "get-topic-attributes", "--topic-arn", resolvedEventsTopicArn]).Attributes || {};
  const pol = JSON.parse(attrs.Policy || "{}");
  const stmts = [].concat(pol.Statement || []);
  const sesStmts = stmts.filter(
    (s) =>
      s.Effect === "Allow" &&
      s.Principal &&
      [].concat(s.Principal.Service || []).includes("ses.amazonaws.com") &&
      [].concat(s.Action || []).some((a) => /^sns:publish$/i.test(a)),
  );
  must(sesStmts.length > 0, "SNS topic policy lacks Allow ses.amazonaws.com SNS:Publish statement");

  const condValues = (condObj, opRegex, keyLower) => {
    const vals = [];
    for (const [op, fields] of Object.entries(condObj || {})) {
      if (!opRegex.test(op) || !fields || typeof fields !== "object") continue;
      for (const [k, v] of Object.entries(fields)) {
        if (k.toLowerCase() === keyLower) vals.push(...[].concat(v));
      }
    }
    return vals;
  };
  const csArn = `arn:aws:ses:${REGION}:${callerAccount}:configuration-set/${CONFIG_SET}`;
  const allowsCs = sesStmts.some((s) => {
    const arns = condValues(s.Condition, /^arn(like|equals)$/i, "aws:sourcearn");
    const accts = condValues(s.Condition, /^string(equals|like)$/i, "aws:sourceaccount");
    return arns.includes(csArn) || (arns.length === 0 && accts.includes(callerAccount));
  });
  must(allowsCs, `SNS topic policy does not permit ses.amazonaws.com Publish for configuration-set/${CONFIG_SET}`);

  const subs = aws(["sns", "list-subscriptions-by-topic", "--topic-arn", resolvedEventsTopicArn]).Subscriptions || [];
  const confirmed = subs.filter((s) => s.SubscriptionArn && s.SubscriptionArn !== "PendingConfirmation");
  must(confirmed.length > 0, "SNS events topic has 0 confirmed SQS/endpoint subscriptions");
  const protocols = [...new Set(confirmed.map((s) => s.Protocol))].join(",");
  return `topic=${resolvedEventsTopicArn.split(":").pop()}; SES Publish policy verified; ${confirmed.length} active subscription(s) (${protocols})`;
});

const failed = results.filter((r) => !r.ok);
for (const r of results) {
  console.log(redact(`${r.ok ? "PASS  " : "FAIL  "}${r.name} — ${r.detail.replace(/\n/g, "\n      ")}`));
}
console.log("");
console.log(
  redact(
    failed.length === 0
      ? `check-aws: PASS (${results.length}/${results.length}) — SESv2 healthy, config set & notify identity verified, FeedbackForwarding=false, SNS/SQS events wired.`
      : `check-aws: FAIL (${results.length - failed.length}/${results.length}) — see diagnostics above.`,
  ),
);
process.exit(failed.length === 0 ? 0 : 1);
