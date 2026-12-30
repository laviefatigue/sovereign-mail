#!/usr/bin/env node
// Minimal Hostinger API client for Sovereign Mail provisioning.
// The token comes from the environment only (e.g. HOSTINGER_API=... node deploy/hostinger/hapi.mjs ...).
// It is never printed, logged or written to disk.
//   node hapi.mjs GET /api/vps/v1/virtual-machines
//   node hapi.mjs POST /api/vps/v1/virtual-machines/{id}/... '{"json":"body"}'
const token = process.env.HOSTINGER_API || process.env.HOSTINGER_API_TOKEN;
if (!token) { console.error('HOSTINGER_API is not set (pass via environment or your password manager\'s env wrapper)'); process.exit(2); }
const [method = 'GET', p = '/api/vps/v1/virtual-machines', rawBody] = process.argv.slice(2);
// '@path' reads the JSON body from a file (shells mangle inline JSON quotes).
const body = rawBody?.startsWith('@') ? (await import('node:fs')).readFileSync(rawBody.slice(1), 'utf8') : rawBody;
const allowWrite = process.env.HAPI_ALLOW_WRITE === '1';
if (method !== 'GET' && !allowWrite) { console.error('refusing ' + method + ': set HAPI_ALLOW_WRITE=1 for mutating calls'); process.exit(3); }
const res = await fetch('https://developers.hostinger.com' + p, {
  method, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', Accept: 'application/json' },
  body: body ?? undefined,
});
const text = await res.text();
let out; try { out = JSON.stringify(JSON.parse(text), null, 1); } catch { out = text; }
console.log('HTTP ' + res.status);
console.log(out.split(token).join('[redacted]'));
process.exit(res.ok ? 0 : 1);
