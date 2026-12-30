// Read-only: list Cloudflare zones visible to the token (CLOUDFLARE_API_TOKEN=... node deploy/hostinger/cf-zones.mjs; never printed).
const t = process.env.CLOUDFLARE_API_TOKEN;
if (!t) { console.error('CLOUDFLARE_API_TOKEN is not set (pass via environment or your password manager\'s env wrapper)'); process.exit(2); }
const v = await (await fetch('https://api.cloudflare.com/client/v4/user/tokens/verify', { headers: { Authorization: 'Bearer ' + t } })).json();
console.log('token status:', v.result?.status, v.success);
const z = await (await fetch('https://api.cloudflare.com/client/v4/zones?per_page=50', { headers: { Authorization: 'Bearer ' + t } })).json();
console.log('zones:', (z.result || []).map(x => x.name + ' [' + x.status + ']').join(', ') || JSON.stringify(z.errors));
