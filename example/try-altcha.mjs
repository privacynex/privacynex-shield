// Exercise the packaged handlers in memory. No server, persistent keys or real visitor.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createShieldHandler } from 'privacynex-shield/fetch';
import * as altcha from 'privacynex-shield/altcha';

const env = {
  SHIELD_CLIENT_IP_HEADER: 'X-Real-IP',
  SHIELD_SECRET: randomBytes(32).toString('hex'),
  ALTCHA_HMAC_KEY: randomBytes(32).toString('hex'),
};
const origin = 'https://example.test';
const headers = {
  'X-Real-IP': '192.0.2.5',
  'User-Agent': 'Mozilla/5.0 Chrome/120.0',
};
const handle = createShieldHandler(() => new Response('Demo content', {
  headers: { 'Content-Type': 'text/html' },
}), env, altcha);
const page = (cookie = '') => handle(new Request(origin + '/private', {
  headers: { ...headers, Accept: 'text/html', 'Sec-Fetch-Dest': 'document', Cookie: cookie },
}));

const html = await (await page()).text();
assert.ok(!html.includes('Demo content'));
const grant = html.match(/data-shield-altcha-grant="([^"]+)"/)?.[1];
assert.ok(grant, 'Expected a visible ALTCHA challenge');
console.log('1/3  Protected content withheld. ALTCHA selected.');

const apiHeaders = { ...headers, 'Sec-Fetch-Site': 'same-origin', Origin: origin };
const url = new URL(altcha.altchaPage.challengePath, origin);
url.searchParams.set('grant', grant);
const challenge = await handle(new Request(url, { headers: apiHeaders }));
assert.equal(challenge.status, 200);
const data = await challenge.json();
let number = 0;
while (number <= 50000 && createHash('sha256').update(data.salt + number).digest('hex') !== data.challenge) {
  number++;
}
assert.ok(number <= 50000);
const body = JSON.stringify({ altchaGrant: grant, altchaToken: btoa(JSON.stringify({ ...data, number })) });
const verify = () => handle(new Request(origin + '/api/shield-verify', {
  method: 'POST', headers: { ...apiHeaders, 'Content-Type': 'application/json' }, body,
}));

const responses = await Promise.all([verify(), verify()]);
assert.deepEqual(responses.map(r => r.status).sort(), [200, 403]);
console.log('2/3  One proof accepted. Concurrent replay rejected (403).');
const cookie = responses.find(r => r.ok).headers.getSetCookie()
  .find(value => value.startsWith('__Host-pnx_shield='))?.split(';')[0];
assert.ok(cookie);
assert.ok(await (await page(cookie)).text() === 'Demo content', 'Clearance failed');
console.log('3/3  Signed cookie accepted. Demo content available.');
