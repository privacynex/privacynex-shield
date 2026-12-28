import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { createShieldHandler } from '../src/fetch.ts';
import { getClientIp } from '../src/config/runtime.ts';
import * as altcha from '../src/altcha/index.ts';

const env = { SHIELD_SECRET: randomBytes(32).toString('hex'), SHIELD_CLIENT_IP_HEADER: 'X-Real-IP' };
const request = (path: string, method = 'GET') => new Request('https://example.test' + path, {
  method, headers: { 'User-Agent': 'Mozilla/5.0 Chrome/120.0', 'X-Real-IP': '192.0.2.5',
    'Sec-Fetch-Site': 'same-origin', Origin: 'https://example.test' },
});
const app = () => new Response('private page', { headers: { 'Content-Type': 'text/html' } });

test('Fetch handler requires a trusted address and a secret', async () => {
  assert.throws(() => createShieldHandler(app, { ...env, SHIELD_CLIENT_IP_HEADER: ' ' }));
  const handle = createShieldHandler(app, env);
  assert.equal((await handle(new Request('https://example.test/'))).status, 503);
  assert.equal((await createShieldHandler(app, { ...env, SHIELD_SECRET: '' })(request('/'))).status, 503);
});

test('Fetch handler protects HTML, passes assets and dispatches the check routes', async () => {
  const handle = createShieldHandler(req => new URL(req.url).pathname === '/bundle.js'
    ? new Response('code', { headers: { 'Content-Type': 'text/javascript' } }) : app(), env);
  const html = await (await handle(request('/'))).text();
  assert.match(html, /data-shield-challenge-token/);
  assert.doesNotMatch(html, /private page/);
  assert.equal(await (await handle(request('/bundle.js'))).text(), 'code');
  assert.equal((await handle(request('/api/shield-challenge'))).status, 200);
  assert.equal((await handle(request('/api/shield-verify', 'OPTIONS'))).status, 204);
  assert.equal((await handle(request('/api/shield-verify'))).status, 404);
  assert.equal((await handle(request('/api/shield-altcha'))).status, 404);
});

test('Fetch handler supports optional ALTCHA and requires its separate key', async () => {
  assert.equal((await createShieldHandler(app, env, altcha)(request('/'))).status, 503);
  const handle = createShieldHandler(app, { ...env, ALTCHA_HMAC_KEY: randomBytes(32).toString('hex') }, altcha);
  const html = await (await handle(request('/'))).text();
  const grant = html.match(/data-shield-altcha-grant="([^"]+)"/)?.[1];
  assert.ok(grant);
  assert.equal((await handle(request('/api/shield-altcha?grant=' + encodeURIComponent(grant)))).status, 200);
});

test('overlapping applications retain their own trusted header', async () => {
  const other = createShieldHandler(app, { ...env, SHIELD_CLIENT_IP_HEADER: 'X-Edge-IP' });
  const first = createShieldHandler(async req => {
    await other(new Request('https://example.test/', { headers: { 'X-Edge-IP': '192.0.2.9' } }));
    assert.equal(getClientIp(req), '192.0.2.5');
    return app();
  }, env);
  await first(request('/'));
});
