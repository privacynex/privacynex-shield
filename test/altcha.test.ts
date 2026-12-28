import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { createChallenge } from 'altcha-lib/v1';
import { handleAltchaChallenge, verifyAltchaProof, altchaPage } from '../src/altcha/index.ts';
import { generateSignedChallenge, verifySignedChallenge, verifySignedCookie } from '../src/core/crypto.ts';
import { handleShieldVerify } from '../src/pow/verify.ts';
import { shieldFetch } from '../src/pipeline/shield.ts';
import { __resetRateLimitForTest } from '../src/pipeline/ratelimit.ts';
import { __resetSpentForTest } from '../src/pipeline/replay.ts';
const env = { SHIELD_SECRET: 'ab'.repeat(32), ALTCHA_HMAC_KEY: 'cd'.repeat(32) };
function req(path = '/api/shield-altcha', body?: unknown, extra: Record<string, string> = {}) { return new Request('https://example.test' + path, { method: body === undefined ? 'GET' : 'POST', headers: { 'CF-Connecting-IP': '203.0.113.1', 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/json', ...extra }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }); }
function solve(c: {
    salt: string;
    challenge: string;
    maxnumber?: number;
}) { for (let n = 0; n <= 50000; n++)
    if (createHash('sha256').update(c.salt + n).digest('hex') === c.challenge)
        return n; throw Error('no solution'); }
async function fixture() { const grant = await generateSignedChallenge(req(), env.SHIELD_SECRET, 'v1', 1000, 'altcha'); const response = await handleAltchaChallenge(req('/api/shield-altcha?grant=' + encodeURIComponent(grant.challengeToken)), env); assert.equal(response.status, 200); assert.equal(response.headers.get('Cache-Control'), 'no-store'); const c = await response.json(); return { altchaGrant: grant.challengeToken, altchaToken: btoa(JSON.stringify({ ...c, number: solve(c) })) }; }
test('ALTCHA proof issues clearance once and grants cannot be downgraded to PoW', async () => { __resetRateLimitForTest(); __resetSpentForTest(); const body = await fixture(); assert.equal(await verifySignedChallenge(body.altchaGrant, req(), env.SHIELD_SECRET), null); assert.equal((await handleShieldVerify(req('/api/shield-verify', body), env)).status, 403); const good = await handleShieldVerify(req('/api/shield-verify', body), env, verifyAltchaProof); assert.equal(good.status, 200); const cookie = good.headers.get('Set-Cookie')!.match(/__Host-pnx_shield=([^;]+)/)![1]; assert.equal(await verifySignedCookie(cookie, req(), env.SHIELD_SECRET), true); assert.equal((await handleShieldVerify(req('/api/shield-verify', body), env, verifyAltchaProof)).status, 403); });
test('ALTCHA rejects missing config, tampered and mismatched grants, oversized and cross-origin requests', async () => { __resetRateLimitForTest(); const body = await fixture(); assert.equal((await handleAltchaChallenge(req(), {})).status, 503); assert.equal((await handleAltchaChallenge(req('/api/shield-altcha?grant=bad'), env)).status, 403); assert.equal((await handleShieldVerify(req('/api/shield-verify', { ...body, altchaGrant: body.altchaGrant + 'x' }), env, verifyAltchaProof)).status, 403); assert.equal((await handleShieldVerify(req('/api/shield-verify', body, { 'CF-Connecting-IP': '198.51.100.1' }), env, verifyAltchaProof)).status, 403); assert.equal((await handleShieldVerify(req('/api/shield-verify', body, { Origin: 'https://evil.test' }), env, verifyAltchaProof)).status, 403); assert.equal((await handleShieldVerify(req('/api/shield-verify', { altchaToken: 'x'.repeat(9000) }), env, verifyAltchaProof)).status, 413); });
test('ALTCHA validates expiry, action binding and challenge throttling', async () => { __resetRateLimitForTest(); const grant = await generateSignedChallenge(req(), env.SHIELD_SECRET, 'v1', 1000, 'altcha'); for (const params of [{ action: 'contact', grant: grant.challengeToken }, { action: 'shield', grant: grant.challengeToken }]) {
    const c = await createChallenge({ hmacKey: env.ALTCHA_HMAC_KEY, maxNumber: 1000, expires: new Date(Date.now() - 10000), params });
    const body = { altchaGrant: grant.challengeToken, altchaToken: btoa(JSON.stringify({ ...c, number: solve(c) })) };
    assert.equal(await verifyAltchaProof(req(), env, body), null);
} let response: Response | undefined; for (let i = 0; i < 121; i++)
    response = await handleAltchaChallenge(req('/api/shield-altcha?grant=' + encodeURIComponent(grant.challengeToken)), env); assert.equal(response!.status, 429); });
test('CAPTCHA is opt-in for ambiguous scores and preserves admin PoW', async () => { __resetRateLimitForTest(); const request = new Request('https://example.test/private', { headers: { 'CF-Connecting-IP': '192.0.2.5', Accept: 'text/html', 'Sec-Fetch-Dest': 'document', 'User-Agent': 'Mozilla/5.0 Chrome/120.0' } }); const next = async () => new Response('private', { headers: { 'Content-Type': 'text/html' } }); const base = await shieldFetch(request, { ...env, SHIELD_DECISION_MODE: 'multi' }, next); assert.doesNotMatch(await base.text(), /data-shield-altcha-grant/); const enabled = await shieldFetch(request, { ...env, SHIELD_DECISION_MODE: 'multi' }, next, altchaPage); const html = await enabled.text(); assert.match(html, /data-shield-altcha-grant/); assert.match(html, /type="module"/); assert.doesNotMatch(html, />private</); const admin = await shieldFetch(new Request('https://example.test/admin', { headers: request.headers }), { ...env, SHIELD_DECISION_MODE: 'multi' }, next, altchaPage); assert.doesNotMatch(await admin.text(), /data-shield-altcha-grant/); });
test('missing CAPTCHA configuration only closes the selected CAPTCHA branch', async () => {
    __resetRateLimitForTest();
    const { onRequest } = await import('../server/altcha/_middleware.ts');
    const next = async () => new Response('ok', { headers: { 'Content-Type': 'text/html' } });
    const request = new Request('https://example.test/private', { headers: { 'CF-Connecting-IP': '192.0.2.7', Accept: 'text/html', 'Sec-Fetch-Dest': 'document', 'User-Agent': 'Mozilla/5.0 Chrome/120.0' } });
    assert.equal((await onRequest({ request, env: { SHIELD_SECRET: env.SHIELD_SECRET }, next })).status, 503);
    assert.equal(await (await onRequest({ request, env: { SHIELD_ENABLED: 'false' }, next })).text(), 'ok');
    const asset = new Request('https://example.test/style.css');
    assert.equal(await (await onRequest({ request: asset, env: { SHIELD_SECRET: env.SHIELD_SECRET }, next: async () => new Response('css', { headers: { 'Content-Type': 'text/css' } }) })).text(), 'css');
});
