/** Optional ALTCHA v1 protocol adapter. Not imported by the base Shield. */
import { createChallenge, verifySolution } from 'altcha-lib/v1';
import { verifySignedChallenge } from '../core/crypto.ts';
import { configureClientIpHeader, getClientIp } from '../config/runtime.ts';
import { isAllowedFetchContext, isAllowedOriginOrReferer, isSuspiciousBot, returnInternal404 } from '../http/internal-api.ts';
import { checkRateLimit } from '../pipeline/ratelimit.ts';
import type { CaptchaVerifier, VerifyEnv } from '../pow/verify.ts';
export const altchaPage = { widgetPath: '/pnx-shield/altcha.js', challengePath: '/api/shield-altcha' };
function sameOrigin(request: Request): boolean {
    const origin = new URL(request.url).origin;
    const claimed = request.headers.get('Origin');
    if (claimed)
        return claimed === origin;
    const referer = request.headers.get('Referer');
    if (referer) {
        try {
            return new URL(referer).origin === origin;
        }
        catch {
            return false;
        }
    }
    return request.headers.get('Sec-Fetch-Site') === 'same-origin';
}
function json(value: unknown, status: number): Response {
    return new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
}
export async function handleAltchaChallenge(request: Request, env: VerifyEnv): Promise<Response> {
    configureClientIpHeader(env.SHIELD_CLIENT_IP_HEADER, request);
    if (request.method !== 'GET' || !isAllowedFetchContext(request) || (isSuspiciousBot(request) && !isAllowedOriginOrReferer(request)))
        return returnInternal404(request);
    if (!sameOrigin(request))
        return json({ error: 'Invalid origin' }, 403);
    if (!env.SHIELD_SECRET || !env.ALTCHA_HMAC_KEY || env.SHIELD_ENABLED === 'false')
        return json({ error: 'CAPTCHA unavailable' }, 503);
    if (!getClientIp(request))
        return json({ error: 'Client address unavailable' }, 503);
    if (checkRateLimit(getClientIp(request), 'api').limited)
        return json({ error: 'Rate limited' }, 429);
    const grant = new URL(request.url).searchParams.get('grant') || '';
    if (grant.length > 1024)
        return json({ error: 'Invalid grant' }, 403);
    try {
        if (!(await verifySignedChallenge(grant, request, env.SHIELD_SECRET, env.SHIELD_POLICY_VERSION, 'altcha')))
            return json({ error: 'Invalid grant' }, 403);
        const challenge = await createChallenge({ hmacKey: env.ALTCHA_HMAC_KEY, algorithm: 'SHA-256', maxNumber: 50000, expires: new Date(Date.now() + 120000), params: { action: 'shield', grant } });
        return json(challenge, 200);
    }
    catch {
        return json({ error: 'CAPTCHA unavailable' }, 503);
    }
}
export const verifyAltchaProof: CaptchaVerifier = async (request, env, body) => {
    if (!env.ALTCHA_HMAC_KEY || !env.SHIELD_SECRET)
        throw new Error('CAPTCHA unavailable');
    if (!getClientIp(request))
        return null;
    if (!sameOrigin(request))
        return null;
    const { altchaToken, altchaGrant } = body;
    if (typeof altchaToken !== 'string' || altchaToken.length > 4096 || typeof altchaGrant !== 'string' || altchaGrant.length > 1024)
        return null;
    const grant = await verifySignedChallenge(altchaGrant, request, env.SHIELD_SECRET, env.SHIELD_POLICY_VERSION, 'altcha');
    if (!grant)
        return null;
    let proof;
    try {
        proof = JSON.parse(atob(altchaToken));
    }
    catch {
        return null;
    }
    if (!proof || proof.algorithm !== 'SHA-256' || !/^[a-f0-9]{64}$/i.test(proof.challenge) || !/^[a-f0-9]{64}$/i.test(proof.signature) || !Number.isSafeInteger(proof.number) || proof.number < 0 || proof.number > 50000 || typeof proof.salt !== 'string' || proof.salt.length > 2048)
        return null;
    const params = new URLSearchParams(proof.salt.split('?')[1] || '');
    if (params.get('action') !== 'shield' || params.get('grant') !== altchaGrant)
        return null;
    if (!(await verifySolution(proof, env.ALTCHA_HMAC_KEY)))
        return null;
    return { id: grant.jti, proof: proof.challenge };
};
