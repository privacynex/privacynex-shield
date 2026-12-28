import { shieldFetch, type ShieldEnv } from 'privacynex-shield/middleware';
import { altchaPage } from 'privacynex-shield/altcha';
export async function onRequest(c: {
    request: Request;
    env: ShieldEnv & {
        ALTCHA_HMAC_KEY?: string;
    };
    next: () => Promise<Response>;
}): Promise<Response> {
    return shieldFetch(c.request, c.env, c.next, { ...altchaPage, available: Boolean(c.env.ALTCHA_HMAC_KEY) });
}
