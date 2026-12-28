/** Fetch-compatible routing for the browser checks and the application. */
import { shieldFetch, type ShieldEnv } from './pipeline/shield.ts';
import { handleShieldChallenge, handleShieldChallengeOptions } from './pow/challenge.ts';
import { handleShieldVerify, handleShieldVerifyOptions, type VerifyEnv } from './pow/verify.ts';
import { returnInternal404 } from './http/internal-api.ts';

type Checkbox = Pick<typeof import('./altcha/index.ts'),
  'altchaPage' | 'handleAltchaChallenge' | 'verifyAltchaProof'>;

export type FetchShieldEnv = ShieldEnv & VerifyEnv & { SHIELD_CLIENT_IP_HEADER: string };

/** Use a fixed, proxy-overwritten IP header across the application. */
export function createShieldHandler(
  app: (request: Request) => Response | Promise<Response>,
  env: FetchShieldEnv,
  checkbox?: Checkbox,
): (request: Request) => Promise<Response> {
  const header = env.SHIELD_CLIENT_IP_HEADER?.trim();
  if (!header) throw new Error('Set SHIELD_CLIENT_IP_HEADER to your trusted client address header');
  const config = { ...env, SHIELD_CLIENT_IP_HEADER: header };
  const page = checkbox && { ...checkbox.altchaPage, available: Boolean(config.ALTCHA_HMAC_KEY) };

  return async request => {
    if (config.SHIELD_ENABLED !== 'false' && !request.headers.get(header)?.trim()) {
      return new Response('Shield temporarily unavailable', {
        status: 503, headers: { 'Cache-Control': 'no-store' },
      });
    }
    const path = new URL(request.url).pathname;
    return shieldFetch(request, config, async () => {
      switch (path) {
        case '/api/shield-challenge':
          return request.method === 'OPTIONS'
            ? handleShieldChallengeOptions(request)
            : handleShieldChallenge(request, config);
        case '/api/shield-verify':
          return request.method === 'OPTIONS'
            ? handleShieldVerifyOptions(request)
            : handleShieldVerify(request, config, checkbox?.verifyAltchaProof);
        case '/api/shield-altcha':
          return checkbox ? checkbox.handleAltchaChallenge(request, config) : returnInternal404(request);
        default:
          return app(request);
      }
    }, page);
  };
}
