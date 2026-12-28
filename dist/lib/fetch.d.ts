/** Fetch-compatible routing for the browser checks and the application. */
import { type ShieldEnv } from './pipeline/shield.ts';
import { type VerifyEnv } from './pow/verify.ts';
type Checkbox = Pick<typeof import('./altcha/index.ts'), 'altchaPage' | 'handleAltchaChallenge' | 'verifyAltchaProof'>;
export type FetchShieldEnv = ShieldEnv & VerifyEnv & {
    SHIELD_CLIENT_IP_HEADER: string;
};
/** Use a fixed, proxy-overwritten IP header across the application. */
export declare function createShieldHandler(app: (request: Request) => Response | Promise<Response>, env: FetchShieldEnv, checkbox?: Checkbox): (request: Request) => Promise<Response>;
export {};
