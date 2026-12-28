import type { CaptchaVerifier, VerifyEnv } from '../pow/verify.ts';
export declare const altchaPage: {
    widgetPath: string;
    challengePath: string;
};
export declare function handleAltchaChallenge(request: Request, env: VerifyEnv): Promise<Response>;
export declare const verifyAltchaProof: CaptchaVerifier;
