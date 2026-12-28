import { handleAltchaChallenge } from 'privacynex-shield/altcha';
import type { VerifyEnv } from 'privacynex-shield/verify';
export const onRequest = (c: {
    request: Request;
    env: VerifyEnv;
}) => handleAltchaChallenge(c.request, c.env);
