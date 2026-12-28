export type CaptchaVerifier = (request: Request, env: VerifyEnv, body: Record<string, unknown>) => Promise<{
    id: string;
    proof: string;
} | null>;
export interface VerifyEnv {
    ALTCHA_HMAC_KEY?: string;
    SHIELD_ENABLED?: string;
    SHIELD_SECRET?: string;
    SHIELD_POLICY_VERSION?: string;
    SHIELD_CLIENT_IP_HEADER?: string;
}
export declare function handleShieldVerifyOptions(request: Request): Response;
export declare function handleShieldVerify(request: Request, env: VerifyEnv, captchaVerifier?: CaptchaVerifier): Promise<Response>;
