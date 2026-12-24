export type TurnstileMode = 'disabled' | 'enforced';

export type TurnstileFailureReason =
  | 'missing_token'
  | 'invalid_token_format'
  | 'missing_secret'
  | 'invalid_verify_url'
  | 'network_error'
  | 'timeout'
  | 'http_error'
  | 'invalid_response'
  | 'verification_failed'
  | 'hostname_mismatch'
  | 'action_mismatch';

export interface TurnstileConfig {
  readonly mode: TurnstileMode;
  readonly siteKey: string;
  readonly secretKey: string;
  readonly verifyUrl: string;
  readonly timeoutMs: number;
  readonly expectedHostname?: string;
  readonly expectedAction?: string;
  readonly allowLoopbackVerifyUrl?: boolean;
}

export interface TurnstilePublicConfig {
  readonly enabled: boolean;
  readonly siteKey: string;
  readonly misconfigured: boolean;
}

export interface TurnstileVerifyRequest {
  readonly token: string | null | undefined;
  readonly remoteIp?: string | null;
  readonly idempotencyKey?: string;
  readonly expectedAction?: string;
  readonly expectedHostname?: string;
}

export type TurnstileVerifyResult =
  | {
      readonly ok: true;
      readonly mode: TurnstileMode;
      readonly skipped: boolean;
      readonly hostname?: string;
      readonly action?: string;
      readonly challengeTs?: string;
    }
  | {
      readonly ok: false;
      readonly status: 400 | 403;
      readonly code: string;
      readonly reason: TurnstileFailureReason;
      readonly errorCodes: readonly string[];
      readonly message: string;
    };

export type TurnstileTransport = (url: string, init: RequestInit) => Promise<Response>;

export interface TurnstileVerifier {
  readonly config: Readonly<TurnstileConfig>;
  isEnabled(): boolean;
  verify(input: TurnstileVerifyRequest): Promise<TurnstileVerifyResult>;
}

export interface RateLimitPolicy {
  readonly name: string;
  readonly windowMs: number;
  readonly maxRequests: number;
  readonly maxEntries?: number;
  readonly sweepIntervalMs?: number;
}

export interface RateLimitKeyInput {
  readonly route: string;
  readonly clientIp: string;
  readonly identifier?: string | null;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly status: 200 | 429;
  readonly limit: number;
  readonly remaining: number;
  readonly resetAtMs: number;
  readonly retryAfterSeconds: number;
  readonly key: string;
  readonly policy: string;
  readonly code?: 'RATE_LIMIT_EXCEEDED';
  readonly message?: string;
}

export interface RateLimiter {
  readonly policy: Readonly<RateLimitPolicy>;
  consume(key: string, nowMs?: number): RateLimitDecision;
  sweep(nowMs?: number): number;
  size(): number;
  reset(): void;
}

export interface RateLimitPoliciesConfig {
  readonly loginIp: RateLimitPolicy;
  readonly loginAccount: RateLimitPolicy;
  readonly authPublic: RateLimitPolicy;
  readonly apiSensitive: RateLimitPolicy;
  readonly apiGeneral: RateLimitPolicy;
}

export interface AuthProtectionConfig {
  readonly turnstile?: Partial<TurnstileConfig>;
  readonly transport?: TurnstileTransport;
  readonly policies?: Partial<RateLimitPoliciesConfig>;
  readonly now?: () => number;
}

export interface ApiRateLimitCheckInput {
  readonly request: Request;
  readonly path: string;
  readonly method: string;
  readonly identifier?: string | null;
  readonly nowMs?: number;
}

export const DEFAULT_TURNSTILE_VERIFY_URL: string;
export const DEFAULT_TURNSTILE_TIMEOUT_MS: number;
export const DEFAULT_RATE_LIMIT_MAX_ENTRIES: number;
export const DEFAULT_RATE_LIMIT_SWEEP_INTERVAL_MS: number;

export function resolveTurnstileConfig(
  env?: Readonly<Record<string, string | undefined>>,
): TurnstileConfig;

export function resolveTurnstilePublicConfig(
  env?: Readonly<Record<string, string | undefined>>,
): TurnstilePublicConfig;

export function isTurnstileEnabled(
  env?: Readonly<Record<string, string | undefined>>,
): boolean;

export function createTurnstileVerifier(
  config?: Partial<TurnstileConfig>,
  options?: { transport?: TurnstileTransport },
): TurnstileVerifier;

export function createRateLimiter(policy: RateLimitPolicy): RateLimiter;

export function extractClientIp(request: Request): string;

export function buildRateLimitKey(input: RateLimitKeyInput): string;

export function buildRateLimitHeaders(decision: RateLimitDecision): Record<string, string>;

export function checkApiRateLimit(input: ApiRateLimitCheckInput): RateLimitDecision;

export function checkLoginAccountRateLimit(
  request: Request,
  email: string,
  nowMs?: number,
): RateLimitDecision;

export function verifyLoginTurnstile(
  request: Request,
  token: string | null | undefined,
): Promise<TurnstileVerifyResult>;

export function configureAuthProtection(overrides?: AuthProtectionConfig | null): void;

export function resetAuthProtection(): void;
