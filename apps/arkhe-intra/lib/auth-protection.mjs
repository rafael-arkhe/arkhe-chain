export const DEFAULT_TURNSTILE_VERIFY_URL =
  'https://challenges.cloudflare.com/turnstile/v0/siteverify';
export const DEFAULT_TURNSTILE_TIMEOUT_MS = 5000;
export const DEFAULT_RATE_LIMIT_MAX_ENTRIES = 10_000;
export const DEFAULT_RATE_LIMIT_SWEEP_INTERVAL_MS = 60_000;

const MAX_TURNSTILE_TOKEN_LENGTH = 2048;
const MAX_TURNSTILE_RESPONSE_BYTES = 16_384;
const MAX_CLIENT_IP_LENGTH = 64;
const MAX_KEY_PART_LENGTH = 160;

const TRUTHY_FLAGS = new Set(['1', 'true', 'yes', 'on', 'enforced']);
const FALSY_FLAGS = new Set(['0', 'false', 'no', 'off', 'disabled']);

function parsePositiveInt(raw, fallback, min = 1, max = 3_600_000) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

function isLoopbackHost(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:1'
  );
}

function isLoopbackOrigin(rawOrigin) {
  try {
    const parsed = new URL(String(rawOrigin || ''));
    return isLoopbackHost(parsed.hostname);
  } catch {
    return false;
  }
}

function validateTurnstileVerifyUrl(rawUrl, allowLoopback = false) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.hash) return null;
  if (parsed.protocol === 'https:') return parsed.toString();
  if (allowLoopback && parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname)) {
    return parsed.toString();
  }
  return null;
}

async function readBoundedText(response, maxBytes = MAX_TURNSTILE_RESPONSE_BYTES) {
  const declared = response.headers?.get?.('content-length');
  if (declared !== null && declared !== undefined && declared.trim() !== '') {
    const length = Number(declared);
    if (Number.isFinite(length) && length > maxBytes) {
      await response.body?.cancel?.().catch(() => {});
      throw new Error('TURNSTILE_RESPONSE_TOO_LARGE');
    }
  }
  if (!response.body) {
    const text = typeof response.text === 'function' ? await response.text() : '';
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error('TURNSTILE_RESPONSE_TOO_LARGE');
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('TURNSTILE_RESPONSE_TOO_LARGE');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function formatRateLimitMessage(retryAfterSeconds) {
  const unit = retryAfterSeconds === 1 ? 'segundo' : 'segundos';
  return `Muitas requisições em sequência. Aguarde ${retryAfterSeconds} ${unit} e tente novamente.`;
}

function sanitizeKeySegment(value, fallback = 'unknown') {
  if (typeof value !== 'string') return fallback;
  const cleaned = value
    .trim()
    .toLowerCase()
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\s+/g, '_')
    .slice(0, MAX_KEY_PART_LENGTH);
  return cleaned || fallback;
}

export function resolveTurnstileConfig(env = process.env) {
  const rawFlag = typeof env.ARKHE_TURNSTILE_ENABLED === 'string'
    ? env.ARKHE_TURNSTILE_ENABLED.trim().toLowerCase()
    : '';
  const siteKey = String(
    env.ARKHE_TURNSTILE_SITE_KEY || env.NEXT_PUBLIC_TURNSTILE_SITE_KEY || '',
  ).trim();
  const secretKey = String(env.ARKHE_TURNSTILE_SECRET_KEY || '').trim();
  const verifyUrl = String(env.ARKHE_TURNSTILE_VERIFY_URL || DEFAULT_TURNSTILE_VERIFY_URL).trim();
  const timeoutMs = parsePositiveInt(
    env.ARKHE_TURNSTILE_TIMEOUT_MS,
    DEFAULT_TURNSTILE_TIMEOUT_MS,
    100,
    30_000,
  );
  const expectedHostname = String(env.ARKHE_TURNSTILE_EXPECTED_HOSTNAME || '').trim() || undefined;
  const expectedAction = String(env.ARKHE_TURNSTILE_EXPECTED_ACTION || '').trim() || undefined;
  const allowLoopbackVerifyUrl = TRUTHY_FLAGS.has(
    String(env.ARKHE_TURNSTILE_ALLOW_LOOPBACK_URL || '').trim().toLowerCase(),
  );

  const isProduction = env.NODE_ENV === 'production';
  const configuredOrigin = env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';
  const remoteProduction = isProduction && !isLoopbackOrigin(configuredOrigin);

  let mode = 'disabled';
  if (rawFlag !== '') {
    if (TRUTHY_FLAGS.has(rawFlag)) {
      mode = 'enforced';
    } else if (FALSY_FLAGS.has(rawFlag)) {
      // Em produção remota (fora de loopback), nunca permitir bypass silencioso por variável.
      mode = remoteProduction ? 'enforced' : 'disabled';
    } else {
      // Valor desconhecido em ARKHE_TURNSTILE_ENABLED falha fechado.
      mode = 'enforced';
    }
  } else if (remoteProduction || Boolean(secretKey) || Boolean(siteKey)) {
    mode = 'enforced';
  }

  return Object.freeze({
    mode,
    siteKey,
    secretKey,
    verifyUrl,
    timeoutMs,
    ...(expectedHostname ? { expectedHostname } : {}),
    ...(expectedAction ? { expectedAction } : {}),
    allowLoopbackVerifyUrl,
  });
}

export function isTurnstileEnabled(env = process.env) {
  return resolveTurnstileConfig(env).mode === 'enforced';
}

export function resolveTurnstilePublicConfig(env = process.env) {
  const config = resolveTurnstileConfig(env);
  const enabled = config.mode === 'enforced';
  return Object.freeze({
    enabled,
    siteKey: config.siteKey,
    misconfigured: enabled && !config.siteKey,
  });
}

export function createTurnstileVerifier(configOverrides = {}, options = {}) {
  const base = resolveTurnstileConfig(process.env);
  const config = Object.freeze({
    ...base,
    ...configOverrides,
  });
  const transport = typeof options.transport === 'function' ? options.transport : fetch;

  return {
    config,
    isEnabled() {
      return config.mode === 'enforced';
    },
    async verify(input = {}) {
      if (config.mode !== 'enforced') {
        return {
          ok: true,
          mode: 'disabled',
          skipped: true,
        };
      }

      if (!config.secretKey || !config.secretKey.trim()) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_NOT_CONFIGURED',
          reason: 'missing_secret',
          errorCodes: Object.freeze(['missing-input-secret']),
          message:
            'Verificação de segurança Turnstile obrigatória, mas a chave secreta não está configurada no servidor.',
        };
      }

      const safeVerifyUrl = validateTurnstileVerifyUrl(
        config.verifyUrl,
        Boolean(config.allowLoopbackVerifyUrl),
      );
      if (!safeVerifyUrl) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_INVALID_CONFIG',
          reason: 'invalid_verify_url',
          errorCodes: Object.freeze(['invalid-verify-url']),
          message: 'Endpoint de verificação Turnstile inválido na configuração do servidor.',
        };
      }

      const rawToken = input?.token;
      const token = typeof rawToken === 'string' ? rawToken.trim() : '';
      if (!token) {
        return {
          ok: false,
          status: 400,
          code: 'TURNSTILE_TOKEN_MISSING',
          reason: 'missing_token',
          errorCodes: Object.freeze(['missing-input-response']),
          message: 'Conclua a verificação de segurança Turnstile antes de entrar.',
        };
      }

      if (token.length > MAX_TURNSTILE_TOKEN_LENGTH || /[\x00-\x1f\x7f\s]/.test(token)) {
        return {
          ok: false,
          status: 400,
          code: 'TURNSTILE_TOKEN_INVALID',
          reason: 'invalid_token_format',
          errorCodes: Object.freeze(['invalid-input-response']),
          message:
            'Token de verificação Turnstile inválido. Recarregue o desafio e tente novamente.',
        };
      }

      const bodyParams = new URLSearchParams();
      bodyParams.set('secret', config.secretKey.trim());
      bodyParams.set('response', token);
      if (typeof input?.remoteIp === 'string' && input.remoteIp.trim() && input.remoteIp !== 'local') {
        bodyParams.set('remoteip', input.remoteIp.trim().slice(0, MAX_CLIENT_IP_LENGTH));
      }
      if (typeof input?.idempotencyKey === 'string' && input.idempotencyKey.trim()) {
        bodyParams.set('idempotency_key', input.idempotencyKey.trim().slice(0, 64));
      }

      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, config.timeoutMs);

      let response;
      let rawText;
      try {
        response = await transport(safeVerifyUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: bodyParams.toString(),
          signal: controller.signal,
        });
        if (!response || !response.ok) {
          await response?.body?.cancel?.().catch(() => {});
          return {
            ok: false,
            status: 403,
            code: 'TURNSTILE_UPSTREAM_ERROR',
            reason: 'http_error',
            errorCodes: Object.freeze([`http-${response?.status ?? 'unknown'}`]),
            message:
              'Falha ao consultar o serviço de verificação Turnstile. Tente novamente em instantes.',
          };
        }
        rawText = await readBoundedText(response, MAX_TURNSTILE_RESPONSE_BYTES);
      } catch (error) {
        const isTimeout = timedOut || error?.name === 'AbortError';
        return {
          ok: false,
          status: 403,
          code: isTimeout ? 'TURNSTILE_TIMEOUT' : 'TURNSTILE_UNAVAILABLE',
          reason: isTimeout ? 'timeout' : 'network_error',
          errorCodes: Object.freeze([isTimeout ? 'timeout-or-duplicate' : 'network-error']),
          message:
            'Não foi possível concluir a verificação Turnstile no momento. Tente novamente em instantes.',
        };
      } finally {
        clearTimeout(timer);
      }

      let payload;
      try {
        payload = JSON.parse(rawText);
      } catch {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_INVALID_RESPONSE',
          reason: 'invalid_response',
          errorCodes: Object.freeze(['invalid-response']),
          message: 'Resposta inválida do serviço de verificação Turnstile. Tente novamente.',
        };
      }

      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_INVALID_RESPONSE',
          reason: 'invalid_response',
          errorCodes: Object.freeze(['invalid-response']),
          message: 'Resposta inválida do serviço de verificação Turnstile. Tente novamente.',
        };
      }

      const errorCodes = Array.isArray(payload['error-codes'])
        ? Object.freeze(payload['error-codes'].filter(code => typeof code === 'string'))
        : Object.freeze([]);

      if (payload.success !== true) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_VERIFICATION_FAILED',
          reason: 'verification_failed',
          errorCodes,
          message:
            'Verificação de segurança Turnstile rejeitada ou expirada. Conclua o desafio novamente.',
        };
      }

      const expectedHostname = input?.expectedHostname || config.expectedHostname;
      if (expectedHostname && payload.hostname !== expectedHostname) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_HOSTNAME_MISMATCH',
          reason: 'hostname_mismatch',
          errorCodes: Object.freeze(['hostname-mismatch']),
          message: 'A verificação Turnstile não corresponde ao domínio esperado.',
        };
      }

      const expectedAction = input?.expectedAction || config.expectedAction;
      if (expectedAction && payload.action !== expectedAction) {
        return {
          ok: false,
          status: 403,
          code: 'TURNSTILE_ACTION_MISMATCH',
          reason: 'action_mismatch',
          errorCodes: Object.freeze(['action-mismatch']),
          message: 'A verificação Turnstile não corresponde à ação esperada.',
        };
      }

      return {
        ok: true,
        mode: 'enforced',
        skipped: false,
        ...(typeof payload.hostname === 'string' ? { hostname: payload.hostname } : {}),
        ...(typeof payload.action === 'string' ? { action: payload.action } : {}),
        ...(typeof payload.challenge_ts === 'string' ? { challengeTs: payload.challenge_ts } : {}),
      };
    },
  };
}

export function createRateLimiter(policy) {
  if (!policy || typeof policy !== 'object') {
    throw new TypeError('FAIL_CLOSED: política de rate limit obrigatória.');
  }
  const name = typeof policy.name === 'string' && policy.name.trim() ? policy.name.trim() : '';
  const windowMs = Number(policy.windowMs);
  const maxRequests = Number(policy.maxRequests);
  const maxEntries =
    policy.maxEntries === undefined ? DEFAULT_RATE_LIMIT_MAX_ENTRIES : Number(policy.maxEntries);
  const sweepIntervalMs =
    policy.sweepIntervalMs === undefined
      ? DEFAULT_RATE_LIMIT_SWEEP_INTERVAL_MS
      : Number(policy.sweepIntervalMs);

  if (!name) {
    throw new TypeError('FAIL_CLOSED: nome da política de rate limit inválido.');
  }
  if (!Number.isFinite(windowMs) || windowMs <= 0) {
    throw new TypeError(`FAIL_CLOSED: windowMs inválido na política "${name}".`);
  }
  if (!Number.isInteger(maxRequests) || maxRequests < 1) {
    throw new TypeError(`FAIL_CLOSED: maxRequests inválido na política "${name}".`);
  }
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new TypeError(`FAIL_CLOSED: maxEntries inválido na política "${name}".`);
  }
  if (!Number.isFinite(sweepIntervalMs) || sweepIntervalMs <= 0) {
    throw new TypeError(`FAIL_CLOSED: sweepIntervalMs inválido na política "${name}".`);
  }

  const frozenPolicy = Object.freeze({
    name,
    windowMs,
    maxRequests,
    maxEntries,
    sweepIntervalMs,
  });

  const entries = new Map();
  let lastSweepMs = 0;

  function sweep(nowMs = Date.now()) {
    if (!Number.isFinite(nowMs)) return 0;
    let removed = 0;
    for (const [entryKey, entry] of entries.entries()) {
      if (entry.resetAtMs <= nowMs) {
        entries.delete(entryKey);
        removed += 1;
      }
    }
    lastSweepMs = nowMs;
    return removed;
  }

  function evictOldestIfFull() {
    while (entries.size >= maxEntries) {
      const oldestKey = entries.keys().next().value;
      if (oldestKey === undefined) break;
      entries.delete(oldestKey);
    }
  }

  return {
    policy: frozenPolicy,
    consume(rawKey, nowMs = Date.now()) {
      const key = typeof rawKey === 'string' ? rawKey.trim() : '';
      if (!key || !Number.isFinite(nowMs)) {
        const retryAfterSeconds = Math.max(1, Math.ceil(windowMs / 1000));
        return {
          allowed: false,
          status: 429,
          limit: maxRequests,
          remaining: 0,
          resetAtMs: (Number.isFinite(nowMs) ? nowMs : Date.now()) + windowMs,
          retryAfterSeconds,
          key: key || 'invalid-key',
          policy: name,
          code: 'RATE_LIMIT_EXCEEDED',
          message: formatRateLimitMessage(retryAfterSeconds),
        };
      }

      if (nowMs - lastSweepMs >= sweepIntervalMs || entries.size >= maxEntries) {
        sweep(nowMs);
      }

      const existing = entries.get(key);
      if (!existing || existing.resetAtMs <= nowMs) {
        if (existing) entries.delete(key);
        evictOldestIfFull();
        const resetAtMs = nowMs + windowMs;
        entries.set(key, { count: 1, resetAtMs });
        return {
          allowed: true,
          status: 200,
          limit: maxRequests,
          remaining: Math.max(0, maxRequests - 1),
          resetAtMs,
          retryAfterSeconds: 0,
          key,
          policy: name,
        };
      }

      if (existing.count >= maxRequests) {
        const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAtMs - nowMs) / 1000));
        return {
          allowed: false,
          status: 429,
          limit: maxRequests,
          remaining: 0,
          resetAtMs: existing.resetAtMs,
          retryAfterSeconds,
          key,
          policy: name,
          code: 'RATE_LIMIT_EXCEEDED',
          message: formatRateLimitMessage(retryAfterSeconds),
        };
      }

      existing.count += 1;
      // Atualiza ordem de inserção para manter evicção previsível sob pressão de memória.
      entries.delete(key);
      entries.set(key, existing);

      return {
        allowed: true,
        status: 200,
        limit: maxRequests,
        remaining: Math.max(0, maxRequests - existing.count),
        resetAtMs: existing.resetAtMs,
        retryAfterSeconds: 0,
        key,
        policy: name,
      };
    },
    sweep,
    size() {
      return entries.size;
    },
    reset() {
      entries.clear();
      lastSweepMs = 0;
    },
  };
}

export function extractClientIp(request) {
  const headers = request?.headers;
  if (!headers || typeof headers.get !== 'function') return 'local';

  const candidates = [
    headers.get('cf-connecting-ip'),
    headers.get('x-forwarded-for')?.split(',')[0],
    headers.get('x-real-ip'),
  ];

  for (const raw of candidates) {
    if (typeof raw !== 'string') continue;
    const cleaned = raw.trim().replace(/[\x00-\x1f\x7f\s]/g, '').slice(0, MAX_CLIENT_IP_LENGTH);
    if (cleaned && /^[a-fA-F0-9:.%-]+$/.test(cleaned)) {
      return cleaned.toLowerCase();
    }
  }
  return 'local';
}

export function buildRateLimitKey(input) {
  const route = sanitizeKeySegment(input?.route, 'unknown-route');
  const clientIp = sanitizeKeySegment(input?.clientIp, 'local');
  if (typeof input?.identifier === 'string' && input.identifier.trim()) {
    const identifier = sanitizeKeySegment(input.identifier, 'anon');
    return `${route}:${clientIp}:${identifier}`;
  }
  return `${route}:${clientIp}`;
}

export function buildRateLimitHeaders(decision) {
  const headers = {
    'X-RateLimit-Limit': String(decision.limit),
    'X-RateLimit-Remaining': String(decision.remaining),
    'X-RateLimit-Reset': String(Math.ceil(decision.resetAtMs / 1000)),
  };
  if (!decision.allowed) {
    headers['Retry-After'] = String(Math.max(1, decision.retryAfterSeconds));
  }
  return headers;
}

function defaultPolicies(env = process.env) {
  const windowMs = parsePositiveInt(env.ARKHE_RATE_LIMIT_WINDOW_MS, 60_000, 1_000, 3_600_000);
  const maxEntries = parsePositiveInt(
    env.ARKHE_RATE_LIMIT_MAX_ENTRIES,
    DEFAULT_RATE_LIMIT_MAX_ENTRIES,
    16,
    250_000,
  );
  return {
    loginIp: {
      name: 'login-ip',
      windowMs,
      maxRequests: parsePositiveInt(env.ARKHE_RATE_LIMIT_LOGIN_MAX, 15, 1, 10_000),
      maxEntries,
    },
    loginAccount: {
      name: 'login-account',
      windowMs,
      maxRequests: parsePositiveInt(env.ARKHE_RATE_LIMIT_LOGIN_ACCOUNT_MAX, 10, 1, 10_000),
      maxEntries,
    },
    authPublic: {
      name: 'auth-public',
      windowMs,
      maxRequests: parsePositiveInt(env.ARKHE_RATE_LIMIT_AUTH_PUBLIC_MAX, 80, 1, 10_000),
      maxEntries,
    },
    apiSensitive: {
      name: 'api-sensitive',
      windowMs,
      maxRequests: parsePositiveInt(env.ARKHE_RATE_LIMIT_API_SENSITIVE_MAX, 60, 1, 10_000),
      maxEntries,
    },
    apiGeneral: {
      name: 'api-general',
      windowMs,
      maxRequests: parsePositiveInt(env.ARKHE_RATE_LIMIT_API_MAX, 120, 1, 50_000),
      maxEntries,
    },
  };
}

let runtimeOverrides = null;
let limiters = null;

function ensureLimiters() {
  if (limiters) return limiters;
  const base = defaultPolicies(process.env);
  const merged = {
    loginIp: runtimeOverrides?.policies?.loginIp ?? base.loginIp,
    loginAccount: runtimeOverrides?.policies?.loginAccount ?? base.loginAccount,
    authPublic: runtimeOverrides?.policies?.authPublic ?? base.authPublic,
    apiSensitive: runtimeOverrides?.policies?.apiSensitive ?? base.apiSensitive,
    apiGeneral: runtimeOverrides?.policies?.apiGeneral ?? base.apiGeneral,
  };
  limiters = {
    loginIp: createRateLimiter(merged.loginIp),
    loginAccount: createRateLimiter(merged.loginAccount),
    authPublic: createRateLimiter(merged.authPublic),
    apiSensitive: createRateLimiter(merged.apiSensitive),
    apiGeneral: createRateLimiter(merged.apiGeneral),
  };
  return limiters;
}

function classifyApiRoutePolicy(path, method) {
  if (path === 'health' || path === 'ready' || path === 'metrics') {
    return null;
  }
  if (path === 'login' && method === 'POST') {
    return { bucket: 'loginIp', routeGroup: 'login' };
  }
  if (
    path === 'registration' ||
    path === 'registration/invitation' ||
    path === 'recovery/inspect' ||
    path === 'recovery/request'
  ) {
    return { bucket: 'authPublic', routeGroup: path };
  }
  if (path === 'usf' || path === 'usf/snapshot' || path.startsWith('usf/')) {
    return { bucket: 'apiSensitive', routeGroup: path === 'usf/snapshot' ? 'usf/snapshot' : 'usf' };
  }
  if (
    path === 'assistant' ||
    path.startsWith('credentials') ||
    path.startsWith('accounts') ||
    path.startsWith('billing') ||
    path.startsWith('audit/export')
  ) {
    return { bucket: 'apiSensitive', routeGroup: path.split('/')[0] || 'sensitive' };
  }
  return { bucket: 'apiGeneral', routeGroup: path.split('/')[0] || 'api' };
}

export function checkApiRateLimit(input) {
  const nowMs = input?.nowMs ?? (runtimeOverrides?.now ? runtimeOverrides.now() : Date.now());
  const classification = classifyApiRoutePolicy(input?.path || '', input?.method || 'GET');
  if (!classification) {
    return {
      allowed: true,
      status: 200,
      limit: Number.MAX_SAFE_INTEGER,
      remaining: Number.MAX_SAFE_INTEGER,
      resetAtMs: nowMs,
      retryAfterSeconds: 0,
      key: 'exempt',
      policy: 'exempt',
    };
  }
  const activeLimiters = ensureLimiters();
  const clientIp = extractClientIp(input.request);
  const key = buildRateLimitKey({
    route: classification.routeGroup,
    clientIp,
    identifier: input?.identifier,
  });
  return activeLimiters[classification.bucket].consume(key, nowMs);
}

export function checkLoginAccountRateLimit(request, email, nowMs) {
  const effectiveNow = nowMs ?? (runtimeOverrides?.now ? runtimeOverrides.now() : Date.now());
  const activeLimiters = ensureLimiters();
  const clientIp = extractClientIp(request);
  const key = buildRateLimitKey({
    route: 'login:account',
    clientIp,
    identifier: typeof email === 'string' ? email.trim().toLowerCase() : 'invalid',
  });
  return activeLimiters.loginAccount.consume(key, effectiveNow);
}

export async function verifyLoginTurnstile(request, token) {
  const verifier = createTurnstileVerifier(
    runtimeOverrides?.turnstile ?? {},
    runtimeOverrides?.transport ? { transport: runtimeOverrides.transport } : {},
  );
  return verifier.verify({
    token,
    remoteIp: extractClientIp(request),
    expectedAction: verifier.config.expectedAction,
    expectedHostname: verifier.config.expectedHostname,
  });
}

export function configureAuthProtection(overrides = null) {
  runtimeOverrides = overrides ? { ...overrides } : null;
  limiters = null;
}

export function resetAuthProtection() {
  if (limiters) {
    for (const limiter of Object.values(limiters)) {
      limiter.reset();
    }
  }
  runtimeOverrides = null;
  limiters = null;
}
