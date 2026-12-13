const DEFAULT_SEATS = ['prod-core-01', 'ci-runner-02', 'staging-edge-04'];
export const ALLOWED_SCOPES = ['verify:read', 'billing:read'];
export const MIN_TTL_SECONDS = 900;
export const MAX_TTL_SECONDS = 86_400;
export const DEFAULT_TTL_SECONDS = 3_600;

function check(condition, status, message) {
  if (!condition) throw Object.assign(new Error(message), { status });
}

function provenanceBaseUrl() {
  const raw = (process.env.ARKHE_PROVENANCE_API_URL || '').trim().replace(/\/+$/, '');
  check(
    /^https?:\/\/[^\s/]+(?::\d+)?(?:\/[^\s]*)?$/.test(raw),
    503,
    'Configure ARKHE_PROVENANCE_API_URL no servidor para emitir ou revogar CallerTokens.',
  );
  return raw;
}

function provenanceAuthHeader() {
  const raw = (process.env.ARKHE_PROVENANCE_AUTH_TOKEN || '').trim();
  if (!raw) return null;
  return raw.startsWith('Bearer ') ? raw : `Bearer ${raw}`;
}

function configuredSeats() {
  const raw = (process.env.ARKHE_PROVENANCE_SEATS || '').trim();
  if (!raw) return [...DEFAULT_SEATS];
  const parsed = raw
    .split(',')
    .map(item => item.trim())
    .filter(item => /^[a-z0-9-]{1,64}$/.test(item));
  return parsed.length ? Array.from(new Set(parsed)) : [...DEFAULT_SEATS];
}

function publicVerifyEndpoint() {
  const base = (
    process.env.ARKHE_PROVENANCE_PUBLIC_URL ||
    process.env.ARKHE_PROVENANCE_API_URL ||
    'https://intra.arkhe.local'
  )
    .trim()
    .replace(/\/+$/, '');
  return `${base}/v1/verify`;
}

export function apiTokensConfig() {
  const rawUrl = (process.env.ARKHE_PROVENANCE_API_URL || '').trim();
  return {
    seats: configuredSeats(),
    scopes: [...ALLOWED_SCOPES],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    minTtlSeconds: MIN_TTL_SECONDS,
    maxTtlSeconds: MAX_TTL_SECONDS,
    verifyEndpoint: publicVerifyEndpoint(),
    configured: /^https?:\/\//.test(rawUrl),
  };
}

export async function mintApiToken(user, input) {
  check(Boolean(user?.id), 401, 'Entre com sua conta para emitir tokens.');
  const seat = typeof input.seat === 'string' ? input.seat.trim() : '';
  check(/^[a-z0-9-]{1,64}$/.test(seat), 400, 'Selecione um seat de medição válido.');
  const subject = typeof input.subject === 'string' ? input.subject.trim() : '';
  check(
    subject.length >= 1 && subject.length <= 128 && /^[\x21-\x7e]+$/.test(subject),
    400,
    'Informe um identificador (subject) válido sem espaços (1 a 128 caracteres).',
  );
  const rawScopes = Array.isArray(input.scopes) ? input.scopes : ['verify:read'];
  check(rawScopes.length > 0, 400, 'Selecione ao menos um escopo.');
  const scopes = [];
  for (const item of rawScopes) {
    check(
      typeof item === 'string' && ALLOWED_SCOPES.includes(item.trim()),
      400,
      'Escopo inválido. Use apenas verify:read ou billing:read.',
    );
    const normalized = item.trim();
    if (!scopes.includes(normalized)) scopes.push(normalized);
  }
  const ttlSeconds =
    input.ttlSeconds === undefined ? DEFAULT_TTL_SECONDS : Number(input.ttlSeconds);
  check(
    Number.isInteger(ttlSeconds) &&
      ttlSeconds >= MIN_TTL_SECONDS &&
      ttlSeconds <= MAX_TTL_SECONDS,
    400,
    'A validade do token deve estar entre 15 minutos (900s) e 24 horas (86400s).',
  );

  const baseUrl = provenanceBaseUrl();
  const auth = provenanceAuthHeader();
  let response;
  try {
    response = await fetch(`${baseUrl}/v1/auth/tokens`, {
      method: 'POST',
      signal: AbortSignal.timeout(15_000),
      headers: {
        'Content-Type': 'application/json',
        ...(auth ? { Authorization: auth } : {}),
      },
      body: JSON.stringify({
        seat,
        subject,
        scopes,
        ttl_seconds: ttlSeconds,
      }),
    });
  } catch {
    throw Object.assign(
      new Error('Não foi possível contatar o serviço de emissão de CallerToken.'),
      { status: 502 },
    );
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    const status = response.status >= 400 && response.status < 500 ? response.status : 502;
    throw Object.assign(
      new Error(payload.error || 'O serviço de verificação recusou a emissão do token.'),
      { status },
    );
  }

  return {
    schema: payload.schema || 'arkhe-caller-token/v1',
    token: payload.token,
    tokenType: payload.token_type || 'Bearer',
    kid: payload.kid ?? null,
    seat: payload.seat || seat,
    subject: payload.subject || subject,
    scopes: Array.isArray(payload.scopes) ? payload.scopes : scopes,
    nonce: payload.nonce,
    issuedAt: payload.issued_at,
    expiresAt: payload.expires_at,
    ttlSeconds: payload.ttl_seconds || ttlSeconds,
    verifyEndpoint: publicVerifyEndpoint(),
  };
}

export async function revokeApiToken(user, input) {
  check(Boolean(user?.id), 401, 'Entre com sua conta para revogar tokens.');
  const tokenId = typeof input.tokenId === 'string' ? input.tokenId.trim() : '';
  check(
    tokenId.length >= 1 && tokenId.length <= 128 && /^[\x21-\x7e]+$/.test(tokenId),
    400,
    'Informe um nonce válido para revogação.',
  );
  const expiresAt = Number(input.expiresAt);
  check(
    Number.isInteger(expiresAt) && expiresAt >= 0,
    400,
    'Timestamp de expiração inválido.',
  );

  const baseUrl = provenanceBaseUrl();
  const auth = provenanceAuthHeader();
  let response;
  try {
    response = await fetch(`${baseUrl}/v1/auth/revoke`, {
      method: 'POST',
      signal: AbortSignal.timeout(15_000),
      headers: {
        'Content-Type': 'application/json',
        ...(auth ? { Authorization: auth } : {}),
      },
      body: JSON.stringify({
        token_id: tokenId,
        expires_at: expiresAt,
      }),
    });
  } catch {
    throw Object.assign(
      new Error('Não foi possível contatar o serviço de revogação de tokens.'),
      { status: 502 },
    );
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    const status = response.status >= 400 && response.status < 500 ? response.status : 502;
    throw Object.assign(
      new Error(payload.error || 'O serviço de verificação recusou a revogação do nonce.'),
      { status },
    );
  }

  return {
    revoked: Boolean(payload.revoked ?? true),
    tokenId: payload.token_id || tokenId,
  };
}
