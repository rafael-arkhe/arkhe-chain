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

/**
 * @typedef {Object} CallerTokenMetadata
 * @property {string} token_id
 * @property {string} label
 * @property {string | null} seat
 * @property {string | null} subject
 * @property {string[]} scopes
 * @property {number | null} created_at
 * @property {number} expires_at
 * @property {number | null} revoked_at
 */

/**
 * @typedef {'ok' | 'unavailable' | 'error'} CallerTokensListStatus
 */

/**
 * @typedef {Object} CallerTokensListResult
 * @property {CallerTokensListStatus} status
 * @property {CallerTokenMetadata[]} tokens
 * @property {string | null} error
 * @property {string | null} code
 * @property {number} httpStatus
 */

/**
 * @typedef {Object} CallerTokensViewState
 * @property {'loading' | 'error' | 'empty' | 'ready'} kind
 * @property {CallerTokenMetadata[]} tokens
 * @property {string | null} errorMessage
 * @property {number} activeCount
 */

export const CALLER_TOKEN_LIST_UNAVAILABLE_MESSAGE =
  'A listagem de CallerTokens não está disponível no serviço configurado (endpoint de listagem ausente).';

export const CALLER_TOKEN_LIST_UNCONFIGURED_MESSAGE =
  'A listagem de CallerTokens não está disponível: configure ARKHE_PROVENANCE_API_URL no servidor.';

export const CALLER_TOKEN_LIST_UNREACHABLE_MESSAGE =
  'Não foi possível contatar o serviço para listar CallerTokens.';

export const CALLER_TOKEN_LIST_ERROR_MESSAGE =
  'Não foi possível carregar a lista de CallerTokens no serviço de verificação.';

/**
 * Normaliza timestamps Unix (segundos ou milissegundos) ou ISO-8601 para segundos Unix.
 * @param {unknown} value
 * @returns {number | null}
 */
function normalizeUnixSeconds(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) return null;
    return value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return null;
    if (/^\d+$/.test(trimmed)) {
      const numeric = Number(trimmed);
      if (!Number.isFinite(numeric) || numeric < 0) return null;
      return numeric > 1e12 ? Math.floor(numeric / 1000) : Math.floor(numeric);
    }
    const parsed = Date.parse(trimmed);
    if (!Number.isFinite(parsed) || parsed < 0) return null;
    return Math.floor(parsed / 1000);
  }
  return null;
}

/**
 * Normaliza um registro bruto de metadados de CallerToken.
 * Por construção, copia apenas campos de metadados permitidos e nunca expõe segredos brutos.
 * @param {unknown} raw
 * @returns {CallerTokenMetadata | null}
 */
export function normalizeCallerTokenMetadata(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const record = /** @type {Record<string, unknown>} */ (raw);
  const rawTokenId = record.token_id ?? record.tokenId ?? record.nonce ?? record.id;
  const tokenId = typeof rawTokenId === 'string' ? rawTokenId.trim() : '';
  if (!tokenId) return null;

  const rawSeat = typeof record.seat === 'string' ? record.seat.trim() : '';
  const seat = rawSeat || null;
  const rawSubject = typeof record.subject === 'string' ? record.subject.trim() : '';
  const subject = rawSubject || null;
  const rawLabel = typeof record.label === 'string' ? record.label.trim() : '';
  const rawName = typeof record.name === 'string' ? record.name.trim() : '';
  const label = rawLabel || subject || rawName || tokenId;

  const scopes = [];
  if (Array.isArray(record.scopes)) {
    for (const item of record.scopes) {
      if (typeof item !== 'string') continue;
      const normalized = item.trim();
      if (normalized && !scopes.includes(normalized)) scopes.push(normalized);
    }
  }

  const createdAt = normalizeUnixSeconds(
    record.created_at ?? record.createdAt ?? record.issued_at ?? record.issuedAt,
  );
  const expiresAt = normalizeUnixSeconds(record.expires_at ?? record.expiresAt) ?? 0;
  let revokedAt = normalizeUnixSeconds(record.revoked_at ?? record.revokedAt);
  if (revokedAt === null && record.revoked === true) {
    revokedAt = createdAt ?? expiresAt ?? 0;
  }

  return {
    token_id: tokenId,
    label,
    seat,
    subject,
    scopes,
    created_at: createdAt,
    expires_at: expiresAt,
    revoked_at: revokedAt,
  };
}

/**
 * Constrói uma resposta estruturada de degradação honesta para listagem de tokens.
 * @param {Exclude<CallerTokensListStatus, 'ok'>} status
 * @param {string} error
 * @param {string} code
 * @param {number} httpStatus
 * @returns {CallerTokensListResult}
 */
export function createCallerTokensFailureResult(status, error, code, httpStatus) {
  return {
    status,
    tokens: [],
    error,
    code,
    httpStatus,
  };
}

/**
 * Resolve o estado de apresentação da tabela de tokens sem confundir falha com lista vazia.
 * @param {{ isPending?: boolean; isError?: boolean; error?: unknown; data?: CallerTokensListResult | null }} queryState
 * @returns {CallerTokensViewState}
 */
export function resolveCallerTokensViewState(queryState) {
  if (queryState?.isPending) {
    return { kind: 'loading', tokens: [], errorMessage: null, activeCount: 0 };
  }
  if (queryState?.isError) {
    const message =
      queryState.error instanceof Error && queryState.error.message
        ? queryState.error.message
        : CALLER_TOKEN_LIST_ERROR_MESSAGE;
    return { kind: 'error', tokens: [], errorMessage: message, activeCount: 0 };
  }
  const data = queryState?.data;
  if (!data || data.status !== 'ok' || !Array.isArray(data.tokens)) {
    return {
      kind: 'error',
      tokens: [],
      errorMessage: data?.error || CALLER_TOKEN_LIST_ERROR_MESSAGE,
      activeCount: 0,
    };
  }
  const tokens = data.tokens
    .map(item => normalizeCallerTokenMetadata(item))
    .filter(/** @returns {item is CallerTokenMetadata} */ item => item !== null);
  const activeCount = tokens.filter(item => item.revoked_at === null).length;
  if (tokens.length === 0) {
    return { kind: 'empty', tokens: [], errorMessage: null, activeCount: 0 };
  }
  return { kind: 'ready', tokens, errorMessage: null, activeCount };
}

/**
 * Atualiza otimisticamente o cache de listagem após emissão, descartando qualquer segredo bruto.
 * @param {CallerTokensListResult | undefined} current
 * @param {unknown} minted
 * @returns {CallerTokensListResult | undefined}
 */
export function applyOptimisticTokenMint(current, minted) {
  const metadata = normalizeCallerTokenMetadata(minted);
  if (!metadata) return current;
  const existing = current?.status === 'ok' && Array.isArray(current.tokens) ? current.tokens : [];
  const filtered = existing.filter(item => item.token_id !== metadata.token_id);
  return {
    status: 'ok',
    tokens: [metadata, ...filtered],
    error: null,
    code: null,
    httpStatus: 200,
  };
}

/**
 * Atualiza otimisticamente o cache de listagem após revogação de um token por token_id.
 * @param {CallerTokensListResult | undefined} current
 * @param {string} tokenId
 * @param {number} [revokedAt]
 * @returns {CallerTokensListResult | undefined}
 */
export function applyOptimisticTokenRevoke(
  current,
  tokenId,
  revokedAt = Math.floor(Date.now() / 1000),
) {
  if (!current || current.status !== 'ok' || !Array.isArray(current.tokens)) return current;
  return {
    ...current,
    tokens: current.tokens.map(item =>
      item.token_id === tokenId ? { ...item, revoked_at: revokedAt } : item,
    ),
  };
}

/**
 * @typedef {Object} CallerTokenCurlSnippetOptions
 * @property {string} verifyUrl
 * @property {string | null | undefined} [token]
 * @property {boolean} [showToken]
 * @property {string} seat
 * @property {string} subject
 */

/**
 * Constrói o comando cURL para `POST /v1/verify` com payload JSON serializado e
 * escapamento seguro para shell POSIX.
 * @param {CallerTokenCurlSnippetOptions} options
 * @returns {string}
 */
export function buildCallerTokenCurlSnippet({
  verifyUrl,
  token,
  showToken = false,
  seat,
  subject,
}) {
  const resolvedVerifyUrl =
    typeof verifyUrl === 'string' && verifyUrl.trim()
      ? verifyUrl.trim()
      : 'https://intra.arkhe.local/v1/verify';
  const hasToken = typeof token === 'string' && token.length > 0;
  const bearerValue = hasToken
    ? showToken
      ? token
      : '••••••••••••'
    : '<token-emitido>';
  const safeBearer = bearerValue.replace(/["\\$`]/g, '\\$&');
  const normalizedSeat = typeof seat === 'string' ? seat : '';
  const normalizedSubject =
    typeof subject === 'string' && subject.length > 0 ? subject : 'agent-verifier-ci';
  const payloadJson = JSON.stringify({
    seat: normalizedSeat,
    subject: normalizedSubject,
  });
  const shellSafePayload = payloadJson.replace(/'/g, "'\\''");
  return (
    `curl -X POST ${resolvedVerifyUrl} \\\n` +
    `  -H "Authorization: Bearer ${safeBearer}" \\\n` +
    `  -H "Content-Type: application/json" \\\n` +
    `  -d '${shellSafePayload}'`
  );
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

/**
 * Lista os metadados de CallerTokens do chamador autenticado sem expor segredos brutos.
 * Em caso de indisponibilidade (`404`/`501`, URL não configurada ou erro de rede), retorna
 * estado estruturado de erro/degradação honesta em vez de fingir lista vazia.
 * @param {{ id?: string } | null | undefined} user
 * @returns {Promise<CallerTokensListResult>}
 */
export async function listCallerTokens(user) {
  check(Boolean(user?.id), 401, 'Entre com sua conta para listar tokens.');

  const rawBaseUrl = (process.env.ARKHE_PROVENANCE_API_URL || '').trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[^\s/]+(?::\d+)?(?:\/[^\s]*)?$/.test(rawBaseUrl)) {
    return createCallerTokensFailureResult(
      'unavailable',
      CALLER_TOKEN_LIST_UNCONFIGURED_MESSAGE,
      'PROVENANCE_API_UNCONFIGURED',
      503,
    );
  }

  const auth = provenanceAuthHeader();
  let response;
  try {
    response = await fetch(`${rawBaseUrl}/v1/auth/tokens`, {
      method: 'GET',
      signal: AbortSignal.timeout(15_000),
      headers: {
        Accept: 'application/json',
        ...(auth ? { Authorization: auth } : {}),
      },
    });
  } catch {
    return createCallerTokensFailureResult(
      'error',
      CALLER_TOKEN_LIST_UNREACHABLE_MESSAGE,
      'TOKEN_LIST_UNREACHABLE',
      502,
    );
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (response.status === 404 || response.status === 501) {
    const upstreamMessage =
      payload && typeof payload === 'object' && typeof payload.error === 'string' && payload.error.trim()
        ? payload.error.trim()
        : '';
    const upstreamCode =
      payload && typeof payload === 'object' && typeof payload.code === 'string' && payload.code.trim()
        ? payload.code.trim()
        : 'TOKEN_LIST_UNSUPPORTED';
    return createCallerTokensFailureResult(
      'unavailable',
      upstreamMessage || CALLER_TOKEN_LIST_UNAVAILABLE_MESSAGE,
      upstreamCode,
      response.status,
    );
  }

  if (!response.ok) {
    const status = response.status >= 400 && response.status < 500 ? response.status : 502;
    const upstreamMessage =
      payload && typeof payload === 'object' && typeof payload.error === 'string' && payload.error.trim()
        ? payload.error.trim()
        : '';
    const upstreamCode =
      payload && typeof payload === 'object' && typeof payload.code === 'string' && payload.code.trim()
        ? payload.code.trim()
        : 'TOKEN_LIST_FAILED';
    return createCallerTokensFailureResult(
      'error',
      upstreamMessage || CALLER_TOKEN_LIST_ERROR_MESSAGE,
      upstreamCode,
      status,
    );
  }

  const rawItems = Array.isArray(payload)
    ? payload
    : payload && typeof payload === 'object' && Array.isArray(payload.tokens)
      ? payload.tokens
      : payload && typeof payload === 'object' && Array.isArray(payload.items)
        ? payload.items
        : null;

  if (!rawItems) {
    return createCallerTokensFailureResult(
      'error',
      'Resposta inválida do serviço ao listar CallerTokens.',
      'TOKEN_LIST_INVALID_RESPONSE',
      502,
    );
  }

  const tokens = rawItems
    .map(item => normalizeCallerTokenMetadata(item))
    .filter(/** @returns {item is CallerTokenMetadata} */ item => item !== null);

  return {
    status: 'ok',
    tokens,
    error: null,
    code: null,
    httpStatus: 200,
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
