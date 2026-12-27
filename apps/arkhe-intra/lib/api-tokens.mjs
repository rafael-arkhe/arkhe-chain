const DEFAULT_SEATS = ['prod-core-01', 'ci-runner-02', 'staging-edge-04'];
export const ALLOWED_SCOPES = ['verify:read', 'billing:read'];
export const MIN_TTL_SECONDS = 900;
export const MAX_TTL_SECONDS = 86_400;
export const DEFAULT_TTL_SECONDS = 3_600;
export const MAX_UPSTREAM_RESPONSE_BYTES = 1_048_576;

function check(condition, status, message) {
  if (!condition) throw Object.assign(new Error(message), { status });
}

function isBlockedMetadataOrLinkLocalHost(rawHost) {
  const host = String(rawHost || '').trim().replace(/\.+$/, '').toLowerCase();
  if (!host) return true;
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data'
  ) {
    return true;
  }
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      return isBlockedMetadataOrLinkLocalHost(mapped);
    }
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isBlockedMetadataOrLinkLocalHost(ipv4);
      }
    }
    return true;
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 169 && b === 254) return true;
    return false;
  }
  if (ip.includes(':')) {
    if (ip === 'fd00:ec2::254') return true;
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (Number.isFinite(firstHextet) && (firstHextet & 0xffc0) === 0xfe80) {
      return true;
    }
  }
  return false;
}

/**
 * Valida uma URL base de egresso upstream com proteção anti-SSRF, bloqueando
 * credenciais embutidas, query/fragment, metadados/link-local e HTTP fora de loopback.
 * @param {unknown} raw
 * @param {string} [label]
 * @returns {string}
 */
export function validateUpstreamBaseUrl(raw, label = 'ARKHE_PROVENANCE_API_URL') {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  check(
    Boolean(trimmed) && !/[\x00-\x1f\x7f]/.test(trimmed),
    503,
    `Configure ${label} com uma URL válida no servidor.`,
  );
  check(
    !trimmed.includes('?') && !trimmed.includes('#'),
    503,
    `${label} não pode conter query string nem fragmento.`,
  );
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    check(false, 503, `Configure ${label} com uma URL válida no servidor.`);
  }
  check(
    !parsed.username && !parsed.password,
    503,
    `${label} não permite credenciais embutidas na URL.`,
  );
  check(
    !parsed.search && !parsed.hash,
    503,
    `${label} não pode conter query string nem fragmento.`,
  );
  const host = parsed.hostname.replace(/\.+$/, '').toLowerCase();
  check(Boolean(host), 503, `Configure ${label} com um host válido no servidor.`);
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
  check(
    parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopback),
    503,
    `${label} deve usar HTTPS (HTTP permitido apenas para loopback local).`,
  );
  check(
    !isBlockedMetadataOrLinkLocalHost(host),
    503,
    `${label} rejeitada por proteção SSRF (endereço de metadados ou link-local).`,
  );
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

/**
 * Lê um corpo JSON de resposta HTTP impondo teto estrito de bytes e cancelando
 * o stream imediatamente caso o limite seja excedido.
 * @param {Response} response
 * @param {number} [maxBytes]
 * @returns {Promise<any>}
 */
export async function readBoundedJson(response, maxBytes = MAX_UPSTREAM_RESPONSE_BYTES) {
  const contentLength = response?.headers?.get?.('content-length');
  if (contentLength !== null && contentLength !== undefined) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel?.();
      throw Object.assign(
        new Error('Resposta do serviço upstream excedeu o limite máximo permitido.'),
        { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' },
      );
    }
  }
  const reader = response?.body?.getReader?.();
  if (!reader) return null;
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw Object.assign(
        new Error('Resposta do serviço upstream excedeu o limite máximo permitido.'),
        { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' },
      );
    }
    chunks.push(value);
  }
  if (total === 0) return null;
  const text = Buffer.concat(chunks, total).toString('utf8').trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function provenanceBaseUrl() {
  return validateUpstreamBaseUrl(
    process.env.ARKHE_PROVENANCE_API_URL,
    'ARKHE_PROVENANCE_API_URL',
  );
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

/**
 * Enum fechado AACA/F0.1 para filtro de status de CallerTokens.
 * @typedef {'all' | 'active' | 'revoked' | 'expired'} CallerTokenStatusFilter
 */

/**
 * Classificação unívoca de estado de um CallerToken em um instante `nowMs`.
 * @typedef {Exclude<CallerTokenStatusFilter, 'all'>} CallerTokenResolvedStatus
 */

/**
 * Estado normalizado dos filtros de busca e status de CallerTokens.
 * @typedef {Object} CallerTokenFilterState
 * @property {string} query
 * @property {CallerTokenStatusFilter} status
 */

/**
 * @typedef {URLSearchParams | { get: (name: string) => string | null; toString?: () => string } | string | Record<string, string | string[] | null | undefined> | null | undefined} CallerTokenSearchParamsInput
 * @typedef {URLSearchParams | { toString: () => string } | string | null | undefined} CallerTokenBaseSearchParamsInput
 */

/** @type {Readonly<CallerTokenFilterState>} */
export const DEFAULT_CALLER_TOKEN_FILTERS = Object.freeze({
  query: '',
  status: 'all',
});

/**
 * Lê um parâmetro de consulta a partir de URLSearchParams, string ou objeto simples.
 * @param {CallerTokenSearchParamsInput} params
 * @param {string} key
 * @returns {string | null}
 */
function readCallerTokenSearchParam(params, key) {
  if (params == null) return null;
  if (typeof params === 'string') {
    return new URLSearchParams(params).get(key);
  }
  if (typeof params.get === 'function') {
    return params.get(key);
  }
  if (typeof params === 'object') {
    const record = /** @type {Record<string, string | string[] | null | undefined>} */ (params);
    const raw = record[key];
    if (Array.isArray(raw)) return typeof raw[0] === 'string' ? raw[0] : null;
    return typeof raw === 'string' ? raw : null;
  }
  return null;
}

/**
 * Normaliza o filtro de status no enum fechado AACA/F0.1 em modo fail-closed.
 * Qualquer valor fora de `'all' | 'active' | 'revoked' | 'expired'` faz fallback para `'all'`.
 * @param {unknown} raw
 * @returns {CallerTokenStatusFilter}
 */
function normalizeCallerTokenStatusFilter(raw) {
  if (typeof raw !== 'string') return DEFAULT_CALLER_TOKEN_FILTERS.status;
  const value = raw.trim().toLowerCase();
  if (value === 'active' || value === 'revoked' || value === 'expired') {
    return value;
  }
  return DEFAULT_CALLER_TOKEN_FILTERS.status;
}

/**
 * Classifica o estado de um CallerToken de forma unívoca dado `nowMs`:
 * `revoked_at !== null` -> `'revoked'`;
 * senão se `expires_at <= Math.floor(nowMs / 1000)` -> `'expired'`;
 * senão -> `'active'`.
 * @param {Pick<CallerTokenMetadata, 'revoked_at' | 'expires_at'> | null | undefined} token
 * @param {number} [nowMs]
 * @returns {CallerTokenResolvedStatus}
 */
export function classifyCallerTokenStatus(token, nowMs = Date.now()) {
  if (token?.revoked_at !== null && token?.revoked_at !== undefined) {
    return 'revoked';
  }
  const nowSec = Math.floor(nowMs / 1000);
  const expiresAt = typeof token?.expires_at === 'number' ? token.expires_at : 0;
  if (expiresAt <= nowSec) {
    return 'expired';
  }
  return 'active';
}

/**
 * Lê e normaliza em modo fail-closed os parâmetros `ctQ` e `ctStatus` da URL.
 * Valores arbitrários em `ctStatus` fazem fallback determinístico para `'all'`.
 * @param {CallerTokenSearchParamsInput} params
 * @returns {CallerTokenFilterState}
 */
export function parseCallerTokenFiltersFromSearchParams(params) {
  const rawQuery = readCallerTokenSearchParam(params, 'ctQ');
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : DEFAULT_CALLER_TOKEN_FILTERS.query;
  const status = normalizeCallerTokenStatusFilter(readCallerTokenSearchParam(params, 'ctStatus'));
  return { query, status };
}

/**
 * Clona `baseParams` preservando parâmetros externos (ex.: `tab=tokens`),
 * escrevendo `ctQ`/`ctStatus` quando ativos e removendo chaves que voltam ao padrão.
 * @param {CallerTokenBaseSearchParamsInput} baseParams
 * @param {Partial<CallerTokenFilterState> | null | undefined} [filters]
 * @returns {URLSearchParams}
 */
export function serializeCallerTokenFiltersToSearchParams(
  baseParams,
  filters = DEFAULT_CALLER_TOKEN_FILTERS,
) {
  const params = new URLSearchParams(
    baseParams == null
      ? ''
      : typeof baseParams === 'string'
        ? baseParams
        : baseParams.toString(),
  );

  const query =
    typeof filters?.query === 'string' ? filters.query.trim() : DEFAULT_CALLER_TOKEN_FILTERS.query;
  const status = normalizeCallerTokenStatusFilter(filters?.status);

  if (query.length > 0) {
    params.set('ctQ', query);
  } else {
    params.delete('ctQ');
  }

  if (status !== DEFAULT_CALLER_TOKEN_FILTERS.status) {
    params.set('ctStatus', status);
  } else {
    params.delete('ctStatus');
  }

  return params;
}

/**
 * Indica se há busca textual ou filtro de status ativo para CallerTokens.
 * @param {Partial<CallerTokenFilterState> | null | undefined} [filters]
 * @returns {boolean}
 */
export function hasActiveCallerTokenFilters(filters) {
  if (!filters) return false;
  return (
    (typeof filters.query === 'string' && filters.query.trim().length > 0) ||
    normalizeCallerTokenStatusFilter(filters.status) !== DEFAULT_CALLER_TOKEN_FILTERS.status
  );
}

/**
 * Filtra CallerTokens em passagem única `O(N · L)` por `token_id`, `label`, `seat` ou `scopes`
 * e pelo enum fechado `CallerTokenStatusFilter` avaliado em `nowMs`.
 * @template {CallerTokenMetadata} T
 * @param {readonly T[] | null | undefined} tokens
 * @param {Partial<CallerTokenFilterState> | null | undefined} [filter]
 * @param {number} [nowMs]
 * @returns {T[]}
 */
export function filterCallerTokens(
  tokens,
  filter = DEFAULT_CALLER_TOKEN_FILTERS,
  nowMs = Date.now(),
) {
  if (!Array.isArray(tokens)) return [];

  const normalizedQuery =
    typeof filter?.query === 'string' ? filter.query.trim().toLowerCase() : '';
  const statusFilter = normalizeCallerTokenStatusFilter(filter?.status);
  const nowSec = Math.floor(nowMs / 1000);
  /** @type {T[]} */
  const result = [];

  for (const token of tokens) {
    if (!token) continue;

    if (statusFilter !== 'all') {
      const tokenStatus =
        token.revoked_at !== null && token.revoked_at !== undefined
          ? 'revoked'
          : (typeof token.expires_at === 'number' ? token.expires_at : 0) <= nowSec
            ? 'expired'
            : 'active';
      if (tokenStatus !== statusFilter) continue;
    }

    if (normalizedQuery) {
      const scopesText = Array.isArray(token.scopes) ? token.scopes.join(' ') : '';
      const haystack = `${token.token_id ?? ''} ${token.label ?? ''} ${token.seat ?? ''} ${scopesText}`.toLowerCase();
      if (!haystack.includes(normalizedQuery)) continue;
    }

    result.push(token);
  }

  return result;
}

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
  let configured = false;
  try {
    validateUpstreamBaseUrl(process.env.ARKHE_PROVENANCE_API_URL, 'ARKHE_PROVENANCE_API_URL');
    configured = true;
  } catch {
    configured = false;
  }
  return {
    seats: configuredSeats(),
    scopes: [...ALLOWED_SCOPES],
    defaultTtlSeconds: DEFAULT_TTL_SECONDS,
    minTtlSeconds: MIN_TTL_SECONDS,
    maxTtlSeconds: MAX_TTL_SECONDS,
    verifyEndpoint: publicVerifyEndpoint(),
    configured,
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

  let baseUrl;
  try {
    baseUrl = validateUpstreamBaseUrl(
      process.env.ARKHE_PROVENANCE_API_URL,
      'ARKHE_PROVENANCE_API_URL',
    );
  } catch {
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
    response = await fetch(`${baseUrl}/v1/auth/tokens`, {
      method: 'GET',
      redirect: 'error',
      cache: 'no-store',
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
    payload = await readBoundedJson(response);
  } catch (err) {
    return createCallerTokensFailureResult(
      'error',
      err instanceof Error && err.message ? err.message : CALLER_TOKEN_LIST_ERROR_MESSAGE,
      typeof err?.code === 'string' ? err.code : 'TOKEN_LIST_FAILED',
      502,
    );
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
      redirect: 'error',
      cache: 'no-store',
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

  const payload = (await readBoundedJson(response)) || {};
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
      redirect: 'error',
      cache: 'no-store',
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

  const payload = (await readBoundedJson(response)) || {};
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
