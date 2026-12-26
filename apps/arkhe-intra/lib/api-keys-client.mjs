/**
 * @typedef {'live' | 'test'} ApiKeyEnvironment
 * @typedef {'all' | ApiKeyEnvironment} ApiKeyEnvironmentFilter
 * @typedef {'active' | 'rotating' | 'revoked'} ApiKeyStatus
 * @typedef {'all' | ApiKeyStatus} ApiKeyStatusFilter
 *
 * @typedef {Object} ApiKeyFilterState
 * @property {string} query
 * @property {ApiKeyEnvironmentFilter} environment
 * @property {ApiKeyStatusFilter} status
 * @property {boolean} hideRevoked
 *
 * @typedef {Object} FilterableApiKey
 * @property {string} name
 * @property {string} seat
 * @property {string} keyPrefix
 * @property {string[]} scopes
 * @property {ApiKeyStatus} status
 *
 * @typedef {ReturnType<typeof setTimeout>} TimerHandle
 *
 * @typedef {Object} TimerHandleRef
 * @property {TimerHandle | null} current
 *
 * @typedef {Object} TimerScheduler
 * @property {(callback: () => void, delayMs: number) => TimerHandle} schedule
 * @property {(handle: TimerHandle) => void} cancel
 *
 * @typedef {URLSearchParams | { get: (name: string) => string | null; toString?: () => string } | string | Record<string, string | string[] | null | undefined> | null | undefined} ApiKeySearchParamsInput
 * @typedef {URLSearchParams | { toString: () => string } | string | null | undefined} ApiKeyBaseSearchParamsInput
 */

/** @type {Readonly<TimerScheduler>} */
const DEFAULT_TIMER_SCHEDULER = Object.freeze({
  schedule: (callback, delayMs) => setTimeout(callback, delayMs),
  cancel: handle => clearTimeout(handle),
});

/**
 * Cancela um timer pendente armazenado em uma ref mutável e zera a referência.
 * @param {TimerHandleRef} timerRef
 * @param {Pick<TimerScheduler, 'cancel'>} [scheduler]
 * @returns {boolean} `true` quando havia um timer pendente cancelado.
 */
export function clearResettableTimer(timerRef, scheduler = DEFAULT_TIMER_SCHEDULER) {
  if (timerRef.current == null) return false;
  const activeHandle = timerRef.current;
  timerRef.current = null;
  scheduler.cancel(activeHandle);
  return true;
}

/**
 * Agenda um timer cancelável em `timerRef`, cancelando qualquer execução anterior pendente
 * via `clearTimeout` antes de reagendar e limpando a referência quando o callback dispara.
 * @param {TimerHandleRef} timerRef
 * @param {() => void} onTimeout
 * @param {number} delayMs
 * @param {TimerScheduler} [scheduler]
 * @returns {TimerHandle}
 */
export function scheduleResettableTimer(
  timerRef,
  onTimeout,
  delayMs,
  scheduler = DEFAULT_TIMER_SCHEDULER,
) {
  clearResettableTimer(timerRef, scheduler);
  const handle = scheduler.schedule(() => {
    if (timerRef.current === handle) {
      timerRef.current = null;
    }
    onTimeout();
  }, delayMs);
  timerRef.current = handle;
  return handle;
}

/** @type {Readonly<ApiKeyFilterState>} */
export const DEFAULT_API_KEY_FILTERS = Object.freeze({
  query: '',
  environment: 'all',
  status: 'all',
  hideRevoked: false,
});

/**
 * Lê um parâmetro de consulta a partir de URLSearchParams, string ou objeto simples.
 * @param {ApiKeySearchParamsInput} params
 * @param {string} key
 * @returns {string | null}
 */
function readSearchParam(params, key) {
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
 * Normaliza o filtro de ambiente em modo fail-closed.
 * @param {unknown} raw
 * @returns {ApiKeyEnvironmentFilter}
 */
function normalizeApiKeyEnvironment(raw) {
  if (typeof raw !== 'string') return DEFAULT_API_KEY_FILTERS.environment;
  const value = raw.trim().toLowerCase();
  if (value === 'live' || value === 'test') return value;
  return DEFAULT_API_KEY_FILTERS.environment;
}

/**
 * Normaliza o filtro de status em modo fail-closed.
 * @param {unknown} raw
 * @returns {ApiKeyStatusFilter}
 */
function normalizeApiKeyStatus(raw) {
  if (typeof raw !== 'string') return DEFAULT_API_KEY_FILTERS.status;
  const value = raw.trim().toLowerCase();
  if (value === 'active' || value === 'rotating' || value === 'revoked') return value;
  return DEFAULT_API_KEY_FILTERS.status;
}

/**
 * Normaliza o parâmetro booleano `hideRevoked` (`1` | `true`) em modo fail-closed.
 * @param {unknown} raw
 * @returns {boolean}
 */
function normalizeHideRevokedParam(raw) {
  if (typeof raw !== 'string') return DEFAULT_API_KEY_FILTERS.hideRevoked;
  const value = raw.trim().toLowerCase();
  return value === '1' || value === 'true';
}

/**
 * Lê e normaliza em modo fail-closed os filtros de chaves de API a partir da URL.
 * Garante `hideRevoked: false` sempre que `keyStatus === 'revoked'`.
 * @param {ApiKeySearchParamsInput} params
 * @returns {ApiKeyFilterState}
 */
export function parseApiKeyFiltersFromSearchParams(params) {
  const rawQuery = readSearchParam(params, 'keyQ');
  const query = typeof rawQuery === 'string' ? rawQuery.trim() : DEFAULT_API_KEY_FILTERS.query;
  const environment = normalizeApiKeyEnvironment(readSearchParam(params, 'keyEnv'));
  const status = normalizeApiKeyStatus(readSearchParam(params, 'keyStatus'));
  const hideRevoked =
    status === 'revoked' ? false : normalizeHideRevokedParam(readSearchParam(params, 'hideRevoked'));

  return {
    query,
    environment,
    status,
    hideRevoked,
  };
}

/**
 * Clona `URLSearchParams` preservando `tab` e demais parâmetros externos,
 * escrevendo apenas filtros não-padrão e removendo chaves que retornam ao default.
 * @param {ApiKeyBaseSearchParamsInput} baseParams
 * @param {Partial<ApiKeyFilterState> | null | undefined} [filters]
 * @returns {URLSearchParams}
 */
export function serializeApiKeyFiltersToSearchParams(baseParams, filters = DEFAULT_API_KEY_FILTERS) {
  const params = new URLSearchParams(
    baseParams == null
      ? ''
      : typeof baseParams === 'string'
        ? baseParams
        : baseParams.toString(),
  );

  const query = typeof filters?.query === 'string' ? filters.query.trim() : DEFAULT_API_KEY_FILTERS.query;
  const environment = normalizeApiKeyEnvironment(filters?.environment);
  const status = normalizeApiKeyStatus(filters?.status);
  const hideRevoked = status === 'revoked' ? false : Boolean(filters?.hideRevoked);

  if (query.length > 0) {
    params.set('keyQ', query);
  } else {
    params.delete('keyQ');
  }

  if (environment !== DEFAULT_API_KEY_FILTERS.environment) {
    params.set('keyEnv', environment);
  } else {
    params.delete('keyEnv');
  }

  if (status !== DEFAULT_API_KEY_FILTERS.status) {
    params.set('keyStatus', status);
  } else {
    params.delete('keyStatus');
  }

  if (hideRevoked) {
    params.set('hideRevoked', '1');
  } else {
    params.delete('hideRevoked');
  }

  return params;
}

/**
 * Infere o ambiente de uma chave de API a partir do seu prefixo público.
 * @param {string | null | undefined} keyPrefix
 * @returns {'live' | 'test' | 'unknown'}
 */
export function inferApiKeyEnvironment(keyPrefix) {
  if (typeof keyPrefix !== 'string') return 'unknown';
  if (keyPrefix.startsWith('ark_live_')) return 'live';
  if (keyPrefix.startsWith('ark_test_')) return 'test';
  return 'unknown';
}

/**
 * Indica se há algum critério de busca ou filtro ativo.
 * @param {Partial<ApiKeyFilterState> | null | undefined} [filters]
 * @returns {boolean}
 */
export function hasActiveApiKeyFilters(filters) {
  if (!filters) return false;
  return (
    (typeof filters.query === 'string' && filters.query.trim().length > 0) ||
    (filters.environment !== undefined && filters.environment !== 'all') ||
    (filters.status !== undefined && filters.status !== 'all') ||
    Boolean(filters.hideRevoked)
  );
}

/**
 * Filtra chaves de API no cliente por busca textual, ambiente, status e ocultação de revogadas.
 * @template {FilterableApiKey} T
 * @param {readonly T[] | null | undefined} keys
 * @param {Partial<ApiKeyFilterState> | null | undefined} [filters]
 * @returns {T[]}
 */
export function filterApiKeys(keys, filters = DEFAULT_API_KEY_FILTERS) {
  if (!Array.isArray(keys)) return [];

  const query = typeof filters?.query === 'string' ? filters.query.trim().toLocaleLowerCase('pt-BR') : '';
  const environment = filters?.environment ?? 'all';
  const status = filters?.status ?? 'all';
  const hideRevoked = Boolean(filters?.hideRevoked);

  return keys.filter(key => {
    if (!key) return false;

    if (environment === 'live' || environment === 'test') {
      if (inferApiKeyEnvironment(key.keyPrefix) !== environment) return false;
    }

    if (status === 'active' || status === 'rotating' || status === 'revoked') {
      if (key.status !== status) return false;
    }

    if (hideRevoked && key.status === 'revoked') {
      return false;
    }

    if (query) {
      const scopesText = Array.isArray(key.scopes) ? key.scopes.join(' ') : '';
      const haystack = [key.name ?? '', key.seat ?? '', key.keyPrefix ?? '', scopesText]
        .join(' ')
        .toLocaleLowerCase('pt-BR');
      if (!haystack.includes(query)) return false;
    }

    return true;
  });
}
