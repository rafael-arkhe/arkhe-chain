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
 */

/** @type {Readonly<ApiKeyFilterState>} */
export const DEFAULT_API_KEY_FILTERS = Object.freeze({
  query: '',
  environment: 'all',
  status: 'all',
  hideRevoked: false,
});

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
