// @ts-check

/**
 * @typedef {'all' | 'active' | 'revoked'} AccountDirectoryStatusFilter
 * @typedef {'all' | 'owner' | 'reviewer' | 'author'} AccountDirectoryRoleFilter
 *
 * @typedef {Object} AccountDirectoryFilters
 * @property {string} q
 * @property {AccountDirectoryStatusFilter} status
 * @property {AccountDirectoryRoleFilter} role
 *
 * @typedef {URLSearchParams | { get: (name: string) => string | null; toString?: () => string } | string | Record<string, string | string[] | null | undefined> | null | undefined} AccountDirectorySearchParamsInput
 * @typedef {URLSearchParams | { toString: () => string } | string | null | undefined} AccountDirectoryBaseParamsInput
 */

/** @type {Readonly<AccountDirectoryFilters>} */
export const DEFAULT_ACCOUNT_DIRECTORY_FILTERS = Object.freeze({
  q: '',
  status: 'all',
  role: 'all',
});

const VALID_DIRECTORY_STATUSES = new Set(['all', 'active', 'revoked']);
const VALID_DIRECTORY_ROLES = new Set(['all', 'owner', 'reviewer', 'author']);

/**
 * @param {string | null | undefined} role
 * @returns {string}
 */
function directoryRoleLabel(role) {
  if (role === 'owner') return 'Governança';
  if (role === 'author') return 'Autoria';
  if (role === 'reviewer') return 'Revisão';
  return role || '';
}

/**
 * @param {string | null | undefined} value
 * @returns {string}
 */
function directoryShortFingerprint(value) {
  if (!value) return '–';
  if (value.length <= 12) return `b3:${value}`;
  return `b3:${value.slice(0, 6)}…${value.slice(-4)}`;
}

/**
 * Lê um parâmetro de consulta de forma segura a partir de URLSearchParams, string ou objeto simples.
 * @param {AccountDirectorySearchParamsInput} params
 * @param {string} key
 * @returns {string | null}
 */
function readParam(params, key) {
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
 * Normaliza o filtro de status em modo fail-closed (`all | active | revoked`).
 * @param {unknown} raw
 * @returns {AccountDirectoryStatusFilter}
 */
function normalizeDirectoryStatus(raw) {
  if (typeof raw !== 'string') return DEFAULT_ACCOUNT_DIRECTORY_FILTERS.status;
  const normalized = raw.trim().toLowerCase();
  if (VALID_DIRECTORY_STATUSES.has(normalized)) {
    return /** @type {AccountDirectoryStatusFilter} */ (normalized);
  }
  return DEFAULT_ACCOUNT_DIRECTORY_FILTERS.status;
}

/**
 * Normaliza o filtro de papel em modo fail-closed (`all | owner | reviewer | author`).
 * @param {unknown} raw
 * @returns {AccountDirectoryRoleFilter}
 */
function normalizeDirectoryRole(raw) {
  if (typeof raw !== 'string') return DEFAULT_ACCOUNT_DIRECTORY_FILTERS.role;
  const normalized = raw.trim().toLowerCase();
  if (VALID_DIRECTORY_ROLES.has(normalized)) {
    return /** @type {AccountDirectoryRoleFilter} */ (normalized);
  }
  return DEFAULT_ACCOUNT_DIRECTORY_FILTERS.role;
}

/**
 * Faz o parse fail-closed dos filtros do diretório de contas (`dirQ`, `dirStatus`, `dirRole`).
 * Valores desconhecidos em `dirStatus` ou `dirRole` retornam `'all'`.
 *
 * @param {AccountDirectorySearchParamsInput} searchParams
 * @returns {AccountDirectoryFilters}
 */
export function parseAccountDirectoryFilters(searchParams) {
  const rawQ = readParam(searchParams, 'dirQ');
  const q = typeof rawQ === 'string' ? rawQ.trim() : DEFAULT_ACCOUNT_DIRECTORY_FILTERS.q;
  const status = normalizeDirectoryStatus(readParam(searchParams, 'dirStatus'));
  const role = normalizeDirectoryRole(readParam(searchParams, 'dirRole'));
  return { q, status, role };
}

/**
 * Serializa os filtros do diretório em `URLSearchParams`, preservando parâmetros
 * não relacionados (como `tab=identidade`) e removendo chaves em estado padrão.
 *
 * @param {Partial<AccountDirectoryFilters> | null | undefined} filters
 * @param {AccountDirectoryBaseParamsInput} [currentParams]
 * @returns {URLSearchParams}
 */
export function serializeAccountDirectoryFilters(filters, currentParams) {
  const next = new URLSearchParams(
    currentParams == null
      ? ''
      : typeof currentParams === 'string'
        ? currentParams
        : currentParams.toString(),
  );

  const q = typeof filters?.q === 'string' ? filters.q.trim() : '';
  const status = normalizeDirectoryStatus(filters?.status);
  const role = normalizeDirectoryRole(filters?.role);

  if (q) {
    next.set('dirQ', q);
  } else {
    next.delete('dirQ');
  }

  if (status !== DEFAULT_ACCOUNT_DIRECTORY_FILTERS.status) {
    next.set('dirStatus', status);
  } else {
    next.delete('dirStatus');
  }

  if (role !== DEFAULT_ACCOUNT_DIRECTORY_FILTERS.role) {
    next.set('dirRole', role);
  } else {
    next.delete('dirRole');
  }

  return next;
}

/**
 * Filtra contas do diretório por busca textual (`pt-BR`), status e papel.
 *
 * @template {{ name?: string, email?: string, role?: string, status?: string, fingerprint?: string }} T
 * @param {readonly T[] | null | undefined} accounts
 * @param {Partial<AccountDirectoryFilters> | null | undefined} [filters]
 * @returns {T[]}
 */
export function filterDirectoryAccounts(accounts, filters = DEFAULT_ACCOUNT_DIRECTORY_FILTERS) {
  if (!Array.isArray(accounts) || accounts.length === 0) return [];

  const normalizedQuery =
    typeof filters?.q === 'string' ? filters.q.trim().toLocaleLowerCase('pt-BR') : '';
  const statusFilter = normalizeDirectoryStatus(filters?.status);
  const roleFilter = normalizeDirectoryRole(filters?.role);

  return accounts.filter(account => {
    const accountStatus = account.status === 'revoked' ? 'revoked' : 'active';
    if (statusFilter !== 'all' && accountStatus !== statusFilter) {
      return false;
    }

    if (roleFilter !== 'all' && account.role !== roleFilter) {
      return false;
    }

    if (!normalizedQuery) {
      return true;
    }

    const haystack = [
      account.name || '',
      account.email || '',
      account.role || '',
      directoryRoleLabel(account.role),
      accountStatus === 'revoked' ? 'revogada' : 'ativa',
      account.fingerprint || '',
      directoryShortFingerprint(account.fingerprint),
    ]
      .join(' ')
      .toLocaleLowerCase('pt-BR');

    return haystack.includes(normalizedQuery);
  });
}

/**
 * Constrói índice composto `Map<string, T[]>` em `O(R)` com chave `${targetId}:${revision}`
 * para lookup `O(1)` de solicitações de recuperação por conta e revisão.
 *
 * @template {{ targetId: string, revision: number }} T
 * @param {readonly T[] | null | undefined} recoveryRequests
 * @returns {Map<string, T[]>}
 */
export function indexRecoveryRequestsByAccount(recoveryRequests) {
  /** @type {Map<string, T[]>} */
  const index = new Map();
  if (!Array.isArray(recoveryRequests)) return index;

  for (const request of recoveryRequests) {
    if (!request || typeof request.targetId !== 'string' || request.revision == null) {
      continue;
    }
    const key = `${request.targetId}:${request.revision}`;
    const bucket = index.get(key);
    if (bucket) {
      bucket.push(request);
    } else {
      index.set(key, [request]);
    }
  }

  return index;
}
