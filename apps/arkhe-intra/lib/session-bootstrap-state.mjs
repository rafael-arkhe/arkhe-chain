// @ts-check

/**
 * @typedef {'loading' | 'unauthenticated' | 'session_error' | 'ready'} SessionBootstrapState
 */

/**
 * @typedef {{
 *   readonly isPending?: boolean,
 *   readonly isError?: boolean,
 *   readonly error?: unknown,
 *   readonly data?: unknown,
 * }} SessionBootstrapQueryLike
 */

/**
 * Retorna verdadeiro somente quando o erro representa resposta HTTP 401 explícita.
 *
 * @param {unknown} error
 * @returns {boolean}
 */
function isHttp401SessionError(error) {
  if (!error || typeof error !== 'object') return false;
  const status = /** @type {{ status?: unknown }} */ (error).status;
  return typeof status === 'number' && status === 401;
}

/**
 * Resolve de forma pura (O(1) tempo/espaço) e fail-closed o estado de bootstrap
 * de sessão compartilhado entre Arkhe-Intra, Arkhe Enterprise e Arkhe GovTech.
 *
 * Precedência:
 * 1. Erro ativo (`isError === true` ou `Boolean(error)`):
 *    - HTTP 401 numérico -> `'unauthenticated'` (único estado que autoriza redirect/CTA de login).
 *    - Qualquer outra falha (5xx, 429, 403, rede, erro desconhecido) -> `'session_error'`.
 * 2. Carregamento inicial (`isPending === true`) -> `'loading'`.
 * 3. Dados de usuário presentes (`data` objeto não nulo) -> `'ready'`.
 * 4. Ausência de `data` fora de `loading` -> `'session_error'` (fail-closed).
 *
 * @param {SessionBootstrapQueryLike | null | undefined} [query]
 * @returns {SessionBootstrapState}
 */
export function resolveSessionBootstrapState(query) {
  const { isPending, isError, error, data } = query ?? {};
  const hasError = isError === true || Boolean(error);

  if (hasError) {
    return isHttp401SessionError(error) ? 'unauthenticated' : 'session_error';
  }

  if (isPending === true) {
    return 'loading';
  }

  if (data && typeof data === 'object') {
    return 'ready';
  }

  return 'session_error';
}
