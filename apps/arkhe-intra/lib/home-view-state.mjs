// @ts-check

/**
 * @typedef {'loading' | 'error' | 'ready'} HomeViewKind
 */

/**
 * @typedef {'documents' | 'published' | 'pending'} HomeMetricKey
 */

/**
 * Tabela estática congelada de rotas de drill-down dos 3 cards de `.metrics` na Home.
 * Complexidade DSA: O(1) tempo e O(1) espaço no lookup de destino.
 *
 * @type {Readonly<Record<HomeMetricKey, string>>}
 */
export const HOME_METRIC_ROUTES = Object.freeze({
  documents: '/documentos',
  published: '/documentos?state=published',
  pending: '#minhas-tarefas',
});

/**
 * @typedef {'–' | 'Indisponível' | 'Configurada' | 'Pendente'} HomeRekorLabel
 */

/**
 * @typedef {{
 *   documents?: readonly unknown[] | null,
 *   tasks?: readonly unknown[] | null,
 *   rekorConfigured?: boolean | null,
 * }} HomeDashboardDataLike
 */

/**
 * @typedef {{
 *   isPending?: boolean,
 *   isError?: boolean,
 *   error?: unknown,
 *   data?: HomeDashboardDataLike | null,
 * }} HomeViewStateInput
 */

/**
 * @typedef {{
 *   kind: HomeViewKind,
 *   rekorLabel: HomeRekorLabel,
 *   showEmptyDocs: boolean,
 *   showEmptyTasks: boolean,
 * }} HomeViewState
 */

/**
 * Resolve o estado canônico fail-closed da Home (`apps/arkhe-intra/app/page.tsx`)
 * e o rótulo fiduciário da âncora Rekor.
 *
 * Precedência (AACA/F0.1):
 * 1. `error` quando `isError === true` ou `Boolean(error)` (fail-closed, mesmo com `data` obsoleto).
 * 2. `loading` enquanto `isPending === true`.
 * 3. `error` (fail-closed) quando não há `data` válido fora de `loading`.
 * 4. `ready` somente com `data` válido, habilitando `showEmptyDocs` / `showEmptyTasks`
 *    apenas quando as respectivas coleções são arrays vazios.
 *
 * @param {HomeViewStateInput} [input]
 * @returns {HomeViewState}
 */
export function resolveHomeViewState(input = {}) {
  const { isPending, isError, error, data } = input ?? {};
  const hasError = Boolean(error) || isError === true;

  if (hasError) {
    return {
      kind: 'error',
      rekorLabel: 'Indisponível',
      showEmptyDocs: false,
      showEmptyTasks: false,
    };
  }

  if (isPending === true) {
    return {
      kind: 'loading',
      rekorLabel: '–',
      showEmptyDocs: false,
      showEmptyTasks: false,
    };
  }

  if (!data || typeof data !== 'object') {
    return {
      kind: 'error',
      rekorLabel: 'Indisponível',
      showEmptyDocs: false,
      showEmptyTasks: false,
    };
  }

  return {
    kind: 'ready',
    rekorLabel: data.rekorConfigured === true ? 'Configurada' : 'Pendente',
    showEmptyDocs: Array.isArray(data.documents) && data.documents.length === 0,
    showEmptyTasks: Array.isArray(data.tasks) && data.tasks.length === 0,
  };
}
