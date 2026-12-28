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
 * @typedef {'documents' | 'published' | 'tasks'} HomeMetricCardId
 */

/**
 * @typedef {{
 *   viewKind?: HomeViewKind | string | null,
 *   documentsCount?: number | null,
 *   publishedCount?: number | null,
 *   tasksCount?: number | null,
 * }} HomeMetricCardsInput
 */

/**
 * @typedef {{
 *   id: HomeMetricCardId,
 *   label: string,
 *   value: string,
 *   href: string,
 *   ariaLabel: string,
 *   interactive: boolean,
 * }} HomeMetricCardDescriptor
 */

/**
 * Formata um contador não-negativo finito para exibição, falhando fechado para '–'.
 *
 * @param {number | null | undefined} count
 * @returns {string}
 */
function formatMetricCount(count) {
  if (typeof count !== 'number' || !Number.isFinite(count) || count < 0) {
    return '–';
  }
  return String(Math.trunc(count));
}

/**
 * Constrói a tupla fechada de 3 descriptors de métricas da Home (`apps/arkhe-intra/app/page.tsx`).
 *
 * Contrato AACA/F0.1 (tempo O(1), espaço O(1)):
 * - Retorna exatamente 3 descriptors (`documents`, `published`, `tasks`) na ordem canônica.
 * - Quando `viewKind !== 'ready'` (`loading`, `error` ou entrada inválida), retorna
 *   `interactive: false` e `value: '–'` (fail-closed, sem links quebrados nem zeros forjados).
 * - Quando `viewKind === 'ready'`, retorna `interactive: true` com links acionáveis de drill-down.
 *
 * @param {HomeMetricCardsInput} [input]
 * @returns {[HomeMetricCardDescriptor, HomeMetricCardDescriptor, HomeMetricCardDescriptor]}
 */
export function buildHomeMetricCards(input = {}) {
  const { viewKind, documentsCount, publishedCount, tasksCount } = input ?? {};
  const interactive = viewKind === 'ready';
  const inactiveStatus = viewKind === 'loading' ? 'carregando' : 'indisponível';

  const documentsValue = interactive ? formatMetricCount(documentsCount) : '–';
  const publishedValue = interactive ? formatMetricCount(publishedCount) : '–';
  const tasksValue = interactive ? formatMetricCount(tasksCount) : '–';

  return [
    {
      id: 'documents',
      label: 'DOCUMENTOS',
      value: documentsValue,
      href: HOME_METRIC_ROUTES.documents,
      ariaLabel: interactive
        ? `Documentos: ${documentsValue}. Abrir biblioteca de documentos`
        : `Documentos: ${inactiveStatus}`,
      interactive,
    },
    {
      id: 'published',
      label: 'PUBLICADOS',
      value: publishedValue,
      href: HOME_METRIC_ROUTES.published,
      ariaLabel: interactive
        ? `Publicados: ${publishedValue}. Abrir documentos publicados`
        : `Publicados: ${inactiveStatus}`,
      interactive,
    },
    {
      id: 'tasks',
      label: 'PARA VOCÊ',
      value: tasksValue,
      href: HOME_METRIC_ROUTES.pending,
      ariaLabel: interactive
        ? `Para você: ${tasksValue} ações pendentes. Ir para Minhas tarefas`
        : `Para você: ${inactiveStatus}`,
      interactive,
    },
  ];
}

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
