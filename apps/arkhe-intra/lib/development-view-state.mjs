// @ts-check

export const DEFAULT_PEM_LOAD_ERROR = 'Selecione uma chave PEM de até 2 KiB.';

/**
 * @typedef {'loading-session' | 'session-error' | 'forbidden' | 'detail-error' | 'ready'} DevelopmentViewKind
 */

/**
 * @typedef {{
 *   isPending?: boolean,
 *   isError?: boolean,
 *   isFetching?: boolean,
 *   error?: unknown,
 *   data?: { role?: string } | null,
 * }} DevelopmentSessionQueryLike
 */

/**
 * @typedef {{
 *   isPending?: boolean,
 *   isError?: boolean,
 *   isFetching?: boolean,
 *   error?: unknown,
 *   data?: unknown,
 * }} DevelopmentQueryLike
 */

/**
 * @typedef {{
 *   user?: DevelopmentSessionQueryLike | null,
 *   overview?: DevelopmentQueryLike | null,
 *   detail?: DevelopmentQueryLike | null,
 *   effectiveSelected?: string | null,
 * }} DevelopmentViewStateInput
 */

/**
 * @typedef {{
 *   kind: DevelopmentViewKind,
 *   isOwner: boolean,
 *   showWorkbench: boolean,
 *   hasSelectedRun: boolean,
 *   isOverviewPending: boolean,
 *   isOverviewError: boolean,
 *   isDetailPending: boolean,
 *   isDetailError: boolean,
 *   useDetailData: boolean,
 * }} DevelopmentViewState
 */

/**
 * @param {DevelopmentQueryLike | DevelopmentSessionQueryLike | null | undefined} query
 * @returns {boolean}
 */
function hasQueryError(query) {
  return Boolean(query?.error) || query?.isError === true;
}

/**
 * Formata falhas de validação/leitura de arquivo PEM preservando a mensagem
 * específica lançada por `readValidatedPemFile` e aplicando fallback fail-closed.
 *
 * @param {unknown} error
 * @returns {string}
 */
export function formatPemLoadError(error) {
  if (error instanceof Error && typeof error.message === 'string' && error.message.trim()) {
    return error.message.trim();
  }
  if (typeof error === 'string' && error.trim()) {
    return error.trim();
  }
  return DEFAULT_PEM_LOAD_ERROR;
}

/**
 * Resolve o estado canônico fail-closed da bancada de desenvolvimento.
 *
 * Precedência:
 * 1. `session-error` quando a consulta de sessão falha.
 * 2. `loading-session` enquanto a sessão ainda está pendente.
 * 3. `forbidden` quando a sessão não possui papel `owner` (fail-closed).
 * 4. `detail-error` quando há execução selecionada e a consulta de detalhe falha
 *    (recusando fallback silencioso para o resumo da listagem).
 * 5. `ready` nos demais casos para sessão `owner`.
 *
 * @param {DevelopmentViewStateInput} [input]
 * @returns {DevelopmentViewState}
 */
export function resolveDevelopmentViewState(input = {}) {
  const { user, overview, detail, effectiveSelected } = input ?? {};
  const hasSelectedRun =
    typeof effectiveSelected === 'string' && effectiveSelected.trim().length > 0;
  const isOverviewError = hasQueryError(overview);
  const isOverviewPending = !isOverviewError && Boolean(overview?.isPending);

  if (hasQueryError(user)) {
    return {
      kind: 'session-error',
      isOwner: false,
      showWorkbench: false,
      hasSelectedRun,
      isOverviewPending: false,
      isOverviewError: false,
      isDetailPending: false,
      isDetailError: false,
      useDetailData: false,
    };
  }

  if (user?.isPending === true) {
    return {
      kind: 'loading-session',
      isOwner: false,
      showWorkbench: false,
      hasSelectedRun,
      isOverviewPending: false,
      isOverviewError: false,
      isDetailPending: false,
      isDetailError: false,
      useDetailData: false,
    };
  }

  const isOwner = user?.data?.role === 'owner';
  if (!isOwner) {
    return {
      kind: 'forbidden',
      isOwner: false,
      showWorkbench: false,
      hasSelectedRun,
      isOverviewPending: false,
      isOverviewError: false,
      isDetailPending: false,
      isDetailError: false,
      useDetailData: false,
    };
  }

  const isDetailError = hasSelectedRun && hasQueryError(detail);
  if (isDetailError) {
    return {
      kind: 'detail-error',
      isOwner: true,
      showWorkbench: true,
      hasSelectedRun,
      isOverviewPending,
      isOverviewError,
      isDetailPending: false,
      isDetailError: true,
      useDetailData: false,
    };
  }

  const isDetailPending = hasSelectedRun && Boolean(detail?.isPending);
  const useDetailData = hasSelectedRun && !isDetailPending && Boolean(detail?.data);

  return {
    kind: 'ready',
    isOwner: true,
    showWorkbench: true,
    hasSelectedRun,
    isOverviewPending,
    isOverviewError,
    isDetailPending,
    isDetailError: false,
    useDetailData,
  };
}

/**
 * @typedef {'loading' | 'error' | 'empty_filtered' | 'ready'} DevelopmentCatalogStateKind
 */

/**
 * @typedef {{
 *   isPending?: boolean,
 *   isError?: boolean,
 *   error?: unknown,
 *   catalog?: { modules?: ReadonlyArray<unknown> } | ReadonlyArray<unknown> | null,
 *   filteredCount?: number,
 * }} DevelopmentCatalogStateInput
 */

/**
 * @typedef {{
 *   kind: DevelopmentCatalogStateKind,
 *   isPending: boolean,
 *   isError: boolean,
 *   isEmptyFiltered: boolean,
 *   isReady: boolean,
 *   canSelectModule: boolean,
 *   canSubmit: boolean,
 *   showCount: boolean,
 *   showCatalogGrid: boolean,
 *   totalCount: number,
 *   filteredCount: number,
 * }} DevelopmentCatalogState
 */

/**
 * Resolve a máquina de estados fechada (AACA/F0.1) para a consulta do catálogo
 * de módulos (`GET /api/development/catalog`) na bancada de desenvolvimento.
 *
 * Precedência fail-closed:
 * 1. `error`: quando `error` está presente ou `isError === true`, ou quando não
 *    está pendente e a lista de módulos do catálogo não foi carregada.
 * 2. `loading`: enquanto `isPending === true` (bloqueia `<select>` e envio;
 *    oculta `0 de 0`).
 * 3. `empty_filtered`: quando o catálogo está carregado mas `filteredCount === 0`.
 * 4. `ready`: quando o catálogo está carregado e há módulos filtrados visíveis.
 *
 * @param {DevelopmentCatalogStateInput} [input]
 * @returns {DevelopmentCatalogState}
 */
export function resolveDevelopmentCatalogState(input = {}) {
  const { isPending, isError, error, catalog, filteredCount } = input ?? {};
  const hasError = Boolean(error) || isError === true;

  if (hasError) {
    return {
      kind: 'error',
      isPending: false,
      isError: true,
      isEmptyFiltered: false,
      isReady: false,
      canSelectModule: false,
      canSubmit: false,
      showCount: false,
      showCatalogGrid: false,
      totalCount: 0,
      filteredCount: 0,
    };
  }

  if (isPending === true) {
    return {
      kind: 'loading',
      isPending: true,
      isError: false,
      isEmptyFiltered: false,
      isReady: false,
      canSelectModule: false,
      canSubmit: false,
      showCount: false,
      showCatalogGrid: false,
      totalCount: 0,
      filteredCount: 0,
    };
  }

  const modules = Array.isArray(catalog)
    ? catalog
    : catalog && typeof catalog === 'object' && 'modules' in catalog && Array.isArray(catalog.modules)
      ? catalog.modules
      : null;

  if (!modules) {
    return {
      kind: 'error',
      isPending: false,
      isError: true,
      isEmptyFiltered: false,
      isReady: false,
      canSelectModule: false,
      canSubmit: false,
      showCount: false,
      showCatalogGrid: false,
      totalCount: 0,
      filteredCount: 0,
    };
  }

  const totalCount = modules.length;
  const resolvedFilteredCount =
    typeof filteredCount === 'number' && Number.isFinite(filteredCount)
      ? Math.max(0, Math.min(totalCount, Math.trunc(filteredCount)))
      : totalCount;
  const hasLoadedModules = totalCount > 0;

  if (resolvedFilteredCount === 0) {
    return {
      kind: 'empty_filtered',
      isPending: false,
      isError: false,
      isEmptyFiltered: true,
      isReady: false,
      canSelectModule: hasLoadedModules,
      canSubmit: hasLoadedModules,
      showCount: true,
      showCatalogGrid: false,
      totalCount,
      filteredCount: 0,
    };
  }

  return {
    kind: 'ready',
    isPending: false,
    isError: false,
    isEmptyFiltered: false,
    isReady: true,
    canSelectModule: hasLoadedModules,
    canSubmit: hasLoadedModules,
    showCount: true,
    showCatalogGrid: true,
    totalCount,
    filteredCount: resolvedFilteredCount,
  };
}

/**
 * Enum fechado (AACA/F0.1) dos filtros de estado das execuções de desenvolvimento.
 */
export const DEVELOPMENT_RUN_STATUS_FILTERS = Object.freeze(
  /** @type {const} */ ([
    'all',
    'passed',
    'failed',
    'approved',
    'rejected',
    'halted',
    'generating',
    'testing',
  ]),
);

/**
 * @typedef {(typeof DEVELOPMENT_RUN_STATUS_FILTERS)[number]} DevelopmentRunStatusFilter
 */

/**
 * @typedef {'empty' | 'empty_filtered' | 'ready'} DevelopmentRunsFilterKind
 */

/**
 * @typedef {{
 *   all: number,
 *   passed: number,
 *   failed: number,
 *   approved: number,
 *   rejected: number,
 *   halted: number,
 *   generating: number,
 *   testing: number,
 * }} DevelopmentRunStatusCounts
 */

/**
 * @typedef {{
 *   id?: string,
 *   moduleId?: string,
 *   objective?: string,
 *   state?: string,
 *   failure?: string,
 *   proposal?: { summary?: string } | null,
 * }} DevelopmentRunLike
 */

/**
 * @typedef {{
 *   query?: string | null,
 *   status?: unknown,
 * }} DevelopmentRunsFilterOptions
 */

/** @type {ReadonlySet<string>} */
const DEVELOPMENT_RUN_STATUS_FILTER_SET = new Set(DEVELOPMENT_RUN_STATUS_FILTERS);

/**
 * Valida o filtro de estado em O(1) via ReadonlySet fechado, retornando `'all'`
 * em qualquer valor desconhecido ou inválido (fail-closed).
 *
 * @param {unknown} raw
 * @returns {DevelopmentRunStatusFilter}
 */
export function sanitizeDevelopmentRunStatusFilter(raw) {
  if (typeof raw === 'string' && DEVELOPMENT_RUN_STATUS_FILTER_SET.has(raw)) {
    return /** @type {DevelopmentRunStatusFilter} */ (raw);
  }
  return 'all';
}

/**
 * Normaliza o estado bruto de uma execução para a chave fechada de contagem/filtro
 * (mapeando `'interrupted'` do backend para o filtro `'halted'`).
 *
 * @param {unknown} rawState
 * @returns {Exclude<DevelopmentRunStatusFilter, 'all'> | null}
 */
function resolveRunStateBucket(rawState) {
  if (typeof rawState !== 'string') {
    return null;
  }
  const canonical = rawState === 'interrupted' ? 'halted' : rawState;
  if (canonical !== 'all' && DEVELOPMENT_RUN_STATUS_FILTER_SET.has(canonical)) {
    return /** @type {Exclude<DevelopmentRunStatusFilter, 'all'>} */ (canonical);
  }
  return null;
}

/**
 * Normaliza texto para busca insensível a acentos e caixa (NFD + lowercase).
 *
 * @param {unknown} value
 * @returns {string}
 */
function normalizeDevelopmentSearchText(value) {
  if (typeof value !== 'string') {
    return '';
  }
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}

/**
 * Conta execuções por estado em passagem única O(R) usando Map<string, number>
 * com espaço O(S) (S <= 8 estados fechados), evitando múltiplos `.filter()`.
 *
 * @param {ReadonlyArray<DevelopmentRunLike> | null | undefined} runs
 * @returns {DevelopmentRunStatusCounts}
 */
export function countDevelopmentRunsByState(runs) {
  /** @type {Map<DevelopmentRunStatusFilter, number>} */
  const counts = new Map();
  for (const key of DEVELOPMENT_RUN_STATUS_FILTERS) {
    counts.set(key, 0);
  }

  if (Array.isArray(runs)) {
    for (const run of runs) {
      if (!run || typeof run !== 'object') {
        continue;
      }
      counts.set('all', (counts.get('all') ?? 0) + 1);
      const bucket = resolveRunStateBucket(run.state);
      if (bucket) {
        counts.set(bucket, (counts.get(bucket) ?? 0) + 1);
      }
    }
  }

  return {
    all: counts.get('all') ?? 0,
    passed: counts.get('passed') ?? 0,
    failed: counts.get('failed') ?? 0,
    approved: counts.get('approved') ?? 0,
    rejected: counts.get('rejected') ?? 0,
    halted: counts.get('halted') ?? 0,
    generating: counts.get('generating') ?? 0,
    testing: counts.get('testing') ?? 0,
  };
}

/**
 * Filtra execuções de desenvolvimento em passagem única O(R) por estado e texto,
 * com normalização NFD/lowercase pré-computada fora do laço para `query`.
 * Distingue lista sem execuções (`empty`) de lista zerada por filtro (`empty_filtered`).
 *
 * @template {DevelopmentRunLike} T
 * @param {ReadonlyArray<T> | null | undefined} runs
 * @param {DevelopmentRunsFilterOptions} [options]
 * @returns {{ items: T[], kind: DevelopmentRunsFilterKind }}
 */
export function filterDevelopmentRuns(runs, options = {}) {
  const list = Array.isArray(runs) ? runs : [];
  if (list.length === 0) {
    return { items: [], kind: 'empty' };
  }

  const status = sanitizeDevelopmentRunStatusFilter(options?.status);
  const normalizedQuery = normalizeDevelopmentSearchText(options?.query);
  const hasQuery = normalizedQuery.length > 0;
  /** @type {T[]} */
  const items = [];

  for (const run of list) {
    if (!run || typeof run !== 'object') {
      continue;
    }
    if (status !== 'all' && resolveRunStateBucket(run.state) !== status) {
      continue;
    }
    if (hasQuery) {
      const haystack = normalizeDevelopmentSearchText(
        `${run.id ?? ''} ${run.moduleId ?? ''} ${run.objective ?? ''} ${run.state ?? ''} ${run.failure ?? ''} ${run.proposal?.summary ?? ''}`,
      );
      if (!haystack.includes(normalizedQuery)) {
        continue;
      }
    }
    items.push(run);
  }

  return {
    items,
    kind: items.length === 0 ? 'empty_filtered' : 'ready',
  };
}


