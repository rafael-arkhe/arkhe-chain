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
