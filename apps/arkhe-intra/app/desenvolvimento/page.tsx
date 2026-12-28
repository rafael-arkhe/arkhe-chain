'use client';
import Link from 'next/link';
import { Suspense, useEffect, useMemo, useState, type ChangeEvent } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, StopCircle } from 'lucide-react';
import {
  api,
  formatUiError,
  readValidatedPemFile,
  signLocally,
  signHexLocally,
} from '@/lib/client';
import {
  developmentStateLabels as labels,
  type DevelopmentCatalog as Catalog,
  type DevelopmentOverview as Overview,
  type DevelopmentPreview as Preview,
  type DevelopmentRun as Run,
  type User,
} from '@/lib/types';
import {
  PageTitle,
  Notice,
  Empty,
  LoadingCards,
  QueryPanelState,
  CopyButton,
  Digest,
  LiveStatus,
  SearchFilterField,
  TauBadge,
  type Tau,
} from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import {
  implementedLayers,
  resolveImplementedLayerId,
  runScreen,
  unimplementedLayers,
} from '@/lib/bench.mjs';
import {
  DEVELOPMENT_RUN_STATUS_FILTERS,
  countDevelopmentRunsByState,
  filterDevelopmentRuns,
  formatPemLoadError,
  resolveDevelopmentCatalogState,
  resolveDevelopmentViewState,
  sanitizeDevelopmentRunStatusFilter,
  type DevelopmentRunStatusFilter,
} from '@/lib/development-view-state.mjs';
import { buildUsfViewHref, USF_LABS } from '@/lib/usf-studio';

type NativeChallenge = {
  signing_payload_hex: string;
  operation_id: string;
  expires_at: number;
  spec: { image: string; artifact_digest: number[]; module: string };
};

const boundaryLabel: Record<string, string> = {
  reference: 'Implementação de referência',
  skeleton: 'Esqueleto sem efeito',
  'implemented-baseline': 'Baseline existente · evolução pendente',
};

const runStatusFilterLabels: Record<DevelopmentRunStatusFilter, string> = {
  all: 'Todas',
  passed: labels.passed,
  failed: labels.failed,
  approved: labels.approved,
  rejected: labels.rejected,
  halted: labels.interrupted,
  generating: labels.generating,
  testing: labels.testing,
};

function buildDevelopmentUrl(runId: string, layerId: string): string {
  const params = new URLSearchParams();
  if (runId) params.set('run', runId);
  if (layerId) params.set('layer', layerId);
  const query = params.toString();
  return query ? `/desenvolvimento?${query}` : '/desenvolvimento';
}

function resolveRunTau(run: Run, sandboxConfigured: boolean): { tauStatus: Tau; degraded: boolean } {
  if (run.state === 'approved' && Boolean(run.evidenceDigest) && sandboxConfigured) {
    return { tauStatus: 'CONFIRMADO', degraded: false };
  }
  if (run.state === 'passed' && Boolean(run.evidenceDigest)) {
    return { tauStatus: 'DERIVADO', degraded: !sandboxConfigured };
  }
  if (run.state === 'failed' || run.state === 'halted' || run.state === 'rejected') {
    return { tauStatus: 'NÃO ENCONTRADO', degraded: true };
  }
  if (run.state === 'generating' || run.state === 'testing') {
    return { tauStatus: 'HIPÓTESE', degraded: !sandboxConfigured };
  }
  return { tauStatus: 'REPORTADO', degraded: !sandboxConfigured };
}

function DevelopmentWorkbench() {
  const client = useQueryClient();
  const router = useRouter();
  const searchParams = useSearchParams();
  const urlRun = searchParams.get('run') || '';
  const urlLayer = searchParams.get('layer') || '';

  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = !user.isPending && !user.error && user.data?.role === 'owner';
  const overview = useQuery({
    queryKey: ['development'],
    queryFn: () => api<Overview>('development'),
    enabled: owner,
    refetchInterval: 5000,
  });
  const catalog = useQuery({
    queryKey: ['development-catalog'],
    queryFn: () =>
      api<Catalog>('development/catalog', undefined, 'GET', {}, { cache: 'no-cache' }),
    enabled: owner,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  });

  const [moduleId, setModule] = useState('arkhe-agent');
  const [objective, setObjective] = useState('');
  const [selected, setSelected] = useState(urlRun);
  const [activeLayer, setActiveLayer] = useState(() => resolveImplementedLayerId(urlLayer));
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [governancePem, setGovernancePem] = useState('');
  const [reviewerPem, setReviewerPem] = useState('');
  const [catalogFilter, setCatalogFilter] = useState('');
  const [boundaryFilter, setBoundaryFilter] = useState<
    'all' | 'reference' | 'implemented-baseline' | 'skeleton'
  >('all');
  const [runFilterQuery, setRunFilterQuery] = useState('');
  const [runStatusFilter, setRunStatusFilter] = useState<DevelopmentRunStatusFilter>('all');

  useEffect(() => {
    if (urlRun && urlRun !== selected) {
      setSelected(urlRun);
    }
  }, [urlRun, selected]);

  useEffect(() => {
    if (urlLayer) {
      setActiveLayer(resolveImplementedLayerId(urlLayer));
    }
  }, [urlLayer]);

  const runs = overview.data?.runs ?? [];
  const runStatusCounts = useMemo(() => countDevelopmentRunsByState(runs), [runs]);
  const filteredRuns = useMemo(
    () => filterDevelopmentRuns(runs, { query: runFilterQuery, status: runStatusFilter }),
    [runs, runFilterQuery, runStatusFilter],
  );
  const effectiveSelected =
    selected || (runs.length > 0 ? runs[0].id : '');

  function selectRun(runId: string) {
    setSelected(runId);
    setGovernancePem('');
    setReviewerPem('');
    setNativeChallenge(null);
    router.replace(buildDevelopmentUrl(runId, urlLayer ? activeLayer : ''), { scroll: false });
  }

  function selectLayer(layerId: string) {
    const resolved = resolveImplementedLayerId(layerId);
    setActiveLayer(resolved);
    router.replace(buildDevelopmentUrl(effectiveSelected, resolved), { scroll: false });
  }

  const detail = useQuery({
    queryKey: ['development-run', effectiveSelected],
    queryFn: () => api<Run>('development/runs/' + effectiveSelected),
    enabled: owner && Boolean(effectiveSelected),
    refetchInterval: 5000,
  });
  const preview = useQuery({
    queryKey: ['native-preview', effectiveSelected],
    queryFn: () => api<Preview>('development/runs/' + effectiveSelected + '/preview'),
    enabled: owner && Boolean(effectiveSelected),
    refetchInterval: 5000,
  });
  const [nativeChallenge, setNativeChallenge] = useState<NativeChallenge | null>(null);

  const modules = catalog.data?.modules ?? [];
  const module = modules.find(row => row.id === moduleId);
  const referenceModules = modules.filter(row => row.boundary === 'reference');
  const baselineModules = modules.filter(row => row.boundary === 'implemented-baseline');
  const filteredCatalog = modules.filter(
    row =>
      (boundaryFilter === 'all' || row.boundary === boundaryFilter) &&
      `${row.id} ${row.path} ${row.criterion}`
        .toLocaleLowerCase('pt-BR')
        .includes(catalogFilter.toLocaleLowerCase('pt-BR')),
  );
  const catalogState = resolveDevelopmentCatalogState({
    isPending: catalog.isPending,
    isError: catalog.isError,
    error: catalog.error,
    catalog: catalog.data,
    filteredCount: filteredCatalog.length,
  });
  const hasValidModule = catalogState.canSelectModule && Boolean(module);

  const viewState = resolveDevelopmentViewState({ user, overview, detail, effectiveSelected });
  const activeRun = viewState.useDetailData ? (detail.data ?? null) : null;
  const activeRunTau = activeRun
    ? resolveRunTau(activeRun, Boolean(overview.data?.policy.sandboxConfigured))
    : null;
  const benchContext = activeRun ? { run: activeRun, preview: preview.data ?? null } : null;
  const selectedLayerView = runScreen(activeLayer, benchContext);

  async function operation(task: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await task();
      await client.invalidateQueries({ queryKey: ['development'] });
      await client.invalidateQueries({ queryKey: ['development-run'] });
      await client.invalidateQueries({ queryKey: ['native-preview'] });
    } catch (e) {
      setError(formatUiError(e, 'Operação indisponível.'));
    } finally {
      setBusy(false);
    }
  }

  async function handlePemFileChange(
    event: ChangeEvent<HTMLInputElement>,
    onLoaded: (pem: string) => void,
  ) {
    try {
      const pem = await readValidatedPemFile(event.target.files?.[0]);
      onLoaded(pem);
      setError('');
    } catch (caughtError) {
      onLoaded('');
      setError(formatPemLoadError(caughtError));
    } finally {
      event.target.value = '';
    }
  }

  const runFormBusy = busy || Boolean(overview.data?.busy);

  function submitRun() {
    if (
      runFormBusy ||
      !catalogState.canSubmit ||
      !hasValidModule ||
      !overview.data?.policy.sandboxConfigured ||
      objective.trim().length < 10
    ) {
      return;
    }
    void operation(async () => {
      const run = await api<Run>('development/runs', { moduleId, objective });
      selectRun(run.id);
    });
  }

  const trimmedLength = objective.trim().length;
  const unimplementedNames = unimplementedLayers.map(layer => layer.title).join(', ');

  return (
    <>
      <PageTitle eyebrow="EVOLUÇÃO VERIFICÁVEL" title="Bancada de desenvolvimento">
        <Link className="button secondary" href={buildUsfViewHref('graph')}>
          Grafo DAG USF P7 ({USF_LABS.length} Labs)
        </Link>
      </PageTitle>
      <p className="page-description">
        Arkhe gera uma proposta para um módulo e executa testes sem rede em uma sandbox. A
        governança revisa a evidência, inspeciona as camadas ativas e assina a exportação para
        incorporação no mesmo espaço.
      </p>
      <Notice>
        Capacidade AGI ainda não demonstrada. Testes aprovados comprovam somente os casos
        executados. As alterações não são aplicadas ao aplicativo em execução.
      </Notice>
      {error && <Notice error>{error}</Notice>}
      {viewState.kind === 'loading-session' ? (
        <div className="query-panel-loading" data-loading-state="loading" aria-busy="true">
          <LoadingCards />
        </div>
      ) : viewState.kind === 'session-error' ? (
        <QueryPanelState
          isPending={false}
          isError
          error={user.error}
          errorMessage="Não foi possível verificar a sessão de governança."
          onRetry={() => void user.refetch()}
          retryDisabled={user.isFetching}
        />
      ) : viewState.kind === 'forbidden' ? (
        <Notice>Esta bancada exige uma credencial de governança.</Notice>
      ) : (
        <QueryPanelState
          isPending={overview.isPending}
          isError={Boolean(overview.error)}
          error={overview.error}
          errorMessage="Não foi possível carregar os dados da bancada de desenvolvimento."
          onRetry={() => void overview.refetch()}
          retryDisabled={overview.isFetching}
        >
          <div className="development-grid">
            <section className="panel development-panel">
              <h2>Uma melhoria por execução</h2>
              <p>
                {overview.data?.policy.sandboxConfigured
                  ? 'Imagem configurada · disponibilidade verificada antes de cada execução.'
                  : 'Configure a imagem de desenvolvimento Podman para habilitar os testes.'}
              </p>
              <form
                onSubmit={event => {
                  event.preventDefault();
                  submitRun();
                }}
              >
                <label htmlFor="development-module">Módulo</label>
                <select
                  id="development-module"
                  disabled={runFormBusy || !catalogState.canSelectModule}
                  value={hasValidModule ? moduleId : ''}
                  onChange={event => setModule(event.target.value)}
                >
                  {!catalogState.canSelectModule ? (
                    <option value="">
                      {catalogState.isError
                        ? 'Catálogo de módulos indisponível'
                        : 'Carregando catálogo de módulos…'}
                    </option>
                  ) : (
                    <>
                      <optgroup label="Módulos cognitivos (referência)">
                        {referenceModules.map(row => (
                          <option key={row.id} value={row.id}>
                            {row.id}
                          </option>
                        ))}
                      </optgroup>
                      <optgroup label="Baselines implementados">
                        {baselineModules.map(row => (
                          <option key={row.id} value={row.id}>
                            {row.id}
                          </option>
                        ))}
                      </optgroup>
                    </>
                  )}
                </select>
                <label htmlFor="development-objective">Objetivo verificável</label>
                <textarea
                  id="development-objective"
                  minLength={10}
                  maxLength={2000}
                  required
                  disabled={runFormBusy}
                  rows={5}
                  placeholder="Ex.: acrescentar teste de regressão para planos vazios, preservando o contrato existente."
                  value={objective}
                  onChange={event => setObjective(event.target.value)}
                  onKeyDown={event => {
                    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
                      event.preventDefault();
                      submitRun();
                    }
                  }}
                />
                <div className="field-help">
                  <span>Atalho: Ctrl+Enter · mínimo 10 caracteres</span>
                  <span data-short={trimmedLength > 0 && trimmedLength < 10 ? 'true' : 'false'}>
                    {trimmedLength} / 2000
                  </span>
                </div>
                {hasValidModule && module ? (
                  <>
                    <p>
                      <strong>Critério de evolução</strong>
                      <br />
                      {module.criterion}
                    </p>
                    <code>{module.test}</code>
                  </>
                ) : null}
                <button
                  className="button"
                  disabled={
                    runFormBusy ||
                    !catalogState.canSubmit ||
                    !hasValidModule ||
                    !overview.data?.policy.sandboxConfigured ||
                    trimmedLength < 10
                  }
                >
                  Gerar e testar em sandbox
                </button>
              </form>
            </section>

            <section className="panel development-panel">
              <h2>
                {runs.length > 0
                  ? `Execuções e evidências · ${filteredRuns.items.length} de ${runs.length}`
                  : 'Execuções e evidências'}
              </h2>
              {filteredRuns.kind === 'empty' ? (
                <p>
                  Nenhuma execução registrada. Comece por uma melhoria pequena com teste
                  reproduzível.
                </p>
              ) : (
                <>
                  <SearchFilterField
                    className="catalog-search"
                    value={runFilterQuery}
                    onChange={setRunFilterQuery}
                    ariaLabel="Filtrar execuções por ID, módulo ou objetivo"
                    placeholder="Filtrar por ID, módulo ou objetivo…"
                    clearLabel="Limpar filtro de execuções"
                    searchIconSize={17}
                    clearIconSize={15}
                  />
                  <div className="catalog-filters" role="group" aria-label="Filtrar execuções por estado">
                    {DEVELOPMENT_RUN_STATUS_FILTERS.map(statusKey => (
                      <button
                        key={statusKey}
                        type="button"
                        className="catalog-pill"
                        aria-pressed={runStatusFilter === statusKey}
                        onClick={() => setRunStatusFilter(sanitizeDevelopmentRunStatusFilter(statusKey))}
                      >
                        {runStatusFilterLabels[statusKey]} ({runStatusCounts[statusKey]})
                      </button>
                    ))}
                  </div>
                  {filteredRuns.kind === 'empty_filtered' ? (
                    <Empty title="Nenhuma execução encontrada">
                      <p>
                        Ajuste o estado selecionado ou o termo de busca para visualizar as execuções
                        registradas.
                      </p>
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() => {
                          setRunStatusFilter('all');
                          setRunFilterQuery('');
                        }}
                      >
                        Limpar filtros
                      </button>
                    </Empty>
                  ) : (
                    filteredRuns.items.map(run => (
                      <button
                        type="button"
                        key={run.id}
                        className="development-run"
                        aria-pressed={effectiveSelected === run.id}
                        onClick={() => selectRun(run.id)}
                      >
                        <div className="development-run-head">
                          <strong>{run.moduleId}</strong>
                          <span className="boundary-chip" data-state={run.state}>
                            {labels[run.state] || run.state}
                          </span>
                        </div>
                        <small>{run.objective}</small>
                      </button>
                    ))
                  )}
                </>
              )}
            </section>
          </div>

          <LiveStatus
            visuallyHidden
            message={
              activeRun
                ? `${activeRun.moduleId} · ${labels[activeRun.state] || activeRun.state}. ${
                    activeRun.proposal?.summary ||
                    activeRun.failure ||
                    'Aguardando resultado do trabalhador local.'
                  }`
                : ''
            }
          />
          <LiveStatus
            visuallyHidden
            message={
              effectiveSelected && !preview.error
                ? `Preview nativo protegido: ${preview.data?.state || 'Consultando'} · tentativas: ${
                    preview.data?.attempts || 0
                  }${
                    preview.data?.operationId
                      ? ` · operação ${preview.data.operationId}`
                      : ''
                  }`
                : ''
            }
          />
          <LiveStatus
            visuallyHidden
            message={
              selectedLayerView
                ? `Limite ${selectedLayerView.title}: ${selectedLayerView.line}`
                : ''
            }
          />

          <section
            className="panel development-panel"
            aria-label="Inspeção da execução e camadas ativas"
          >
            <div className="development-workbench-grid">
              <div className="development-proposal-col">
                {effectiveSelected ? (
                  <QueryPanelState
                    isPending={viewState.isDetailPending}
                    isError={viewState.isDetailError}
                    error={detail.error}
                    errorMessage="Não foi possível carregar os detalhes da execução selecionada."
                    onRetry={() => void detail.refetch()}
                    retryDisabled={detail.isFetching}
                  >
                    {activeRun ? (
                      <>
                    <div className="development-proposal-head">
                      <h2>
                        {activeRun.moduleId} · {labels[activeRun.state] || activeRun.state}{' '}
                        {activeRunTau && (
                          <TauBadge
                            tau={activeRunTau.tauStatus}
                            degraded={activeRunTau.degraded}
                            data-testid="development-tau-badge"
                          />
                        )}
                      </h2>
                      <div className="bench-head-group">
                        <code className="development-run-id">ID: {activeRun.id}</code>
                        <CopyButton
                          value={activeRun.id}
                          label="Copiar ID"
                          copiedLabel="ID copiado"
                          ariaLabel={`Copiar ID da execução ${activeRun.id}`}
                          copiedAnnouncement="ID da execução copiado para a área de transferência."
                          failedAnnouncement="Não foi possível copiar o ID da execução."
                        />
                      </div>
                    </div>
                    <p>
                      {activeRun.proposal?.summary ||
                        activeRun.failure ||
                        activeRun.objective ||
                        'Aguardando resultado do trabalhador local.'}
                    </p>
                    <div className="development-digests">
                      <div>
                        <small>Proposta SHA256</small>
                        {activeRun.proposalDigest ? (
                          <Digest value={activeRun.proposalDigest} />
                        ) : (
                          <span>pendente</span>
                        )}
                      </div>
                      <div>
                        <small>Evidência SHA256</small>
                        {activeRun.evidenceDigest ? (
                          <Digest value={activeRun.evidenceDigest} />
                        ) : (
                          <span>pendente</span>
                        )}
                      </div>
                    </div>
                    {activeRun.proposal?.files.map(file => (
                      <details key={file.path}>
                        <summary>{file.path}</summary>
                        <pre>{file.content}</pre>
                      </details>
                    ))}
                    <details>
                      <summary>Saída dos testes</summary>
                      {activeRun.log?.trim() ? (
                        <div className="bench-artifact-footer">
                          <CopyButton
                            value={activeRun.log}
                            label="Copiar log"
                            copiedLabel="Log copiado"
                            ariaLabel="Copiar saída dos testes da execução"
                            copiedAnnouncement="Saída dos testes copiada para a área de transferência."
                            failedAnnouncement="Não foi possível copiar a saída dos testes."
                          />
                        </div>
                      ) : null}
                      <pre>{activeRun.log || 'Nenhuma saída de teste disponível.'}</pre>
                    </details>
                    {activeRun.state === 'passed' && (
                      <div className="development-signing-box">
                        <label htmlFor="development-key">
                          Chave privada de governança (uso local)
                        </label>
                        <input
                          key={effectiveSelected}
                          id="development-key"
                          type="file"
                          accept=".pem"
                          disabled={busy}
                          onChange={event => void handlePemFileChange(event, setGovernancePem)}
                        />
                        <button
                          className="button"
                          type="button"
                          disabled={busy || !governancePem}
                          onClick={() =>
                            void operation(async () => {
                              const challenge = await api<{ statement: string }>(
                                'development/runs/' + effectiveSelected + '/challenge',
                              );
                              await api('development/runs/' + effectiveSelected + '/approve', {
                                signature: await signLocally(governancePem, challenge.statement),
                              });
                              setGovernancePem('');
                            })
                          }
                        >
                          Assinar aprovação de exportação
                        </button>
                      </div>
                    )}
                    <div className="development-actions-row">
                      {['generating', 'testing'].includes(activeRun.state) && (
                        <button
                          className="button secondary bench-halt-button"
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void operation(async () => {
                              await api('development/runs/' + effectiveSelected + '/halt', {});
                            })
                          }
                        >
                          <StopCircle size={15} aria-hidden="true" />
                          Interromper execução
                        </button>
                      )}
                      {['passed', 'failed'].includes(activeRun.state) && (
                        <button
                          className="button secondary"
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void operation(async () => {
                              await api('development/runs/' + effectiveSelected + '/reject', {});
                            })
                          }
                        >
                          Rejeitar proposta
                        </button>
                      )}
                      <a
                        className="button secondary"
                        href={'/api/development/runs/' + effectiveSelected}
                        download={'arkhe-development-' + effectiveSelected + '.json'}
                      >
                        <Download size={15} aria-hidden="true" />
                        Exportar evidências
                      </a>
                    </div>
                      </>
                    ) : null}
                  </QueryPanelState>
                ) : (
                  <div className="development-empty-run">
                    <h2>Nenhuma execução selecionada</h2>
                    <p>
                      Selecione uma execução em <strong>Execuções e evidências</strong> ou envie uma
                      nova proposta para inspecionar diffs, hashes SHA-256, controles de assinatura e
                      as oito camadas ativas.
                    </p>
                  </div>
                )}
              </div>

              <section className="development-inspector-col" aria-labelledby="development-active-layers-heading">
                <div className="development-inspector-head">
                  <h3 id="development-active-layers-heading">Camadas ativas ({implementedLayers.length})</h3>
                  <span className="pill">{activeRun ? 'Sincronizado' : 'Sem execução'}</span>
                </div>
                <div className="development-layer-list" role="group" aria-label="Camadas ativas">
                  {implementedLayers.map((layer, index) => {
                    const line = runScreen(layer.id, benchContext)?.line ?? layer.line;
                    const tone = boundaryTone(line);
                    return (
                      <button
                        key={layer.id}
                        type="button"
                        className="development-layer-row"
                        aria-pressed={activeLayer === layer.id}
                        onClick={() => selectLayer(layer.id)}
                      >
                        <span className="development-layer-name">
                          {index + 1}. {layer.title}
                        </span>
                        <span className="bench-status" data-tone={tone}>
                          {line}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {selectedLayerView ? (
                  <section className="development-layer-detail" aria-label={`Limite: ${selectedLayerView.title}`}>
                    <div className="bench-layer-status">
                      <strong>Limite: {selectedLayerView.title}</strong>
                      <span
                        className="bench-status"
                        data-tone={boundaryTone(selectedLayerView.line)}
                      >
                        {selectedLayerView.line}
                      </span>
                    </div>
                    <BenchResult id={selectedLayerView.id} context={benchContext} />
                  </section>
                ) : null}

                <details className="development-unimplemented-disclosure">
                  <summary>
                    Limites não implementados ({unimplementedLayers.length}) · {unimplementedNames}
                  </summary>
                  <p className="development-unimplemented-note">
                    Camadas reservadas sem backend ativo neste ambiente local. Exibidas somente para
                    leitura.
                  </p>
                  <ul className="development-unimplemented-list">
                    {unimplementedLayers.map(layer => (
                      <li key={layer.id} className="development-unimplemented-item">
                        <div className="development-unimplemented-head">
                          <strong>{layer.title}</strong>
                          <span className="bench-status" data-tone="unavailable">
                            Não implementado · {layer.line}
                          </span>
                        </div>
                        <p>{layer.summary}</p>
                      </li>
                    ))}
                  </ul>
                </details>
              </section>
            </div>
          </section>

          <div className={effectiveSelected ? 'panel development-panel' : undefined}>
            {effectiveSelected ? (
              <>
                <h2>Preview nativo protegido</h2>
                <QueryPanelState
                  isPending={preview.isPending}
                  isError={Boolean(preview.error)}
                  error={preview.error}
                  errorMessage="Não foi possível carregar o preview nativo protegido."
                  onRetry={() => void preview.refetch()}
                  retryDisabled={preview.isFetching}
                >
                  <div>
                    <p>
                      Estado: {preview.data?.state || 'Consultando'} · tentativas:{' '}
                      {preview.data?.attempts || 0}
                    </p>
                    {preview.data?.operationId && (
                      <p className="development-hash">
                        Operação: {preview.data.operationId} · fencing: {preview.data.fence}
                      </p>
                    )}
                  </div>
                  {preview.data?.result?.reason && <Notice>{preview.data.result.reason}</Notice>}
                {!preview.data?.configured ? (
                  <p>Configure o supervisor e suas identidades para preparar um preview nativo.</p>
                ) : (
                  preview.data.requestAvailable && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void operation(async () =>
                          setNativeChallenge(
                            await api<NativeChallenge>(
                              'development/runs/' + effectiveSelected + '/preview-challenge',
                            ),
                          ),
                        )
                      }
                    >
                      Revisar pedido nativo
                    </button>
                  )
                )}
                {nativeChallenge && (
                  <>
                    <p>
                      Módulo: {nativeChallenge.spec.module}
                      <br />
                      Imagem: {nativeChallenge.spec.image}
                      <br />
                      Artefato:{' '}
                      {nativeChallenge.spec.artifact_digest
                        .map(b => b.toString(16).padStart(2, '0'))
                        .join('')}
                      <br />
                      Validade: {new Date(nativeChallenge.expires_at * 1000).toLocaleString('pt-BR')}
                    </p>
                    <label htmlFor="native-preview-key">
                      Chave do revisor (assinatura no navegador)
                    </label>
                    <input
                      id="native-preview-key"
                      type="file"
                      accept=".pem"
                      disabled={busy}
                      onChange={event => void handlePemFileChange(event, setReviewerPem)}
                    />
                    <button
                      className="button"
                      type="button"
                      disabled={busy || !reviewerPem}
                      onClick={() =>
                        void operation(async () => {
                          await api('development/runs/' + effectiveSelected + '/preview-approve', {
                            signature: await signHexLocally(
                              reviewerPem,
                              nativeChallenge.signing_payload_hex,
                            ),
                          });
                          setReviewerPem('');
                          setNativeChallenge(null);
                        })
                      }
                    >
                      Assinar e enfileirar preview
                    </button>
                  </>
                )}
                <p>
                  A execução exige qualificação assinada do runtime. Resultado incerto exige
                  reconciliação e não é repetido automaticamente.
                </p>
                </QueryPanelState>
              </>
            ) : null}
          </div>

          <section className="panel development-panel">
            <div className="catalog-toolbar">
              <h2>
                {catalogState.showCount
                  ? `Mapa dos módulos · ${filteredCatalog.length} de ${modules.length}`
                  : 'Mapa dos módulos'}
              </h2>
              <div className="catalog-filters" role="group" aria-label="Filtrar por fronteira">
                {(
                  [
                    ['all', 'Todos'],
                    ['reference', 'Referência'],
                    ['implemented-baseline', 'Baseline'],
                    ['skeleton', 'Esqueleto'],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className="catalog-pill"
                    disabled={!catalogState.showCount}
                    aria-pressed={boundaryFilter === id}
                    onClick={() => setBoundaryFilter(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <QueryPanelState
              isPending={catalogState.isPending}
              isError={catalogState.isError}
              error={catalog.error}
              errorMessage="Não foi possível carregar o catálogo estático de módulos."
              onRetry={() => void catalog.refetch()}
              retryDisabled={catalog.isFetching}
            >
              <SearchFilterField
                className="catalog-search"
                value={catalogFilter}
                onChange={setCatalogFilter}
                ariaLabel="Filtrar catálogo de módulos"
                placeholder="Filtrar por crate, caminho ou critério…"
                clearLabel="Limpar filtro de módulos"
                searchIconSize={17}
                clearIconSize={15}
              />
              {catalogState.kind === 'empty_filtered' ? (
                <Empty title="Nenhum módulo encontrado">
                  <p>
                    Ajuste a fronteira selecionada ou o termo de busca para visualizar os módulos
                    disponíveis.
                  </p>
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => {
                      setBoundaryFilter('all');
                      setCatalogFilter('');
                    }}
                  >
                    Limpar filtros
                  </button>
                </Empty>
              ) : (
                <div className="development-catalog">
                  {filteredCatalog.map(row => (
                    <article key={row.id} data-boundary={row.boundary}>
                      <div className="development-run-head">
                        <strong>{row.id}</strong>
                        <span className="boundary-chip" data-boundary={row.boundary}>
                          {boundaryLabel[row.boundary] || row.boundary}
                        </span>
                      </div>
                      <p>{row.criterion}</p>
                      <code>{row.path}</code>
                    </article>
                  ))}
                </div>
              )}
            </QueryPanelState>
          </section>
        </QueryPanelState>
      )}
    </>
  );
}

export default function Development() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <DevelopmentWorkbench />
    </Suspense>
  );
}
