'use client';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, PlayCircle, Send, StopCircle } from 'lucide-react';
import { api } from '@/lib/client';
import {
  developmentStateLabels,
  type DevelopmentOverview,
  type DevelopmentPreview,
  type DevelopmentRun,
  type User,
} from '@/lib/types';
import { Digest, LoadingCards, Notice, PageTitle } from '@/components/ui';
import { LiveStatus } from '@/components/live-status';
import { useAnnounce } from '@/components/providers';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groups, proposalError, runScreen, screens } from '@/lib/bench.mjs';

const presets = [
  'Acrescentar um teste de plano vazio em arkhe-agent.',
  'Validar rejeição de fonte sem digest em arkhe-rag.',
  'Padronizar limite de memória em arkhe-sandbox.',
];

function formatRunTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    return date.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  }
  return date.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' });
}

function runStatusBadgeLabel(state: string): string {
  if (state === 'passed') return 'Sandbox aprovado';
  return developmentStateLabels[state] || state;
}

export default function Bench() {
  const queryClient = useQueryClient();
  const announce = useAnnounce();
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';

  const overview = useQuery({
    queryKey: ['development'],
    queryFn: () => api<DevelopmentOverview>('development'),
    enabled: owner,
    refetchInterval: 5000,
  });

  const [moduleId, setModuleId] = useState('arkhe-agent');
  const [draft, setDraft] = useState(presets[0]);
  const [selectedId, setSelectedId] = useState('');
  const [pane, setPane] = useState('policy');
  const [stopped, setStopped] = useState(false);
  const [error, setError] = useState('');

  const runs = overview.data?.runs ?? [];
  const activeRunId =
    selectedId && runs.some(item => item.id === selectedId) ? selectedId : (runs[0]?.id ?? '');
  const selectedSummary = runs.find(item => item.id === activeRunId) ?? null;

  const detail = useQuery({
    queryKey: ['development-run', activeRunId],
    queryFn: () => api<DevelopmentRun>('development/runs/' + activeRunId),
    enabled: owner && Boolean(activeRunId),
    refetchInterval: 5000,
  });

  const preview = useQuery({
    queryKey: ['native-preview', activeRunId],
    queryFn: () => api<DevelopmentPreview>('development/runs/' + activeRunId + '/preview'),
    enabled: owner && Boolean(activeRunId),
    refetchInterval: 5000,
  });

  const submitMutation = useMutation({
    mutationFn: (payload: { moduleId: string; objective: string }) =>
      api<DevelopmentRun>('development/runs', payload),
    onSuccess: async run => {
      setSelectedId(run.id);
      setPane('policy');
      setError('');
      await queryClient.invalidateQueries({ queryKey: ['development'] });
      await queryClient.invalidateQueries({ queryKey: ['development-run'] });
      await queryClient.invalidateQueries({ queryKey: ['native-preview'] });
    },
    onError: err => {
      setError(err instanceof Error ? err.message : 'Não foi possível iniciar a execução.');
    },
  });

  const eligibleModules = (overview.data?.modules ?? []).filter(
    mod => mod.boundary !== 'skeleton',
  );
  const effectiveModuleId = eligibleModules.some(mod => mod.id === moduleId)
    ? moduleId
    : (eligibleModules[0]?.id ?? moduleId);

  const activeRun = detail.data ?? selectedSummary;
  const prevRunStatusRef = useRef<{ id: string; state: string } | null>(null);

  useEffect(() => {
    if (!activeRun) {
      prevRunStatusRef.current = null;
      return;
    }
    const prev = prevRunStatusRef.current;
    if (prev && prev.id === activeRun.id && prev.state !== activeRun.state) {
      announce(`Execução ${activeRun.moduleId}: ${runStatusBadgeLabel(activeRun.state)}.`);
    }
    prevRunStatusRef.current = { id: activeRun.id, state: activeRun.state };
  }, [activeRun?.id, activeRun?.moduleId, activeRun?.state, announce]);

  const benchContext = activeRun ? { run: activeRun, preview: preview.data ?? null } : null;
  const view = runScreen(pane, stopped, benchContext);
  const count = draft.trim().length;

  function submitProposal() {
    if (submitMutation.isPending || overview.data?.busy) return;
    const problem = proposalError(draft);
    if (problem) {
      setError(problem);
      return;
    }
    setError('');
    submitMutation.mutate({ moduleId: effectiveModuleId, objective: draft.trim() });
  }

  function submit(event: React.FormEvent) {
    event.preventDefault();
    submitProposal();
  }

  return (
    <>
      <PageTitle eyebrow="BANCADA · GOVERNANÇA" title="Propor, testar e inspecionar limites">
        {owner ? (
          <button
            className={'button ' + (stopped ? '' : 'secondary')}
            type="button"
            aria-pressed={stopped}
            onClick={() => setStopped(value => !value)}
          >
            {stopped ? <PlayCircle size={16} aria-hidden="true" /> : <StopCircle size={16} aria-hidden="true" />}
            {stopped ? 'Retomar decisão' : 'Parar decisão'}
          </button>
        ) : null}
      </PageTitle>

      {user.isPending ? (
        <LoadingCards />
      ) : !owner ? (
        <Notice>Esta bancada exige uma credencial de governança.</Notice>
      ) : overview.isPending ? (
        <LoadingCards />
      ) : overview.error ? (
        <Notice error>{overview.error.message}</Notice>
      ) : (
        <>
          <Notice>
            Capacidade AGI ainda não demonstrada. As propostas são persistidas no backend de
            desenvolvimento e testadas em sandbox sem rede. Nenhuma alteração é aplicada ao runtime
            ativo sem governança explícita.
          </Notice>
          {!overview.data.policy.sandboxConfigured ? (
            <Notice>
              Sandbox Podman não configurada neste ambiente. Novas execuções exigem uma imagem
              imutável configurada no servidor.
            </Notice>
          ) : null}
          {error ? <Notice error>{error}</Notice> : null}

          <div className="bench-grid">
            <section className="panel bench-column" aria-label="Execuções">
              <div className="bench-col-head">
                <h2>Execuções ({runs.length})</h2>
                <span className="pill">ao vivo</span>
              </div>
              {runs.length ? (
                <div className="bench-thread-list">
                  {runs.map(item => (
                    <button
                      key={item.id}
                      type="button"
                      className="bench-thread"
                      aria-pressed={item.id === activeRunId}
                      onClick={() => setSelectedId(item.id)}
                    >
                      <span className="bench-thread-title">{item.objective}</span>
                      <div className="bench-thread-meta">
                        <small>
                          {formatRunTime(item.createdAt)} · {item.moduleId}
                        </small>
                        <span className="boundary-chip" data-state={item.state}>
                          {developmentStateLabels[item.state] || item.state}
                        </span>
                      </div>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="bench-empty">
                  <p>Nenhuma execução persistida. Envie uma proposta abaixo para iniciar na sandbox.</p>
                  <div className="bench-presets">
                    {presets.map(sample => (
                      <button
                        key={sample}
                        type="button"
                        className="bench-preset"
                        onClick={() => {
                          setDraft(sample);
                          setError('');
                        }}
                      >
                        {sample}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </section>

            <section className="panel bench-column" aria-label="Proposta selecionada">
              <div className="bench-col-head">
                <div className="bench-head-group">
                  <h2>Proposta selecionada</h2>
                  {activeRun ? <span className="bench-module-chip">{activeRun.moduleId}</span> : null}
                </div>
                <LiveStatus
                  message={
                    activeRun
                      ? `Proposta ${activeRun.moduleId}: ${runStatusBadgeLabel(activeRun.state)}`
                      : 'Proposta selecionada: Sem execução'
                  }
                >
                  {activeRun ? (
                    <span className="boundary-chip" data-state={activeRun.state}>
                      {activeRun.state === 'passed' || activeRun.state === 'approved' ? (
                        <CheckCircle2 size={13} aria-hidden="true" />
                      ) : null}
                      {runStatusBadgeLabel(activeRun.state)}
                    </span>
                  ) : (
                    <span className="bench-status" data-tone="pending">
                      Sem execução
                    </span>
                  )}
                </LiveStatus>
              </div>

              {activeRun ? (
                <>
                  <div className="bench-digests-strip">
                    <div className="bench-digest-item">
                      <span className="bench-digest-label">PROPOSTA</span>
                      {activeRun.proposalDigest ? (
                        <Digest value={activeRun.proposalDigest} />
                      ) : (
                        <span className="bench-pin">pendente</span>
                      )}
                    </div>
                    <div className="bench-digest-item">
                      <span className="bench-digest-label">EVIDÊNCIA</span>
                      {activeRun.evidenceDigest ? (
                        <Digest value={activeRun.evidenceDigest} />
                      ) : (
                        <span className="bench-pin">pendente</span>
                      )}
                    </div>
                  </div>

                  <p className="bench-summary-text">
                    {activeRun.proposal?.summary || activeRun.objective}
                  </p>
                  {activeRun.failure ? <Notice error>{activeRun.failure}</Notice> : null}

                  {activeRun.proposal?.files?.length ? (
                    <div className="bench-files-list">
                      {activeRun.proposal.files.map(file => (
                        <div key={file.path} className="bench-file-block">
                          <div className="bench-file-head">
                            <code>{file.path}</code>
                            <span>{file.content.split('\n').length} linhas</span>
                          </div>
                          <pre className="bench-artifact">{file.content}</pre>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <pre className="bench-artifact">{activeRun.objective}</pre>
                  )}

                  {activeRun.log ? (
                    <details className="bench-log-details">
                      <summary>Saída dos testes na sandbox</summary>
                      <pre className="bench-artifact">{activeRun.log}</pre>
                    </details>
                  ) : null}

                  <div className="bench-artifact-footer">
                    <Link className="button secondary" href="/desenvolvimento">
                      Gerenciar assinatura em Desenvolvimento →
                    </Link>
                  </div>
                </>
              ) : (
                <div className="bench-empty">
                  <p>
                    Escolha o módulo alvo, escreva a proposta abaixo e clique em{' '}
                    <strong>Enviar para sandbox</strong> (ou <kbd>Ctrl+Enter</kbd>).
                  </p>
                  <pre className="bench-artifact bench-preview-draft">{draft}</pre>
                </div>
              )}
            </section>

            <section className="panel bench-column" aria-label="Camadas">
              <div className="bench-col-head">
                <h2>Camadas ({screens.length} limites)</h2>
                <span className="pill">{activeRun ? 'Sincronizado' : 'Sem execução'}</span>
              </div>
              <div className="bench-groups-scroll">
                {groups.map(group => (
                  <div key={group.id} className="bench-group">
                    <h3>{group.title}</h3>
                    {group.ids.map(id => {
                      const item = screens.find(screen => screen.id === id);
                      const line = runScreen(id, stopped, benchContext)?.line ?? '';
                      return (
                        <button
                          key={id}
                          type="button"
                          className="bench-row"
                          aria-pressed={pane === id}
                          onClick={() => setPane(id)}
                        >
                          <span className="bench-row-head">
                            <span>{item?.title}</span>
                            <span
                              className="bench-dot"
                              data-tone={boundaryTone(line)}
                              aria-hidden="true"
                            />
                          </span>
                          <small>{line}</small>
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
              {view ? (
                <div className="bench-layer" aria-label={view.title}>
                  <div className="bench-layer-status">
                    <strong>{view.title}</strong>
                    <span
                      className="bench-status"
                      data-tone={boundaryTone(view.line)}
                      role="status"
                    >
                      {view.line}
                    </span>
                  </div>
                  <BenchResult id={view.id} stopped={stopped} context={benchContext} />
                  <div className="bench-layer-footer">
                    <Link
                      className="button secondary"
                      href={
                        activeRunId
                          ? `/bancada/${view.path}?run=${encodeURIComponent(activeRunId)}`
                          : `/bancada/${view.path}`
                      }
                    >
                      Abrir tela
                      <ArrowRight size={15} aria-hidden="true" />
                    </Link>
                  </div>
                </div>
              ) : null}
            </section>
          </div>

          <form className="bench-compose panel" onSubmit={submit}>
            <div className="bench-compose-grid">
              <div className="bench-compose-module">
                <label htmlFor="bench-module">MÓDULO ALVO</label>
                <select
                  id="bench-module"
                  value={effectiveModuleId}
                  onChange={event => setModuleId(event.target.value)}
                >
                  {eligibleModules.length ? (
                    eligibleModules.map(mod => (
                      <option key={mod.id} value={mod.id}>
                        {mod.id}
                      </option>
                    ))
                  ) : (
                    <option value={effectiveModuleId}>{effectiveModuleId}</option>
                  )}
                </select>
              </div>
              <div className="bench-compose-input">
                <div className="bench-compose-head">
                  <label htmlFor="bench-proposal">NOVA PROPOSTA PARA SANDBOX</label>
                  <span id="bench-count" data-short={count < 10 ? 'true' : 'false'}>
                    {count} / 2000
                  </span>
                </div>
                <textarea
                  id="bench-proposal"
                  value={draft}
                  aria-describedby="bench-count"
                  onChange={event => {
                    setDraft(event.target.value);
                    setError('');
                  }}
                  onKeyDown={event => {
                    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
                      event.preventDefault();
                      submitProposal();
                    }
                  }}
                  maxLength={2000}
                  rows={1}
                />
              </div>
              <div className="bench-compose-actions">
                <button
                  className="button"
                  type="submit"
                  disabled={submitMutation.isPending || overview.data.busy || count < 10}
                >
                  <Send size={15} aria-hidden="true" />
                  {submitMutation.isPending ? 'Enviando…' : 'Enviar para sandbox'}
                </button>
              </div>
            </div>
          </form>
        </>
      )}
    </>
  );
}
