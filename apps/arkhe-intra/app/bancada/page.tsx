'use client';
import Link from 'next/link';
import { Suspense, useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, StopCircle } from 'lucide-react';
import { api } from '@/lib/client';
import {
  developmentStateLabels,
  type DevelopmentOverview,
  type DevelopmentPreview,
  type DevelopmentRun,
  type User,
} from '@/lib/types';
import { Digest, LiveStatus, LoadingCards, Notice, PageTitle } from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groups, runScreen, screens, unimplementedLayers } from '@/lib/bench.mjs';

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

const liveGroups = groups
  .map(group => ({
    ...group,
    ids: group.ids.filter(id => !unimplementedLayers.has(id)),
  }))
  .filter(group => group.ids.length > 0);

const liveScreensCount = liveGroups.reduce((sum, group) => sum + group.ids.length, 0);
const unimplementedScreens = screens.filter(screen => unimplementedLayers.has(screen.id));

function BenchContent() {
  const queryClient = useQueryClient();
  const router = useRouter();
  const searchParams = useSearchParams();
  const requestedRunId = searchParams.get('run') || '';

  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';

  const overview = useQuery({
    queryKey: ['development'],
    queryFn: () => api<DevelopmentOverview>('development'),
    enabled: owner,
    refetchInterval: 5000,
  });

  const [selectedId, setSelectedId] = useState(requestedRunId);
  const [pane, setPane] = useState('gate');
  const [error, setError] = useState('');

  useEffect(() => {
    if (requestedRunId) {
      setSelectedId(requestedRunId);
    }
  }, [requestedRunId]);

  const runs = overview.data?.runs ?? [];
  const activeRunId =
    selectedId && runs.some(item => item.id === selectedId)
      ? selectedId
      : (requestedRunId || runs[0]?.id || '');
  const selectedSummary = runs.find(item => item.id === activeRunId) ?? null;

  function selectRun(runId: string) {
    setSelectedId(runId);
    setError('');
    if (runId) {
      router.replace(`/bancada?run=${encodeURIComponent(runId)}`, { scroll: false });
    }
  }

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

  const haltMutation = useMutation({
    mutationFn: (runId: string) => api<DevelopmentRun>(`development/runs/${runId}/halt`, {}),
    onSuccess: async () => {
      setError('');
      await queryClient.invalidateQueries({ queryKey: ['development'] });
      await queryClient.invalidateQueries({ queryKey: ['development-run'] });
      await queryClient.invalidateQueries({ queryKey: ['native-preview'] });
    },
    onError: err => {
      setError(err instanceof Error ? err.message : 'Não foi possível interromper a execução.');
    },
  });

  const activeRun = detail.data ?? selectedSummary;
  const benchContext = activeRun ? { run: activeRun, preview: preview.data ?? null } : null;
  const view = runScreen(pane, false, benchContext);
  const canHalt = Boolean(
    activeRunId && activeRun && ['generating', 'testing'].includes(activeRun.state),
  );
  const devHref = activeRunId
    ? `/desenvolvimento?run=${encodeURIComponent(activeRunId)}`
    : '/desenvolvimento';
  const headerEyebrow = activeRunId
    ? `INSPETOR DE CAMADAS · EXECUÇÃO ${activeRunId.slice(0, 8)}`
    : 'INSPETOR DE CAMADAS · GOVERNANÇA';
  const headerTitle = activeRun
    ? `${activeRun.moduleId} · ${runStatusBadgeLabel(activeRun.state)}`
    : 'Inspetor de camadas';

  return (
    <>
      {owner ? (
        <Link className="bench-breadcrumb" href={devHref}>
          ← Voltar para assinar em Desenvolvimento
        </Link>
      ) : null}

      <PageTitle eyebrow={headerEyebrow} title={headerTitle}>
        {owner ? (
          <div className="bench-halt-actions">
            <button
              className="button secondary bench-halt-button"
              type="button"
              disabled={!canHalt || haltMutation.isPending}
              onClick={() => {
                if (canHalt && activeRunId) {
                  haltMutation.mutate(activeRunId);
                }
              }}
            >
              <StopCircle size={16} aria-hidden="true" />
              {haltMutation.isPending ? 'Interrompendo…' : 'Interromper execução'}
            </button>
            <p className="bench-halt-hint">
              {activeRun?.state === 'interrupted'
                ? 'Execução interrompida na trilha de auditoria'
                : 'Persiste estado interrompido na trilha de auditoria'}
            </p>
          </div>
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
            Estado sincronizado com o backend. Interromper encerra o container sandbox e registra
            evento na trilha. Capacidade AGI ainda não demonstrada.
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
                      onClick={() => selectRun(item.id)}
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
                  <p>
                    Nenhuma execução persistida. Inicie uma nova proposta na página de
                    Desenvolvimento.
                  </p>
                  <Link className="button secondary" href="/desenvolvimento">
                    Ir para Desenvolvimento →
                  </Link>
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
                    <Link className="button secondary" href={devHref}>
                      Gerenciar assinatura em Desenvolvimento →
                    </Link>
                  </div>
                </>
              ) : (
                <div className="bench-empty">
                  <p>
                    Selecione uma execução ao lado ou abra Desenvolvimento para iniciar uma nova
                    proposta em sandbox.
                  </p>
                  <Link className="button secondary" href="/desenvolvimento">
                    Abrir Desenvolvimento →
                  </Link>
                </div>
              )}
            </section>

            <section className="panel bench-column" aria-label="Camadas">
              <div className="bench-col-head">
                <h2>Camadas ao vivo ({liveScreensCount})</h2>
                <span className="pill">{activeRun ? 'Sincronizado' : 'Sem execução'}</span>
              </div>
              <div className="bench-groups-scroll">
                {liveGroups.map(group => (
                  <div key={group.id} className="bench-group">
                    <h3>{group.title}</h3>
                    {group.ids.map(id => {
                      const item = screens.find(screen => screen.id === id);
                      const line = runScreen(id, false, benchContext)?.line ?? '';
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
                  <BenchResult id={view.id} context={benchContext} />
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

              <details className="bench-unimplemented">
                <summary>
                  Limites fora deste caminho ({unimplementedScreens.length} não implementados)
                </summary>
                <ul className="bench-unimplemented-list">
                  {unimplementedScreens.map(item => (
                    <li key={item.id} className="bench-unimplemented-item">
                      <span>{item.title}</span>
                      <small>{item.line}</small>
                    </li>
                  ))}
                </ul>
              </details>
            </section>
          </div>
        </>
      )}
    </>
  );
}

export default function Bench() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <BenchContent />
    </Suspense>
  );
}
