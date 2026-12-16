'use client';
import Link from 'next/link';
import { Suspense, useState } from 'react';
import { useParams, useSearchParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { StopCircle } from 'lucide-react';
import { api } from '@/lib/client';
import type { DevelopmentOverview, DevelopmentPreview, DevelopmentRun, User } from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groupOf, runScreen, screenByPath, screens } from '@/lib/bench.mjs';

function BenchLayerContent() {
  const queryClient = useQueryClient();
  const params = useParams();
  const searchParams = useSearchParams();
  const path = typeof params.camada === 'string' ? params.camada : '';
  const requestedRunId = searchParams.get('run') || '';
  const screen = screenByPath(path);
  const [haltError, setHaltError] = useState('');

  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';

  const overview = useQuery({
    queryKey: ['development'],
    queryFn: () => api<DevelopmentOverview>('development'),
    enabled: owner && !requestedRunId,
  });

  const activeRunId = requestedRunId || overview.data?.runs[0]?.id || '';

  const detail = useQuery({
    queryKey: ['development-run', activeRunId],
    queryFn: () => api<DevelopmentRun>('development/runs/' + activeRunId),
    enabled: owner && Boolean(activeRunId),
  });

  const preview = useQuery({
    queryKey: ['native-preview', activeRunId],
    queryFn: () => api<DevelopmentPreview>('development/runs/' + activeRunId + '/preview'),
    enabled: owner && Boolean(activeRunId),
  });

  const haltMutation = useMutation({
    mutationFn: (runId: string) => api<DevelopmentRun>(`development/runs/${runId}/halt`, {}),
    onSuccess: async () => {
      setHaltError('');
      await queryClient.invalidateQueries({ queryKey: ['development'] });
      await queryClient.invalidateQueries({ queryKey: ['development-run'] });
      await queryClient.invalidateQueries({ queryKey: ['native-preview'] });
    },
    onError: err => {
      setHaltError(err instanceof Error ? err.message : 'Não foi possível interromper a execução.');
    },
  });

  if (user.isPending) return <LoadingCards />;
  if (!owner) {
    return (
      <>
        <PageTitle eyebrow="BANCADA · GOVERNANÇA" title={screen?.title ?? 'Camada da bancada'} />
        <Notice>Esta bancada exige uma credencial de governança.</Notice>
      </>
    );
  }
  if (!screen) return <Notice error>Esta camada não está na bancada.</Notice>;

  const benchContext = detail.data ? { run: detail.data, preview: preview.data ?? null } : null;
  const view = runScreen(screen.id, false, benchContext);
  const group = groupOf(screen.id);
  const index = screens.findIndex(item => item.id === screen.id);
  const previous = index > 0 ? screens[index - 1] : null;
  const next = index >= 0 && index < screens.length - 1 ? screens[index + 1] : null;
  const runSuffix = activeRunId ? `?run=${encodeURIComponent(activeRunId)}` : '';
  const canHalt = Boolean(
    activeRunId && detail.data && ['generating', 'testing'].includes(detail.data.state),
  );

  return (
    <>
      <PageTitle eyebrow="BANCADA · GOVERNANÇA" title={screen.title}>
        <Link className="button secondary" href={`/bancada${runSuffix}`}>
          Voltar ao inspetor
        </Link>
      </PageTitle>
      <Notice>
        Capacidade AGI ainda não demonstrada. Esta tela reflete o estado reportado pelo backend para
        esta camada. Não autoriza nem libera efeito no runtime ativo.
      </Notice>
      {haltError ? <Notice error>{haltError}</Notice> : null}
      <section className="panel bench-layer" aria-label={screen.title}>
        <div className="bench-col-head">
          <p className="bench-pin" style={{ margin: 0 }}>
            {group?.title} · Camada {index + 1} de {screens.length}
            {detail.data ? ` · ${detail.data.moduleId}` : ''}
          </p>
          {view ? (
            <span className="bench-status" data-tone={boundaryTone(view.line)} role="status">
              {view.line}
            </span>
          ) : null}
        </div>
        <BenchResult id={screen.id} context={benchContext} />
        {screen.id === 'gate' ? (
          <div className="bench-compose-bar">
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
            <span>
              {detail.data?.state === 'interrupted'
                ? 'Execução interrompida e registrada na trilha de auditoria.'
                : 'Persiste estado interrompido na trilha de auditoria.'}
            </span>
          </div>
        ) : null}
      </section>
      <nav className="bench-step-nav" aria-label="Navegação entre camadas da bancada">
        {previous ? (
          <Link className="button secondary" href={`/bancada/${previous.path}${runSuffix}`}>
            ← {previous.title}
          </Link>
        ) : (
          <span />
        )}
        {next ? (
          <Link className="button secondary" href={`/bancada/${next.path}${runSuffix}`}>
            {next.title} →
          </Link>
        ) : (
          <span />
        )}
      </nav>
    </>
  );
}

export default function BenchLayer() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <BenchLayerContent />
    </Suspense>
  );
}
