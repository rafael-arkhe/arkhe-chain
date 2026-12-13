'use client';
import Link from 'next/link';
import { Suspense, useState } from 'react';
import { useParams, useSearchParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/client';
import type { DevelopmentOverview, DevelopmentPreview, DevelopmentRun, User } from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groupOf, runScreen, screenByPath, screens } from '@/lib/bench.mjs';

function BenchLayerContent() {
  const params = useParams();
  const searchParams = useSearchParams();
  const path = typeof params.camada === 'string' ? params.camada : '';
  const requestedRunId = searchParams.get('run') || '';
  const screen = screenByPath(path);
  const [stopped, setStopped] = useState(false);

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
  const view = runScreen(screen.id, stopped, benchContext);
  const group = groupOf(screen.id);
  const index = screens.findIndex(item => item.id === screen.id);
  const previous = index > 0 ? screens[index - 1] : null;
  const next = index >= 0 && index < screens.length - 1 ? screens[index + 1] : null;
  const runSuffix = activeRunId ? `?run=${encodeURIComponent(activeRunId)}` : '';

  return (
    <>
      <PageTitle eyebrow="BANCADA · GOVERNANÇA" title={screen.title}>
        <Link className="button secondary" href="/bancada">
          Voltar à proposta
        </Link>
      </PageTitle>
      <Notice>
        Capacidade AGI ainda não demonstrada. Esta tela reflete o estado reportado pelo backend para
        esta camada. Não autoriza nem libera efeito no runtime ativo.
      </Notice>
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
        <BenchResult id={screen.id} stopped={stopped} context={benchContext} />
        {screen.id === 'gate' ? (
          <div className="bench-compose-bar">
            <button
              className={'button ' + (stopped ? '' : 'secondary')}
              type="button"
              aria-pressed={stopped}
              onClick={() => setStopped(value => !value)}
            >
              {stopped ? 'Retomar decisão' : 'Parar decisão'}
            </button>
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
