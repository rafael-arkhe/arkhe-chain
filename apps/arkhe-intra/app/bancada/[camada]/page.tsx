'use client';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/client';
import type { User } from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groupOf, runScreen, screenByPath, screens } from '@/lib/bench.mjs';

export default function BenchLayer() {
  const params = useParams();
  const path = typeof params.camada === 'string' ? params.camada : '';
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';

  if (user.isPending) {
    return (
      <>
        <PageTitle
          eyebrow="BANCADA · REFERÊNCIA DE GOVERNANÇA"
          title="Limites arquiteturais das 13 camadas"
        />
        <LoadingCards />
      </>
    );
  }

  if (!owner) {
    return (
      <>
        <PageTitle
          eyebrow="BANCADA · REFERÊNCIA DE GOVERNANÇA"
          title="Limites arquiteturais das 13 camadas"
        />
        <Notice>Esta bancada exige uma credencial de governança.</Notice>
      </>
    );
  }

  const screen = screenByPath(path);
  if (!screen) return <Notice error>Esta camada não está na bancada.</Notice>;
  const view = runScreen(screen.id, false);
  const group = groupOf(screen.id);
  const index = screens.findIndex(item => item.id === screen.id);
  const previous = index > 0 ? screens[index - 1] : null;
  const next = index >= 0 && index < screens.length - 1 ? screens[index + 1] : null;

  return (
    <>
      <PageTitle eyebrow="BANCADA · REFERÊNCIA DE GOVERNANÇA" title={screen.title}>
        <Link className="button secondary" href="/bancada">
          Voltar à referência
        </Link>
      </PageTitle>
      <Notice>
        Referência somente leitura para governança. Esta tela mostra o limite atual da camada;
        nenhuma ação aqui autoriza, grava evidência ou solta efeito.
      </Notice>
      <section className="panel bench-detail" aria-label={screen.title}>
        <div className="bench-detail-body">
          <div className="bench-detail-head">
            <div className="bench-detail-title">
              <p className="bench-pin">
                {group?.title} · Camada {index + 1} de {screens.length}
              </p>
              <h2>{screen.title}</h2>
            </div>
            {view ? (
              <span className="bench-status" data-tone={boundaryTone(view.line)} role="status">
                {view.line}
              </span>
            ) : null}
          </div>
          <BenchResult id={screen.id} stopped={false} />
        </div>
      </section>
      <nav className="bench-step-nav" aria-label="Navegação entre camadas da bancada">
        {previous ? (
          <Link className="button secondary" href={`/bancada/${previous.path}`}>
            ← {previous.title}
          </Link>
        ) : (
          <span />
        )}
        {next ? (
          <Link className="button secondary" href={`/bancada/${next.path}`}>
            {next.title} →
          </Link>
        ) : (
          <span />
        )}
      </nav>
    </>
  );
}
