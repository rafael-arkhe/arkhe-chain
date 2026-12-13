'use client';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/client';
import type { User } from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';
import { BenchResult, boundaryTone } from '@/components/bench-result';
import { groupOf, groups, runScreen, screens } from '@/lib/bench.mjs';

export default function Bench() {
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';
  const [pane, setPane] = useState('policy');
  const view = runScreen(pane, false);
  const activeGroup = view ? groupOf(view.id) : null;
  const activeIndex = view ? screens.findIndex(item => item.id === view.id) : -1;
  const previous = activeIndex > 0 ? screens[activeIndex - 1] : null;
  const next = activeIndex >= 0 && activeIndex < screens.length - 1 ? screens[activeIndex + 1] : null;

  return (
    <>
      <PageTitle
        eyebrow="BANCADA · REFERÊNCIA DE GOVERNANÇA"
        title="Limites arquiteturais das 13 camadas"
      />
      {user.isPending ? (
        <LoadingCards />
      ) : !owner ? (
        <Notice>Esta bancada exige uma credencial de governança.</Notice>
      ) : (
        <>
          <Notice>
            Referência somente leitura para governança. Mostra os 13 limites atuais do sistema;
            nenhuma ação aqui autoriza ou solta efeito.
          </Notice>
          <div className="bench-grid">
            <section className="panel bench-column" aria-label="Camadas">
              <div className="bench-col-head">
                <h2>Camadas ({screens.length} limites)</h2>
                <span className="pill">
                  {screens.length} / {screens.length}
                </span>
              </div>
              <div className="bench-groups-scroll">
                {groups.map(group => (
                  <div key={group.id} className="bench-group">
                    <h3>{group.title}</h3>
                    {group.ids.map(id => {
                      const item = screens.find(screen => screen.id === id);
                      const line = runScreen(id, false)?.line ?? '';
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
            </section>

            {view ? (
              <section className="panel bench-detail" aria-label={view.title}>
                <div className="bench-detail-body">
                  <div className="bench-detail-head">
                    <div className="bench-detail-title">
                      <p className="bench-pin">
                        {activeGroup?.title} · Camada {activeIndex + 1} de {screens.length}
                      </p>
                      <h2>{view.title}</h2>
                    </div>
                    <span className="bench-status" data-tone={boundaryTone(view.line)} role="status">
                      {view.line}
                    </span>
                  </div>
                  <BenchResult id={view.id} stopped={false} />
                </div>
                <nav className="bench-detail-footer" aria-label="Navegação entre camadas da bancada">
                  {previous ? (
                    <button
                      type="button"
                      className="bench-nav-link"
                      onClick={() => setPane(previous.id)}
                    >
                      ← {previous.title}
                    </button>
                  ) : (
                    <span />
                  )}
                  {next ? (
                    <button
                      type="button"
                      className="bench-nav-link"
                      onClick={() => setPane(next.id)}
                    >
                      {next.title} →
                    </button>
                  ) : (
                    <span />
                  )}
                </nav>
              </section>
            ) : null}
          </div>
        </>
      )}
    </>
  );
}
