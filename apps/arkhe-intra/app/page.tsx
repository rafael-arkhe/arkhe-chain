'use client';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  CheckCircle2,
  Circle,
  Clock3,
  FileCheck2,
  Fingerprint,
  Layers,
  ListTodo,
  Scale,
  ScanLine,
  ShieldCheck,
  Cpu,
  UserPlus,
  Users,
} from 'lucide-react';
import { api } from '@/lib/client';
import { buildHomeMetricCards, resolveHomeViewState } from '@/lib/home-view-state.mjs';
import type { Dashboard, User } from '@/lib/types';
import { canAccessRoute, stateNames } from '@/lib/types';
import {
  buildUsfViewHref,
  USF_FREEZE_GATE_STATUS,
  USF_LABS,
  USF_POLICY_ENGINE_ID,
  USF_VIEWS,
} from '@/lib/usf-studio';
import { Badge, Empty, LoadingCards, QueryPanelState } from '@/components/ui';
import { DocumentCard } from '@/components/document-list';

const HOME_METRIC_DETAILS = {
  documents: 'No repositório',
  published: 'Com recibo verificado',
  tasks: 'Ações pendentes',
} as const;

export default function Home() {
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const dashboard = useQuery({
    queryKey: ['dashboard', 'home'],
    queryFn: () => api<Dashboard>('dashboard?limit=5'),
  });
  const viewState = resolveHomeViewState({
    isPending: dashboard.isPending,
    isError: dashboard.isError,
    error: dashboard.error,
    data: dashboard.data,
  });
  const data = viewState.kind === 'ready' ? dashboard.data : undefined;
  const publishedCount = data
    ? typeof data.counts?.published === 'number'
      ? data.counts.published
      : data.documents.reduce((acc, doc) => acc + (doc.state === 'published' ? 1 : 0), 0)
    : undefined;
  const metricCards = buildHomeMetricCards({
    viewKind: viewState.kind,
    documentsCount: data?.counts.documents,
    publishedCount,
    tasksCount: data?.counts.pending,
  });
  const isOwner = user.data?.role === 'owner';
  const team = data?.team;
  const showOnboarding = Boolean(
    isOwner &&
      data &&
      (data.documents.length === 0 ||
        (team &&
          (team.activeAuthors === 0 ||
            team.activeReviewers === 0 ||
            team.pendingRequests > 0 ||
            team.pendingInvitations > 0))),
  );
  const onboardingSteps = team
    ? [
        {
          id: 'author',
          done: team.activeAuthors > 0,
          label: 'Cadastrar equipe de autoria',
          detail:
            team.activeAuthors > 0
              ? `${team.activeAuthors} ${team.activeAuthors === 1 ? 'conta ativa' : 'contas ativas'}`
              : team.pendingInvitations > 0
                ? `${team.pendingInvitations} ${team.pendingInvitations === 1 ? 'convite pendente' : 'convites pendentes'}`
                : 'Nenhuma autoria ativa ainda',
          href: '/equipe?action=batch',
        },
        {
          id: 'reviewer',
          done: team.activeReviewers > 0,
          label: 'Cadastrar revisão independente',
          detail:
            team.activeReviewers > 0
              ? `${team.activeReviewers} ${team.activeReviewers === 1 ? 'revisão ativa' : 'revisões ativas'}`
              : 'Nenhuma revisão independente ativa',
          href: '/equipe?action=batch',
        },
        {
          id: 'requests',
          done: team.pendingRequests === 0 && team.activeAuthors > 0 && team.activeReviewers > 0,
          label: 'Aprovar solicitações de ativação',
          detail:
            team.pendingRequests > 0
              ? `${team.pendingRequests} ${team.pendingRequests === 1 ? 'solicitação aguardando assinatura' : 'solicitações aguardando assinatura'}`
              : 'Nenhuma solicitação pendente',
          href: team.pendingRequests > 0 ? '/equipe?tab=activations' : '/credenciais',
        },
        {
          id: 'document',
          done: (data?.counts.documents ?? 0) > 0,
          label: 'Registrar primeira minuta verificável',
          detail:
            (data?.counts.documents ?? 0) > 0
              ? `${data?.counts.documents} ${(data?.counts.documents ?? 0) === 1 ? 'documento registrado' : 'documentos registrados'}`
              : 'Aguardando primeira minuta',
          href: '/documentos',
        },
      ]
    : [];
  const completedSteps = onboardingSteps.filter(step => step.done).length;

  return (
    <>
      <div className="welcome">
        <div>
          <p className="eyebrow">
            <Clock3 size={14} />
            SEU WORKPLACE · GOVERNANÇA &amp; EVIDÊNCIA
          </p>
          <h1>Olá, {user.data?.name.split(' ')[0] || 'bem-vindo'}.</h1>
          <p>
            Informação que conecta. Evidência que sustenta.
            <br />
            Seu ambiente de trabalho, com confiança em cada etapa.
          </p>
        </div>
        <div className="metrics">
          {metricCards.map(card => {
            const content = (
              <>
                <span>{card.label}</span>
                <strong className={card.id === 'published' ? 'text-primary' : undefined}>
                  {card.value}
                </strong>
                <small>{HOME_METRIC_DETAILS[card.id]}</small>
              </>
            );
            return card.interactive ? (
              <Link
                key={card.id}
                href={card.href}
                className="metric-card metric-card--interactive"
                aria-label={card.ariaLabel}
              >
                {content}
              </Link>
            ) : (
              <div key={card.id} className="metric-card metric-card--static">
                {content}
              </div>
            );
          })}
        </div>
      </div>

      <QueryPanelState
        isPending={false}
        isError={Boolean(dashboard.error)}
        error={dashboard.error}
        errorMessage="Não foi possível carregar o resumo do ambiente."
        onRetry={() => void dashboard.refetch()}
        retryDisabled={dashboard.isFetching}
      />

      {showOnboarding ? (
        <section className="panel onboarding-panel" aria-labelledby="owner-onboarding-heading">
          <div className="onboarding-header">
            <div>
              <p className="eyebrow">
                <Users size={13} />
                CONFIGURAÇÃO INICIAL DA GOVERNANÇA
              </p>
              <h2 id="owner-onboarding-heading">Prepare sua equipe para assinar e revisar</h2>
              <p>
                Convide pessoas de autoria e revisão, aprove as chaves públicas e acompanhe a
                prontidão do espaço de trabalho.
              </p>
            </div>
            <span className="pill">
              {completedSteps}/{onboardingSteps.length} concluídas
            </span>
          </div>
          <ol className="onboarding-checklist">
            {onboardingSteps.map(step => (
              <li key={step.id} className={step.done ? 'is-done' : undefined}>
                <Link href={step.href}>
                  <span className="onboarding-check-icon" aria-hidden="true">
                    {step.done ? <CheckCircle2 size={18} /> : <Circle size={18} />}
                  </span>
                  <span className="onboarding-step-copy">
                    <strong>{step.label}</strong>
                    <small>{step.detail}</small>
                  </span>
                  <ArrowRight size={15} className="onboarding-step-arrow" aria-hidden="true" />
                </Link>
              </li>
            ))}
          </ol>
          <div className="onboarding-footer">
            <Link href="/equipe?action=batch" className="button">
              <UserPlus size={16} />
              Convidar equipe em lote
            </Link>
            <Link href="/credenciais" className="button secondary">
              Gerenciar equipe em Credenciais
              <ArrowRight size={16} />
            </Link>
          </div>
        </section>
      ) : null}

      <div className="home-columns">
        <div>
          <section>
            <div className="section-heading">
              <h2>
                <FileCheck2 size={22} />
                Documentos &amp; diretrizes
              </h2>
              <Link href="/documentos">
                Ver biblioteca <ArrowRight size={15} />
              </Link>
            </div>
            {viewState.kind === 'loading' ? (
              <LoadingCards />
            ) : viewState.kind === 'error' ? (
              <QueryPanelState
                isPending={false}
                isError
                error={dashboard.error}
                errorMessage="Não foi possível carregar os documentos e diretrizes."
                onRetry={() => void dashboard.refetch()}
                retryDisabled={dashboard.isFetching}
              />
            ) : data?.documents.length ? (
              <div className="document-grid">
                {data.documents.slice(0, 3).map(document => (
                  <DocumentCard key={document.id} document={document} />
                ))}
              </div>
            ) : viewState.showEmptyDocs ? (
              <div className="first-document">
                <div className="feature-icon">
                  <FileCheck2 size={30} />
                </div>
                <span className="tag">COMECE POR UMA MINUTA</span>
                <h2>Boas decisões começam com um registro claro.</h2>
                <p>
                  Crie documentos, encaminhe para revisão e acompanhe as assinaturas. Cada
                  transição deixa um registro verificável.
                </p>
                <Link
                  href={
                    user.data?.role === 'author'
                      ? '/documentos/novo'
                      : user.data?.role === 'owner'
                        ? '/equipe'
                        : '/documentos'
                  }
                  className="button"
                >
                  {user.data?.role === 'author'
                    ? 'Criar primeira minuta'
                    : user.data?.role === 'owner'
                      ? 'Configurar equipe & acesso'
                      : 'Explorar documentos'}
                  <ArrowRight size={16} />
                </Link>
              </div>
            ) : null}
          </section>

          <section>
            <div className="section-heading">
              <h2>
                <Scale size={22} />
                Hubs de serviços
              </h2>
              <span>Seu acesso rápido</span>
            </div>
            <div className="hub-grid">
              {[
                ...(isOwner
                  ? [
                      [
                        Users,
                        'Equipe & acesso',
                        'Membros, convites em lote, ativações e transições assinadas de papel.',
                        '/equipe',
                      ],
                      [
                        Layers,
                        'USF P7 Studio',
                        `${USF_LABS.length} laboratórios · ${USF_VIEWS.length} visões · Freeze Gate: ${USF_FREEZE_GATE_STATUS} (${USF_POLICY_ENGINE_ID}).`,
                        '/usf',
                      ],
                    ]
                  : []),
                [
                  Scale,
                  'Jurídico & Compliance',
                  'Políticas e compromissos com revisão, assinatura e rastreabilidade.',
                  '/juridico',
                ],
                [
                  FileCheck2,
                  'Documentos oficiais',
                  'Da primeira minuta à publicação com evidência verificável.',
                  '/documentos',
                ],
                [
                  ScanLine,
                  'Perícia independente',
                  'Confira integridade e assinaturas de um pacote local.',
                  '/verificar',
                ],
                [
                  Cpu,
                  'Inteligência local',
                  'Converse com o modelo Ollama instalado no seu ambiente.',
                  '/assistente',
                ],
              ].map(([Icon, title, text, href]) => {
                const Mark = Icon as typeof Scale;
                return (
                  <Link href={href as string} className="hub-card" key={href as string}>
                    <span className="feature-icon">
                      <Mark size={24} />
                    </span>
                    <h3>{title as string}</h3>
                    <p>{text as string}</p>
                    <span className="hub-link">
                      Acessar hub <ArrowRight size={15} />
                    </span>
                  </Link>
                );
              })}
            </div>
          </section>
        </div>

        <aside className="right-column">
          <section className="panel" id="minhas-tarefas">
            <div className="section-heading">
              <h2>
                <ListTodo size={21} />
                Minhas tarefas
              </h2>
              <span className="pill">{data ? data.counts.pending : '–'} pendentes</span>
            </div>
            {viewState.kind === 'loading' ? (
              <p className="thinking" role="status">
                <span className="spinner" />
                Consultando suas tarefas…
              </p>
            ) : viewState.kind === 'error' ? (
              <QueryPanelState
                isPending={false}
                isError
                error={dashboard.error}
                errorMessage="Não foi possível carregar suas tarefas."
                onRetry={() => void dashboard.refetch()}
                retryDisabled={dashboard.isFetching}
              />
            ) : data?.tasks.length ? (
              data.tasks.slice(0, 5).map(doc => (
                <Link href={'/documentos/' + doc.id} className="task" key={doc.id}>
                  <small>{doc.department}</small>
                  <strong>{doc.title}</strong>
                  <span>
                    {stateNames[doc.state]} <ArrowRight size={14} />
                  </span>
                </Link>
              ))
            ) : viewState.showEmptyTasks ? (
              <Empty title="Você está em dia">
                <p>Novas revisões e aprovações aparecerão aqui.</p>
              </Empty>
            ) : null}
          </section>

          <section className="panel">
            <h2>
              <Fingerprint size={22} />
              Camada fiduciária
            </h2>
            <div className="integrity-status">
              <Badge
                verdict={data ? (data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE'}
              />
              <span>Integridade da trilha local</span>
            </div>
            <dl>
              <div>
                <dt>Eventos registrados</dt>
                <dd>{data?.counts.events ?? '–'}</dd>
              </div>
              <div>
                <dt>Âncora Rekor</dt>
                <dd>{viewState.rekorLabel}</dd>
              </div>
              <div>
                <dt>Atestação de tenant</dt>
                <dd>Não disponível</dd>
              </div>
            </dl>
            {canAccessRoute('/auditoria', user.data?.role) ? (
              <>
                <Link className="button secondary full" href="/auditoria">
                  Abrir trilha de auditoria
                </Link>
                <Link className="button secondary full" href={buildUsfViewHref('conformance')}>
                  Conformidade USF P7 ({USF_FREEZE_GATE_STATUS})
                </Link>
              </>
            ) : (
              <Link className="button secondary full" href="/verificar">
                Verificar evidências offline
              </Link>
            )}
          </section>

          <section className="trust-note">
            <ShieldCheck size={25} />
            <h3>Autoridade visível.</h3>
            <p>
              Um digest comprova integridade. Uma assinatura vincula uma chave. Aprovação e
              ancoragem têm verificações próprias.
            </p>
          </section>
        </aside>
      </div>
    </>
  );
}
