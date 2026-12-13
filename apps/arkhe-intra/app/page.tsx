'use client';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  CheckCircle2,
  Clock3,
  FileCheck2,
  Fingerprint,
  ListTodo,
  Scale,
  ScanLine,
  ShieldCheck,
  Sparkles,
  UserPlus,
  Users,
} from 'lucide-react';
import { api } from '@/lib/client';
import type { Dashboard, User } from '@/lib/types';
import { stateNames } from '@/lib/types';
import { Badge, Empty, LoadingCards, Notice } from '@/components/ui';
import { DocumentCard } from '@/components/document-list';

type TeamSummary = {
  counts: {
    total: number;
    active: number;
    revoked: number;
    nonOwner: number;
    pendingInvitations: number;
    pendingActivations: number;
    pendingRecoveries: number;
  };
};

export default function Home() {
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const dashboard = useQuery({
    queryKey: ['dashboard', 'home'],
    queryFn: () => api<Dashboard>('dashboard?limit=5'),
  });
  const isOwner = user.data?.role === 'owner';
  const team = useQuery({
    queryKey: ['team', 'onboarding-summary'],
    queryFn: () => api<TeamSummary>('team/members?page=1&pageSize=1'),
    enabled: isOwner,
  });

  const data = dashboard.data;
  const teamCounts = team.data?.counts;
  const hasTeamMembers = (teamCounts?.nonOwner ?? 0) > 0;
  const hasPendingActivations = (teamCounts?.pendingActivations ?? 0) > 0;
  const hasPendingInvitations = (teamCounts?.pendingInvitations ?? 0) > 0;
  const hasDocuments = (data?.counts.documents ?? 0) > 0;
  const completedSteps = [true, hasTeamMembers, hasDocuments].filter(Boolean).length;
  const showOnboardingBanner =
    isOwner && (!hasDocuments || !hasTeamMembers || hasPendingActivations || hasPendingInvitations);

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
          <div>
            <span>DOCUMENTOS</span>
            <strong>{data?.counts.documents ?? '—'}</strong>
            <small>No repositório</small>
          </div>
          <div>
            <span>PUBLICADOS</span>
            <strong className="text-primary">{data?.counts.published ?? '—'}</strong>
            <small>Com recibo verificado</small>
          </div>
          <div>
            <span>PARA VOCÊ</span>
            <strong>{data?.counts.pending ?? '—'}</strong>
            <small>Ações pendentes</small>
          </div>
        </div>
      </div>

      {showOnboardingBanner ? (
        <section className="panel owner-onboarding-banner" aria-label="Configuração inicial da equipe">
          <div className="owner-onboarding-header">
            <div className="owner-onboarding-title">
              <span className="feature-icon">
                <Users size={22} />
              </span>
              <div>
                <p className="eyebrow">CONFIGURAÇÃO DA GOVERNANÇA · {completedSteps}/3 ETAPAS</p>
                <h2>Prepare sua equipe no hub Equipe &amp; acesso</h2>
                <p>
                  Convide autores e revisores em lote, acompanhe ativações assinadas e exporte o
                  arquivo de confiança v2 para verificação offline.
                </p>
              </div>
            </div>
            <div className="owner-onboarding-actions">
              <Link href="/equipe?action=batch" className="button">
                <UserPlus size={16} />
                Convidar equipe em lote
              </Link>
              <Link href="/equipe" className="button secondary">
                Abrir Equipe &amp; acesso
                <ArrowRight size={15} />
              </Link>
            </div>
          </div>
          <div className="owner-onboarding-steps">
            <div className="owner-onboarding-step done">
              <CheckCircle2 size={16} />
              <span>Chave de governança ativa</span>
            </div>
            <Link
              href={hasPendingActivations ? '/equipe?tab=activations' : '/equipe?action=batch'}
              className={'owner-onboarding-step' + (hasTeamMembers ? ' done' : '')}
            >
              <CheckCircle2 size={16} />
              <span>
                {hasPendingActivations
                  ? `${teamCounts?.pendingActivations} ativação(ões) aguardando aprovação`
                  : hasPendingInvitations
                    ? `${teamCounts?.pendingInvitations} convite(s) pendente(s) · gerenciar`
                    : hasTeamMembers
                      ? `${teamCounts?.nonOwner} membro(s) na equipe`
                      : 'Convidar autores e revisores'}
              </span>
            </Link>
            <Link
              href="/equipe"
              className={'owner-onboarding-step' + (hasDocuments ? ' done' : '')}
            >
              <CheckCircle2 size={16} />
              <span>Exportar confiança v2 e auditar papéis</span>
            </Link>
          </div>
        </section>
      ) : null}

      {dashboard.error ? <Notice error>{dashboard.error.message}</Notice> : null}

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
            {dashboard.isPending ? (
              <LoadingCards />
            ) : data?.documents.length ? (
              <div className="document-grid">
                {data.documents.slice(0, 3).map(document => (
                  <DocumentCard key={document.id} document={document} />
                ))}
              </div>
            ) : (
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
            )}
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
                  Sparkles,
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
          <section className="panel">
            <div className="section-heading">
              <h2>
                <ListTodo size={21} />
                Minhas tarefas
              </h2>
              <span className="pill">{data ? data.counts.pending : '—'} pendentes</span>
            </div>
            {dashboard.isPending ? (
              <p className="thinking" role="status">
                <span className="spinner" />
                Consultando suas tarefas…
              </p>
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
            ) : (
              <Empty title="Você está em dia">
                <p>Novas revisões e aprovações aparecerão aqui.</p>
              </Empty>
            )}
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
                <dd>{data?.counts.events ?? '—'}</dd>
              </div>
              <div>
                <dt>Âncora Rekor</dt>
                <dd>{data?.rekorConfigured ? 'Configurada' : 'Pendente'}</dd>
              </div>
              <div>
                <dt>Atestação de tenant</dt>
                <dd>Não disponível</dd>
              </div>
            </dl>
            <Link className="button secondary full" href="/auditoria">
              Abrir trilha de auditoria
            </Link>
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
