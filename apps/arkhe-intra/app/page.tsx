'use client';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, Circle, Clock3, Download, FileCheck2, Fingerprint, ListTodo, Scale, ScanLine, ShieldCheck, Sparkles, UserPlus } from 'lucide-react';
import { api } from '@/lib/client';
import type { Dashboard, User } from '@/lib/types';
import { stateNames } from '@/lib/types';
import { Badge, Empty, LoadingCards, Notice } from '@/components/ui';
import { DocumentCard } from '@/components/document-list';

type TeamAccount = { id: string; role: 'owner' | 'author' | 'reviewer'; status: 'active' | 'revoked' };

export default function Home() {
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const owner = user.data?.role === 'owner';
  const dashboard = useQuery({ queryKey: ['dashboard', 'home'], queryFn: () => api<Dashboard>('dashboard?limit=5') });
  const team = useQuery({
    queryKey: ['accounts'],
    queryFn: () => api<{ accounts: TeamAccount[] }>('accounts'),
    enabled: owner,
  });
  const data = dashboard.data;
  const activeAccounts = team.data?.accounts.filter(account => account.status === 'active') ?? [];
  const hasActiveAuthor = activeAccounts.some(account => account.role === 'author');
  const hasActiveReviewer = activeAccounts.some(account => account.role === 'reviewer');
  const needsTeamSetup = owner && Boolean(team.data) && (!hasActiveAuthor || !hasActiveReviewer);

  const setupChecklist = (
    <div className="first-document setup-checklist">
      <div className="feature-icon"><UserPlus size={28} /></div>
      <span className="tag">CONFIGURAÇÃO INICIAL DA EQUIPE</span>
      <h2>Prepare sua equipe para criar e revisar o primeiro documento.</h2>
      <p>A separação fiduciária exige ao menos uma conta ativa de autoria e uma de revisão independente antes do primeiro fluxo documental.</p>
      <ol className="setup-steps">
        <li className={hasActiveAuthor ? 'complete' : ''}>
          {hasActiveAuthor ? <CheckCircle2 size={18} aria-hidden="true" /> : <Circle size={18} aria-hidden="true" />}
          <div>
            <strong>1. Convidar e ativar autoria</strong>
            <span>{hasActiveAuthor ? 'Conta ativa configurada para criar minutas.' : 'Convide uma pessoa com papel de autoria e aprove sua chave.'}</span>
          </div>
          {hasActiveAuthor ? (
            <span className="credential-status active">Concluído</span>
          ) : (
            <Link href="/credenciais#convite-form" className="setup-step-link">
              Convidar <ArrowRight size={14} />
            </Link>
          )}
        </li>
        <li className={hasActiveReviewer ? 'complete' : ''}>
          {hasActiveReviewer ? <CheckCircle2 size={18} aria-hidden="true" /> : <Circle size={18} aria-hidden="true" />}
          <div>
            <strong>2. Convidar e ativar revisão independente</strong>
            <span>{hasActiveReviewer ? 'Conta ativa configurada para revisar minutas.' : 'Convide uma pessoa revisora para validar as submissões.'}</span>
          </div>
          {hasActiveReviewer ? (
            <span className="credential-status active">Concluído</span>
          ) : (
            <Link href="/credenciais#convite-form" className="setup-step-link">
              Convidar <ArrowRight size={14} />
            </Link>
          )}
        </li>
        <li>
          <Download size={18} aria-hidden="true" />
          <div>
            <strong>3. Exportar arquivo de confiança</strong>
            <span>Distribua o arquivo de chaves públicas por canal independente após ativar a equipe.</span>
          </div>
          <Link href="/credenciais#convite-form" className="setup-step-link">
            Abrir credenciais <ArrowRight size={14} />
          </Link>
        </li>
      </ol>
      <Link href="/credenciais#convite-form" className="button">
        Configurar equipe em /credenciais <ArrowRight size={16} />
      </Link>
    </div>
  );

  return (
    <>
      <div className="welcome">
        <div>
          <p className="eyebrow"><Clock3 size={14} />SEU WORKPLACE · GOVERNANÇA & EVIDÊNCIA</p>
          <h1>Olá, {user.data?.name.split(' ')[0] || 'bem-vindo'}.</h1>
          <p>Informação que conecta. Evidência que sustenta.<br />Seu ambiente de trabalho, com confiança em cada etapa.</p>
        </div>
        <div className="metrics">
          <div><span>DOCUMENTOS</span><strong>{data?.counts.documents ?? '—'}</strong><small>No repositório</small></div>
          <div><span>PUBLICADOS</span><strong className="text-primary">{data?.counts.published ?? '—'}</strong><small>Com recibo verificado</small></div>
          <div><span>PARA VOCÊ</span><strong>{data?.counts.pending ?? '—'}</strong><small>Ações pendentes</small></div>
        </div>
      </div>
      {dashboard.error ? <Notice error>{dashboard.error.message}</Notice> : null}
      <div className="home-columns">
        <div>
          <section>
            <div className="section-heading">
              <h2><FileCheck2 size={22} />Documentos & diretrizes</h2>
              <Link href="/documentos">Ver biblioteca <ArrowRight size={15} /></Link>
            </div>
            {dashboard.isPending ? (
              <LoadingCards />
            ) : data?.documents.length ? (
              <>
                {needsTeamSetup ? <div className="setup-checklist-banner">{setupChecklist}</div> : null}
                <div className="document-grid">
                  {data.documents.slice(0, 3).map(document => <DocumentCard key={document.id} document={document} />)}
                </div>
              </>
            ) : needsTeamSetup ? (
              setupChecklist
            ) : (
              <div className="first-document">
                <div className="feature-icon"><FileCheck2 size={30} /></div>
                <span className="tag">COMECE POR UMA MINUTA</span>
                <h2>Boas decisões começam com um registro claro.</h2>
                <p>Crie documentos, encaminhe para revisão e acompanhe as assinaturas. Cada transição deixa um registro verificável.</p>
                <Link href={user.data?.role === 'author' ? '/documentos/novo' : '/documentos'} className="button">
                  {user.data?.role === 'author' ? 'Criar primeira minuta' : 'Explorar documentos'}
                  <ArrowRight size={16} />
                </Link>
              </div>
            )}
          </section>
          <section>
            <div className="section-heading">
              <h2><Scale size={22} />Hubs de serviços</h2>
              <span>Seu acesso rápido</span>
            </div>
            <div className="hub-grid">
              {[
                [Scale, 'Jurídico & Compliance', 'Políticas e compromissos com revisão, assinatura e rastreabilidade.', '/juridico'],
                [FileCheck2, 'Documentos oficiais', 'Da primeira minuta à publicação com evidência verificável.', '/documentos'],
                [ScanLine, 'Perícia independente', 'Confira integridade e assinaturas de um pacote local.', '/verificar'],
                [Sparkles, 'Inteligência local', 'Converse com o modelo Ollama instalado no seu ambiente.', '/assistente'],
              ].map(([Icon, title, text, href]) => {
                const Mark = Icon as typeof Scale;
                return (
                  <Link href={href as string} className="hub-card" key={href as string}>
                    <span className="feature-icon"><Mark size={24} /></span>
                    <h3>{title as string}</h3>
                    <p>{text as string}</p>
                    <span className="hub-link">Acessar hub <ArrowRight size={15} /></span>
                  </Link>
                );
              })}
            </div>
          </section>
        </div>
        <aside className="right-column">
          <section className="panel">
            <div className="section-heading">
              <h2><ListTodo size={21} />Minhas tarefas</h2>
              <span className="pill">{data ? data.counts.pending : '—'} pendentes</span>
            </div>
            {dashboard.isPending ? (
              <p className="thinking" role="status"><span className="spinner" />Consultando suas tarefas…</p>
            ) : data?.tasks.length ? (
              data.tasks.slice(0, 5).map(doc => (
                <Link href={'/documentos/' + doc.id} className="task" key={doc.id}>
                  <small>{doc.department}</small>
                  <strong>{doc.title}</strong>
                  <span>{stateNames[doc.state]} <ArrowRight size={14} /></span>
                </Link>
              ))
            ) : (
              <Empty title="Você está em dia"><p>Novas revisões e aprovações aparecerão aqui.</p></Empty>
            )}
          </section>
          <section className="panel">
            <h2><Fingerprint size={22} />Camada fiduciária</h2>
            <div className="integrity-status">
              <Badge verdict={data ? (data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE'} />
              <span>Integridade da trilha local</span>
            </div>
            <dl>
              <div><dt>Eventos registrados</dt><dd>{data?.counts.events ?? '—'}</dd></div>
              <div><dt>Âncora Rekor</dt><dd>{data?.rekorConfigured ? 'Configurada' : 'Pendente'}</dd></div>
              <div><dt>Atestação de tenant</dt><dd>Não disponível</dd></div>
            </dl>
            <Link className="button secondary full" href="/auditoria">Abrir trilha de auditoria</Link>
          </section>
          <section className="trust-note">
            <ShieldCheck size={25} />
            <h3>Autoridade visível.</h3>
            <p>Um digest comprova integridade. Uma assinatura vincula uma chave. Aprovação e ancoragem têm verificações próprias.</p>
          </section>
        </aside>
      </div>
    </>
  );
}
