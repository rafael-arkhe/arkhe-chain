'use client';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowDownToLine,
  ArrowRight,
  Braces,
  Building2,
  CheckCircle2,
  FileText,
  Fingerprint,
  FolderOpen,
  Printer,
  ShieldCheck,
  X,
} from 'lucide-react';
import { resolveSurfaceUrls } from '@arkhe/ui';
import { CopyButton } from '@intra/components/copy-button';
import { api } from '@intra/lib/client';
import type { Dashboard, Document, User } from '@intra/lib/types';
import { stateNames } from '@intra/lib/types';
import {
  ENTERPRISE_DASHBOARD_ERROR_FALLBACK,
  buildEnterpriseMetricCards,
  describeEvidenceVerdict,
  formatEnterpriseError,
  formatEvidenceJson,
  formatProfileStatusNote,
  formatShortDigest,
  resolveEnterpriseCoreUrl,
  resolveEnterpriseDashboardViewState,
  resolveEvidenceDialogViewState,
  type EnterpriseDashboardQueryState,
  type EnterpriseDashboardViewState,
  type EnterpriseMetricCard,
  type EvidenceDialogQueryState,
  type EvidenceDialogViewState,
  type EvidenceVerdictPresentation,
  type EvidenceVerdictTone,
  type RepresentationBasisLike,
} from '@/lib/onboarding-draft';
import { useEnterprise, useVocabulary } from './enterprise-context';
import { PersonaFocus } from './enterprise-persona-focus';

export {
  ENTERPRISE_DASHBOARD_ERROR_FALLBACK,
  buildEnterpriseMetricCards,
  describeEvidenceVerdict,
  formatEvidenceJson,
  formatProfileStatusNote,
  formatShortDigest,
  resolveEnterpriseDashboardViewState,
  resolveEvidenceDialogViewState,
  type EnterpriseDashboardQueryState,
  type EnterpriseDashboardViewState,
  type EnterpriseMetricCard,
  type EvidenceDialogQueryState,
  type EvidenceDialogViewState,
  type EvidenceVerdictPresentation,
  type EvidenceVerdictTone,
  type RepresentationBasisLike,
};

function EvidenceDialog({
  document,
  coreUrl,
  close,
}: {
  document: Document;
  coreUrl: string;
  close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['enterprise-proof', document.id],
    queryFn: () => api<Record<string, unknown>>(`documents/${document.id}/verify`),
    retry: false,
  });
  useEffect(() => {
    triggerRef.current =
      window.document.activeElement instanceof HTMLElement
        ? window.document.activeElement
        : null;
    const element = dialog.current;
    element?.showModal();
    return () => {
      element?.close();
      if (triggerRef.current?.isConnected) {
        triggerRef.current.focus();
      }
    };
  }, []);

  const viewState = resolveEvidenceDialogViewState(query);
  const verdict = describeEvidenceVerdict(
    typeof query.data?.verdict === 'string' ? query.data.verdict : undefined,
  );
  const digestValue = typeof document.digest === 'string' ? document.digest.trim() : '';
  const evidenceJson = formatEvidenceJson(query.data);

  return (
    <dialog
      ref={dialog}
      className="ent-dialog"
      aria-labelledby="evidence-dialog-title"
      onCancel={close}
      onClick={event => {
        if (event.target === event.currentTarget) close();
      }}
    >
      <div className="ent-section-title">
        <h2 id="evidence-dialog-title">
          <Fingerprint size={20} />
          Inspeção da evidência
        </h2>
        <button
          type="button"
          className="ent-icon"
          aria-label="Fechar inspeção"
          onClick={close}
        >
          <X size={20} />
        </button>
      </div>
      <h3>{document.title}</h3>
      <p>
        Verificação do documento local e de suas assinaturas. Este resultado não atesta inclusão
        MMR ou ancoragem RBB.
      </p>
      <dl className="ent-details">
        <div>
          <dt>Estado documental</dt>
          <dd>{stateNames[document.state] || document.state}</dd>
        </div>
        <div>
          <dt>Assinaturas registradas</dt>
          <dd>{document.signatures.length}</dd>
        </div>
        <div>
          <dt>Recibo de publicação</dt>
          <dd>{document.receipt ? 'Disponível para verificação' : 'Ausente'}</dd>
        </div>
      </dl>
      <div className="ent-section-title">
        <p className="ent-label">DIGEST DO DOCUMENTO</p>
        <CopyButton
          value={digestValue}
          label="Copiar digest"
          copiedLabel="Digest copiado"
          failedLabel="Falha ao copiar"
          ariaLabel="Copiar digest do documento"
          copiedAnnouncement="Digest do documento copiado para a área de transferência."
          failedAnnouncement="Não foi possível copiar o digest do documento."
          className="ent-button secondary"
          disabled={!digestValue}
          onCopySuccess={() => setCopyError(null)}
          onCopyError={error =>
            setCopyError(
              formatEnterpriseError(
                error,
                'Não foi possível copiar o digest para a área de transferência.',
              ),
            )
          }
        />
      </div>
      <code className="ent-hash">{document.digest}</code>
      {viewState === 'loading' ? (
        <p role="status">Verificando evidências…</p>
      ) : viewState === 'error' ? (
        <div role="alert" className="ent-alert">
          <p>
            {formatEnterpriseError(
              query.error,
              'Não foi possível verificar as evidências.',
            )}
          </p>
          <button
            type="button"
            className="ent-button secondary"
            disabled={query.isFetching}
            onClick={() => void query.refetch()}
          >
            Tentar novamente
          </button>
        </div>
      ) : (
        <>
          <div className="ent-proof-summary">
            <span className="ent-label">CONFERÊNCIA LOCAL</span>
            <div
              className={
                verdict.tone === 'error'
                  ? `ent-proof-verdict ${verdict.className ?? 'ent-alert'}`
                  : 'ent-proof-verdict'
              }
              role={verdict.role}
            >
              <strong className={verdict.tone === 'positive' ? verdict.className : undefined}>
                {verdict.title}
              </strong>
              <p>{verdict.description}</p>
            </div>
            {[
              ['integrity', 'Integridade do conteúdo'],
              ['state', 'Transições de estado'],
              ['signatures', 'Assinaturas registradas'],
              ['anchor', 'Recibo de ancoragem'],
            ].map(([key, label]) => (
              <div className="ent-service" key={key}>
                <span>{label}</span>
                <b>{String(query.data?.[key] || 'INCONCLUSIVE')}</b>
              </div>
            ))}
          </div>
          <details>
            <summary className="ent-text-link">Resultado técnico JSON</summary>
            <div className="ent-actions">
              <CopyButton
                value={evidenceJson ?? ''}
                label="Copiar JSON"
                copiedLabel="JSON copiado"
                className="ent-button secondary"
                disabled={evidenceJson === null}
                onCopySuccess={() => setCopyError(null)}
                onCopyError={error =>
                  setCopyError(
                    formatEnterpriseError(
                      error,
                      'Não foi possível copiar o JSON técnico para a área de transferência.',
                    ),
                  )
                }
              />
            </div>
            {evidenceJson !== null ? (
              <pre aria-label="Resultado da verificação">{evidenceJson}</pre>
            ) : (
              <p role="alert" className="ent-alert">
                Resultado técnico JSON indisponível para cópia.
              </p>
            )}
          </details>
        </>
      )}
      {copyError ? (
        <p role="alert" className="ent-alert">
          {copyError}
        </p>
      ) : null}
      <div className="ent-actions">
        <a className="ent-button" href={`/api/documents/${document.id}/export`}>
          <ArrowDownToLine size={16} />
          Baixar pacote JSON
        </a>
        <a className="ent-button secondary" href={`${coreUrl}/certificados/${document.id}`}>
          Laudo de conferência / PDF
          <ArrowRight size={16} />
        </a>
        <a className="ent-text-link" href={`${coreUrl}/documentos/${document.id}`}>
          Documento e assinaturas
          <ArrowRight size={16} />
        </a>
      </div>
    </dialog>
  );
}

export function EnterpriseDashboard() {
  const { data, persona } = useEnterprise();
  const vocab = useVocabulary();
  const urls = resolveSurfaceUrls();
  const coreUrl = resolveEnterpriseCoreUrl(urls);
  const dashboard = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => api<Dashboard>('dashboard'),
  });
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const [selected, setSelected] = useState<Document | null>(null);
  const [recordCopyError, setRecordCopyError] = useState<string | null>(null);

  const value = dashboard.data;
  const viewState = resolveEnterpriseDashboardViewState(dashboard);
  const dashboardErrorMessage = dashboard.isError
    ? formatEnterpriseError(dashboard.error, ENTERPRISE_DASHBOARD_ERROR_FALLBACK)
    : null;
  const sector = data.profile?.sectorSnapshot;
  const published = value?.counts.published || 0;
  const total = value?.counts.documents || 0;
  const coverage = total ? Math.round((published / total) * 100) : 0;
  const metricCards = buildEnterpriseMetricCards(persona.widgets, value?.counts, coreUrl);
  const auditIntegrityLabel =
    viewState === 'loading'
      ? 'Consultando…'
      : viewState === 'error'
        ? 'Indisponível'
        : value?.auditIntegrity
          ? 'Íntegra'
          : 'Falha detectada';
  const rekorLabel =
    viewState === 'loading'
      ? 'Consultando…'
      : viewState === 'error'
        ? 'Indisponível'
        : value?.rekorConfigured
          ? 'Configurado'
          : 'Não configurado';
  const coverageSummary =
    viewState === 'loading'
      ? 'Aguardando dados'
      : viewState === 'error'
        ? 'Indisponível'
        : `${published} de ${total} documentos`;

  return (
    <>
      <div className="ent-heading">
        <div>
          <p className="ent-eyebrow">VISÃO DEPARTAMENTAL / {persona.name.toUpperCase()}</p>
          <h1>{persona.description}</h1>
          <p>Documentos, decisões e evidências em uma única trilha.</p>
        </div>
        <div className="ent-actions">
          <button type="button" className="ent-button secondary" onClick={() => window.print()}>
            <Printer size={16} />
            Imprimir resumo
          </button>
          <a
            className="ent-button"
            href={
              user.data?.role === 'author'
                ? `${coreUrl}/documentos/novo`
                : `${coreUrl}/documentos`
            }
          >
            <FolderOpen size={16} />
            {user.data?.role === 'author' ? 'Novo documento' : 'Abrir biblioteca'}
          </a>
        </div>
      </div>

      {dashboard.isError ? (
        <div className="ent-alert" role="alert">
          <p>{dashboardErrorMessage}</p>
          <button
            type="button"
            className="ent-button secondary"
            disabled={dashboard.isFetching}
            onClick={() => void dashboard.refetch()}
          >
            {dashboard.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}
          </button>
        </div>
      ) : null}

      <section className="ent-overview">
        <div className="ent-panel ent-sector">
          <div>
            <div className="ent-section-title">
              <span className="ent-eyebrow">PERFIL DA ORGANIZAÇÃO</span>
              <Building2 size={18} className="ent-sector-mark" aria-hidden="true" />
            </div>
            <h2>{sector?.name || 'Seu ambiente, seu contexto'}</h2>
            <p>
              {data.profile
                ? `${data.profile.company} · CNAE ${data.profile.cnae}`
                : 'Defina o setor para organizar os requisitos propostos da sua empresa.'}
            </p>
          </div>
          {sector ? (
            <>
              <div className="ent-tags">
                <span>v{sector.version}</span>
                <span>Retenção proposta: {sector.retention}</span>
                <span>
                  {sector.anchors} · {sector.batch}
                </span>
              </div>
              <p className="ent-muted">
                {formatProfileStatusNote(data.profile?.representation_basis)}
              </p>
            </>
          ) : (
            <Link className="ent-text-link" href="/onboarding">
              {data.canConfigure ? 'Configurar organização' : 'Ver configuração'}
              <ArrowRight size={16} />
            </Link>
          )}
        </div>

        <div className="ent-panel ent-integrity">
          <div className="ent-section-title">
            <span className="ent-eyebrow">INTEGRIDADE DA TRILHA LOCAL</span>
            <strong className={value?.auditIntegrity ? 'ent-big' : 'ent-label'}>
              <ShieldCheck size={15} aria-hidden="true" />
              {auditIntegrityLabel}
            </strong>
          </div>
          <p>Consistência do encadeamento de eventos da aplicação.</p>
          <div className="ent-service">
            <span>Rekor</span>
            <b>{rekorLabel}</b>
          </div>
          <div className="ent-service">
            <span>Cadastro CNPJ</span>
            <b>
              {data.profile?.identityEvidence ? 'Consultado (Serpro)' : 'Não verificado'}
            </b>
          </div>
          <div className="ent-service">
            <span>Representação</span>
            <b>
              {data.profile?.representation_basis?.powers_verified
                ? `Verificada (${data.profile.representation_basis.kind})`
                : 'Não verificada'}
            </b>
          </div>
          <div className="ent-service">
            <span>RBB / HSM / ICP-Brasil</span>
            <b>Não integrados</b>
          </div>
        </div>
      </section>

      <div className="ent-metrics" aria-busy={viewState === 'loading'}>
        {metricCards.map(card => (
          <a
            key={card.key}
            className="ent-panel ent-metric"
            href={card.href}
            aria-label={card.ariaLabel}
          >
            <span>{card.label}</span>
            <strong>{card.displayValue}</strong>
            <small>Dados acessíveis à sua conta</small>
            <Fingerprint className="ent-metric-icon" size={44} aria-hidden="true" />
          </a>
        ))}
      </div>

      {value ? <PersonaFocus dashboard={value} user={user.data} coreUrl={coreUrl} /> : null}

      <section className="ent-columns">
        <div className="ent-panel">
          <div className="ent-section-title">
            <h2>
              <FileText size={20} />
              Registros recentes
            </h2>
            <a href={`${coreUrl}/documentos`}>
              Ver biblioteca
              <ArrowRight size={14} />
            </a>
          </div>
          {viewState === 'loading' ? (
            <p role="status">Carregando registros…</p>
          ) : viewState === 'error' ? (
            <div className="ent-empty">
              <Fingerprint size={36} aria-hidden="true" />
              <h3>Não foi possível carregar os registros</h3>
              <p>{dashboardErrorMessage}</p>
              <button
                type="button"
                className="ent-button secondary"
                disabled={dashboard.isFetching}
                onClick={() => void dashboard.refetch()}
              >
                {dashboard.isFetching ? 'Tentando novamente…' : 'Tentar novamente'}
              </button>
            </div>
          ) : viewState === 'empty' ? (
            <div className="ent-empty">
              <Fingerprint size={36} />
              <h3>O primeiro registro começa aqui</h3>
              <p>Sua biblioteca aparecerá aqui conforme os documentos forem criados.</p>
              <a
                className="ent-button secondary"
                href={
                  user.data?.role === 'author'
                    ? `${coreUrl}/documentos/novo`
                    : `${coreUrl}/documentos`
                }
              >
                Abrir documentos
                <ArrowRight size={16} />
              </a>
            </div>
          ) : value ? (
            <>
              {recordCopyError ? (
                <p role="alert" className="ent-alert">
                  {recordCopyError}
                </p>
              ) : null}
              <div className="ent-records">
                {value.documents.slice(0, 6).map(doc => {
                  const fullDigest = typeof doc.digest === 'string' ? doc.digest.trim() : '';
                  const truncatedDigest = formatShortDigest(fullDigest) || '-';
                  return (
                    <article key={doc.id} className="ent-record">
                      <div className="ent-record-icon">
                        <FileText size={19} />
                      </div>
                      <div className="ent-record-main">
                        <a href={`${coreUrl}/documentos/${doc.id}`}>
                          <h3>{doc.title}</h3>
                        </a>
                        <p>
                          {doc.department} · {new Date(doc.createdAt).toLocaleDateString('pt-BR')} ·{' '}
                          {doc.signatures.length} assinatura(s)
                        </p>
                        <div className="ent-record-digest">
                          <code title={fullDigest || undefined}>{truncatedDigest}</code>
                          <CopyButton
                            value={fullDigest}
                            label="Copiar digest"
                            copiedLabel="Digest copiado"
                            failedLabel="Falha ao copiar"
                            ariaLabel={`Copiar digest completo de ${doc.title}`}
                            copiedAnnouncement={`Digest completo de ${doc.title} copiado para a área de transferência.`}
                            failedAnnouncement={`Não foi possível copiar o digest de ${doc.title}.`}
                            className="ent-record-copy"
                            iconSize={13}
                            disabled={!fullDigest}
                            stopPropagation
                            onCopySuccess={() => setRecordCopyError(null)}
                            onCopyError={error =>
                              setRecordCopyError(
                                formatEnterpriseError(
                                  error,
                                  'Não foi possível copiar o digest para a área de transferência.',
                                ),
                              )
                            }
                          />
                        </div>
                      </div>
                      <div className="ent-record-end">
                        <span
                          className={'ent-status ' + (doc.state === 'published' ? 'published' : '')}
                        >
                          {stateNames[doc.state] || doc.state}
                        </span>
                        <button
                          type="button"
                          className="ent-text-link"
                          aria-label={`Inspecionar evidências de ${doc.title}`}
                          onClick={() => setSelected(doc)}
                        >
                          Inspecionar
                          <ArrowRight size={14} />
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            </>
          ) : null}
        </div>

        <aside>
          <section className="ent-panel">
            <div className="ent-section-title">
              <h2>
                <CheckCircle2 size={20} />
                Publicação documental
              </h2>
            </div>
            <div className="ent-coverage">
              <strong>{value ? `${coverage}%` : '-'}</strong>
              <span>{coverageSummary}</span>
            </div>
            <progress
              value={value ? coverage : undefined}
              max={100}
              aria-label="Proporção de documentos publicados"
            />
            <p className="ent-muted">
              Proporção no estado publicado. Não mede cobertura regulatória, risco ou retorno
              financeiro.
            </p>
            <a className="ent-text-link" href={`${coreUrl}/verificar`}>
              Verificar pacote offline
              <ArrowRight size={15} />
            </a>
          </section>

          <section className="ent-panel">
            <div className="ent-section-title">
              <h2>
                <Braces size={20} />
                Vocabulário da persona
              </h2>
            </div>
            <p className="ent-muted">Termos curados, com o mesmo significado técnico.</p>
            {['mmr.root', 'mmr.proof', 'evidence.hash'].map(key => (
              <div className="ent-vocab" key={key}>
                <code>{key}</code>
                <span>{vocab(key)}</span>
              </div>
            ))}
          </section>
        </aside>
      </section>

      <section className="ent-panel ent-shortcuts">
        <div>
          <p className="ent-eyebrow">CONTINUE SEU FLUXO</p>
          <h2>Da autoria à verificação independente</h2>
        </div>
        <a href={`${coreUrl}/juridico`}>
          Jurídico & políticas
          <ArrowRight size={16} />
        </a>
        <a href={user.data?.role === 'owner' ? `${coreUrl}/auditoria` : `${coreUrl}/documentos`}>
          {user.data?.role === 'owner' ? 'Trilha de auditoria' : 'Meus documentos'}
          <ArrowRight size={16} />
        </a>
        <a
          href={
            persona.id === 'engineering'
              ? `${coreUrl}/desenvolvimento`
              : `${coreUrl}/credenciais`
          }
        >
          {persona.id === 'engineering'
            ? 'Pipeline de desenvolvimento'
            : 'Identidade & assinaturas'}
          <ArrowRight size={16} />
        </a>
      </section>

      {selected ? (
        <EvidenceDialog document={selected} coreUrl={coreUrl} close={() => setSelected(null)} />
      ) : null}
    </>
  );
}
