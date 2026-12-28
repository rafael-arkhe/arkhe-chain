'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  FileSignature,
  Download,
  ShieldCheck,
  ArrowRight,
  Save,
  Printer,
  LockKeyhole,
  CreditCard,
  History,
  AlertTriangle,
  Check,
  Link2,
} from 'lucide-react';
import { api, ApiError, formatUiError, readValidatedPemFile, resetFormFileInput, signLocally } from '@/lib/client';
import {
  buildDocumentShareUrl,
  clearLocalDraft,
  clearStaleDocumentDrafts,
  DRAFT_AUTOSAVE_DEBOUNCE_MS,
  formatDraftSavedTime,
  getDepartmentOptions,
  isDraftDirty,
  isSaveDraftShortcut,
  readLocalDraft,
  writeLocalDraft,
} from '@/lib/document-drafts';
import { useClipboardCopy } from '@/lib/use-clipboard-copy';
import { computeRevisionDiff } from '@/lib/revision-diff.mjs';
import type { User, Document, DraftStorageScope, LocalDocumentDraft } from '@/lib/types';
import { canAccessRoute, stateNames } from '@/lib/types';
import { buildUsfViewHref } from '@/lib/usf-studio';
import { PageTitle, Badge, CopyButton, Digest, Notice, QueryPanelState } from './ui';
import { RevisionComparator } from './revision-comparator';
import { JsonReceiptFileInput } from './json-receipt-file-input';

type DecisionTab = 'approve' | 'request_changes';

export function DocumentDetail({ id, receipt = false }: { id: string; receipt?: boolean }) {
  const client = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [success, setSuccess] = useState('');
  const [decisionTab, setDecisionTab] = useState<DecisionTab>('approve');
  const [reason, setReason] = useState('');
  const [viewModeChoice, setViewModeChoice] = useState<{ key: string; mode: 'diff' | 'full' } | null>(null);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const {
    status: linkCopyStatus,
    announcement: linkCopyAnnouncement,
    copy: copyDocumentLink,
    reset: resetLinkCopy,
    liveRegionProps: linkLiveRegionProps,
  } = useClipboardCopy({
    copiedAnnouncement: 'Link do documento copiado para a área de transferência.',
    errorAnnouncement: 'Não foi possível copiar o link do documento.',
  });

  const doc = useQuery({ queryKey: ['document', id], queryFn: () => api<Document>('documents/' + id) });
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const native = useQuery({
    queryKey: ['native-draft', id],
    queryFn: () =>
      api<{ configured: boolean; revision: number; records: { revision: number; receipt: { record_hash: string } | null }[] }>(
        `documents/${id}/native-draft`,
      ),
    enabled: Boolean(doc.data),
    retry: false,
  });

  useEffect(() => {
    resetLinkCopy({ clearAnnouncement: true });
  }, [id, receipt, resetLinkCopy]);

  const revisionHistory = doc.data?.revisionHistory;
  const history = useMemo(
    () => (Array.isArray(revisionHistory) ? revisionHistory : []),
    [revisionHistory],
  );
  const archivedCyclesDescending = useMemo(() => [...history].reverse(), [history]);

  async function handleCopyDocumentLink() {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const shareUrl = buildDocumentShareUrl(origin, id, { receipt });
    if (!shareUrl) return;
    await copyDocumentLink(shareUrl);
  }

  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['document', id] }),
      client.invalidateQueries({ queryKey: ['native-draft', id] }),
      client.invalidateQueries({ queryKey: ['dashboard'] }),
      client.invalidateQueries({ queryKey: ['audit'] }),
    ]);
  }

  async function operation(fn: () => Promise<void>) {
    setBusy(true);
    setError('');
    setErrorStatus(null);
    setSuccess('');
    try {
      await fn();
      await refresh();
    } catch (err) {
      const status = err instanceof ApiError ? err.status : null;
      setError(formatUiError(err, 'Não foi possível concluir a operação no documento.'));
      setErrorStatus(status);
      if (status === 402 && typeof window !== 'undefined') window.scrollTo({ top: 0, behavior: 'smooth' });
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function submitSignedTransition(
    form: HTMLFormElement,
    options: {
      action: string;
      reason?: string;
      onSuccess: () => void;
    },
  ) {
    const key = new FormData(form).get('privateKey') as File | null;
    await operation(async () => {
      try {
        const pem = await readValidatedPemFile(key);
        const challengePayload =
          options.reason !== undefined
            ? { action: options.action, reason: options.reason }
            : { action: options.action };
        const challenge = await api<{
          statement: string;
          digest: string;
          revision: number;
          reasonDigest?: string;
        }>(`documents/${id}/challenge`, challengePayload);
        const signature = await signLocally(pem, challenge.statement);
        const transitionPayload =
          options.reason !== undefined
            ? {
                action: options.action,
                reason: options.reason,
                signature,
                digest: challenge.digest,
                revision: challenge.revision,
              }
            : {
                action: options.action,
                signature,
                digest: challenge.digest,
                revision: challenge.revision,
              };
        await api(`documents/${id}/transition`, transitionPayload);
        form.reset();
        options.onSuccess();
      } catch (err) {
        resetFormFileInput(form, 'privateKey');
        throw err;
      }
    });
  }

  if (doc.isPending || !doc.data) {
    return (
      <QueryPanelState
        isPending={doc.isPending}
        isError={!doc.data}
        error={doc.error}
        errorMessage="Documento não encontrado."
        onRetry={() => void doc.refetch()}
        retryDisabled={doc.isFetching}
        fallbackHref="/documentos"
        fallbackLabel="Voltar para documentos"
      />
    );
  }

  const d = doc.data;
  const u = user.data;

  const canSubmit = d.state === 'draft' && u?.id === d.authorId && u?.role === 'author';
  const canReview = d.state === 'review' && u?.role === 'reviewer' && u?.id !== d.authorId;
  const canApprove =
    d.state === 'reviewed' &&
    u?.role === 'owner' &&
    u?.id !== d.authorId &&
    !d.signatures.some(sig => sig.actorId === u.id);
  const canRequestChanges = canReview || canApprove;
  const forwardAction = canSubmit ? 'submit' : canReview ? 'review' : canApprove ? 'approve' : null;
  const forwardLabel =
    forwardAction === 'submit'
      ? 'Assinar e enviar à revisão'
      : forwardAction === 'review'
        ? 'Assinar revisão'
        : 'Assinar aprovação';

  const entry = d.receipt ? Object.entries(d.receipt)[0] : null;
  const nativeRecord = native.data?.records.find(record => record.revision === d.revision);
  const activeRejection =
    d.state === 'changes_requested'
      ? [...d.signatures].reverse().find(sig => sig.action === 'request_changes')
      : null;
  const latestArchivedCycle = history.length > 0 ? history[history.length - 1] : null;
  const hasArchivedSnapshot = Boolean(latestArchivedCycle?.snapshot);
  const shouldDefaultToDiff =
    hasArchivedSnapshot &&
    (u?.role === 'reviewer' || u?.role === 'owner') &&
    (d.state === 'review' || d.state === 'reviewed');
  const viewModeKey = `${d.id}:${d.revision}:${d.state}`;
  const activeViewMode: 'diff' | 'full' = hasArchivedSnapshot
    ? viewModeChoice?.key === viewModeKey
      ? viewModeChoice.mode
      : shouldDefaultToDiff
        ? 'diff'
        : 'full'
    : 'full';
  const revisionDiff = latestArchivedCycle?.snapshot
    ? computeRevisionDiff(latestArchivedCycle.snapshot, {
        title: d.title,
        department: d.department,
        body: d.body,
      })
    : null;
  const canEdit = (d.state === 'draft' || d.state === 'changes_requested') && u?.id === d.authorId && !receipt;

  const hasSubmit = d.signatures.some(sig => sig.action === 'submit');
  const hasReview = d.signatures.some(sig => sig.action === 'review');
  const hasApprove = d.signatures.some(sig => sig.action === 'approve');
  const stepStates: ('complete' | 'active' | 'returned' | 'pending')[] = [
    'complete',
    hasSubmit ? 'complete' : d.state === 'draft' ? 'active' : 'pending',
    hasReview
      ? 'complete'
      : d.state === 'changes_requested'
        ? 'returned'
        : d.state === 'review'
          ? 'active'
          : 'pending',
    hasApprove
      ? 'complete'
      : d.state === 'reviewed'
        ? 'active'
        : d.state === 'changes_requested' && hasReview
          ? 'returned'
          : 'pending',
  ];

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    const tabs: DecisionTab[] = ['approve', 'request_changes'];
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = tabs.length - 1;
    if (nextIndex !== null) {
      event.preventDefault();
      setDecisionTab(tabs[nextIndex]);
      tabRefs.current[nextIndex]?.focus();
    }
  }

  const trimmedReasonLen = reason.trim().length;

  return (
    <>
      <PageTitle
        eyebrow={'BIBLIOTECA / ' + (receipt ? 'RECIBO DE ANCORAGEM' : 'VISOR DE DOCUMENTO')}
        title={receipt ? 'Evidência de publicação' : d.title}
      >
        <Link className="button secondary" href="/documentos">
          Voltar à biblioteca
        </Link>
      </PageTitle>

      <div className="document-toolbar">
        <span className="state" data-state={d.state}>
          {stateNames[d.state] || d.state}
        </span>
        <span>Revisão {d.revision}</span>
        <Digest value={d.digest} />
        <button
          type="button"
          className="button secondary"
          onClick={() => void handleCopyDocumentLink()}
        >
          {linkCopyStatus === 'copied' ? (
            <Check size={16} aria-hidden="true" />
          ) : (
            <Link2 size={16} aria-hidden="true" />
          )}
          {linkCopyStatus === 'copied'
            ? 'Link copiado'
            : linkCopyStatus === 'error'
              ? 'Falha ao copiar link'
              : 'Copiar link'}
        </button>
        <span className="sr-only" {...linkLiveRegionProps} role="status" aria-live="polite">
          {linkCopyAnnouncement}
        </span>
        <a className="button secondary" href={'/api/documents/' + id + '/export'}>
          <Download size={16} />
          Exportar evidência
        </a>
        {receipt && canAccessRoute('/usf', u?.role) ? (
          <Link className="button secondary" href={buildUsfViewHref('artifacts')}>
            WORM &amp; Artefatos USF P7
          </Link>
        ) : null}
        <Link className="button secondary" href={'/certificados/' + id}>
          <Printer size={16} />
          Laudo A4
        </Link>
      </div>

      {errorStatus === 402 ? (
        <section className="panel billing-paywall" role="alert">
          <div className="billing-paywall-copy">
            <CreditCard size={20} aria-hidden="true" />
            <div>
              <strong>Publicação bloqueada por faturamento (HTTP 402)</strong>
              <p>
                {error ||
                  'Ancoragem suspensa: assinatura ativa ou em avaliação (trial) necessária para publicar documentos.'}
              </p>
            </div>
          </div>
          <Link className="button" href="/faturamento">
            Gerenciar plano e faturamento
            <ArrowRight size={16} />
          </Link>
        </section>
      ) : error ? (
        <Notice error>{error}</Notice>
      ) : null}
      {success ? <Notice>{success}</Notice> : null}

      <ol className="workflow-progress" aria-label="Etapas do documento">
        {['Minuta criada', 'Autoria assinada', 'Revisão assinada', 'Aprovação assinada'].map((label, index) => {
          const status = stepStates[index];
          const srStatus =
            status === 'complete'
              ? ': concluída'
              : status === 'returned'
                ? ': ajustes solicitados'
                : status === 'active'
                  ? ': em andamento'
                  : ': pendente';
          return (
            <li key={label} className={status === 'pending' ? '' : status}>
              <span aria-hidden="true">{index + 1}</span>
              {label}
              <span className="sr-only">{srStatus}</span>
            </li>
          );
        })}
      </ol>

      {receipt && !d.receipt ? (
        <Notice>
          Este documento ainda não tem recibo de publicação. As assinaturas e o conteúdo disponíveis podem ser conferidos
          abaixo.
        </Notice>
      ) : null}

      <div className="viewer-layout">
        <article className="paper">
          <div className="paper-heading">
            <ShieldCheck size={23} />
            <span>ARKHE-INTRA · DOCUMENTO CORPORATIVO</span>
            <span>{d.department}</span>
          </div>

          {activeRejection ? (
            <div className="rejection-banner" role="alert">
              <AlertTriangle size={19} aria-hidden="true" />
              <div>
                <strong>
                  Ajustes solicitados por {activeRejection.actorId} (Revisão {d.revision})
                </strong>
                <p>{activeRejection.reason}</p>
                <small>
                  Devolvido em {new Date(activeRejection.at).toLocaleString('pt-BR')} · Salve uma nova revisão abaixo para
                  arquivar este ciclo e reenviar o documento.
                </small>
              </div>
            </div>
          ) : latestArchivedCycle?.rejection ? (
            <div className="cycle-notice">
              <History size={18} aria-hidden="true" />
              <p>
                <strong>Ciclo anterior (v{latestArchivedCycle.revision}):</strong> Ajustes solicitados em{' '}
                {new Date(latestArchivedCycle.rejection.at).toLocaleDateString('pt-BR')} por{' '}
                {latestArchivedCycle.rejection.actorId} · {latestArchivedCycle.rejection.reason}
              </p>
            </div>
          ) : null}

          <h2>{d.title}</h2>
          <p className="paper-subtitle">
            Versão {d.revision} · Autoria: {d.authorId} · {stateNames[d.state] || d.state}
          </p>

          {hasArchivedSnapshot && latestArchivedCycle ? (
            <div className="revision-diff-toolbar" role="group" aria-label="Modo de visualização do documento">
              <button
                type="button"
                className={activeViewMode === 'diff' ? 'revision-diff-toggle is-active' : 'revision-diff-toggle'}
                aria-pressed={activeViewMode === 'diff'}
                onClick={() => setViewModeChoice({ key: viewModeKey, mode: 'diff' })}
              >
                Alterações da revisão
              </button>
              <button
                type="button"
                className={activeViewMode === 'full' ? 'revision-diff-toggle is-active' : 'revision-diff-toggle'}
                aria-pressed={activeViewMode === 'full'}
                onClick={() => setViewModeChoice({ key: viewModeKey, mode: 'full' })}
              >
                Documento completo
              </button>
            </div>
          ) : latestArchivedCycle ? (
            <p className="revision-diff-legacy-notice" role="note">
              Texto anterior indisponível para o ciclo arquivado v{latestArchivedCycle.revision}; exibindo o documento
              completo.
            </p>
          ) : null}

          {activeViewMode === 'diff' && revisionDiff && latestArchivedCycle ? (
            <section className="panel revision-diff-panel" aria-label="Alterações da revisão">
              <div className="revision-diff-header">
                <strong>
                  Comparando revisão v{d.revision} com o ciclo arquivado v{latestArchivedCycle.revision}
                </strong>
                <div className="revision-diff-stats">
                  <span className="revision-diff-stat is-added">+{revisionDiff.addedCount}</span>
                  <span className="revision-diff-stat is-removed">-{revisionDiff.removedCount}</span>
                  {revisionDiff.granularity === 'paragraph' ? (
                    <span className="revision-diff-granularity">Comparação por parágrafos</span>
                  ) : null}
                </div>
              </div>

              {revisionDiff.titleChanged || revisionDiff.departmentChanged ? (
                <div className="revision-diff-meta" role="group" aria-label="Alterações de metadados">
                  {revisionDiff.titleChanged ? (
                    <div className="revision-diff-meta-group">
                      <span className="revision-diff-meta-label">Título</span>
                      <div className="revision-diff-line is-removed">
                        <span className="revision-diff-prefix" aria-hidden="true">
                          -
                        </span>
                        <span className="revision-diff-text">
                          <span className="sr-only">Removido: </span>
                          {revisionDiff.previousTitle}
                        </span>
                      </div>
                      <div className="revision-diff-line is-added">
                        <span className="revision-diff-prefix" aria-hidden="true">
                          +
                        </span>
                        <span className="revision-diff-text">
                          <span className="sr-only">Adicionado: </span>
                          {revisionDiff.currentTitle}
                        </span>
                      </div>
                    </div>
                  ) : null}
                  {revisionDiff.departmentChanged ? (
                    <div className="revision-diff-meta-group">
                      <span className="revision-diff-meta-label">Departamento</span>
                      <div className="revision-diff-line is-removed">
                        <span className="revision-diff-prefix" aria-hidden="true">
                          -
                        </span>
                        <span className="revision-diff-text">
                          <span className="sr-only">Removido: </span>
                          {revisionDiff.previousDepartment}
                        </span>
                      </div>
                      <div className="revision-diff-line is-added">
                        <span className="revision-diff-prefix" aria-hidden="true">
                          +
                        </span>
                        <span className="revision-diff-text">
                          <span className="sr-only">Adicionado: </span>
                          {revisionDiff.currentDepartment}
                        </span>
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : null}

              {revisionDiff.hunks.length > 0 ? (
                <div className="revision-diff-hunks" role="region" aria-label="Diff unificado do corpo">
                  {revisionDiff.hunks.map((hunk, hunkIndex) => (
                    <div key={`${hunk.oldStart}-${hunk.newStart}-${hunkIndex}`} className="revision-diff-hunk">
                      <div className="revision-diff-hunk-header">
                        @@ -{hunk.oldStart},{hunk.oldCount} +{hunk.newStart},{hunk.newCount} @@
                      </div>
                      <div className="revision-diff-lines">
                        {hunk.lines.map((line, lineIndex) => {
                          const prefix = line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' ';
                          const srLabel =
                            line.type === 'added'
                              ? 'Linha adicionada: '
                              : line.type === 'removed'
                                ? 'Linha removida: '
                                : 'Linha mantida: ';
                          return (
                            <div
                              key={`${hunkIndex}-${lineIndex}`}
                              className={`revision-diff-line is-${line.type}`}
                            >
                              <span className="revision-diff-num" aria-hidden="true">
                                {line.oldLine ?? ''}
                              </span>
                              <span className="revision-diff-num" aria-hidden="true">
                                {line.newLine ?? ''}
                              </span>
                              <span className="revision-diff-prefix" aria-hidden="true">
                                {prefix}
                              </span>
                              <span className="revision-diff-text">
                                <span className="sr-only">{srLabel}</span>
                                {line.text || ' '}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="revision-diff-empty">
                  Nenhuma alteração no corpo do documento em relação ao ciclo arquivado v{latestArchivedCycle.revision}.
                </p>
              )}
            </section>
          ) : (
            <div className="document-body">{d.body}</div>
          )}
          <div className="paper-footer">
            Identidade de conteúdo BLAKE3 · <span className="mono">{d.digest}</span>
          </div>
        </article>

        <aside className="detail-sidebar">
          <section className="panel">
            <h2>
              <FingerprintIcon />
              Evidência da versão
            </h2>
            <Badge verdict={d.signatures.length ? 'PASS' : 'INCONCLUSIVE'}>
              {d.signatures.length ? 'Assinaturas aceitas pelo servidor' : 'Sem assinatura'}
            </Badge>
            <dl>
              <div>
                <dt>Algoritmo</dt>
                <dd>Ed25519 / BLAKE3</dd>
              </div>
              <div>
                <dt>Assinaturas</dt>
                <dd>{d.signatures.filter(sig => sig.action !== 'request_changes').length} de 3 etapas</dd>
              </div>
              <div>
                <dt>Ciclos anteriores</dt>
                <dd>{history.length}</dd>
              </div>
              <div>
                <dt>Rekor</dt>
                <dd>{d.receipt ? 'SET verificado' : 'Sem recibo'}</dd>
              </div>
            </dl>
            <ol className="timeline">
              {['submit', 'review', 'approve'].map((step, index) => {
                const sig = d.signatures.find(s => s.action === step);
                return (
                  <li key={step} className={sig ? 'complete' : ''}>
                    <span>{index + 1}</span>
                    <div>
                      <strong>{['Autoria', 'Revisão independente', 'Aprovação'][index]}</strong>
                      <small>
                        {sig ? `${sig.actorId} · ${new Date(sig.at).toLocaleString('pt-BR')}` : 'Aguardando assinatura'}
                      </small>
                    </div>
                  </li>
                );
              })}
              {activeRejection ? (
                <li className="returned">
                  <span>!</span>
                  <div>
                    <strong>Ajustes solicitados</strong>
                    <small>
                      {activeRejection.actorId} · {new Date(activeRejection.at).toLocaleString('pt-BR')}
                    </small>
                  </div>
                </li>
              ) : null}
            </ol>

            {history.length > 0 ? (
              <details className="archived-cycles">
                <summary>
                  Ciclos arquivados ({history.length})
                </summary>
                <ul className="archived-cycle-list">
                  {archivedCyclesDescending.map(cycle => (
                    <li key={cycle.revision}>
                      <strong>
                        <span>Revisão v{cycle.revision}</span>
                        <span
                          className="archived-cycle-digest"
                          style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
                        >
                          <span className="mono" title={cycle.digest}>
                            {cycle.digest.slice(0, 10)}…
                          </span>
                          <CopyButton
                            value={cycle.digest}
                            className="arkhe-control-btn arkhe-control-btn--icon"
                            ariaLabel={`Copiar digest da revisão v${cycle.revision}`}
                            title={`Copiar digest completo da revisão v${cycle.revision}`}
                            copiedAnnouncement={`Digest da revisão v${cycle.revision} copiado para a área de transferência.`}
                            failedAnnouncement={`Não foi possível copiar o digest da revisão v${cycle.revision}.`}
                          />
                        </span>
                      </strong>
                      {cycle.rejection ? (
                        <p>
                          <strong>{cycle.rejection.actorId}:</strong> {cycle.rejection.reason}
                        </p>
                      ) : null}
                      <small>
                        {cycle.signatures.length} assinaturas · Arquivado em{' '}
                        {new Date(cycle.archivedAt).toLocaleString('pt-BR')}
                      </small>
                    </li>
                  ))}
                </ul>
              </details>
            ) : null}
          </section>

          {native.isError || (native.data?.configured && (nativeRecord || d.state === 'draft')) ? (
            <section className="panel">
              <h2>Registro da versão no kernel</h2>
              <QueryPanelState
                isPending={native.isPending}
                isError={native.isError}
                error={native.error}
                errorMessage="Não foi possível consultar o registro nativo desta versão no kernel."
                onRetry={() => void native.refetch()}
                retryDisabled={native.isFetching}
              >
                <p>
                  {nativeRecord?.receipt
                    ? 'Esta versão possui um recibo nativo conferido.'
                    : nativeRecord
                      ? 'Pedido preservado. Consulte novamente para confirmar o registro.'
                      : 'Registre uma cópia identificável deste rascunho na trilha nativa.'}
                </p>
                {nativeRecord?.receipt ? (
                  <Digest value={nativeRecord.receipt.record_hash} />
                ) : u?.role === 'owner' || (u?.role === 'author' && u.id === d.authorId) ? (
                  <button
                    className="button full"
                    disabled={busy}
                    onClick={() =>
                      void operation(async () => {
                        await api(`documents/${id}/native-draft`, {});
                        setSuccess('Versão registrada; recibo e bytes canônicos conferidos no runtime.');
                      })
                    }
                  >
                    {busy ? 'Conferindo…' : nativeRecord ? 'Reconciliar registro' : 'Registrar rascunho no kernel'}
                  </button>
                ) : null}
                <p>
                  O registro identifica o rascunho. Aprovação e publicação continuam exigindo suas próprias assinaturas e
                  verificações.
                </p>
              </QueryPanelState>
            </section>
          ) : null}

          {canRequestChanges && forwardAction ? (
            <section className="panel signing" aria-busy={busy}>
              <LockKeyhole size={24} className="text-primary" />
              <h2>Decisão da revisão</h2>
              <div className="decision-tabs" role="tablist" aria-label="Modo de decisão da revisão">
                <button
                  ref={el => {
                    tabRefs.current[0] = el;
                  }}
                  id="tab-approve"
                  type="button"
                  role="tab"
                  aria-selected={decisionTab === 'approve'}
                  aria-controls="panel-approve"
                  tabIndex={decisionTab === 'approve' ? 0 : -1}
                  onClick={() => setDecisionTab('approve')}
                  onKeyDown={e => handleTabKeyDown(e, 0)}
                >
                  Aprovar etapa
                </button>
                <button
                  ref={el => {
                    tabRefs.current[1] = el;
                  }}
                  id="tab-request-changes"
                  type="button"
                  role="tab"
                  className="danger-tab"
                  aria-selected={decisionTab === 'request_changes'}
                  aria-controls="panel-request-changes"
                  tabIndex={decisionTab === 'request_changes' ? 0 : -1}
                  onClick={() => setDecisionTab('request_changes')}
                  onKeyDown={e => handleTabKeyDown(e, 1)}
                >
                  Solicitar ajustes
                </button>
              </div>

              {decisionTab === 'approve' ? (
                <form
                  id="panel-approve"
                  role="tabpanel"
                  aria-labelledby="tab-approve"
                  onSubmit={event => {
                    event.preventDefault();
                    void submitSignedTransition(event.currentTarget, {
                      action: forwardAction,
                      onSuccess: () =>
                        setSuccess('Assinatura validada. A transição foi registrada na trilha local.'),
                    });
                  }}
                >
                  <p>A chave privada é lida no navegador e não é enviada ao servidor.</p>
                  <label>
                    Chave Ed25519 da sua conta (.pem)
                    <input name="privateKey" type="file" accept=".pem" required disabled={busy} />
                  </label>
                  <label className="checkbox">
                    <input type="checkbox" required disabled={busy} />
                    Conferi esta versão e autorizo esta transição.
                  </label>
                  <button className="button full" disabled={busy}>
                    <FileSignature size={17} />
                    {busy ? 'Validando…' : forwardLabel}
                  </button>
                </form>
              ) : (
                <form
                  id="panel-request-changes"
                  role="tabpanel"
                  aria-labelledby="tab-request-changes"
                  onSubmit={event => {
                    event.preventDefault();
                    void submitSignedTransition(event.currentTarget, {
                      action: 'request_changes',
                      reason: reason.trim(),
                      onSuccess: () => {
                        setReason('');
                        setDecisionTab('approve');
                        setSuccess('Devolução assinada. O documento retornou para ajustes do autor.');
                      },
                    });
                  }}
                >
                  <label>
                    Justificativa obrigatória
                    <textarea
                      name="reason"
                      rows={4}
                      minLength={10}
                      maxLength={2000}
                      required
                      disabled={busy}
                      value={reason}
                      onChange={e => setReason(e.target.value)}
                      placeholder="Descreva objetivamente os ajustes necessários (10 a 2000 caracteres)."
                    />
                    <span className="field-help">
                      <span>Vinculada por digest BLAKE3 na assinatura</span>
                      <span>{trimmedReasonLen}/2000</span>
                    </span>
                  </label>
                  <label>
                    Chave Ed25519 da sua conta (.pem)
                    <input name="privateKey" type="file" accept=".pem" required disabled={busy} />
                  </label>
                  <label className="checkbox">
                    <input type="checkbox" required disabled={busy} />
                    Conferi esta versão e autorizo esta devolução.
                  </label>
                  <button className="button danger full" disabled={busy || trimmedReasonLen < 10}>
                    <FileSignature size={17} />
                    {busy ? 'Validando…' : 'Assinar e solicitar ajustes'}
                  </button>
                </form>
              )}
            </section>
          ) : forwardAction ? (
            <form
              className="panel signing"
              aria-busy={busy}
              onSubmit={event => {
                event.preventDefault();
                void submitSignedTransition(event.currentTarget, {
                  action: forwardAction,
                  onSuccess: () =>
                    setSuccess('Assinatura validada. A transição foi registrada na trilha local.'),
                });
              }}
            >
              <LockKeyhole size={27} className="text-primary" />
              <h2>Firmar assinatura</h2>
              <p>A chave privada é lida no navegador e não é enviada ao servidor.</p>
              <label>
                Chave Ed25519 da sua conta (.pem)
                <input name="privateKey" type="file" accept=".pem" required disabled={busy} />
              </label>
              <label className="checkbox">
                <input type="checkbox" required disabled={busy} />
                Conferi esta versão e autorizo esta transição.
              </label>
              <button className="button full" disabled={busy}>
                <FileSignature size={17} />
                {busy ? 'Validando…' : forwardLabel}
              </button>
            </form>
          ) : null}

          {d.state === 'approved' && u?.role === 'owner' ? (
            <section className="panel">
              <h2>Publicação verificável</h2>
              <p>A aprovação será enviada ao log configurado. A publicação exige SET e prova de inclusão válidos.</p>
              <button
                className="button full"
                disabled={busy}
                onClick={() =>
                  void operation(async () => {
                    await api(`documents/${id}/publish`, {});
                    setSuccess('Recibo validado. Documento publicado.');
                  })
                }
              >
                {busy ? 'Ancorando…' : 'Ancorar e publicar'}
                <ArrowRight size={16} />
              </button>
            </section>
          ) : null}

          {d.state === 'anchoring' && u?.role === 'owner' ? (
            <JsonReceiptFileInput
              title="Reconciliar ancoragem"
              description="A tentativa anterior pode ter sido recebida. Importe o recibo completo; uma nova escrita não será repetida automaticamente."
              label="Recibo Rekor JSON"
              submitLabel="Validar recibo"
              busyLabel="Validando recibo..."
              busy={busy}
              onSubmitReceipt={receiptPayload =>
                operation(async () => {
                  await api(`documents/${id}/reconcile`, receiptPayload);
                  setSuccess('Recibo reconciliado. Documento publicado.');
                })
              }
            />
          ) : null}

          {entry ? (
            <section className="panel">
              <h2>
                <ShieldCheck size={22} />
                Recibo Rekor
              </h2>
              <Badge verdict="PASS">Entrada atestada</Badge>
              <dl>
                <div>
                  <dt>Índice</dt>
                  <dd>{entry[1].logIndex}</dd>
                </div>
                <div>
                  <dt>Integrado em</dt>
                  <dd>{new Date(entry[1].integratedTime * 1000).toLocaleString('pt-BR')}</dd>
                </div>
              </dl>
              <Digest value={entry[0]} />
              <Notice>
                SET validado na publicação. A prova de inclusão foi conferida; não há checkpoint testemunhado nem
                atestação de tenant.
              </Notice>
            </section>
          ) : null}
        </aside>
      </div>

      {history.length > 0 ? <RevisionComparator document={d} /> : null}

      {canEdit ? (
        <InlineDraftEditor
          key={`${d.id}-${d.revision}-${d.state}`}
          doc={d}
          busy={busy}
          onSave={async payload => {
            await operation(async () => {
              await api(`documents/${id}`, payload, 'PUT');
              clearLocalDraft({ kind: 'document', documentId: id, revision: d.revision });
              setSuccess(
                d.state === 'changes_requested'
                  ? 'Nova revisão salva. O ciclo anterior foi arquivado e o documento voltou a rascunho.'
                  : 'Nova revisão salva.',
              );
            });
          }}
        />
      ) : null}
    </>
  );
}

function InlineDraftEditor({
  doc,
  busy,
  onSave,
}: {
  doc: Document;
  busy: boolean;
  onSave: (payload: { title: string; department: string; body: string; revision: number }) => Promise<void>;
}) {
  const scope = useMemo<DraftStorageScope>(
    () => ({ kind: 'document', documentId: doc.id, revision: doc.revision }),
    [doc.id, doc.revision],
  );
  const serverBaseline = useMemo(
    () => ({ title: doc.title, department: doc.department, body: doc.body }),
    [doc.title, doc.department, doc.body],
  );

  const [title, setTitle] = useState(doc.title);
  const [department, setDepartment] = useState(doc.department);
  const [body, setBody] = useState(doc.body);
  const [open, setOpen] = useState(doc.state === 'changes_requested');
  const [hydrated, setHydrated] = useState(false);
  const [recoveredDraft, setRecoveredDraft] = useState<LocalDocumentDraft | null>(null);
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);
  const formRef = useRef<HTMLFormElement | null>(null);
  const titleInputRef = useRef<HTMLInputElement | null>(null);

  const dirty = isDraftDirty({ title, department, body }, serverBaseline);
  const departmentOptions = useMemo(() => getDepartmentOptions(department), [department]);

  useEffect(() => {
    clearStaleDocumentDrafts(doc.id, doc.revision);
    const saved = readLocalDraft(scope);
    if (saved && isDraftDirty(saved, serverBaseline)) {
      setTitle(saved.title);
      setDepartment(saved.department);
      setBody(saved.body);
      setRecoveredDraft(saved);
      setLastSavedAt(saved.updatedAt);
      setOpen(true);
    }
    setHydrated(true);
  }, [doc.id, doc.revision, scope, serverBaseline]);

  useEffect(() => {
    if (!hydrated) return;
    const timer = window.setTimeout(() => {
      if (isDraftDirty({ title, department, body }, serverBaseline)) {
        const written = writeLocalDraft(scope, { title, department, body });
        if (written) setLastSavedAt(written.updatedAt);
      } else {
        clearLocalDraft(scope);
        setLastSavedAt(null);
      }
    }, DRAFT_AUTOSAVE_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [hydrated, title, department, body, scope, serverBaseline]);

  useEffect(() => {
    if (!dirty) return;
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [dirty]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (!isSaveDraftShortcut(event)) return;
      event.preventDefault();
      if (event.repeat || busy) return;
      formRef.current?.requestSubmit();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, busy]);

  function handleRestoreDraft() {
    const latest = readLocalDraft(scope) ?? recoveredDraft;
    if (!latest) return;
    setTitle(latest.title);
    setDepartment(latest.department);
    setBody(latest.body);
    setLastSavedAt(latest.updatedAt);
  }

  function handleDiscardDraft() {
    clearLocalDraft(scope);
    setTitle(doc.title);
    setDepartment(doc.department);
    setBody(doc.body);
    setRecoveredDraft(null);
    setLastSavedAt(null);
    titleInputRef.current?.focus();
  }

  const savedTimeLabel = lastSavedAt ? formatDraftSavedTime(lastSavedAt) : '';
  const recoveredTimeLabel = recoveredDraft ? formatDraftSavedTime(recoveredDraft.updatedAt) : '';

  return (
    <details
      className="panel edit-section"
      open={open}
      onToggle={event => setOpen(event.currentTarget.open)}
    >
      <summary>
        {doc.state === 'changes_requested' ? 'Corrigir documento e salvar nova revisão' : 'Editar rascunho'}
      </summary>
      {recoveredDraft ? (
        <Notice>
          <div className="draft-notice-row">
            <span>
              Rascunho local da revisão {doc.revision} recuperado
              {recoveredTimeLabel ? ` (salvo às ${recoveredTimeLabel})` : ''}.
            </span>
            <span className="draft-recovery-actions">
              <button
                type="button"
                className="draft-link-action restore"
                onClick={handleRestoreDraft}
                disabled={busy}
              >
                Restaurar rascunho
              </button>
              <button
                type="button"
                className="draft-link-action"
                onClick={handleDiscardDraft}
                disabled={busy}
              >
                Descartar rascunho
              </button>
            </span>
          </div>
        </Notice>
      ) : null}
      <form
        ref={formRef}
        onSubmit={event => {
          event.preventDefault();
          if (busy) return;
          void onSave({ title, department, body, revision: doc.revision });
        }}
      >
        <label>
          Título
          <input
            ref={titleInputRef}
            name="title"
            value={title}
            onChange={event => setTitle(event.target.value)}
            maxLength={180}
            required
            disabled={busy}
          />
        </label>
        <label>
          Departamento
          <select
            name="department"
            value={department}
            onChange={event => setDepartment(event.target.value)}
            required
            disabled={busy}
          >
            {departmentOptions.map(dept => (
              <option key={dept} value={dept}>
                {dept}
              </option>
            ))}
          </select>
        </label>
        <label>
          Conteúdo
          <textarea
            name="body"
            value={body}
            onChange={event => setBody(event.target.value)}
            rows={12}
            maxLength={50000}
            required
            disabled={busy}
          />
          <span className="field-help">
            <span role="status" aria-live="polite">
              {savedTimeLabel
                ? `Texto simples · Rascunho salvo localmente às ${savedTimeLabel}`
                : 'Texto simples · alterações locais salvas automaticamente'}
            </span>
            <span>{body.length.toLocaleString('pt-BR')} / 50.000</span>
          </span>
        </label>
        <div className="draft-save-actions">
          <button className="button" disabled={busy} aria-keyshortcuts="Control+S Meta+S">
            <Save size={17} />
            {doc.state === 'changes_requested' ? 'Salvar revisão e retornar ao rascunho' : 'Salvar revisão'}
          </button>
          <span className="draft-shortcut-hint" aria-hidden="true">
            <kbd>Ctrl+S</kbd> / <kbd>Cmd+S</kbd>
          </span>
        </div>
      </form>
    </details>
  );
}

function FingerprintIcon() {
  return <ShieldCheck size={22} />;
}
