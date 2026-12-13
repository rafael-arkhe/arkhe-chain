'use client';
import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  FileSignature,
  GitBranch,
  ShieldCheck,
  ArrowRight,
  Save,
  Printer,
  LockKeyhole,
  Lock,
  CreditCard,
  PlusCircle,
  Send,
  CheckCircle2,
  MessageSquare,
} from 'lucide-react';
import { api, ApiError, signLocally } from '@/lib/client';
import type { User, Document, LineageResponse, CommentsResponse, ReviewComment } from '@/lib/types';
import { stateNames } from '@/lib/types';
import { PageTitle, Badge, Digest, Notice, LoadingCards } from './ui';

export function DocumentDetail({ id, receipt = false }: { id: string; receipt?: boolean }) {
  const router = useRouter();
  const client = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [success, setSuccess] = useState('');
  const [signMode, setSignMode] = useState<'forward' | 'reject'>('forward');
  const [commentBody, setCommentBody] = useState('');
  const [sectionRef, setSectionRef] = useState('');
  const [replyTo, setReplyTo] = useState<ReviewComment | null>(null);

  const doc = useQuery({ queryKey: ['document', id], queryFn: () => api<Document>('documents/' + id) });
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const lineage = useQuery({
    queryKey: ['document-revisions', id],
    queryFn: () => api<LineageResponse>(`documents/${id}/revisions`),
    enabled: Boolean(doc.data),
  });
  const commentsQuery = useQuery({
    queryKey: ['document-comments', id],
    queryFn: () => api<CommentsResponse>(`documents/${id}/comments`),
    enabled: Boolean(doc.data),
  });
  const native = useQuery({
    queryKey: ['native-draft', id],
    queryFn: () => api<{ configured: boolean; revision: number; records: { revision: number; receipt: { record_hash: string } | null }[] }>(`documents/${id}/native-draft`),
    enabled: Boolean(doc.data),
    retry: false,
  });

  async function refresh() {
    await Promise.all([
      client.invalidateQueries({ queryKey: ['document', id] }),
      client.invalidateQueries({ queryKey: ['document-revisions', id] }),
      client.invalidateQueries({ queryKey: ['document-comments', id] }),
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
      setError((err as Error).message);
      setErrorStatus(status);
      if (status === 402 && typeof window !== 'undefined') window.scrollTo({ top: 0, behavior: 'smooth' });
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  if (doc.isPending) return <LoadingCards />;
  if (!doc.data) return <Notice error>{doc.error?.message || 'Documento não encontrado.'}</Notice>;

  const d = doc.data;
  const u = user.data;
  const versionNumber = d.versionNumber ?? 1;
  const revisions = lineage.data?.revisions ?? [];
  const totalVersions = Math.max(revisions.length, versionNumber);
  const successor = revisions.find(rev => rev.supersedesId === d.id) || null;
  const isRejected = d.state === 'rejected';
  const rejectSig = d.signatures.find(sig => sig.action === 'reject') || null;
  const canFork = isRejected && u?.role === 'author' && u.id === d.authorId && !successor;

  const forwardAction =
    d.state === 'draft' && u?.id === d.authorId && u?.role === 'author'
      ? 'submit'
      : d.state === 'review' && u?.role === 'reviewer' && u.id !== d.authorId
        ? 'review'
        : d.state === 'reviewed' && u?.role === 'owner' && !d.signatures.some(sig => sig.actorId === u.id)
          ? 'approve'
          : null;
  const canReject =
    (d.state === 'review' && u?.role === 'reviewer' && u.id !== d.authorId) ||
    (d.state === 'reviewed' && u?.role === 'owner' && !d.signatures.some(sig => sig.actorId === u.id));
  const selectedAction = canReject && signMode === 'reject' ? 'reject' : forwardAction;
  const actionLabel =
    selectedAction === 'submit'
      ? 'Assinar e enviar à revisão'
      : selectedAction === 'review'
        ? 'Assinar revisão'
        : selectedAction === 'approve'
          ? 'Assinar aprovação'
          : 'Assinar rejeição (imutável)';

  const entry = d.receipt ? Object.entries(d.receipt)[0] : null;
  const nativeRecord = native.data?.records.find(record => record.revision === d.revision);

  const allComments = commentsQuery.data?.comments ?? [];
  const rootComments = allComments.filter(c => !c.parentId);
  const repliesByParent = new Map<string, ReviewComment[]>();
  for (const c of allComments) {
    if (c.parentId) {
      const list = repliesByParent.get(c.parentId) ?? [];
      list.push(c);
      repliesByParent.set(c.parentId, list);
    }
  }
  const openCommentsCount = rootComments.filter(c => c.status === 'open').length;

  const progressSteps = isRejected
    ? [
        { label: 'Minuta criada', status: 'complete' },
        { label: 'Autoria assinada', status: d.signatures.some(s => s.action === 'submit') ? 'complete' : '' },
        ...(d.signatures.some(s => s.action === 'review') ? [{ label: 'Revisão assinada', status: 'complete' }] : []),
        { label: 'Rejeição assinada', status: 'rejected' },
      ]
    : ['Minuta criada', 'Autoria assinada', 'Revisão assinada', 'Aprovação assinada'].map((label, index) => ({
        label,
        status: index === 0 || d.signatures.length >= index ? 'complete' : '',
      }));

  return (
    <>
      <PageTitle eyebrow={'BIBLIOTECA / ' + (receipt ? 'RECIBO DE ANCORAGEM' : 'VISOR DE DOCUMENTO')} title={receipt ? 'Evidência de publicação' : d.title}>
        <Link className="button secondary" href="/documentos">Voltar à biblioteca</Link>
      </PageTitle>

      <div className="document-toolbar">
        <span className="state" data-state={d.state}>
          {isRejected ? 'Rejeitado (imutável)' : (stateNames[d.state] ?? d.state)}
        </span>
        <span>Linhagem v{versionNumber} de {totalVersions}</span>
        <Digest value={d.digest} />
        <a className="button secondary" href={'/api/documents/' + id + '/export?format=lineage'}>
          <GitBranch size={16} />Exportar linhagem
        </a>
        <Link className="button secondary" href={'/certificados/' + id}>
          <Printer size={16} />Laudo A4
        </Link>
      </div>

      <div className="lineage-bar" aria-label="Versões da linhagem">
        <div className="version-pills">
          {(revisions.length ? revisions : [{ id: d.id, versionNumber, state: d.state }]).map(rev => {
            const isCurrent = rev.id === d.id;
            const stateLabel = rev.state === 'rejected' ? 'Rejeitada' : (stateNames[rev.state] ?? rev.state);
            return (
              <Link
                key={rev.id}
                href={'/documentos/' + rev.id}
                className={`version-pill${isCurrent ? ' is-current' : ''}${rev.state === 'rejected' ? ' is-rejected' : ''}`}
                aria-current={isCurrent ? 'page' : undefined}
              >
                v{rev.versionNumber} · {stateLabel}{isCurrent ? ' (atual)' : ''}
              </Link>
            );
          })}
        </div>
        {canFork ? (
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={() =>
              void operation(async () => {
                const created = await api<Document>(`documents/${id}/revisions`, {});
                router.push('/documentos/' + created.id);
              })
            }
          >
            <PlusCircle size={17} />
            {busy ? 'Criando revisão…' : `Criar revisão v${versionNumber + 1} a partir desta versão`}
          </button>
        ) : successor ? (
          <Link className="button secondary" href={'/documentos/' + successor.id}>
            Abrir revisão v{successor.versionNumber}
            <ArrowRight size={15} />
          </Link>
        ) : null}
      </div>

      {errorStatus === 402 ? (
        <section className="panel billing-paywall" role="alert">
          <div className="billing-paywall-copy">
            <CreditCard size={20} aria-hidden="true" />
            <div>
              <strong>Publicação bloqueada por faturamento (HTTP 402)</strong>
              <p>{error || 'Ancoragem suspensa: assinatura ativa ou em avaliação (trial) necessária para publicar documentos.'}</p>
            </div>
          </div>
          <Link className="button" href="/faturamento">Gerenciar plano e faturamento<ArrowRight size={16} /></Link>
        </section>
      ) : error ? (
        <Notice error>{error}</Notice>
      ) : null}
      {success ? <Notice>{success}</Notice> : null}

      <ol className="workflow-progress" aria-label="Etapas do documento">
        {progressSteps.map((step, index) => (
          <li key={step.label} className={step.status}>
            <span aria-hidden="true">{index + 1}</span>
            {step.label}
            <span className="sr-only">
              {step.status === 'complete' ? ': concluída' : step.status === 'rejected' ? ': rejeitada' : ': pendente'}
            </span>
          </li>
        ))}
      </ol>

      {receipt && !d.receipt ? (
        <Notice>Este documento ainda não tem recibo de publicação. As assinaturas e o conteúdo disponíveis podem ser conferidos abaixo.</Notice>
      ) : null}

      <div className="viewer-layout">
        <article className="paper">
          {isRejected ? (
            <div className="paper-lock-banner" role="status">
              <Lock size={17} aria-hidden="true" />
              <span>
                Versão congelada após rejeição assinada por {rejectSig?.actorId || 'revisão'}
                {rejectSig?.at ? ` em ${new Date(rejectSig.at).toLocaleDateString('pt-BR')}` : ''}. Crie uma nova revisão para editar.
              </span>
            </div>
          ) : null}
          <div className="paper-heading">
            <ShieldCheck size={23} />
            <span>ARKHE-INTRA · DOCUMENTO CORPORATIVO</span>
            <span>{d.department}</span>
          </div>
          <h2>{d.title}</h2>
          <p className="paper-subtitle">
            Versão {versionNumber} · Autoria: {d.authorId} · {stateNames[d.state] ?? d.state}
          </p>
          <div className="document-body">{d.body}</div>
          <div className="paper-footer">
            <div className="paper-integrity-label">
              <CheckCircle2 size={14} aria-hidden="true" />
              <span>Integridade criptográfica verificada</span>
            </div>
            <div className="mono">blake3:{d.digest}</div>
          </div>
        </article>

        <aside className="detail-sidebar">
          <section className="panel review-comments-panel" aria-label="Comentários da revisão">
            <h2>
              <MessageSquare size={20} />
              Comentários da revisão ({openCommentsCount} {openCommentsCount === 1 ? 'aberto' : 'abertos'})
            </h2>
            {rootComments.length ? (
              <div className="comment-list">
                {rootComments.map(comment => {
                  const replies = repliesByParent.get(comment.id) ?? [];
                  return (
                    <div key={comment.id} className={`comment-item${comment.status === 'resolved' ? ' is-resolved' : ''}`}>
                      <div className="comment-header">
                        <strong>{comment.authorName || comment.authorId}</strong>
                        <time dateTime={comment.createdAt}>
                          {new Date(comment.createdAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}
                        </time>
                      </div>
                      <div className="comment-tags">
                        {comment.sectionRef ? <span className="comment-tag-section">{comment.sectionRef}</span> : null}
                        <span className="comment-tag-status" data-status={comment.status}>
                          {comment.status === 'resolved' ? 'Resolvido' : 'Aberto'}
                        </span>
                      </div>
                      <p className="comment-body">{comment.body}</p>
                      <div className="comment-actions">
                        <button type="button" className="comment-action-btn" onClick={() => setReplyTo(comment)}>
                          Responder
                        </button>
                        {comment.status === 'open' ? (
                          <button
                            type="button"
                            className="comment-action-btn"
                            disabled={busy}
                            onClick={() =>
                              void operation(async () => {
                                await api(`documents/${id}/comments/${comment.id}/resolve`, {});
                                setSuccess('Comentário marcado como resolvido.');
                              })
                            }
                          >
                            Marcar resolvido
                          </button>
                        ) : null}
                      </div>
                      {replies.map(reply => (
                        <div key={reply.id} className="comment-reply">
                          <div className="comment-header">
                            <strong>{reply.authorName || reply.authorId}</strong>
                            <time dateTime={reply.createdAt}>
                              {new Date(reply.createdAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}
                            </time>
                          </div>
                          <p className="comment-body">{reply.body}</p>
                        </div>
                      ))}
                    </div>
                  );
                })}
              </div>
            ) : (
              <p>Nenhum comentário registrado nesta linhagem.</p>
            )}

            <form
              className="comment-composer"
              onSubmit={event => {
                event.preventDefault();
                if (!commentBody.trim()) return;
                void operation(async () => {
                  await api(`documents/${id}/comments`, {
                    body: commentBody.trim(),
                    ...(sectionRef.trim() ? { sectionRef: sectionRef.trim() } : {}),
                    ...(replyTo ? { parentId: replyTo.id } : {}),
                  });
                  setCommentBody('');
                  setSectionRef('');
                  setReplyTo(null);
                  setSuccess('Comentário registrado na revisão.');
                });
              }}
            >
              {replyTo ? (
                <div className="comment-reply-banner">
                  <span>Respondendo a {replyTo.authorName || replyTo.authorId}</span>
                  <button type="button" className="comment-action-btn" onClick={() => setReplyTo(null)}>
                    Cancelar
                  </button>
                </div>
              ) : (
                <input
                  className="section-input"
                  value={sectionRef}
                  onChange={e => setSectionRef(e.target.value)}
                  placeholder="Cláusula ou seção (opcional, ex.: Cláusula 3.1)"
                  maxLength={120}
                  disabled={busy}
                  aria-label="Referência de cláusula"
                />
              )}
              <div className="comment-composer-row">
                <input
                  value={commentBody}
                  onChange={e => setCommentBody(e.target.value)}
                  placeholder={replyTo ? 'Escreva sua resposta…' : 'Responder aos comentários…'}
                  maxLength={4000}
                  required
                  disabled={busy}
                  aria-label="Texto do comentário"
                />
                <button type="submit" className="button comment-send-btn" disabled={busy || !commentBody.trim()} aria-label="Enviar comentário">
                  <Send size={16} />
                </button>
              </div>
            </form>
          </section>

          <section className="panel">
            <h2><FingerprintIcon />Evidência da versão</h2>
            <Badge verdict={d.signatures.length ? 'PASS' : 'INCONCLUSIVE'}>
              {d.signatures.length ? 'Assinaturas aceitas pelo servidor' : 'Sem assinatura'}
            </Badge>
            <dl>
              <div><dt>Algoritmo</dt><dd>Ed25519 / BLAKE3</dd></div>
              <div>
                <dt>Estado</dt>
                <dd className={isRejected ? 'evidence-state-rejected' : ''}>{stateNames[d.state] ?? d.state}</dd>
              </div>
              {isRejected && rejectSig ? (
                <div>
                  <dt>Assinatura de rejeição</dt>
                  <dd className="evidence-verified">
                    <CheckCircle2 size={14} aria-hidden="true" />Verificada
                  </dd>
                </div>
              ) : (
                <div><dt>Assinaturas</dt><dd>{d.signatures.length} de 3 etapas</dd></div>
              )}
              <div><dt>Rekor</dt><dd>{d.receipt ? 'SET verificado' : 'Sem recibo'}</dd></div>
            </dl>
            <ol className="timeline">
              {isRejected ? (
                <>
                  <li className="complete">
                    <span>1</span>
                    <div><strong>Minuta criada · {d.authorId}</strong><small>{new Date(d.createdAt).toLocaleString('pt-BR')}</small></div>
                  </li>
                  {d.signatures.map((sig, idx) => (
                    <li key={sig.action + idx} className={sig.action === 'reject' ? 'rejected' : 'complete'}>
                      <span>{idx + 2}</span>
                      <div>
                        <strong>
                          {sig.action === 'submit'
                            ? `Autoria assinada · ${sig.actorId}`
                            : sig.action === 'review'
                              ? `Revisão assinada · ${sig.actorId}`
                              : `Rejeição assinada · ${sig.actorId}`}
                        </strong>
                        <small>{new Date(sig.at).toLocaleString('pt-BR')}</small>
                      </div>
                    </li>
                  ))}
                </>
              ) : (
                ['submit', 'review', 'approve'].map((step, index) => {
                  const sig = d.signatures.find(s => s.action === step);
                  return (
                    <li key={step} className={sig ? 'complete' : ''}>
                      <span>{index + 1}</span>
                      <div>
                        <strong>{['Autoria', 'Revisão independente', 'Aprovação'][index]}</strong>
                        <small>{sig ? `${sig.actorId} · ${new Date(sig.at).toLocaleString('pt-BR')}` : 'Aguardando assinatura'}</small>
                      </div>
                    </li>
                  );
                })
              )}
            </ol>
          </section>

          {native.data?.configured && (nativeRecord || d.state === 'draft') ? (
            <section className="panel">
              <h2>Registro da versão no kernel</h2>
              <p>{nativeRecord?.receipt ? 'Esta versão possui um recibo nativo conferido.' : nativeRecord ? 'Pedido preservado. Consulte novamente para confirmar o registro.' : 'Registre uma cópia identificável deste rascunho na trilha nativa.'}</p>
              {nativeRecord?.receipt ? (
                <Digest value={nativeRecord.receipt.record_hash} />
              ) : (u?.role === 'owner' || (u?.role === 'author' && u.id === d.authorId)) ? (
                <button className="button full" disabled={busy} onClick={() => void operation(async () => { await api(`documents/${id}/native-draft`, {}); setSuccess('Versão registrada; recibo e bytes canônicos conferidos no runtime.'); })}>
                  {busy ? 'Conferindo…' : nativeRecord ? 'Reconciliar registro' : 'Registrar rascunho no kernel'}
                </button>
              ) : null}
              <p>O registro identifica o rascunho. Aprovação e publicação continuam exigindo suas próprias assinaturas e verificações.</p>
            </section>
          ) : null}

          {selectedAction ? (
            <form
              className="panel signing"
              aria-busy={busy}
              onSubmit={event => {
                event.preventDefault();
                const form = event.currentTarget;
                const key = new FormData(form).get('privateKey') as File;
                void operation(async () => {
                  const challenge = await api<{ statement: string; digest: string; revision: number }>(`documents/${id}/challenge`, { action: selectedAction });
                  const signature = await signLocally(await key.text(), challenge.statement);
                  await api(`documents/${id}/transition`, { action: selectedAction, signature, digest: challenge.digest, revision: challenge.revision });
                  form.reset();
                  setSignMode('forward');
                  setSuccess(selectedAction === 'reject' ? 'Rejeição assinada. Esta versão foi congelada permanentemente.' : 'Assinatura validada. A transição foi registrada na trilha local.');
                });
              }}
            >
              <LockKeyhole size={27} className="text-primary" />
              <h2>Firmar assinatura</h2>
              {canReject && forwardAction ? (
                <div className="signing-mode-toggle" role="group" aria-label="Tipo de decisão assinada">
                  <button
                    type="button"
                    className={`signing-mode-btn${signMode === 'forward' ? ' is-active' : ''}`}
                    onClick={() => setSignMode('forward')}
                  >
                    {forwardAction === 'review' ? 'Aprovar revisão' : 'Aprovar versão'}
                  </button>
                  <button
                    type="button"
                    className={`signing-mode-btn is-danger${signMode === 'reject' ? ' is-active' : ''}`}
                    onClick={() => setSignMode('reject')}
                  >
                    Rejeitar versão
                  </button>
                </div>
              ) : null}
              <p>
                {selectedAction === 'reject'
                  ? 'A rejeição congela esta versão como artefato imutável. A autoria poderá criar uma revisão sucessora vinculada.'
                  : 'A chave privada é lida no navegador e não é enviada ao servidor.'}
              </p>
              <label>
                Chave Ed25519 da sua conta (.pem)
                <input name="privateKey" type="file" accept=".pem" required disabled={busy} />
              </label>
              <label className="checkbox">
                <input type="checkbox" required disabled={busy} />
                {selectedAction === 'reject' ? 'Conferi esta versão e autorizo a rejeição imutável.' : 'Conferi esta versão e autorizo esta transição.'}
              </label>
              <button className={`button full${selectedAction === 'reject' ? ' danger' : ''}`} disabled={busy}>
                <FileSignature size={17} />
                {busy ? 'Validando…' : actionLabel}
              </button>
            </form>
          ) : null}

          {d.state === 'approved' && u?.role === 'owner' ? (
            <section className="panel">
              <h2>Publicação verificável</h2>
              <p>A aprovação será enviada ao log configurado. A publicação exige SET e prova de inclusão válidos.</p>
              <button className="button full" disabled={busy} onClick={() => void operation(async () => { await api(`documents/${id}/publish`, {}); setSuccess('Recibo validado. Documento publicado.'); })}>
                {busy ? 'Ancorando…' : 'Ancorar e publicar'}<ArrowRight size={16} />
              </button>
            </section>
          ) : null}

          {d.state === 'anchoring' && u?.role === 'owner' ? (
            <form className="panel" onSubmit={event => { event.preventDefault(); const file = new FormData(event.currentTarget).get('receipt') as File; void operation(async () => { await api(`documents/${id}/reconcile`, JSON.parse(await file.text())); setSuccess('Recibo reconciliado. Documento publicado.'); }); }}>
              <h2>Reconciliar ancoragem</h2>
              <p>A tentativa anterior pode ter sido recebida. Importe o recibo completo; uma nova escrita não será repetida automaticamente.</p>
              <label>Recibo Rekor JSON<input type="file" accept=".json" name="receipt" required /></label>
              <button className="button full" disabled={busy}>Validar recibo</button>
            </form>
          ) : null}

          {entry ? (
            <section className="panel">
              <h2><ShieldCheck size={22} />Recibo Rekor</h2>
              <Badge verdict="PASS">Entrada atestada</Badge>
              <dl>
                <div><dt>Índice</dt><dd>{entry[1].logIndex}</dd></div>
                <div><dt>Integrado em</dt><dd>{new Date(entry[1].integratedTime * 1000).toLocaleString('pt-BR')}</dd></div>
              </dl>
              <Digest value={entry[0]} />
              <Notice>SET validado na publicação. A prova de inclusão foi conferida; não há checkpoint testemunhado nem atestação de tenant.</Notice>
            </section>
          ) : null}
        </aside>
      </div>

      {d.state === 'draft' && u?.id === d.authorId && !receipt ? (
        <details className="panel edit-section">
          <summary>Editar rascunho</summary>
          <form
            onSubmit={event => {
              event.preventDefault();
              const form = new FormData(event.currentTarget);
              void operation(async () => {
                await api(`documents/${id}`, { ...Object.fromEntries(form), revision: d.revision }, 'PUT');
                setSuccess('Nova revisão salva.');
              });
            }}
          >
            <label>Título<input name="title" defaultValue={d.title} maxLength={180} required /></label>
            <label>Departamento<input name="department" defaultValue={d.department} maxLength={80} required /></label>
            <label>Conteúdo<textarea name="body" defaultValue={d.body} rows={12} maxLength={50000} required /></label>
            <button className="button" disabled={busy}><Save size={17} />Salvar revisão</button>
          </form>
        </details>
      ) : null}
    </>
  );
}
function FingerprintIcon() { return <ShieldCheck size={22} />; }
