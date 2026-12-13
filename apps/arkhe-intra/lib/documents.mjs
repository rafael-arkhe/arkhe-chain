import { randomUUID } from 'node:crypto';
import { requireBillingAccess } from './billing.mjs';
import {
  documents, getDocument, saveDocument, transaction, appendEvent, events, eventCount,
  auditIntegrity, documentCounts, documentSummaries, pendingTaskSummaries,
  lineageDocuments, getSuccessorDocument, nextLineageVersion,
  listReviewComments, getReviewComment, insertReviewComment, resolveReviewComment,
} from './store.mjs';
import { digest, contentBytes, statement, verifySignature } from './crypto.mjs';
import { anchor, checkReceipt, rekorConfig } from './rekor.mjs';
import { trustAccounts } from './account-state.mjs';
import { accounts } from './auth.mjs';
import { verifyBundle } from '../public/offline/verify.mjs';
export class Fault extends Error { constructor(status, message) { super(message); this.status = status; } }
export function demand(condition, status, message) { if (!condition) throw new Fault(status, message); }
export function requireDocument(id) { const doc = getDocument(id); demand(doc, 404, 'Documento não encontrado.'); return doc; }
// Single organization per installation. Drafts are private to their author and governance.
export function canReadDocument(user, doc) {
  return Boolean(user && doc && (user.role === 'owner' || doc.authorId === user.id ||
    (user.role === 'reviewer' && doc.state !== 'draft')));
}
export function readDocument(user, id) {
  const doc = getDocument(id);
  demand(canReadDocument(user, doc), 404, 'Documento não encontrado.');
  return doc;
}
export function readAudit(user) {
  demand(user?.role === 'owner', 403, 'Auditoria global exige governança.');
  return events();
}
function fields(input) {
  demand(input && typeof input === 'object', 400, 'Documento inválido.');
  for (const [key, max] of [['title', 180], ['department', 80], ['body', 50000]]) demand(typeof input[key] === 'string' && input[key].trim().length > 0 && input[key].length <= max, 400, `Campo ${key} ausente ou excede o limite.`);
  return { title: input.title.trim(), department: input.department.trim(), body: input.body.trim() };
}
export function createDocument(user, input) {
  demand(user.role === 'author', 403, 'A criação exige o papel de autoria.');
  const id = randomUUID();
  const doc = {
    id,
    revision: 1,
    ...fields(input),
    authorId: user.id,
    state: 'draft',
    createdAt: new Date().toISOString(),
    signatures: [],
    receipt: null,
    lineageId: id,
    versionNumber: 1,
    supersedesId: null,
    supersedesDigest: null,
  };
  doc.digest = digest(contentBytes(doc));
  return transaction(() => { saveDocument(doc); appendEvent(user.id, 'created', doc.id, { digest: doc.digest, lineageId: doc.lineageId, versionNumber: doc.versionNumber }); return doc; });
}
export function updateDocument(user, id, input) {
  return transaction(() => {
    const doc = requireDocument(id);
    demand(doc.authorId === user.id && doc.state === 'draft', 403, 'Somente o autor pode editar um rascunho.');
    demand(input.revision === doc.revision, 409, 'O documento mudou. Atualize a página.');
    Object.assign(doc, fields(input), { revision: doc.revision + 1 });
    doc.digest = digest(contentBytes(doc));
    saveDocument(doc); appendEvent(user.id, 'edited', id, { digest: doc.digest }); return doc;
  });
}
export function allowed(user, doc, action) {
  if (action === 'submit') return doc.state === 'draft' && doc.authorId === user.id && user.role === 'author';
  if (action === 'review') return doc.state === 'review' && user.role === 'reviewer' && doc.authorId !== user.id;
  if (action === 'approve') return doc.state === 'reviewed' && user.role === 'owner' && !doc.signatures.some(sig => sig.actorId === user.id);
  if (action === 'reject') {
    return (doc.state === 'review' && user.role === 'reviewer' && doc.authorId !== user.id) ||
      (doc.state === 'reviewed' && user.role === 'owner' && !doc.signatures.some(sig => sig.actorId === user.id));
  }
  return false;
}
export function challenge(user, id, action) {
  const doc = requireDocument(id);
  demand(allowed(user, doc, action), 403, 'Papel ou estado não permite esta transição.');
  return { statement: statement(doc, action, user.id), digest: doc.digest, revision: doc.revision };
}
export function transition(user, id, input) {
  return transaction(() => {
    const doc = requireDocument(id);
    demand(allowed(user, doc, input.action), 403, 'Papel ou estado não permite esta transição.');
    demand(doc.revision === input.revision && doc.digest === input.digest, 409, 'Versão divergente. Reabra o documento antes de assinar.');
    const payload = statement(doc, input.action, user.id);
    demand(verifySignature(payload, input.signature, user.publicKey), 422, 'Assinatura Ed25519 inválida para a chave cadastrada.');
    doc.signatures.push({ actorId: user.id, action: input.action, statement: payload, signature: input.signature, publicKey: user.publicKey, at: new Date().toISOString() });
    doc.state = { submit: 'review', review: 'reviewed', approve: 'approved', reject: 'rejected' }[input.action];
    saveDocument(doc); appendEvent(user.id, input.action, id, { digest: doc.digest }); return doc;
  });
}
export function createRevision(user, id) {
  return transaction(() => {
    const source = requireDocument(id);
    demand(user.role === 'author' && source.authorId === user.id, 403, 'Somente o autor original pode criar uma nova revisão.');
    demand(source.state === 'rejected', 409, 'Somente documentos rejeitados podem gerar uma nova revisão.');
    demand(!getSuccessorDocument(source.id), 409, 'Já existe uma revisão sucessora para esta versão rejeitada.');
    const lineageId = source.lineageId || source.id;
    const versionNumber = nextLineageVersion(lineageId);
    const nextDoc = {
      id: randomUUID(),
      revision: 1,
      title: source.title,
      department: source.department,
      body: source.body,
      authorId: user.id,
      state: 'draft',
      createdAt: new Date().toISOString(),
      signatures: [],
      receipt: null,
      lineageId,
      versionNumber,
      supersedesId: source.id,
      supersedesDigest: source.digest,
    };
    nextDoc.digest = digest(contentBytes(nextDoc));
    saveDocument(nextDoc);
    appendEvent(user.id, 'revision-created', nextDoc.id, {
      lineageId,
      versionNumber,
      supersedesId: source.id,
      supersedesDigest: source.digest,
      digest: nextDoc.digest,
    });
    return nextDoc;
  });
}
export function listLineageRevisions(user, id) {
  const doc = readDocument(user, id);
  const lineageId = doc.lineageId || doc.id;
  const revisions = lineageDocuments(lineageId)
    .filter(rev => canReadDocument(user, rev))
    .map(rev => {
      const rejectSig = Array.isArray(rev.signatures) ? rev.signatures.find(sig => sig.action === 'reject') : null;
      return {
        id: rev.id,
        lineageId: rev.lineageId || lineageId,
        versionNumber: rev.versionNumber || 1,
        revision: rev.revision,
        title: rev.title,
        state: rev.state,
        digest: rev.digest,
        createdAt: rev.createdAt,
        publishedAt: rev.publishedAt ?? null,
        supersedesId: rev.supersedesId ?? null,
        supersedesDigest: rev.supersedesDigest ?? null,
        rejectedBy: rejectSig?.actorId ?? null,
        rejectedAt: rejectSig?.at ?? null,
      };
    });
  return { lineageId, revisions };
}
function accountNameMap() {
  const map = new Map();
  try {
    for (const acc of accounts()) map.set(acc.id, acc.name);
  } catch { /* ignore if accounts are not initialized in isolated unit tests */ }
  return map;
}
function formatComment(row, names) {
  return {
    ...row,
    authorName: names.get(row.authorId) || row.authorId,
    resolvedByName: row.resolvedBy ? (names.get(row.resolvedBy) || row.resolvedBy) : null,
  };
}
export function listComments(user, id) {
  const doc = readDocument(user, id);
  const lineageId = doc.lineageId || doc.id;
  const names = accountNameMap();
  const comments = listReviewComments(lineageId).map(row => formatComment(row, names));
  return { lineageId, comments };
}
export function createComment(user, id, input) {
  const doc = readDocument(user, id);
  demand(input && typeof input === 'object', 400, 'Comentário inválido.');
  demand(typeof input.body === 'string' && input.body.trim().length > 0 && input.body.length <= 4000, 400, 'Texto do comentário ausente ou excede o limite.');
  const body = input.body.trim();
  let sectionRef = null;
  if (input.sectionRef !== undefined && input.sectionRef !== null && input.sectionRef !== '') {
    demand(typeof input.sectionRef === 'string' && input.sectionRef.trim().length <= 120, 400, 'Referência de cláusula inválida.');
    sectionRef = input.sectionRef.trim() || null;
  }
  const lineageId = doc.lineageId || doc.id;
  let parentId = null;
  if (input.parentId !== undefined && input.parentId !== null && input.parentId !== '') {
    demand(typeof input.parentId === 'string', 400, 'Identificador de resposta inválido.');
    const parent = getReviewComment(input.parentId);
    demand(parent && parent.lineageId === lineageId, 404, 'Comentário pai não encontrado nesta linhagem.');
    parentId = parent.id;
  }
  const commentId = randomUUID();
  const bodyDigest = digest(body);
  const createdAt = new Date().toISOString();
  const saved = transaction(() => {
    const row = insertReviewComment({
      id: commentId,
      lineageId,
      documentId: doc.id,
      parentId,
      authorId: user.id,
      authorRole: user.role,
      sectionRef,
      body,
      bodyDigest,
      status: 'open',
      createdAt,
    });
    appendEvent(user.id, 'comment-created', doc.id, { commentId, lineageId, parentId, bodyDigest });
    return row;
  });
  return formatComment(saved, accountNameMap());
}
export function resolveComment(user, id, commentId) {
  const doc = readDocument(user, id);
  const lineageId = doc.lineageId || doc.id;
  const saved = transaction(() => {
    const existing = getReviewComment(commentId);
    demand(existing && existing.lineageId === lineageId, 404, 'Comentário não encontrado nesta linhagem.');
    if (existing.status === 'resolved') return existing;
    const resolvedAt = new Date().toISOString();
    const updated = resolveReviewComment(commentId, user.id, resolvedAt);
    appendEvent(user.id, 'comment-resolved', doc.id, { commentId, lineageId, bodyDigest: existing.bodyDigest });
    return updated;
  });
  return formatComment(saved, accountNameMap());
}
export async function publish(user, id) {
  demand(user.role === 'owner', 403, 'Publicação exige o responsável pela governança.');
  await requireBillingAccess();
  const config = rekorConfig();
  demand(config, 503, 'Rekor não configurado. Informe URL HTTPS e chave pública confiável no servidor.');
  const doc = transaction(() => {
    const value = requireDocument(id);
    demand(value.state === 'approved', 409, 'Exige aprovação assinada. Tentativas pendentes precisam de reconciliação.');
    value.state = 'anchoring'; saveDocument(value); appendEvent(user.id, 'anchor-intent', id); return value;
  });
  // No retries: an ambiguous remote outcome stays anchoring until an explicit receipt import.
  const receipt = await anchor(doc.signatures.at(-1), config);
  return reconcile(user, id, receipt);
}
export function reconcile(user, id, receipt) {
  demand(user.role === 'owner', 403, 'Reconciliação exige governança.');
  const config = rekorConfig(); demand(config, 503, 'Chave Rekor confiável ausente.');
  return transaction(() => {
    const doc = requireDocument(id);
    demand(doc.state === 'anchoring', 409, 'Não há ancoragem pendente.');
    demand(checkReceipt(receipt, doc.signatures.at(-1), config.key), 422, 'Recibo não corresponde à aprovação ou à chave Rekor confiável.');
    doc.receipt = receipt; doc.state = 'published'; doc.publishedAt = new Date().toISOString();
    saveDocument(doc); appendEvent(user.id, 'published', id, { digest: doc.digest }); return doc;
  });
}
export function exportDocument(id, options = {}) {
  const doc = requireDocument(id);
  const lineageId = doc.lineageId || doc.id;
  const targetVersion = doc.versionNumber || 1;
  const chain = lineageDocuments(lineageId).filter(rev => (rev.versionNumber || 1) <= targetVersion);
  const ordered = chain.length > 0 ? chain : [doc];
  if (ordered.length > 1 || options?.format === 'lineage') {
    const ids = new Set(ordered.map(rev => rev.id));
    return {
      format: 'arkhe-intra/lineage/v1',
      exportedAt: new Date().toISOString(),
      lineageId,
      document: doc,
      revisions: ordered,
      audit: events().filter(row => ids.has(row.event.documentId)),
      scope: 'Application lineage evidence; not a WormGraph admission receipt or witnessed Rekor checkpoint.',
    };
  }
  return { format: 'arkhe-intra/evidence/v1', exportedAt: new Date().toISOString(), document: doc, audit: events().filter(row => row.event.documentId === id), scope: 'Application evidence; not a WormGraph admission receipt or witnessed Rekor checkpoint.' };
}
export function summary(user, options = {}) {
  const mode = options?.mode ?? 'full';
  const limit = options?.limit ?? null;
  const eventsTotal = user?.role === 'owner' ? eventCount() : null;
  const integrity = auditIntegrity();
  const rekorConfigured = Boolean(rekorConfig());
  if (mode === 'status') {
    return {
      documents: [],
      tasks: [],
      counts: { documents: null, published: null, pending: null, events: eventsTotal },
      auditIntegrity: integrity,
      rekorConfigured,
    };
  }
  if (limit != null) {
    const counts = documentCounts(user);
    return {
      documents: documentSummaries(user, { limit }),
      tasks: pendingTaskSummaries(user, { limit }),
      counts: { ...counts, events: eventsTotal },
      auditIntegrity: integrity,
      rekorConfigured,
    };
  }
  const docs = documentSummaries(user);
  const tasks = docs.filter(doc => ['submit', 'review', 'approve'].some(action => allowed(user, doc, action)) || user?.role === 'owner' && ['approved', 'anchoring'].includes(doc.state));
  return {
    documents: docs,
    tasks,
    counts: {
      documents: docs.length,
      published: docs.filter(doc => doc.state === 'published').length,
      pending: tasks.length,
      events: eventsTotal,
    },
    auditIntegrity: integrity,
    rekorConfigured,
  };
}
export async function verifyDocument(id) {
  const bundle = exportDocument(id);
  const result = await verifyBundle(bundle, { accounts: trustAccounts(accounts()) }, { blake3_hex: digest });
  const config = rekorConfig();
  if (bundle.document.receipt && config) result.anchor = checkReceipt(bundle.document.receipt, bundle.document.signatures.at(-1), config.key) ? 'PASS' : 'FAIL';
  const checks = [result.integrity, result.state, result.signatures, result.anchor, ...(result.lineage ? [result.lineage] : [])];
  result.verdict = checks.includes('FAIL') ? 'FAIL' : checks.every(value => value === 'PASS') ? 'PASS' : 'INCONCLUSIVE';
  result.lineageId = bundle.document.lineageId || bundle.document.id;
  result.versionNumber = bundle.document.versionNumber || 1;
  result.supersedesDigest = bundle.document.supersedesDigest ?? null;
  result.documentState = bundle.document.state;
  result.scope = 'Conferência local de conteúdo, sequência de transições e assinaturas contra as chaves cadastradas. Rekor exige chave fixada, SET válido e inclusão estrutural. Não verifica checkpoint testemunhado, quorum, atestação de tenant ou admissão WormGraph.';
  return result;
}
