import { randomUUID } from 'node:crypto';
import { requireBillingAccess } from './billing.mjs';
import { db, documents, getDocument, saveDocument, transaction, appendEvent, events, eventCount, queryEvents, auditIntegrity, documentCounts, documentSummaries, pendingTaskSummaries } from './store.mjs';
import { digest, contentBytes, statement, verifySignature } from './crypto.mjs';
import { anchor, checkReceipt, rekorConfig } from './rekor.mjs';
import { trustAccountsV2 } from './account-state.mjs';
import { accounts } from './auth.mjs';
import { verifyBundle } from '../public/offline/verify.mjs';
export function Fault(status, message) {
  const err = new Error(message);
  err.status = status;
  Object.setPrototypeOf(err, new.target ? new.target.prototype : Fault.prototype);
  return err;
}
Object.setPrototypeOf(Fault.prototype, Error.prototype);
Object.setPrototypeOf(Fault, Error);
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
const AUDIT_QUERY_KEYS = ['q', 'actor', 'action', 'from', 'to', 'order', 'page', 'pageSize'];
export function hasAuditQueryParams(params) {
  if (!params) return false;
  if (typeof params.has === 'function') return AUDIT_QUERY_KEYS.some(key => params.has(key));
  return AUDIT_QUERY_KEYS.some(key => params[key] !== undefined);
}
export function readAudit(user, params) {
  demand(user?.role === 'owner', 403, 'Auditoria global exige governança.');
  if (hasAuditQueryParams(params)) return queryEvents(params);
  return events();
}
function fields(input) {
  demand(input && typeof input === 'object', 400, 'Documento inválido.');
  for (const [key, max] of [['title', 180], ['department', 80], ['body', 50000]]) demand(typeof input[key] === 'string' && input[key].trim().length > 0 && input[key].length <= max, 400, `Campo ${key} ausente ou excede o limite.`);
  return { title: input.title.trim(), department: input.department.trim(), body: input.body.trim() };
}
function validateReason(reason) {
  demand(typeof reason === 'string', 400, 'Justificativa obrigatória para solicitar ajustes.');
  const trimmed = reason.trim();
  demand(trimmed.length >= 10 && trimmed.length <= 2000, 400, 'A justificativa deve ter entre 10 e 2000 caracteres.');
  return { reason: trimmed, reasonDigest: digest(trimmed) };
}
export function createDocument(user, input) {
  demand(user.role === 'author', 403, 'A criação exige o papel de autoria.');
  const doc = { id: randomUUID(), revision: 1, ...fields(input), authorId: user.id, state: 'draft', createdAt: new Date().toISOString(), signatures: [], revisionHistory: [], receipt: null };
  doc.digest = digest(contentBytes(doc));
  return transaction(() => { saveDocument(doc); appendEvent(user.id, 'created', doc.id, { digest: doc.digest }); return doc; });
}
export function updateDocument(user, id, input) {
  return transaction(() => {
    const doc = requireDocument(id);
    demand(doc.authorId === user.id && ['draft', 'changes_requested'].includes(doc.state), 403, 'Somente o autor pode editar um rascunho ou documento devolvido para ajustes.');
    demand(input.revision === doc.revision, 409, 'O documento mudou. Atualize a página.');
    if (doc.state === 'changes_requested') {
      const rejectionSig = [...doc.signatures].reverse().find(sig => sig.action === 'request_changes');
      doc.revisionHistory = [
        ...(Array.isArray(doc.revisionHistory) ? doc.revisionHistory : []),
        {
          revision: doc.revision,
          digest: doc.digest,
          outcome: 'changes_requested',
          archivedAt: new Date().toISOString(),
          signatures: doc.signatures,
          rejection: rejectionSig ? { actorId: rejectionSig.actorId, reason: rejectionSig.reason, reasonDigest: rejectionSig.reasonDigest, at: rejectionSig.at } : null,
          snapshot: { title: doc.title, department: doc.department, body: doc.body },
        },
      ];
      doc.signatures = [];
      doc.state = 'draft';
    }
    Object.assign(doc, fields(input), { revision: doc.revision + 1 });
    doc.digest = digest(contentBytes(doc));
    saveDocument(doc); appendEvent(user.id, 'edited', id, { digest: doc.digest, revision: doc.revision }); return doc;
  });
}
export function allowed(user, doc, action) {
  if (action === 'submit') return doc.state === 'draft' && doc.authorId === user.id && user.role === 'author';
  if (action === 'review') return doc.state === 'review' && user.role === 'reviewer' && doc.authorId !== user.id;
  if (action === 'approve') return doc.state === 'reviewed' && user.role === 'owner' && !doc.signatures.some(sig => sig.actorId === user.id);
  if (action === 'request_changes') {
    if (doc.state === 'review') return user.role === 'reviewer' && doc.authorId !== user.id;
    if (doc.state === 'reviewed') return user.role === 'owner' && doc.authorId !== user.id && !doc.signatures.some(sig => sig.actorId === user.id);
    return false;
  }
  return false;
}
export function challenge(user, id, action, options = {}) {
  const doc = requireDocument(id);
  demand(allowed(user, doc, action), 403, 'Papel ou estado não permite esta transição.');
  if (action === 'request_changes') {
    const { reasonDigest } = validateReason(options?.reason);
    return { statement: statement(doc, action, user.id, { reasonDigest }), digest: doc.digest, revision: doc.revision, reasonDigest };
  }
  return { statement: statement(doc, action, user.id), digest: doc.digest, revision: doc.revision };
}
export function transition(user, id, input) {
  return transaction(() => {
    const doc = requireDocument(id);
    demand(allowed(user, doc, input.action), 403, 'Papel ou estado não permite esta transição.');
    demand(doc.revision === input.revision && doc.digest === input.digest, 409, 'Versão divergente. Reabra o documento antes de assinar.');
    const reasonMeta = input.action === 'request_changes' ? validateReason(input.reason) : null;
    const payload = reasonMeta ? statement(doc, input.action, user.id, { reasonDigest: reasonMeta.reasonDigest }) : statement(doc, input.action, user.id);
    demand(verifySignature(payload, input.signature, user.publicKey), 422, 'Assinatura Ed25519 inválida para a chave cadastrada.');
    const sigRecord = { actorId: user.id, action: input.action, statement: payload, signature: input.signature, publicKey: user.publicKey, at: new Date().toISOString() };
    if (reasonMeta) {
      sigRecord.reason = reasonMeta.reason;
      sigRecord.reasonDigest = reasonMeta.reasonDigest;
    }
    doc.signatures.push(sigRecord);
    doc.state = { submit: 'review', review: 'reviewed', approve: 'approved', request_changes: 'changes_requested' }[input.action];
    saveDocument(doc);
    appendEvent(user.id, input.action, id, reasonMeta ? { digest: doc.digest, revision: doc.revision, reasonDigest: reasonMeta.reasonDigest } : { digest: doc.digest });
    return doc;
  });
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
export function exportDocument(id) {
  const doc = requireDocument(id);
  return { format: 'arkhe-intra/evidence/v2', exportedAt: new Date().toISOString(), document: doc, audit: events().filter(row => row.event.documentId === id), scope: 'Application evidence; not a WormGraph admission receipt or witnessed Rekor checkpoint.' };
}
function teamReadiness() {
  let activeAuthors = 0;
  let activeReviewers = 0;
  try {
    for (const account of accounts()) {
      if (account.revoked) continue;
      if (account.role === 'author') activeAuthors += 1;
      else if (account.role === 'reviewer') activeReviewers += 1;
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  const connection = db();
  const pendingInvitations = connection.prepare(
    "SELECT COUNT(*) AS count FROM credential_invitations WHERE status='pending' AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?"
  ).get(Date.now()).count;
  const pendingRequests = connection.prepare(
    "SELECT COUNT(*) AS count FROM credential_requests WHERE status='pending'"
  ).get().count;
  return { activeAuthors, activeReviewers, pendingInvitations, pendingRequests };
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
      team: null,
      auditIntegrity: integrity,
      rekorConfigured,
    };
  }
  const team = user?.role === 'owner' ? teamReadiness() : null;
  if (limit != null) {
    const counts = documentCounts(user);
    return {
      documents: documentSummaries(user, { limit }),
      tasks: pendingTaskSummaries(user, { limit }),
      counts: { ...counts, events: eventsTotal },
      team,
      auditIntegrity: integrity,
      rekorConfigured,
    };
  }
  const docs = documentSummaries(user);
  const tasks = docs.filter(doc =>
    ['submit', 'review', 'approve'].some(action => allowed(user, doc, action)) ||
    (user?.role === 'author' && doc.authorId === user.id && doc.state === 'changes_requested') ||
    (user?.role === 'owner' && ['approved', 'anchoring'].includes(doc.state)),
  );
  return {
    documents: docs,
    tasks,
    counts: {
      documents: docs.length,
      published: docs.filter(doc => doc.state === 'published').length,
      pending: tasks.length,
      events: eventsTotal,
    },
    team,
    auditIntegrity: integrity,
    rekorConfigured,
  };
}
export async function verifyDocument(id) {
  const bundle = exportDocument(id);
  const result = await verifyBundle(bundle, { format: 'arkhe-intra/trust/v2', accounts: trustAccountsV2(accounts()) }, { blake3_hex: digest });
  const config = rekorConfig();
  if (bundle.document.receipt && config) result.anchor = checkReceipt(bundle.document.receipt, bundle.document.signatures.at(-1), config.key) ? 'PASS' : 'FAIL';
  result.verdict = [result.integrity, result.state, result.signatures, result.anchor].includes('FAIL') ? 'FAIL' : [result.integrity, result.state, result.signatures, result.anchor].every(value => value === 'PASS') ? 'PASS' : 'INCONCLUSIVE';
  result.scope = 'Conferência local de conteúdo, sequência de transições e assinaturas contra as chaves cadastradas. Rekor exige chave fixada, SET válido e inclusão estrutural. Não verifica checkpoint testemunhado, quorum, atestação de tenant ou admissão WormGraph.';
  return result;
}
