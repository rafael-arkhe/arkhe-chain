export const AUDIT_ACTION_NAMES = Object.freeze({
  evaluation_baseline_frozen: 'Baseline congelado',
  evaluation_baseline_measured: 'Baseline medido',
  evaluation_baseline_replayed: 'Baseline reexecutado',
  evaluation_cycle_measured: 'Capacidades comparadas',
  evaluation_promote: 'Candidato promovido no estudo',
  evaluation_rollback: 'Rollback do estudo',
  development_started: 'Desenvolvimento iniciado',
  development_finished: 'Testes concluídos',
  development_approved: 'Exportação aprovada',
  development_rejected: 'Proposta rejeitada',
  preview_admitted: 'Prévia admitida',
  'credential-invited': 'Convite de credencial',
  'credential-invitation-revoked': 'Convite revogado',
  'credential-requested': 'Credencial solicitada',
  'credential-approved': 'Credencial ativada',
  'credential-rejected': 'Credencial rejeitada',
  'account-revoked': 'Conta revogada',
  'account-recovered': 'Conta recuperada',
  'account-role-changed': 'Papel alterado',
  'account-recovery-issued': 'Recuperação emitida',
  'account-recovery-requested': 'Recuperação solicitada',
  'api-key-created': 'Chave de API criada',
  'api-key-rotated': 'Chave de API rotacionada',
  'api-key-revoked': 'Chave de API revogada',
  'native-draft-pending': 'Rascunho nativo pendente',
  'native-draft-recorded': 'Rascunho nativo registrado',
  'enterprise-profile-confirmed': 'Perfil corporativo confirmado',
  'enterprise-representation-declared': 'Representação corporativa declarada',
  'pix-receipt-evaluated': 'Recibo Pix avaliado',
  created: 'Minuta criada',
  edited: 'Rascunho editado',
  submit: 'Enviado à revisão',
  review: 'Revisão assinada',
  request_changes: 'Ajustes solicitados',
  approve: 'Aprovação assinada',
  'anchor-intent': 'Ancoragem iniciada',
  published: 'Documento publicado',
});

export const AUDIT_PAGE_SIZE_OPTIONS = Object.freeze([25, 50, 100]);

export function getAuditActionLabel(action) {
  if (!action) return '—';
  return AUDIT_ACTION_NAMES[action] || action;
}

export function getAuditActionTone(action) {
  if (action === 'request_changes' || action === 'evaluation_rollback' || action === 'development_rejected' || action === 'credential-rejected' || action === 'account-revoked' || action === 'api-key-revoked') {
    return 'warn';
  }
  if (action === 'review' || action === 'approve' || action === 'published' || action === 'credential-approved' || action === 'development_approved' || action === 'evaluation_promote') {
    return 'success';
  }
  if (action === 'created' || action === 'edited' || action === 'submit' || action === 'anchor-intent' || action === 'native-draft-recorded' || action === 'native-draft-pending') {
    return 'info';
  }
  return 'neutral';
}

export function isDocumentResourceId(documentId) {
  return typeof documentId === 'string' && documentId.length > 0 && !documentId.includes(':');
}

export function formatAuditResource(documentId) {
  if (typeof documentId !== 'string' || documentId.trim().length === 0) {
    return { href: null, label: '—', title: 'Sem recurso associado' };
  }
  if (documentId.startsWith('evaluation:')) {
    return { href: '/avaliacoes', label: `Abrir ${documentId.slice(0, 8)}…`, title: documentId };
  }
  if (documentId.startsWith('development:')) {
    return { href: '/desenvolvimento', label: `Abrir ${documentId.slice(0, 8)}…`, title: documentId };
  }
  if (documentId.startsWith('credential:')) {
    return { href: '/credenciais', label: `Credencial ${documentId.slice(11, 19)}…`, title: documentId };
  }
  if (documentId.startsWith('account:')) {
    return { href: '/equipe', label: `Conta ${documentId.slice(8, 16)}…`, title: documentId };
  }
  if (documentId.startsWith('api-key:')) {
    return { href: '/credenciais', label: `Chave API ${documentId.slice(8, 16)}…`, title: documentId };
  }
  return { href: `/documentos/${documentId}`, label: `Abrir ${documentId.slice(0, 8)}…`, title: documentId };
}

export function deriveAuditFilterOptions(rows = []) {
  const actorSet = new Set();
  const actionSet = new Set();
  for (const row of rows) {
    const actor = row?.event?.actor;
    const action = row?.event?.action;
    if (typeof actor === 'string' && actor.length > 0) actorSet.add(actor);
    if (typeof action === 'string' && action.length > 0) actionSet.add(action);
  }
  const actors = [...actorSet].sort((a, b) => a.localeCompare(b, 'pt-BR'));
  const actions = [...actionSet]
    .map(value => ({ value, label: getAuditActionLabel(value) }))
    .sort((a, b) => a.label.localeCompare(b.label, 'pt-BR'));
  return { actors, actions };
}

function parseLocalDateBoundary(dateStr, endOfDay) {
  if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return null;
  const [year, month, day] = dateStr.split('-').map(Number);
  const dt = endOfDay
    ? new Date(year, month - 1, day, 23, 59, 59, 999)
    : new Date(year, month - 1, day, 0, 0, 0, 0);
  const ts = dt.getTime();
  return Number.isNaN(ts) ? null : ts;
}

export function filterAuditRows(rows = [], filters = {}, newestFirst = true) {
  const searchTerm = (filters.search || '').trim().toLocaleLowerCase('pt-BR');
  const actorFilter = filters.actor || '';
  const actionFilter = filters.action || '';
  const startBoundary = parseLocalDateBoundary(filters.dateStart || '', false);
  const endBoundary = parseLocalDateBoundary(filters.dateEnd || '', true);

  const matched = rows.filter(row => {
    const ev = row?.event;
    if (!ev) return false;

    if (actorFilter && ev.actor !== actorFilter) return false;
    if (actionFilter && ev.action !== actionFilter) return false;

    if (startBoundary !== null || endBoundary !== null) {
      const eventTime = new Date(ev.at).getTime();
      if (Number.isNaN(eventTime)) return false;
      if (startBoundary !== null && eventTime < startBoundary) return false;
      if (endBoundary !== null && eventTime > endBoundary) return false;
    }

    if (searchTerm) {
      const haystack = [
        ev.actor || '',
        ev.documentId || '',
        ev.action || '',
        getAuditActionLabel(ev.action),
        String(row.seq ?? ''),
        row.hash || '',
      ]
        .join(' ')
        .toLocaleLowerCase('pt-BR');
      if (!haystack.includes(searchTerm)) return false;
    }

    return true;
  });

  return newestFirst ? [...matched].reverse() : matched;
}

export function paginateRows(rows = [], requestedPage = 1, pageSize = 50) {
  const safeSize = Number.isInteger(pageSize) && pageSize > 0 ? pageSize : 50;
  const totalItems = rows.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / safeSize));
  const page = Math.min(Math.max(1, requestedPage), totalPages);
  const startOffset = (page - 1) * safeSize;
  const items = rows.slice(startOffset, startOffset + safeSize);
  const startIndex = totalItems === 0 ? 0 : startOffset + 1;
  const endIndex = startOffset + items.length;
  return { items, page, pageSize: safeSize, totalPages, totalItems, startIndex, endIndex };
}

const FORMULA_TRIGGER_RE = /^[\t\r ]*[=+\-@]|^[\t\r]/;

export function escapeCsvCell(value) {
  let text = value === null || value === undefined ? '' : String(value);
  if (FORMULA_TRIGGER_RE.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function buildAuditCsv(rows = []) {
  const headers = [
    'Evento',
    'Data e hora',
    'Responsável',
    'Ação',
    'Código da ação',
    'Recurso',
    'Digest do evento',
    'Digest anterior',
  ];
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    const ev = row?.event || {};
    const record = [
      row?.seq ?? '',
      ev.at ?? '',
      ev.actor ?? '',
      getAuditActionLabel(ev.action),
      ev.action ?? '',
      ev.documentId ?? '',
      row?.hash ?? '',
      row?.previous ?? '',
    ];
    lines.push(record.map(escapeCsvCell).join(','));
  }
  return lines.join('\r\n');
}

export function buildAuditJson(rows = [], exportedAt = new Date().toISOString()) {
  const payload = {
    exportedAt,
    total: rows.length,
    events: rows.map(row => ({
      seq: row.seq,
      at: row.event.at,
      actor: row.event.actor,
      action: row.event.action,
      actionLabel: getAuditActionLabel(row.event.action),
      documentId: row.event.documentId ?? null,
      hash: row.hash,
      previous: row.previous,
      details: row.event.details ?? {},
    })),
  };
  return JSON.stringify(payload, null, 2);
}

export function triggerBlobDownload(content, mimeType, filename, env = globalThis) {
  const UrlApi = env.URL;
  const BlobCtor = env.Blob;
  const doc = env.document;
  if (!UrlApi || !BlobCtor || !doc) return false;

  const blob = new BlobCtor([content], { type: mimeType });
  const objectUrl = UrlApi.createObjectURL(blob);
  try {
    const link = doc.createElement('a');
    link.href = objectUrl;
    link.download = filename;
    link.style.display = 'none';
    doc.body?.appendChild(link);
    link.click();
    link.remove?.();
    return true;
  } finally {
    UrlApi.revokeObjectURL(objectUrl);
  }
}
