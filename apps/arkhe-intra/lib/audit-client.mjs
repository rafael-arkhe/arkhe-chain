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

export const AUDIT_MAX_PEM_BYTES = 2048;

export function validateAuditGovernancePemFile(file) {
  if (!file) {
    return {
      ok: false,
      error: 'Selecione o arquivo .pem da sua chave Ed25519 para assinar o manifesto.',
    };
  }
  if (
    typeof file.size !== 'number' ||
    !Number.isFinite(file.size) ||
    file.size < 0 ||
    file.size > AUDIT_MAX_PEM_BYTES
  ) {
    return {
      ok: false,
      error: 'O arquivo .pem excede o limite de 2 KiB (2048 bytes). Selecione uma chave privada Ed25519 válida.',
    };
  }
  return { ok: true, file };
}

export async function readAuditGovernancePemFile(file) {
  const validation = validateAuditGovernancePemFile(file);
  if (!validation.ok) return validation;
  if (typeof file.text !== 'function') {
    return {
      ok: false,
      error: 'Não foi possível ler o arquivo .pem selecionado.',
    };
  }
  try {
    const pem = await file.text();
    return { ok: true, pem };
  } catch {
    return {
      ok: false,
      error: 'Não foi possível ler o arquivo .pem selecionado.',
    };
  }
}

export const DEFAULT_AUDIT_QUERY_STATE = Object.freeze({
  q: '',
  actor: '',
  action: '',
  from: '',
  to: '',
  order: 'desc',
  page: 1,
});

export const AUDIT_DATE_PRESETS = Object.freeze([
  Object.freeze({ id: '24h', label: 'Últimas 24h' }),
  Object.freeze({ id: '7d', label: '7 dias' }),
  Object.freeze({ id: '30d', label: '30 dias' }),
]);

const AUDIT_DATE_PRESET_DAYS = Object.freeze({
  '24h': 1,
  '7d': 7,
  '30d': 30,
});

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function sanitizeIsoDate(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  const match = ISO_DATE_RE.exec(trimmed);
  if (!match) return '';
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const probe = new Date(Date.UTC(year, month - 1, day));
  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== month - 1 ||
    probe.getUTCDate() !== day
  ) {
    return '';
  }
  return trimmed;
}

function sanitizeAuditOrder(raw) {
  if (typeof raw !== 'string') return 'desc';
  const normalized = raw.trim().toLowerCase();
  return normalized === 'asc' ? 'asc' : 'desc';
}

function sanitizeAuditPage(raw) {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw >= 1 && raw <= 100000 ? raw : 1;
  }
  if (typeof raw !== 'string') return 1;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return 1;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) && value >= 1 && value <= 100000 ? value : 1;
}

function readSearchParam(params, key) {
  if (!params) return '';
  const raw = params.get(key);
  return typeof raw === 'string' ? raw.trim() : '';
}

export function parseAuditQueryParams(searchParams) {
  if (!searchParams) {
    return { ...DEFAULT_AUDIT_QUERY_STATE };
  }
  let params = null;
  if (typeof searchParams === 'string') {
    params = new URLSearchParams(searchParams);
  } else if (typeof searchParams.get === 'function') {
    params = searchParams;
  } else {
    return { ...DEFAULT_AUDIT_QUERY_STATE };
  }

  return {
    q: readSearchParam(params, 'q'),
    actor: readSearchParam(params, 'actor'),
    action: readSearchParam(params, 'action'),
    from: sanitizeIsoDate(params.get('from')),
    to: sanitizeIsoDate(params.get('to')),
    order: sanitizeAuditOrder(params.get('order')),
    page: sanitizeAuditPage(params.get('page')),
  };
}

export function buildAuditQueryParams(state = {}) {
  const params = new URLSearchParams();
  if (!state || typeof state !== 'object') return params;

  const q = typeof state.q === 'string' ? state.q.trim() : '';
  const actor = typeof state.actor === 'string' ? state.actor.trim() : '';
  const action = typeof state.action === 'string' ? state.action.trim() : '';
  const from = sanitizeIsoDate(state.from);
  const to = sanitizeIsoDate(state.to);
  const order = sanitizeAuditOrder(state.order);
  const page = sanitizeAuditPage(state.page);

  if (q) params.set('q', q);
  if (actor) params.set('actor', actor);
  if (action) params.set('action', action);
  if (from) params.set('from', from);
  if (to) params.set('to', to);
  if (order !== DEFAULT_AUDIT_QUERY_STATE.order) params.set('order', order);
  if (page !== DEFAULT_AUDIT_QUERY_STATE.page) params.set('page', String(page));

  return params;
}

function formatUtcIsoDate(date) {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

export function resolveAuditDatePreset(preset, now = new Date()) {
  const days = AUDIT_DATE_PRESET_DAYS[preset];
  if (!days) {
    throw new RangeError(`Preset de período inválido: ${String(preset)}`);
  }
  const base = now instanceof Date ? new Date(now.getTime()) : new Date(now);
  if (Number.isNaN(base.getTime())) {
    throw new RangeError('Data de referência inválida para cálculo do preset.');
  }
  const toDate = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth(), base.getUTCDate()));
  const fromDate = new Date(toDate.getTime());
  fromDate.setUTCDate(fromDate.getUTCDate() - days);
  return {
    from: formatUtcIsoDate(fromDate),
    to: formatUtcIsoDate(toDate),
  };
}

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

export const DEFAULT_BLOB_REVOKE_DELAY_MS = 1000;

function resolveBlobDownloadArgs(contentOrBlob, mimeTypeOrFilename, filenameOrOptions, envOrOptions) {
  if (typeof filenameOrOptions === 'string') {
    const isOptionsObject =
      envOrOptions &&
      typeof envOrOptions === 'object' &&
      ('env' in envOrOptions || 'revokeDelayMs' in envOrOptions);
    const env = isOptionsObject ? (envOrOptions.env ?? globalThis) : (envOrOptions ?? globalThis);
    const revokeDelayMs = isOptionsObject ? envOrOptions.revokeDelayMs : DEFAULT_BLOB_REVOKE_DELAY_MS;
    return {
      blob: null,
      content: contentOrBlob,
      mimeType: mimeTypeOrFilename,
      filename: filenameOrOptions,
      env,
      revokeDelayMs,
    };
  }
  const options = filenameOrOptions && typeof filenameOrOptions === 'object' ? filenameOrOptions : {};
  return {
    blob: contentOrBlob,
    content: null,
    mimeType: null,
    filename: mimeTypeOrFilename,
    env: options.env ?? globalThis,
    revokeDelayMs: options.revokeDelayMs ?? DEFAULT_BLOB_REVOKE_DELAY_MS,
  };
}

export function triggerBlobDownload(contentOrBlob, mimeTypeOrFilename, filenameOrOptions, envOrOptions) {
  const { blob: inputBlob, content, mimeType, filename, env, revokeDelayMs } = resolveBlobDownloadArgs(
    contentOrBlob,
    mimeTypeOrFilename,
    filenameOrOptions,
    envOrOptions,
  );
  const UrlApi = env.URL;
  const BlobCtor = env.Blob;
  const doc = env.document;
  if (!UrlApi || !doc || (!inputBlob && !BlobCtor)) return false;

  const delayMs =
    typeof revokeDelayMs === 'number' && Number.isFinite(revokeDelayMs) && revokeDelayMs >= 0
      ? revokeDelayMs
      : DEFAULT_BLOB_REVOKE_DELAY_MS;
  const schedule =
    typeof env.setTimeout === 'function'
      ? (fn, ms) => env.setTimeout(fn, ms)
      : (fn, ms) => globalThis.setTimeout(fn, ms);

  const blob = inputBlob ?? new BlobCtor([content], { type: mimeType });
  const objectUrl = UrlApi.createObjectURL(blob);
  const link = doc.createElement('a');
  try {
    link.href = objectUrl;
    link.download = filename;
    link.style.display = 'none';
    doc.body?.appendChild(link);
    link.click();
    return true;
  } finally {
    if (typeof link.remove === 'function') {
      link.remove();
    } else if (typeof doc.body?.removeChild === 'function') {
      doc.body.removeChild(link);
    }
    schedule(() => {
      UrlApi.revokeObjectURL(objectUrl);
    }, delayMs);
  }
}
