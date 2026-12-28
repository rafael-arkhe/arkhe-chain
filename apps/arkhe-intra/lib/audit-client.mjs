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

function hasNonEmptyAuditFilterValue(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Indica em O(1) tempo e O(1) espaço se há ao menos um filtro ativo na trilha de auditoria.
 * Considera busca imediata (`searchInput` / `search` / `q`), busca estabilizada (`debouncedSearch`),
 * responsável (`actor`), ação (`action`) e limites de data (`from` / `to`).
 */
export function hasActiveAuditFilters(state = {}) {
  if (!state || typeof state !== 'object') return false;
  return (
    hasNonEmptyAuditFilterValue(state.searchInput) ||
    hasNonEmptyAuditFilterValue(state.search) ||
    hasNonEmptyAuditFilterValue(state.q) ||
    hasNonEmptyAuditFilterValue(state.debouncedSearch) ||
    hasNonEmptyAuditFilterValue(state.actor) ||
    hasNonEmptyAuditFilterValue(state.action) ||
    hasNonEmptyAuditFilterValue(state.from) ||
    hasNonEmptyAuditFilterValue(state.to)
  );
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

const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;

function sanitizeResourceToken(raw) {
  if (typeof raw !== 'string') return null;
  if (CONTROL_CHAR_RE.test(raw)) return null;
  const token = raw.trim();
  if (token.length === 0) return null;
  if (token.includes('/') || token.includes('\\') || token.includes('..')) return null;
  return token;
}

function formatShortToken(value) {
  const token = typeof value === 'string' ? value.trim() : '';
  if (!token) return '';
  return token.length > 8 ? `${token.slice(0, 8)}…` : token;
}

const AUDIT_RESOURCE_FORMATTERS = new Map([
  [
    'development',
    (suffix, raw) => {
      const safeRunId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeRunId);
      return {
        href: safeRunId ? `/desenvolvimento?run=${encodeURIComponent(safeRunId)}` : '/desenvolvimento',
        label: preview ? `Execução ${preview}` : 'Execução',
        title: raw,
      };
    },
  ],
  [
    'api-key',
    (suffix, raw) => {
      const safeKeyId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeKeyId);
      return {
        href: '/credenciais?tab=api-keys',
        label: preview ? `Chave API ${preview}` : 'Chave API',
        title: raw,
      };
    },
  ],
  [
    'credential',
    (suffix, raw) => {
      const safeCredId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeCredId);
      return {
        href: '/credenciais',
        label: preview ? `Credencial ${preview}` : 'Credencial',
        title: raw,
      };
    },
  ],
  [
    'account',
    (suffix, raw) => {
      const safeAccountId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeAccountId);
      return {
        href: safeAccountId ? `/equipe?tab=members&q=${encodeURIComponent(safeAccountId)}` : '/equipe?tab=members',
        label: preview ? `Conta ${preview}` : 'Conta',
        title: raw,
      };
    },
  ],
  [
    'evaluation',
    (suffix, raw) => {
      const safeEvalId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeEvalId);
      return {
        href: '/avaliacoes',
        label: preview ? `Avaliação ${preview}` : 'Avaliação',
        title: raw,
      };
    },
  ],
  [
    'audit-export',
    (suffix, raw) => {
      const safeExportId = sanitizeResourceToken(suffix);
      const preview = formatShortToken(safeExportId);
      return {
        href: null,
        label: preview ? `Exportação ${preview}` : 'Exportação',
        title: raw,
      };
    },
  ],
]);

export function isDocumentResourceId(documentId) {
  return sanitizeResourceToken(documentId) !== null && !documentId.includes(':');
}

export function formatAuditResource(documentId) {
  if (typeof documentId !== 'string' || documentId.trim().length === 0) {
    return { href: null, label: '—', title: 'Sem recurso associado' };
  }
  const colonIdx = documentId.indexOf(':');
  if (colonIdx !== -1) {
    const prefix = documentId.slice(0, colonIdx);
    const suffix = documentId.slice(colonIdx + 1);
    const formatter = AUDIT_RESOURCE_FORMATTERS.get(prefix);
    if (formatter) {
      return formatter(suffix, documentId);
    }
    const safeRaw = sanitizeResourceToken(documentId);
    return {
      href: null,
      label: safeRaw ? formatShortToken(safeRaw) : 'Recurso inválido',
      title: documentId,
    };
  }
  const safeId = sanitizeResourceToken(documentId);
  if (!safeId) {
    return { href: null, label: 'Recurso inválido', title: 'Recurso inválido' };
  }
  return {
    href: `/documentos/${encodeURIComponent(safeId)}`,
    label: `Abrir ${formatShortToken(safeId)}`,
    title: safeId,
  };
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

export {
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  triggerBlobDownload,
} from '@arkhe/offline-web-policy/blob-download';
