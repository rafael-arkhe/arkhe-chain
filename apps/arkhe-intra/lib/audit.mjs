import { auditIntegrity, countFilteredEvents, iterateEvents, queryEvents } from './store.mjs';
import { auditActionLabel, matchingActionsForLabel } from './audit-labels.mjs';
import { demand } from './documents.mjs';

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const VALID_ORDERS = new Set(['asc', 'desc']);
const VALID_FORMATS = new Set(['csv', 'json', 'jsonl']);

function isValidCalendarDate(year, month, day) {
  const probe = new Date(Date.UTC(year, month - 1, day));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

function parseIsoDateBound(raw, bound, label) {
  if (raw === null || raw === undefined || raw === '') return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;

  const dateOnly = DATE_ONLY_RE.exec(trimmed);
  if (dateOnly) {
    const year = Number(dateOnly[1]);
    const month = Number(dateOnly[2]);
    const day = Number(dateOnly[3]);
    demand(isValidCalendarDate(year, month, day), 400, `Parâmetro ${label} inválido. Informe uma data válida.`);
    return bound === 'to' ? `${trimmed}T23:59:59.999Z` : `${trimmed}T00:00:00.000Z`;
  }

  const isoMatch = ISO_DATETIME_RE.exec(trimmed);
  demand(isoMatch, 400, `Parâmetro ${label} inválido. Informe uma data ou timestamp ISO 8601.`);
  const year = Number(isoMatch[1]);
  const month = Number(isoMatch[2]);
  const day = Number(isoMatch[3]);
  demand(isValidCalendarDate(year, month, day), 400, `Parâmetro ${label} inválido. Informe uma data válida.`);
  const parsed = new Date(trimmed);
  demand(!Number.isNaN(parsed.getTime()), 400, `Parâmetro ${label} inválido. Informe uma data válida.`);
  return parsed.toISOString();
}

function parsePositiveInt(raw, fallback, min, max, label) {
  if (raw === null || raw === undefined || raw === '') return fallback;
  const trimmed = String(raw).trim();
  demand(/^\d+$/.test(trimmed), 400, `Parâmetro ${label} inválido.`);
  const value = Number(trimmed);
  demand(value >= min && value <= max, 400, `Parâmetro ${label} fora do intervalo permitido (${min} a ${max}).`);
  return value;
}

export function parseAuditQuery(searchParams = new URLSearchParams(), options = {}) {
  const params = searchParams instanceof URLSearchParams ? searchParams : new URLSearchParams(searchParams || '');
  const rawQ = (params.get('q') || '').trim();
  demand(rawQ.length <= 200, 400, 'Parâmetro q excede o limite permitido.');

  const rawActor = (params.get('actor') || '').trim();
  demand(rawActor.length <= 200, 400, 'Parâmetro actor excede o limite permitido.');
  const actor = rawActor && rawActor.toLowerCase() !== 'all' ? rawActor : null;

  const rawAction = (params.get('action') || '').trim();
  demand(rawAction.length <= 100, 400, 'Parâmetro action excede o limite permitido.');
  const action = rawAction && rawAction.toLowerCase() !== 'all' ? rawAction : null;

  const from = parseIsoDateBound(params.get('from'), 'from', 'from');
  const to = parseIsoDateBound(params.get('to'), 'to', 'to');
  if (from && to) {
    demand(from <= to, 400, 'Intervalo de datas inválido: a data inicial não pode ser posterior à data final.');
  }

  const rawOrder = (params.get('order') || 'desc').trim().toLowerCase();
  demand(VALID_ORDERS.has(rawOrder), 400, 'Parâmetro order inválido. Use asc ou desc.');

  const page = parsePositiveInt(params.get('page'), 1, 1, 100000, 'page');
  const pageSize = parsePositiveInt(params.get('pageSize'), 50, 1, 200, 'pageSize');

  let format = null;
  if (options.includeFormat) {
    const rawFormat = (params.get('format') || 'json').trim().toLowerCase();
    demand(VALID_FORMATS.has(rawFormat), 400, 'Parâmetro format inválido. Use csv, json ou jsonl.');
    format = rawFormat;
  }

  const labelActions = rawQ ? matchingActionsForLabel(rawQ) : [];

  return {
    filters: {
      q: rawQ || null,
      actor,
      action,
      from,
      to,
      order: rawOrder,
      labelActions,
    },
    pagination: { page, pageSize },
    format,
  };
}

export function sanitizeFilename(name) {
  const cleaned = String(name || '')
    .replace(/[\r\n"\\/:*<>|?]+/g, '-')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .slice(0, 120);
  return cleaned || 'arkhe-audit';
}

export function csvCell(value) {
  let str;
  if (value === null || value === undefined) {
    str = '';
  } else if (typeof value === 'object') {
    str = JSON.stringify(value);
  } else {
    str = String(value);
  }
  const safe = /^[=+\-@]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function formatCsvRow(row) {
  const event = row.event || {};
  return [
    csvCell(row.seq),
    csvCell(event.at ?? ''),
    csvCell(event.actor ?? ''),
    csvCell(event.action ?? ''),
    csvCell(auditActionLabel(event.action ?? '')),
    csvCell(event.documentId ?? ''),
    csvCell(row.previous ?? ''),
    csvCell(row.hash ?? ''),
    csvCell(event.details && Object.keys(event.details).length > 0 ? event.details : ''),
  ].join(',') + '\r\n';
}

export function queryAudit(user, searchParams = new URLSearchParams()) {
  demand(user?.role === 'owner', 403, 'Auditoria global exige governança.');
  const { filters, pagination } = parseAuditQuery(searchParams);
  const result = queryEvents(filters, pagination);
  return {
    ...result,
    auditIntegrity: auditIntegrity(),
  };
}

export function exportAudit(user, searchParams = new URLSearchParams()) {
  demand(user?.role === 'owner', 403, 'Auditoria global exige governança.');
  const { filters, format } = parseAuditQuery(searchParams, { includeFormat: true });
  const exportedAt = new Date().toISOString();
  const dateStamp = exportedAt.slice(0, 10);
  const filename = sanitizeFilename(`arkhe-audit-${dateStamp}.${format}`);
  const integrity = auditIntegrity();
  const total = countFilteredEvents(filters);
  const activeFilters = {
    q: filters.q,
    actor: filters.actor,
    action: filters.action,
    from: filters.from,
    to: filters.to,
    order: filters.order,
  };

  const encoder = new TextEncoder();
  const iterator = iterateEvents(filters, 500);

  let contentType;
  let stream;

  if (format === 'csv') {
    contentType = 'text/csv; charset=utf-8';
    const header = 'seq,at,actor,action,action_label,document_id,previous,hash,details\r\n';
    let sentHeader = false;
    stream = new ReadableStream({
      pull(controller) {
        if (!sentHeader) {
          sentHeader = true;
          controller.enqueue(encoder.encode(header));
          return;
        }
        const next = iterator.next();
        if (next.done) {
          controller.close();
          return;
        }
        let chunk = '';
        for (const row of next.value) {
          chunk += formatCsvRow(row);
        }
        controller.enqueue(encoder.encode(chunk));
      },
    });
  } else if (format === 'jsonl') {
    contentType = 'application/x-ndjson; charset=utf-8';
    stream = new ReadableStream({
      pull(controller) {
        const next = iterator.next();
        if (next.done) {
          controller.close();
          return;
        }
        let chunk = '';
        for (const row of next.value) {
          chunk += JSON.stringify({
            seq: row.seq,
            previous: row.previous,
            hash: row.hash,
            event: row.event,
            actionLabel: auditActionLabel(row.event?.action ?? ''),
          }) + '\n';
        }
        controller.enqueue(encoder.encode(chunk));
      },
    });
  } else {
    contentType = 'application/json; charset=utf-8';
    const preamble = JSON.stringify({
      format: 'arkhe-intra/audit-export/v1',
      exportedAt,
      filters: activeFilters,
      total,
      auditIntegrity: integrity,
      scope: 'Trilha de auditoria local encadeada por BLAKE3; não representa admissão no WormGraph.',
      events: [],
    });
    const prefix = preamble.slice(0, -2); // strip "]}"
    let sentPrefix = false;
    let firstItem = true;
    stream = new ReadableStream({
      pull(controller) {
        if (!sentPrefix) {
          sentPrefix = true;
          controller.enqueue(encoder.encode(prefix));
          return;
        }
        const next = iterator.next();
        if (next.done) {
          controller.enqueue(encoder.encode(']}'));
          controller.close();
          return;
        }
        let chunk = '';
        for (const row of next.value) {
          const item = JSON.stringify({
            seq: row.seq,
            previous: row.previous,
            hash: row.hash,
            event: row.event,
            actionLabel: auditActionLabel(row.event?.action ?? ''),
          });
          chunk += (firstItem ? '' : ',') + item;
          firstItem = false;
        }
        controller.enqueue(encoder.encode(chunk));
      },
    });
  }

  return new Response(stream, {
    status: 200,
    headers: {
      'Content-Type': contentType,
      'Content-Disposition': `attachment; filename="${filename}"`,
      'Cache-Control': 'no-store',
    },
  });
}
