import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  createReadStream,
  existsSync,
  mkdirSync,
  openSync,
  readSync,
  writeSync,
  closeSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { Readable } from 'node:stream';
import { local } from './paths.mjs';
import { createDigestHasher, digest, verifySignature } from './crypto.mjs';
import {
  db,
  transaction,
  appendEvent,
  countFilteredEvents,
  normalizeAuditFilters,
  queryEventsChunk,
} from './store.mjs';
import { demand, Fault } from './documents.mjs';
import {
  purgeExpiredIntraIdentityRecords,
  redactPiiText,
  redactPiiValue,
} from './lgpd-retention.mjs';

export const AUDIT_EXPORT_TTL_MS = 24 * 60 * 60 * 1000;
export const AUDIT_EXPORT_FORMATS = new Set(['csv', 'jsonl', 'bundle-json']);
export const AUDIT_BUNDLE_FORMAT = 'arkhe-intra/audit-bundle/v1';
export const AUDIT_BUNDLE_MANIFEST_DOMAIN = 'arkhe-intra/audit-bundle-manifest/v1';
export const AUDIT_BUNDLE_SIGNATURE_DOMAIN = 'arkhe-intra/audit-bundle-signature/v1';
const GENESIS_HASH = '0'.repeat(64);
const CHUNK_SIZE = 250;

export const AUDIT_ACTION_NAMES = {
  created: 'Minuta criada',
  edited: 'Rascunho editado',
  submit: 'Enviado à revisão',
  review: 'Revisão assinada',
  request_changes: 'Ajustes solicitados',
  approve: 'Aprovação assinada',
  'anchor-intent': 'Ancoragem iniciada',
  published: 'Documento publicado',
  'audit-exported': 'Auditoria exportada',
  'native-draft-pending': 'Rascunho nativo pendente',
  'native-draft-recorded': 'Rascunho nativo registrado',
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
  development_started: 'Desenvolvimento iniciado',
  development_finished: 'Testes concluídos',
  development_approved: 'Exportação aprovada',
  development_rejected: 'Proposta rejeitada',
  preview_admitted: 'Prévia admitida',
  evaluation_baseline_frozen: 'Baseline congelado',
  evaluation_baseline_measured: 'Baseline medido',
  evaluation_baseline_replayed: 'Baseline reproduzido',
  evaluation_cycle_measured: 'Capacidades comparadas',
  evaluation_promote: 'Candidato promovido no estudo',
  evaluation_rollback: 'Rollback do estudo',
  'enterprise-profile-confirmed': 'Perfil empresarial confirmado',
  'enterprise-representation-declared': 'Representação declarada',
  'pix-receipt-evaluated': 'Recibo Pix avaliado',
};

export function auditActionLabel(action) {
  return AUDIT_ACTION_NAMES[action] || action;
}

export function exportDirectory() {
  const dir = resolve(local, 'audit-exports');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function safeExportFilePath(filePath) {
  if (!filePath || typeof filePath !== 'string') return null;
  const dir = exportDirectory();
  const resolved = resolve(filePath);
  if (!resolved.startsWith(dir + sep)) return null;
  return resolved;
}

function unlinkSafe(filePath) {
  const safe = safeExportFilePath(filePath);
  if (!safe) return;
  try {
    if (existsSync(safe)) unlinkSync(safe);
  } catch {
    // Ignore already-removed temporary files during cleanup.
  }
}

export function escapeCsvCell(value) {
  let text = value == null ? '' : String(value);
  if (/^[\t\r]*[=+\-@]/.test(text)) {
    text = "'" + text;
  }
  if (/[",\r\n]/.test(text) || text.startsWith(' ') || text.endsWith(' ')) {
    return '"' + text.replace(/"/g, '""') + '"';
  }
  return text;
}

export function formatCsvRow(values) {
  return values.map(escapeCsvCell).join(',') + '\r\n';
}

export function auditBundleSignatureStatement(jobId, manifestDigest, actorId) {
  return JSON.stringify({
    domain: AUDIT_BUNDLE_SIGNATURE_DOMAIN,
    jobId,
    manifestDigest,
    actorId,
  });
}

let initialized = false;
let workerRunning = false;
let cleanupTimer = null;

export function recoverInterruptedAuditExportJobs() {
  const connection = db();
  const interrupted = connection
    .prepare("SELECT id, file_path FROM audit_export_jobs WHERE status = 'running'")
    .all();
  if (interrupted.length > 0) {
    const stmt = connection.prepare(
      "UPDATE audit_export_jobs SET status = 'failed', error = ?, file_path = NULL, completed_at = ? WHERE id = ? AND status = 'running'",
    );
    const now = new Date().toISOString();
    for (const row of interrupted) {
      unlinkSafe(row.file_path);
      stmt.run('Exportação interrompida pelo reinício do servidor. Tente novamente.', now, row.id);
    }
  }
  return interrupted.length;
}

export function cleanupExpiredAuditExports(nowMs = Date.now()) {
  const connection = db();
  const expired = connection
    .prepare('SELECT id, file_path FROM audit_export_jobs WHERE expires_at <= ? AND file_path IS NOT NULL')
    .all(nowMs);
  if (expired.length > 0) {
    const clearPath = connection.prepare('UPDATE audit_export_jobs SET file_path = NULL WHERE id = ?');
    for (const row of expired) {
      unlinkSafe(row.file_path);
      clearPath.run(row.id);
    }
  }
  const receipt = purgeExpiredIntraIdentityRecords(connection, nowMs);
  const purgedJobRows = receipt.tables.find(entry => entry.table === 'audit_export_jobs')?.deleted ?? 0;
  return expired.length + purgedJobRows;
}

function ensureInitialized() {
  if (initialized) return;
  initialized = true;
  recoverInterruptedAuditExportJobs();
  cleanupExpiredAuditExports();
  if (!cleanupTimer) {
    cleanupTimer = setInterval(() => {
      try {
        cleanupExpiredAuditExports();
      } catch {
        // Best-effort background cleanup.
      }
    }, 15 * 60 * 1000);
    cleanupTimer.unref();
  }
}

function requireOwner(user) {
  demand(user?.role === 'owner', 403, 'Exportação de auditoria exige governança.');
}

function formatExtension(format) {
  if (format === 'csv') return 'csv';
  if (format === 'jsonl') return 'jsonl';
  return 'json';
}

function buildFileName(jobId, format, createdAt) {
  const datePart = (createdAt || new Date().toISOString()).slice(0, 10);
  const shortId = jobId.slice(0, 8);
  return `arkhe-audit-${datePart}-${shortId}.${formatExtension(format)}`;
}

function projectJob(row, actorId = null) {
  const now = Date.now();
  const expired = row.expires_at <= now || (row.status === 'ready' && (!row.file_path || !existsSync(row.file_path)));
  const signature = row.signature_json ? JSON.parse(row.signature_json) : null;
  const signStatement =
    row.status === 'ready' && !expired && row.format === 'bundle-json' && row.digest && actorId
      ? auditBundleSignatureStatement(row.id, row.digest, actorId)
      : null;
  return {
    id: row.id,
    createdBy: row.created_by,
    format: row.format,
    filters: JSON.parse(row.filters_json),
    redactPii: Boolean(row.redact_pii),
    status: row.status,
    rowCount: row.row_count,
    totalRows: row.total_rows,
    processedRows: row.processed_rows,
    fileName: row.file_name,
    fileSize: row.file_size,
    digest: row.digest,
    signed: Boolean(row.signed),
    signature: signature
      ? {
          actorId: signature.actorId,
          signedAt: signature.signedAt,
        }
      : null,
    signStatement,
    error: row.error,
    createdAt: row.created_at,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    expiresAt: new Date(row.expires_at).toISOString(),
    expired,
    downloadable: row.status === 'ready' && !expired,
  };
}

function hasActiveFilter(filters) {
  return Boolean(filters.q || filters.actor || filters.action || filters.from || filters.to);
}

function nextTick() {
  return new Promise(resolveImmediate => setImmediate(resolveImmediate));
}

function prepareExportedEvent(item, redactPii) {
  if (!redactPii) {
    return {
      event: item.event,
      value: item.value,
    };
  }
  const rawEvent = item.event ?? {};
  const redactedEvent = {
    ...rawEvent,
    ...(typeof rawEvent.actor === 'string' ? { actor: redactPiiText(rawEvent.actor).text } : {}),
    ...(typeof rawEvent.documentId === 'string' ? { documentId: redactPiiText(rawEvent.documentId).text } : {}),
    ...(rawEvent.details !== undefined ? { details: redactPiiValue(rawEvent.details) } : {}),
  };
  return {
    event: redactedEvent,
    value: JSON.stringify(redactedEvent),
  };
}

async function runExportJob(row) {
  const connection = db();
  const startedAt = new Date().toISOString();
  const filters = JSON.parse(row.filters_json);
  const redactPii = Boolean(row.redact_pii);
  const ext = formatExtension(row.format);
  const dir = exportDirectory();
  const tempPath = join(dir, `${row.id}.${ext}.tmp`);
  const eventsTempPath = join(dir, `${row.id}.${ext}.events.tmp`);
  const finalPath = join(dir, `${row.id}.${ext}`);

  connection
    .prepare("UPDATE audit_export_jobs SET status = 'running', started_at = ?, processed_rows = 0, error = NULL WHERE id = ?")
    .run(startedAt, row.id);

  let fd = null;
  let eventsFd = null;
  try {
    let afterSeq = 0;
    let processed = 0;

    if (row.format === 'csv' || row.format === 'jsonl') {
      fd = openSync(tempPath, 'w', 0o600);
      chmodSync(tempPath, 0o600);
      const hasher = createDigestHasher();
      let fileSize = 0;
      const writeHashedChunk = text => {
        const chunkBytes = Buffer.from(text, 'utf8');
        if (chunkBytes.length === 0) return;
        writeSync(fd, chunkBytes);
        hasher.update(chunkBytes);
        fileSize += chunkBytes.length;
      };

      if (row.format === 'csv') {
        writeHashedChunk(
          formatCsvRow([
            'seq',
            'at',
            'actor',
            'action',
            'action_label',
            'document_id',
            'previous',
            'hash',
            'details',
          ]),
        );
      }

      for (;;) {
        const chunk = queryEventsChunk(filters, {
          afterSeq,
          maxSeq: row.snapshot_seq,
          limit: CHUNK_SIZE,
        });
        if (chunk.length === 0) break;

        let buffer = '';
        for (const item of chunk) {
          const { event } = prepareExportedEvent(item, redactPii);
          const actionLabel = auditActionLabel(event.action);
          if (row.format === 'csv') {
            buffer += formatCsvRow([
              item.seq,
              event.at ?? '',
              event.actor ?? '',
              event.action ?? '',
              actionLabel,
              event.documentId ?? '',
              item.previous,
              item.hash,
              JSON.stringify(event.details ?? {}),
            ]);
          } else {
            buffer +=
              JSON.stringify({
                seq: item.seq,
                previous: item.previous,
                hash: item.hash,
                actionLabel,
                event,
              }) + '\n';
          }
          afterSeq = item.seq;
          processed += 1;
        }
        writeHashedChunk(buffer);
        connection
          .prepare('UPDATE audit_export_jobs SET processed_rows = ? WHERE id = ?')
          .run(processed, row.id);
        await nextTick();
      }
      closeSync(fd);
      fd = null;
      renameSync(tempPath, finalPath);
      chmodSync(finalPath, 0o600);

      const fileDigest = hasher.digestHex();
      const completedAt = new Date().toISOString();
      connection
        .prepare(
          "UPDATE audit_export_jobs SET status = 'ready', row_count = ?, processed_rows = ?, file_path = ?, file_size = ?, digest = ?, completed_at = ? WHERE id = ?",
        )
        .run(processed, processed, finalPath, fileSize, fileDigest, completedAt, row.id);
      return;
    }

    // bundle-json: arkhe-intra/audit-bundle/v1 (streaming O(1) RAM)
    eventsFd = openSync(eventsTempPath, 'w', 0o600);
    chmodSync(eventsTempPath, 0o600);
    const eventsHasher = createDigestHasher();
    const writeEventsChunk = text => {
      const chunkBytes = Buffer.from(text, 'utf8');
      if (chunkBytes.length === 0) return;
      writeSync(eventsFd, chunkBytes);
      eventsHasher.update(chunkBytes);
    };

    writeEventsChunk('[');
    let first = null;
    let last = null;
    let prevSeq = null;
    let contiguous = !hasActiveFilter(filters);

    for (;;) {
      const chunk = queryEventsChunk(filters, {
        afterSeq,
        maxSeq: row.snapshot_seq,
        limit: CHUNK_SIZE,
      });
      if (chunk.length === 0) break;

      let buffer = '';
      for (const item of chunk) {
        const { event, value } = prepareExportedEvent(item, redactPii);
        const exportedEntry = {
          seq: item.seq,
          previous: item.previous,
          hash: item.hash,
          value,
          actionLabel: auditActionLabel(event.action),
          event,
        };
        if (first === null) {
          first = { seq: item.seq, previous: item.previous };
        }
        if (contiguous && prevSeq !== null && item.seq !== prevSeq + 1) {
          contiguous = false;
        }
        prevSeq = item.seq;
        last = { seq: item.seq, hash: item.hash };

        if (processed > 0) buffer += ',';
        buffer += JSON.stringify(exportedEntry);
        afterSeq = item.seq;
        processed += 1;
      }
      writeEventsChunk(buffer);
      connection
        .prepare('UPDATE audit_export_jobs SET processed_rows = ? WHERE id = ?')
        .run(processed, row.id);
      await nextTick();
    }
    writeEventsChunk(']');
    closeSync(eventsFd);
    eventsFd = null;

    const headRow =
      row.snapshot_seq > 0
        ? connection.prepare('SELECT seq, hash FROM events WHERE seq <= ? ORDER BY seq DESC LIMIT 1').get(row.snapshot_seq)
        : null;

    const eventsDigest = eventsHasher.digestHex();
    const manifest = {
      domain: AUDIT_BUNDLE_MANIFEST_DOMAIN,
      jobId: row.id,
      exportedAt: row.created_at,
      exportedBy: row.created_by,
      filters,
      ...(redactPii ? { redactedPii: true } : {}),
      eventCount: processed,
      chain: {
        genesisHash: GENESIS_HASH,
        firstSeq: first ? first.seq : null,
        lastSeq: last ? last.seq : null,
        firstPreviousHash: first ? first.previous : GENESIS_HASH,
        lastHash: last ? last.hash : null,
        chainHeadSeq: headRow ? headRow.seq : 0,
        chainHeadHash: headRow ? headRow.hash : GENESIS_HASH,
        contiguous,
      },
      eventsDigest,
    };
    const manifestDigest = digest(JSON.stringify(manifest));
    const scopeText =
      'Pacote verificável de auditoria local (BLAKE3 + assinatura opcional Ed25519). Não comprova ancoragem externa ou ausência de truncamento após o último evento sem raiz externa confiável.';

    fd = openSync(tempPath, 'w', 0o600);
    chmodSync(tempPath, 0o600);
    let fileSize = 0;
    const writeBundleChunk = chunk => {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      if (bytes.length === 0) return;
      writeSync(fd, bytes);
      fileSize += bytes.length;
    };

    writeBundleChunk(
      `{"format":${JSON.stringify(AUDIT_BUNDLE_FORMAT)},"manifest":${JSON.stringify(manifest)},"manifestDigest":${JSON.stringify(manifestDigest)},"events":`,
    );

    eventsFd = openSync(eventsTempPath, 'r');
    const copyBuf = Buffer.allocUnsafe(64 * 1024);
    for (;;) {
      const bytesRead = readSync(eventsFd, copyBuf, 0, copyBuf.length, null);
      if (bytesRead === 0) break;
      writeBundleChunk(copyBuf.subarray(0, bytesRead));
    }
    closeSync(eventsFd);
    eventsFd = null;
    unlinkSafe(eventsTempPath);

    writeBundleChunk(`,"signature":null,"scope":${JSON.stringify(scopeText)}}\n`);
    closeSync(fd);
    fd = null;
    renameSync(tempPath, finalPath);
    chmodSync(finalPath, 0o600);

    const completedAt = new Date().toISOString();
    connection
      .prepare(
        "UPDATE audit_export_jobs SET status = 'ready', row_count = ?, processed_rows = ?, file_path = ?, file_size = ?, digest = ?, completed_at = ? WHERE id = ?",
      )
      .run(processed, processed, finalPath, fileSize, manifestDigest, completedAt, row.id);
  } catch (error) {
    if (eventsFd !== null) {
      try {
        closeSync(eventsFd);
      } catch {
        // Ignore close errors.
      }
    }
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
    unlinkSafe(eventsTempPath);
    unlinkSafe(tempPath);
    unlinkSafe(finalPath);
    connection
      .prepare("UPDATE audit_export_jobs SET status = 'failed', error = ?, file_path = NULL, completed_at = ? WHERE id = ?")
      .run('Falha ao gerar o arquivo de exportação.', new Date().toISOString(), row.id);
    if (process.env.ARKHE_DEBUG_AUDIT_EXPORTS === '1') {
      console.error('[audit-exports] job failed:', error);
    }
  }
}

export function scheduleAuditExportProcessing() {
  if (workerRunning) return;
  workerRunning = true;
  setImmediate(async () => {
    try {
      for (;;) {
        const next = db()
          .prepare("SELECT * FROM audit_export_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1")
          .get();
        if (!next) break;
        await runExportJob(next);
      }
    } finally {
      workerRunning = false;
      const remaining = db()
        .prepare("SELECT 1 FROM audit_export_jobs WHERE status = 'queued' LIMIT 1")
        .get();
      if (remaining) scheduleAuditExportProcessing();
    }
  });
}

/**
 * Cria um job assíncrono de exportação de auditoria.
 *
 * @param {{ id: string, role: string }} user
 * @param {{ format?: string, filters?: Record<string, unknown>, redactPii?: boolean }} [input]
 */
export function createAuditExportJob(user, input = {}) {
  requireOwner(user);
  ensureInitialized();
  cleanupExpiredAuditExports();

  const format = typeof input?.format === 'string' ? input.format.trim() : 'bundle-json';
  demand(AUDIT_EXPORT_FORMATS.has(format), 400, 'Formato de exportação inválido. Use bundle-json, csv ou jsonl.');

  const filters = normalizeAuditFilters(input?.filters ?? input ?? {});
  const redactPii = Boolean(input?.redactPii ?? false);
  const id = randomUUID();
  const createdAt = new Date().toISOString();
  const expiresAt = Date.now() + AUDIT_EXPORT_TTL_MS;
  const fileName = buildFileName(id, format, createdAt);

  const row = transaction(() => {
    const connection = db();
    const snapshotSeq = connection.prepare('SELECT COALESCE(MAX(seq), 0) AS maxSeq FROM events').get().maxSeq;
    const totalRows = countFilteredEvents(filters, { maxSeq: snapshotSeq });
    connection
      .prepare(
        `INSERT INTO audit_export_jobs(
          id, created_by, format, filters_json, redact_pii, snapshot_seq, status,
          row_count, total_rows, processed_rows, file_name, created_at, expires_at
        ) VALUES(?, ?, ?, ?, ?, ?, 'queued', 0, ?, 0, ?, ?, ?)`,
      )
      .run(id, user.id, format, JSON.stringify(filters), redactPii ? 1 : 0, snapshotSeq, totalRows, fileName, createdAt, expiresAt);

    appendEvent(user.id, 'audit-exported', `audit-export:${id}`, {
      jobId: id,
      format,
      filters,
      redactPii,
      snapshotSeq,
      totalRows,
    });

    return connection.prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(id);
  });

  scheduleAuditExportProcessing();
  return projectJob(row, user.id);
}

export function listAuditExportJobs(user, options = {}) {
  requireOwner(user);
  ensureInitialized();
  cleanupExpiredAuditExports();
  const limit = Math.max(1, Math.min(50, Math.floor(Number(options.limit) || 20)));
  const rows = db()
    .prepare('SELECT * FROM audit_export_jobs ORDER BY created_at DESC LIMIT ?')
    .all(limit);
  return { jobs: rows.map(row => projectJob(row, user.id)) };
}

export function getAuditExportJob(user, id) {
  requireOwner(user);
  ensureInitialized();
  cleanupExpiredAuditExports();
  const row = db().prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(id);
  demand(row, 404, 'Exportação de auditoria não encontrada.');
  return projectJob(row, user.id);
}

export function signAuditExportJob(user, id, input = {}) {
  requireOwner(user);
  ensureInitialized();
  cleanupExpiredAuditExports();

  const connection = db();
  const row = connection.prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(id);
  demand(row, 404, 'Exportação de auditoria não encontrada.');
  demand(row.format === 'bundle-json', 400, 'Apenas pacotes verificáveis (JSON) podem ser assinados.');
  demand(row.status === 'ready', 409, 'A exportação precisa estar concluída antes da assinatura.');
  demand(row.expires_at > Date.now(), 410, 'Esta exportação expirou. Gere um novo pacote.');

  const safePath = safeExportFilePath(row.file_path);
  demand(safePath && existsSync(safePath), 410, 'Arquivo de exportação expirado ou indisponível.');

  const statement = auditBundleSignatureStatement(row.id, row.digest, user.id);
  demand(
    verifySignature(statement, input?.signature, user.publicKey),
    422,
    'Assinatura Ed25519 inválida para a chave de governança cadastrada.',
  );

  const signatureRecord = {
    actorId: user.id,
    publicKey: user.publicKey,
    statement,
    signature: input.signature,
    signedAt: new Date().toISOString(),
  };

  const bundle = JSON.parse(readFileSync(safePath, 'utf8'));
  bundle.signature = signatureRecord;
  const tempPath = safePath + '.sign.tmp';
  writeFileSync(tempPath, JSON.stringify(bundle, null, 2), { mode: 0o600 });
  chmodSync(tempPath, 0o600);
  renameSync(tempPath, safePath);
  chmodSync(safePath, 0o600);

  const size = statSync(safePath).size;
  connection
    .prepare('UPDATE audit_export_jobs SET signed = 1, signature_json = ?, file_size = ? WHERE id = ?')
    .run(JSON.stringify(signatureRecord), size, row.id);

  const updated = connection.prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(row.id);
  return projectJob(updated, user.id);
}

export function retryAuditExportJob(user, id) {
  requireOwner(user);
  ensureInitialized();
  const row = db().prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(id);
  demand(row, 404, 'Exportação de auditoria não encontrada.');
  demand(row.status === 'failed', 409, 'Somente exportações com falha podem ser reexecutadas.');
  return createAuditExportJob(user, {
    format: row.format,
    filters: JSON.parse(row.filters_json),
    redactPii: Boolean(row.redact_pii),
  });
}

/**
 * Lê um artefato pronto de exportação de auditoria para download (em buffer ou stream).
 *
 * @param {{ id: string, role: string }} user
 * @param {string} id
 * @param {{ stream?: boolean }} [options]
 */
export function readAuditExportDownload(user, id, options = {}) {
  requireOwner(user);
  ensureInitialized();
  cleanupExpiredAuditExports();

  const row = db().prepare('SELECT * FROM audit_export_jobs WHERE id = ?').get(id);
  demand(row, 404, 'Exportação de auditoria não encontrada.');
  if (row.expires_at <= Date.now()) {
    unlinkSafe(row.file_path);
    throw new Fault(410, 'Esta exportação expirou e foi removida automaticamente.');
  }
  demand(row.status === 'ready', 409, 'A exportação ainda não está pronta para download.');

  const safePath = safeExportFilePath(row.file_path);
  demand(safePath && existsSync(safePath), 410, 'Arquivo de exportação expirado ou indisponível.');

  const contentType =
    row.format === 'csv'
      ? 'text/csv; charset=utf-8'
      : row.format === 'jsonl'
        ? 'application/x-ndjson; charset=utf-8'
        : 'application/json; charset=utf-8';
  const useStream = options?.stream !== false;
  const size = statSync(safePath).size;
  const body = useStream ? Readable.toWeb(createReadStream(safePath)) : readFileSync(safePath);
  return {
    body,
    size,
    contentType,
    fileName: row.file_name || buildFileName(row.id, row.format, row.created_at),
  };
}
