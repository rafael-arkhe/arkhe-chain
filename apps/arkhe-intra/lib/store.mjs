import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { local } from './paths.mjs';
import { digest } from './crypto.mjs';
export { INTRA_IDENTITY_RETENTION_POLICIES, purgeExpiredIntraIdentityRecords } from './lgpd-retention.mjs';
let instance;
export function db() {
  if (instance) return instance;
  mkdirSync(local, { recursive: true });
  instance = new DatabaseSync(join(local, 'intra.sqlite'));
  try {
    const check = instance.prepare('PRAGMA integrity_check').all();
    if (check.length !== 1 || check[0].integrity_check !== 'ok') throw new Error('integrity');
  } catch { instance.close(); instance = undefined; throw new Error('SQLite integrity check failed; restore from a verified backup.'); }
  instance.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS documents_author_id ON documents(json_extract(value, '$.authorId'));
    DROP INDEX IF EXISTS documents_state;
    CREATE INDEX IF NOT EXISTS documents_state_author_id
      ON documents(json_extract(value, '$.state'), json_extract(value, '$.authorId'));
    CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS events_at ON events(json_extract(value, '$.at'));
    CREATE INDEX IF NOT EXISTS events_actor ON events(json_extract(value, '$.actor'));
    CREATE INDEX IF NOT EXISTS events_action ON events(json_extract(value, '$.action'));
    CREATE INDEX IF NOT EXISTS events_document_id ON events(json_extract(value, '$.documentId'));
    CREATE TRIGGER IF NOT EXISTS no_event_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TABLE IF NOT EXISTS audit_export_jobs(
      id TEXT PRIMARY KEY,
      created_by TEXT NOT NULL,
      format TEXT NOT NULL CHECK(format IN ('csv','jsonl','bundle-json')),
      filters_json TEXT NOT NULL,
      redact_pii INTEGER NOT NULL DEFAULT 0,
      snapshot_seq INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL CHECK(status IN ('queued','running','ready','failed')),
      row_count INTEGER NOT NULL DEFAULT 0,
      total_rows INTEGER NOT NULL DEFAULT 0,
      processed_rows INTEGER NOT NULL DEFAULT 0,
      file_name TEXT,
      file_path TEXT,
      file_size INTEGER,
      digest TEXT,
      signed INTEGER NOT NULL DEFAULT 0,
      signature_json TEXT,
      error TEXT,
      created_at TEXT NOT NULL,
      started_at TEXT,
      completed_at TEXT,
      expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS audit_export_jobs_created ON audit_export_jobs(created_at DESC);
    CREATE INDEX IF NOT EXISTS audit_export_jobs_status_expires ON audit_export_jobs(status, expires_at);
    CREATE INDEX IF NOT EXISTS audit_export_jobs_status_created ON audit_export_jobs(status, created_at ASC);
    CREATE INDEX IF NOT EXISTS audit_export_jobs_expires_file ON audit_export_jobs(expires_at) WHERE file_path IS NOT NULL;
    CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS login_attempts(subject TEXT PRIMARY KEY, count INTEGER NOT NULL, until_ms INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS login_attempts_expiry ON login_attempts(until_ms);
    CREATE TABLE IF NOT EXISTS credential_invitations(
      id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('author','reviewer')), challenge TEXT NOT NULL,
      created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at TEXT,
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','consumed','revoked','expired')),
      revoked_at TEXT, revoked_by TEXT);
    CREATE TABLE IF NOT EXISTS credential_requests(
      id TEXT PRIMARY KEY, invitation_id TEXT NOT NULL UNIQUE REFERENCES credential_invitations(id),
      email TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('author','reviewer')),
      public_key TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
      possession_statement TEXT NOT NULL, possession_signature TEXT NOT NULL,
      created_at TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected')),
      reviewed_by TEXT, reviewed_at TEXT, approval_statement TEXT, approval_signature TEXT);
    CREATE INDEX IF NOT EXISTS credential_requests_created ON credential_requests(created_at DESC);
    CREATE INDEX IF NOT EXISTS credential_requests_pending_email ON credential_requests(email) WHERE status='pending';
    CREATE INDEX IF NOT EXISTS credential_requests_pending_key ON credential_requests(public_key) WHERE status='pending';
    CREATE INDEX IF NOT EXISTS credential_requests_approved ON credential_requests(status) WHERE status = 'approved';
    CREATE INDEX IF NOT EXISTS credential_requests_status_ts ON credential_requests(status, reviewed_at, created_at);
    CREATE INDEX IF NOT EXISTS credential_invitations_created ON credential_invitations(created_at DESC);
    CREATE TABLE IF NOT EXISTS enrolled_accounts(id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE,
      public_key TEXT NOT NULL UNIQUE, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS account_state_meta(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL DEFAULT 0);
    INSERT OR IGNORE INTO account_state_meta(id, version) VALUES(1, 0);
    CREATE TRIGGER IF NOT EXISTS enrolled_accounts_version_insert AFTER INSERT ON enrolled_accounts BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TRIGGER IF NOT EXISTS enrolled_accounts_version_update AFTER UPDATE ON enrolled_accounts BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TRIGGER IF NOT EXISTS enrolled_accounts_version_delete AFTER DELETE ON enrolled_accounts BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TRIGGER IF NOT EXISTS credential_requests_version_insert AFTER INSERT ON credential_requests BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TRIGGER IF NOT EXISTS credential_requests_version_update AFTER UPDATE ON credential_requests BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TRIGGER IF NOT EXISTS credential_requests_version_delete AFTER DELETE ON credential_requests BEGIN UPDATE account_state_meta SET version = version + 1 WHERE id = 1; END;
    CREATE TABLE IF NOT EXISTS account_actions(id TEXT PRIMARY KEY, target_id TEXT NOT NULL, revision INTEGER NOT NULL, action TEXT NOT NULL, statement TEXT NOT NULL, payload TEXT NOT NULL, expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS account_actions_expires ON account_actions(expires);
    CREATE TABLE IF NOT EXISTS account_lifecycle(seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL, statement TEXT NOT NULL, signature TEXT NOT NULL, UNIQUE(account_id,revision));
    CREATE TRIGGER IF NOT EXISTS no_lifecycle_update BEFORE UPDATE ON account_lifecycle BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS no_lifecycle_delete BEFORE DELETE ON account_lifecycle BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TABLE IF NOT EXISTS account_recovery_grants(id TEXT PRIMARY KEY, target_id TEXT NOT NULL, revision INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE, challenge TEXT NOT NULL, expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS account_recovery_grants_expires ON account_recovery_grants(expires);
    DROP INDEX IF EXISTS account_recovery_grants_target;
    CREATE INDEX IF NOT EXISTS account_recovery_grants_unconsumed_target ON account_recovery_grants(target_id) WHERE consumed = 0;
    CREATE TABLE IF NOT EXISTS account_recovery_requests(id TEXT PRIMARY KEY, grant_id TEXT NOT NULL UNIQUE, target_id TEXT NOT NULL, revision INTEGER NOT NULL, public_key TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, proof TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending');
    CREATE INDEX IF NOT EXISTS account_recovery_requests_status ON account_recovery_requests(status);
    CREATE INDEX IF NOT EXISTS account_recovery_requests_pending ON account_recovery_requests(status) WHERE status='pending';
    CREATE INDEX IF NOT EXISTS account_recovery_requests_non_pending ON account_recovery_requests(status, grant_id) WHERE status != 'pending';
    CREATE TABLE IF NOT EXISTS api_keys(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, seat TEXT NOT NULL, display_name TEXT NOT NULL,
      key_prefix TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active','rotating','revoked')),
      created_at TEXT NOT NULL, expires_at TEXT, grace_expires_at TEXT, revoked_at TEXT, last_used_at TEXT, rotated_to_key_id TEXT);
    CREATE INDEX IF NOT EXISTS api_keys_tenant_created ON api_keys(tenant_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS account_totp(
      user_id TEXT PRIMARY KEY,
      secret TEXT NOT NULL,
      pending_secret TEXT,
      algorithm TEXT NOT NULL DEFAULT 'SHA1' CHECK(algorithm IN ('SHA1','SHA256')),
      digits INTEGER NOT NULL DEFAULT 6 CHECK(digits IN (6, 8)),
      period INTEGER NOT NULL DEFAULT 30 CHECK(period >= 15 AND period <= 120),
      enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
      last_used_step INTEGER,
      enrolled_at TEXT,
      verified_at TEXT,
      updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS auth_login_history(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      origin TEXT,
      logged_in_at TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS auth_login_history_user ON auth_login_history(user_id, id DESC);
    CREATE INDEX IF NOT EXISTS auth_login_history_logged_in_at ON auth_login_history(logged_in_at);
    CREATE TABLE IF NOT EXISTS security_alerts(
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
      user_id TEXT,
      email TEXT,
      message TEXT NOT NULL,
      detected_at TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      origin TEXT,
      metadata_json TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS security_alerts_detected ON security_alerts(detected_at DESC);
    CREATE INDEX IF NOT EXISTS security_alerts_user ON security_alerts(user_id, detected_at DESC);`);
  const auditExportColumns = new Set(
    instance.prepare('PRAGMA table_info(audit_export_jobs)').all().map(col => col.name),
  );
  if (!auditExportColumns.has('redact_pii')) {
    instance.exec('ALTER TABLE audit_export_jobs ADD COLUMN redact_pii INTEGER NOT NULL DEFAULT 0');
  }
  const invitationColumns = new Set(
    instance.prepare('PRAGMA table_info(credential_invitations)').all().map(col => col.name),
  );
  if (!invitationColumns.has('status')) {
    instance.exec("ALTER TABLE credential_invitations ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'");
  }
  if (!invitationColumns.has('revoked_at')) {
    instance.exec('ALTER TABLE credential_invitations ADD COLUMN revoked_at TEXT');
  }
  if (!invitationColumns.has('revoked_by')) {
    instance.exec('ALTER TABLE credential_invitations ADD COLUMN revoked_by TEXT');
  }
  instance.exec(`
    UPDATE credential_invitations SET status='consumed' WHERE consumed_at IS NOT NULL AND status='pending';
    UPDATE credential_invitations SET status='revoked' WHERE consumed_at IS NULL AND expires_at=0 AND status='pending';
    CREATE INDEX IF NOT EXISTS credential_invitations_status ON credential_invitations(status, created_at DESC);
  `);
  return instance;
}
const initializedSchemas = new WeakMap();
/**
 * Executa a inicialização idempotente de schema no máximo uma vez por par
 * `(connection, key)`. Quando `connection.isTransaction` está ativo, executa
 * `fn(connection)` sem marcar a chave como concluída para manter segurança sob
 * `ROLLBACK`.
 *
 * @param {import('node:sqlite').DatabaseSync} connection
 * @param {string} key
 * @param {(connection: import('node:sqlite').DatabaseSync) => void} fn
 * @returns {boolean} `true` quando `fn` foi executada; `false` quando já estava inicializada.
 */
export function runSchemaInitOnce(connection, key, fn) {
  if (!connection || typeof connection !== 'object') {
    throw new TypeError('runSchemaInitOnce requer uma conexão SQLite válida.');
  }
  if (typeof key !== 'string' || key.length === 0) {
    throw new TypeError('runSchemaInitOnce requer uma chave de schema não vazia.');
  }
  if (typeof fn !== 'function') {
    throw new TypeError('runSchemaInitOnce requer uma função de inicialização.');
  }
  if (initializedSchemas.get(connection)?.has(key)) return false;
  fn(connection);
  if (!connection.isTransaction) {
    let completed = initializedSchemas.get(connection);
    if (!completed) {
      completed = new Set();
      initializedSchemas.set(connection, completed);
    }
    completed.add(key);
  }
  return true;
}
const sleeper = new Int32Array(new SharedArrayBuffer(4));
export const sqliteBusy = error => error?.errcode === 5 || (error?.errcode & 255) === 5 || error?.code === 'SQLITE_BUSY';
// Retry only lock acquisition: never replay a callback with application side effects.
export function transaction(fn) {
  const connection = db();
  for (let attempt = 0;; attempt++) {
    try { connection.exec('BEGIN IMMEDIATE'); break; }
    catch (error) {
      if (!sqliteBusy(error) || attempt >= 2) throw error;
      Atomics.wait(sleeper, 0, 0, 20 * 2 ** attempt + Math.floor(Math.random() * 20));
    }
  }
  try { const result = fn(); if (result?.then) throw new TypeError('SQLite transaction callback must be synchronous'); connection.exec('COMMIT'); return result; }
  catch (error) { if (connection.isTransaction) connection.exec('ROLLBACK'); throw error; }
}
export function readiness() {
  const connection = db();
  return connection.prepare('SELECT 1 AS ok').get().ok === 1 && connection.prepare('PRAGMA foreign_keys').get().foreign_keys === 1;
}
export function getDocument(id) { const row = db().prepare('SELECT value FROM documents WHERE id=?').get(id); return row ? JSON.parse(row.value) : null; }
export function documents() { return db().prepare('SELECT value FROM documents ORDER BY rowid DESC').all().map(row => JSON.parse(row.value)); }
export function saveDocument(value) { db().prepare('INSERT INTO documents(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(value.id, JSON.stringify(value)); }
export function appendEvent(actor, action, documentId, details = {}) {
  const previous = db().prepare('SELECT hash FROM events ORDER BY seq DESC LIMIT 1').get()?.hash || '0'.repeat(64);
  const value = JSON.stringify({ at: new Date().toISOString(), actor, action, documentId, details });
  const hash = digest(previous + '\n' + value);
  db().prepare('INSERT INTO events(value,previous,hash) VALUES(?,?,?)').run(value, previous, hash);
}
const GENESIS_HASH = '0'.repeat(64);
const ALLOWED_HASH_CHAIN_TARGETS = Object.freeze({
  events: 'value',
  gov_events: 'payload',
});

/**
 * Contrato de fábrica para verificadores incrementais de integridade de cadeia
 * de hashes por watermark em tabelas append-only permitidas (`events`, `gov_events`).
 *
 * @param {{ table: 'events' | 'gov_events', payloadColumn: 'value' | 'payload', genesisHash?: string, hashFn?: (input: string) => string }} options
 * @returns {(connection?: import('node:sqlite').DatabaseSync) => boolean}
 */
export function createHashChainIntegrityChecker({
  table,
  payloadColumn,
  genesisHash = GENESIS_HASH,
  hashFn = digest,
} = {}) {
  if (typeof table !== 'string' || !Object.hasOwn(ALLOWED_HASH_CHAIN_TARGETS, table)) {
    throw new RangeError(`Tabela de cadeia de hashes não permitida: ${String(table)}`);
  }
  if (typeof payloadColumn !== 'string' || ALLOWED_HASH_CHAIN_TARGETS[table] !== payloadColumn) {
    throw new RangeError(`Coluna de payload inválida para ${table}: ${String(payloadColumn)}`);
  }
  if (typeof genesisHash !== 'string' || genesisHash.length === 0) {
    throw new TypeError('genesisHash deve ser uma string não vazia.');
  }
  if (typeof hashFn !== 'function') {
    throw new TypeError('hashFn deve ser uma função.');
  }
  const watermarks = new WeakMap();
  const statsSql = `SELECT COUNT(*) AS count, COALESCE(MAX(seq), 0) AS maxSeq FROM ${table}`;
  const rowsSql = `SELECT seq, previous, ${payloadColumn} AS payload, hash FROM ${table} WHERE seq > ? ORDER BY seq`;

  return function checkHashChainIntegrity(connection = db()) {
    const stats = connection.prepare(statsSql).get();
    const cached = watermarks.get(connection);
    let startSeq = 0;
    let checkedCount = 0;
    let previous = genesisHash;
    const canResume = Boolean(cached && cached.valid && stats.count >= cached.count && stats.maxSeq >= cached.seq);
    if (canResume) {
      if (stats.count === cached.count && stats.maxSeq === cached.seq) return true;
      startSeq = cached.seq;
      checkedCount = cached.count;
      previous = cached.hash;
    } else if (cached && !connection.isTransaction) {
      watermarks.delete(connection);
    }
    let rows = connection.prepare(rowsSql).all(startSeq);
    if (canResume && rows.length !== stats.count - checkedCount) {
      startSeq = 0;
      checkedCount = 0;
      previous = genesisHash;
      if (!connection.isTransaction) watermarks.delete(connection);
      rows = connection.prepare(rowsSql).all(0);
    }
    let lastSeq = startSeq;
    for (const row of rows) {
      if (row.previous !== previous || hashFn(previous + '\n' + row.payload) !== row.hash) {
        if (!connection.isTransaction) watermarks.delete(connection);
        return false;
      }
      previous = row.hash;
      lastSeq = row.seq;
    }
    if (!connection.isTransaction) {
      watermarks.set(connection, { seq: lastSeq, count: stats.count, hash: previous, valid: true });
    }
    return true;
  };
}
const checkEventsIntegrity = createHashChainIntegrityChecker({
  table: 'events',
  payloadColumn: 'value',
  genesisHash: GENESIS_HASH,
});
const DOCUMENT_PREVIEW_SELECT = `SELECT
  json_extract(value, '$.id') AS id,
  json_extract(value, '$.revision') AS revision,
  json_extract(value, '$.title') AS title,
  json_extract(value, '$.department') AS department,
  substr(json_extract(value, '$.body'), 1, 160) AS body,
  json_extract(value, '$.authorId') AS authorId,
  json_extract(value, '$.state') AS state,
  json_extract(value, '$.createdAt') AS createdAt,
  json_extract(value, '$.publishedAt') AS publishedAt,
  json_extract(value, '$.digest') AS digest,
  json_array_length(value, '$.signatures') AS signatureCount,
  CASE WHEN json_extract(value, '$.receipt') IS NOT NULL THEN 1 ELSE 0 END AS hasReceipt
FROM documents`;

function projectSummaryRow(row) {
  const doc = {
    id: row.id,
    revision: row.revision,
    title: row.title,
    department: row.department,
    body: row.body ?? '',
    authorId: row.authorId,
    state: row.state,
    createdAt: row.createdAt,
    digest: row.digest,
    signatureCount: row.signatureCount ?? 0,
    hasReceipt: Boolean(row.hasReceipt),
  };
  if (row.publishedAt != null) doc.publishedAt = row.publishedAt;
  return doc;
}

function readableDocumentFilter(user) {
  if (!user) return null;
  if (user.role === 'owner') return { where: '', params: [] };
  if (user.role === 'reviewer') {
    return {
      where: `WHERE json_extract(value, '$.authorId') = ? OR COALESCE(json_extract(value, '$.state'), '') != 'draft'`,
      params: [user.id],
    };
  }
  return { where: `WHERE json_extract(value, '$.authorId') = ?`, params: [user.id] };
}

function pendingTaskFilter(user) {
  if (!user) return null;
  if (user.role === 'author') {
    return {
      where: `WHERE json_extract(value, '$.authorId') = ? AND json_extract(value, '$.state') IN ('draft', 'changes_requested')`,
      params: [user.id],
    };
  }
  if (user.role === 'reviewer') {
    return {
      where: `WHERE json_extract(value, '$.state') = 'review' AND COALESCE(json_extract(value, '$.authorId'), '') != ?`,
      params: [user.id],
    };
  }
  if (user.role === 'owner') {
    return {
      where: `WHERE json_extract(value, '$.state') IN ('reviewed', 'approved', 'anchoring') AND (json_extract(value, '$.state') != 'reviewed' OR NOT EXISTS (SELECT 1 FROM json_each(documents.value, '$.signatures') WHERE json_extract(json_each.value, '$.actorId') = ?))`,
      params: [user.id],
    };
  }
  return null;
}

export function documentCounts(user) {
  if (!user) return { documents: 0, published: 0, pending: 0 };
  const connection = db();
  let total = 0;
  let published = 0;
  if (user.role === 'owner') {
    total = connection.prepare('SELECT COUNT(*) AS count FROM documents').get().count;
    published = connection.prepare(`SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.state') = 'published'`).get().count;
  } else if (user.role === 'reviewer') {
    const allCount = connection.prepare('SELECT COUNT(*) AS count FROM documents').get().count;
    const hiddenDrafts = connection.prepare(`SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.state') = 'draft' AND COALESCE(json_extract(value, '$.authorId'), '') != ?`).get(user.id).count;
    total = allCount - hiddenDrafts;
    published = connection.prepare(`SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.state') = 'published'`).get().count;
  } else {
    total = connection.prepare(`SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.authorId') = ?`).get(user.id).count;
    published = connection.prepare(`SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.authorId') = ? AND json_extract(value, '$.state') = 'published'`).get(user.id).count;
  }
  const taskFilter = pendingTaskFilter(user);
  const pending = taskFilter
    ? connection.prepare(`SELECT COUNT(*) AS count FROM documents ${taskFilter.where}`).get(...taskFilter.params).count
    : 0;
  return { documents: total, published, pending };
}

function queryDocumentsByFilter(filter, options = {}) {
  if (!filter) return [];
  const connection = db();
  const limit = options?.limit != null ? Math.max(0, Math.floor(Number(options.limit))) : null;
  if (limit !== null) {
    if (limit === 0) return [];
    const sql = `${DOCUMENT_PREVIEW_SELECT} ${filter.where} ORDER BY rowid DESC LIMIT ?`;
    return connection.prepare(sql).all(...filter.params, limit).map(projectSummaryRow);
  }
  const sql = `SELECT value FROM documents ${filter.where} ORDER BY rowid DESC`;
  return connection.prepare(sql).all(...filter.params).map(row => JSON.parse(row.value));
}

export function documentSummaries(user, options = {}) {
  return queryDocumentsByFilter(readableDocumentFilter(user), options);
}

export function pendingTaskSummaries(user, options = {}) {
  return queryDocumentsByFilter(pendingTaskFilter(user), options);
}

export function eventCount() {
  return db().prepare('SELECT COUNT(*) AS count FROM events').get().count;
}
export function events() { return db().prepare('SELECT * FROM events ORDER BY seq').all().map(row => ({ ...row, event: JSON.parse(row.value) })); }

function escapeLike(value) {
  return value.replace(/[\\%_]/g, '\\$&');
}

function normalizeDateBound(raw, endOfDay = false) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    return `${trimmed}T${endOfDay ? '23:59:59.999Z' : '00:00:00.000Z'}`;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return '';
  return new Date(parsed).toISOString();
}

export function normalizeAuditFilters(input = {}) {
  const get = key => (typeof input?.get === 'function' ? input.get(key) : input?.[key]);
  const cleanStr = value => (typeof value === 'string' ? value.trim().slice(0, 200) : '');
  const q = cleanStr(get('q'));
  const actor = cleanStr(get('actor'));
  const action = cleanStr(get('action'));
  const from = normalizeDateBound(cleanStr(get('from')), false);
  const to = normalizeDateBound(cleanStr(get('to')), true);
  const rawOrder = cleanStr(get('order')).toLowerCase();
  const order = rawOrder === 'asc' ? 'asc' : 'desc';
  return { q, actor, action, from, to, order };
}

function buildEventWhere(filters = {}, extra = {}) {
  const clauses = [];
  const params = [];
  if (filters.actor) {
    clauses.push(`json_extract(value, '$.actor') = ?`);
    params.push(filters.actor);
  }
  if (filters.action) {
    clauses.push(`json_extract(value, '$.action') = ?`);
    params.push(filters.action);
  }
  if (filters.from) {
    clauses.push(`json_extract(value, '$.at') >= ?`);
    params.push(filters.from);
  }
  if (filters.to) {
    clauses.push(`json_extract(value, '$.at') <= ?`);
    params.push(filters.to);
  }
  if (filters.q) {
    const pattern = `%${escapeLike(filters.q)}%`;
    const searchClauses = [
      `CAST(seq AS TEXT) LIKE ? ESCAPE '\\'`,
      `LOWER(COALESCE(json_extract(value, '$.actor'), '')) LIKE LOWER(?) ESCAPE '\\'`,
      `LOWER(COALESCE(json_extract(value, '$.action'), '')) LIKE LOWER(?) ESCAPE '\\'`,
      `LOWER(COALESCE(json_extract(value, '$.documentId'), '')) LIKE LOWER(?) ESCAPE '\\'`,
      `LOWER(hash) LIKE LOWER(?) ESCAPE '\\'`,
      `LOWER(value) LIKE LOWER(?) ESCAPE '\\'`,
    ];
    params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    if (Array.isArray(filters.labelActions) && filters.labelActions.length > 0) {
      const placeholders = filters.labelActions.map(() => '?').join(', ');
      searchClauses.push(`json_extract(value, '$.action') IN (${placeholders})`);
      params.push(...filters.labelActions);
    }
    clauses.push(`(${searchClauses.join(' OR ')})`);
  }
  if (Number.isInteger(extra.maxSeq) && extra.maxSeq >= 0) {
    clauses.push('seq <= ?');
    params.push(extra.maxSeq);
  }
  if (Number.isInteger(extra.afterSeq) && extra.afterSeq > 0) {
    clauses.push('seq > ?');
    params.push(extra.afterSeq);
  }
  return {
    where: clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '',
    params,
  };
}

const auditSummaryCache = new WeakMap();
const compareBinary = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function formatAuditSummaryAndFacets(state) {
  return {
    facets: {
      actors: [...state.sortedActors],
      actions: [...state.sortedActions],
    },
    summary: {
      totalEvents: state.count,
      distinctDocuments: state.documentIds.size,
      latestAt: state.latestAt,
    },
  };
}

function rebuildAuditSummaryAndFacets(connection, stats) {
  if (stats.count === 0) {
    return {
      maxSeq: 0,
      count: 0,
      actors: new Set(),
      actions: new Set(),
      documentIds: new Set(),
      sortedActors: [],
      sortedActions: [],
      latestAt: null,
    };
  }
  const sortedActors = connection
    .prepare(`SELECT DISTINCT json_extract(value, '$.actor') AS actor FROM events WHERE json_extract(value, '$.actor') IS NOT NULL ORDER BY actor ASC`)
    .all()
    .map(row => row.actor);
  const sortedActions = connection
    .prepare(`SELECT DISTINCT json_extract(value, '$.action') AS action FROM events WHERE json_extract(value, '$.action') IS NOT NULL ORDER BY action ASC`)
    .all()
    .map(row => row.action);
  const documentIds = new Set(
    connection
      .prepare(`SELECT DISTINCT json_extract(value, '$.documentId') AS documentId FROM events WHERE json_extract(value, '$.documentId') IS NOT NULL AND instr(json_extract(value, '$.documentId'), ':') = 0`)
      .all()
      .map(row => row.documentId),
  );
  const latestAt = connection
    .prepare(`SELECT json_extract(value, '$.at') AS at FROM events ORDER BY seq DESC LIMIT 1`)
    .get()?.at ?? null;
  return {
    maxSeq: stats.maxSeq,
    count: stats.count,
    actors: new Set(sortedActors),
    actions: new Set(sortedActions),
    documentIds,
    sortedActors,
    sortedActions,
    latestAt,
  };
}

/**
 * Retorna facetas (`actors`, `actions`) e resumo (`totalEvents`,
 * `distinctDocuments`, `latestAt`) da tabela append-only `events` com cache
 * incremental por watermark `(connection, maxSeq, count)` em `WeakMap`.
 *
 * Invalida explicitamente o cache quando `connection.isTransaction` está ativo
 * ou quando há regressão/inconsistência em `count`/`maxSeq`.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection=db()]
 * @returns {{ facets: { actors: string[], actions: string[] }, summary: { totalEvents: number, distinctDocuments: number, latestAt: string | null } }}
 */
export function getAuditSummaryAndFacets(connection = db()) {
  if (!connection || typeof connection !== 'object') {
    throw new TypeError('getAuditSummaryAndFacets requer uma conexão SQLite válida.');
  }
  const stats = connection
    .prepare('SELECT COUNT(*) AS count, COALESCE(MAX(seq), 0) AS maxSeq FROM events')
    .get();
  if (connection.isTransaction) {
    auditSummaryCache.delete(connection);
    return formatAuditSummaryAndFacets(rebuildAuditSummaryAndFacets(connection, stats));
  }
  const cached = auditSummaryCache.get(connection);
  if (cached) {
    const regressed =
      stats.count < cached.count ||
      stats.maxSeq < cached.maxSeq ||
      (stats.count === cached.count && stats.maxSeq !== cached.maxSeq) ||
      (stats.count > cached.count && stats.maxSeq === cached.maxSeq);
    if (regressed) {
      auditSummaryCache.delete(connection);
    } else if (stats.count === cached.count && stats.maxSeq === cached.maxSeq) {
      return formatAuditSummaryAndFacets(cached);
    } else {
      const deltaRows = connection
        .prepare(
          `SELECT seq,
            json_extract(value, '$.actor') AS actor,
            json_extract(value, '$.action') AS action,
            json_extract(value, '$.documentId') AS documentId,
            json_extract(value, '$.at') AS at
          FROM events
          WHERE seq > ?
          ORDER BY seq ASC`,
        )
        .all(cached.maxSeq);
      if (deltaRows.length === stats.count - cached.count) {
        let actorsGrew = false;
        let actionsGrew = false;
        let lastSeq = cached.maxSeq;
        let latestAt = cached.latestAt;
        for (const row of deltaRows) {
          if (row.actor !== null && row.actor !== undefined && !cached.actors.has(row.actor)) {
            cached.actors.add(row.actor);
            actorsGrew = true;
          }
          if (row.action !== null && row.action !== undefined && !cached.actions.has(row.action)) {
            cached.actions.add(row.action);
            actionsGrew = true;
          }
          if (row.documentId !== null && row.documentId !== undefined && !String(row.documentId).includes(':')) {
            cached.documentIds.add(row.documentId);
          }
          latestAt = row.at ?? null;
          lastSeq = row.seq;
        }
        if (actorsGrew) cached.sortedActors = [...cached.actors].sort(compareBinary);
        if (actionsGrew) cached.sortedActions = [...cached.actions].sort(compareBinary);
        cached.maxSeq = lastSeq;
        cached.count = stats.count;
        cached.latestAt = latestAt;
        return formatAuditSummaryAndFacets(cached);
      }
      auditSummaryCache.delete(connection);
    }
  }
  const rebuilt = rebuildAuditSummaryAndFacets(connection, stats);
  auditSummaryCache.set(connection, rebuilt);
  return formatAuditSummaryAndFacets(rebuilt);
}

export function queryEvents(filters = {}, pagination = {}) {
  const connection = db();
  const { where, params } = buildEventWhere(filters);
  const direction = filters.order === 'asc' ? 'ASC' : 'DESC';
  const pageSize = Math.max(1, Math.min(200, Number(pagination.pageSize) || 50));
  const requestedPage = Math.max(1, Number(pagination.page) || 1);

  const { facets, summary } = getAuditSummaryAndFacets(connection);
  const total = where
    ? connection.prepare(`SELECT COUNT(*) AS count FROM events ${where}`).get(...params).count
    : summary.totalEvents;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const page = Math.min(requestedPage, totalPages);
  const offset = (page - 1) * pageSize;

  const rows = connection
    .prepare(`SELECT seq, value, previous, hash FROM events ${where} ORDER BY seq ${direction} LIMIT ? OFFSET ?`)
    .all(...params, pageSize, offset)
    .map(row => ({ ...row, event: JSON.parse(row.value) }));

  return {
    events: rows,
    total,
    page,
    pageSize,
    totalPages,
    facets,
    summary,
  };
}

export function countFilteredEvents(filters = {}, options = {}) {
  const connection = db();
  const normalized = {
    ...normalizeAuditFilters(filters),
    ...(Array.isArray(filters?.labelActions) ? { labelActions: filters.labelActions } : {}),
  };
  const { where, params } = buildEventWhere(normalized, { maxSeq: options?.maxSeq });
  return connection.prepare(`SELECT COUNT(*) AS count FROM events ${where}`).get(...params).count;
}

export function queryEventsChunk(filters = {}, { afterSeq = 0, maxSeq, limit = 250 } = {}) {
  const normalized = {
    ...normalizeAuditFilters(filters),
    ...(Array.isArray(filters?.labelActions) ? { labelActions: filters.labelActions } : {}),
  };
  const boundedLimit = Math.max(1, Math.min(2000, Math.floor(Number(limit) || 250)));
  const { where, params } = buildEventWhere(normalized, { afterSeq, maxSeq });
  return db()
    .prepare(`SELECT seq, value, previous, hash FROM events ${where} ORDER BY seq ASC LIMIT ?`)
    .all(...params, boundedLimit)
    .map(row => ({ ...row, event: JSON.parse(row.value) }));
}

export function* iterateEvents(filters = {}, chunkSize = 500) {
  const connection = db();
  const { where, params } = buildEventWhere(filters);
  const isAsc = filters.order === 'asc';
  const direction = isAsc ? 'ASC' : 'DESC';
  const limit = Math.max(1, Math.min(2000, Number(chunkSize) || 500));
  let cursor = null;

  for (;;) {
    let sql;
    let queryParams;
    if (cursor === null) {
      sql = `SELECT seq, value, previous, hash FROM events ${where} ORDER BY seq ${direction} LIMIT ?`;
      queryParams = [...params, limit];
    } else {
      const cursorClause = isAsc ? 'seq > ?' : 'seq < ?';
      const combinedWhere = where ? `${where} AND ${cursorClause}` : `WHERE ${cursorClause}`;
      sql = `SELECT seq, value, previous, hash FROM events ${combinedWhere} ORDER BY seq ${direction} LIMIT ?`;
      queryParams = [...params, cursor, limit];
    }
    const batch = connection
      .prepare(sql)
      .all(...queryParams)
      .map(row => ({ ...row, event: JSON.parse(row.value) }));
    if (batch.length === 0) break;
    yield batch;
    cursor = batch[batch.length - 1].seq;
    if (batch.length < limit) break;
  }
}
export function auditIntegrity() {
  return checkEventsIntegrity();
}
