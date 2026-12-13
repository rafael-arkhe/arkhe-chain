import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { local } from './paths.mjs';
import { digest } from './crypto.mjs';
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
    CREATE INDEX IF NOT EXISTS documents_state ON documents(json_extract(value, '$.state'));
    CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS no_event_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
    CREATE TABLE IF NOT EXISTS login_attempts(subject TEXT PRIMARY KEY, count INTEGER NOT NULL, until_ms INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS login_attempts_expiry ON login_attempts(until_ms);
    CREATE TABLE IF NOT EXISTS credential_invitations(
      id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('author','reviewer')), challenge TEXT NOT NULL,
      created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at TEXT);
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
    CREATE TABLE IF NOT EXISTS account_lifecycle(seq INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL, statement TEXT NOT NULL, signature TEXT NOT NULL, UNIQUE(account_id,revision));
    CREATE TRIGGER IF NOT EXISTS no_lifecycle_update BEFORE UPDATE ON account_lifecycle BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS no_lifecycle_delete BEFORE DELETE ON account_lifecycle BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TABLE IF NOT EXISTS account_recovery_grants(id TEXT PRIMARY KEY, target_id TEXT NOT NULL, revision INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE, challenge TEXT NOT NULL, expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS account_recovery_requests(id TEXT PRIMARY KEY, grant_id TEXT NOT NULL UNIQUE, target_id TEXT NOT NULL, revision INTEGER NOT NULL, public_key TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, proof TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending');
    CREATE TABLE IF NOT EXISTS api_keys(
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, seat TEXT NOT NULL, display_name TEXT NOT NULL,
      key_prefix TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active','rotating','revoked')),
      created_at TEXT NOT NULL, expires_at TEXT, grace_expires_at TEXT, revoked_at TEXT, last_used_at TEXT, rotated_to_key_id TEXT);
    CREATE INDEX IF NOT EXISTS api_keys_tenant_created ON api_keys(tenant_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS document_lineages(
      document_id TEXT PRIMARY KEY REFERENCES documents(id),
      lineage_id TEXT NOT NULL,
      version_number INTEGER NOT NULL CHECK(version_number >= 1),
      supersedes_id TEXT REFERENCES documents(id),
      supersedes_digest TEXT,
      created_at TEXT NOT NULL,
      UNIQUE(lineage_id, version_number),
      UNIQUE(supersedes_id));
    CREATE INDEX IF NOT EXISTS document_lineages_lineage ON document_lineages(lineage_id, version_number);
    CREATE INDEX IF NOT EXISTS document_lineages_supersedes ON document_lineages(supersedes_id);
    INSERT OR IGNORE INTO document_lineages(document_id, lineage_id, version_number, supersedes_id, supersedes_digest, created_at)
      SELECT id, COALESCE(json_extract(value, '$.lineageId'), id), COALESCE(json_extract(value, '$.versionNumber'), 1),
             json_extract(value, '$.supersedesId'), json_extract(value, '$.supersedesDigest'), COALESCE(json_extract(value, '$.createdAt'), '')
      FROM documents;
    CREATE TABLE IF NOT EXISTS document_review_comments(
      id TEXT PRIMARY KEY,
      lineage_id TEXT NOT NULL,
      document_id TEXT NOT NULL REFERENCES documents(id),
      parent_id TEXT REFERENCES document_review_comments(id),
      author_id TEXT NOT NULL,
      author_role TEXT NOT NULL,
      section_ref TEXT,
      body TEXT NOT NULL,
      body_digest TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'resolved')),
      created_at TEXT NOT NULL,
      resolved_by TEXT,
      resolved_at TEXT);
    CREATE INDEX IF NOT EXISTS document_review_comments_lineage ON document_review_comments(lineage_id, created_at);
    CREATE INDEX IF NOT EXISTS document_review_comments_document ON document_review_comments(document_id, created_at);`);
  return instance;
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
export function saveDocument(value) {
  const connection = db();
  connection.prepare('INSERT INTO documents(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(value.id, JSON.stringify(value));
  connection.prepare(
    `INSERT INTO document_lineages(document_id, lineage_id, version_number, supersedes_id, supersedes_digest, created_at)
     VALUES(?, ?, ?, ?, ?, ?)
     ON CONFLICT(document_id) DO NOTHING`,
  ).run(
    value.id,
    value.lineageId || value.id,
    value.versionNumber || 1,
    value.supersedesId ?? null,
    value.supersedesDigest ?? null,
    value.createdAt || new Date().toISOString(),
  );
}
export function lineageDocuments(lineageId) {
  return db().prepare(
    `SELECT d.value FROM documents d
     JOIN document_lineages l ON l.document_id = d.id
     WHERE l.lineage_id = ?
     ORDER BY l.version_number ASC, d.rowid ASC`,
  ).all(lineageId).map(row => JSON.parse(row.value));
}
export function getSuccessorDocument(documentId) {
  const row = db().prepare(
    `SELECT d.value FROM documents d
     JOIN document_lineages l ON l.document_id = d.id
     WHERE l.supersedes_id = ?`,
  ).get(documentId);
  return row ? JSON.parse(row.value) : null;
}
export function nextLineageVersion(lineageId) {
  const row = db().prepare('SELECT COALESCE(MAX(version_number), 0) AS maxVersion FROM document_lineages WHERE lineage_id = ?').get(lineageId);
  return (row?.maxVersion ?? 0) + 1;
}
export function listReviewComments(lineageId) {
  return db().prepare(
    `SELECT id, lineage_id AS lineageId, document_id AS documentId, parent_id AS parentId,
            author_id AS authorId, author_role AS authorRole, section_ref AS sectionRef,
            body, body_digest AS bodyDigest, status, created_at AS createdAt,
            resolved_by AS resolvedBy, resolved_at AS resolvedAt
     FROM document_review_comments
     WHERE lineage_id = ?
     ORDER BY created_at ASC, rowid ASC`,
  ).all(lineageId);
}
export function getReviewComment(commentId) {
  return db().prepare(
    `SELECT id, lineage_id AS lineageId, document_id AS documentId, parent_id AS parentId,
            author_id AS authorId, author_role AS authorRole, section_ref AS sectionRef,
            body, body_digest AS bodyDigest, status, created_at AS createdAt,
            resolved_by AS resolvedBy, resolved_at AS resolvedAt
     FROM document_review_comments
     WHERE id = ?`,
  ).get(commentId) || null;
}
export function insertReviewComment(comment) {
  db().prepare(
    `INSERT INTO document_review_comments(
       id, lineage_id, document_id, parent_id, author_id, author_role,
       section_ref, body, body_digest, status, created_at, resolved_by, resolved_at
     ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    comment.id,
    comment.lineageId,
    comment.documentId,
    comment.parentId ?? null,
    comment.authorId,
    comment.authorRole,
    comment.sectionRef ?? null,
    comment.body,
    comment.bodyDigest,
    comment.status || 'open',
    comment.createdAt,
    comment.resolvedBy ?? null,
    comment.resolvedAt ?? null,
  );
  return getReviewComment(comment.id);
}
export function resolveReviewComment(commentId, actorId, resolvedAt) {
  db().prepare(
    `UPDATE document_review_comments
     SET status = 'resolved', resolved_by = ?, resolved_at = ?
     WHERE id = ?`,
  ).run(actorId, resolvedAt, commentId);
  return getReviewComment(commentId);
}
export function appendEvent(actor, action, documentId, details = {}) {
  const previous = db().prepare('SELECT hash FROM events ORDER BY seq DESC LIMIT 1').get()?.hash || '0'.repeat(64);
  const value = JSON.stringify({ at: new Date().toISOString(), actor, action, documentId, details });
  const hash = digest(previous + '\n' + value);
  db().prepare('INSERT INTO events(value,previous,hash) VALUES(?,?,?)').run(value, previous, hash);
}
const GENESIS_HASH = '0'.repeat(64);
const auditWatermarks = new WeakMap();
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
    lineageId: row.lineageId || row.id,
    versionNumber: row.versionNumber ?? 1,
    lineageCount: row.lineageCount ?? 1,
  };
  if (row.supersedesId != null) doc.supersedesId = row.supersedesId;
  if (row.supersedesDigest != null) doc.supersedesDigest = row.supersedesDigest;
  if (row.publishedAt != null) doc.publishedAt = row.publishedAt;
  return doc;
}

function readableDocumentFilter(user, alias = 'd') {
  if (!user) return null;
  if (user.role === 'owner') return { where: '', params: [] };
  if (user.role === 'reviewer') {
    return {
      where: `WHERE json_extract(${alias}.value, '$.authorId') = ? OR COALESCE(json_extract(${alias}.value, '$.state'), '') != 'draft'`,
      params: [user.id],
    };
  }
  return { where: `WHERE json_extract(${alias}.value, '$.authorId') = ?`, params: [user.id] };
}

function pendingTaskPredicate(user, alias = 'latest') {
  if (!user) return null;
  if (user.role === 'author') {
    return {
      clause: `json_extract(${alias}.value, '$.authorId') = ? AND json_extract(${alias}.value, '$.state') = 'draft'`,
      params: [user.id],
    };
  }
  if (user.role === 'reviewer') {
    return {
      clause: `json_extract(${alias}.value, '$.state') = 'review' AND COALESCE(json_extract(${alias}.value, '$.authorId'), '') != ?`,
      params: [user.id],
    };
  }
  if (user.role === 'owner') {
    return {
      clause: `json_extract(${alias}.value, '$.state') IN ('reviewed', 'approved', 'anchoring') AND (json_extract(${alias}.value, '$.state') != 'reviewed' OR NOT EXISTS (SELECT 1 FROM json_each(${alias}.value, '$.signatures') WHERE json_extract(json_each.value, '$.actorId') = ?))`,
      params: [user.id],
    };
  }
  return null;
}

function latestLineageCte(readableFilter) {
  return `WITH readable AS (
    SELECT d.rowid AS doc_rowid, d.id AS doc_id, d.value AS value,
           COALESCE(l.lineage_id, d.id) AS lineage_id,
           COALESCE(l.version_number, 1) AS version_number,
           l.supersedes_id AS supersedes_id,
           l.supersedes_digest AS supersedes_digest
    FROM documents d
    LEFT JOIN document_lineages l ON l.document_id = d.id
    ${readableFilter.where}
  ),
  ranked AS (
    SELECT *,
           COUNT(*) OVER (PARTITION BY lineage_id) AS lineage_count,
           ROW_NUMBER() OVER (PARTITION BY lineage_id ORDER BY version_number DESC, doc_rowid DESC) AS rn
    FROM readable
  ),
  latest AS (
    SELECT * FROM ranked WHERE rn = 1
  )`;
}

export function documentCounts(user) {
  if (!user) return { documents: 0, published: 0, pending: 0 };
  const readable = readableDocumentFilter(user, 'd');
  const task = pendingTaskPredicate(user, 'latest');
  const connection = db();
  const cte = latestLineageCte(readable);
  const countsRow = connection.prepare(
    `${cte}
     SELECT COUNT(*) AS total,
            SUM(CASE WHEN json_extract(latest.value, '$.state') = 'published' THEN 1 ELSE 0 END) AS published
     FROM latest`,
  ).get(...readable.params);
  const pending = task
    ? connection.prepare(`${cte} SELECT COUNT(*) AS count FROM latest WHERE ${task.clause}`).get(...readable.params, ...task.params).count
    : 0;
  return {
    documents: countsRow?.total ?? 0,
    published: countsRow?.published ?? 0,
    pending,
  };
}

function queryLatestDocuments(user, options = {}, taskOnly = false) {
  const readable = readableDocumentFilter(user, 'd');
  if (!readable) return [];
  const task = taskOnly ? pendingTaskPredicate(user, 'latest') : null;
  if (taskOnly && !task) return [];
  const connection = db();
  const cte = latestLineageCte(readable);
  const extraWhere = task ? `WHERE ${task.clause}` : '';
  const params = task ? [...readable.params, ...task.params] : [...readable.params];
  const limit = options?.limit != null ? Math.max(0, Math.floor(Number(options.limit))) : null;
  if (limit !== null) {
    if (limit === 0) return [];
    const sql = `${cte}
      SELECT
        json_extract(latest.value, '$.id') AS id,
        json_extract(latest.value, '$.revision') AS revision,
        json_extract(latest.value, '$.title') AS title,
        json_extract(latest.value, '$.department') AS department,
        substr(json_extract(latest.value, '$.body'), 1, 160) AS body,
        json_extract(latest.value, '$.authorId') AS authorId,
        json_extract(latest.value, '$.state') AS state,
        json_extract(latest.value, '$.createdAt') AS createdAt,
        json_extract(latest.value, '$.publishedAt') AS publishedAt,
        json_extract(latest.value, '$.digest') AS digest,
        json_array_length(latest.value, '$.signatures') AS signatureCount,
        CASE WHEN json_extract(latest.value, '$.receipt') IS NOT NULL THEN 1 ELSE 0 END AS hasReceipt,
        latest.lineage_id AS lineageId,
        latest.version_number AS versionNumber,
        latest.supersedes_id AS supersedesId,
        latest.supersedes_digest AS supersedesDigest,
        latest.lineage_count AS lineageCount
      FROM latest ${extraWhere}
      ORDER BY latest.doc_rowid DESC
      LIMIT ?`;
    return connection.prepare(sql).all(...params, limit).map(projectSummaryRow);
  }
  const sql = `${cte}
    SELECT latest.value, latest.lineage_id AS lineageId, latest.version_number AS versionNumber, latest.lineage_count AS lineageCount
    FROM latest ${extraWhere}
    ORDER BY latest.doc_rowid DESC`;
  return connection.prepare(sql).all(...params).map(row => {
    const doc = JSON.parse(row.value);
    return {
      ...doc,
      lineageId: doc.lineageId || row.lineageId,
      versionNumber: doc.versionNumber || row.versionNumber,
      lineageCount: row.lineageCount ?? 1,
    };
  });
}

export function documentSummaries(user, options = {}) {
  return queryLatestDocuments(user, options, false);
}

export function pendingTaskSummaries(user, options = {}) {
  return queryLatestDocuments(user, options, true);
}

export function eventCount() {
  return db().prepare('SELECT COUNT(*) AS count FROM events').get().count;
}
export function events() { return db().prepare('SELECT * FROM events ORDER BY seq').all().map(row => ({ ...row, event: JSON.parse(row.value) })); }
export function auditIntegrity() {
  const connection = db();
  const stats = connection.prepare('SELECT COUNT(*) AS count, COALESCE(MAX(seq), 0) AS maxSeq FROM events').get();
  const cached = auditWatermarks.get(connection);
  let startSeq = 0;
  let checkedCount = 0;
  let previous = GENESIS_HASH;
  const canResume = Boolean(cached && cached.valid && stats.count >= cached.count && stats.maxSeq >= cached.seq);
  if (canResume) {
    if (stats.count === cached.count && stats.maxSeq === cached.seq) return true;
    startSeq = cached.seq;
    checkedCount = cached.count;
    previous = cached.hash;
  } else if (cached && !connection.isTransaction) {
    auditWatermarks.delete(connection);
  }
  let rows = connection.prepare('SELECT seq, previous, value, hash FROM events WHERE seq > ? ORDER BY seq').all(startSeq);
  if (canResume && rows.length !== stats.count - checkedCount) {
    startSeq = 0;
    checkedCount = 0;
    previous = GENESIS_HASH;
    if (!connection.isTransaction) auditWatermarks.delete(connection);
    rows = connection.prepare('SELECT seq, previous, value, hash FROM events WHERE seq > ? ORDER BY seq').all(0);
  }
  let lastSeq = startSeq;
  for (const row of rows) {
    if (row.previous !== previous || digest(previous + '\n' + row.value) !== row.hash) {
      if (!connection.isTransaction) auditWatermarks.delete(connection);
      return false;
    }
    previous = row.hash;
    lastSeq = row.seq;
  }
  if (!connection.isTransaction) {
    auditWatermarks.set(connection, { seq: lastSeq, count: stats.count, hash: previous, valid: true });
  }
  return true;
}
