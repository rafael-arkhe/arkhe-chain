import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DEFAULT_CSP_RETENTION_DAYS,
  createRetentionPolicy,
  normalizeNowMs,
  purgeExpiredRecords,
} from './lgpd-retention.mjs';

export { DEFAULT_CSP_RETENTION_DAYS };
export const DEDUP_WINDOW_MS = 10 * 60 * 1000;
export const MAX_SUMMARY_PATTERNS_PER_DAY = 512;
export const LOW_VOLUME_THRESHOLD = 5;
export const PROMOTION_WINDOW_DAYS = 7;
export const CSP_RETENTION_DAYS = DEFAULT_CSP_RETENTION_DAYS;
export const DAY_MS = 24 * 60 * 60 * 1000;
export const MAX_CSP_REPORT_BYTES = 64 * 1024;
export const MAX_REPORTS_PER_BATCH = 64;

export const cspRetentionPolicies = Object.freeze([
  createRetentionPolicy({
    id: 'csp-report-summaries-ttl',
    scope: 'csp-reports',
    table: 'csp_report_summaries',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_CSP_RETENTION_DAYS,
  }),
  createRetentionPolicy({
    id: 'csp-report-days-ttl',
    scope: 'csp-reports',
    table: 'csp_report_days',
    policyStatus: 'enforced',
    strategy: 'delete',
    retentionDays: DEFAULT_CSP_RETENTION_DAYS,
  }),
]);

const EXTENSION_SCHEMES = [
  'chrome-extension://',
  'moz-extension://',
  'safari-extension://',
  'safari-web-extension://',
  'edge-extension://',
];

const FIRST_PARTY_BLOCKED_KEYWORDS = new Set([
  'inline',
  'eval',
  'trusted-types-sink',
  'wasm-eval',
  'self',
]);

export function originOf(url) {
  if (typeof url !== 'string' || !url.trim()) return '';
  try {
    const parsed = new URL(url);
    return parsed.origin === 'null' ? '' : parsed.origin;
  } catch {
    return '';
  }
}

export function normalizeAppScope(appScope) {
  if (typeof appScope !== 'string') return '';
  return appScope.trim().toLowerCase();
}

function normalizeOriginFilter(originFilter) {
  if (typeof originFilter !== 'string' || !originFilter.trim()) return '';
  return originOf(originFilter) || originFilter.trim();
}

function buildSummaryFilterClause(options = {}) {
  const normalizedOrigin = normalizeOriginFilter(options.originFilter ?? options.origin);
  const normalizedAppScope = normalizeAppScope(options.appScope);
  const conditions = [];
  const params = [];

  if (normalizedOrigin) {
    conditions.push("(origin = ? OR (origin = '' AND (document_uri = ? OR document_uri LIKE ?)))");
    params.push(normalizedOrigin, normalizedOrigin, `${normalizedOrigin}/%`);
  }
  if (normalizedAppScope) {
    conditions.push('app_scope = ?');
    params.push(normalizedAppScope);
  }

  return {
    whereSql: conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '',
    params,
    normalizedOrigin,
    normalizedAppScope,
    hasFilter: conditions.length > 0,
  };
}

function resolveScopedCollectionStartedKey(normalizedOrigin, normalizedAppScope) {
  if (normalizedAppScope && normalizedOrigin) {
    return `collection_started_at:app:${normalizedAppScope}:origin:${normalizedOrigin}`;
  }
  if (normalizedOrigin) {
    return `collection_started_at:origin:${normalizedOrigin}`;
  }
  if (normalizedAppScope) {
    return `collection_started_at:app:${normalizedAppScope}`;
  }
  return 'collection_started_at';
}

export function isExtensionUrl(url) {
  if (typeof url !== 'string' || !url) return false;
  const lower = url.trim().toLowerCase();
  return EXTENSION_SCHEMES.some((scheme) => lower.startsWith(scheme));
}

export function utcDayOf(timestampMs) {
  return new Date(timestampMs).toISOString().slice(0, 10);
}

function stringField(record, ...keys) {
  if (!record || typeof record !== 'object') return '';
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return value.trim();
    }
  }
  return '';
}

function normalizeDirective(record) {
  const effective = stringField(record, 'effective-directive', 'effectiveDirective');
  if (effective) return effective;
  const violated = stringField(record, 'violated-directive', 'violatedDirective');
  return violated ? violated.split(/\s+/)[0] : '';
}

export function normalizeReportEntry(item) {
  if (!item || typeof item !== 'object') return null;
  const report =
    item['csp-report'] && typeof item['csp-report'] === 'object'
      ? item['csp-report']
      : item.body && typeof item.body === 'object'
        ? item.body
        : item;

  const effectiveDirective = normalizeDirective(report);
  const blockedUri = stringField(report, 'blocked-uri', 'blockedURL', 'blockedUri');
  const documentUri =
    stringField(report, 'document-uri', 'documentURL', 'documentUri') ||
    stringField(item, 'url');
  const sourceFile = stringField(report, 'source-file', 'sourceFile');

  return {
    'effective-directive': effectiveDirective,
    'blocked-uri': blockedUri,
    'document-uri': documentUri,
    'source-file': sourceFile,
  };
}

/**
 * @typedef {{ ok: true; data: unknown } | { ok: false; reason: 'PAYLOAD_TOO_LARGE' | 'INVALID_JSON' }} BoundedJsonBodyResult
 */

/**
 * Lê e analisa o corpo JSON de uma requisição respeitando um limite rígido de bytes.
 *
 * @param {Request} request
 * @param {number} [maxBytes]
 * @returns {Promise<BoundedJsonBodyResult>}
 */
export async function readBoundedJsonBody(request, maxBytes = MAX_CSP_REPORT_BYTES) {
  const limit =
    typeof maxBytes === 'number' && Number.isFinite(maxBytes) && maxBytes >= 0
      ? maxBytes
      : MAX_CSP_REPORT_BYTES;

  const contentLengthHeader = request?.headers?.get?.('content-length');
  if (typeof contentLengthHeader === 'string') {
    const trimmed = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmed) && Number(trimmed) > limit) {
      await request.body?.cancel?.().catch(() => {});
      return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
    }
  }

  if (!request?.body || typeof request.body.getReader !== 'function') {
    return { ok: false, reason: 'INVALID_JSON' };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      const chunk =
        value instanceof Uint8Array
          ? value
          : new TextEncoder().encode(String(value));
      totalBytes += chunk.byteLength;
      if (totalBytes > limit) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: 'PAYLOAD_TOO_LARGE' };
      }
      chunks.push(chunk);
    }
  } catch {
    return { ok: false, reason: 'INVALID_JSON' };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignora caso o reader já tenha sido liberado/cancelado
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder().decode(combined);
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, reason: 'INVALID_JSON' };
  }
}

export function normalizeCspReportPayload(raw) {
  const entries = (Array.isArray(raw) ? raw : [raw]).slice(0, MAX_REPORTS_PER_BATCH);
  const normalized = [];
  for (const item of entries) {
    const entry = normalizeReportEntry(item);
    if (entry) normalized.push(entry);
  }
  return normalized;
}

export function buildPatternKey(report) {
  const directive = normalizeDirective(report);
  const blockedUri = stringField(report, 'blocked-uri', 'blockedURL', 'blockedUri');
  const documentUri = stringField(report, 'document-uri', 'documentURL', 'documentUri');
  const blockedTarget = originOf(blockedUri) || blockedUri.toLowerCase();
  const normalizedDoc = documentUri.split('?')[0];
  return `${directive}|${blockedTarget}|${normalizedDoc}`;
}

export function classifyReport(report, selfOrigin, repeats = 1, userAgent = '') {
  const sourceFile = stringField(report, 'source-file', 'sourceFile');
  const blockedUri = stringField(report, 'blocked-uri', 'blockedURL', 'blockedUri');
  const effectiveDirective = normalizeDirective(report);
  const ua = typeof userAgent === 'string' ? userAgent : '';

  if (isExtensionUrl(sourceFile) || isExtensionUrl(blockedUri)) {
    return 'NOISE_EXTENSION';
  }
  if (effectiveDirective === 'require-trusted-types-for' && !blockedUri) {
    return 'NOISE_EXTENSION';
  }
  if (ua && /MSIE|Trident|Version\/1[0-5]\./i.test(ua)) {
    return 'NOISE_OLD_BROWSER';
  }
  if (ua && /HeadlessChrome|bot|crawler|spider/i.test(ua)) {
    return 'NOISE_CRAWLER';
  }

  const blockedLower = blockedUri.toLowerCase();
  const normalizedSelfOrigin = originOf(selfOrigin);
  if (
    FIRST_PARTY_BLOCKED_KEYWORDS.has(blockedLower) ||
    (normalizedSelfOrigin && originOf(blockedUri) === normalizedSelfOrigin)
  ) {
    return 'LEGITIMATE_FIRST_PARTY';
  }

  if (!effectiveDirective && !blockedUri) {
    return 'NOISE_INCOMPLETE';
  }

  return repeats >= LOW_VOLUME_THRESHOLD ? 'UNKNOWN_REQUIRES_REVIEW' : 'NOISE_LOW_VOLUME';
}

export function recordSummaryInMemory(
  summary,
  key,
  classification,
  now,
  maxPatterns = MAX_SUMMARY_PATTERNS_PER_DAY,
) {
  const existing = summary.get(key);
  if (existing && now - existing.lastSeen <= DEDUP_WINDOW_MS) {
    existing.lastSeen = now;
    existing.repeats += 1;
    existing.totalRepeats = (existing.totalRepeats ?? existing.repeats - 1) + 1;
    if (
      existing.classification === 'NOISE_LOW_VOLUME' &&
      existing.repeats >= LOW_VOLUME_THRESHOLD
    ) {
      existing.classification = 'UNKNOWN_REQUIRES_REVIEW';
    }
    return existing;
  }

  if (summary.size >= maxPatterns) {
    const oldestKey = summary.keys().next().value;
    if (oldestKey !== undefined) summary.delete(oldestKey);
  }

  const entry = {
    firstSeen: now,
    lastSeen: now,
    repeats: 1,
    totalRepeats: 1,
    classification,
  };
  summary.set(key, entry);
  return entry;
}

export function evaluatePromotionWindow(entries, options = {}) {
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const windowDays =
    typeof options.windowDays === 'number' && options.windowDays > 0
      ? options.windowDays
      : PROMOTION_WINDOW_DAYS;
  const windowMs = windowDays * DAY_MS;
  const windowStart = now - windowMs;

  const counts = {
    NOISE_EXTENSION: 0,
    NOISE_OLD_BROWSER: 0,
    NOISE_CRAWLER: 0,
    NOISE_LOW_VOLUME: 0,
    NOISE_INCOMPLETE: 0,
    LEGITIMATE_FIRST_PARTY: 0,
    UNKNOWN_REQUIRES_REVIEW: 0,
  };

  let earliestSeen = Number.POSITIVE_INFINITY;
  const observedDaysSet = new Set(
    Array.isArray(options.observedDays) ? options.observedDays : [],
  );

  for (const entry of entries ?? []) {
    if (!entry || typeof entry !== 'object') continue;
    const lastSeen = typeof entry.lastSeen === 'number' ? entry.lastSeen : 0;
    const firstSeen = typeof entry.firstSeen === 'number' ? entry.firstSeen : lastSeen;
    if (firstSeen > 0 && firstSeen < earliestSeen) earliestSeen = firstSeen;
    if (lastSeen < windowStart || lastSeen > now) continue;

    const weight =
      typeof entry.totalRepeats === 'number'
        ? entry.totalRepeats
        : typeof entry.repeats === 'number'
          ? entry.repeats
          : 1;
    if (entry.classification in counts) {
      counts[entry.classification] += weight;
    }
    if (typeof entry.day === 'string' && entry.day) {
      observedDaysSet.add(entry.day);
    } else if (lastSeen > 0) {
      observedDaysSet.add(utcDayOf(lastSeen));
    }
  }

  let elapsedMs = 0;
  if (typeof options.collectionStartedAt === 'number') {
    elapsedMs = Math.max(0, now - options.collectionStartedAt);
  } else if (Number.isFinite(earliestSeen)) {
    elapsedMs = Math.max(0, now - earliestSeen);
  }

  const completeDays = Math.floor(elapsedMs / DAY_MS);
  const windowDaysStart = utcDayOf(windowStart);
  const windowDaysEnd = utcDayOf(now);
  let observedDaysInWindow = 0;
  for (const day of observedDaysSet) {
    if (day >= windowDaysStart && day <= windowDaysEnd) {
      observedDaysInWindow += 1;
    }
  }

  const hasFullWindow =
    elapsedMs >= windowMs || observedDaysInWindow >= windowDays;
  const violationsLegitimate = counts.LEGITIMATE_FIRST_PARTY;
  const unknownRequiresReview = counts.UNKNOWN_REQUIRES_REVIEW;

  let reason = 'ELIGIBLE_FOR_ENFORCEMENT';
  if (!hasFullWindow) {
    reason = 'INSUFFICIENT_OBSERVATION_WINDOW';
  } else if (violationsLegitimate > 0) {
    reason = 'LEGITIMATE_VIOLATIONS_PRESENT';
  } else if (unknownRequiresReview > 0) {
    reason = 'UNKNOWN_VIOLATIONS_REQUIRE_REVIEW';
  }

  return {
    eligible:
      hasFullWindow && violationsLegitimate === 0 && unknownRequiresReview === 0,
    reason,
    windowDays,
    completeDays,
    observedDaysInWindow,
    hasFullWindow,
    violations_legitimate: violationsLegitimate,
    violationsLegitimate,
    counts,
  };
}

// --- Persistência durável limitada em SQLite sob ARKHE_INTRA_DATA_DIR ---

const dbPool = new Map();
const pendingReports = new Set();

export function resolveCspDataDir(dataDir) {
  if (typeof dataDir === 'string' && dataDir.trim()) {
    return resolve(dataDir.trim());
  }
  if (process.env.ARKHE_INTRA_DATA_DIR && process.env.ARKHE_INTRA_DATA_DIR.trim()) {
    return resolve(process.env.ARKHE_INTRA_DATA_DIR.trim());
  }
  return resolve(process.cwd(), 'ops/local/intra');
}

export function openCspDb(dataDir) {
  const dir = resolveCspDataDir(dataDir);
  const existing = dbPool.get(dir);
  if (existing) return existing;

  mkdirSync(dir, { recursive: true });
  const dbPath = join(dir, 'csp-reports.sqlite');
  const instance = new DatabaseSync(dbPath);
  instance.exec(`
    PRAGMA journal_mode=WAL;
    PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS csp_report_summaries (
      day TEXT NOT NULL,
      pattern_key TEXT NOT NULL,
      directive TEXT NOT NULL,
      blocked_target TEXT NOT NULL,
      document_uri TEXT NOT NULL,
      origin TEXT NOT NULL DEFAULT '',
      app_scope TEXT NOT NULL DEFAULT '',
      first_seen INTEGER NOT NULL,
      last_seen INTEGER NOT NULL,
      window_repeats INTEGER NOT NULL,
      total_repeats INTEGER NOT NULL,
      classification TEXT NOT NULL,
      PRIMARY KEY (day, pattern_key)
    );
    CREATE INDEX IF NOT EXISTS csp_report_summaries_last_seen
      ON csp_report_summaries(last_seen);
    CREATE TABLE IF NOT EXISTS csp_report_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS csp_report_days (
      day TEXT PRIMARY KEY,
      first_observed_at INTEGER NOT NULL,
      last_observed_at INTEGER NOT NULL,
      total_reports INTEGER NOT NULL DEFAULT 0
    );
  `);
  const existingColumns = new Set(
    instance
      .prepare('PRAGMA table_info(csp_report_summaries)')
      .all()
      .map((col) => String(col.name)),
  );
  if (!existingColumns.has('origin')) {
    instance.exec("ALTER TABLE csp_report_summaries ADD COLUMN origin TEXT NOT NULL DEFAULT ''");
  }
  if (!existingColumns.has('app_scope')) {
    instance.exec("ALTER TABLE csp_report_summaries ADD COLUMN app_scope TEXT NOT NULL DEFAULT ''");
  }
  instance.exec(`
    CREATE INDEX IF NOT EXISTS csp_report_summaries_origin_scope
      ON csp_report_summaries(origin, app_scope, last_seen);
  `);
  dbPool.set(dir, instance);
  return instance;
}

export function closeCspReportStore(dataDir) {
  if (dataDir) {
    const dir = resolveCspDataDir(dataDir);
    const instance = dbPool.get(dir);
    if (instance) {
      instance.close();
      dbPool.delete(dir);
    }
    return;
  }
  for (const [dir, instance] of dbPool.entries()) {
    instance.close();
    dbPool.delete(dir);
  }
}

export function persistSummaryRecord(report, selfOrigin, options = {}) {
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const maxPatternsPerDay =
    typeof options.maxPatternsPerDay === 'number' && options.maxPatternsPerDay > 0
      ? options.maxPatternsPerDay
      : MAX_SUMMARY_PATTERNS_PER_DAY;
  const db = openCspDb(options.dataDir);
  const day = utcDayOf(now);
  const key = buildPatternKey(report);
  const directive = normalizeDirective(report);
  const blockedUri = stringField(report, 'blocked-uri', 'blockedURL', 'blockedUri');
  const blockedTarget = originOf(blockedUri) || blockedUri.toLowerCase();
  const documentUri = stringField(report, 'document-uri', 'documentURL', 'documentUri').split('?')[0];
  const normalizedOrigin = originOf(options.origin) || originOf(documentUri) || originOf(selfOrigin) || '';
  const normalizedAppScope = normalizeAppScope(options.appScope);
  const userAgent = typeof options.userAgent === 'string' ? options.userAgent : '';
  const initialClassification = classifyReport(report, selfOrigin, 1, userAgent);

  db.exec('BEGIN IMMEDIATE');
  try {
    const upsertCollectionStarted = db.prepare(
      `INSERT INTO csp_report_meta(key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value = CASE
           WHEN CAST(excluded.value AS INTEGER) < CAST(csp_report_meta.value AS INTEGER)
             THEN excluded.value
           ELSE csp_report_meta.value
         END`,
    );
    upsertCollectionStarted.run('collection_started_at', String(now));
    if (normalizedOrigin) {
      upsertCollectionStarted.run(`collection_started_at:origin:${normalizedOrigin}`, String(now));
    }
    if (normalizedAppScope) {
      upsertCollectionStarted.run(`collection_started_at:app:${normalizedAppScope}`, String(now));
    }
    if (normalizedOrigin && normalizedAppScope) {
      upsertCollectionStarted.run(
        `collection_started_at:app:${normalizedAppScope}:origin:${normalizedOrigin}`,
        String(now),
      );
    }

    db.prepare(
      `INSERT INTO csp_report_days(day, first_observed_at, last_observed_at, total_reports)
       VALUES (?, ?, ?, 1)
       ON CONFLICT(day) DO UPDATE SET
         first_observed_at = MIN(first_observed_at, excluded.first_observed_at),
         last_observed_at = MAX(last_observed_at, excluded.last_observed_at),
         total_reports = total_reports + 1`,
    ).run(day, now, now);

    const existing = db
      .prepare(
        `SELECT first_seen, last_seen, window_repeats, total_repeats, classification, origin, app_scope
         FROM csp_report_summaries
         WHERE day = ? AND pattern_key = ?`,
      )
      .get(day, key);

    if (existing) {
      const withinWindow = now - Number(existing.last_seen) <= DEDUP_WINDOW_MS;
      const nextWindowRepeats = withinWindow ? Number(existing.window_repeats) + 1 : 1;
      const nextTotalRepeats = Number(existing.total_repeats) + 1;
      const nextFirstSeen = withinWindow ? Number(existing.first_seen) : now;
      const nextOrigin = String(existing.origin || normalizedOrigin);
      const nextAppScope = String(existing.app_scope || normalizedAppScope);
      let nextClassification = String(existing.classification);
      if (
        nextClassification === 'NOISE_LOW_VOLUME' &&
        nextWindowRepeats >= LOW_VOLUME_THRESHOLD
      ) {
        nextClassification = 'UNKNOWN_REQUIRES_REVIEW';
      } else if (initialClassification === 'LEGITIMATE_FIRST_PARTY') {
        nextClassification = 'LEGITIMATE_FIRST_PARTY';
      }

      db.prepare(
        `UPDATE csp_report_summaries
         SET origin = ?, app_scope = ?, first_seen = ?, last_seen = ?, window_repeats = ?, total_repeats = ?, classification = ?
         WHERE day = ? AND pattern_key = ?`,
      ).run(
        nextOrigin,
        nextAppScope,
        nextFirstSeen,
        now,
        nextWindowRepeats,
        nextTotalRepeats,
        nextClassification,
        day,
        key,
      );

      db.exec('COMMIT');
      return {
        day,
        key,
        origin: nextOrigin,
        appScope: nextAppScope,
        firstSeen: nextFirstSeen,
        lastSeen: now,
        repeats: nextWindowRepeats,
        totalRepeats: nextTotalRepeats,
        classification: nextClassification,
        capped: false,
      };
    }

    const countRow = db
      .prepare('SELECT COUNT(*) AS total FROM csp_report_summaries WHERE day = ?')
      .get(day);
    if (Number(countRow?.total ?? 0) >= maxPatternsPerDay) {
      db.exec('COMMIT');
      return {
        day,
        key,
        origin: normalizedOrigin,
        appScope: normalizedAppScope,
        firstSeen: now,
        lastSeen: now,
        repeats: 0,
        totalRepeats: 0,
        classification: initialClassification,
        capped: true,
      };
    }

    db.prepare(
      `INSERT INTO csp_report_summaries (
         day, pattern_key, directive, blocked_target, document_uri,
         origin, app_scope, first_seen, last_seen, window_repeats, total_repeats, classification
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?)`,
    ).run(
      day,
      key,
      directive,
      blockedTarget,
      documentUri,
      normalizedOrigin,
      normalizedAppScope,
      now,
      now,
      initialClassification,
    );

    db.exec('COMMIT');
    return {
      day,
      key,
      origin: normalizedOrigin,
      appScope: normalizedAppScope,
      firstSeen: now,
      lastSeen: now,
      repeats: 1,
      totalRepeats: 1,
      classification: initialClassification,
      capped: false,
    };
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignora erro de rollback se a transação já foi encerrada
    }
    throw error;
  }
}

export function pruneExpiredCspReports(
  dbOrOptions,
  retentionDays,
  nowIso,
) {
  const isOptionsObject =
    dbOrOptions !== null &&
    typeof dbOrOptions === 'object' &&
    typeof dbOrOptions.prepare !== 'function' &&
    retentionDays === undefined;

  const effectiveRetentionDays = isOptionsObject
    ? (dbOrOptions.retentionDays ?? CSP_RETENTION_DAYS)
    : (retentionDays ?? DEFAULT_CSP_RETENTION_DAYS);

  if (
    typeof effectiveRetentionDays !== 'number' ||
    !Number.isFinite(effectiveRetentionDays) ||
    effectiveRetentionDays <= 0
  ) {
    throw new RangeError('retentionDays deve ser um número positivo.');
  }

  const effectiveNow = isOptionsObject
    ? (dbOrOptions.now ?? nowIso ?? Date.now())
    : (nowIso ?? new Date().toISOString());
  const nowMs = normalizeNowMs(effectiveNow);
  const cutoffMs = nowMs - Math.trunc(effectiveRetentionDays * DAY_MS);
  const cutoffDay = utcDayOf(cutoffMs);
  const db =
    dbOrOptions && typeof dbOrOptions.prepare === 'function'
      ? dbOrOptions
      : typeof dbOrOptions === 'string'
        ? openCspDb(dbOrOptions)
        : openCspDb(dbOrOptions?.dataDir);

  return purgeExpiredRecords(db, {
    scope: 'csp-reports',
    policyStatus: 'enforced',
    nowMs,
    cutoffMs,
    cutoffDay,
    targets: [
      {
        table: 'csp_report_summaries',
        whereSql: 'day < ? OR last_seen <= ?',
        params: [cutoffDay, cutoffMs],
        skipIfMissing: true,
      },
      {
        table: 'csp_report_days',
        whereSql: 'day < ? OR last_observed_at <= ?',
        params: [cutoffDay, cutoffMs],
        skipIfMissing: true,
      },
    ],
  });
}

export function ingestCspPayload(raw, selfOrigin, options = {}) {
  const entries = normalizeCspReportPayload(raw);
  const results = [];
  for (const entry of entries) {
    results.push(persistSummaryRecord(entry, selfOrigin, options));
  }
  if (entries.length > 0 && options.prune !== false) {
    const now = typeof options.now === 'number' ? options.now : Date.now();
    pruneExpiredCspReports(
      openCspDb(options.dataDir),
      options.retentionDays ?? DEFAULT_CSP_RETENTION_DAYS,
      new Date(now).toISOString(),
    );
  }
  return results;
}

export function readPersistedSummaries(options = {}) {
  const db = openCspDb(options.dataDir);
  const { whereSql, params } = buildSummaryFilterClause(options);
  const rows = db
    .prepare(
      `SELECT day, pattern_key, directive, blocked_target, document_uri,
              origin, app_scope, first_seen, last_seen, window_repeats, total_repeats, classification
       FROM csp_report_summaries
       ${whereSql}
       ORDER BY last_seen ASC`,
    )
    .all(...params);

  return rows.map((row) => ({
    day: String(row.day),
    key: String(row.pattern_key),
    directive: String(row.directive),
    blockedTarget: String(row.blocked_target),
    documentUri: String(row.document_uri),
    origin: String(row.origin || originOf(String(row.document_uri))),
    appScope: String(row.app_scope || ''),
    firstSeen: Number(row.first_seen),
    lastSeen: Number(row.last_seen),
    repeats: Number(row.window_repeats),
    totalRepeats: Number(row.total_repeats),
    classification: String(row.classification),
  }));
}

export function evaluatePersistedPromotionWindow(options = {}) {
  const db = openCspDb(options.dataDir);
  const { normalizedOrigin, normalizedAppScope, hasFilter } = buildSummaryFilterClause(options);
  const entries = readPersistedSummaries(options);
  const metaKey = resolveScopedCollectionStartedKey(normalizedOrigin, normalizedAppScope);
  const metaRow = db
    .prepare('SELECT value FROM csp_report_meta WHERE key = ?')
    .get(metaKey);
  const observedDays = hasFilter
    ? [...new Set(entries.map((entry) => entry.day))]
    : db
        .prepare('SELECT day FROM csp_report_days')
        .all()
        .map((row) => String(row.day));
  const collectionStartedAt =
    typeof options.collectionStartedAt === 'number'
      ? options.collectionStartedAt
      : metaRow
        ? Number(metaRow.value)
        : undefined;

  return {
    ...evaluatePromotionWindow(entries, {
      ...options,
      collectionStartedAt,
      observedDays,
    }),
    originFilter: normalizedOrigin || null,
    appScope: normalizedAppScope || null,
  };
}

const ACCEPTED_CSP_MEDIA_TYPES = new Set([
  'application/csp-report',
  'application/reports+json',
]);

function resolveRequestOrigin(request) {
  try {
    return new URL(request.url).origin;
  } catch {
    return '';
  }
}

/**
 * Processa uma requisição POST `/api/csp-report` com validação de Content-Type,
 * leitura limitada em bytes e persistência assíncrona particionada por `appScope`/origem.
 *
 * @param {Request} request
 * @param {{ appScope?: string; dataDir?: string }} [options]
 * @returns {Promise<Response>}
 */
export async function handleCspReportRequest(request, options = {}) {
  const contentType = (request.headers.get('content-type') || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (!ACCEPTED_CSP_MEDIA_TYPES.has(contentType)) {
    return new Response('Unsupported Media Type', { status: 415 });
  }

  const parsed = await readBoundedJsonBody(request, MAX_CSP_REPORT_BYTES);
  if (!parsed.ok) {
    if (parsed.reason === 'PAYLOAD_TOO_LARGE') {
      return new Response('Payload Too Large', { status: 413 });
    }
    // Payloads malformados nunca devem bloquear ou falhar o coletor.
    return new Response(null, { status: 204 });
  }

  const selfOrigin = resolveRequestOrigin(request);
  const userAgent = request.headers.get('user-agent') || '';
  const now = Date.now();
  const appScope = normalizeAppScope(options.appScope);
  const dataDir = options.dataDir;

  // Processamento fire-and-forget após leitura limitada; responde 204 imediatamente.
  const ingestion = Promise.resolve()
    .then(() => {
      ingestCspPayload(parsed.data, selfOrigin, { now, userAgent, appScope, dataDir });
    })
    .catch(() => {
      // Payloads malformados nunca devem bloquear ou falhar o coletor.
    });
  trackPendingReport(ingestion);

  return new Response(null, { status: 204 });
}

export function trackPendingReport(promise) {
  pendingReports.add(promise);
  promise.finally(() => {
    pendingReports.delete(promise);
  });
  return promise;
}

export async function flushPendingReports() {
  while (pendingReports.size > 0) {
    await Promise.allSettled([...pendingReports]);
  }
}
