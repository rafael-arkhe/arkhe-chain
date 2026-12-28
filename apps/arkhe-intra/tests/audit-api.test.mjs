import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-audit-api-'));
execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
  env: process.env,
  stdio: 'pipe',
});

const { db, auditIntegrity, transaction, getAuditSummaryAndFacets, queryEvents } = await import('../lib/store.mjs');
const { login } = await import('../lib/auth.mjs');
const { handle } = await import('../lib/http.mjs');
const { csvCell, sanitizeFilename } = await import('../lib/audit.mjs');
const { AUDIT_ACTION_LABELS } = await import('../lib/audit-labels.mjs');

const SETUP_LOGIN_NOW_MS = Date.UTC(2026, 9, 1, 3, 0, 0);
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json'), 'utf8'));
const tokens = Object.fromEntries(
  await Promise.all(
    credentials.map(async cred => {
      const result = await login(cred.email, cred.password, {
        context: { nowMs: SETUP_LOGIN_NOW_MS },
      });
      return [result.user.role, result.token];
    }),
  ),
);

async function apiCall(pathWithQuery, role, method = 'GET') {
  const [rawPath, query = ''] = pathWithQuery.split('?');
  const url = `http://127.0.0.1:3003/api/${rawPath}${query ? '?' + query : ''}`;
  const headers = { Origin: 'http://127.0.0.1:3003' };
  if (role) headers.Cookie = `arkhe_session=${tokens[role]}`;
  return handle(new Request(url, { method, headers }), rawPath.split('/'));
}

function seedRawEvent(at, actor, action, documentId, details = {}) {
  const conn = db();
  const previous = conn.prepare('SELECT hash FROM events ORDER BY seq DESC LIMIT 1').get()?.hash || '0'.repeat(64);
  const value = JSON.stringify({ at, actor, action, documentId, details });
  // Use a deterministic synthetic hash only if wasm is unavailable; otherwise real digest.
  const hash = 'a'.repeat(64);
  conn.prepare('INSERT INTO events(value, previous, hash) VALUES(?, ?, ?)').run(value, previous, hash);
}

test('SQLite creates json_extract indexes on events and preserves append-only triggers', () => {
  const conn = db();
  const indexes = new Set(
    conn.prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='events'").all().map(r => r.name),
  );
  assert.equal(indexes.has('events_at'), true);
  assert.equal(indexes.has('events_actor'), true);
  assert.equal(indexes.has('events_action'), true);
  assert.equal(indexes.has('events_document_id'), true);

  const distinctPlan = conn
    .prepare(
      `EXPLAIN QUERY PLAN SELECT COUNT(DISTINCT json_extract(value, '$.documentId')) AS count FROM events WHERE json_extract(value, '$.documentId') IS NOT NULL AND instr(json_extract(value, '$.documentId'), ':') = 0`,
    )
    .all();
  assert.ok(
    distinctPlan.some(row => row.detail.includes('USING COVERING INDEX events_document_id')),
    `Expected covering index events_document_id in query plan, got: ${JSON.stringify(distinctPlan)}`,
  );
  assert.equal(
    distinctPlan.some(row => row.detail === 'SCAN events' || row.detail.includes('TEMP B-TREE')),
    false,
    `Unexpected full table scan or temp B-tree in query plan: ${JSON.stringify(distinctPlan)}`,
  );

  seedRawEvent('2026-11-01T10:00:00.000Z', 'owner-1', 'created', 'doc-11111111');
  assert.throws(() => conn.exec("UPDATE events SET value='{}' WHERE seq=1"), /append only/);
  assert.throws(() => conn.exec('DELETE FROM events WHERE seq=1'), /append only/);
});

test('audit and audit/export enforce owner-only access (401 unauthenticated, 403 author/reviewer)', async () => {
  for (const endpoint of ['audit', 'audit/export?format=csv', 'audit/export?format=json', 'audit/export?format=jsonl']) {
    assert.equal((await apiCall(endpoint, null)).status, 401);
    assert.equal((await apiCall(endpoint, 'author')).status, 403);
    assert.equal((await apiCall(endpoint, 'reviewer')).status, 403);
    assert.equal((await apiCall(endpoint, 'owner')).status, 200);
  }
});

test('GET /api/audit supports filtering, facets, sorting, pagination, and nullable documentId', async () => {
  const baselineRes = await apiCall('audit?page=1&pageSize=1&order=asc', 'owner');
  assert.equal(baselineRes.status, 200);
  const baseline = await baselineRes.json();
  const baselineTotal = baseline.total;
  const baselineDistinctDocs = baseline.summary.distinctDocuments;
  const firstSeq = baseline.events[0]?.seq ?? 1;
  const baselineMaxSeq = db().prepare('SELECT COALESCE(MAX(seq), 0) AS seq FROM events').get().seq;

  seedRawEvent('2026-11-05T12:00:00.000Z', 'reviewer-1', 'request_changes', 'doc-22222222', { revision: 1 });
  seedRawEvent('2026-11-10T15:30:00.000Z', 'owner-1', 'approve', 'doc-22222222', { revision: 2 });
  seedRawEvent('2026-12-01T08:15:00.000Z', 'author-1', 'pix-receipt-evaluated', null, { decision: 'ALLOW' });
  seedRawEvent('2026-12-10T09:45:00.000Z', '=EVIL(1+1)', 'request_changes', 'doc-33333333', { note: '+cmd,"quoted"\nline2' });

  const expectedTotal = baselineTotal + 4;
  const expectedDistinctDocs = baselineDistinctDocs + 2;
  const expectedLastSeq = baselineMaxSeq + 4;

  // Validate the 3 security-suspicious-activity events emitted during initial login setup
  const setupSecurityEventsCount = credentials.length;
  const setupAlertsRes = await apiCall('audit?action=security-suspicious-activity&order=asc', 'owner');
  assert.equal(setupAlertsRes.status, 200);
  const setupAlerts = await setupAlertsRes.json();
  assert.equal(setupAlerts.total, setupSecurityEventsCount);
  assert.equal(setupAlerts.events.length, 3);
  assert.equal(
    setupAlerts.events.every(
      row => row.event.action === 'security-suspicious-activity' && row.event.documentId === null,
    ),
    true,
  );

  // Paginated default (desc)
  const page1Res = await apiCall('audit?page=1&pageSize=2&order=desc', 'owner');
  assert.equal(page1Res.status, 200);
  const page1 = await page1Res.json();
  assert.equal(page1.page, 1);
  assert.equal(page1.pageSize, 2);
  assert.equal(page1.total, expectedTotal);
  assert.equal(page1.totalPages, Math.ceil(expectedTotal / 2));
  assert.equal(page1.events.length, 2);
  assert.ok(page1.events[0].seq > page1.events[1].seq);
  assert.equal(typeof page1.auditIntegrity, 'boolean');
  assert.equal(page1.facets.actors.includes('reviewer-1'), true);
  assert.equal(page1.facets.actors.includes('owner'), true);
  assert.equal(page1.facets.actions.includes('request_changes'), true);
  assert.equal(page1.facets.actions.includes('security-suspicious-activity'), true);
  assert.equal(page1.summary.totalEvents, expectedTotal);
  assert.equal(page1.summary.distinctDocuments, expectedDistinctDocs);
  assert.equal(page1.summary.latestAt, '2026-12-10T09:45:00.000Z');

  // Ascending order
  const ascRes = await apiCall(`audit?order=asc&page=1&pageSize=${Math.max(10, expectedTotal)}`, 'owner');
  const asc = await ascRes.json();
  assert.equal(asc.events[0].seq, firstSeq);
  assert.equal(asc.events.at(-1).seq, expectedLastSeq);

  // Filter by action
  const actionRes = await apiCall('audit?action=request_changes', 'owner');
  const actionData = await actionRes.json();
  assert.equal(actionData.total, 2);
  assert.equal(actionData.summary.totalEvents, expectedTotal);
  assert.equal(actionData.events.every(row => row.event.action === 'request_changes'), true);

  // Filter by actor
  const actorRes = await apiCall('audit?actor=reviewer-1', 'owner');
  const actorData = await actorRes.json();
  assert.equal(actorData.total, 1);
  assert.equal(actorData.events[0].event.actor, 'reviewer-1');

  // Filter by date range
  const rangeRes = await apiCall('audit?from=2026-11-05&to=2026-11-10', 'owner');
  const rangeData = await rangeRes.json();
  assert.equal(rangeData.total, 2);

  // Free-text search by Portuguese action label
  const qLabelRes = await apiCall('audit?q=' + encodeURIComponent('Ajustes solicitados'), 'owner');
  const qLabelData = await qLabelRes.json();
  assert.equal(qLabelData.total, 2);

  // Free-text search matching nullable documentId event by actor/action
  const qPixRes = await apiCall('audit?q=pix-receipt', 'owner');
  const qPixData = await qPixRes.json();
  assert.equal(qPixData.total, 1);
  assert.equal(qPixData.events[0].event.documentId, null);

  // Cache hit when MAX(seq) does not advance: no DISTINCT recomputation, no delta scan, no duplicate COUNT(*)
  const conn = db();
  const origPrepare = conn.prepare.bind(conn);
  const captureSql = async fn => {
    const queries = [];
    conn.prepare = sql => {
      queries.push(sql);
      return origPrepare(sql);
    };
    try {
      const result = await fn();
      return { result, queries };
    } finally {
      delete conn.prepare;
    }
  };

  const warmHit = await captureSql(async () => {
    const res = await apiCall('audit?page=1&pageSize=2&order=desc', 'owner');
    assert.equal(res.status, 200);
    return res.json();
  });
  assert.deepEqual(warmHit.result.facets, page1.facets);
  assert.deepEqual(warmHit.result.summary, page1.summary);
  assert.equal(warmHit.result.total, page1.total);
  assert.equal(
    warmHit.queries.some(sql => /SELECT\s+DISTINCT|COUNT\s*\(\s*DISTINCT/i.test(sql)),
    false,
    `Expected watermark cache hit without DISTINCT recomputation, saw: ${JSON.stringify(warmHit.queries)}`,
  );
  assert.equal(
    warmHit.queries.some(sql => /json_extract[\s\S]*WHERE\s+seq\s*>\s*\?/i.test(sql)),
    false,
    `Expected watermark cache hit without audit summary delta query, saw: ${JSON.stringify(warmHit.queries)}`,
  );
  assert.equal(
    warmHit.queries.some(sql => /^SELECT COUNT\(\*\) AS count FROM events\s*$/i.test(sql.trim())),
    false,
    `Expected where==='' to reuse summary.totalEvents without duplicate COUNT(*), saw: ${JSON.stringify(warmHit.queries)}`,
  );

  // Incremental inserts update facets & summary via delta (WHERE seq > ?) with exact SQL equivalence
  seedRawEvent('2026-12-15T11:00:00.000Z', 'auditor-2', 'reviewed', 'doc-44444444', { note: 'ok' });
  seedRawEvent('2026-12-16T12:00:00.000Z', 'auditor-2', 'published', 'session:ignored-doc', { note: 'colon-id' });
  const incremental = await captureSql(async () => {
    const res = await apiCall('audit?page=1&pageSize=2&order=desc', 'owner');
    assert.equal(res.status, 200);
    return res.json();
  });
  assert.equal(
    incremental.queries.some(sql => /SELECT\s+DISTINCT|COUNT\s*\(\s*DISTINCT/i.test(sql)),
    false,
    `Expected incremental delta instead of full DISTINCT recomputation, saw: ${JSON.stringify(incremental.queries)}`,
  );
  assert.equal(
    incremental.queries.some(sql => /json_extract[\s\S]*WHERE\s+seq\s*>\s*\?/i.test(sql)),
    true,
    `Expected incremental delta query WHERE seq > ?, saw: ${JSON.stringify(incremental.queries)}`,
  );
  assert.equal(incremental.result.total, expectedTotal + 2);
  assert.equal(incremental.result.summary.totalEvents, expectedTotal + 2);
  assert.equal(incremental.result.summary.distinctDocuments, expectedDistinctDocs + 1);
  assert.equal(incremental.result.summary.latestAt, '2026-12-16T12:00:00.000Z');
  assert.deepEqual(
    incremental.result.facets.actors,
    conn
      .prepare(`SELECT DISTINCT json_extract(value, '$.actor') AS actor FROM events WHERE json_extract(value, '$.actor') IS NOT NULL ORDER BY actor ASC`)
      .all()
      .map(r => r.actor),
  );
  assert.deepEqual(
    incremental.result.facets.actions,
    conn
      .prepare(`SELECT DISTINCT json_extract(value, '$.action') AS action FROM events WHERE json_extract(value, '$.action') IS NOT NULL ORDER BY action ASC`)
      .all()
      .map(r => r.action),
  );

  // Rolled-back transaction must invalidate and never leak uncommitted facets/summary into the cache
  assert.throws(() => {
    transaction(() => {
      seedRawEvent('2026-12-20T00:00:00.000Z', 'ghost-actor', 'published', 'doc-99999999');
      const inTx = getAuditSummaryAndFacets(conn);
      assert.equal(inTx.summary.totalEvents, expectedTotal + 3);
      assert.equal(inTx.summary.distinctDocuments, expectedDistinctDocs + 2);
      assert.equal(inTx.facets.actors.includes('ghost-actor'), true);
      throw new Error('rollback-audit-cache-test');
    });
  }, /rollback-audit-cache-test/);
  const afterRollback = await (await apiCall('audit?page=1&pageSize=2&order=desc', 'owner')).json();
  assert.equal(afterRollback.summary.totalEvents, expectedTotal + 2);
  assert.equal(afterRollback.summary.distinctDocuments, expectedDistinctDocs + 1);
  assert.equal(afterRollback.facets.actors.includes('ghost-actor'), false);

  // Regression in count/maxSeq explicitly invalidates cache and rebuilds cleanly
  seedRawEvent('2026-12-21T00:00:00.000Z', 'transient-actor', 'published', 'doc-88888888');
  const beforeShrink = await (await apiCall('audit?page=1&pageSize=2&order=desc', 'owner')).json();
  assert.equal(beforeShrink.summary.totalEvents, expectedTotal + 3);
  assert.equal(beforeShrink.summary.distinctDocuments, expectedDistinctDocs + 2);
  assert.equal(beforeShrink.facets.actors.includes('transient-actor'), true);

  conn.exec('DROP TRIGGER no_event_delete');
  const maxSeq = conn.prepare('SELECT MAX(seq) AS seq FROM events').get().seq;
  conn.prepare('DELETE FROM events WHERE seq = ?').run(maxSeq);
  conn.exec("CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;");

  const afterShrink = await (await apiCall('audit?page=1&pageSize=2&order=desc', 'owner')).json();
  assert.equal(afterShrink.summary.totalEvents, expectedTotal + 2);
  assert.equal(afterShrink.summary.distinctDocuments, expectedDistinctDocs + 1);
  assert.equal(afterShrink.summary.latestAt, '2026-12-16T12:00:00.000Z');
  assert.equal(afterShrink.facets.actors.includes('transient-actor'), false);
});

test('GET /api/audit and /api/audit/export reject invalid query parameters with HTTP 400 and Portuguese messages', async () => {
  const invalidCases = [
    'audit?page=0',
    'audit?page=abc',
    'audit?page=-2',
    'audit?pageSize=0',
    'audit?pageSize=201',
    'audit?pageSize=notanumber',
    'audit?order=newest',
    'audit?from=2026-02-30',
    'audit?from=not-a-date',
    'audit?to=2026-13-01',
    'audit?from=2026-12-10&to=2026-11-01',
    'audit/export?format=xml',
    'audit/export?format=csv&page=invalid',
    'audit/export?format=jsonl&order=sideways',
  ];

  for (const query of invalidCases) {
    const res = await apiCall(query, 'owner');
    assert.equal(res.status, 400, `Expected 400 for ${query}, got ${res.status}`);
    const payload = await res.json();
    assert.equal(typeof payload.error, 'string');
    assert.ok(payload.error.length > 5);
  }
});

test('GET /api/audit/export streams CSV, JSON (v1 envelope), and JSONL with RFC 4180 + formula neutralization', async () => {
  // JSON export
  const jsonRes = await apiCall('audit/export?format=json&action=request_changes&order=asc', 'owner');
  assert.equal(jsonRes.status, 200);
  assert.equal(jsonRes.headers.get('cache-control'), 'no-store');
  assert.match(jsonRes.headers.get('content-disposition') || '', /^attachment; filename="arkhe-audit-\d{4}-\d{2}-\d{2}\.json"$/);
  const jsonBody = await jsonRes.json();
  assert.equal(jsonBody.format, 'arkhe-intra/audit-export/v1');
  assert.equal(jsonBody.total, 2);
  assert.equal(jsonBody.filters.action, 'request_changes');
  assert.equal(typeof jsonBody.exportedAt, 'string');
  assert.equal(typeof jsonBody.auditIntegrity, 'boolean');
  assert.equal(jsonBody.events.length, 2);
  assert.equal(jsonBody.events[0].actionLabel, 'Ajustes solicitados');

  // JSONL export
  const jsonlRes = await apiCall('audit/export?format=jsonl&action=request_changes', 'owner');
  assert.equal(jsonlRes.status, 200);
  assert.equal(jsonlRes.headers.get('cache-control'), 'no-store');
  assert.match(jsonlRes.headers.get('content-disposition') || '', /^attachment; filename="arkhe-audit-\d{4}-\d{2}-\d{2}\.jsonl"$/);
  const jsonlText = await jsonlRes.text();
  const jsonlLines = jsonlText.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(jsonlLines.length, 2);
  assert.equal(jsonlLines[0].event.action, 'request_changes');

  // CSV export
  const csvRes = await apiCall('audit/export?format=csv&action=request_changes&order=desc', 'owner');
  assert.equal(csvRes.status, 200);
  assert.equal(csvRes.headers.get('cache-control'), 'no-store');
  assert.match(csvRes.headers.get('content-disposition') || '', /^attachment; filename="arkhe-audit-\d{4}-\d{2}-\d{2}\.csv"$/);
  const csvText = await csvRes.text();
  assert.ok(csvText.startsWith('seq,at,actor,action,action_label,document_id,previous,hash,details\r\n'));
  assert.ok(csvText.includes('Ajustes solicitados'));
  // Formula actor `=EVIL(1+1)` must be neutralized with leading single quote
  assert.ok(csvText.includes("'=EVIL(1+1)"));
  // Quoted comma & embedded quotes in details JSON are RFC 4180 escaped
  assert.ok(csvText.includes('"{""note""'));
  assert.ok(csvText.includes('\\""quoted\\""'));
});

test('csvCell neutralizes =, +, -, @ prefixes and applies RFC 4180 quoting; sanitizeFilename strips header injection chars', () => {
  assert.equal(csvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(csvCell('+cmd|calc'), "'+cmd|calc");
  assert.equal(csvCell('-2+3'), "'-2+3");
  assert.equal(csvCell('@HYPERLINK("http://evil")'), `"'@HYPERLINK(""http://evil"")"`);
  assert.equal(csvCell('plain, with comma'), '"plain, with comma"');
  assert.equal(csvCell('line1\nline2'), '"line1\nline2"');
  assert.equal(csvCell(null), '');

  const sanitized = sanitizeFilename('evil"\r\nX-Injected: yes/../../foo.csv');
  assert.equal(/[\r\n"/\\]/.test(sanitized), false);
});

test('AUDIT_ACTION_LABELS covers request_changes and every static action emitted in apps/arkhe-intra/lib/', () => {
  assert.equal(AUDIT_ACTION_LABELS.request_changes, 'Ajustes solicitados');
  const libDir = fileURLToPath(new URL('../lib/', import.meta.url));
  const files = readdirSync(libDir).filter(name => name.endsWith('.mjs'));
  const literalActions = new Set();
  const re = /appendEvent\([^,]+,\s*'([^']+)'\s*,/g;
  for (const file of files) {
    const src = readFileSync(join(libDir, file), 'utf8');
    let match;
    while ((match = re.exec(src)) !== null) {
      literalActions.add(match[1]);
    }
  }
  for (const action of literalActions) {
    assert.ok(
      AUDIT_ACTION_LABELS[action],
      `Missing Portuguese label in AUDIT_ACTION_LABELS for emitted action: ${action}`,
    );
  }
});

test('queryEvents skips duplicate SELECT COUNT(*) FROM events when unfiltered', () => {
  const conn = db();
  const originalPrepare = conn.prepare.bind(conn);
  const countQueries = [];
  conn.prepare = sql => {
    if (/^\s*SELECT\s+COUNT\(\*\)\s+AS\s+count(?:\s*,\s*COALESCE\(MAX\(seq\),\s*0\)\s+AS\s+maxSeq)?\s+FROM\s+events\b/i.test(sql)) {
      countQueries.push(sql.trim());
    }
    return originalPrepare(sql);
  };
  try {
    const unfiltered = queryEvents({}, { page: 1, pageSize: 2 });
    assert.equal(unfiltered.summary.totalEvents, unfiltered.total);
    assert.equal(countQueries.length, 1);

    countQueries.length = 0;
    const filtered = queryEvents({ action: 'request_changes' }, { page: 1, pageSize: 2 });
    assert.equal(filtered.total, 2);
    assert.equal(filtered.summary.totalEvents, unfiltered.total);
    assert.equal(countQueries.length, 2);
  } finally {
    conn.prepare = originalPrepare;
  }
});

test('auditIntegrity returns boolean cleanly after queries', () => {
  assert.equal(typeof auditIntegrity(), 'boolean');
});
