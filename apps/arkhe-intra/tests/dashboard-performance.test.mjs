import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-dashboard-perf-'));

const {
  db,
  transaction,
  saveDocument,
  documents,
  appendEvent,
  events,
  eventCount,
  auditIntegrity,
  createHashChainIntegrityChecker,
  documentCounts,
  documentSummaries,
  pendingTaskSummaries,
} = await import('../lib/store.mjs');
const { canReadDocument, allowed, summary } = await import('../lib/documents.mjs');

function seedDoc({ id, authorId, state, body = 'Conteúdo sintético', signatures = [], receipt = null }) {
  const doc = {
    id,
    revision: 1,
    title: `Documento ${id}`,
    department: 'Jurídico',
    body,
    authorId,
    state,
    createdAt: new Date().toISOString(),
    signatures,
    receipt,
    digest: 'a'.repeat(64),
  };
  if (state === 'published') doc.publishedAt = new Date().toISOString();
  saveDocument(doc);
  return doc;
}

test('indexed SQLite document summaries, counts and tasks match canReadDocument and allowed across all roles', () => {
  const authorA = { id: 'author-a', role: 'author' };
  const authorB = { id: 'author-b', role: 'author' };
  const reviewer = { id: 'reviewer-1', role: 'reviewer' };
  const owner = { id: 'owner-1', role: 'owner' };

  const longBody = 'X'.repeat(500);
  const sigOwner = { actorId: owner.id, action: 'review', statement: 'stmt', signature: 'sig', publicKey: 'pk', at: new Date().toISOString() };
  const sigOther = { actorId: reviewer.id, action: 'review', statement: 'stmt', signature: 'sig', publicKey: 'pk', at: new Date().toISOString() };

  seedDoc({ id: 'd-draft-a', authorId: authorA.id, state: 'draft', body: longBody });
  seedDoc({ id: 'd-draft-b', authorId: authorB.id, state: 'draft', body: longBody });
  seedDoc({ id: 'd-draft-rev', authorId: reviewer.id, state: 'draft', body: longBody });
  seedDoc({ id: 'd-changes-a', authorId: authorA.id, state: 'changes_requested', body: longBody, signatures: [sigOther] });
  seedDoc({ id: 'd-review-a', authorId: authorA.id, state: 'review', body: longBody, signatures: [sigOther] });
  seedDoc({ id: 'd-review-rev', authorId: reviewer.id, state: 'review', body: longBody });
  seedDoc({ id: 'd-reviewed-open', authorId: authorA.id, state: 'reviewed', body: longBody, signatures: [sigOther] });
  seedDoc({ id: 'd-reviewed-signed-by-owner', authorId: authorA.id, state: 'reviewed', body: longBody, signatures: [sigOwner] });
  seedDoc({ id: 'd-approved', authorId: authorA.id, state: 'approved', body: longBody, signatures: [sigOther, sigOwner] });
  seedDoc({ id: 'd-anchoring', authorId: authorB.id, state: 'anchoring', body: longBody, signatures: [sigOther] });
  seedDoc({ id: 'd-published', authorId: authorA.id, state: 'published', body: longBody, signatures: [sigOther, sigOwner], receipt: { logIndex: 1, integratedTime: 1000 } });

  const allDocs = documents();
  for (const actor of [authorA, authorB, reviewer, owner]) {
    const expectedDocs = allDocs.filter(doc => canReadDocument(actor, doc));
    const expectedTasks = expectedDocs.filter(
      doc =>
        ['submit', 'review', 'approve'].some(action => allowed(actor, doc, action)) ||
        (actor.role === 'author' && doc.authorId === actor.id && doc.state === 'changes_requested') ||
        (actor.role === 'owner' && ['approved', 'anchoring'].includes(doc.state)),
    );
    const expectedPublished = expectedDocs.filter(doc => doc.state === 'published').length;

    const counts = documentCounts(actor);
    assert.deepEqual(counts, {
      documents: expectedDocs.length,
      published: expectedPublished,
      pending: expectedTasks.length,
    }, `counts mismatch for ${actor.id}`);

    const fullDocs = documentSummaries(actor);
    const fullTasks = pendingTaskSummaries(actor);
    assert.deepEqual(fullDocs.map(d => d.id), expectedDocs.map(d => d.id), `docs mismatch for ${actor.id}`);
    assert.deepEqual(fullTasks.map(d => d.id), expectedTasks.map(d => d.id), `tasks mismatch for ${actor.id}`);

    const fullSummary = summary(actor);
    assert.deepEqual(fullSummary.documents.map(d => d.id), expectedDocs.map(d => d.id));
    assert.deepEqual(fullSummary.tasks.map(d => d.id), expectedTasks.map(d => d.id));
    assert.equal(fullSummary.counts.documents, expectedDocs.length);
    assert.equal(fullSummary.counts.published, expectedPublished);
    assert.equal(fullSummary.counts.pending, expectedTasks.length);
  }

  // Owner already signed d-reviewed-signed-by-owner so it must not appear in owner pending tasks
  const ownerTasks = pendingTaskSummaries(owner);
  assert.equal(ownerTasks.some(d => d.id === 'd-reviewed-signed-by-owner'), false);
  assert.equal(ownerTasks.some(d => d.id === 'd-reviewed-open'), true);
  assert.equal(ownerTasks.some(d => d.id === 'd-approved'), true);
  assert.equal(ownerTasks.some(d => d.id === 'd-anchoring'), true);

  // Bounded limit projection truncates body to 160 chars, omits signatures/receipt, keeps counts/presence
  const bounded = summary(owner, { limit: 2 });
  assert.equal(bounded.documents.length, 2);
  assert.equal(bounded.counts.documents, allDocs.length);
  const pubSummary = bounded.documents.find(d => d.id === 'd-published');
  assert.ok(pubSummary);
  assert.equal(pubSummary.body.length, 160);
  assert.equal('signatures' in pubSummary, false);
  assert.equal('receipt' in pubSummary, false);
  assert.equal(pubSummary.signatureCount, 2);
  assert.equal(pubSummary.hasReceipt, true);
});

test('summary(user, { mode: "status" }) skips document reads and reports event count only for owner', () => {
  appendEvent('owner-1', 'created', 'd-1', {});
  const ownerStatus = summary({ id: 'owner-1', role: 'owner' }, { mode: 'status' });
  assert.deepEqual(ownerStatus.documents, []);
  assert.deepEqual(ownerStatus.tasks, []);
  assert.equal(ownerStatus.counts.documents, null);
  assert.equal(ownerStatus.counts.published, null);
  assert.equal(ownerStatus.counts.pending, null);
  assert.equal(ownerStatus.counts.events, eventCount());
  assert.equal(ownerStatus.counts.events, events().length);
  assert.equal(ownerStatus.auditIntegrity, true);

  const authorStatus = summary({ id: 'author-a', role: 'author' }, { mode: 'status' });
  assert.deepEqual(authorStatus.documents, []);
  assert.deepEqual(authorStatus.tasks, []);
  assert.equal(authorStatus.counts.events, null);
  assert.equal(authorStatus.auditIntegrity, true);
});

test('incremental auditIntegrity() handles rolled-back transactions, appended tampering, and shrunk history', () => {
  appendEvent('owner-1', 'created', 'd-2', {});
  assert.equal(auditIntegrity(), true);
  const countBefore = eventCount();

  // Rolled-back transaction must NOT advance the watermark
  assert.throws(() => {
    transaction(() => {
      appendEvent('owner-1', 'edited', 'd-2', {});
      assert.equal(auditIntegrity(), true);
      throw new Error('rollback-test');
    });
  }, /rollback-test/);
  assert.equal(eventCount(), countBefore);
  assert.equal(auditIntegrity(), true);

  // Subsequent valid append still verifies cleanly
  appendEvent('owner-1', 'submit', 'd-2', {});
  assert.equal(eventCount(), countBefore + 1);
  assert.equal(auditIntegrity(), true);

  // Tampered newly appended row is detected immediately
  db().prepare("INSERT INTO events(value, previous, hash) VALUES(?, ?, ?)").run(
    JSON.stringify({ at: new Date().toISOString(), actor: 'mallory', action: 'forged', documentId: 'd-2', details: {} }),
    'f'.repeat(64),
    'e'.repeat(64),
  );
  assert.equal(auditIntegrity(), false);

  // After removing the tampered row (shrinking count/maxSeq), watermark resets and valid prefix passes again
  db().exec('DROP TRIGGER no_event_delete');
  const maxSeq = db().prepare('SELECT MAX(seq) AS seq FROM events').get().seq;
  db().prepare('DELETE FROM events WHERE seq = ?').run(maxSeq);
  db().exec("CREATE TRIGGER IF NOT EXISTS no_event_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;");
  assert.equal(auditIntegrity(), true);

  // Strict identifier validation rejects disallowed tables, SQL injection payloads, and mismatched payload columns
  assert.throws(() => createHashChainIntegrityChecker({ table: 'documents', payloadColumn: 'value' }), RangeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'events; DROP TABLE events', payloadColumn: 'value' }), RangeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'toString', payloadColumn: 'value' }), RangeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'events', payloadColumn: 'payload' }), RangeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'gov_events', payloadColumn: 'value' }), RangeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'events', payloadColumn: 'value', genesisHash: '' }), TypeError);
  assert.throws(() => createHashChainIntegrityChecker({ table: 'events', payloadColumn: 'value', hashFn: null }), TypeError);
});

test('GET /api/dashboard supports mode=status, bounded limit, and rejects invalid query params with 400', async () => {
  execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], { env: process.env, stdio: 'pipe' });
  const { login } = await import('../lib/auth.mjs');
  const { handle } = await import('../lib/http.mjs');
  const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
  const { token } = await login(ownerCred.email, ownerCred.password);

  async function getDashboard(query = '') {
    const url = 'http://127.0.0.1:3003/api/dashboard' + query;
    return handle(
      new Request(url, {
        method: 'GET',
        headers: { Cookie: 'arkhe_session=' + token },
      }),
      ['dashboard'],
    );
  }

  const fullRes = await getDashboard('');
  assert.equal(fullRes.status, 200);
  const fullData = await fullRes.json();
  assert.ok(fullData.documents.length > 2);
  assert.deepEqual(fullData.team, { activeAuthors: 1, activeReviewers: 1, pendingInvitations: 0, pendingRequests: 0 });

  const limitedRes = await getDashboard('?limit=2');
  assert.equal(limitedRes.status, 200);
  const limitedData = await limitedRes.json();
  assert.equal(limitedData.documents.length, 2);
  assert.equal(limitedData.counts.documents, fullData.counts.documents);
  assert.equal('signatures' in limitedData.documents[0], false);

  const statusRes = await getDashboard('?mode=status');
  assert.equal(statusRes.status, 200);
  const statusData = await statusRes.json();
  assert.deepEqual(statusData.documents, []);
  assert.deepEqual(statusData.tasks, []);
  assert.equal(statusData.counts.documents, null);
  assert.equal(typeof statusData.counts.events, 'number');
  assert.equal(statusData.auditIntegrity, true);

  for (const invalid of ['?mode=invalid', '?limit=0', '?limit=-5', '?limit=abc', '?limit=101']) {
    const res = await getDashboard(invalid);
    assert.equal(res.status, 400, `expected 400 for ${invalid}`);
  }
});

test('documentCounts queries use covering index documents_state_author_id', () => {
  const connection = db();
  const indexes = connection
    .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='documents' AND name NOT LIKE 'sqlite_autoindex_%' ORDER BY name")
    .all()
    .map(row => row.name);
  assert.deepEqual(indexes, ['documents_author_id', 'documents_state_author_id']);

  const queries = [
    {
      label: 'reviewer hiddenDrafts',
      sql: `SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.state') = 'draft' AND COALESCE(json_extract(value, '$.authorId'), '') != ?`,
      params: ['reviewer-1'],
    },
    {
      label: 'author published',
      sql: `SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.authorId') = ? AND json_extract(value, '$.state') = 'published'`,
      params: ['author-a'],
    },
    {
      label: 'published by state prefix',
      sql: `SELECT COUNT(*) AS count FROM documents WHERE json_extract(value, '$.state') = 'published'`,
      params: [],
    },
  ];

  for (const { label, sql, params } of queries) {
    const plan = connection
      .prepare(`EXPLAIN QUERY PLAN ${sql}`)
      .all(...params)
      .map(row => row.detail)
      .join('\n');
    assert.ok(
      plan.includes('USING COVERING INDEX documents_state_author_id'),
      `expected ${label} to use covering index documents_state_author_id, got:\n${plan}`,
    );
  }
});

test('account_recovery_requests pending query uses partial index account_recovery_requests_pending', () => {
  const connection = db();
  const indexes = connection
    .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='account_recovery_requests' AND name NOT LIKE 'sqlite_autoindex_%' ORDER BY name")
    .all()
    .map(row => row.name);
  assert.ok(
    indexes.includes('account_recovery_requests_pending'),
    `expected account_recovery_requests_pending index, got: ${indexes.join(', ')}`,
  );

  const plan = connection
    .prepare(
      "EXPLAIN QUERY PLAN SELECT id, target_id AS targetId, revision, public_key AS publicKey, status FROM account_recovery_requests WHERE status='pending'",
    )
    .all()
    .map(row => row.detail)
    .join('\n');
  assert.ok(
    plan.includes('SEARCH account_recovery_requests USING INDEX account_recovery_requests_pending'),
    `expected pending recovery query to use partial index account_recovery_requests_pending, got:\n${plan}`,
  );
  assert.equal(
    /\bSCAN account_recovery_requests\b/.test(plan),
    false,
    `expected no full table SCAN on account_recovery_requests, got:\n${plan}`,
  );
});

test('retention and recovery queries use B-tree indexes without SCAN or USE TEMP B-TREE', () => {
  const connection = db();
  const partialIndexContracts = [
    {
      name: 'account_recovery_grants_unconsumed_target',
      table: 'account_recovery_grants',
      predicate: /\bWHERE\s+consumed\s*=\s*0\b/i,
    },
    {
      name: 'credential_requests_approved',
      table: 'credential_requests',
      predicate: /\bWHERE\s+status\s*=\s*'approved'/i,
    },
    {
      name: 'account_recovery_requests_non_pending',
      table: 'account_recovery_requests',
      predicate: /\bWHERE\s+status\s*!=\s*'pending'/i,
    },
  ];

  for (const { name, table, predicate } of partialIndexContracts) {
    const row = connection
      .prepare("SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND name=?")
      .get(table, name);
    assert.ok(row?.sql, `expected partial index ${name} on ${table}`);
    assert.match(
      row.sql,
      predicate,
      `expected ${name} to be a partial index matching ${predicate}, got: ${row.sql}`,
    );
  }

  const cases = [
    {
      label: 'auth_login_history retention purge',
      indexName: 'auth_login_history_logged_in_at',
      sql: 'DELETE FROM auth_login_history WHERE logged_in_at < ?',
      params: ['2026-01-01T00:00:00.000Z'],
    },
    {
      label: 'account_actions retention purge',
      indexName: 'account_actions_expires',
      sql: 'DELETE FROM account_actions WHERE expires <= ?',
      params: [Date.now()],
    },
    {
      label: 'account_recovery_grants retention purge',
      indexName: 'account_recovery_grants_expires',
      sql: 'DELETE FROM account_recovery_grants WHERE expires <= ?',
      params: [Date.now()],
    },
    {
      label: 'account_recovery_requests pending lookup',
      indexName: 'account_recovery_requests_pending',
      sql: "SELECT id, target_id AS targetId, revision, public_key AS publicKey, status FROM account_recovery_requests WHERE status = 'pending'",
      params: [],
    },
    {
      label: 'sessions revoke by user_id',
      indexName: 'sessions_user',
      sql: 'DELETE FROM sessions WHERE user_id=?',
      params: ['author-a'],
    },
    {
      label: 'account_recovery_grants invalidate unconsumed by target_id',
      indexName: 'account_recovery_grants_unconsumed_target',
      sql: 'UPDATE account_recovery_grants SET expires=0 WHERE target_id=? AND consumed=0',
      params: ['author-a'],
    },
    {
      label: 'auth enrolled accounts join approved credential_requests',
      indexName: 'credential_requests_approved',
      sql: "SELECT a.value,r.approval_statement,r.approval_signature,r.reviewed_at,r.reviewed_by FROM enrolled_accounts a JOIN credential_requests r ON r.id=a.id WHERE r.status='approved'",
      params: [],
    },
    {
      label: 'credential_requests LGPD retention purge with SARGable timestamp predicate',
      indexName: 'credential_requests_status_ts',
      sql: "DELETE FROM credential_requests WHERE status IN ('rejected','approved') AND (EXISTS (SELECT 1 FROM credential_invitations ci WHERE ci.id = credential_requests.invitation_id AND ci.expires_at <= ?) OR (reviewed_at <= ? OR (reviewed_at IS NULL AND created_at <= ?)))",
      params: [Date.now(), '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'],
    },
    {
      label: 'account_recovery_requests LGPD retention purge with SARGable status predicate',
      indexName: 'account_recovery_requests_status',
      sql: "DELETE FROM account_recovery_requests WHERE (status < 'pending' OR status > 'pending') AND (NOT EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id) OR EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id AND g.expires <= ?))",
      params: [Date.now()],
    },
    {
      label: 'account_recovery_requests non-pending retention purge',
      indexName: 'account_recovery_requests_non_pending',
      allowPartialCoveringIndexScan: true,
      sql: "DELETE FROM account_recovery_requests WHERE status != 'pending' AND (NOT EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id) OR EXISTS (SELECT 1 FROM account_recovery_grants g WHERE g.id = account_recovery_requests.grant_id AND g.expires <= ?))",
      params: [Date.now()],
    },
  ];

  for (const { label, indexName, sql, params, allowPartialCoveringIndexScan = false } of cases) {
    const plan = connection
      .prepare(`EXPLAIN QUERY PLAN ${sql}`)
      .all(...params)
      .map(row => row.detail)
      .join('\n');
    if (allowPartialCoveringIndexScan) {
      const hasFullTableScan = plan
        .split('\n')
        .some(line => /\bSCAN\b/.test(line) && !/\bUSING\s+(?:COVERING\s+)?INDEX\b/.test(line));
      assert.equal(
        hasFullTableScan,
        false,
        `expected ${label} to avoid full table SCAN, got:\n${plan}`,
      );
      assert.ok(
        plan.includes(`USING COVERING INDEX ${indexName}`),
        `expected ${label} to use covering partial index ${indexName}, got:\n${plan}`,
      );
    } else {
      assert.equal(
        /\bSCAN\b/.test(plan),
        false,
        `expected ${label} to avoid table SCAN, got:\n${plan}`,
      );
    }
    assert.equal(
      plan.includes('USE TEMP B-TREE'),
      false,
      `expected ${label} to avoid USE TEMP B-TREE, got:\n${plan}`,
    );
    assert.ok(
      plan.includes(indexName),
      `expected ${label} to use index ${indexName}, got:\n${plan}`,
    );
  }

  const retentionSource = readFileSync(fileURLToPath(new URL('../lib/lgpd-retention.mjs', import.meta.url)), 'utf8');
  assert.equal(
    retentionSource.includes('COALESCE(reviewed_at, created_at)'),
    false,
    'lgpd-retention.mjs must not wrap reviewed_at/created_at in non-SARGable COALESCE',
  );
  assert.ok(
    retentionSource.includes('(reviewed_at <= ? OR (reviewed_at IS NULL AND created_at <= ?))'),
    'lgpd-retention.mjs must use SARGable timestamp predicate for credential_requests_status_ts',
  );
  assert.ok(
    retentionSource.includes("(status < 'pending' OR status > 'pending')"),
    'lgpd-retention.mjs must use SARGable status predicate for account_recovery_requests_status',
  );
});

