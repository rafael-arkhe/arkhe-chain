// Product acceptance: state-machine permissions (Jira-style) and event funnels (Mixpanel-style).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-workflow-quality-'));
const { events, auditIntegrity } = await import('../lib/store.mjs');
const { allowed, createDocument, updateDocument, challenge, transition, summary } = await import('../lib/documents.mjs');
const { computeRevisionDiff, MAX_LCS_LINES } = await import('../lib/revision-diff.mjs');
function user(id, role) {
  const key = generateKeyPairSync('ed25519');
  return { id, role, publicKey: key.publicKey.export({ type: 'spki', format: 'pem' }), privateKey: key.privateKey };
}
const author = user('qa-author', 'author'), reviewer = user('qa-reviewer', 'reviewer'), owner = user('qa-owner', 'owner');
const stranger = user('qa-other-author', 'author');
function signed(user, doc, action, options = {}) {
  const value = challenge(user, doc.id, action, options);
  return {
    action,
    revision: value.revision,
    digest: value.digest,
    signature: sign(null, Buffer.from(value.statement), user.privateKey).toString('base64'),
    ...(options.reason !== undefined ? { reason: options.reason } : {}),
  };
}
test('workflow permission matrix: all seven states, four identities and five actions (140 cases)', () => {
  let count = 0;
  for (const state of ['draft', 'review', 'reviewed', 'changes_requested', 'approved', 'anchoring', 'published']) {
    for (const who of [author, reviewer, owner, stranger]) {
      for (const action of ['submit', 'review', 'approve', 'request_changes', 'unknown']) {
        const expected = state === 'draft' && who === author && action === 'submit' ||
          state === 'review' && who === reviewer && (action === 'review' || action === 'request_changes') ||
          state === 'reviewed' && who === owner && (action === 'approve' || action === 'request_changes');
        assert.equal(allowed(who, { state, authorId: author.id, signatures: [] }, action), expected, `${state}/${who.role}/${who.id}/${action}`);
        count++;
      }
    }
  }
  assert.equal(count, 140);
  assert.equal(allowed({ ...reviewer, id: author.id }, { state: 'review', authorId: author.id, signatures: [] }, 'review'), false);
  assert.equal(allowed({ ...reviewer, id: author.id }, { state: 'review', authorId: author.id, signatures: [] }, 'request_changes'), false);
  assert.equal(allowed({ ...owner, id: author.id }, { state: 'reviewed', authorId: author.id, signatures: [] }, 'request_changes'), false);
  assert.equal(allowed(owner, { state: 'reviewed', authorId: author.id, signatures: [{ actorId: owner.id }] }, 'approve'), false);
  assert.equal(allowed(owner, { state: 'reviewed', authorId: author.id, signatures: [{ actorId: owner.id }] }, 'request_changes'), false);
});
test('event funnel: stale version, forged signature, duplicate click, rejection loop and replay produce clean bounded events', async () => {
  const fields = { title: 'QA funnel', department: 'Jurídico', body: 'SYNTHETIC-PRIVATE-BODY' };
  let doc = createDocument(author, fields);
  const stale = signed(author, doc, 'submit');
  doc = updateDocument(author, doc.id, { ...fields, revision: 1, body: fields.body + ' v2' });
  const before = events().length;
  assert.throws(() => transition(author, doc.id, stale), { status: 409 });
  assert.throws(() => transition(author, doc.id, { ...signed(author, doc, 'submit'), signature: 'invalid' }), { status: 422 });
  assert.equal(events().length, before);
  const input = signed(author, doc, 'submit');
  const attempts = await Promise.allSettled([0, 1, 2].map(() => Promise.resolve().then(() => transition(author, doc.id, input))));
  assert.equal(attempts.filter(value => value.status === 'fulfilled').length, 1);
  assert.equal(attempts.filter(value => value.status === 'rejected').length, 2);
  doc = attempts.find(value => value.status === 'fulfilled').value;

  // Short or missing reason is rejected with 400
  assert.throws(() => challenge(reviewer, doc.id, 'request_changes', { reason: 'curto' }), { status: 400 });
  assert.throws(() => challenge(reviewer, doc.id, 'request_changes', { reason: 'a'.repeat(2001) }), { status: 400 });

  // Signed request_changes from review -> changes_requested -> author edits -> archives cycle -> draft
  const secretReason = 'SYNTHETIC-SECRET-REJECTION-NOTE cláusula 4.2 incorreta';
  doc = transition(reviewer, doc.id, signed(reviewer, doc, 'request_changes', { reason: secretReason }));
  assert.equal(doc.state, 'changes_requested');
  assert.equal(summary(author).tasks.some(value => value.id === doc.id), true);

  doc = updateDocument(author, doc.id, { ...fields, revision: doc.revision, body: fields.body + ' v3 corrigida' });
  assert.equal(doc.state, 'draft');
  assert.equal(doc.revision, 3);
  assert.equal(doc.signatures.length, 0);
  assert.equal(doc.revisionHistory.length, 1);
  assert.equal(doc.revisionHistory[0].revision, 2);
  assert.equal(doc.revisionHistory[0].rejection.reason, secretReason);
  assert.deepEqual(doc.revisionHistory[0].snapshot, {
    title: fields.title,
    department: fields.department,
    body: fields.body + ' v2',
  });

  doc = transition(author, doc.id, signed(author, doc, 'submit'));
  doc = transition(reviewer, doc.id, signed(reviewer, doc, 'review'));
  const approval = signed(owner, doc, 'approve');
  doc = transition(owner, doc.id, approval);
  assert.throws(() => transition(owner, doc.id, approval), { status: 403 });
  assert.throws(() => challenge(owner, doc.id, 'request_changes', { reason: 'Tentativa após aprovação' }), { status: 403 });
  assert.throws(() => updateDocument(author, doc.id, { ...fields, revision: doc.revision }), { status: 403 });

  const funnel = events().filter(row => row.event.documentId === doc.id).map(row => row.event);
  assert.deepEqual(funnel.map(event => event.action), ['created', 'edited', 'submit', 'request_changes', 'edited', 'submit', 'review', 'approve']);
  const rejectEvent = funnel.find(event => event.action === 'request_changes');
  assert.match(rejectEvent.details.reasonDigest, /^[a-f0-9]{64}$/);
  for (const event of funnel) {
    assert.equal(Number.isNaN(Date.parse(event.at)), false);
    assert.equal(event.documentId, doc.id);
    assert.equal(typeof event.actor, 'string');
    assert.doesNotMatch(JSON.stringify(event), /SYNTHETIC-PRIVATE-BODY|SYNTHETIC-SECRET-REJECTION-NOTE|PRIVATE KEY|password|signature/i);
  }
  const dashboard = summary(owner);
  assert.equal(dashboard.counts.documents, dashboard.documents.length);
  assert.equal(dashboard.counts.pending, dashboard.tasks.length);
  assert.equal(dashboard.documents.find(value => value.id === doc.id).state, 'approved');
  assert.equal(auditIntegrity(), true);
});

test('revision diff: line hunks, metadata change flags, and paragraph fallback above 2000 lines', () => {
  const previous = {
    title: 'Política de Retenção v1',
    department: 'Jurídico',
    body: ['Cláusula 1: Escopo.', 'Cláusula 2: Retenção de 1 ano.', 'Cláusula 3: Vigência.'].join('\n'),
  };
  const current = {
    title: 'Política de Retenção v2',
    department: 'Jurídico & Compliance',
    body: ['Cláusula 1: Escopo.', 'Cláusula 2: Retenção de 5 anos.', 'Cláusula 2.1: Auditoria.', 'Cláusula 3: Vigência.'].join('\n'),
  };
  const diff = computeRevisionDiff(previous, current);
  assert.equal(diff.granularity, 'line');
  assert.equal(diff.titleChanged, true);
  assert.equal(diff.departmentChanged, true);
  assert.equal(diff.bodyChanged, true);
  assert.equal(diff.hasChanges, true);
  assert.equal(diff.removedCount, 1);
  assert.equal(diff.addedCount, 2);
  assert.equal(diff.unchangedCount, 2);
  assert.equal(diff.hunks.length, 1);
  assert.deepEqual(
    diff.hunks[0].lines.map(line => [line.type, line.text]),
    [
      ['unchanged', 'Cláusula 1: Escopo.'],
      ['removed', 'Cláusula 2: Retenção de 1 ano.'],
      ['added', 'Cláusula 2: Retenção de 5 anos.'],
      ['added', 'Cláusula 2.1: Auditoria.'],
      ['unchanged', 'Cláusula 3: Vigência.'],
    ],
  );

  const unchanged = computeRevisionDiff(current, current);
  assert.equal(unchanged.hasChanges, false);
  assert.equal(unchanged.hunks.length, 0);

  // > 2000 lines (~44,000 chars <= 50,000 limit) falls back to paragraph-level comparison within strict bounds
  const blockCount = 120;
  const linesPerBlock = Math.ceil((MAX_LCS_LINES + 200) / blockCount);
  const prevParagraphs = Array.from({ length: blockCount }, (_, b) =>
    Array.from({ length: linesPerBlock }, (_, l) => `P${b}-L${l}: norma`).join('\n'),
  );
  const currParagraphs = [...prevParagraphs];
  currParagraphs[60] = currParagraphs[60].replace('norma', 'norma revisada');
  const prevLargeBody = prevParagraphs.join('\n\n');
  const currLargeBody = currParagraphs.join('\n\n');
  assert.ok(prevLargeBody.length <= 50000 && prevLargeBody.split('\n').length > MAX_LCS_LINES);

  const startedAt = Date.now();
  const largeDiff = computeRevisionDiff(
    { title: 'Grande', department: 'TI', body: prevLargeBody },
    { title: 'Grande', department: 'TI', body: currLargeBody },
  );
  const elapsedMs = Date.now() - startedAt;
  assert.equal(largeDiff.granularity, 'paragraph');
  assert.equal(largeDiff.bodyChanged, true);
  assert.equal(largeDiff.removedCount, 1);
  assert.equal(largeDiff.addedCount, 1);
  assert.ok(elapsedMs < 2000, `paragraph fallback took too long: ${elapsedMs}ms`);
});
