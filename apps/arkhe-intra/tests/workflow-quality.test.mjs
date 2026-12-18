// Product acceptance: state-machine permissions (Jira-style) and event funnels (Mixpanel-style).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-workflow-quality-'));
const { allowed, createDocument, updateDocument, challenge, transition, summary } = await import('../lib/documents.mjs');
const { events, auditIntegrity } = await import('../lib/store.mjs');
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

test('multi-cycle request_changes archives distinct snapshots without leaking body text into audit events', async () => {
  const { computeRevisionDiff, MAX_LINE_DIFF_LINES, LARGE_DOCUMENT_CHAR_THRESHOLD } = await import('../lib/revision-diff.mjs');
  const v1Fields = {
    title: 'Norma de Acesso v1',
    department: 'Segurança da Informação',
    body: 'SYNTHETIC-BODY-CYCLE-ONE\nLinha comum A\nLinha comum B',
  };
  let doc = createDocument(author, v1Fields);
  doc = transition(author, doc.id, signed(author, doc, 'submit'));
  doc = transition(reviewer, doc.id, signed(reviewer, doc, 'request_changes', { reason: 'Detalhar controles de MFA no parágrafo 1.' }));

  const v2Fields = {
    title: 'Norma de Acesso v2',
    department: 'Segurança da Informação',
    body: 'SYNTHETIC-BODY-CYCLE-TWO\nLinha comum A\nLinha comum B\nControle MFA obrigatório',
  };
  doc = updateDocument(author, doc.id, { ...v2Fields, revision: doc.revision });
  doc = transition(author, doc.id, signed(author, doc, 'submit'));
  doc = transition(reviewer, doc.id, signed(reviewer, doc, 'review'));
  doc = transition(owner, doc.id, signed(owner, doc, 'request_changes', { reason: 'Atualizar departamento para Governança & Segurança.' }));

  const v3Fields = {
    title: 'Norma de Acesso v3',
    department: 'Governança & Segurança',
    body: 'SYNTHETIC-BODY-CYCLE-THREE\nLinha comum A\nControle MFA obrigatório\nAuditoria trimestral',
  };
  doc = updateDocument(author, doc.id, { ...v3Fields, revision: doc.revision });

  assert.equal(doc.revision, 3);
  assert.equal(doc.revisionHistory.length, 2);
  assert.deepEqual(doc.revisionHistory[0].snapshot, v1Fields);
  assert.deepEqual(doc.revisionHistory[1].snapshot, v2Fields);
  assert.notEqual(doc.revisionHistory[0].snapshot.body, doc.revisionHistory[1].snapshot.body);

  // Audit events must never leak archived snapshot body text
  const docEvents = events().filter(row => row.event.documentId === doc.id);
  for (const row of docEvents) {
    assert.doesNotMatch(
      JSON.stringify(row.event),
      /SYNTHETIC-BODY-CYCLE-ONE|SYNTHETIC-BODY-CYCLE-TWO|SYNTHETIC-BODY-CYCLE-THREE/,
    );
  }

  // Diff engine: unified hunks, side-by-side pairing, changed-only filter, and metadata diffs
  const diff = computeRevisionDiff(doc.revisionHistory[0].snapshot, {
    title: doc.title,
    department: doc.department,
    body: doc.body,
  });
  assert.equal(diff.mode, 'line');
  assert.equal(diff.identical, false);
  assert.equal(diff.metadataDiffs.find(m => m.field === 'title')?.changed, true);
  assert.equal(diff.metadataDiffs.find(m => m.field === 'department')?.changed, true);
  assert.ok(diff.hunks.length >= 1);
  assert.ok(diff.sideBySideRows.some(row => row.changed && row.left?.type === 'removed' && row.right?.type === 'added'));

  const changedOnlyDiff = computeRevisionDiff(
    doc.revisionHistory[0].snapshot,
    { title: doc.title, department: doc.department, body: doc.body },
    { changedOnly: true },
  );
  assert.equal(changedOnlyDiff.sideBySideRows.every(row => row.changed), true);
  assert.equal(changedOnlyDiff.hunks.every(hunk => hunk.lines.every(line => line.type !== 'context')), true);

  // Performance guardrail: >2,000 lines or >=50,000 chars falls back to paragraph diffing
  const largeBase = Array.from({ length: MAX_LINE_DIFF_LINES + 50 }, (_, i) => `Linha ${i + 1}`).join('\n');
  const largeTarget = largeBase + '\n\nParágrafo final adicionado.';
  const largeDiff = computeRevisionDiff(
    { title: 'Doc Grande', department: 'TI', body: largeBase },
    { title: 'Doc Grande', department: 'TI', body: largeTarget },
  );
  assert.equal(largeDiff.mode, 'paragraph');
  assert.equal(largeDiff.truncatedToParagraph, true);
  assert.equal(largeDiff.stats.added, 1);

  const fiftyKBase = 'A'.repeat(LARGE_DOCUMENT_CHAR_THRESHOLD);
  const fiftyKDiff = computeRevisionDiff(
    { title: '50k', department: 'TI', body: fiftyKBase },
    { title: '50k', department: 'TI', body: fiftyKBase + '\n\nNovo parágrafo' },
  );
  assert.equal(fiftyKDiff.mode, 'paragraph');
  assert.equal(fiftyKDiff.truncatedToParagraph, true);
});
