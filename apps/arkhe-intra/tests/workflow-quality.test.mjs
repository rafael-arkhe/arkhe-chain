// Product acceptance: state-machine permissions (Jira-style) and event funnels (Mixpanel-style).
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign } from 'node:crypto';
import { startMockArkheRuntime } from './runtime-mock.mjs';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-workflow-quality-'));
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });
const { events, auditIntegrity } = await import('../lib/store.mjs');
const { allowed, createDocument, updateDocument, challenge, transition, summary } = await import('../lib/documents.mjs');
const {
  collectUniqueRevisions,
  computeRevisionDiff,
  formatUnifiedDiffText,
  MAX_LCS_LINES,
  resolveRevisionPair,
  swapRevisionSelection,
} = await import('../lib/revision-diff.mjs');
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
  await assert.rejects(() => transition(author, doc.id, stale), { status: 409 });
  await assert.rejects(() => transition(author, doc.id, { ...signed(author, doc, 'submit'), signature: 'invalid' }), { status: 422 });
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
  doc = await transition(reviewer, doc.id, signed(reviewer, doc, 'request_changes', { reason: secretReason }));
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

  doc = await transition(author, doc.id, signed(author, doc, 'submit'));
  doc = await transition(reviewer, doc.id, signed(reviewer, doc, 'review'));
  const approval = signed(owner, doc, 'approve');
  doc = await transition(owner, doc.id, approval);
  await assert.rejects(() => transition(owner, doc.id, approval), { status: 403 });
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
  doc = await transition(author, doc.id, signed(author, doc, 'submit'));
  doc = await transition(reviewer, doc.id, signed(reviewer, doc, 'request_changes', { reason: 'Detalhar controles de MFA no parágrafo 1.' }));

  const v2Fields = {
    title: 'Norma de Acesso v2',
    department: 'Segurança da Informação',
    body: 'SYNTHETIC-BODY-CYCLE-TWO\nLinha comum A\nLinha comum B\nControle MFA obrigatório',
  };
  doc = updateDocument(author, doc.id, { ...v2Fields, revision: doc.revision });
  doc = await transition(author, doc.id, signed(author, doc, 'submit'));
  doc = await transition(reviewer, doc.id, signed(reviewer, doc, 'review'));
  doc = await transition(owner, doc.id, signed(owner, doc, 'request_changes', { reason: 'Atualizar departamento para Governança & Segurança.' }));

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
  assert.equal(changedOnlyDiff.hunks.every(hunk => hunk.lines.every(line => line.type !== 'unchanged' && line.type !== 'context')), true);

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

  // formatUnifiedDiffText: caso com hunks, caso sem alterações e entrada nula fail-closed
  const unifiedText = formatUnifiedDiffText(diff, {
    baseRev: 1,
    targetRev: 2,
    documentTitle: 'Política de Retenção',
  });
  assert.equal(
    unifiedText,
    [
      '--- Política de Retenção (v1)',
      '+++ Política de Retenção (v2)',
      '@@ -1,3 +1,4 @@',
      ' Cláusula 1: Escopo.',
      '-Cláusula 2: Retenção de 1 ano.',
      '+Cláusula 2: Retenção de 5 anos.',
      '+Cláusula 2.1: Auditoria.',
      ' Cláusula 3: Vigência.',
    ].join('\n'),
  );
  assert.equal(
    formatUnifiedDiffText(unchanged, { baseRev: 2, targetRev: 2, documentTitle: 'Política de Retenção' }),
    '',
  );
  assert.equal(formatUnifiedDiffText(null, { baseRev: 1, targetRev: 2 }), '');
  assert.equal(formatUnifiedDiffText(undefined), '');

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

test('revision comparator helpers: inversão de revisões, lookup O(1) via Map e deduplicação O(k)', () => {
  // Inversão pura e involução (swap(swap(a, b)) === (a, b))
  const swapped = swapRevisionSelection(1, 3);
  assert.deepEqual(swapped, { baseRevision: 3, targetRevision: 1 });
  assert.deepEqual(swapRevisionSelection(swapped.baseRevision, swapped.targetRevision), {
    baseRevision: 1,
    targetRevision: 3,
  });

  // Lookup O(1) com Map e fallback seguro quando revisão não existe
  const v1 = { revision: 1, digest: 'd1' };
  const v2 = { revision: 2, digest: 'd2' };
  const v3 = { revision: 3, digest: 'd3' };
  const index = new Map([
    [v1.revision, v1],
    [v2.revision, v2],
    [v3.revision, v3],
  ]);

  assert.deepEqual(resolveRevisionPair(index, 1, 3, 2, 3), {
    effectiveBaseRev: 1,
    effectiveTargetRev: 3,
    baseEntry: v1,
    targetEntry: v3,
  });
  assert.deepEqual(resolveRevisionPair(index, 99, 100, 2, 3), {
    effectiveBaseRev: 2,
    effectiveTargetRev: 3,
    baseEntry: v2,
    targetEntry: v3,
  });

  // Deduplicação O(k) preservando primeira ocorrência e ignorando nulos/indefinidos
  assert.deepEqual(collectUniqueRevisions([v1, null, v2, undefined, v1, v3, v2]), [v1, v2, v3]);
  assert.deepEqual(collectUniqueRevisions([v2, v2]), [v2]);
  assert.deepEqual(collectUniqueRevisions([null, undefined]), []);
});

test('A03 consumidor (arkhe-intra): transition exige mediação arkhe-runtime-client (/v1) fail-closed e verifyDocument exige arkhe-verify-wasm', async () => {
  const { verifyDocument } = await import('../lib/documents.mjs');
  const prevUrl = process.env.ARKHE_RUNTIME_URL;
  const prevToken = process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  const prevWasm = process.env.ARKHE_VERIFY_WASM_MODULE;
  delete process.env.ARKHE_RUNTIME_URL;
  delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
  process.env.ARKHE_VERIFY_WASM_MODULE = '/nonexistent/arkhe_verify_wasm.js';

  try {
    const doc = createDocument(author, {
      title: 'A03 Intra Contrato',
      department: 'Governança',
      body: 'Transição protegida exige mediação do arkhe-runtime (/v1).',
    });
    const payload = signed(author, doc, 'submit');

    // (a) Sem arkhe-runtime configurado, transição protegida DEVE falhar fechado (503) sem alterar estado
    await assert.rejects(
      async () => transition(author, doc.id, payload),
      (err) => err?.status === 503 && err?.code === 'RUNTIME_UNCONFIGURED',
    );

    // (b) Quando ContainmentGate nega a transição, deve falhar fechado (403)
    const denyingClient = {
      async submitProtectedTransition() {
        const err = new Error('ContainmentGate negou a transição.');
        err.status = 403;
        err.code = 'CONTAINMENT_GATE_DENIED';
        throw err;
      },
    };
    await assert.rejects(
      async () => transition(author, doc.id, payload, { runtimeClient: denyingClient }),
      (err) => err?.status === 403 && err?.code === 'CONTAINMENT_GATE_DENIED',
    );

    // (c) Quando arkhe-runtime admite via /v1/work, persiste recibo WormGraph e verifica via arkhe-verify-wasm
    const calls = [];
    const recordHash = 'a'.repeat(64);
    const admittingClient = {
      async submitProtectedTransition(req) {
        calls.push(req);
        return {
          source: 'arkhe-runtime-client/v1',
          endpoint: '/v1/work',
          status: 'admitted',
          record_hash: recordHash,
          formal_verdict: 'ADMITTED',
          containment_gate: 'ALLOW',
          wormgraph_committed: true,
          admitted_at: new Date().toISOString(),
          evidence_digest: recordHash,
        };
      },
    };
    const updated = await transition(author, doc.id, payload, { runtimeClient: admittingClient });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].app, 'arkhe-intra');
    assert.equal(calls[0].action, 'submit');
    assert.equal(updated.state, 'review');
    assert.equal(updated.signatures.at(-1).runtimeReceipt.record_hash, recordHash);

    // (d) verifyDocument falha fechado se arkhe-verify-wasm estiver indisponível
    await assert.rejects(
      async () => verifyDocument(doc.id),
      (err) => err?.status === 503 && err?.code === 'VERIFY_WASM_UNAVAILABLE',
    );

    // (e) verifyDocument usa exclusivamente arkhe-verify-wasm quando disponível
    let wasmCalls = 0;
    const mockWasm = {
      blake3_hex(bytes) {
        wasmCalls += 1;
        return 'b'.repeat(64);
      },
    };
    const report = await verifyDocument(doc.id, { verifyWasm: mockWasm });
    assert.equal(report.engine, 'arkhe-verify-wasm');
    assert.ok(wasmCalls >= 1, 'verifyDocument deve invocar blake3_hex do arkhe-verify-wasm');
  } finally {
    if (prevUrl === undefined) delete process.env.ARKHE_RUNTIME_URL;
    else process.env.ARKHE_RUNTIME_URL = prevUrl;
    if (prevToken === undefined) delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
    else process.env.ARKHE_RUNTIME_BEARER_TOKEN = prevToken;
    if (prevWasm === undefined) delete process.env.ARKHE_VERIFY_WASM_MODULE;
    else process.env.ARKHE_VERIFY_WASM_MODULE = prevWasm;
  }
});

