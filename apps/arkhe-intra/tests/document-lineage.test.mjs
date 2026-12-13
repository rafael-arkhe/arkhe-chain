import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-lineage-test-'));
delete process.env.ARKHE_REKOR_URL;
delete process.env.ARKHE_REKOR_PUBLIC_KEY_FILE;
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });

const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const trust = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'trust.json')));
const { handle } = await import('../lib/http.mjs');
const { events, auditIntegrity } = await import('../lib/store.mjs');
const { digest } = await import('../lib/crypto.mjs');
const { verifyBundle } = await import('../public/offline/verify.mjs');

const origin = 'http://127.0.0.1:3003';
const cookies = {};

async function request(path, { method = 'GET', data, user, query = '' } = {}) {
  const url = origin + '/api/' + path + query;
  const req = new Request(url, {
    method,
    headers: {
      'Content-Type': 'application/json',
      Origin: origin,
      ...(user ? { Cookie: cookies[user] } : {}),
    },
    ...(method === 'GET' ? {} : { body: JSON.stringify(data ?? {}) }),
  });
  const response = await handle(req, path.split('/'));
  return { response, data: await response.json(), status: response.status };
}

async function login(role) {
  const credential = credentials.find(row => row.email.startsWith(role + '@'));
  const result = await request('login', { method: 'POST', data: credential });
  assert.equal(result.status, 200);
  cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
  return result.data;
}

async function signedTransition(id, role, action) {
  const challenge = await request(`documents/${id}/challenge`, { method: 'POST', user: role, data: { action } });
  assert.equal(challenge.status, 200, `challenge failed for ${role}/${action}: ${JSON.stringify(challenge.data)}`);
  const key = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, `${role}.private.pem`));
  const signature = sign(null, Buffer.from(challenge.data.statement), key).toString('base64');
  return request(`documents/${id}/transition`, {
    method: 'POST',
    user: role,
    data: { action, signature, revision: challenge.data.revision, digest: challenge.data.digest },
  });
}

test('immutable document forks, threaded review ledger, lineage grouping, and offline verification', async t => {
  await login('author');
  await login('reviewer');
  await login('owner');

  let v1;
  let v2;
  let comment1;
  let comment2;

  await t.test('reviewer logs threaded comments and signs reject, freezing v1 permanently', async () => {
    const created = await request('documents', {
      method: 'POST',
      user: 'author',
      data: {
        title: 'Política de Governança de IA',
        department: 'Jurídico & Compliance',
        body: '1. Objetivo e Escopo\nDiretrizes corporativas para IA.',
      },
    });
    assert.equal(created.status, 201);
    v1 = created.data;
    assert.equal(v1.lineageId, v1.id);
    assert.equal(v1.versionNumber, 1);

    // Cannot fork a draft document
    assert.equal((await request(`documents/${v1.id}/revisions`, { method: 'POST', user: 'author' })).status, 409);

    // Author submits v1 for review
    const submitted = await signedTransition(v1.id, 'author', 'submit');
    assert.equal(submitted.status, 200);
    assert.equal(submitted.data.state, 'review');

    // Reviewer posts two clause-scoped review comments
    const c1 = await request(`documents/${v1.id}/comments`, {
      method: 'POST',
      user: 'reviewer',
      data: { sectionRef: 'Cláusula 3.1', body: 'PRIVATE-COMMENT-SECRET-1: citar LGPD Art. 19.' },
    });
    assert.equal(c1.status, 201);
    comment1 = c1.data;
    assert.equal(comment1.status, 'open');
    assert.equal(comment1.sectionRef, 'Cláusula 3.1');

    const c2 = await request(`documents/${v1.id}/comments`, {
      method: 'POST',
      user: 'reviewer',
      data: { sectionRef: 'Anexo A', body: 'PRIVATE-COMMENT-SECRET-2: atualizar prazo para 366 dias.' },
    });
    assert.equal(c2.status, 201);
    comment2 = c2.data;

    // Reviewer signs reject
    const rejected = await signedTransition(v1.id, 'reviewer', 'reject');
    assert.equal(rejected.status, 200);
    v1 = rejected.data;
    assert.equal(v1.state, 'rejected');
    assert.equal(v1.signatures.length, 2);
    assert.equal(v1.signatures[1].action, 'reject');

    // Rejected document is immutable: PUT returns 403, further transitions return 403
    const putAttempt = await request(`documents/${v1.id}`, {
      method: 'PUT',
      user: 'author',
      data: { title: v1.title, department: v1.department, body: 'edited', revision: v1.revision },
    });
    assert.equal(putAttempt.status, 403);
    assert.equal((await request(`documents/${v1.id}/challenge`, { method: 'POST', user: 'reviewer', data: { action: 'review' } })).status, 403);
    assert.equal((await request(`documents/${v1.id}/challenge`, { method: 'POST', user: 'owner', data: { action: 'approve' } })).status, 403);

    // Single rejected version verifies cleanly via legacy v1 bundle
    const v1Bundle = (await request(`documents/${v1.id}/export`, { user: 'owner' })).data;
    assert.equal(v1Bundle.format, 'arkhe-intra/evidence/v1');
    const v1Verified = await verifyBundle(v1Bundle, trust, { blake3_hex: digest });
    assert.equal(v1Verified.integrity, 'PASS');
    assert.equal(v1Verified.state, 'PASS');
    assert.equal(v1Verified.signatures, 'PASS');
  });

  await t.test('author forks rejected v1 into linked v2 draft; duplicate fork returns 409; non-author returns 403', async () => {
    // Non-author cannot fork
    assert.equal((await request(`documents/${v1.id}/revisions`, { method: 'POST', user: 'reviewer' })).status, 403);
    assert.equal((await request(`documents/${v1.id}/revisions`, { method: 'POST', user: 'owner' })).status, 403);

    // Author forks v1 -> v2
    const forked = await request(`documents/${v1.id}/revisions`, { method: 'POST', user: 'author' });
    assert.equal(forked.status, 201);
    v2 = forked.data;
    assert.equal(v2.state, 'draft');
    assert.equal(v2.lineageId, v1.lineageId);
    assert.equal(v2.versionNumber, 2);
    assert.equal(v2.supersedesId, v1.id);
    assert.equal(v2.supersedesDigest, v1.digest);
    assert.equal(v2.body, v1.body);

    // Duplicate fork attempt fails with HTTP 409
    assert.equal((await request(`documents/${v1.id}/revisions`, { method: 'POST', user: 'author' })).status, 409);

    // Reviewer cannot read or comment on author's private draft v2
    assert.equal((await request(`documents/${v2.id}`, { user: 'reviewer' })).status, 404);
    assert.equal((await request(`documents/${v2.id}/comments`, { user: 'reviewer' })).status, 404);

    // Lineage grouping: dashboard shows 1 card per lineage (latest readable version)
    const authorDash = (await request('dashboard', { user: 'author' })).data;
    const authorLineageDocs = authorDash.documents.filter(d => d.lineageId === v1.lineageId);
    assert.equal(authorLineageDocs.length, 1);
    assert.equal(authorLineageDocs[0].id, v2.id);
    assert.equal(authorLineageDocs[0].versionNumber, 2);

    const reviewerDash = (await request('dashboard', { user: 'reviewer' })).data;
    const reviewerLineageDocs = reviewerDash.documents.filter(d => d.lineageId === v1.lineageId);
    assert.equal(reviewerLineageDocs.length, 1);
    assert.equal(reviewerLineageDocs[0].id, v1.id);
    assert.equal(reviewerLineageDocs[0].state, 'rejected');

    // Author sees v1 comments on v2, replies in thread, resolves both, edits v2, and completes 3-party approval
    const v2Comments = (await request(`documents/${v2.id}/comments`, { user: 'author' })).data;
    assert.equal(v2Comments.comments.length, 2);

    const reply = await request(`documents/${v2.id}/comments`, {
      method: 'POST',
      user: 'author',
      data: { parentId: comment1.id, body: 'PRIVATE-REPLY-SECRET: atualizado conforme LGPD Art. 19.' },
    });
    assert.equal(reply.status, 201);
    assert.equal(reply.data.parentId, comment1.id);

    const res1 = await request(`documents/${v2.id}/comments/${comment1.id}/resolve`, { method: 'POST', user: 'author' });
    assert.equal(res1.status, 200);
    assert.equal(res1.data.status, 'resolved');

    const res2 = await request(`documents/${v2.id}/comments/${comment2.id}/resolve`, { method: 'POST', user: 'author' });
    assert.equal(res2.status, 200);
    assert.equal(res2.data.status, 'resolved');

    // Privacy guardrail: comment bodies must never appear in global events audit trail
    const allEventsJson = JSON.stringify(events());
    assert.doesNotMatch(allEventsJson, /PRIVATE-COMMENT-SECRET|PRIVATE-REPLY-SECRET/);
    assert.equal(auditIntegrity(), true);

    // Edit v2 and complete submit -> review -> approve
    const edited = await request(`documents/${v2.id}`, {
      method: 'PUT',
      user: 'author',
      data: {
        title: v2.title,
        department: v2.department,
        body: v2.body + '\nCláusula 3.1: LGPD Art. 19.\nAnexo A: retenção de 366 dias.',
        revision: v2.revision,
      },
    });
    assert.equal(edited.status, 200);
    assert.equal((await signedTransition(v2.id, 'author', 'submit')).data.state, 'review');

    // Now reviewer sees v2 as the latest version in the lineage
    const reviewerRevs = (await request(`documents/${v2.id}/revisions`, { user: 'reviewer' })).data;
    assert.deepEqual(reviewerRevs.revisions.map(r => r.versionNumber), [1, 2]);

    assert.equal((await signedTransition(v2.id, 'reviewer', 'review')).data.state, 'reviewed');
    const approved = await signedTransition(v2.id, 'owner', 'approve');
    assert.equal(approved.data.state, 'approved');
    v2 = approved.data;
  });

  await t.test('owner can also sign reject in reviewed state', async () => {
    const doc = (await request('documents', {
      method: 'POST',
      user: 'author',
      data: { title: 'Política de Retenção', department: 'Governança', body: 'Texto inicial.' },
    })).data;
    await signedTransition(doc.id, 'author', 'submit');
    await signedTransition(doc.id, 'reviewer', 'review');
    const ownerRejected = await signedTransition(doc.id, 'owner', 'reject');
    assert.equal(ownerRejected.status, 200);
    assert.equal(ownerRejected.data.state, 'rejected');
    assert.equal(ownerRejected.data.signatures.length, 3);
    assert.equal(ownerRejected.data.signatures[2].action, 'reject');

    const bundle = (await request(`documents/${doc.id}/export`, { user: 'owner' })).data;
    const verified = await verifyBundle(bundle, trust, { blake3_hex: digest });
    assert.equal(verified.integrity, 'PASS');
    assert.equal(verified.state, 'PASS');
    assert.equal(verified.signatures, 'PASS');
  });

  await t.test('lineage/v1 export verifies cleanly and detects ancestor or supersedesDigest tampering', async () => {
    const lineageBundle = (await request(`documents/${v2.id}/export`, { user: 'owner' })).data;
    assert.equal(lineageBundle.format, 'arkhe-intra/lineage/v1');
    assert.equal(lineageBundle.revisions.length, 2);
    assert.equal(lineageBundle.revisions[0].id, v1.id);
    assert.equal(lineageBundle.revisions[1].id, v2.id);
    assert.equal(lineageBundle.revisions[1].supersedesDigest, v1.digest);

    const wasm = { blake3_hex: digest };
    const valid = await verifyBundle(lineageBundle, trust, wasm);
    assert.equal(valid.integrity, 'PASS');
    assert.equal(valid.state, 'PASS');
    assert.equal(valid.signatures, 'PASS');
    assert.equal(valid.lineage, 'PASS');
    assert.equal(valid.verdict, 'INCONCLUSIVE'); // offline anchor is INCONCLUSIVE

    // Tamper with v1 ancestor body -> FAIL
    const tamperedAncestor = structuredClone(lineageBundle);
    tamperedAncestor.revisions[0].body += ' TAMPERED';
    const resAncestor = await verifyBundle(tamperedAncestor, trust, wasm);
    assert.equal(resAncestor.integrity, 'FAIL');
    assert.equal(resAncestor.verdict, 'FAIL');

    // Tamper with v2 supersedesDigest link -> FAIL
    const tamperedLink = structuredClone(lineageBundle);
    tamperedLink.revisions[1].supersedesDigest = '0'.repeat(64);
    const resLink = await verifyBundle(tamperedLink, trust, wasm);
    assert.equal(resLink.lineage, 'FAIL');
    assert.equal(resLink.verdict, 'FAIL');

    // Tamper with v1 rejection signature -> FAIL
    const tamperedSig = structuredClone(lineageBundle);
    tamperedSig.revisions[0].signatures[1].statement += ' ';
    const resSig = await verifyBundle(tamperedSig, trust, wasm);
    assert.equal(resSig.signatures, 'FAIL');
    assert.equal(resSig.verdict, 'FAIL');
  });
});
