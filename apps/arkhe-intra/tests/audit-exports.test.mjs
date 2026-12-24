import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { sign } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-audit-exports-'));
delete process.env.ARKHE_REKOR_URL;
delete process.env.ARKHE_REKOR_PUBLIC_KEY_FILE;

execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });

const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json'), 'utf8'));
const trust = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'trust.json'), 'utf8'));

const { handle } = await import('../lib/http.mjs');
const { db, appendEvent, auditIntegrity } = await import('../lib/store.mjs');
const { digest } = await import('../lib/crypto.mjs');
const {
  escapeCsvCell,
  recoverInterruptedAuditExportJobs,
  cleanupExpiredAuditExports,
  exportDirectory,
} = await import('../lib/audit-exports.mjs');
const {
  verifyBundle,
  parseOfflineJsonFile,
  describeOfflineVerdictStatus,
  OFFLINE_EVIDENCE_MAX_BYTES,
  OFFLINE_TRUST_MAX_BYTES,
} = await import('../public/offline/verify.mjs');

const origin = 'http://127.0.0.1:3003';
const cookies = {};

async function request(pathWithQuery, { method = 'GET', data, user, raw = false } = {}) {
  const [pathOnly] = pathWithQuery.split('?');
  const req = new Request(origin + '/api/' + pathWithQuery, {
    method,
    headers: {
      'Content-Type': 'application/json',
      Origin: origin,
      ...(user ? { Cookie: cookies[user] } : {}),
    },
    ...(method === 'GET' ? {} : { body: JSON.stringify(data ?? {}) }),
  });
  const response = await handle(req, pathOnly.split('/'));
  if (raw) {
    return { response, status: response.status, text: await response.text() };
  }
  return { response, status: response.status, data: await response.json() };
}

async function login(role) {
  const credential = credentials.find(row => row.email.startsWith(role + '@'));
  const result = await request('login', { method: 'POST', data: credential });
  assert.equal(result.status, 200);
  cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
  return result.data;
}

async function signedTransition(id, role, action, extra = {}) {
  const challenge = await request(`documents/${id}/challenge`, {
    method: 'POST',
    user: role,
    data: { action, ...extra },
  });
  assert.equal(challenge.status, 200);
  const key = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, `${role}.private.pem`));
  const signature = sign(null, Buffer.from(challenge.data.statement), key).toString('base64');
  return request(`documents/${id}/transition`, {
    method: 'POST',
    user: role,
    data: {
      action,
      signature,
      revision: challenge.data.revision,
      digest: challenge.data.digest,
      ...extra,
    },
  });
}

async function waitForJob(jobId, user = 'owner', timeoutMs = 5000) {
  const started = Date.now();
  for (;;) {
    const res = await request(`audit/exports/${jobId}`, { user });
    assert.equal(res.status, 200);
    if (res.data.status === 'ready' || res.data.status === 'failed') {
      return res.data;
    }
    if (Date.now() - started > timeoutMs) {
      throw new Error(`Timed out waiting for export job ${jobId} (last status=${res.data.status})`);
    }
    await new Promise(resolveTimer => setTimeout(resolveTimer, 25));
  }
}

test('verifiable signed audit bundles, indexed pagination, RBAC, CSV escaping, recovery and TTL cleanup', async t => {
  const author = await login('author');
  const reviewer = await login('reviewer');
  const owner = await login('owner');

  // Seed realistic workflow including request_changes and formula-like payload
  const created = await request('documents', {
    method: 'POST',
    user: 'author',
    data: {
      title: 'Política de Auditoria',
      department: 'Conformidade',
      body: 'Cláusula 1: eventos assinados com BLAKE3 e Ed25519.',
    },
  });
  assert.equal(created.status, 201);
  const docId = created.data.id;
  assert.equal((await signedTransition(docId, 'author', 'submit')).status, 200);
  const returned = await signedTransition(docId, 'reviewer', 'request_changes', {
    reason: 'Incluir política de retenção de 24 horas para pacotes temporários.',
  });
  assert.equal(returned.status, 200);
  assert.equal(returned.data.state, 'changes_requested');

  // Append synthetic events with spreadsheet formula prefixes to test CSV escaping
  appendEvent('=HYPERLINK("http://evil.invalid")', 'edited', docId, { note: '+SUM(A1:A2)', tag: '@cmd', neg: '-1+1' });

  await t.test('GET /api/audit supports indexed filtering, pagination, and canonical events/summary contract', async () => {
    const defaultPage = await request('audit', { user: 'owner' });
    assert.equal(defaultPage.status, 200);
    assert.equal(Array.isArray(defaultPage.data.events), true);
    assert.ok(defaultPage.data.events.length >= 4);
    assert.ok(defaultPage.data.summary.totalEvents >= 4);
    assert.ok(defaultPage.data.summary.distinctDocuments >= 1);
    assert.equal(typeof defaultPage.data.summary.latestAt, 'string');
    assert.equal(typeof defaultPage.data.auditIntegrity, 'boolean');

    const paged = await request('audit?page=1&pageSize=2&order=desc', { user: 'owner' });
    assert.equal(paged.status, 200);
    assert.equal(paged.data.events.length, 2);
    assert.equal(paged.data.page, 1);
    assert.equal(paged.data.pageSize, 2);
    assert.ok(paged.data.total >= 4);
    assert.ok(paged.data.events[0].seq > paged.data.events[1].seq);

    const byAction = await request('audit?action=request_changes&page=1&pageSize=10', { user: 'owner' });
    assert.equal(byAction.status, 200);
    assert.equal(byAction.data.total, 1);
    assert.equal(byAction.data.events[0].event.action, 'request_changes');
    assert.equal(byAction.data.events[0].event.actor, reviewer.id);

    const byActor = await request(`audit?actor=${encodeURIComponent(author.id)}&order=asc`, { user: 'owner' });
    assert.equal(byActor.status, 200);
    assert.ok(byActor.data.events.length >= 2);
    assert.equal(byActor.data.events.every(row => row.event.actor === author.id), true);

    const byQuery = await request(`audit?q=${encodeURIComponent(docId.slice(0, 8))}`, { user: 'owner' });
    assert.equal(byQuery.status, 200);
    assert.ok(byQuery.data.total >= 3);

    const today = new Date().toISOString().slice(0, 10);
    const byDate = await request(`audit?from=${today}&to=${today}`, { user: 'owner' });
    assert.equal(byDate.status, 200);
    assert.ok(byDate.data.total >= 4);

    const plan = db()
      .prepare(`EXPLAIN QUERY PLAN SELECT seq, value, previous, hash FROM events WHERE json_extract(value, '$.action') = ? ORDER BY seq DESC LIMIT 25`)
      .all('request_changes');
    assert.equal(
      plan.some(row => String(row.detail || '').includes('events_action')),
      true,
      `Expected events_action index in query plan, got: ${JSON.stringify(plan)}`,
    );
  });

  await t.test('RBAC: non-owners receive HTTP 403 on /api/audit and /api/audit/exports*', async () => {
    for (const role of ['author', 'reviewer']) {
      assert.equal((await request('audit?page=1', { user: role })).status, 403);
      assert.equal((await request('audit/exports', { user: role })).status, 403);
      assert.equal(
        (await request('audit/exports', { method: 'POST', user: role, data: { format: 'bundle-json' } })).status,
        403,
      );
      assert.equal(
        (await request('audit/exports/00000000-0000-4000-8000-000000000001/download', { user: role })).status,
        403,
      );
    }
  });

  await t.test('bundle-json export runs asynchronously, records audit-exported, signs with Ed25519, and verifies offline', async () => {
    const queued = await request('audit/exports', {
      method: 'POST',
      user: 'owner',
      data: { format: 'bundle-json', filters: {} },
    });
    assert.equal(queued.status, 202);
    assert.equal(queued.data.format, 'bundle-json');
    assert.ok(['queued', 'running', 'ready'].includes(queued.data.status));

    // Verify audit-exported event was appended and auditIntegrity remains true
    const exportedEvents = await request('audit?action=audit-exported', { user: 'owner' });
    assert.equal(exportedEvents.status, 200);
    assert.equal(
      exportedEvents.data.events.some(row => row.event.documentId === `audit-export:${queued.data.id}`),
      true,
    );
    assert.equal(auditIntegrity(), true);

    const ready = await waitForJob(queued.data.id);
    assert.equal(ready.status, 'ready');
    assert.equal(ready.downloadable, true);
    assert.ok(ready.signStatement);

    // Check file permissions (0600) inside local data directory
    const dbRow = db().prepare('SELECT file_path FROM audit_export_jobs WHERE id = ?').get(ready.id);
    assert.ok(dbRow.file_path.startsWith(exportDirectory()));
    assert.equal(statSync(dbRow.file_path).mode & 0o777, 0o600);

    // Download unsigned bundle and verify offline
    const unsignedDl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
    assert.equal(unsignedDl.status, 200);
    const unsignedBundle = JSON.parse(unsignedDl.text);
    assert.equal(unsignedBundle.format, 'arkhe-intra/audit-bundle/v1');
    const wasm = { blake3_hex: digest };

    const unsignedResult = await verifyBundle(unsignedBundle, trust, wasm);
    assert.equal(unsignedResult.integrity, 'PASS');
    assert.equal(unsignedResult.state, 'PASS');
    assert.equal(unsignedResult.signatures, 'INCONCLUSIVE');
    assert.equal(unsignedResult.verdict, 'INCONCLUSIVE');
    assert.equal(
      unsignedBundle.events.some(row => row.event.action === 'request_changes' && row.actionLabel === 'Ajustes solicitados'),
      true,
    );

    // Sign manifest with owner's Ed25519 key
    const ownerPem = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem'));
    const signature = sign(null, Buffer.from(ready.signStatement), ownerPem).toString('base64');
    const signedRes = await request(`audit/exports/${ready.id}/sign`, {
      method: 'POST',
      user: 'owner',
      data: { signature },
    });
    assert.equal(signedRes.status, 200);
    assert.equal(signedRes.data.signed, true);
    assert.equal(signedRes.data.signature.actorId, owner.id);
    assert.equal(statSync(dbRow.file_path).mode & 0o777, 0o600);

    const signedDl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
    const signedBundle = JSON.parse(signedDl.text);

    // Valid signed bundle with trust.json -> PASS across all checks
    const verified = await verifyBundle(signedBundle, trust, wasm);
    assert.equal(verified.integrity, 'PASS');
    assert.equal(verified.state, 'PASS');
    assert.equal(verified.signatures, 'PASS');
    assert.equal(verified.verdict, 'PASS');

    // Tamper 1 byte in an event -> FAIL
    const tamperedEvent = structuredClone(signedBundle);
    tamperedEvent.events[0].event.actor += 'x';
    const tamperedEventResult = await verifyBundle(tamperedEvent, trust, wasm);
    assert.equal(tamperedEventResult.integrity, 'FAIL');
    assert.equal(tamperedEventResult.verdict, 'FAIL');

    // Tamper 1 byte in raw value -> FAIL
    const tamperedValue = structuredClone(signedBundle);
    tamperedValue.events[0].value = tamperedValue.events[0].value.replace('created', 'edited');
    const tamperedValueResult = await verifyBundle(tamperedValue, trust, wasm);
    assert.equal(tamperedValueResult.integrity, 'FAIL');
    assert.equal(tamperedValueResult.verdict, 'FAIL');

    // Tamper signature -> FAIL
    const tamperedSig = structuredClone(signedBundle);
    tamperedSig.signature.signature = Buffer.alloc(64).toString('base64');
    const tamperedSigResult = await verifyBundle(tamperedSig, trust, wasm);
    assert.equal(tamperedSigResult.signatures, 'FAIL');
    assert.equal(tamperedSigResult.verdict, 'FAIL');
  });

  await t.test('CSV export escapes formula prefixes (=, +, -, @), uses RFC 4180 quoting, and renders Ajustes solicitados', async () => {
    assert.equal(escapeCsvCell('=1+1'), "'=1+1");
    assert.equal(escapeCsvCell('+SUM(A1)'), "'+SUM(A1)");
    assert.equal(escapeCsvCell('-2+3'), "'-2+3");
    assert.equal(escapeCsvCell('@cmd'), "'@cmd");
    assert.equal(escapeCsvCell('hello, "world"'), '"hello, ""world"""');

    const queued = await request('audit/exports', {
      method: 'POST',
      user: 'owner',
      data: { format: 'csv', filters: {} },
    });
    assert.equal(queued.status, 202);
    const ready = await waitForJob(queued.data.id);
    assert.equal(ready.status, 'ready');

    const dl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
    assert.equal(dl.status, 200);
    assert.match(dl.response.headers.get('content-type') || '', /text\/csv/);
    assert.ok(dl.text.includes('Ajustes solicitados'));
    assert.ok(dl.text.includes('"\'=HYPERLINK(""http://evil.invalid"")"'));
  });

  await t.test('JSONL export produces valid newline-delimited JSON with filtered rows', async () => {
    const queued = await request('audit/exports', {
      method: 'POST',
      user: 'owner',
      data: { format: 'jsonl', filters: { action: 'request_changes' } },
    });
    assert.equal(queued.status, 202);
    const ready = await waitForJob(queued.data.id);
    assert.equal(ready.status, 'ready');
    assert.equal(ready.rowCount, 1);

    const dl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
    assert.equal(dl.status, 200);
    const lines = dl.text.trim().split('\n');
    assert.equal(lines.length, 1);
    const parsed = JSON.parse(lines[0]);
    assert.equal(parsed.event.action, 'request_changes');
    assert.equal(parsed.actionLabel, 'Ajustes solicitados');
  });

  await t.test('startup recovery marks interrupted running jobs failed and supports safe retry', async () => {
    const interruptedId = '11111111-1111-4111-8111-111111111111';
    db()
      .prepare(
        `INSERT INTO audit_export_jobs(
          id, created_by, format, filters_json, snapshot_seq, status,
          row_count, total_rows, processed_rows, file_name, created_at, expires_at
        ) VALUES(?, ?, 'jsonl', '{}', 1, 'running', 0, 1, 0, 'interrupted.jsonl', ?, ?)`,
      )
      .run(interruptedId, owner.id, new Date().toISOString(), Date.now() + 60_000);

    const recovered = recoverInterruptedAuditExportJobs();
    assert.equal(recovered, 1);

    const failedJob = await request(`audit/exports/${interruptedId}`, { user: 'owner' });
    assert.equal(failedJob.status, 200);
    assert.equal(failedJob.data.status, 'failed');
    assert.match(failedJob.data.error, /reinício/i);

    const retried = await request(`audit/exports/${interruptedId}/retry`, {
      method: 'POST',
      user: 'owner',
      data: {},
    });
    assert.equal(retried.status, 202);
    const done = await waitForJob(retried.data.id);
    assert.equal(done.status, 'ready');
  });

  await t.test('expired export files are purged automatically and download returns 410', async () => {
    const queued = await request('audit/exports', {
      method: 'POST',
      user: 'owner',
      data: { format: 'bundle-json', filters: { action: 'request_changes' } },
    });
    assert.equal(queued.status, 202);
    const ready = await waitForJob(queued.data.id);
    assert.equal(ready.status, 'ready');

    const row = db().prepare('SELECT file_path FROM audit_export_jobs WHERE id = ?').get(ready.id);
    assert.equal(existsSync(row.file_path), true);

    // Force expiration in the past
    db().prepare('UPDATE audit_export_jobs SET expires_at = ? WHERE id = ?').run(Date.now() - 1000, ready.id);
    const purged = cleanupExpiredAuditExports(Date.now());
    assert.ok(purged >= 1);
    assert.equal(existsSync(row.file_path), false);

    const dl = await request(`audit/exports/${ready.id}/download`, { user: 'owner' });
    assert.equal(dl.status, 410);
  });

  await t.test('auditoria/page.tsx satisfies UI/API contract parity, shared RBAC, and manual signing', async () => {
    const apiRes = await request('audit?page=1&pageSize=25&order=desc', { user: 'owner' });
    assert.equal(apiRes.status, 200);
    const payload = apiRes.data;

    const pageSrc = readFileSync(resolve(cwd, 'app/auditoria/page.tsx'), 'utf8');
    const shellSrc = readFileSync(resolve(cwd, 'components/shell.tsx'), 'utf8');
    const typesSrc = readFileSync(resolve(cwd, 'lib/types.ts'), 'utf8');

    // Every data?.<key>, data?.summary.<key>, and data?.facets.<key> consumed by auditoria/page.tsx must exist in GET /api/audit
    const topLevelProps = new Set([...pageSrc.matchAll(/(?<!\.)\bdata\?\.([a-zA-Z0-9_]+)/g)].map(m => m[1]));
    assert.ok(topLevelProps.size > 0, 'Expected auditoria/page.tsx to read properties from data');
    for (const key of topLevelProps) {
      assert.ok(
        Object.prototype.hasOwnProperty.call(payload, key),
        `auditoria/page.tsx reads data?.${key}, which is missing from GET /api/audit keys: ${Object.keys(payload).join(', ')}`,
      );
    }

    const summaryProps = new Set([...pageSrc.matchAll(/(?<!\.)\bdata\?\.summary\.([a-zA-Z0-9_]+)/g)].map(m => m[1]));
    assert.ok(summaryProps.has('distinctDocuments'), 'auditoria/page.tsx must read data?.summary.distinctDocuments');
    for (const key of summaryProps) {
      assert.ok(
        Object.prototype.hasOwnProperty.call(payload.summary, key),
        `auditoria/page.tsx reads data?.summary.${key}, which is missing from GET /api/audit summary keys: ${Object.keys(payload.summary).join(', ')}`,
      );
    }

    const facetProps = new Set([...pageSrc.matchAll(/(?<!\.)\bdata\?\.facets\.([a-zA-Z0-9_]+)/g)].map(m => m[1]));
    assert.ok(facetProps.size > 0, 'Expected auditoria/page.tsx to read properties from data.facets');
    for (const key of facetProps) {
      assert.ok(
        Object.prototype.hasOwnProperty.call(payload.facets, key),
        `auditoria/page.tsx reads data?.facets.${key}, which is missing from GET /api/audit facets keys: ${Object.keys(payload.facets).join(', ')}`,
      );
    }

    assert.ok(typesSrc.includes('export type AuditQueryResponse'));
    assert.ok(typesSrc.includes('distinctDocuments: number'));
    assert.ok(pageSrc.includes('AuditQueryResponse'), 'auditoria/page.tsx must consume AuditQueryResponse');
    assert.equal(pageSrc.includes('data?.items'), false, 'auditoria/page.tsx must not read legacy data?.items');
    assert.equal(pageSrc.includes('documentCount'), false, 'auditoria/page.tsx must not read legacy documentCount');
    assert.ok(pageSrc.includes('enabled: isOwner'), 'auditoria/page.tsx must gate owner-only queries behind isOwner');
    assert.ok(pageSrc.includes("request_changes: 'Ajustes solicitados'"));
    assert.ok(pageSrc.includes('<ArkheDrawer'));
    assert.ok(pageSrc.includes('Exportar pacote de auditoria'));
    assert.ok(pageSrc.includes('handleSignJob'), 'auditoria/page.tsx must support manual signing for ready bundles');
    assert.ok(pageSrc.includes('Assinar Ed25519'), 'auditoria/page.tsx must render manual Ed25519 signing button');
    assert.equal(/className="[^"]*(?:^|\s)card(?:\s|")/.test(pageSrc), false);

    // Shared RBAC metadata: /auditoria must be ownerOnly=true in lib/types.ts and consumed by both shell.tsx and auditoria/page.tsx
    const { ROUTE_ACCESS, canAccessRoute } = await import('../lib/types.ts');
    assert.equal(ROUTE_ACCESS['/auditoria'].ownerOnly, true);
    assert.equal(canAccessRoute('/auditoria', 'owner'), true);
    assert.equal(canAccessRoute('/auditoria', 'author'), false);
    assert.equal(canAccessRoute('/auditoria', 'reviewer'), false);
    assert.equal(canAccessRoute('/auditoria', null), false);
    assert.equal(canAccessRoute('/documentos', 'author'), true);
    assert.ok(shellSrc.includes('canAccessRoute('), 'components/shell.tsx must derive visibility from shared canAccessRoute');
    assert.equal(
      /\['\/auditoria'[^\]]*false\]/.test(shellSrc),
      false,
      'components/shell.tsx must not hardcode /auditoria as ownerOnly=false',
    );
    assert.ok(
      pageSrc.includes("canAccessRoute('/auditoria'"),
      'app/auditoria/page.tsx must guard route access via shared canAccessRoute',
    );
    assert.equal(auditIntegrity(), true);
  });
});

test('offline_verifier_returns_inconclusive_for_unsigned_or_untrusted_audit_bundle', async () => {
  const owner = await login('owner');
  const queued = await request('audit/exports', {
    method: 'POST',
    user: 'owner',
    data: { format: 'bundle-json', filters: {} },
  });
  assert.equal(queued.status, 202);
  const ready = await waitForJob(queued.data.id);
  assert.equal(ready.status, 'ready');

  const unsignedDl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
  assert.equal(unsignedDl.status, 200);
  const unsignedBundle = JSON.parse(unsignedDl.text);
  const wasm = { blake3_hex: digest };

  // Unsigned bundle -> integrity/state PASS, signatures/verdict INCONCLUSIVE
  const unsignedResult = await verifyBundle(unsignedBundle, trust, wasm);
  assert.equal(unsignedResult.integrity, 'PASS');
  assert.equal(unsignedResult.state, 'PASS');
  assert.equal(unsignedResult.signatures, 'INCONCLUSIVE');
  assert.equal(unsignedResult.verdict, 'INCONCLUSIVE');

  // Sign manifest with owner's Ed25519 key
  const ownerPem = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem'));
  const signature = sign(null, Buffer.from(ready.signStatement), ownerPem).toString('base64');
  const signedRes = await request(`audit/exports/${ready.id}/sign`, {
    method: 'POST',
    user: 'owner',
    data: { signature },
  });
  assert.equal(signedRes.status, 200);

  const signedDl = await request(`audit/exports/${ready.id}/download`, { user: 'owner', raw: true });
  const signedBundle = JSON.parse(signedDl.text);

  // Signed bundle without trust.json -> INCONCLUSIVE
  const noTrustResult = await verifyBundle(signedBundle, null, wasm);
  assert.equal(noTrustResult.integrity, 'PASS');
  assert.equal(noTrustResult.state, 'PASS');
  assert.equal(noTrustResult.signatures, 'INCONCLUSIVE');
  assert.equal(noTrustResult.verdict, 'INCONCLUSIVE');
  assert.equal(noTrustResult.details[0]?.keyStatus, 'unknown');

  // Signed bundle with unknown key (signer absent from trust.json) -> INCONCLUSIVE
  const unknownKeyTrust = {
    ...trust,
    accounts: trust.accounts.filter(account => account.id !== owner.id),
  };
  const unknownKeyResult = await verifyBundle(signedBundle, unknownKeyTrust, wasm);
  assert.equal(unknownKeyResult.integrity, 'PASS');
  assert.equal(unknownKeyResult.state, 'PASS');
  assert.equal(unknownKeyResult.signatures, 'INCONCLUSIVE');
  assert.equal(unknownKeyResult.verdict, 'INCONCLUSIVE');
  assert.equal(unknownKeyResult.details[0]?.keyStatus, 'unknown');

  // Signed bundle with revoked key -> INCONCLUSIVE
  const revokedKeyTrust = {
    ...trust,
    accounts: trust.accounts.map(account =>
      account.id === owner.id ? { ...account, status: 'revoked' } : account,
    ),
  };
  const revokedKeyResult = await verifyBundle(signedBundle, revokedKeyTrust, wasm);
  assert.equal(revokedKeyResult.integrity, 'PASS');
  assert.equal(revokedKeyResult.state, 'PASS');
  assert.equal(revokedKeyResult.signatures, 'INCONCLUSIVE');
  assert.equal(revokedKeyResult.verdict, 'INCONCLUSIVE');
  assert.equal(revokedKeyResult.details[0]?.keyStatus, 'revoked');

  // Offline UI delegates parsing and verdict status to pure helpers, guards #download, and provides #clear-trust
  const offlineAppSrc = readFileSync(resolve(cwd, 'public/offline/app.mjs'), 'utf8');
  const offlineHtmlSrc = readFileSync(resolve(cwd, 'public/offline/index.html'), 'utf8');
  const offlineCssSrc = readFileSync(resolve(cwd, 'public/offline/style.css'), 'utf8');
  assert.ok(offlineAppSrc.includes('parseOfflineJsonFile('), 'app.mjs must delegate JSON parsing to parseOfflineJsonFile');
  assert.equal(offlineAppSrc.includes('JSON.parse('), false, 'app.mjs must not keep inline JSON.parse calls');
  assert.ok(offlineAppSrc.includes('describeOfflineVerdictStatus('), 'app.mjs must delegate verdict status/guidance to describeOfflineVerdictStatus');
  assert.match(offlineAppSrc, /#download['"]\)\.onclick[\s\S]*?if\s*\(!result\)\s*return;/, 'app.mjs must guard #download with if (!result) return;');
  assert.ok(offlineAppSrc.includes('#clear-trust'), 'app.mjs must wire #clear-trust to clear optional #trust file');
  assert.ok(offlineAppSrc.includes("trustInput.value = ''"), 'app.mjs must clear #trust input value on #clear-trust click');
  assert.match(offlineHtmlSrc, /<button[^>]*id="clear-trust"[^>]*hidden[^>]*>Remover raiz<\/button>/, 'index.html must include hidden #clear-trust button "Remover raiz"');
  assert.ok(offlineCssSrc.includes('button[hidden]{display:none}'), 'style.css must keep hidden buttons unrendered');

  // Contract tests for parseOfflineJsonFile (missing, empty, oversized, invalid JSON per label, valid)
  const makeMockFile = (content, sizeOverride) => ({
    size: sizeOverride ?? Buffer.byteLength(content, 'utf8'),
    text: async () => content,
  });

  await assert.rejects(
    () => parseOfflineJsonFile(null, 'Pacote de evidência', OFFLINE_EVIDENCE_MAX_BYTES),
    err => {
      assert.match(err.message, /Pacote de evidência/);
      assert.match(err.message, /nenhum arquivo/i);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('', 0), 'Pacote de evidência', OFFLINE_EVIDENCE_MAX_BYTES),
    err => {
      assert.match(err.message, /Pacote de evidência/);
      assert.match(err.message, /vazio/i);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('   \n\t  ', 6), 'Raiz de confiança', OFFLINE_TRUST_MAX_BYTES),
    err => {
      assert.match(err.message, /Raiz de confiança/);
      assert.match(err.message, /vazio/i);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('{"ok":true}', OFFLINE_TRUST_MAX_BYTES + 1), 'Raiz de confiança', OFFLINE_TRUST_MAX_BYTES),
    err => {
      assert.match(err.message, /Raiz de confiança/);
      assert.match(err.message, /limite de tamanho/i);
      assert.match(err.message, /64 KiB/);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('{not-json'), 'Pacote de evidência', OFFLINE_EVIDENCE_MAX_BYTES),
    err => {
      assert.match(err.message, /Pacote de evidência/);
      assert.match(err.message, /JSON inválido/i);
      assert.equal(/SyntaxError|Unexpected token|Expected property/i.test(err.message), false);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('not json at all'), 'Raiz de confiança', OFFLINE_TRUST_MAX_BYTES),
    err => {
      assert.match(err.message, /Raiz de confiança/);
      assert.match(err.message, /JSON inválido/i);
      assert.equal(/SyntaxError|Unexpected token/i.test(err.message), false);
      return true;
    },
  );

  await assert.rejects(
    () => parseOfflineJsonFile(makeMockFile('[]'), 'Pacote de evidência', OFFLINE_EVIDENCE_MAX_BYTES),
    err => {
      assert.match(err.message, /Pacote de evidência/);
      assert.match(err.message, /objeto válido/i);
      return true;
    },
  );

  const parsedEvidence = await parseOfflineJsonFile(
    makeMockFile('{"format":"arkhe-intra/audit-bundle/v1"}'),
    'Pacote de evidência',
    OFFLINE_EVIDENCE_MAX_BYTES,
  );
  assert.equal(parsedEvidence.format, 'arkhe-intra/audit-bundle/v1');

  // Contract tests for describeOfflineVerdictStatus (PASS, INCONCLUSIVE, FAIL, unknown)
  const failStatus = describeOfflineVerdictStatus({ verdict: 'FAIL', signatures: 'FAIL' });
  assert.equal(failStatus.state, 'error');
  assert.match(failStatus.message, /falha criptográfica/i);
  assert.match(failStatus.message, /FAIL/);
  assert.equal(failStatus.guidance, null);

  const passStatus = describeOfflineVerdictStatus({ verdict: 'PASS', signatures: 'PASS' });
  assert.equal(passStatus.state, 'done');
  assert.match(passStatus.message, /PASS/);
  assert.equal(passStatus.guidance, null);

  const inconclusiveSigStatus = describeOfflineVerdictStatus({ verdict: 'INCONCLUSIVE', signatures: 'INCONCLUSIVE' });
  assert.equal(inconclusiveSigStatus.state, 'done');
  assert.match(inconclusiveSigStatus.message, /INCONCLUSIVE/);
  assert.ok(inconclusiveSigStatus.guidance?.includes('Ed25519'));
  assert.ok(inconclusiveSigStatus.guidance?.includes('trust.json'));

  const inconclusiveOtherStatus = describeOfflineVerdictStatus({ verdict: 'INCONCLUSIVE', signatures: 'PASS' });
  assert.equal(inconclusiveOtherStatus.state, 'done');
  assert.match(inconclusiveOtherStatus.message, /INCONCLUSIVE/);
  assert.equal(inconclusiveOtherStatus.guidance, null);

  const unknownStatus = describeOfflineVerdictStatus({ verdict: 'UNKNOWN' });
  assert.equal(unknownStatus.state, 'error');
});

test('audit export computes digest in streaming without O(N) readFileSync, purges expired job rows, and redacts PII when enabled', async () => {
  const { readAuditExportDownload } = await import('../lib/audit-exports.mjs');
  const { DAY_MS, DEFAULT_INTRA_AUDIT_EXPORT_JOB_RETENTION_DAYS } = await import('../lib/lgpd-retention.mjs');
  const owner = await login('owner');

  // Guardrail: audit-exports.mjs must not materialize finalPath with readFileSync or accumulate exportedEvents = []
  const auditExportsSrc = readFileSync(resolve(cwd, 'lib/audit-exports.mjs'), 'utf8');
  assert.equal(
    /readFileSync\s*\(\s*finalPath\s*\)/.test(auditExportsSrc),
    false,
    'audit-exports.mjs must compute file digest incrementally without readFileSync(finalPath)',
  );
  assert.equal(
    /const\s+exportedEvents\s*=\s*\[\s*\]/.test(auditExportsSrc),
    false,
    'audit-exports.mjs must stream bundle-json events without accumulating const exportedEvents = []',
  );

  // Append an event containing PII (email + CPF) to verify redaction without mutating append-only events
  const piiEmail = 'titular.sigiloso@exemplo.org.br';
  const piiCpf = '123.456.789-01';
  appendEvent(piiEmail, 'edited', 'doc-pii-test', {
    contactEmail: piiEmail,
    note: `Solicitante CPF ${piiCpf} entrou em contato via ${piiEmail}`,
  });

  // 1. Streaming CSV digest matches digest(fileBytes) and redactPii redacts PII
  const csvRedactedQueued = await request('audit/exports', {
    method: 'POST',
    user: 'owner',
    data: { format: 'csv', filters: { q: 'doc-pii-test' }, redactPii: true },
  });
  assert.equal(csvRedactedQueued.status, 202);
  assert.equal(csvRedactedQueued.data.redactPii, true);
  const csvReady = await waitForJob(csvRedactedQueued.data.id);
  assert.equal(csvReady.status, 'ready');
  assert.equal(csvReady.redactPii, true);

  const csvRow = db().prepare('SELECT file_path, file_size, digest FROM audit_export_jobs WHERE id = ?').get(csvReady.id);
  const csvBytes = readFileSync(csvRow.file_path);
  assert.equal(csvRow.file_size, csvBytes.length);
  assert.equal(csvRow.digest, digest(csvBytes));
  const csvText = csvBytes.toString('utf8');
  assert.equal(csvText.includes(piiEmail), false, 'Redacted CSV must not contain raw email');
  assert.equal(csvText.includes(piiCpf), false, 'Redacted CSV must not contain raw CPF');
  assert.ok(csvText.includes('[REDACTED_EMAIL]'));
  assert.ok(csvText.includes('[REDACTED_CPF]'));

  // 2. Streaming bundle-json with redactPii: true redacts PII, and download supports ReadableStream
  const bundleRedactedQueued = await request('audit/exports', {
    method: 'POST',
    user: 'owner',
    data: { format: 'bundle-json', filters: { q: 'doc-pii-test' }, redactPii: true },
  });
  assert.equal(bundleRedactedQueued.status, 202);
  const bundleReady = await waitForJob(bundleRedactedQueued.data.id);
  assert.equal(bundleReady.status, 'ready');

  const downloadStream = readAuditExportDownload(owner, bundleReady.id, { stream: true });
  assert.equal(typeof downloadStream.body?.getReader, 'function', 'readAuditExportDownload with stream:true must return a Web ReadableStream');
  const streamedText = await new Response(downloadStream.body).text();
  assert.equal(streamedText.includes(piiEmail), false, 'Redacted bundle-json must not contain raw email');
  assert.equal(streamedText.includes(piiCpf), false, 'Redacted bundle-json must not contain raw CPF');
  const parsedRedactedBundle = JSON.parse(streamedText);
  assert.equal(parsedRedactedBundle.manifest.redactedPii, true);
  assert.equal(parsedRedactedBundle.manifest.eventsDigest, digest(JSON.stringify(parsedRedactedBundle.events)));
  assert.equal(parsedRedactedBundle.manifestDigest, digest(JSON.stringify(parsedRedactedBundle.manifest)));

  // Append-only events table must remain untouched and valid
  const rawStoredEvent = db()
    .prepare("SELECT value FROM events WHERE json_extract(value, '$.documentId') = ? ORDER BY seq DESC LIMIT 1")
    .get('doc-pii-test');
  assert.ok(rawStoredEvent.value.includes(piiEmail), 'Append-only events table must remain unmodified');
  assert.equal(auditIntegrity(), true);

  // 3. Expired audit_export_jobs rows beyond metadata retention TTL are purged from SQLite
  const retentionCutoffMs = Date.now() - (DEFAULT_INTRA_AUDIT_EXPORT_JOB_RETENTION_DAYS + 1) * DAY_MS;
  db().prepare('UPDATE audit_export_jobs SET expires_at = ? WHERE id = ?').run(retentionCutoffMs, csvReady.id);
  const purgedCount = cleanupExpiredAuditExports(Date.now());
  assert.ok(purgedCount >= 1);
  assert.equal(existsSync(csvRow.file_path), false);
  assert.equal(
    db().prepare('SELECT 1 FROM audit_export_jobs WHERE id = ?').get(csvReady.id),
    undefined,
    'Expired audit_export_jobs row past metadata retention cutoff must be deleted',
  );
});

test('offline_app_registers_service_worker_with_trusted_types_app_html_policy', () => {
  const offlineAppSrc = readFileSync(resolve(cwd, 'public/offline/app.mjs'), 'utf8');

  assert.equal(
    /navigator\.serviceWorker\.register\s*\(\s*['"`]/.test(offlineAppSrc),
    false,
    'public/offline/app.mjs não pode passar string literal diretamente a navigator.serviceWorker.register()',
  );
  assert.match(
    offlineAppSrc,
    /trustedTypes\.createPolicy\s*\(\s*['"]app-html['"]/,
    'public/offline/app.mjs deve criar a política nomeada app-html via window.trustedTypes.createPolicy',
  );
  assert.match(
    offlineAppSrc,
    /createScriptURL\s*\(/,
    'política app-html em public/offline/app.mjs deve implementar createScriptURL',
  );
  assert.match(
    offlineAppSrc,
    /['"]\/offline\/sw\.js['"]/,
    'public/offline/app.mjs deve manter allowlist exata para /offline/sw.js',
  );
  assert.match(
    offlineAppSrc,
    /throw\s+new\s+TypeError\s*\(/,
    'política app-html deve lançar TypeError para URLs fora da allowlist /offline/sw.js',
  );
  assert.equal(
    /navigator\.serviceWorker\.register[\s\S]*?\}\s*catch\s*\{/.test(offlineAppSrc),
    false,
    'public/offline/app.mjs não pode descartar silenciosamente erros de Trusted Types em catch cego',
  );
  assert.match(
    offlineAppSrc,
    /instanceof\s+TypeError/,
    'public/offline/app.mjs deve distinguir e não descartar silenciosamente TypeError no registro do Service Worker',
  );
});

test('offline_app_locks_controls_with_aria_busy_and_reentrancy_guards_restoring_in_finally', async () => {
  function createMockDomElement(tagName = 'div') {
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    return {
      tagName: tagName.toUpperCase(),
      id: '',
      className: '',
      disabled: false,
      hidden: false,
      value: '',
      files: [],
      textContent: '',
      dataset: {},
      onclick: null,
      children,
      addEventListener(type, handler) {
        listeners.set(type, handler);
      },
      getListener(type) {
        return listeners.get(type) ?? null;
      },
      setAttribute(name, value) {
        attrs.set(name, String(value));
      },
      getAttribute(name) {
        return attrs.has(name) ? attrs.get(name) : null;
      },
      removeAttribute(name) {
        attrs.delete(name);
      },
      replaceChildren(...nodes) {
        children.length = 0;
        children.push(...nodes);
      },
      append(...nodes) {
        children.push(...nodes);
      },
      after() {},
      remove() {},
      focus() {},
    };
  }

  const formEl = createMockDomElement('form');
  const verifyBtn = createMockDomElement('button');
  const evidenceInput = createMockDomElement('input');
  const trustInput = createMockDomElement('input');
  const clearTrustButton = createMockDomElement('button');
  clearTrustButton.hidden = true;
  const statusEl = createMockDomElement('p');
  const resultEl = createMockDomElement('div');
  resultEl.hidden = true;
  const checksEl = createMockDomElement('dl');
  const detailsEl = createMockDomElement('pre');
  const downloadBtn = createMockDomElement('button');
  const printBtn = createMockDomElement('button');
  const prepareBtn = createMockDomElement('button');
  const offlineStatusEl = createMockDomElement('p');

  const elements = new Map([
    ['#form', formEl],
    ['#verify', verifyBtn],
    ['#evidence', evidenceInput],
    ['#trust', trustInput],
    ['#clear-trust', clearTrustButton],
    ['#status', statusEl],
    ['#result', resultEl],
    ['#checks', checksEl],
    ['#details', detailsEl],
    ['#download', downloadBtn],
    ['#print', printBtn],
    ['#prepare', prepareBtn],
    ['#offline-status', offlineStatusEl],
  ]);

  const mockDocument = {
    querySelector(selector) {
      return elements.get(selector) ?? null;
    },
    createElement(tag) {
      return createMockDomElement(tag);
    },
  };

  let swRegisterCalls = 0;
  let resolveSwRegister = null;
  let swRegisterBehavior = 'defer';
  const mockServiceWorker = {
    register() {
      swRegisterCalls += 1;
      if (swRegisterBehavior === 'typeerror') {
        return Promise.reject(new TypeError('TrustedScriptURL required'));
      }
      return new Promise(resolve => {
        resolveSwRegister = resolve;
      });
    },
    ready: Promise.resolve(),
  };

  const mockWindow = {
    trustedTypes: {
      createPolicy(name, rules) {
        assert.equal(name, 'app-html');
        return {
          createScriptURL(input) {
            return rules.createScriptURL(input);
          },
        };
      },
    },
    print() {},
  };

  const prevDocumentDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const prevNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const prevWindowDesc = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const prevWasmHook = globalThis.__arkheOfflineTestWasm;

  Object.defineProperty(globalThis, 'document', {
    value: mockDocument,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, 'navigator', {
    value: { serviceWorker: mockServiceWorker },
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, 'window', {
    value: mockWindow,
    configurable: true,
    writable: true,
  });
  globalThis.__arkheOfflineTestWasm = {
    default: async () => {},
    blake3_hex: digest,
  };

  try {
    const verifyModuleUrl = pathToFileURL(resolve(cwd, 'public/offline/verify.mjs')).href;
    const rawAppSrc = readFileSync(resolve(cwd, 'public/offline/app.mjs'), 'utf8');
    const rewrittenAppSrc = rawAppSrc
      .replace(
        /import\s+init,\s*\*\s+as\s+wasm\s+from\s+['"]\/verifier\/arkhe_verify_wasm\.js['"];?/,
        'const { default: init, ...wasm } = globalThis.__arkheOfflineTestWasm;',
      )
      .replace(/from\s+['"]\.\/verify\.mjs['"];?/, `from '${verifyModuleUrl}';`);

    const moduleDataUrl = `data:text/javascript;base64,${Buffer.from(
      `${rewrittenAppSrc}\n// test-instance:${Date.now()}-${Math.random()}`,
      'utf8',
    ).toString('base64')}`;
    await import(moduleDataUrl);

    const onSubmit = formEl.getListener('submit');
    assert.equal(typeof onSubmit, 'function', 'app.mjs deve registrar listener submit em #form');
    assert.equal(typeof prepareBtn.onclick, 'function', 'app.mjs deve registrar handler onclick em #prepare');

    // 1) Fluxo #form submit: bloqueia #verify, #evidence, #trust e #clear-trust, define aria-busy, guarda reentrância e restaura em finally
    let evidenceTextCalls = 0;
    let resolveEvidenceText;
    evidenceInput.files = [
      {
        size: 10,
        text: () => {
          evidenceTextCalls += 1;
          return new Promise(resolve => {
            resolveEvidenceText = resolve;
          });
        },
      },
    ];
    trustInput.files = [
      {
        size: 2,
        text: async () => '{}',
      },
    ];
    const onTrustChange = trustInput.getListener('change');
    if (onTrustChange) onTrustChange();
    assert.equal(clearTrustButton.hidden, false, '#clear-trust deve ficar visível quando #trust tem arquivo');

    let preventDefaultCalls = 0;
    const pendingSubmit = onSubmit({
      preventDefault() {
        preventDefaultCalls += 1;
      },
    });

    assert.equal(preventDefaultCalls, 1);
    assert.equal(verifyBtn.disabled, true, '#verify deve ficar disabled durante a verificação');
    assert.equal(verifyBtn.getAttribute('aria-busy'), 'true', '#verify deve definir aria-busy="true" durante a verificação');
    assert.equal(formEl.getAttribute('aria-busy'), 'true', '#form deve definir aria-busy="true" durante a verificação');
    assert.equal(evidenceInput.disabled, true, '#evidence deve ficar disabled durante a verificação');
    assert.equal(trustInput.disabled, true, '#trust deve ficar disabled durante a verificação');
    assert.equal(clearTrustButton.disabled, true, '#clear-trust deve ficar disabled durante a verificação');
    assert.equal(statusEl.dataset.state, 'busy');

    // Guarda de reentrância: segundo submit concorrente não deve disparar nova leitura
    await onSubmit({
      preventDefault() {
        preventDefaultCalls += 1;
      },
    });
    assert.equal(evidenceTextCalls, 1, 'submit concorrente deve ser bloqueado pela guarda if (button.disabled) return');

    // Finaliza com JSON inválido para exercitar catch + finally
    resolveEvidenceText('{invalid');
    await pendingSubmit;

    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(verifyBtn.disabled, false, '#verify deve ser reabilitado em finally');
    assert.equal(verifyBtn.getAttribute('aria-busy'), 'false', '#verify deve restaurar aria-busy="false" em finally');
    assert.equal(formEl.getAttribute('aria-busy'), 'false', '#form deve restaurar aria-busy="false" em finally');
    assert.equal(evidenceInput.disabled, false, '#evidence deve ser reabilitado em finally');
    assert.equal(trustInput.disabled, false, '#trust deve ser reabilitado em finally');
    assert.equal(clearTrustButton.disabled, false, '#clear-trust deve ser reabilitado em finally');
    assert.equal(clearTrustButton.hidden, false, 'finally deve respeitar syncClearTrustVisibility() quando #trust ainda possui arquivo');

    // 2) Fluxo #prepare click: bloqueio, aria-busy, mensagem pt-BR, guarda de reentrância e restauração em finally
    const pendingPrepare = prepareBtn.onclick();
    assert.equal(prepareBtn.disabled, true, '#prepare deve ficar disabled enquanto registra o Service Worker');
    assert.equal(prepareBtn.getAttribute('aria-busy'), 'true', '#prepare deve definir aria-busy="true" enquanto registra');
    assert.equal(offlineStatusEl.textContent, 'Preparando uso offline…');

    // Segundo clique concorrente deve ser bloqueado pela guarda de reentrância
    await prepareBtn.onclick();
    assert.equal(swRegisterCalls, 1, 'clique concorrente em #prepare deve ser ignorado enquanto prepareButton.disabled === true');

    resolveSwRegister({ active: true });
    await pendingPrepare;

    assert.equal(prepareBtn.disabled, false, '#prepare deve ser reabilitado em finally após sucesso');
    assert.equal(prepareBtn.getAttribute('aria-busy'), 'false', '#prepare deve restaurar aria-busy="false" em finally após sucesso');
    assert.match(offlineStatusEl.textContent, /Verificador offline preparado/i);

    // 3) Fluxo #prepare com TypeError: mantém throw error (exigido pelo XSS-Gate) e ainda restaura disabled/aria-busy em finally
    swRegisterBehavior = 'typeerror';
    await assert.rejects(
      () => prepareBtn.onclick(),
      TypeError,
      '#prepare deve continuar relançando TypeError (Trusted Types / XSS-Gate)',
    );
    assert.equal(prepareBtn.disabled, false, '#prepare deve restaurar disabled = false em finally mesmo em TypeError');
    assert.equal(
      prepareBtn.getAttribute('aria-busy'),
      'false',
      '#prepare deve restaurar aria-busy="false" em finally mesmo em TypeError',
    );
    assert.match(offlineStatusEl.textContent, /política de segurança/i);
  } finally {
    if (prevDocumentDesc) Object.defineProperty(globalThis, 'document', prevDocumentDesc);
    else delete globalThis.document;
    if (prevNavigatorDesc) Object.defineProperty(globalThis, 'navigator', prevNavigatorDesc);
    else delete globalThis.navigator;
    if (prevWindowDesc) Object.defineProperty(globalThis, 'window', prevWindowDesc);
    else delete globalThis.window;
    if (prevWasmHook === undefined) delete globalThis.__arkheOfflineTestWasm;
    else globalThis.__arkheOfflineTestWasm = prevWasmHook;
  }
});
