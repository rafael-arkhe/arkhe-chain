import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sign } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { startMockArkheRuntime } from './runtime-mock.mjs';
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });

const cwd = fileURLToPath(new URL('..', import.meta.url));
const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-team-hub-test-'));
process.env.ARKHE_INTRA_DATA_DIR = dataDir;
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });

const { handle } = await import('../lib/http.mjs');
const { db, auditIntegrity } = await import('../lib/store.mjs');
const { accounts } = await import('../lib/auth.mjs');
const { createDocument, challenge, transition, exportDocument } = await import('../lib/documents.mjs');
const { verifyBundle } = await import('../public/offline/verify.mjs');
const { digest } = await import('../lib/crypto.mjs');
const {
  buildInviteRegistrationLink,
  buildRecoveryLink,
  extractInviteTokenFromHash,
  parseBulkInviteInput,
  formatIssuedInvitesBulkCopy,
  resolveGovernanceAccessState,
} = await import('../lib/client.ts');
const {
  DEFAULT_TEAM_HUB_QUERY,
  MAX_BULK_CSV_BYTES,
  TEAM_MEMBERS_CSV_HEADERS,
  hasActiveInviteFilters,
  hasActiveMemberFilters,
  parseTeamHubQuery,
  partitionActivationRequests,
  serializeTeamHubQuery,
  applyTeamHubFilterChange,
  formatTeamMembersCsv,
  readValidatedBulkCsvFile,
} = await import('../lib/team-hub-view.ts');

const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json'), 'utf8'));
const ownerKey = readFileSync(join(dataDir, 'owner.private.pem'));
const authorKey = readFileSync(join(dataDir, 'author.private.pem'));
const reviewerKey = readFileSync(join(dataDir, 'reviewer.private.pem'));
const origin = 'http://127.0.0.1:3003';
const cookies = {};

async function request(path, { method = 'GET', data, user, source = origin } = {}) {
  const [rawPath] = path.split('?');
  const response = await handle(
    new Request(origin + '/api/' + path, {
      method,
      headers: {
        Origin: source,
        'Content-Type': 'application/json',
        ...(user ? { Cookie: cookies[user] } : {}),
      },
      ...(method !== 'GET' && method !== 'DELETE' ? { body: JSON.stringify(data ?? {}) } : {}),
    }),
    rawPath.split('/'),
  );
  return { response, status: response.status, data: await response.json() };
}

async function login(role) {
  const cred = credentials.find(row => row.email.startsWith(role + '@'));
  const result = await request('login', { method: 'POST', data: cred });
  assert.equal(result.status, 200);
  cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
  return result.data;
}

test('idempotent SQLite migration upgrades legacy credential_invitations table on startup', () => {
  const legacyDir = mkdtempSync(join(tmpdir(), 'arkhe-legacy-migration-'));
  const sqlite = new DatabaseSync(join(legacyDir, 'intra.sqlite'));
  sqlite.exec(`
    CREATE TABLE credential_invitations(
      id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('author','reviewer')), challenge TEXT NOT NULL,
      created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at TEXT);
    INSERT INTO credential_invitations VALUES('inv-consumed','h1','a@test.local','author','c1','owner','2026-01-01T00:00:00Z',9999999999999,'2026-01-02T00:00:00Z');
    INSERT INTO credential_invitations VALUES('inv-revoked','h2','b@test.local','reviewer','c2','owner','2026-01-01T00:00:00Z',0,NULL);
    INSERT INTO credential_invitations VALUES('inv-pending','h3','c@test.local','author','c3','owner','2026-01-01T00:00:00Z',9999999999999,NULL);
  `);
  sqlite.close();

  const probe = execFileSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `import { db } from './lib/store.mjs';
       const cols = db().prepare('PRAGMA table_info(credential_invitations)').all().map(c => c.name);
       const rows = db().prepare('SELECT id, status FROM credential_invitations ORDER BY id').all();
       console.log(JSON.stringify({ cols, rows }));`,
    ],
    { cwd, env: { ...process.env, ARKHE_INTRA_DATA_DIR: legacyDir }, encoding: 'utf8' },
  );
  const parsed = JSON.parse(probe.trim());
  assert.ok(parsed.cols.includes('status'));
  assert.ok(parsed.cols.includes('revoked_at'));
  assert.ok(parsed.cols.includes('revoked_by'));
  assert.deepEqual(parsed.rows, [
    { id: 'inv-consumed', status: 'consumed' },
    { id: 'inv-pending', status: 'pending' },
    { id: 'inv-revoked', status: 'revoked' },
  ]);
});

test('team hub API: authorization, pagination, batch invites, revocation, and signed role changes', async t => {
  await login('owner');
  await login('author');
  await login('reviewer');

  await t.test('enforces owner-only auth and origin checks on /api/team/*', async () => {
    assert.equal((await request('team/members')).status, 401);
    assert.equal((await request('team/members', { user: 'author' })).status, 403);
    assert.equal((await request('team/invitations', { user: 'reviewer' })).status, 403);
    assert.equal((await request('team/invitations/batch', { method: 'POST', user: 'author', data: { items: [{ email: 'x@test.local', role: 'author' }] } })).status, 403);
    assert.equal((await request('team/invitations/batch', { method: 'POST', user: 'owner', source: 'http://evil.invalid', data: { items: [{ email: 'x@test.local', role: 'author' }] } })).status, 403);
    assert.equal((await request('team/members/author/role-challenge', { method: 'POST', user: 'author', data: { role: 'reviewer' } })).status, 403);
  });

  await t.test('lists members with server-side search, role/status filters, and pagination', async () => {
    const all = await request('team/members?page=1&pageSize=2', { user: 'owner' });
    assert.equal(all.status, 200);
    assert.equal(all.data.total, 3);
    assert.equal(all.data.members.length, 2);
    assert.equal(all.data.totalPages, 2);
    assert.ok(all.data.members[0].fingerprint);
    assert.ok(Array.isArray(all.data.members[0].roleHistory));

    const onlyReviewers = await request('team/members?role=reviewer', { user: 'owner' });
    assert.equal(onlyReviewers.status, 200);
    assert.equal(onlyReviewers.data.total, 1);
    assert.equal(onlyReviewers.data.members[0].role, 'reviewer');

    const searchAuthor = await request('team/members?q=author@arkhe', { user: 'owner' });
    assert.equal(searchAuthor.status, 200);
    assert.equal(searchAuthor.data.total, 1);
    assert.equal(searchAuthor.data.members[0].id, 'author');
  });

  let issuedBatch;
  await t.test('issues batch invitations and rejects invalid/duplicate entries cleanly', async () => {
    const res = await request('team/invitations/batch', {
      method: 'POST',
      user: 'owner',
      data: {
        items: [
          { email: 'bruno@empresa.test', role: 'author' },
          { email: 'carla@empresa.test', role: 'reviewer' },
          { email: 'bruno@empresa.test', role: 'reviewer' },
          { email: 'owner-attempt@empresa.test', role: 'owner' },
        ],
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.issued.length, 2);
    assert.equal(res.data.errors.length, 2);
    issuedBatch = res.data.issued;

    // Raw tokens must never be persisted in SQLite
    const rawTable = JSON.stringify(db().prepare('SELECT * FROM credential_invitations').all());
    for (const item of issuedBatch) {
      assert.equal(rawTable.includes(item.token), false);
    }

    const invList = await request('team/invitations?status=pending', { user: 'owner' });
    assert.equal(invList.status, 200);
    assert.equal(invList.data.total, 2);
    assert.equal(invList.data.invitations[0].status, 'pending');
  });

  await t.test('revokes an unused invitation with actor metadata and blocks registration', async () => {
    const targetInvite = issuedBatch[0];
    assert.equal((await request(`team/invitations/${targetInvite.id}`, { method: 'DELETE', user: 'author' })).status, 403);
    assert.equal((await request(`team/invitations/${targetInvite.id}`, { method: 'DELETE', user: 'owner', source: 'http://evil.invalid' })).status, 403);

    const revoked = await request(`team/invitations/${targetInvite.id}`, { method: 'DELETE', user: 'owner' });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.data.status, 'revoked');
    assert.equal(revoked.data.revokedBy, 'owner');
    assert.ok(revoked.data.revokedAt);

    // Double revocation returns 409
    assert.equal((await request(`team/invitations/${targetInvite.id}`, { method: 'DELETE', user: 'owner' })).status, 409);

    // Lookup of revoked token returns 410 Gone
    assert.equal((await request('registration/invitation', { method: 'POST', data: { token: targetInvite.token } })).status, 410);

    const revokedList = await request('team/invitations?status=revoked', { user: 'owner' });
    assert.equal(revokedList.status, 200);
    assert.equal(revokedList.data.invitations.some(row => row.id === targetInvite.id && row.revokedBy === 'owner'), true);
  });

  await t.test('signed role transition updates roleHistory, invalidates sessions, and verifies under trust/v1 and trust/v2', async () => {
    // 1. Author creates & submits a document at T1 while holding role='author'
    const authorUser = accounts().find(u => u.id === 'author');
    const doc1 = createDocument(authorUser, {
      title: 'Política antes da transição',
      department: 'Compliance',
      body: 'Documento assinado durante a janela de autoria.',
    });
    const submitChallenge = challenge(authorUser, doc1.id, 'submit');
    await transition(authorUser, doc1.id, {
      action: 'submit',
      digest: doc1.digest,
      revision: doc1.revision,
      signature: sign(null, Buffer.from(submitChallenge.statement), authorKey).toString('base64'),
    });

    // Capture legacy trust/v1 snapshot BEFORE role change
    const trustV1Before = (await request('credentials/trust?version=v1', { user: 'owner' })).data;
    assert.equal(trustV1Before.format, 'arkhe-intra/trust/v1');

    // Wait 15ms so role change timestamp is strictly after T1
    await new Promise(resolve => setTimeout(resolve, 15));

    // 2. Owner signs role change: author -> reviewer
    const roleChallengeRes = await request('team/members/author/role-challenge', {
      method: 'POST',
      user: 'owner',
      data: { role: 'reviewer' },
    });
    assert.equal(roleChallengeRes.status, 200);
    const sig = sign(null, Buffer.from(roleChallengeRes.data.statement), ownerKey).toString('base64');

    // Wrong signature rejected
    assert.equal(
      (await request('team/members/author/role', {
        method: 'POST',
        user: 'owner',
        data: { challengeId: roleChallengeRes.data.id, signature: sign(null, Buffer.from(roleChallengeRes.data.statement), authorKey).toString('base64') },
      })).status,
      422,
    );

    const roleExecRes = await request('team/members/author/role', {
      method: 'POST',
      user: 'owner',
      data: { challengeId: roleChallengeRes.data.id, signature: sig },
    });
    assert.equal(roleExecRes.status, 200);
    assert.equal(roleExecRes.data.role, 'reviewer');
    assert.equal(roleExecRes.data.revision, 1);

    // Old author session was invalidated
    assert.equal((await request('me', { user: 'author' })).status, 401);

    // Role history now has 2 windows: author [null, T2] and reviewer [T2, null]
    const memberInfo = (await request('team/members?q=author@arkhe', { user: 'owner' })).data.members[0];
    assert.equal(memberInfo.role, 'reviewer');
    assert.equal(memberInfo.roleHistory.length, 2);
    assert.equal(memberInfo.roleHistory[0].role, 'author');
    assert.ok(memberInfo.roleHistory[0].validUntil);
    assert.equal(memberInfo.roleHistory[1].role, 'reviewer');
    assert.equal(memberInfo.roleHistory[1].validFrom, memberInfo.roleHistory[0].validUntil);
    assert.equal(memberInfo.roleHistory[1].validUntil, null);

    // 3. Export trust/v2 after role change
    const trustV2After = (await request('credentials/trust', { user: 'owner' })).data;
    assert.equal(trustV2After.format, 'arkhe-intra/trust/v2');

    // Offline verification of doc1 (signed as author at T1) PASSES under BOTH legacy trust/v1 and new trust/v2!
    const bundle1 = exportDocument(doc1.id);
    const v1Verified = await verifyBundle(bundle1, trustV1Before, { blake3_hex: digest });
    assert.equal(v1Verified.signatures, 'PASS');
    assert.equal(v1Verified.details[0].trusted, true);

    const v2Verified = await verifyBundle(bundle1, trustV2After, { blake3_hex: digest });
    assert.equal(v2Verified.signatures, 'PASS');
    assert.equal(v2Verified.details[0].trusted, true);

    // Wait 15ms and test doc2: reviewer (reassigned to author) submits, original author (now reviewer) reviews!
    await new Promise(resolve => setTimeout(resolve, 15));
    const revToAuthorChallenge = await request('team/members/reviewer/role-challenge', {
      method: 'POST',
      user: 'owner',
      data: { role: 'author' },
    });
    assert.equal(revToAuthorChallenge.status, 200);
    const revToAuthorExec = await request('team/members/reviewer/role', {
      method: 'POST',
      user: 'owner',
      data: {
        challengeId: revToAuthorChallenge.data.id,
        signature: sign(null, Buffer.from(revToAuthorChallenge.data.statement), ownerKey).toString('base64'),
      },
    });
    assert.equal(revToAuthorExec.status, 200);

    const nowAuthor = accounts().find(u => u.id === 'reviewer');
    const nowReviewer = accounts().find(u => u.id === 'author');
    const doc2 = createDocument(nowAuthor, {
      title: 'Documento após transição de papéis',
      department: 'Governança',
      body: 'Criado pela antiga revisora e revisado pelo antigo autor.',
    });
    const c2Submit = challenge(nowAuthor, doc2.id, 'submit');
    await transition(nowAuthor, doc2.id, {
      action: 'submit',
      digest: doc2.digest,
      revision: doc2.revision,
      signature: sign(null, Buffer.from(c2Submit.statement), reviewerKey).toString('base64'),
    });
    const c2Review = challenge(nowReviewer, doc2.id, 'review');
    await transition(nowReviewer, doc2.id, {
      action: 'review',
      digest: doc2.digest,
      revision: doc2.revision,
      signature: sign(null, Buffer.from(c2Review.statement), authorKey).toString('base64'),
    });

    const trustV2Final = (await request('credentials/trust', { user: 'owner' })).data;
    const bundle2 = exportDocument(doc2.id);
    const v2Doc2 = await verifyBundle(bundle2, trustV2Final, { blake3_hex: digest });
    assert.equal(v2Doc2.signatures, 'PASS');
    assert.equal(v2Doc2.details[0].trusted, true);
    assert.equal(v2Doc2.details[1].trusted, true);

    // Out-of-window role claim: backdate doc2's author signature to before the role grant -> trusted must be false!
    const forgedTimeBundle = structuredClone(bundle2);
    forgedTimeBundle.document.signatures[0].at = '2020-01-01T00:00:00.000Z';
    const outOfWindow = await verifyBundle(forgedTimeBundle, trustV2Final, { blake3_hex: digest });
    assert.equal(outOfWindow.details[0].trusted, false);
    assert.equal(outOfWindow.signatures, 'INCONCLUSIVE');

    assert.equal(auditIntegrity(), true);
  });
});

test('invite registration link helpers use #token= hash fragment and never query strings', () => {
  const token = 'inv_tok+1/2=3&4';
  const link = buildInviteRegistrationLink('http://127.0.0.1:3003/', token);
  assert.equal(link, 'http://127.0.0.1:3003/registro#token=inv_tok%2B1%2F2%3D3%264');
  const parsed = new URL(link);
  assert.equal(parsed.pathname, '/registro');
  assert.equal(parsed.search, '');
  assert.equal(parsed.searchParams.has('token'), false);
  assert.equal(extractInviteTokenFromHash(parsed.hash), token);

  assert.equal(extractInviteTokenFromHash('token=abc123'), 'abc123');
  assert.equal(extractInviteTokenFromHash('#foo=bar&token=xyz%20789&baz=1'), 'xyz 789');
  assert.equal(extractInviteTokenFromHash(''), null);
  assert.equal(extractInviteTokenFromHash('#'), null);
  assert.equal(extractInviteTokenFromHash('#other=1'), null);
  assert.equal(extractInviteTokenFromHash('#token='), null);
  assert.equal(extractInviteTokenFromHash('#token=%E0%A4%A'), null);
  assert.equal(buildInviteRegistrationLink('http://127.0.0.1:3003', '   '), '');
  assert.equal(buildInviteRegistrationLink('', 'tok-only'), '/registro#token=tok-only');
});

test('recovery link helper uses #token= hash fragment and round-trips with extractInviteTokenFromHash', () => {
  const token = 'rec_tok+1/2=3&4';
  const link = buildRecoveryLink('http://127.0.0.1:3003/', token);
  assert.equal(link, 'http://127.0.0.1:3003/recuperar#token=rec_tok%2B1%2F2%3D3%264');
  const parsed = new URL(link);
  assert.equal(parsed.pathname, '/recuperar');
  assert.equal(parsed.search, '');
  assert.equal(parsed.searchParams.has('token'), false);
  assert.equal(extractInviteTokenFromHash(parsed.hash), token);

  assert.equal(buildRecoveryLink('http://127.0.0.1:3003', '   '), '');
  assert.equal(buildRecoveryLink('', 'tok-only'), '/recuperar#token=tok-only');
  assert.equal(
    buildRecoveryLink('https://intra.arkhe.local///', 'tok_abc'),
    'https://intra.arkhe.local/recuperar#token=tok_abc',
  );
});

test('parseBulkInviteInput parses comma/semicolon/newline lists, CSV headers, roles, deduplication, and 50-item limit', () => {
  // Mixed comma + newline + semicolon role override (acceptance criterion example)
  const mixed = parseBulkInviteInput(
    'ana@corp.com, bruno@corp.com\ncarla@corp.com;reviewer',
    'author',
  );
  assert.deepEqual(mixed, {
    rows: [
      { email: 'ana@corp.com', role: 'author' },
      { email: 'bruno@corp.com', role: 'author' },
      { email: 'carla@corp.com', role: 'reviewer' },
    ],
    duplicates: 0,
    invalid: [],
    truncated: 0,
  });

  // CSV with header, quoted values, BOM, case-insensitive deduplication, and invalid entries
  const csv = parseBulkInviteInput(
    '\uFEFFemail,role\n"ANA@corp.com","author"\nbruno@corp.com,reviewer\nana@corp.com,reviewer\nowner-attempt@corp.com,owner\ninvalid-entry\ncarla@corp.com,\n',
    'reviewer',
  );
  assert.deepEqual(csv, {
    rows: [
      { email: 'ana@corp.com', role: 'author' },
      { email: 'bruno@corp.com', role: 'reviewer' },
      { email: 'carla@corp.com', role: 'reviewer' },
    ],
    duplicates: 1,
    invalid: ['owner-attempt@corp.com,owner', 'invalid-entry'],
    truncated: 0,
  });

  // Semicolon CSV with Portuguese header and role aliases
  const ptCsv = parseBulkInviteInput(
    'E-mail;Papel\njoao@corp.com;autoria\nmaria@corp.com;revisão\npedro@corp.com',
    'reviewer',
  );
  assert.deepEqual(ptCsv.rows, [
    { email: 'joao@corp.com', role: 'author' },
    { email: 'maria@corp.com', role: 'reviewer' },
    { email: 'pedro@corp.com', role: 'reviewer' },
  ]);
  assert.equal(ptCsv.invalid.length, 0);

  // Semicolon-separated list of multiple emails on the same line
  const semiEmails = parseBulkInviteInput('a@corp.com; b@corp.com; A@corp.com', 'reviewer');
  assert.deepEqual(semiEmails.rows, [
    { email: 'a@corp.com', role: 'reviewer' },
    { email: 'b@corp.com', role: 'reviewer' },
  ]);
  assert.equal(semiEmails.duplicates, 1);

  // Controlled truncation at default 50-item limit (duplicates counted separately from truncated)
  const manyLines = Array.from({ length: 55 }, (_, i) => `user${i + 1}@corp.com`);
  manyLines.push('USER1@corp.com');
  const capped = parseBulkInviteInput(manyLines.join('\n'), 'author');
  assert.equal(capped.rows.length, 50);
  assert.equal(capped.rows[0].email, 'user1@corp.com');
  assert.equal(capped.rows[49].email, 'user50@corp.com');
  assert.equal(capped.truncated, 5);
  assert.equal(capped.duplicates, 1);
  assert.equal(capped.invalid.length, 0);
});

test('formatIssuedInvitesBulkCopy formats safe #token= links without query strings', () => {
  const formatted = formatIssuedInvitesBulkCopy('https://intra.arkhe.test/', [
    { email: 'ana@corp.com', token: 'tok+1/2=3' },
    { email: 'bruno@corp.com', token: 'tok_second' },
    { email: 'empty-token@corp.com', token: '   ' },
    { email: '   ', token: 'orphan_token' },
  ]);

  const lines = formatted.split('\n');
  assert.equal(lines.length, 2);
  assert.equal(lines[0], 'ana@corp.com - https://intra.arkhe.test/registro#token=tok%2B1%2F2%3D3');
  assert.equal(lines[1], 'bruno@corp.com - https://intra.arkhe.test/registro#token=tok_second');

  for (const line of lines) {
    const [, urlPart] = line.split(' - ');
    const parsed = new URL(urlPart);
    assert.equal(parsed.pathname, '/registro');
    assert.equal(parsed.search, '');
    assert.ok(parsed.hash.startsWith('#token='));
  }
});

test('parseTeamHubQuery parses valid query params and falls back safely on invalid values', () => {
  assert.deepEqual(parseTeamHubQuery(''), DEFAULT_TEAM_HUB_QUERY);
  assert.deepEqual(parseTeamHubQuery(null), DEFAULT_TEAM_HUB_QUERY);

  const valid = parseTeamHubQuery(
    new URLSearchParams(
      'tab=invitations&q=%20ana%40corp.com%20&role=reviewer&status=revoked&page=3&iq=%20convite%40corp.com%20&irole=author&istatus=pending&ipage=2',
    ),
  );
  assert.deepEqual(valid, {
    tab: 'invitations',
    q: 'ana@corp.com',
    role: 'reviewer',
    status: 'revoked',
    page: 3,
    iq: 'convite@corp.com',
    irole: 'author',
    istatus: 'pending',
    ipage: 2,
  });

  const activations = parseTeamHubQuery(
    '?tab=ACTIVATIONS&role=OWNER&status=ACTIVE&page=2&irole=REVIEWER&istatus=EXPIRED&ipage=4',
  );
  assert.deepEqual(activations, {
    tab: 'activations',
    q: '',
    role: 'owner',
    status: 'active',
    page: 2,
    iq: '',
    irole: 'reviewer',
    istatus: 'expired',
    ipage: 4,
  });

  const invalid = parseTeamHubQuery(
    'tab=unknown&role=superadmin&status=deleted&page=0&irole=owner&istatus=active&ipage=0',
  );
  assert.deepEqual(invalid, DEFAULT_TEAM_HUB_QUERY);

  assert.equal(parseTeamHubQuery('page=-2').page, 1);
  assert.equal(parseTeamHubQuery('page=abc').page, 1);
  assert.equal(parseTeamHubQuery('page=1.5').page, 1);
  assert.equal(parseTeamHubQuery('page=99999').page, 1);

  assert.equal(parseTeamHubQuery('irole=owner').irole, 'all');
  assert.equal(parseTeamHubQuery('irole=superadmin').irole, 'all');
  assert.equal(parseTeamHubQuery('istatus=active').istatus, 'all');
  assert.equal(parseTeamHubQuery('istatus=deleted').istatus, 'all');
  assert.equal(parseTeamHubQuery('ipage=-2').ipage, 1);
  assert.equal(parseTeamHubQuery('ipage=abc').ipage, 1);
  assert.equal(parseTeamHubQuery('ipage=1.5').ipage, 1);
  assert.equal(parseTeamHubQuery('ipage=99999').ipage, 1);
});

test('serializeTeamHubQuery omits defaults, sanitizes invalid values, and resets page on filter change', () => {
  assert.equal(serializeTeamHubQuery(DEFAULT_TEAM_HUB_QUERY), '');

  const serialized = serializeTeamHubQuery({
    tab: 'activations',
    q: '  maria@corp.com  ',
    role: 'author',
    status: 'active',
    page: 4,
    iq: '  bruno@corp.com  ',
    irole: 'reviewer',
    istatus: 'consumed',
    ipage: 3,
  });
  assert.equal(
    serialized,
    'tab=activations&q=maria%40corp.com&role=author&status=active&page=4&iq=bruno%40corp.com&irole=reviewer&istatus=consumed&ipage=3',
  );

  // Round-trip through parseTeamHubQuery
  assert.deepEqual(parseTeamHubQuery(serialized), {
    tab: 'activations',
    q: 'maria@corp.com',
    role: 'author',
    status: 'active',
    page: 4,
    iq: 'bruno@corp.com',
    irole: 'reviewer',
    istatus: 'consumed',
    ipage: 3,
  });

  // Invalid values fall back to defaults and are omitted
  assert.equal(
    serializeTeamHubQuery({
      tab: 'invalid-tab',
      q: '   ',
      role: 'root',
      status: 'archived',
      page: -10,
      iq: '   ',
      irole: 'owner',
      istatus: 'active',
      ipage: 0,
    }),
    '',
  );

  // Changing any member filter (q, role, status) resets page to 1 without altering ipage
  const previous = {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 3,
    iq: 'convite',
    irole: 'author',
    istatus: 'pending',
    ipage: 4,
  };
  assert.equal(
    serializeTeamHubQuery({ ...previous, role: 'reviewer' }, previous),
    'q=ana&role=reviewer&status=active&iq=convite&irole=author&istatus=pending&ipage=4',
  );
  assert.equal(
    serializeTeamHubQuery({ ...previous, status: 'revoked' }, previous),
    'q=ana&role=author&status=revoked&iq=convite&irole=author&istatus=pending&ipage=4',
  );
  assert.equal(
    serializeTeamHubQuery({ ...previous, q: 'bruno' }, previous),
    'q=bruno&role=author&status=active&iq=convite&irole=author&istatus=pending&ipage=4',
  );

  // Changing any invitation filter (iq, irole, istatus) resets ipage to 1 without altering page
  assert.equal(
    serializeTeamHubQuery({ ...previous, iq: 'carla' }, previous),
    'q=ana&role=author&status=active&page=3&iq=carla&irole=author&istatus=pending',
  );
  assert.equal(
    serializeTeamHubQuery({ ...previous, irole: 'reviewer' }, previous),
    'q=ana&role=author&status=active&page=3&iq=convite&irole=reviewer&istatus=pending',
  );
  assert.equal(
    serializeTeamHubQuery({ ...previous, istatus: 'revoked' }, previous),
    'q=ana&role=author&status=active&page=3&iq=convite&irole=author&istatus=revoked',
  );

  // Changing only tab preserves page and ipage when filters are unchanged
  assert.equal(
    serializeTeamHubQuery({ ...previous, tab: 'invitations' }, previous),
    'tab=invitations&q=ana&role=author&status=active&page=3&iq=convite&irole=author&istatus=pending&ipage=4',
  );

  // applyTeamHubFilterChange resets page or ipage independently when respective filters change
  assert.deepEqual(applyTeamHubFilterChange(previous, { role: 'owner' }), {
    tab: 'members',
    q: 'ana',
    role: 'owner',
    status: 'active',
    page: 1,
    iq: 'convite',
    irole: 'author',
    istatus: 'pending',
    ipage: 4,
  });
  assert.deepEqual(applyTeamHubFilterChange(previous, { page: 5 }), {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 5,
    iq: 'convite',
    irole: 'author',
    istatus: 'pending',
    ipage: 4,
  });
  assert.deepEqual(applyTeamHubFilterChange(previous, { irole: 'reviewer' }), {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 3,
    iq: 'convite',
    irole: 'reviewer',
    istatus: 'pending',
    ipage: 1,
  });
  assert.deepEqual(applyTeamHubFilterChange(previous, { istatus: 'expired' }), {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 3,
    iq: 'convite',
    irole: 'author',
    istatus: 'expired',
    ipage: 1,
  });
  assert.deepEqual(applyTeamHubFilterChange(previous, { iq: 'novo@corp.com' }), {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 3,
    iq: 'novo@corp.com',
    irole: 'author',
    istatus: 'pending',
    ipage: 1,
  });
  assert.deepEqual(applyTeamHubFilterChange(previous, { ipage: 6 }), {
    tab: 'members',
    q: 'ana',
    role: 'author',
    status: 'active',
    page: 3,
    iq: 'convite',
    irole: 'author',
    istatus: 'pending',
    ipage: 6,
  });
});

test('hasActiveMemberFilters deterministically detects active member filters (fail-closed)', () => {
  assert.equal(hasActiveMemberFilters(), false);
  assert.equal(hasActiveMemberFilters(null), false);
  assert.equal(hasActiveMemberFilters(DEFAULT_TEAM_HUB_QUERY), false);
  assert.equal(
    hasActiveMemberFilters({
      q: '   ',
      role: 'all',
      status: 'all',
      page: 3,
      iq: 'convite@corp.com',
      irole: 'reviewer',
      istatus: 'pending',
      ipage: 2,
    }),
    false,
  );
  // Invalid values sanitize to defaults (fail-closed)
  assert.equal(hasActiveMemberFilters({ role: 'superadmin', status: 'deleted' }), false);

  assert.equal(hasActiveMemberFilters({ q: 'ana@corp.com' }), true);
  assert.equal(hasActiveMemberFilters({ role: 'owner' }), true);
  assert.equal(hasActiveMemberFilters({ role: 'author' }), true);
  assert.equal(hasActiveMemberFilters({ role: 'reviewer' }), true);
  assert.equal(hasActiveMemberFilters({ status: 'active' }), true);
  assert.equal(hasActiveMemberFilters({ status: 'revoked' }), true);
});

test('partitionActivationRequests splits pending and decided requests in a single pass (fail-closed)', () => {
  assert.deepEqual(partitionActivationRequests(), { pending: [], decided: [] });
  assert.deepEqual(partitionActivationRequests(null), { pending: [], decided: [] });
  assert.deepEqual(partitionActivationRequests([]), { pending: [], decided: [] });

  const input = [
    { id: 'req-1', status: 'pending', name: 'Ana' },
    { id: 'req-2', status: 'approved', name: 'Bruno' },
    { id: 'req-3', status: 'pending', name: 'Carla' },
    { id: 'req-4', status: 'rejected', name: 'Diego' },
  ];
  const snapshot = structuredClone(input);
  const partitioned = partitionActivationRequests(input);

  assert.deepEqual(partitioned, {
    pending: [
      { id: 'req-1', status: 'pending', name: 'Ana' },
      { id: 'req-3', status: 'pending', name: 'Carla' },
    ],
    decided: [
      { id: 'req-2', status: 'approved', name: 'Bruno' },
      { id: 'req-4', status: 'rejected', name: 'Diego' },
    ],
  });
  assert.deepEqual(input, snapshot, 'partitionActivationRequests must not mutate the input array');
});

test('hasActiveInviteFilters deterministically detects active invitation filters (fail-closed)', () => {
  assert.equal(hasActiveInviteFilters(), false);
  assert.equal(hasActiveInviteFilters(null), false);
  assert.equal(hasActiveInviteFilters(DEFAULT_TEAM_HUB_QUERY), false);
  assert.equal(
    hasActiveInviteFilters({
      q: 'ana',
      role: 'owner',
      status: 'active',
      page: 3,
      iq: '   ',
      irole: 'all',
      istatus: 'all',
      ipage: 2,
    }),
    false,
  );
  // Invalid values sanitize to defaults (fail-closed)
  assert.equal(hasActiveInviteFilters({ irole: 'owner', istatus: 'active' }), false);

  assert.equal(hasActiveInviteFilters({ iq: 'ana@corp.com' }), true);
  assert.equal(hasActiveInviteFilters({ irole: 'author' }), true);
  assert.equal(hasActiveInviteFilters({ irole: 'reviewer' }), true);
  assert.equal(hasActiveInviteFilters({ istatus: 'pending' }), true);
  assert.equal(hasActiveInviteFilters({ istatus: 'consumed' }), true);
  assert.equal(hasActiveInviteFilters({ istatus: 'revoked' }), true);
  assert.equal(hasActiveInviteFilters({ istatus: 'expired' }), true);
});

test('formatTeamMembersCsv outputs expected columns, pt-BR labels, and neutralizes CSV formula injection', () => {
  const csv = formatTeamMembersCsv([
    {
      name: 'Ana, "Líder"',
      email: 'ana@corp.com',
      role: 'owner',
      status: 'active',
      fingerprint: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    },
    {
      name: '=HYPERLINK("http://evil.test","Clique")',
      email: '+cmd@corp.com',
      role: 'reviewer',
      status: 'revoked',
      fingerprint: '-deadbeef',
    },
    {
      name: '@admin',
      email: '\t=1+1@corp.com',
      role: 'author',
      status: 'active',
      fingerprint: 'b3fingerprint001',
    },
  ]);

  const lines = csv.split('\r\n');
  assert.equal(lines.length, 4);
  assert.equal(lines[0], TEAM_MEMBERS_CSV_HEADERS.join(','));
  assert.equal(lines[0], 'Nome,E-mail,Papel,Status,Impressão digital BLAKE3');
  assert.equal(
    lines[1],
    '"Ana, ""Líder""",ana@corp.com,Governança,Ativa,a1b2c3d4e5f60718293a4b5c6d7e8f90',
  );
  assert.equal(
    lines[2],
    `"'=HYPERLINK(""http://evil.test"",""Clique"")",'+cmd@corp.com,Revisão,Revogada,'-deadbeef`,
  );
  assert.equal(
    lines[3],
    `'@admin,'\t=1+1@corp.com,Autoria,Ativa,b3fingerprint001`,
  );

  // Empty directory still emits the header row
  assert.equal(formatTeamMembersCsv([]), 'Nome,E-mail,Papel,Status,Impressão digital BLAKE3');
});

test('EquipePage ignores drawer close while invite submission is busy', () => {
  const source = readFileSync(join(cwd, 'app/equipe/page.tsx'), 'utf8');
  assert.match(
    source,
    /<SlideOverDialog[\s\S]*?id="equipe-batch-dialog"[\s\S]*?onOpenChange=\{handleBatchDrawerOpenChange\}/,
    'EquipePage must wire handleBatchDrawerOpenChange to #equipe-batch-dialog',
  );
  assert.match(
    source,
    /<SlideOverDialog[\s\S]*?id="equipe-member-dialog"[\s\S]*?onOpenChange=\{handleMemberDrawerOpenChange\}/,
    'EquipePage must wire handleMemberDrawerOpenChange to #equipe-member-dialog',
  );

  const batchMatch = source.match(
    /const handleBatchDrawerOpenChange:\s*BusyGuardedDrawerOpenChange\s*=\s*open\s*=>\s*\{([\s\S]*?)\r?\n  \};/,
  );
  assert.ok(batchMatch, 'EquipePage must define handleBatchDrawerOpenChange');
  const createBatchHandler = new Function(
    'busy',
    'setShowBatchForm',
    'setBatchDrawerError',
    'setBatchDrawerSuccess',
    'setBulkImportStatus',
    `return open => {${batchMatch[1]}\n};`,
  );

  let showBatchForm = true;
  let batchDrawerError = 'erro anterior';
  let batchDrawerSuccess = 'sucesso anterior';
  let bulkImportStatus = '2 e-mails carregados';
  const batchBusyHandler = createBatchHandler(
    true,
    next => {
      showBatchForm = next;
    },
    next => {
      batchDrawerError = next;
    },
    next => {
      batchDrawerSuccess = next;
    },
    next => {
      bulkImportStatus = next;
    },
  );
  batchBusyHandler(false);
  assert.equal(showBatchForm, true, 'batch invite drawer must stay open while busy');
  assert.equal(batchDrawerError, 'erro anterior', 'batch drawer error must not clear while busy');
  assert.equal(batchDrawerSuccess, 'sucesso anterior', 'batch drawer success must not clear while busy');
  assert.equal(bulkImportStatus, '2 e-mails carregados', 'bulk import status must not clear while busy');

  const batchIdleHandler = createBatchHandler(
    false,
    next => {
      showBatchForm = next;
    },
    next => {
      batchDrawerError = next;
    },
    next => {
      batchDrawerSuccess = next;
    },
    next => {
      bulkImportStatus = next;
    },
  );
  batchIdleHandler(false);
  assert.equal(showBatchForm, false, 'batch invite drawer must close when not busy');
  assert.equal(batchDrawerError, '');
  assert.equal(batchDrawerSuccess, '');
  assert.equal(bulkImportStatus, '');

  batchIdleHandler(true);
  assert.equal(showBatchForm, true, 'batch invite drawer must still reopen on open=true');

  const memberMatch = source.match(
    /const handleMemberDrawerOpenChange:\s*BusyGuardedDrawerOpenChange\s*=\s*open\s*=>\s*\{([\s\S]*?)\r?\n  \};/,
  );
  assert.ok(memberMatch, 'EquipePage must define handleMemberDrawerOpenChange');
  const createMemberHandler = new Function(
    'busy',
    'setSelectedMemberId',
    'setMemberDrawerError',
    'setMemberDrawerSuccess',
    `return open => {${memberMatch[1]}\n};`,
  );

  let selectedMemberId = 'author';
  let memberDrawerError = 'falha assinada';
  let memberDrawerSuccess = 'assinatura registrada';
  const memberBusyHandler = createMemberHandler(
    true,
    next => {
      selectedMemberId = next;
    },
    next => {
      memberDrawerError = next;
    },
    next => {
      memberDrawerSuccess = next;
    },
  );
  memberBusyHandler(false);
  assert.equal(selectedMemberId, 'author', 'member drawer must stay open while busy');
  assert.equal(memberDrawerError, 'falha assinada', 'member drawer error must not clear while busy');
  assert.equal(memberDrawerSuccess, 'assinatura registrada', 'member drawer success must not clear while busy');

  const memberIdleHandler = createMemberHandler(
    false,
    next => {
      selectedMemberId = next;
    },
    next => {
      memberDrawerError = next;
    },
    next => {
      memberDrawerSuccess = next;
    },
  );
  memberIdleHandler(false);
  assert.equal(selectedMemberId, null, 'member drawer must close when not busy');
  assert.equal(memberDrawerError, '');
  assert.equal(memberDrawerSuccess, '');
});

test('readValidatedBulkCsvFile rejects empty and oversized CSV files before reading and is wired in EquipePage', async () => {
  assert.equal(MAX_BULK_CSV_BYTES, 512 * 1024);

  let emptyReadCalls = 0;
  await assert.rejects(
    () =>
      readValidatedBulkCsvFile({
        size: 0,
        async text() {
          emptyReadCalls += 1;
          return '';
        },
      }),
    /vazio/i,
  );
  assert.equal(emptyReadCalls, 0, 'empty CSV file must be rejected before calling file.text()');

  let oversizedReadCalls = 0;
  await assert.rejects(
    () =>
      readValidatedBulkCsvFile({
        size: MAX_BULK_CSV_BYTES + 1,
        async text() {
          oversizedReadCalls += 1;
          return 'ana@corp.com';
        },
      }),
    /512\s*KiB|limite/i,
  );
  assert.equal(
    oversizedReadCalls,
    0,
    'oversized CSV file must be rejected before calling file.text()',
  );

  let invalidSizeReadCalls = 0;
  await assert.rejects(
    () =>
      readValidatedBulkCsvFile({
        size: -1,
        async text() {
          invalidSizeReadCalls += 1;
          return 'ana@corp.com';
        },
      }),
    /CSV/i,
  );
  assert.equal(invalidSizeReadCalls, 0, 'invalid file size must be rejected before calling file.text()');

  await assert.rejects(() => readValidatedBulkCsvFile(null), /CSV/i);

  let boundaryReadCalls = 0;
  const boundaryPayload = 'ana@corp.com,author\nbruno@corp.com,reviewer\n';
  const boundaryContent = await readValidatedBulkCsvFile({
    size: MAX_BULK_CSV_BYTES,
    async text() {
      boundaryReadCalls += 1;
      return boundaryPayload;
    },
  });
  assert.equal(boundaryReadCalls, 1);
  assert.equal(boundaryContent, boundaryPayload);

  const source = readFileSync(join(cwd, 'app/equipe/page.tsx'), 'utf8');
  assert.match(
    source,
    /import\s*\{[\s\S]*?\breadValidatedBulkCsvFile\b[\s\S]*?\}\s*from\s*['"]@\/lib\/team-hub-view['"]/,
    'EquipePage must import readValidatedBulkCsvFile from @/lib/team-hub-view',
  );

  const handlerMatch = source.match(
    /async function handleBulkCsvFileChange\([^)]*\)\s*\{([\s\S]*?)\r?\n  \}/,
  );
  assert.ok(handlerMatch, 'EquipePage must define handleBulkCsvFileChange');
  assert.match(
    handlerMatch[0],
    /await\s+readValidatedBulkCsvFile\(\s*file\s*\)/,
    'handleBulkCsvFileChange must validate and read CSV files via readValidatedBulkCsvFile(file)',
  );
  assert.doesNotMatch(
    handlerMatch[0],
    /await\s+file\.text\(\)/,
    'handleBulkCsvFileChange must not call file.text() directly without size validation',
  );
  assert.match(
    handlerMatch[0],
    /setBatchDrawerError\(\s*cause instanceof Error && cause\.message\s*\?\s*cause\.message\s*:\s*'Não foi possível ler o arquivo CSV selecionado\.'/,
    'handleBulkCsvFileChange must surface validation error messages in setBatchDrawerError',
  );

  const createHandler = new Function(
    'bulkDefaultRole',
    'readValidatedBulkCsvFile',
    'setBulkInputText',
    'applyBulkImport',
    'setBatchDrawerError',
    `return async event => {${handlerMatch[1]}\n};`,
  );

  let bulkInputText = '';
  const appliedImports = [];
  let batchDrawerError = '';
  const handler = createHandler(
    'author',
    readValidatedBulkCsvFile,
    next => {
      bulkInputText = next;
    },
    (content, role) => {
      appliedImports.push({ content, role });
    },
    next => {
      batchDrawerError = next;
    },
  );

  let emptyTextCalls = 0;
  const emptyEvent = {
    target: {
      value: 'vazio.csv',
      files: [
        {
          size: 0,
          async text() {
            emptyTextCalls += 1;
            return '';
          },
        },
      ],
    },
  };
  await handler(emptyEvent);
  assert.equal(emptyTextCalls, 0, 'empty CSV file must not invoke file.text()');
  assert.equal(emptyEvent.target.value, '');
  assert.equal(bulkInputText, '');
  assert.equal(appliedImports.length, 0);
  assert.match(batchDrawerError, /vazio/i, 'empty CSV error must be reported in pt-BR');

  batchDrawerError = '';
  let oversizedTextCalls = 0;
  const oversizedEvent = {
    target: {
      value: 'grande.csv',
      files: [
        {
          size: MAX_BULK_CSV_BYTES + 1,
          async text() {
            oversizedTextCalls += 1;
            return 'a@corp.com';
          },
        },
      ],
    },
  };
  await handler(oversizedEvent);
  assert.equal(oversizedTextCalls, 0, 'oversized CSV file must not invoke file.text()');
  assert.equal(oversizedEvent.target.value, '');
  assert.equal(bulkInputText, '');
  assert.equal(appliedImports.length, 0);
  assert.match(batchDrawerError, /512\s*KiB/i, 'oversized CSV error must report the 512 KiB limit in pt-BR');

  batchDrawerError = '';
  let validTextCalls = 0;
  const validEvent = {
    target: {
      value: 'equipe.csv',
      files: [
        {
          size: MAX_BULK_CSV_BYTES,
          async text() {
            validTextCalls += 1;
            return 'ana@corp.com,author';
          },
        },
      ],
    },
  };
  await handler(validEvent);
  assert.equal(validTextCalls, 1, 'valid 512 KiB CSV file must invoke file.text()');
  assert.equal(validEvent.target.value, '');
  assert.equal(bulkInputText, 'ana@corp.com,author');
  assert.deepEqual(appliedImports, [{ content: 'ana@corp.com,author', role: 'author' }]);
  assert.equal(batchDrawerError, '');
});

test('EquipePage synchronizes invitation filters with URL, 200ms debounce, Limpar filtros, and differentiated Empty state', () => {
  const source = readFileSync(join(cwd, 'app/equipe/page.tsx'), 'utf8');

  assert.match(
    source,
    /import\s*\{[\s\S]*?\bhasActiveInviteFilters\b[\s\S]*?\}\s*from\s*['"]@\/lib\/team-hub-view['"]/,
    'EquipePage must import hasActiveInviteFilters from @/lib/team-hub-view',
  );

  // Isolated non-URL useState hooks must be removed
  assert.doesNotMatch(
    source,
    /const\s+\[inviteSearch,\s*setInviteSearch\]\s*=\s*useState\(\s*''\s*\)/,
    'isolated inviteSearch useState must be replaced with URL-synchronized initialQuery.iq',
  );
  assert.doesNotMatch(
    source,
    /const\s+\[inviteStatus,\s*setInviteStatus\]\s*=\s*useState\(\s*'all'\s*\)/,
    'isolated inviteStatus useState must be replaced with URL-synchronized initialQuery.istatus',
  );
  assert.doesNotMatch(
    source,
    /const\s+\[inviteRole,\s*setInviteRole\]\s*=\s*useState\(\s*'all'\s*\)/,
    'isolated inviteRole useState must be replaced with URL-synchronized initialQuery.irole',
  );
  assert.doesNotMatch(
    source,
    /const\s+\[invitePage,\s*setInvitePage\]\s*=\s*useState\(\s*1\s*\)/,
    'isolated invitePage useState must be replaced with URL-synchronized initialQuery.ipage',
  );

  // Initialized from initialQuery
  assert.match(source, /useState\(initialQuery\.iq\)/);
  assert.match(source, /useState<TeamInvitationRoleFilter>\(initialQuery\.irole\)/);
  assert.match(source, /useState<TeamInvitationStatusFilter>\(\s*initialQuery\.istatus,?\s*\)/);
  assert.match(source, /useState\(initialQuery\.ipage\)/);

  // 200ms debounce for inviteSearchInput -> debouncedInviteSearch
  assert.match(
    source,
    /const\s+\[debouncedInviteSearch,\s*setDebouncedInviteSearch\]\s*=\s*useState\(initialQuery\.iq\)/,
    'EquipePage must declare debouncedInviteSearch initialized from initialQuery.iq',
  );
  assert.match(
    source,
    /setTimeout\(\(\)\s*=>\s*\{\s*setDebouncedInviteSearch\(trimmed\);\s*setInvitePage\(1\);\s*\},\s*200\)/,
    'EquipePage must debounce inviteSearchInput by 200ms before updating debouncedInviteSearch and resetting invitePage',
  );
  assert.match(
    source,
    /queryKey:\s*\[\s*'team',\s*'invitations',\s*debouncedInviteSearch,\s*inviteStatus,\s*inviteRole,\s*invitePage,?\s*\]/,
    'invitationsQuery must key off debouncedInviteSearch',
  );

  // URL serialization & searchParams synchronization
  assert.match(source, /iq:\s*debouncedInviteSearch/);
  assert.match(source, /irole:\s*inviteRole/);
  assert.match(source, /istatus:\s*inviteStatus/);
  assert.match(source, /ipage:\s*invitePage/);
  assert.match(source, /setInviteSearchInput\(parsed\.iq\)/);
  assert.match(source, /setDebouncedInviteSearch\(parsed\.iq\)/);
  assert.match(source, /setInviteRole\(parsed\.irole\)/);
  assert.match(source, /setInviteStatus\(parsed\.istatus\)/);
  assert.match(source, /setInvitePage\(parsed\.ipage\)/);

  // Deterministic active filter detection, Limpar filtros button, and differentiated Empty state
  assert.match(
    source,
    /const\s+inviteFiltersActive\s*=\s*hasActiveInviteFilters\(/,
    'EquipePage must compute inviteFiltersActive via hasActiveInviteFilters',
  );
  assert.match(
    source,
    /<button\s+type="button"\s+className="button secondary"\s+onClick=\{clearInviteFilters\}\s*>\s*Limpar filtros\s*<\/button>/,
    'EquipePage must render a Limpar filtros button wired to clearInviteFilters',
  );
  assert.match(
    source,
    /<Empty\s+title="Nenhum convite corresponde aos filtros">/,
    'EquipePage must render differentiated Empty title when invitation filters are active',
  );
  assert.match(
    source,
    /<Empty\s+title="Nenhum convite registrado">/,
    'EquipePage must preserve default Empty title when no invitation filters are active',
  );

  // Execute extracted clearInviteFilters body to verify all 4 URL filters + input reset in 1 click
  const clearMatch = source.match(/function\s+clearInviteFilters\(\)\s*\{([\s\S]*?)\r?\n  \}/);
  assert.ok(clearMatch, 'EquipePage must define clearInviteFilters()');
  const runClear = new Function(
    'setInviteSearchInput',
    'setDebouncedInviteSearch',
    'setInviteRole',
    'setInviteStatus',
    'setInvitePage',
    clearMatch[1],
  );
  const state = {
    input: 'ana@corp.com',
    debounced: 'ana@corp.com',
    role: 'reviewer',
    status: 'pending',
    page: 3,
  };
  runClear(
    v => {
      state.input = v;
    },
    v => {
      state.debounced = v;
    },
    v => {
      state.role = v;
    },
    v => {
      state.status = v;
    },
    v => {
      state.page = v;
    },
  );
  assert.deepEqual(state, {
    input: '',
    debounced: '',
    role: 'all',
    status: 'all',
    page: 1,
  });
});

test('equipe page gates governance access via resolveGovernanceAccessState without false forbidden on /api/me error', () => {
  assert.equal(resolveGovernanceAccessState({ isPending: true, error: null, data: undefined }), 'loading');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: new Error('503'), data: undefined }), 'session_error');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'author' } }), 'forbidden');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'owner' } }), 'ready');

  const source = readFileSync(join(cwd, 'app/equipe/page.tsx'), 'utf8');
  assert.match(
    source,
    /const\s+accessState\s*=\s*resolveGovernanceAccessState\(\s*user\s*\)/,
    'EquipePage must derive accessState via resolveGovernanceAccessState(user)',
  );
  assert.equal(
    /\bif\s*\(\s*user\.isPending\s*\)/.test(source),
    false,
    'EquipePage must not keep duplicated inline if (user.isPending) check',
  );
  assert.equal(
    /\bif\s*\(\s*!isOwner\s*\)/.test(source),
    false,
    'EquipePage must not fall through /api/me error into inline if (!isOwner)',
  );
  assert.match(
    source,
    /if\s*\(\s*accessState\s*===\s*'loading'\s*\)\s*return\s*<LoadingCards\s*\/>/,
    'EquipePage must render <LoadingCards /> when accessState === loading',
  );
  assert.match(
    source,
    /if\s*\(\s*accessState\s*===\s*'session_error'\s*\)[\s\S]*?<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError(?:\s|=\s*\{true\})[\s\S]*?error=\{user\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]*?retryDisabled=\{user\.isFetching\}[\s\S]*?\/>/,
    'EquipePage must render QueryPanelState with user.refetch() retry when accessState === session_error',
  );
  assert.match(
    source,
    /if\s*\(\s*accessState\s*===\s*'forbidden'\s*\)[\s\S]*?Esta área é restrita à governança\./,
    'EquipePage must render governance restricted notice only when accessState === forbidden',
  );
});

test('EquipePage provides SearchFilterField, Limpar filtros, differentiated Empty state for members, and single-pass activation partition', () => {
  const source = readFileSync(join(cwd, 'app/equipe/page.tsx'), 'utf8');

  assert.match(
    source,
    /import\s*\{[\s\S]*?\bSearchFilterField\b[\s\S]*?\}\s*from\s*['"]@\/components\/(?:ui|search-filter-field)['"]/,
    'EquipePage must import SearchFilterField',
  );
  assert.match(
    source,
    /import\s*\{[\s\S]*?\bhasActiveMemberFilters\b[\s\S]*?\}\s*from\s*['"]@\/lib\/team-hub-view['"]/,
    'EquipePage must import hasActiveMemberFilters from @/lib/team-hub-view',
  );
  assert.match(
    source,
    /import\s*\{[\s\S]*?\bpartitionActivationRequests\b[\s\S]*?\}\s*from\s*['"]@\/lib\/team-hub-view['"]/,
    'EquipePage must import partitionActivationRequests from @/lib/team-hub-view',
  );

  // Members search must use SearchFilterField instead of raw <input type="search">
  assert.match(
    source,
    /<SearchFilterField[\s\S]*?ariaLabel="Filtrar membros"[\s\S]*?value=\{memberSearchInput\}[\s\S]*?onChange=\{setMemberSearchInput\}/,
    'EquipePage Membros tab must render SearchFilterField wired to memberSearchInput with ariaLabel="Filtrar membros"',
  );
  assert.doesNotMatch(
    source,
    /<input[\s\S]{0,120}type="search"[\s\S]{0,120}aria-label="Filtrar membros"/,
    'EquipePage Membros tab must not keep raw <input type="search" aria-label="Filtrar membros">',
  );

  // Deterministic active member filter detection, Limpar filtros button, and differentiated Empty state
  assert.match(
    source,
    /const\s+memberFiltersActive\s*=\s*hasActiveMemberFilters\(/,
    'EquipePage must compute memberFiltersActive via hasActiveMemberFilters',
  );
  assert.match(
    source,
    /<button\s+type="button"\s+className="button secondary"\s+onClick=\{clearMemberFilters\}\s*>\s*Limpar filtros\s*<\/button>/,
    'EquipePage must render Limpar filtros button wired to clearMemberFilters',
  );
  assert.match(
    source,
    /<Empty\s+title="Nenhum membro corresponde aos filtros">/,
    'EquipePage must render differentiated Empty title when member filters are active',
  );
  assert.match(
    source,
    /<Empty\s+title="Nenhum membro registrado">/,
    'EquipePage must render default Empty title when no member filters are active',
  );

  // Execute extracted clearMemberFilters body to verify reset of all 5 states in 1 click
  const clearMatch = source.match(/function\s+clearMemberFilters\(\)\s*\{([\s\S]*?)\r?\n  \}/);
  assert.ok(clearMatch, 'EquipePage must define clearMemberFilters()');
  const runClear = new Function(
    'setMemberSearchInput',
    'setDebouncedMemberSearch',
    'setMemberRole',
    'setMemberStatus',
    'setMemberPage',
    clearMatch[1],
  );
  const state = {
    input: 'ana@corp.com',
    debounced: 'ana@corp.com',
    role: 'reviewer',
    status: 'revoked',
    page: 4,
  };
  runClear(
    v => {
      state.input = v;
    },
    v => {
      state.debounced = v;
    },
    v => {
      state.role = v;
    },
    v => {
      state.status = v;
    },
    v => {
      state.page = v;
    },
  );
  assert.deepEqual(state, {
    input: '',
    debounced: '',
    role: 'all',
    status: 'all',
    page: 1,
  });

  // Single-pass memoized partition of activation requests without triple scan
  assert.match(
    source,
    /useMemo\(\s*\(\)\s*=>\s*partitionActivationRequests\(credentialsQuery\.data\?\.requests\),\s*\[credentialsQuery\.data\?\.requests\],?\s*\)/,
    'EquipePage must memoize partitionActivationRequests(credentialsQuery.data?.requests)',
  );
  assert.doesNotMatch(
    source,
    /credentialsQuery\.data\??\.requests\.(?:filter|some)\(/,
    'EquipePage must not perform repeated .filter/.some scans over credentialsQuery.data.requests',
  );
});
