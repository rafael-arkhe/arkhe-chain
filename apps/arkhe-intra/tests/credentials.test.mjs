import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import { startMockArkheRuntime } from './runtime-mock.mjs';
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-registration-test-'));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });
const { handle } = await import('../lib/http.mjs');
const { db, auditIntegrity } = await import('../lib/store.mjs');
const { accounts } = await import('../lib/auth.mjs');
const { possessionStatement, requestCredential } = await import('../lib/credentials.mjs');
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const origin = 'http://127.0.0.1:3003', cookies = {};
const password = 'Synthetic registration test password 2026!';
const keys = generateKeyPairSync('ed25519');
const publicKey = keys.publicKey.export({ type: 'spki', format: 'pem' });
async function request(path, { method = 'GET', data, user, source = origin } = {}) {
  const response = await handle(new Request(origin + '/api/' + path, { method,
    headers: { Origin: source, 'Content-Type': 'application/json', ...(user ? { Cookie: cookies[user] } : {}) },
    ...(method !== 'GET' ? { body: JSON.stringify(data ?? {}) } : {}),
  }), path.split('/'));
  return { response, status: response.status, data: await response.json() };
}
async function login(role) {
  const result = await request('login', { method: 'POST', data: credentials.find(row => row.email.startsWith(role + '@')) });
  assert.equal(result.status, 200); cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
}
async function invite(email, role = 'author') {
  const result = await request('credentials/invitations', { method: 'POST', user: 'owner', data: { email, role } });
  assert.equal(result.status, 201); return result.data;
}
async function submission(invitation, pair = keys, name = 'Pessoa de Teste') {
  const result = await request('registration/invitation', { method: 'POST', data: { token: invitation.token } });
  assert.equal(result.status, 200);
  const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
  return { token: invitation.token, name, password, publicKey: pem, signature: sign(null, Buffer.from(possessionStatement(result.data, name, pem)), pair.privateKey).toString('base64') };
}
test('credential registration: invitation, proof of possession and signed activation', async t => {
  await login('owner'); await login('author'); await login('reviewer');
  let invitation, payload, requestId;
  await t.test('authentication, roles, CSRF and privileged role rejection', async () => {
    assert.equal((await request('credentials')).status, 401);
    assert.equal((await request('credentials', { user: 'author' })).status, 403);
    assert.equal((await request('credentials/invitations', { method: 'POST', user: 'author', data: { email: 'new@example.test', role: 'author' } })).status, 403);
    assert.equal((await request('credentials/invitations', { method: 'POST', user: 'owner', source: 'http://other.invalid', data: {} })).status, 403);
    assert.equal((await request('credentials/invitations', { method: 'POST', user: 'owner', data: { email: 'new@example.test', role: 'owner' } })).status, 400);
    assert.equal((await request('credentials/invitations', { method: 'POST', user: 'owner', data: { email: 'author@arkhe.local', role: 'author' } })).status, 409);
    invitation = await invite(' New.Person@Example.test ');
    assert.equal(invitation.email, 'new.person@example.test');
    assert.equal(JSON.stringify(db().prepare('SELECT * FROM credential_invitations').all()).includes(invitation.token), false);
    payload = await submission(invitation);
  });
  await t.test('wrong key, weak password and role/email injection cannot enroll', async () => {
    const other = generateKeyPairSync('ed25519');
    assert.equal((await request('registration', { method: 'POST', data: { ...payload, signature: sign(null, Buffer.from('wrong statement'), other.privateKey).toString('base64') } })).status, 422);
    assert.equal((await request('registration', { method: 'POST', data: { ...payload, password: 'short' } })).status, 400);
    assert.equal((await request('registration', { method: 'POST', data: { ...payload, role: 'owner' } })).status, 400);
    assert.equal((await request('registration', { method: 'POST', data: { ...payload, email: 'attacker@example.test' } })).status, 400);
    assert.equal((await request('registration', { method: 'POST', source: 'http://other.invalid', data: payload })).status, 403);
    assert.equal(db().prepare('SELECT count(*) AS n FROM credential_requests').get().n, 0);
  });
  await t.test('request stays pending; one-use token and hashed password; no session or trusted key', async () => {
    const result = await request('registration', { method: 'POST', data: payload });
    assert.equal(result.status, 202); assert.equal(result.data.status, 'pending'); requestId = result.data.id;
    assert.equal(result.response.headers.get('set-cookie'), null);
    assert.equal((await request('login', { method: 'POST', data: { email: invitation.email, password } })).status, 401);
    assert.equal((await request('registration', { method: 'POST', data: payload })).status, 400);
    const row = db().prepare('SELECT * FROM credential_requests WHERE id=?').get(requestId);
    assert.match(row.password_hash, /^[0-9a-f]{128}$/); assert.notEqual(row.password_hash, password);
    assert.equal(accounts().length, 3);
    const queue = await request('credentials', { user: 'owner' });
    assert.equal(JSON.stringify(queue.data).includes(row.password_hash), false);
    assert.equal(JSON.stringify(queue.data).includes(row.salt), false);
    assert.equal((await request('credentials/trust', { user: 'owner' })).data.accounts.some(row => row.publicKey === publicKey), false);
  });
  await t.test('activation requires owner signature bound to exact identity, role and key', async () => {
    assert.equal((await request(`credentials/requests/${requestId}/challenge`, { user: 'reviewer' })).status, 403);
    const challenge = await request(`credentials/requests/${requestId}/challenge`, { user: 'owner' });
    assert.equal(challenge.status, 200);
    const statement = JSON.parse(challenge.data.statement);
    assert.equal(statement.email, invitation.email); assert.equal(statement.role, 'author'); assert.equal(statement.publicKey, publicKey);
    assert.equal((await request(`credentials/requests/${requestId}/approve`, { method: 'POST', user: 'owner', data: { signature: sign(null, Buffer.from(challenge.data.statement), keys.privateKey).toString('base64') } })).status, 422);
    db().prepare('UPDATE credential_requests SET name=? WHERE id=?').run('Altered identity', requestId);
    assert.equal((await request(`credentials/requests/${requestId}/challenge`, { user: 'owner' })).status, 422);
    db().prepare('UPDATE credential_requests SET name=? WHERE id=?').run(payload.name, requestId);
    const signature = sign(null, Buffer.from(challenge.data.statement), readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem'))).toString('base64');
    assert.equal((await request(`credentials/requests/${requestId}/approve`, { method: 'POST', user: 'owner', data: { signature } })).status, 200);
    assert.equal((await request(`credentials/requests/${requestId}/approve`, { method: 'POST', user: 'owner', data: { signature } })).status, 409);
    assert.equal(db().prepare('SELECT password_hash FROM credential_requests WHERE id=?').get(requestId).password_hash, '');
    const result = await request('login', { method: 'POST', data: { email: invitation.email.toUpperCase(), password } });
    assert.equal(result.status, 200); assert.equal(result.data.role, 'author'); cookies.new = result.response.headers.get('set-cookie').split(';')[0];
    const trust = await request('credentials/trust', { user: 'owner' });
    assert.equal(trust.data.accounts.find(row => row.id === requestId).publicKey, publicKey);
    assert.equal((await request('credentials/trust', { user: 'author' })).status, 403);
    const duplicateKeyInvite = await invite('another-identity@example.test');
    assert.equal((await request('registration', { method: 'POST', data: await submission(duplicateKeyInvite) })).status, 409);
    const reloaded = execFileSync(process.execPath, ['--input-type=module', '-e', "import {login} from './lib/auth.mjs'; const result=await login(process.env.ARKHE_TEST_EMAIL,process.env.ARKHE_TEST_PASSWORD); if(result.user.role!=='author') process.exit(2); console.log('PASS persisted signed credential');"], {
      cwd, env: { ...process.env, ARKHE_TEST_EMAIL: invitation.email, ARKHE_TEST_PASSWORD: password }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    assert.match(reloaded, /PASS persisted signed credential/);
  });
  await t.test('approved identity signs a real document; tampered authority is rejected', async () => {
    const created = await request('documents', { method: 'POST', user: 'new', data: { title: 'New identity document', department: 'Governança', body: 'Synthetic signed document from an approved identity.' } });
    assert.equal(created.status, 201);
    const challenge = await request(`documents/${created.data.id}/challenge`, { method: 'POST', user: 'new', data: { action: 'submit' } });
    const signature = sign(null, Buffer.from(challenge.data.statement), keys.privateKey).toString('base64');
    assert.equal((await request(`documents/${created.data.id}/transition`, { method: 'POST', user: 'new', data: { ...challenge.data, action: 'submit', signature } })).status, 200);
    const stored = db().prepare('SELECT value FROM enrolled_accounts WHERE id=?').get(requestId).value;
    const tampered = { ...JSON.parse(stored), role: 'owner' };
    db().prepare('UPDATE enrolled_accounts SET value=? WHERE id=?').run(JSON.stringify(tampered), requestId);
    assert.equal((await request('me', { user: 'new' })).status, 503);
    db().prepare('UPDATE enrolled_accounts SET value=? WHERE id=?').run(stored, requestId);
    assert.equal((await request('me', { user: 'new' })).status, 200);
    assert.equal(auditIntegrity(), true);
  });
  await t.test('expired/replaced invitations and rejected requests never grant access', async () => {
    const expired = await invite('expired@example.test');
    db().prepare('UPDATE credential_invitations SET expires_at=0 WHERE id=?').run(expired.id);
    assert.equal((await request('registration/invitation', { method: 'POST', data: { token: expired.token } })).status, 410);
    const replaced = await invite('replaced@example.test'); await invite('replaced@example.test');
    assert.equal((await request('registration/invitation', { method: 'POST', data: { token: replaced.token } })).status, 410);
    const rejected = await invite('rejected@example.test', 'reviewer'), pair = generateKeyPairSync('ed25519');
    const result = await request('registration', { method: 'POST', data: await submission(rejected, pair, 'Rejected Person') });
    assert.equal(result.status, 202);
    assert.equal((await request(`credentials/requests/${result.data.id}/reject`, { method: 'POST', user: 'owner', data: {} })).status, 200);
    assert.equal((await request('login', { method: 'POST', data: { email: rejected.email, password } })).status, 401);
    assert.equal((await request(`credentials/requests/${result.data.id}/challenge`, { user: 'owner' })).status, 409);
    assert.equal(auditIntegrity(), true);
    assert.equal(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'accounts.json'), 'utf8').includes(invitation.email), false);
  });
  await t.test('owner can revoke pending invitations; revoked invites fail inspection/redemption and appear in audit', async () => {
    const revocable = await invite('revoke-me@example.test', 'reviewer');
    assert.equal((await request(`credentials/invitations/${revocable.id}`, { method: 'DELETE', user: 'author' })).status, 403);
    assert.equal((await request(`credentials/invitations/${revocable.id}`, { method: 'DELETE', user: 'owner', source: 'http://other.invalid' })).status, 403);
    assert.equal((await request('credentials/invitations/00000000-0000-0000-0000-000000000000', { method: 'DELETE', user: 'owner' })).status, 404);
    const revoked = await request(`credentials/invitations/${revocable.id}`, { method: 'DELETE', user: 'owner' });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.data.status, 'revoked');
    assert.ok(revoked.data.revokedAt);
    assert.equal((await request(`credentials/invitations/${revocable.id}`, { method: 'DELETE', user: 'owner' })).status, 409);
    assert.equal((await request('registration/invitation', { method: 'POST', data: { token: revocable.token } })).status, 410);
    const overview = await request('credentials', { user: 'owner' });
    const row = overview.data.invitations.find(item => item.id === revocable.id);
    assert.ok(row);
    assert.equal(row.status, 'revoked');
    assert.ok(row.revokedAt);
    assert.equal(JSON.stringify(overview.data.invitations).includes(revocable.token), false);
    const audit = await request('audit', { user: 'owner' });
    assert.equal(audit.status, 200);
    assert.equal(audit.data.events.some(entry => entry.event.action === 'credential-invitation-revoked' && entry.event.documentId === 'credential:' + revocable.id), true);
    assert.equal(auditIntegrity(), true);
  });
  await t.test('caller tokens listing enforces auth, degrades honestly on 501/unconfigured, and never leaks secrets', async () => {
    const http = await import('node:http');
    assert.equal((await request('credentials/tokens')).status, 401);

    const prevUrl = process.env.ARKHE_PROVENANCE_API_URL;
    const prevAuth = process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
    delete process.env.ARKHE_PROVENANCE_API_URL;
    delete process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
    try {
      const unconfigured = await request('credentials/tokens', { user: 'owner' });
      assert.equal(unconfigured.status, 503);
      assert.equal(unconfigured.data.status, 'unavailable');
      assert.match(unconfigured.data.error, /ARKHE_PROVENANCE_API_URL/i);

      let mode = 'not_implemented';
      const now = Math.floor(Date.now() / 1000);
      const mockServer = http.createServer((req, res) => {
        if (req.method === 'GET' && req.url === '/v1/auth/tokens') {
          if (mode === 'not_implemented') {
            res.writeHead(501, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ code: 'TOKEN_LIST_UNSUPPORTED' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              tokens: [
                {
                  token_id: 'nc_cred_preexisting_01',
                  label: 'ci-auditor',
                  seat: 'prod-core-01',
                  subject: 'ci-auditor',
                  scopes: ['verify:read'],
                  created_at: now - 120,
                  expires_at: now + 3480,
                  revoked_at: null,
                  token: 'arkhe_ct_never_expose_in_list',
                },
              ],
            }),
          );
          return;
        }
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found' }));
      });

      await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve));
      const { port } = mockServer.address();
      process.env.ARKHE_PROVENANCE_API_URL = `http://127.0.0.1:${port}`;
      try {
        const unavailable = await request('credentials/tokens', { user: 'owner' });
        assert.equal(unavailable.status, 501);
        assert.equal(unavailable.data.status, 'unavailable');
        assert.match(unavailable.data.error, /não está disponível/i);

        mode = 'ok';
        const listed = await request('credentials/tokens', { user: 'owner' });
        assert.equal(listed.status, 200);
        assert.equal(listed.data.status, 'ok');
        assert.equal(listed.data.tokens.length, 1);
        assert.equal(listed.data.tokens[0].token_id, 'nc_cred_preexisting_01');
        assert.equal(listed.data.tokens[0].label, 'ci-auditor');
        assert.equal(listed.data.tokens[0].revoked_at, null);
        assert.equal(JSON.stringify(listed.data).includes('arkhe_ct_never_expose_in_list'), false);
      } finally {
        mockServer.close();
      }
    } finally {
      if (prevUrl === undefined) delete process.env.ARKHE_PROVENANCE_API_URL;
      else process.env.ARKHE_PROVENANCE_API_URL = prevUrl;
      if (prevAuth === undefined) delete process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
      else process.env.ARKHE_PROVENANCE_AUTH_TOKEN = prevAuth;
    }
  });
  await t.test('public invitation lookup is rate limited', async () => {
    let limited = false;
    for (let index = 0; index < 65; index++) {
      const result = await request('registration/invitation', { method: 'POST', data: { token: 'invalid' } });
      if (result.status === 429) { limited = true; break; }
    }
    assert.equal(limited, true);
  });
});

async function withRealIntraServer(fn) {
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://127.0.0.1:${server.address().port}`);
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bodyBuf = chunks.length ? Buffer.concat(chunks) : undefined;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) headers.set(k, v.join(', '));
        else if (v !== undefined) headers.set(k, v);
      }
      const webReq = new Request(url.toString(), {
        method: req.method,
        headers,
        ...(bodyBuf && req.method !== 'GET' && req.method !== 'HEAD' ? { body: bodyBuf } : {}),
      });
      const segments = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
      const webRes = await handle(webReq, segments);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => res.setHeader(key, value));
      res.end(Buffer.from(await webRes.arrayBuffer()));
    } catch (err) {
      res.statusCode = 500;
      res.end(String(err));
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const prevOrigin = process.env.ARKHE_INTRA_ORIGIN;
  process.env.ARKHE_INTRA_ORIGIN = baseUrl;
  try {
    await fn(baseUrl);
  } finally {
    if (prevOrigin === undefined) delete process.env.ARKHE_INTRA_ORIGIN;
    else process.env.ARKHE_INTRA_ORIGIN = prevOrigin;
    await new Promise(resolve => server.close(resolve));
  }
}

test('requestCredential is async and POST /api/registration does not block the event loop', async () => {
  db().prepare("DELETE FROM login_attempts WHERE subject='registration'").run();

  // Direct consumer check: requestCredential must return a Promise and reject on replay.
  const directInvite = await invite('async-direct-reg@example.test', 'author');
  const directPair = generateKeyPairSync('ed25519');
  const directPayload = await submission(directInvite, directPair, 'Direct Async Person');
  const pendingPromise = requestCredential(directPayload);
  assert.equal(typeof pendingPromise?.then, 'function', 'requestCredential must return a Promise');
  const directResult = await pendingPromise;
  assert.equal(directResult.status, 'pending');
  assert.equal(directResult.email, 'async-direct-reg@example.test');
  await assert.rejects(() => requestCredential(directPayload), error => error.status === 400);

  // Prepare 6 distinct valid registration payloads before starting the concurrent burst.
  const payloads = [];
  for (let i = 0; i < 6; i++) {
    const inv = await invite(`nonblock-reg-${i}@example.test`, 'author');
    const pair = generateKeyPairSync('ed25519');
    payloads.push(await submission(inv, pair, `NonBlocking User ${i}`));
  }

  await withRealIntraServer(async baseUrl => {
    const warm = await fetch(`${baseUrl}/api/health`);
    assert.equal(warm.status, 200);

    const tickIntervalMs = 10;
    let tickCount = 0;
    let maxTickLagMs = 0;
    let lastTickAt = performance.now();
    const timer = setInterval(() => {
      const now = performance.now();
      const lag = Math.max(0, now - lastTickAt - tickIntervalMs);
      if (lag > maxTickLagMs) maxTickLagMs = lag;
      lastTickAt = now;
      tickCount += 1;
    }, tickIntervalMs);

    let regResponses = [];
    let healthDurations = [];
    try {
      const regBurst = payloads.map(body =>
        fetch(`${baseUrl}/api/registration`, {
          method: 'POST',
          headers: { Origin: baseUrl, 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        }),
      );

      const healthProbes = Promise.all(
        [15, 30, 45, 60].map(
          delayMs =>
            new Promise((resolve, reject) => {
              setTimeout(async () => {
                try {
                  const start = performance.now();
                  const res = await fetch(`${baseUrl}/api/health`);
                  const durationMs = performance.now() - start;
                  const payload = await res.json();
                  assert.equal(res.status, 200);
                  assert.equal(payload.status, 'ok');
                  resolve(durationMs);
                } catch (err) {
                  reject(err);
                }
              }, delayMs);
            }),
        ),
      );

      [regResponses, healthDurations] = await Promise.all([Promise.all(regBurst), healthProbes]);
    } finally {
      clearInterval(timer);
    }

    for (const res of regResponses) {
      assert.equal(res.status, 202);
      const body = await res.json();
      assert.equal(body.status, 'pending');
    }

    const maxHealthMs = Math.max(...healthDurations);
    assert.ok(tickCount >= 2, `expected event loop timer ticks during registration burst, got ${tickCount}`);
    assert.ok(maxTickLagMs < 120, `expected event loop max tick lag < 120ms during registration burst, got ${maxTickLagMs}ms`);
    assert.ok(maxHealthMs < 350, `expected /api/health to respond in < 350ms during registration burst, got ${maxHealthMs}ms`);
  });
});

test('POST /api/registration derives password asynchronously without blocking the event loop and fails closed under concurrency', async t => {
  const { requestCredentialAsync } = await import('../lib/credentials.mjs');
  assert.equal(typeof requestCredentialAsync, 'function');

  await login('owner');
  db().prepare("DELETE FROM login_attempts WHERE subject='registration'").run();

  await t.test('concurrent timer fires without event loop stall (> 30 ms) during POST /api/registration and preserves login parity', async () => {
    const asyncInvite = await invite('async-reg@example.test', 'author');
    const asyncPair = generateKeyPairSync('ed25519');
    const asyncPayload = await submission(asyncInvite, asyncPair, 'Pessoa Assíncrona');

    let finished = false;
    const delayMs = 5;
    const startedAt = performance.now();
    const timerPromise = new Promise(resolve => {
      setTimeout(() => {
        resolve({
          lagMs: Math.max(0, performance.now() - startedAt - delayMs),
          finishedBeforeTimer: finished,
        });
      }, delayMs);
    });

    const requestPromise = request('registration', { method: 'POST', data: asyncPayload }).then(res => {
      finished = true;
      return res;
    });

    const [res, timer] = await Promise.all([requestPromise, timerPromise]);
    assert.equal(res.status, 202);
    assert.equal(res.data.status, 'pending');
    assert.equal(res.data.email, asyncInvite.email);
    assert.equal(res.data.role, 'author');
    assert.ok(
      timer.lagMs <= 30,
      `expected event loop timer lag <= 30ms during POST /api/registration, got ${timer.lagMs.toFixed(2)}ms`,
    );
    assert.equal(
      timer.finishedBeforeTimer,
      false,
      'expected concurrent timer to fire while scrypt password derivation is in flight',
    );

    const row = db().prepare('SELECT * FROM credential_requests WHERE id=?').get(res.data.id);
    assert.match(row.password_hash, /^[0-9a-f]{128}$/);

    // Approve and verify functional parity with login using the derived password hash.
    const challenge = await request(`credentials/requests/${res.data.id}/challenge`, { user: 'owner' });
    assert.equal(challenge.status, 200);
    const ownerSig = sign(
      null,
      Buffer.from(challenge.data.statement),
      readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem')),
    ).toString('base64');
    const approved = await request(`credentials/requests/${res.data.id}/approve`, {
      method: 'POST',
      user: 'owner',
      data: { signature: ownerSig },
    });
    assert.equal(approved.status, 200);

    const loggedIn = await request('login', {
      method: 'POST',
      data: { email: asyncInvite.email, password },
    });
    assert.equal(loggedIn.status, 200);
    assert.equal(loggedIn.data.email, asyncInvite.email);
  });

  await t.test('concurrent POST /api/registration with the same invitation fails closed for the second request', async () => {
    const raceInvite = await invite('race-reg@example.test', 'reviewer');
    const racePair = generateKeyPairSync('ed25519');
    const racePayload = await submission(raceInvite, racePair, 'Pessoa Concorrente');

    const [first, second] = await Promise.all([
      request('registration', { method: 'POST', data: racePayload }),
      request('registration', { method: 'POST', data: racePayload }),
    ]);

    const statuses = [first.status, second.status].sort((a, b) => a - b);
    assert.deepEqual(statuses, [202, 400]);

    const failed = first.status === 400 ? first : second;
    assert.match(failed.data.error, /Convite inválido ou indisponível/i);

    const persisted = db()
      .prepare('SELECT COUNT(*) AS n FROM credential_requests WHERE invitation_id=?')
      .get(raceInvite.id);
    assert.equal(persisted.n, 1);

    const inviteRow = db()
      .prepare('SELECT status, consumed_at FROM credential_invitations WHERE id=?')
      .get(raceInvite.id);
    assert.equal(inviteRow.status, 'consumed');
    assert.ok(inviteRow.consumed_at);
  });
});

test('purgeExpiredIntraIdentityRecords removes expired invitations, rejected requests and recovery grants while preserving account_lifecycle', async () => {
  const { INTRA_IDENTITY_RETENTION_POLICIES, purgeExpiredIntraIdentityRecords } = await import('../lib/lgpd-retention.mjs');
  const connection = db();
  const now = Date.now();

  assert.ok(Array.isArray(INTRA_IDENTITY_RETENTION_POLICIES), 'INTRA_IDENTITY_RETENTION_POLICIES must be exported');
  const policyTables = new Set(INTRA_IDENTITY_RETENTION_POLICIES.map(p => p.table));
  for (const table of [
    'credential_invitations',
    'credential_requests',
    'account_actions',
    'account_recovery_grants',
    'account_recovery_requests',
    'audit_export_jobs',
  ]) {
    assert.equal(policyTables.has(table), true, `Missing retention policy for ${table}`);
  }

  // Seed an expired invitation (still status='pending' with past expires_at) + a valid future invitation
  const expInvId = 'inv-expired-purge-test';
  const activeInvId = 'inv-active-purge-test';
  const rejInvId = 'inv-rejected-purge-test';
  const pendInvId = 'inv-pending-req-purge-test';
  const pastMs = now - 60_000;
  const futureMs = now + 3_600_000;
  const oldIso = new Date(now - 45 * 24 * 60 * 60 * 1000).toISOString();
  const nowIso = new Date(now).toISOString();

  connection.prepare(
    `INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,status)
     VALUES(?,?,?,?,?,?,?,?,?)`,
  ).run(expInvId, 'hash-exp-inv-purge', 'exp-inv@example.test', 'author', 'ch-exp', 'owner', oldIso, pastMs, 'expired');

  connection.prepare(
    `INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,status)
     VALUES(?,?,?,?,?,?,?,?,?)`,
  ).run(activeInvId, 'hash-act-inv-purge', 'act-inv@example.test', 'author', 'ch-act', 'owner', nowIso, futureMs, 'pending');

  connection.prepare(
    `INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,consumed_at,status)
     VALUES(?,?,?,?,?,?,?,?,?,?)`,
  ).run(rejInvId, 'hash-rej-inv-purge', 'rej-inv@example.test', 'reviewer', 'ch-rej', 'owner', oldIso, pastMs, oldIso, 'consumed');

  connection.prepare(
    `INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,consumed_at,status)
     VALUES(?,?,?,?,?,?,?,?,?,?)`,
  ).run(pendInvId, 'hash-pend-inv-purge', 'pend-inv@example.test', 'reviewer', 'ch-pend', 'owner', oldIso, pastMs, oldIso, 'consumed');

  // Seed rejected credential request (linked to expired invitation) and pending credential request (must be preserved)
  const rejReqId = 'req-rejected-purge-test';
  const pendReqId = 'req-pending-purge-test';
  connection.prepare(
    `INSERT INTO credential_requests(id,invitation_id,email,name,role,public_key,salt,password_hash,possession_statement,possession_signature,created_at,status,reviewed_by,reviewed_at)
     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  ).run(rejReqId, rejInvId, 'rej-inv@example.test', 'Rejected User', 'reviewer', publicKey, '', '', '{}', 'sig', oldIso, 'rejected', 'owner', oldIso);

  connection.prepare(
    `INSERT INTO credential_requests(id,invitation_id,email,name,role,public_key,salt,password_hash,possession_statement,possession_signature,created_at,status)
     VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
  ).run(pendReqId, pendInvId, 'pend-inv@example.test', 'Pending User', 'reviewer', publicKey, 's', 'h', '{}', 'sig', nowIso, 'pending');

  // Seed expired + active account_actions, account_recovery_grants, account_recovery_requests, and an account_lifecycle row
  connection.prepare(
    'INSERT INTO account_actions(id,target_id,revision,action,statement,payload,expires,consumed) VALUES(?,?,?,?,?,?,?,?)',
  ).run('act-exp-purge', 'author', 1, 'revoke', '{}', '{}', pastMs, 1);
  connection.prepare(
    'INSERT INTO account_actions(id,target_id,revision,action,statement,payload,expires,consumed) VALUES(?,?,?,?,?,?,?,?)',
  ).run('act-active-purge', 'author', 1, 'revoke', '{}', '{}', futureMs, 0);

  connection.prepare(
    'INSERT INTO account_recovery_grants(id,target_id,revision,token_hash,challenge,expires,consumed) VALUES(?,?,?,?,?,?,?)',
  ).run('grant-exp-purge', 'author', 1, 'hash-grant-exp-purge', 'ch-g-exp', pastMs, 1);
  connection.prepare(
    'INSERT INTO account_recovery_grants(id,target_id,revision,token_hash,challenge,expires,consumed) VALUES(?,?,?,?,?,?,?)',
  ).run('grant-active-purge', 'author', 1, 'hash-grant-act-purge', 'ch-g-act', futureMs, 0);

  connection.prepare(
    'INSERT INTO account_recovery_requests(id,grant_id,target_id,revision,public_key,salt,password_hash,proof,status) VALUES(?,?,?,?,?,?,?,?,?)',
  ).run('rec-req-approved-purge', 'grant-exp-purge', 'author', 1, publicKey, '', '', 'proof', 'approved');
  connection.prepare(
    'INSERT INTO account_recovery_requests(id,grant_id,target_id,revision,public_key,salt,password_hash,proof,status) VALUES(?,?,?,?,?,?,?,?,?)',
  ).run('rec-req-pending-purge', 'grant-active-purge', 'author', 1, publicKey, 's', 'h', 'proof', 'pending');

  connection.prepare(
    'INSERT INTO account_lifecycle(account_id,revision,payload,statement,signature) VALUES(?,?,?,?,?)',
  ).run('author', 99, '{"action":"revoke"}', '{}', 'sig-lifecycle');

  const enrolledBefore = connection.prepare('SELECT COUNT(*) AS n FROM enrolled_accounts').get().n;
  const lifecycleBefore = connection.prepare('SELECT COUNT(*) AS n FROM account_lifecycle').get().n;

  const receipt = purgeExpiredIntraIdentityRecords(connection, now);
  assert.equal(receipt.scope, 'intra-identity');
  assert.equal(receipt.policyStatus, 'enforced');
  assert.match(receipt.digest, /^[0-9a-f]{64}$/);
  assert.ok(receipt.totalDeleted >= 5, `Expected at least 5 purged records, got ${receipt.totalDeleted}`);

  // Expired/rejected/consumed records are purged
  assert.equal(connection.prepare('SELECT 1 FROM credential_invitations WHERE id=?').get(expInvId), undefined);
  assert.equal(connection.prepare('SELECT 1 FROM credential_invitations WHERE id=?').get(rejInvId), undefined);
  assert.equal(connection.prepare('SELECT 1 FROM credential_requests WHERE id=?').get(rejReqId), undefined);
  assert.equal(connection.prepare('SELECT 1 FROM account_actions WHERE id=?').get('act-exp-purge'), undefined);
  assert.equal(connection.prepare('SELECT 1 FROM account_recovery_grants WHERE id=?').get('grant-exp-purge'), undefined);
  assert.equal(connection.prepare('SELECT 1 FROM account_recovery_requests WHERE id=?').get('rec-req-approved-purge'), undefined);

  // Active/pending records + enrolled_accounts + append-only account_lifecycle are preserved
  assert.ok(connection.prepare('SELECT 1 FROM credential_invitations WHERE id=?').get(activeInvId));
  assert.ok(connection.prepare('SELECT 1 FROM credential_invitations WHERE id=?').get(pendInvId));
  assert.ok(connection.prepare('SELECT 1 FROM credential_requests WHERE id=?').get(pendReqId));
  assert.ok(connection.prepare('SELECT 1 FROM account_actions WHERE id=?').get('act-active-purge'));
  assert.ok(connection.prepare('SELECT 1 FROM account_recovery_grants WHERE id=?').get('grant-active-purge'));
  assert.ok(connection.prepare('SELECT 1 FROM account_recovery_requests WHERE id=?').get('rec-req-pending-purge'));
  assert.equal(connection.prepare('SELECT COUNT(*) AS n FROM enrolled_accounts').get().n, enrolledBefore);
  assert.equal(connection.prepare('SELECT COUNT(*) AS n FROM account_lifecycle').get().n, lifecycleBefore);
});

test('createRetentionPolicy rejects unknown keys and placeholders fail-closed', async () => {
  const {
    ALLOWED_RETENTION_POLICY_KEYS,
    ALLOWED_PURGE_RECEIPT_KEYS,
    ALLOWED_PURGE_TABLE_KEYS,
    assertClosedKeys,
    createRetentionPolicy,
  } = await import('../lib/lgpd-retention.mjs');

  assert.ok(Object.isFrozen(ALLOWED_RETENTION_POLICY_KEYS));
  assert.ok(Object.isFrozen(ALLOWED_PURGE_RECEIPT_KEYS));
  assert.ok(Object.isFrozen(ALLOWED_PURGE_TABLE_KEYS));
  assert.throws(
    () => assertClosedKeys({ id: 'ok', extra: 'nope' }, ALLOWED_RETENTION_POLICY_KEYS, 'teste'),
    /chave desconhecida/i,
  );

  // Chave desconhecida / placeholder em createRetentionPolicy()
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-test-ttl',
        scope: 'intra-identity',
        table: 'credential_invitations',
        retentionDays: 7,
        unknownKey: 'forged',
      }),
    /chave desconhecida/i,
  );
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-test-ttl',
        scope: 'intra-identity',
        table: 'credential_invitations',
        retentionDays: 7,
        placeholder: 'tbd',
      }),
    /chave desconhecida/i,
  );

  // Valores placeholder em campos textuais
  for (const field of ['id', 'scope', 'policyVersion', 'legalBasis']) {
    assert.throws(
      () =>
        createRetentionPolicy({
          id: 'intra-test-ttl',
          scope: 'intra-identity',
          table: 'credential_invitations',
          retentionDays: 7,
          [field]: 'TBD',
        }),
      /placeholder/i,
    );
  }

  // NaN / Infinity em ttlMs ou retentionDays mesmo quando o outro campo é válido
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-test-ttl',
        scope: 'intra-identity',
        table: 'credential_invitations',
        ttlMs: NaN,
        retentionDays: 7,
      }),
    /FAIL_CLOSED/,
  );
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-test-ttl',
        scope: 'intra-identity',
        table: 'credential_invitations',
        ttlMs: 60_000,
        retentionDays: Infinity,
      }),
    /FAIL_CLOSED/,
  );

  // Normalização NFC em campos textuais válidos
  const policy = createRetentionPolicy({
    id: 'pol-cafe\u0301',
    scope: 'escopo-ac\u0327a\u0303o',
    table: 'credential_invitations',
    retentionDays: 7,
  });
  assert.equal(policy.id, 'pol-caf\u00e9');
  assert.equal(policy.scope, 'escopo-a\u00e7\u00e3o');

  // Rejeição fail-closed de column e piiFields inválidos
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-invalid-col',
        scope: 'intra-identity',
        table: 'auth_login_history',
        column: 'logged_in_at; DROP TABLE users',
        retentionDays: 90,
      }),
    /FAIL_CLOSED/,
  );
  assert.throws(
    () =>
      createRetentionPolicy({
        id: 'intra-invalid-pii',
        scope: 'intra-identity',
        table: 'auth_login_history',
        column: 'logged_in_at',
        piiFields: [],
        retentionDays: 90,
      }),
    /FAIL_CLOSED/,
  );
});

test('contrato de cobertura PII: toda tabela em store.mjs com email, ip ou user_agent consta em INTRA_IDENTITY_RETENTION_POLICIES ou allowlist de cadastro ativo', async () => {
  const {
    INTRA_IDENTITY_RETENTION_POLICIES,
    DEFAULT_INTRA_AUTH_LOGIN_HISTORY_RETENTION_DAYS,
    DEFAULT_INTRA_SECURITY_ALERTS_RETENTION_DAYS,
  } = await import('../lib/lgpd-retention.mjs');

  const connection = db();
  const piiColumns = new Set(['email', 'ip', 'user_agent']);
  // Allowlist documentada de tabelas de cadastro ativo (sem expiração automática por TTL)
  const activeAccountAllowlist = new Set(['enrolled_accounts', 'users']);
  const policyByTable = new Map(INTRA_IDENTITY_RETENTION_POLICIES.map(policy => [policy.table, policy]));

  const tables = connection
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
    .all()
    .map(row => row.name);

  for (const tableName of tables) {
    const columns = connection
      .prepare(`PRAGMA table_info(${tableName})`)
      .all()
      .map(col => col.name);
    const matchedPii = columns.filter(col => piiColumns.has(col));
    if (matchedPii.length > 0) {
      assert.ok(
        policyByTable.has(tableName) || activeAccountAllowlist.has(tableName),
        `Tabela "${tableName}" contém colunas PII (${matchedPii.join(', ')}) sem política em INTRA_IDENTITY_RETENTION_POLICIES nem allowlist de cadastro ativo.`,
      );
    }
  }

  const loginHistoryPolicy = policyByTable.get('auth_login_history');
  assert.ok(loginHistoryPolicy, 'auth_login_history deve constar em INTRA_IDENTITY_RETENTION_POLICIES');
  assert.equal(loginHistoryPolicy.column, 'logged_in_at');
  assert.equal(loginHistoryPolicy.retentionDays, DEFAULT_INTRA_AUTH_LOGIN_HISTORY_RETENTION_DAYS);
  assert.equal(loginHistoryPolicy.retentionDays, 90);
  assert.equal(loginHistoryPolicy.policyStatus, 'enforced');
  assert.deepEqual(loginHistoryPolicy.piiFields, ['ip', 'user_agent', 'origin']);
  assert.match(loginHistoryPolicy.legalBasis, /LGPD/);

  const securityAlertsPolicy = policyByTable.get('security_alerts');
  assert.ok(securityAlertsPolicy, 'security_alerts deve constar em INTRA_IDENTITY_RETENTION_POLICIES');
  assert.equal(securityAlertsPolicy.column, 'detected_at');
  assert.equal(securityAlertsPolicy.retentionDays, DEFAULT_INTRA_SECURITY_ALERTS_RETENTION_DAYS);
  assert.equal(securityAlertsPolicy.retentionDays, 90);
  assert.equal(securityAlertsPolicy.policyStatus, 'enforced');
  assert.deepEqual(securityAlertsPolicy.piiFields, ['email', 'ip', 'user_agent', 'origin', 'metadata_json']);
  assert.match(securityAlertsPolicy.legalBasis, /LGPD/);
});

test('purgeExpiredIntraIdentityRecords expurga auth_login_history e security_alerts expirados preservando registros recentes', async () => {
  const {
    DAY_MS,
    buildPurgeReceipt,
    purgeExpiredIntraIdentityRecords,
  } = await import('../lib/lgpd-retention.mjs');

  const connection = db();
  connection.exec('DELETE FROM auth_login_history; DELETE FROM security_alerts;');

  const now = Date.UTC(2026, 11, 24, 12, 0, 0);
  const expiredIso = new Date(now - 91 * DAY_MS).toISOString();
  const boundaryIso = new Date(now - 90 * DAY_MS).toISOString();
  const recentIso = new Date(now - 10 * DAY_MS).toISOString();

  // Semeia registros expirados (> 90d), no limite exato (= 90d) e recentes (< 90d)
  const insertLogin = connection.prepare(
    'INSERT INTO auth_login_history(user_id, ip, user_agent, origin, logged_in_at) VALUES(?, ?, ?, ?, ?)',
  );
  insertLogin.run('author', '198.51.100.1', 'OldBrowser/1.0', 'https://intra.arkhe.local', expiredIso);
  insertLogin.run('author', '198.51.100.2', 'BoundaryBrowser/1.0', 'https://intra.arkhe.local', boundaryIso);
  insertLogin.run('author', '198.51.100.3', 'RecentBrowser/2.0', 'https://intra.arkhe.local', recentIso);

  const insertAlert = connection.prepare(
    'INSERT INTO security_alerts(id, kind, severity, user_id, email, message, detected_at, ip, user_agent, origin, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
  );
  insertAlert.run(
    'alert-expired-91d',
    'consecutive_auth_failures',
    'medium',
    'author',
    'author@arkhe.local',
    'Falhas antigas',
    expiredIso,
    '203.0.113.10',
    'OldBot/1.0',
    'https://intra.arkhe.local',
    '{"attemptCount":3}',
  );
  insertAlert.run(
    'alert-boundary-90d',
    'anomalous_origin',
    'high',
    'author',
    'author@arkhe.local',
    'Alerta no limite exato',
    boundaryIso,
    '203.0.113.11',
    'BoundaryBot/1.0',
    'https://origem-desconhecida.example',
    '{"attemptCount":1}',
  );
  insertAlert.run(
    'alert-recent-10d',
    'new_ip_or_user_agent',
    'medium',
    'author',
    'author@arkhe.local',
    'Alerta recente',
    recentIso,
    '203.0.113.12',
    'RecentBrowser/2.0',
    'https://intra.arkhe.local',
    '{"newIp":true}',
  );

  const receipt = purgeExpiredIntraIdentityRecords(connection, now);
  assert.equal(receipt.deletedByTable.auth_login_history, 1);
  assert.equal(receipt.deletedByTable.security_alerts, 1);
  assert.equal(receipt.tables.find(t => t.table === 'auth_login_history')?.deleted, 1);
  assert.equal(receipt.tables.find(t => t.table === 'security_alerts')?.deleted, 1);

  // Recibo determinístico UTF-8 -> NFC -> JCS corresponde exatamente a buildPurgeReceipt()
  const recomputed = buildPurgeReceipt({
    scope: receipt.scope,
    policyStatus: receipt.policyStatus,
    policyVersion: receipt.policyVersion,
    nowMs: receipt.executedAtMs,
    cutoffMs: receipt.cutoffMs,
    cutoffDay: receipt.cutoffDay,
    tables: receipt.tables,
  });
  assert.equal(receipt.digest, recomputed.digest);

  // Registros expirados removidos; limite exato e recentes preservados
  const remainingLogins = connection.prepare('SELECT ip FROM auth_login_history ORDER BY id ASC').all().map(r => r.ip);
  assert.deepEqual(remainingLogins, ['198.51.100.2', '198.51.100.3']);
  const remainingAlerts = connection.prepare('SELECT id FROM security_alerts ORDER BY id ASC').all().map(r => r.id);
  assert.deepEqual(remainingAlerts, ['alert-boundary-90d', 'alert-recent-10d']);

  // Override válido de retentionDays por tabela expurga o registro de 90d preservando o de 10d
  const overrideReceipt = purgeExpiredIntraIdentityRecords(connection, now, {
    retentionDays: { auth_login_history: 30, security_alerts: 30 },
  });
  assert.equal(overrideReceipt.deletedByTable.auth_login_history, 1);
  assert.equal(overrideReceipt.deletedByTable.security_alerts, 1);
  assert.deepEqual(
    connection.prepare('SELECT ip FROM auth_login_history').all().map(r => r.ip),
    ['198.51.100.3'],
  );
  assert.deepEqual(
    connection.prepare('SELECT id FROM security_alerts').all().map(r => r.id),
    ['alert-recent-10d'],
  );

  // Override escalar válido expurga registros de 10d quando retentionDays=5
  const scalarReceipt = purgeExpiredIntraIdentityRecords(connection, now, { retentionDays: 5 });
  assert.equal(scalarReceipt.deletedByTable.auth_login_history, 1);
  assert.equal(scalarReceipt.deletedByTable.security_alerts, 1);

  // Fail-closed: rejeita NaN, Infinity, <= 0 em nowMs e retentionDays e chaves desconhecidas
  for (const badNow of [NaN, Infinity, -Infinity, -1]) {
    assert.throws(() => purgeExpiredIntraIdentityRecords(connection, badNow), RangeError);
  }
  for (const badDays of [NaN, Infinity, -Infinity, 0, -30, '90']) {
    assert.throws(
      () => purgeExpiredIntraIdentityRecords(connection, now, { retentionDays: badDays }),
      /FAIL_CLOSED/,
    );
    assert.throws(
      () => purgeExpiredIntraIdentityRecords(connection, now, { retentionDays: { auth_login_history: badDays } }),
      /FAIL_CLOSED/,
    );
  }
  assert.throws(
    () => purgeExpiredIntraIdentityRecords(connection, now, { unknownOption: true }),
    /FAIL_CLOSED/,
  );
  assert.throws(
    () => purgeExpiredIntraIdentityRecords(connection, now, { retentionDays: { unknown_table: 30 } }),
    /FAIL_CLOSED/,
  );
  assert.throws(
    () => purgeExpiredIntraIdentityRecords(connection, now, null),
    /FAIL_CLOSED/,
  );
});

test('contrato de retenção LGPD de billing operacional: políticas fechadas e preservação fiscal em lgpd-retention.mjs', async () => {
  const {
    ALLOWED_BILLING_PURGE_OPTIONS_KEYS,
    DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
    INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES,
    purgeExpiredBillingOperationalRecords,
  } = await import('../lib/lgpd-retention.mjs');

  assert.equal(DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS, 90);
  assert.ok(Object.isFrozen(ALLOWED_BILLING_PURGE_OPTIONS_KEYS));
  assert.deepEqual([...ALLOWED_BILLING_PURGE_OPTIONS_KEYS], ['nowMs', 'retentionDays']);
  assert.ok(Object.isFrozen(INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES));
  assert.equal(INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES.length, 3);

  const policyByTable = new Map(
    INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES.map(policy => [policy.table, policy]),
  );

  // 3 tabelas operacionais obrigatórias declaradas sob disciplina F0.1
  const deliveriesPolicy = policyByTable.get('billing_quota_alert_deliveries');
  assert.ok(deliveriesPolicy);
  assert.equal(deliveriesPolicy.scope, 'intra-billing-operational');
  assert.equal(deliveriesPolicy.column, 'triggered_at');
  assert.equal(deliveriesPolicy.policyStatus, 'enforced');
  assert.equal(deliveriesPolicy.strategy, 'delete');
  assert.equal(deliveriesPolicy.retentionDays, 90);
  assert.deepEqual(deliveriesPolicy.piiFields, ['destination']);
  assert.match(deliveriesPolicy.legalBasis, /LGPD/);

  const eventsPolicy = policyByTable.get('billing_events');
  assert.ok(eventsPolicy);
  assert.equal(eventsPolicy.scope, 'intra-billing-operational');
  assert.equal(eventsPolicy.column, 'processed_at');
  assert.equal(eventsPolicy.policyStatus, 'enforced');
  assert.equal(eventsPolicy.strategy, 'delete');
  assert.equal(eventsPolicy.retentionDays, 90);
  assert.match(eventsPolicy.legalBasis, /LGPD/);

  const operationsPolicy = policyByTable.get('billing_operations');
  assert.ok(operationsPolicy);
  assert.equal(operationsPolicy.scope, 'intra-billing-operational');
  assert.equal(operationsPolicy.column, 'created_at');
  assert.equal(operationsPolicy.policyStatus, 'enforced');
  assert.equal(operationsPolicy.strategy, 'delete');
  assert.equal(operationsPolicy.retentionDays, 90);
  assert.deepEqual(operationsPolicy.piiFields, ['result']);
  assert.match(operationsPolicy.legalBasis, /LGPD/);

  // Preservação fiscal obrigatória: tabelas fiscais/contratuais ausentes do expurgo curto
  for (const fiscalTable of ['billing_invoices', 'tenant_billing', 'billing_usage_events']) {
    assert.equal(
      policyByTable.has(fiscalTable),
      false,
      `Tabela fiscal/contratual "${fiscalTable}" não deve constar em INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES`,
    );
  }

  // Executor canônico funciona com skipIfMissing quando tabelas de billing não existem e falha fechado em opções inválidas
  const connection = db();
  const emptyReceipt = purgeExpiredBillingOperationalRecords(connection, {
    nowMs: Date.UTC(2026, 11, 25, 12, 0, 0),
  });
  assert.equal(emptyReceipt.scope, 'intra-billing-operational');
  assert.equal(emptyReceipt.policyStatus, 'enforced');
  assert.match(emptyReceipt.digest, /^[0-9a-f]{64}$/);
  assert.throws(
    () => purgeExpiredBillingOperationalRecords(connection, { unknownKey: true }),
    /FAIL_CLOSED/,
  );
  assert.throws(
    () => purgeExpiredBillingOperationalRecords(connection, { retentionDays: { billing_invoices: 30 } }),
    /FAIL_CLOSED/,
  );
});
