import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, generateKeyPairSync, randomBytes, scryptSync, sign } from 'node:crypto';
import { performance } from 'node:perf_hooks';

const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-account-state-perf-'));
process.env.ARKHE_INTRA_DATA_DIR = dataDir;
execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
  env: process.env,
  stdio: 'pipe',
});

const { db, transaction } = await import('../lib/store.mjs');
const { accounts, login, session } = await import('../lib/auth.mjs');
const { stateHash } = await import('../lib/account-state.mjs');
const { verifySignature, verifySignatureCount } = await import('../lib/crypto.mjs');

const sha256 = value => createHash('sha256').update(value).digest('hex');
const ownerKey = readFileSync(join(dataDir, 'owner.private.pem'));
const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json'), 'utf8'));
const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');

function enrollAccount({ id, email, name, role = 'author', password = 'SyntheticPassword2026!' }) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const salt = randomBytes(16).toString('hex');
  const passwordHash = scryptSync(password, salt, 64).toString('hex');
  const createdAt = new Date().toISOString();
  const invId = `inv-${id}`;
  const conn = db();
  conn.prepare(
    'INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,consumed_at) VALUES(?,?,?,?,?,?,?,?,?)',
  ).run(invId, sha256(`token-${id}`), email, role, `challenge-${id}`, 'owner', createdAt, Date.now() + 1e9, createdAt);
  const approvalStatement = JSON.stringify({
    domain: 'arkhe-intra/credential-approval/v1',
    requestId: id,
    name,
    email,
    role,
    publicKey: pem,
    accessCommitment: sha256(`${salt}:${passwordHash}`),
    requestedAt: createdAt,
    actorId: 'owner',
  });
  const approvalSignature = sign(null, Buffer.from(approvalStatement), ownerKey).toString('base64');
  conn.prepare(
    "INSERT INTO credential_requests(id,invitation_id,email,name,role,public_key,salt,password_hash,possession_statement,possession_signature,created_at,status,reviewed_by,reviewed_at,approval_statement,approval_signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,'approved','owner',?,?,?)",
  ).run(id, invId, email, name, role, pem, '', '', '{}', 'AA==', createdAt, createdAt, approvalStatement, approvalSignature);
  conn.prepare('INSERT INTO enrolled_accounts(id,email,public_key,value) VALUES(?,?,?,?)').run(
    id,
    email,
    pem,
    JSON.stringify({ id, name, email, role, publicKey: pem, salt, passwordHash }),
  );
  return { id, email, name, role, password, publicKey: pem, privateKey, salt, passwordHash };
}

function appendLifecycle({ targetId, revision, action, payloadObj, signingKey = ownerKey }) {
  const payload = JSON.stringify(payloadObj);
  const statement = JSON.stringify({
    domain: 'arkhe-intra/account-action/v1',
    targetId,
    revision,
    action,
    requestId: null,
    stateCommitment: stateHash(payload),
    actorId: 'owner',
    nonce: `nonce-${targetId}-${revision}-${randomBytes(4).toString('hex')}`,
    expires: Date.now() + 600000,
  });
  const signature = sign(null, Buffer.from(statement), signingKey).toString('base64');
  db().prepare(
    'INSERT INTO account_lifecycle(account_id,revision,payload,statement,signature) VALUES(?,?,?,?,?)',
  ).run(targetId, revision + 1, payload, statement, signature);
}

test('verifySignature caches valid Ed25519 keys and rejects malformed or non-Ed25519 keys', () => {
  const pair = generateKeyPairSync('ed25519');
  const pem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const payload = 'cache-test-payload';
  const sig = sign(null, Buffer.from(payload), pair.privateKey).toString('base64');
  assert.equal(verifySignature(payload, sig, pem), true);
  assert.equal(verifySignature(payload, sig, pem), true);
  assert.equal(verifySignature(payload, sig, 'not-a-pem-key'), false);
  assert.equal(verifySignature(payload, 'invalid-sig', pem), false);
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaPem = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  assert.equal(verifySignature(payload, sig, rsaPem), false);
});

test('benchmark: 500 steady-state session() calls with 50 enrolled accounts and 200 lifecycle rows run zero Ed25519 verifications', async () => {
  const enrolled = [];
  for (let i = 0; i < 50; i++) {
    enrolled.push(
      enrollAccount({
        id: `enrolled-${String(i).padStart(3, '0')}`,
        email: `user${i}@example.test`,
        name: `User ${i}`,
        role: i % 2 === 0 ? 'author' : 'reviewer',
      }),
    );
  }

  // 200 lifecycle rows: 4 transitions (revoke, recover, revoke, recover) across 50 enrolled accounts
  for (let cycle = 0; cycle < 4; cycle++) {
    for (let i = 0; i < 50; i++) {
      const target = enrolled[i];
      const isRevoke = cycle % 2 === 0;
      const payloadObj = isRevoke
        ? { action: 'revoke' }
        : {
            action: 'recover',
            publicKey: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString(),
            salt: randomBytes(16).toString('hex'),
            passwordHash: randomBytes(64).toString('hex'),
          };
      appendLifecycle({
        targetId: target.id,
        revision: cycle,
        action: isRevoke ? 'revoke' : 'approve-recovery',
        payloadObj,
      });
    }
  }

  const { token } = await login(ownerCred.email, ownerCred.password);

  // Warm cache
  const warmUser = session(token);
  assert.equal(warmUser?.id, 'owner');

  const verificationsBefore = verifySignatureCount();
  const samples = [];
  for (let i = 0; i < 500; i++) {
    const start = performance.now();
    const user = session(token);
    samples.push(performance.now() - start);
    assert.equal(user?.id, 'owner');
  }
  const verificationsAfter = verifySignatureCount();

  // Steady-state session() calls must perform zero Ed25519 verifications
  assert.equal(verificationsAfter - verificationsBefore, 0);

  samples.sort((a, b) => a - b);
  const medianMs = samples[Math.floor(samples.length * 0.5)];
  const p95Ms = samples[Math.floor(samples.length * 0.95)];
  const totalMs = samples.reduce((sum, value) => sum + value, 0);
  console.log(
    JSON.stringify({
      benchmark: 'session_500_calls_50_enrolled_200_lifecycle',
      medianMs: Number(medianMs.toFixed(4)),
      p95Ms: Number(p95Ms.toFixed(4)),
      totalMs: Number(totalMs.toFixed(2)),
      ed25519Verifications: verificationsAfter - verificationsBefore,
    }),
  );
  assert.ok(medianMs < 5, `expected steady-state median latency < 5ms, got ${medianMs}ms`);
});

test('incremental revocation and recovery verify only newly appended lifecycle rows and preserve keyHistory', async () => {
  const target = enrollAccount({
    id: 'inc-user-1',
    email: 'inc-user-1@example.test',
    name: 'Incremental User',
    role: 'author',
    password: 'InitialPassword2026!',
  });

  const loggedIn = await login(target.email, target.password);
  assert.equal(session(loggedIn.token)?.id, target.id);

  // Append 1 revocation row: only 1 Ed25519 verification should run
  const countBeforeRevoke = verifySignatureCount();
  appendLifecycle({
    targetId: target.id,
    revision: 0,
    action: 'revoke',
    payloadObj: { action: 'revoke' },
  });
  assert.equal(session(loggedIn.token), null);
  assert.equal(verifySignatureCount() - countBeforeRevoke, 1);

  // Subsequent lookup is a cache hit (0 verifications)
  const countAfterRevoke = verifySignatureCount();
  assert.equal(session(loggedIn.token), null);
  assert.equal(verifySignatureCount() - countAfterRevoke, 0);

  // Append 1 recovery row: only 1 Ed25519 verification should run
  const newKey = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const newPassword = 'RecoveredPassword2026!';
  const newSalt = randomBytes(16).toString('hex');
  const newPasswordHash = scryptSync(newPassword, newSalt, 64).toString('hex');
  const countBeforeRecover = verifySignatureCount();
  appendLifecycle({
    targetId: target.id,
    revision: 1,
    action: 'approve-recovery',
    payloadObj: { action: 'recover', publicKey: newKey, salt: newSalt, passwordHash: newPasswordHash },
  });
  const recoveredLogin = await login(target.email, newPassword);
  assert.equal(recoveredLogin.user.id, target.id);
  assert.equal(recoveredLogin.user.publicKey, newKey);
  assert.equal(verifySignatureCount() - countBeforeRecover, 1);

  const recoveredAccount = accounts().find(user => user.id === target.id);
  assert.equal(recoveredAccount.revision, 2);
  assert.equal(recoveredAccount.revoked, false);
  assert.deepEqual(recoveredAccount.keyHistory, [{ publicKey: target.publicKey, status: 'revoked' }]);
});

test('accounts() returns defensive clones so caller mutations cannot corrupt cached snapshots', () => {
  const list = accounts();
  const target = list.find(user => user.id === 'inc-user-1');
  assert.ok(target);
  target.role = 'owner';
  target.revoked = true;
  target.keyHistory.push({ publicKey: 'forged', status: 'retired' });
  target.keyHistory[0].status = 'active';

  const fresh = accounts().find(user => user.id === 'inc-user-1');
  assert.equal(fresh.role, 'author');
  assert.equal(fresh.revoked, false);
  assert.equal(fresh.keyHistory.length, 1);
  assert.equal(fresh.keyHistory[0].status, 'revoked');
});

test('rolled-back transactions never advance or corrupt the cached watermark', async () => {
  const { token } = await login(ownerCred.email, ownerCred.password);
  assert.equal(session(token)?.id, 'owner');
  const beforeCount = accounts().length;

  assert.throws(() => {
    transaction(() => {
      appendLifecycle({
        targetId: 'inc-user-1',
        revision: 2,
        action: 'revoke',
        payloadObj: { action: 'revoke' },
      });
      const inTx = accounts().find(user => user.id === 'inc-user-1');
      assert.equal(inTx.revoked, true);
      throw new Error('rollback-lifecycle');
    });
  }, /rollback-lifecycle/);

  // Committed state is still intact and cache hit requires 0 verifications
  const verificationsBefore = verifySignatureCount();
  const afterRollback = accounts().find(user => user.id === 'inc-user-1');
  assert.equal(afterRollback.revoked, false);
  assert.equal(afterRollback.revision, 2);
  assert.equal(accounts().length, beforeCount);
  assert.equal(verifySignatureCount() - verificationsBefore, 0);
});

test('direct SQLite tampering on enrolled_accounts bumps version, invalidates cache, throws, and recovers once restored', () => {
  const targetId = 'inc-user-1';
  const originalValue = db().prepare('SELECT value FROM enrolled_accounts WHERE id=?').get(targetId).value;
  const tampered = { ...JSON.parse(originalValue), role: 'owner' };

  const versionBefore = db().prepare('SELECT version FROM account_state_meta WHERE id=1').get().version;
  db().prepare('UPDATE enrolled_accounts SET value=? WHERE id=?').run(JSON.stringify(tampered), targetId);
  const versionAfter = db().prepare('SELECT version FROM account_state_meta WHERE id=1').get().version;
  assert.ok(versionAfter > versionBefore);

  assert.throws(() => accounts(), /Invalid credential approval evidence\./);

  db().prepare('UPDATE enrolled_accounts SET value=? WHERE id=?').run(originalValue, targetId);
  const restored = accounts().find(user => user.id === targetId);
  assert.equal(restored.role, 'author');

  // Direct tampering on credential_requests also bumps version, invalidates cache, and recovers when restored
  const origSig = db().prepare('SELECT approval_signature FROM credential_requests WHERE id=?').get(targetId).approval_signature;
  const reqVerBefore = db().prepare('SELECT version FROM account_state_meta WHERE id=1').get().version;
  db().prepare('UPDATE credential_requests SET approval_signature=? WHERE id=?').run('A'.repeat(86) + '==', targetId);
  assert.ok(db().prepare('SELECT version FROM account_state_meta WHERE id=1').get().version > reqVerBefore);
  assert.throws(() => accounts(), /Invalid credential approval evidence\./);
  db().prepare('UPDATE credential_requests SET approval_signature=? WHERE id=?').run(origSig, targetId);
  assert.equal(accounts().find(user => user.id === targetId).role, 'author');
});

test('tampered lifecycle append is rejected and shrunk lifecycle table resets cache cleanly', () => {
  // Append a tampered lifecycle row (signed with a wrong key)
  const rogue = generateKeyPairSync('ed25519');
  appendLifecycle({
    targetId: 'inc-user-1',
    revision: 2,
    action: 'revoke',
    payloadObj: { action: 'revoke' },
    signingKey: rogue.privateKey,
  });

  assert.throws(() => accounts(), /Invalid account lifecycle evidence/);

  // Remove the tampered row (shrinking account_lifecycle) and restore append-only trigger
  db().exec('DROP TRIGGER no_lifecycle_delete');
  const maxSeq = db().prepare('SELECT MAX(seq) AS seq FROM account_lifecycle').get().seq;
  db().prepare('DELETE FROM account_lifecycle WHERE seq = ?').run(maxSeq);
  db().exec("CREATE TRIGGER IF NOT EXISTS no_lifecycle_delete BEFORE DELETE ON account_lifecycle BEGIN SELECT RAISE(ABORT,'append only'); END;");

  const recovered = accounts().find(user => user.id === 'inc-user-1');
  assert.equal(recovered.revoked, false);
  assert.equal(recovered.revision, 2);

  // Subsequent lookup is cached again
  const verificationsBefore = verifySignatureCount();
  assert.equal(accounts().find(user => user.id === 'inc-user-1').revision, 2);
  assert.equal(verifySignatureCount() - verificationsBefore, 0);
});

test('in-process edits to accounts.json trigger full cache rebuild and duplicate emails preserve first-match order', async () => {
  const accountsFile = join(dataDir, 'accounts.json');
  const originalRaw = readFileSync(accountsFile, 'utf8');
  const bootstrap = JSON.parse(originalRaw);
  const author = bootstrap.find(u => u.id === 'author');
  const authorCred = credentials.find(c => c.email === 'author@arkhe.local');

  // Add a second bootstrap account with a distinct email AND a duplicate email entry after author
  const updated = [
    ...bootstrap,
    { ...author, id: 'second-author', email: 'second-author@arkhe.local' },
    { ...author, id: 'dup-author', email: author.email },
  ];
  writeFileSync(accountsFile, JSON.stringify(updated, null, 2));

  const secondLogin = await login('second-author@arkhe.local', authorCred.password);
  assert.equal(secondLogin.user.id, 'second-author');

  // Duplicate email must resolve to the first matching account ('author'), not 'dup-author'
  const firstMatchLogin = await login(author.email, authorCred.password);
  assert.equal(firstMatchLogin.user.id, 'author');

  // Restore original accounts.json
  writeFileSync(accountsFile, originalRaw);
  assert.equal(accounts().some(u => u.id === 'second-author'), false);
});

test('concurrent async login() calls keep the event loop responsive and atomically track failed attempts', async () => {
  db().exec('DELETE FROM login_attempts');

  // 1. Concorrência de logins válidos: o event loop precisa executar timers
  // enquanto o scrypt assíncrono roda no threadpool da libuv (falha se usar scryptSync).
  let timerRanBeforeLoginsSettled = false;
  let settled = false;
  const pendingLogins = Promise.all(
    Array.from({ length: 6 }, () => login(ownerCred.email, ownerCred.password)),
  ).then(results => {
    settled = true;
    return results;
  });
  const probeTimer = setTimeout(() => {
    if (!settled) timerRanBeforeLoginsSettled = true;
  }, 0);
  const results = await pendingLogins;
  clearTimeout(probeTimer);

  assert.equal(
    timerRanBeforeLoginsSettled,
    true,
    'login() deve executar scrypt de forma assíncrona sem bloquear o event loop',
  );
  const tokens = new Set(results.map(item => item.token));
  assert.equal(tokens.size, 6, 'cada login concorrente deve emitir um token de sessão distinto');
  for (const item of results) {
    assert.equal(item.user.id, 'owner');
    assert.equal(session(item.token)?.id, 'owner');
  }

  // 2. Concorrência de logins inválidos: o contador em login_attempts deve ser
  // incrementado atomicamente sem perda de atualizações (sem lost update).
  const targetEmail = 'concurrent-fail@example.test';
  const failures = await Promise.allSettled(
    Array.from({ length: 5 }, () => login(targetEmail, 'wrong-password-concurrent')),
  );
  assert.equal(failures.every(item => item.status === 'rejected' && item.reason?.status === 401), true);
  const subject = sha256('login:' + targetEmail);
  const row = db().prepare('SELECT count FROM login_attempts WHERE subject=?').get(subject);
  assert.equal(row?.count, 5, 'tentativas concorrentes inválidas não podem sofrer lost update');
});
