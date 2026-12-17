import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-api-keys-test-'));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });
const { handle } = await import('../lib/http.mjs');
const { DEFAULT_GRACE_SECONDS, MAX_GRACE_SECONDS } = await import('../lib/api-keys.mjs');
const { db, auditIntegrity } = await import('../lib/store.mjs');
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const origin = 'http://127.0.0.1:3003';
let ownerCookie = '';

async function request(path, { method = 'GET', data, cookie = ownerCookie, source = origin } = {}) {
  const headers = { Origin: source, ...(cookie ? { Cookie: cookie } : {}) };
  if (method !== 'GET' && method !== 'DELETE') headers['Content-Type'] = 'application/json';
  const response = await handle(
    new Request(origin + '/api/' + path, {
      method,
      headers,
      ...(method !== 'GET' && method !== 'DELETE' ? { body: JSON.stringify(data ?? {}) } : {}),
    }),
    path.split('/'),
  );
  return { response, status: response.status, data: await response.json() };
}

test('API keys lifecycle: create, one-time reveal, prefix-only list, rotate, revoke', async () => {
  const loginRes = await request('login', {
    method: 'POST',
    cookie: '',
    data: credentials.find(row => row.email.startsWith('owner@')),
  });
  assert.equal(loginRes.status, 200);
  ownerCookie = loginRes.response.headers.get('set-cookie').split(';')[0];

  // Unauthenticated access rejected
  assert.equal((await request('credentials/api-keys', { cookie: '' })).status, 401);

  // Create key
  const created = await request('credentials/api-keys', {
    method: 'POST',
    data: {
      name: 'Verifiable API Produção',
      seat: 'prod-core-01',
      environment: 'live',
      scopes: ['verify:read', 'billing:read'],
      expiresInDays: 90,
    },
  });
  assert.equal(created.status, 201);
  assert.match(created.data.secret, /^ark_live_[a-f0-9]{48}$/);
  assert.equal(created.data.key.keyPrefix, created.data.secret.slice(0, 13));
  assert.equal(created.data.key.status, 'active');

  // Plaintext secret is never stored in SQLite
  const rawDb = JSON.stringify(db().prepare('SELECT * FROM api_keys').all());
  assert.equal(rawDb.includes(created.data.secret), false);

  // List returns metadata + prefix only, never secret or secret_hash
  const listed = await request('credentials/api-keys');
  assert.equal(listed.status, 200);
  assert.equal(listed.data.keys.length, 1);
  const listedJson = JSON.stringify(listed.data);
  assert.equal(listedJson.includes(created.data.secret), false);
  assert.equal(listedJson.includes('secret_hash'), false);
  assert.equal(listedJson.includes('secretHash'), false);

  // Rotate key
  const rotated = await request(`credentials/api-keys/${created.data.key.id}/rotate`, {
    method: 'POST',
    data: { graceSeconds: 900 },
  });
  assert.equal(rotated.status, 200);
  assert.match(rotated.data.secret, /^ark_live_[a-f0-9]{48}$/);
  assert.notEqual(rotated.data.secret, created.data.secret);
  assert.equal(rotated.data.rotatedKeyId, created.data.key.id);

  const afterRotate = await request('credentials/api-keys');
  const oldRow = afterRotate.data.keys.find(k => k.id === created.data.key.id);
  const newRow = afterRotate.data.keys.find(k => k.id === rotated.data.key.id);
  assert.equal(oldRow.status, 'rotating');
  assert.ok(oldRow.graceExpiresAt);
  assert.equal(newRow.status, 'active');

  // Revoke old key
  const revoked = await request(`credentials/api-keys/${created.data.key.id}`, {
    method: 'DELETE',
  });
  assert.equal(revoked.status, 200);
  assert.equal(revoked.data.revoked, true);

  const afterRevoke = await request('credentials/api-keys');
  assert.equal(afterRevoke.data.keys.find(k => k.id === created.data.key.id).status, 'revoked');

  // Cannot rotate revoked key
  const rotateRevoked = await request(`credentials/api-keys/${created.data.key.id}/rotate`, {
    method: 'POST',
    data: { graceSeconds: 900 },
  });
  assert.equal(rotateRevoked.status, 409);

  // Create key with billing:manage scope
  const billingManageKey = await request('credentials/api-keys', {
    method: 'POST',
    data: {
      name: 'Faturamento Gerenciado',
      seat: 'prod-core-01',
      environment: 'live',
      scopes: ['billing:manage'],
    },
  });
  assert.equal(billingManageKey.status, 201);
  assert.deepEqual(billingManageKey.data.key.scopes, ['billing:manage']);

  assert.equal(auditIntegrity(), true);
});

test('API keys rotate accepts multi-day grace windows up to 7 days and rejects above 604800', async () => {
  assert.equal(DEFAULT_GRACE_SECONDS, 900);
  assert.equal(MAX_GRACE_SECONDS, 604800);

  if (!ownerCookie) {
    const loginRes = await request('login', {
      method: 'POST',
      cookie: '',
      data: credentials.find(row => row.email.startsWith('owner@')),
    });
    assert.equal(loginRes.status, 200);
    ownerCookie = loginRes.response.headers.get('set-cookie').split(';')[0];
  }

  for (const graceSeconds of [0, 259200, 604800]) {
    const created = await request('credentials/api-keys', {
      method: 'POST',
      data: {
        name: `Chave carência ${graceSeconds}s`,
        seat: 'prod-core-01',
        environment: 'live',
        scopes: ['verify:read'],
      },
    });
    assert.equal(created.status, 201);

    const beforeMs = Date.now();
    const rotated = await request(`credentials/api-keys/${created.data.key.id}/rotate`, {
      method: 'POST',
      data: { graceSeconds },
    });
    const afterMs = Date.now();
    assert.equal(rotated.status, 200);
    assert.equal(rotated.data.rotatedKeyId, created.data.key.id);
    const graceMs = Date.parse(rotated.data.graceExpiresAt);
    assert.ok(graceMs >= beforeMs + graceSeconds * 1000 - 1000);
    assert.ok(graceMs <= afterMs + graceSeconds * 1000 + 1000);
  }

  const aboveCapKey = await request('credentials/api-keys', {
    method: 'POST',
    data: {
      name: 'Chave acima do limite',
      seat: 'prod-core-01',
      environment: 'live',
      scopes: ['verify:read'],
    },
  });
  assert.equal(aboveCapKey.status, 201);

  const rejected = await request(`credentials/api-keys/${aboveCapKey.data.key.id}/rotate`, {
    method: 'POST',
    data: { graceSeconds: 604801 },
  });
  assert.equal(rejected.status, 400);
  assert.equal(auditIntegrity(), true);
});
