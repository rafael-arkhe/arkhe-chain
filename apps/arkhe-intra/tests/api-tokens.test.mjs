import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-api-tokens-test-'));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });

const { handle } = await import('../lib/http.mjs');
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const origin = 'http://127.0.0.1:3003';
const cookies = {};

async function request(path, { method = 'GET', data, user, source = origin } = {}) {
  const response = await handle(
    new Request(origin + '/api/' + path, {
      method,
      headers: {
        Origin: source,
        'Content-Type': 'application/json',
        ...(user ? { Cookie: cookies[user] } : {}),
      },
      ...(method !== 'GET' ? { body: JSON.stringify(data ?? {}) } : {}),
    }),
    path.split('/'),
  );
  return { response, status: response.status, data: await response.json() };
}

async function login(role) {
  const result = await request('login', {
    method: 'POST',
    data: credentials.find(row => row.email.startsWith(role + '@')),
  });
  assert.equal(result.status, 200);
  cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
}

test('API tokens proxy: config, validation, minting, and revocation without signing seeds', async t => {
  await login('owner');
  await login('author');

  const received = [];
  const mockServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
    });
    req.on('end', () => {
      const parsed = body ? JSON.parse(body) : {};
      received.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization || null,
        body: parsed,
      });
      if (req.method === 'POST' && req.url === '/v1/auth/tokens') {
        const now = Math.floor(Date.now() / 1000);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            schema: 'arkhe-caller-token/v1',
            token: 'arkhe_ct_mock_payload_token_1234',
            token_type: 'Bearer',
            kid: 'kms-active-2026',
            seat: parsed.seat,
            subject: parsed.subject,
            scopes: parsed.scopes,
            nonce: 'nc_deadbeef01020304',
            issued_at: now,
            expires_at: now + parsed.ttl_seconds,
            ttl_seconds: parsed.ttl_seconds,
          }),
        );
        return;
      }
      if (req.method === 'POST' && req.url === '/v1/auth/revoke') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ revoked: true, token_id: parsed.token_id }));
        return;
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });

  await new Promise(resolve => mockServer.listen(0, '127.0.0.1', resolve));
  const { port } = mockServer.address();
  const prevUrl = process.env.ARKHE_PROVENANCE_API_URL;
  const prevAuth = process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
  const prevSeats = process.env.ARKHE_PROVENANCE_SEATS;
  process.env.ARKHE_PROVENANCE_API_URL = `http://127.0.0.1:${port}`;
  process.env.ARKHE_PROVENANCE_AUTH_TOKEN = 'operator-session-token';
  process.env.ARKHE_PROVENANCE_SEATS = 'prod-core-01,ci-runner-02';

  t.after(() => {
    mockServer.close();
    if (prevUrl === undefined) delete process.env.ARKHE_PROVENANCE_API_URL;
    else process.env.ARKHE_PROVENANCE_API_URL = prevUrl;
    if (prevAuth === undefined) delete process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
    else process.env.ARKHE_PROVENANCE_AUTH_TOKEN = prevAuth;
    if (prevSeats === undefined) delete process.env.ARKHE_PROVENANCE_SEATS;
    else process.env.ARKHE_PROVENANCE_SEATS = prevSeats;
  });

  await t.test('enforces authentication and CSRF origin checks', async () => {
    assert.equal((await request('credentials/tokens/config')).status, 401);
    assert.equal(
      (
        await request('credentials/tokens', {
          method: 'POST',
          data: { seat: 'prod-core-01', subject: 'ci', scopes: ['verify:read'], ttlSeconds: 3600 },
        })
      ).status,
      401,
    );
    assert.equal(
      (
        await request('credentials/tokens', {
          method: 'POST',
          user: 'owner',
          source: 'http://evil.invalid',
          data: { seat: 'prod-core-01', subject: 'ci', scopes: ['verify:read'], ttlSeconds: 3600 },
        })
      ).status,
      403,
    );
  });

  await t.test('returns configuration without any signing material', async () => {
    const cfg = await request('credentials/tokens/config', { user: 'author' });
    assert.equal(cfg.status, 200);
    assert.deepEqual(cfg.data.seats, ['prod-core-01', 'ci-runner-02']);
    assert.deepEqual(cfg.data.scopes, ['verify:read', 'billing:read']);
    assert.equal(cfg.data.defaultTtlSeconds, 3600);
    assert.equal(cfg.data.maxTtlSeconds, 86400);
    assert.equal(cfg.data.configured, true);
    assert.equal(JSON.stringify(cfg.data).includes('operator-session-token'), false);
  });

  await t.test('rejects invalid TTLs, scopes, and subjects before contacting upstream', async () => {
    const before = received.length;
    assert.equal(
      (
        await request('credentials/tokens', {
          method: 'POST',
          user: 'owner',
          data: { seat: 'prod-core-01', subject: 'ci', scopes: ['verify:read'], ttlSeconds: 86401 },
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await request('credentials/tokens', {
          method: 'POST',
          user: 'owner',
          data: { seat: 'prod-core-01', subject: 'ci', scopes: ['admin:all'], ttlSeconds: 3600 },
        })
      ).status,
      400,
    );
    assert.equal(
      (
        await request('credentials/tokens', {
          method: 'POST',
          user: 'owner',
          data: { seat: 'prod-core-01', subject: 'has spaces', scopes: ['verify:read'], ttlSeconds: 3600 },
        })
      ).status,
      400,
    );
    assert.equal(received.length, before);
  });

  await t.test('mints a CallerToken via upstream and revokes its nonce', async () => {
    const minted = await request('credentials/tokens', {
      method: 'POST',
      user: 'owner',
      data: {
        seat: 'prod-core-01',
        subject: 'deploy-bot',
        scopes: ['verify:read', 'billing:read'],
        ttlSeconds: 3600,
      },
    });
    assert.equal(minted.status, 201);
    assert.equal(minted.data.token, 'arkhe_ct_mock_payload_token_1234');
    assert.equal(minted.data.nonce, 'nc_deadbeef01020304');
    assert.equal(minted.data.kid, 'kms-active-2026');
    assert.deepEqual(minted.data.scopes, ['verify:read', 'billing:read']);
    assert.equal(received.at(-1).url, '/v1/auth/tokens');
    assert.equal(received.at(-1).auth, 'Bearer operator-session-token');
    assert.deepEqual(received.at(-1).body, {
      seat: 'prod-core-01',
      subject: 'deploy-bot',
      scopes: ['verify:read', 'billing:read'],
      ttl_seconds: 3600,
    });

    const revoked = await request('credentials/tokens/revoke', {
      method: 'POST',
      user: 'owner',
      data: { tokenId: minted.data.nonce, expiresAt: minted.data.expiresAt },
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.data.revoked, true);
    assert.equal(revoked.data.tokenId, 'nc_deadbeef01020304');
    assert.equal(received.at(-1).url, '/v1/auth/revoke');
    assert.equal(received.at(-1).auth, 'Bearer operator-session-token');
    assert.deepEqual(received.at(-1).body, {
      token_id: 'nc_deadbeef01020304',
      expires_at: minted.data.expiresAt,
    });
  });
});
