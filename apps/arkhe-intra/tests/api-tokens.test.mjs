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
const {
  applyOptimisticTokenMint,
  applyOptimisticTokenRevoke,
  buildCallerTokenCurlSnippet,
  resolveCallerTokensViewState,
} = await import('../lib/api-tokens.mjs');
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

  await t.test('rejects SSRF, metadata, embedded credentials, and non-loopback HTTP URLs', async () => {
    const savedUrl = process.env.ARKHE_PROVENANCE_API_URL;
    const before = received.length;
    const blockedUrls = [
      'http://169.254.169.254',
      'https://169.254.169.254',
      'https://169.254.170.2',
      'https://metadata.google.internal',
      'https://user:pass@example.com',
      'http://example.com',
      'https://example.com?foo=bar',
      'https://example.com#frag',
    ];
    try {
      for (const badUrl of blockedUrls) {
        process.env.ARKHE_PROVENANCE_API_URL = badUrl;
        const cfg = await request('credentials/tokens/config', { user: 'author' });
        assert.equal(cfg.status, 200);
        assert.equal(cfg.data.configured, false, `config deve marcar URL bloqueada como não configurada: ${badUrl}`);

        const listed = await request('credentials/tokens', { user: 'owner' });
        assert.equal(listed.status, 503, `listCallerTokens deve rejeitar URL bloqueada: ${badUrl}`);
        assert.equal(listed.data.code, 'PROVENANCE_API_UNCONFIGURED');

        const minted = await request('credentials/tokens', {
          method: 'POST',
          user: 'owner',
          data: { seat: 'prod-core-01', subject: 'ssrf-check', scopes: ['verify:read'], ttlSeconds: 3600 },
        });
        assert.equal(minted.status, 503, `mintApiToken deve rejeitar URL bloqueada: ${badUrl}`);

        const revoked = await request('credentials/tokens/revoke', {
          method: 'POST',
          user: 'owner',
          data: { tokenId: 'nc_ssrf_check', expiresAt: 1_900_000_000 },
        });
        assert.equal(revoked.status, 503, `revokeApiToken deve rejeitar URL bloqueada: ${badUrl}`);
      }
      assert.equal(received.length, before);
    } finally {
      process.env.ARKHE_PROVENANCE_API_URL = savedUrl;
    }
  });

  await t.test('rejects HTTP 302 redirects without leaking Authorization header', async () => {
    const savedUrl = process.env.ARKHE_PROVENANCE_API_URL;
    const trapRequests = [];
    const trapServer = http.createServer((req, res) => {
      trapRequests.push({ url: req.url, auth: req.headers.authorization || null });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ tokens: [] }));
    });
    await new Promise(resolve => trapServer.listen(0, '127.0.0.1', resolve));
    const { port: trapPort } = trapServer.address();

    const redirectServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: `http://127.0.0.1:${trapPort}/steal` });
      res.end();
    });
    await new Promise(resolve => redirectServer.listen(0, '127.0.0.1', resolve));
    const { port: redirectPort } = redirectServer.address();

    try {
      process.env.ARKHE_PROVENANCE_API_URL = `http://127.0.0.1:${redirectPort}`;

      const listed = await request('credentials/tokens', { user: 'owner' });
      assert.equal(listed.status, 502);
      assert.equal(listed.data.status, 'error');

      const minted = await request('credentials/tokens', {
        method: 'POST',
        user: 'owner',
        data: { seat: 'prod-core-01', subject: 'redirect-check', scopes: ['verify:read'], ttlSeconds: 3600 },
      });
      assert.equal(minted.status, 502);

      const revoked = await request('credentials/tokens/revoke', {
        method: 'POST',
        user: 'owner',
        data: { tokenId: 'nc_redirect_check', expiresAt: 1_900_000_000 },
      });
      assert.equal(revoked.status, 502);

      assert.equal(
        trapRequests.length,
        0,
        'Servidor alvo de redirecionamento 302 nunca deve receber requisição nem cabeçalho Authorization',
      );
    } finally {
      process.env.ARKHE_PROVENANCE_API_URL = savedUrl;
      await new Promise(resolve => redirectServer.close(resolve));
      await new Promise(resolve => trapServer.close(resolve));
    }
  });

  await t.test('rejects upstream responses exceeding 1 MiB', async () => {
    const savedUrl = process.env.ARKHE_PROVENANCE_API_URL;
    const oversizedPayload = JSON.stringify({
      tokens: [],
      token: 'arkhe_ct_oversized',
      revoked: true,
      pad: 'a'.repeat(1_100_000),
    });
    const oversizedServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(oversizedPayload);
    });
    await new Promise(resolve => oversizedServer.listen(0, '127.0.0.1', resolve));
    const { port: oversizedPort } = oversizedServer.address();

    try {
      process.env.ARKHE_PROVENANCE_API_URL = `http://127.0.0.1:${oversizedPort}`;

      const listed = await request('credentials/tokens', { user: 'owner' });
      assert.equal(listed.status, 502);
      assert.equal(listed.data.status, 'error');
      assert.equal(listed.data.code, 'UPSTREAM_RESPONSE_TOO_LARGE');

      const minted = await request('credentials/tokens', {
        method: 'POST',
        user: 'owner',
        data: { seat: 'prod-core-01', subject: 'size-check', scopes: ['verify:read'], ttlSeconds: 3600 },
      });
      assert.equal(minted.status, 502);

      const revoked = await request('credentials/tokens/revoke', {
        method: 'POST',
        user: 'owner',
        data: { tokenId: 'nc_size_check', expiresAt: 1_900_000_000 },
      });
      assert.equal(revoked.status, 502);
    } finally {
      process.env.ARKHE_PROVENANCE_API_URL = savedUrl;
      await new Promise(resolve => oversizedServer.close(resolve));
    }
  });
});

test('test_api_tokens_panel_hydrates_and_revokes_after_reload', async t => {
  await login('owner');

  const now = Math.floor(Date.now() / 1000);
  const store = [
    {
      token_id: 'nc_preexisting_active_01',
      label: 'deploy-bot',
      seat: 'prod-core-01',
      subject: 'deploy-bot',
      scopes: ['verify:read', 'billing:read'],
      created_at: now - 300,
      expires_at: now + 3300,
      revoked_at: null,
      // Intentionally injected secret fields that MUST be stripped by listCallerTokens.
      token: 'arkhe_ct_leaked_secret_9999',
      secret: 'raw_secret_xyz',
      bearer: 'Bearer leak_should_never_surface',
    },
    {
      token_id: 'nc_preexisting_revoked_02',
      label: 'old-runner',
      seat: 'ci-runner-02',
      subject: 'old-runner',
      scopes: ['verify:read'],
      created_at: now - 7200,
      expires_at: now - 3600,
      revoked_at: now - 5400,
    },
  ];
  let listMode = 'ok';
  const revokeCalls = [];

  const mockServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
    });
    req.on('end', () => {
      const parsed = body ? JSON.parse(body) : {};
      if (req.method === 'GET' && req.url === '/v1/auth/tokens') {
        if (listMode === '404') {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: '' }));
          return;
        }
        if (listMode === '501') {
          res.writeHead(501, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 'TOKEN_LIST_UNSUPPORTED' }));
          return;
        }
        if (listMode === '500') {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Erro interno no cofre de tokens.' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ tokens: store }));
        return;
      }
      if (req.method === 'POST' && req.url === '/v1/auth/revoke') {
        revokeCalls.push(parsed);
        const match = store.find(item => item.token_id === parsed.token_id);
        if (match) {
          match.revoked_at = Math.floor(Date.now() / 1000);
        }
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
  process.env.ARKHE_PROVENANCE_API_URL = `http://127.0.0.1:${port}`;
  process.env.ARKHE_PROVENANCE_AUTH_TOKEN = 'operator-session-token';

  t.after(() => {
    mockServer.close();
    if (prevUrl === undefined) delete process.env.ARKHE_PROVENANCE_API_URL;
    else process.env.ARKHE_PROVENANCE_API_URL = prevUrl;
    if (prevAuth === undefined) delete process.env.ARKHE_PROVENANCE_AUTH_TOKEN;
    else process.env.ARKHE_PROVENANCE_AUTH_TOKEN = prevAuth;
  });

  // 1. Fresh mount / reload hydrates pre-existing tokens without minting and never exposes secrets.
  const firstLoad = await request('credentials/tokens', { user: 'owner' });
  assert.equal(firstLoad.status, 200);
  assert.equal(firstLoad.data.status, 'ok');
  assert.equal(firstLoad.data.tokens.length, 2);

  const serialized = JSON.stringify(firstLoad.data);
  assert.equal(serialized.includes('arkhe_ct_leaked_secret_9999'), false);
  assert.equal(serialized.includes('raw_secret_xyz'), false);
  assert.equal(serialized.includes('Bearer leak_should_never_surface'), false);
  assert.equal('token' in firstLoad.data.tokens[0], false);
  assert.equal('secret' in firstLoad.data.tokens[0], false);
  assert.equal('bearer' in firstLoad.data.tokens[0], false);

  const activeEntry = firstLoad.data.tokens.find(item => item.token_id === 'nc_preexisting_active_01');
  assert.ok(activeEntry);
  assert.equal(activeEntry.label, 'deploy-bot');
  assert.deepEqual(activeEntry.scopes, ['verify:read', 'billing:read']);
  assert.equal(activeEntry.created_at, now - 300);
  assert.equal(activeEntry.expires_at, now + 3300);
  assert.equal(activeEntry.revoked_at, null);

  const hydratedView = resolveCallerTokensViewState({
    isPending: false,
    isError: false,
    data: firstLoad.data,
  });
  assert.equal(hydratedView.kind, 'ready');
  assert.equal(hydratedView.activeCount, 1);
  assert.equal(hydratedView.tokens.length, 2);

  // Optimistic mint update must also never persist raw secret fields into the token list cache.
  const optimisticAfterMint = applyOptimisticTokenMint(firstLoad.data, {
    token_id: 'nc_fresh_mint_03',
    label: 'qa-bot',
    seat: 'prod-core-01',
    subject: 'qa-bot',
    scopes: ['verify:read'],
    created_at: now,
    expires_at: now + 900,
    revoked_at: null,
    token: 'arkhe_ct_one_time_secret_only',
  });
  assert.equal(JSON.stringify(optimisticAfterMint).includes('arkhe_ct_one_time_secret_only'), false);
  assert.equal(optimisticAfterMint.tokens[0].token_id, 'nc_fresh_mint_03');

  // 2. Revoking a token loaded via listing sends the exact token_id and reflects revoked status.
  const revokeRes = await request('credentials/tokens/revoke', {
    method: 'POST',
    user: 'owner',
    data: { tokenId: activeEntry.token_id, expiresAt: activeEntry.expires_at },
  });
  assert.equal(revokeRes.status, 200);
  assert.equal(revokeRes.data.revoked, true);
  assert.equal(revokeRes.data.tokenId, 'nc_preexisting_active_01');
  assert.deepEqual(revokeCalls.at(-1), {
    token_id: 'nc_preexisting_active_01',
    expires_at: activeEntry.expires_at,
  });

  const optimisticRevoked = applyOptimisticTokenRevoke(firstLoad.data, activeEntry.token_id, now + 10);
  const optimisticView = resolveCallerTokensViewState({
    isPending: false,
    isError: false,
    data: optimisticRevoked,
  });
  assert.equal(optimisticView.kind, 'ready');
  assert.equal(optimisticView.activeCount, 0);

  // Simulate another reload after revocation: server state confirms revoked_at is set.
  const reloadedAfterRevoke = await request('credentials/tokens', { user: 'owner' });
  assert.equal(reloadedAfterRevoke.status, 200);
  const reloadedEntry = reloadedAfterRevoke.data.tokens.find(
    item => item.token_id === 'nc_preexisting_active_01',
  );
  assert.ok(reloadedEntry);
  assert.ok(typeof reloadedEntry.revoked_at === 'number' && reloadedEntry.revoked_at > 0);
  const reloadedView = resolveCallerTokensViewState({
    isPending: false,
    isError: false,
    data: reloadedAfterRevoke.data,
  });
  assert.equal(reloadedView.kind, 'ready');
  assert.equal(reloadedView.activeCount, 0);

  // 3. Listing failures (404, 501, 500) expose explicit pt-BR error state instead of "nenhum token".
  for (const [mode, expectedStatus, expectedListStatus] of [
    ['404', 404, 'unavailable'],
    ['501', 501, 'unavailable'],
    ['500', 502, 'error'],
  ]) {
    listMode = mode;
    const failed = await request('credentials/tokens', { user: 'owner' });
    assert.equal(failed.status, expectedStatus);
    assert.equal(failed.data.status, expectedListStatus);
    assert.ok(typeof failed.data.error === 'string' && failed.data.error.length > 0);
    assert.equal(/nenhum\s+token/i.test(failed.data.error), false);

    const errorViewFromPayload = resolveCallerTokensViewState({
      isPending: false,
      isError: false,
      data: failed.data,
    });
    assert.equal(errorViewFromPayload.kind, 'error');
    assert.equal(errorViewFromPayload.errorMessage, failed.data.error);

    const errorViewFromQuery = resolveCallerTokensViewState({
      isPending: false,
      isError: true,
      error: new Error(failed.data.error),
    });
    assert.equal(errorViewFromQuery.kind, 'error');
    assert.equal(errorViewFromQuery.errorMessage, failed.data.error);
  }

  // 4. Panel consumer contract: hydrates via canonical endpoint, no localStorage, no volatile useState([]).
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  assert.match(panelSource, /api<CallerTokensListResult>\('credentials\/tokens'\)/);
  assert.match(panelSource, /resolveCallerTokensViewState/);
  assert.match(panelSource, /applyOptimisticTokenMint/);
  assert.match(panelSource, /applyOptimisticTokenRevoke/);
  assert.equal(panelSource.includes('localStorage'), false);
  assert.equal(panelSource.includes('sessionStorage'), false);
  assert.equal(/useState<SessionNonce\[\]>\(\[\]\)/.test(panelSource), false);
  assert.equal(/\bfetch\(/.test(panelSource), false);
});

test('test_api_tokens_panel_escapes_curl_payload_and_announces_copy_status', () => {
  const verifyUrl = 'https://intra.arkhe.local/v1/verify';
  const secretToken = 'arkhe_ct_sensitive_secret_9876';
  const trickySeat = `prod-'core'-"01"\\edge`;
  const trickySubject = `o'brien "ci-bot" \\path\\sub`;

  // (a) Single quotes, double quotes, and backslashes in seat/subject produce valid shell-escaped JSON.
  const revealedSnippet = buildCallerTokenCurlSnippet({
    verifyUrl,
    token: secretToken,
    showToken: true,
    seat: trickySeat,
    subject: trickySubject,
  });
  assert.ok(revealedSnippet.includes(`Bearer ${secretToken}`));
  const dataFlagMatch = revealedSnippet.match(/-d\s+('[\s\S]*')$/);
  assert.ok(dataFlagMatch, 'cURL snippet deve conter argumento -d entre aspas simples');
  const shellDecodedPayload = execFileSync('sh', ['-c', `printf '%s' ${dataFlagMatch[1]}`], {
    encoding: 'utf8',
  });
  assert.deepEqual(JSON.parse(shellDecodedPayload), {
    seat: trickySeat,
    subject: trickySubject,
  });

  // (b) Bearer token is masked when showToken is false and uses placeholder when no token is issued.
  const maskedSnippet = buildCallerTokenCurlSnippet({
    verifyUrl,
    token: secretToken,
    showToken: false,
    seat: 'prod-core-01',
    subject: 'agent-verifier-ci',
  });
  assert.equal(maskedSnippet.includes(secretToken), false);
  assert.ok(maskedSnippet.includes('Authorization: Bearer ••••••••••••'));

  const placeholderSnippet = buildCallerTokenCurlSnippet({
    verifyUrl,
    token: null,
    showToken: false,
    seat: 'prod-core-01',
    subject: '',
  });
  assert.ok(placeholderSnippet.includes('Authorization: Bearer <token-emitido>'));
  const placeholderDataMatch = placeholderSnippet.match(/-d\s+('[\s\S]*')$/);
  assert.ok(placeholderDataMatch);
  const placeholderDecoded = execFileSync('sh', ['-c', `printf '%s' ${placeholderDataMatch[1]}`], {
    encoding: 'utf8',
  });
  assert.deepEqual(JSON.parse(placeholderDecoded), {
    seat: 'prod-core-01',
    subject: 'agent-verifier-ci',
  });

  // (c) Panel consumer contract: uses buildCallerTokenCurlSnippet and delegates copy + aria-live/timer cleanup to CopyButton.
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  const copyButtonSource = readFileSync(join(cwd, 'components/copy-button.tsx'), 'utf8');
  const clipboardHookSource = readFileSync(join(cwd, 'lib/use-clipboard-copy.ts'), 'utf8');
  assert.match(panelSource, /buildCallerTokenCurlSnippet\(/);
  assert.equal(panelSource.includes(`-d '{"seat": "`), false);
  assert.match(panelSource, /<CopyButton[\s\S]*value=\{curlSnippet\}/);
  assert.match(panelSource, /<CopyButton[\s\S]*value=\{issued \? `Bearer \$\{issued\.token\}` : ''\}/);
  assert.match(copyButtonSource, /useClipboardCopy/);
  assert.match(clipboardHookSource, /'aria-live':\s*'polite'/);
  assert.match(clipboardHookSource, /clearTimeout\(/);
});

test('test_api_tokens_panel_guards_revoke_with_confirm_dialog', () => {
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');

  assert.equal(
    panelSource.includes('window.confirm'),
    false,
    'api-tokens-panel.tsx não deve usar window.confirm',
  );
  assert.match(
    panelSource,
    /import\s*\{[^}]*\bConfirmDialog\b[^}]*\}\s*from\s*['"]@\/components\/confirm-dialog['"]/,
    'api-tokens-panel.tsx deve importar ConfirmDialog de @/components/confirm-dialog',
  );
  assert.equal(
    /onClick=\{\(\)\s*=>\s*void handleRevoke\(entry\)\}/.test(panelSource),
    false,
    'Botão Revogar não deve chamar handleRevoke(entry) diretamente sem ConfirmDialog',
  );
  assert.match(
    panelSource,
    /className="revoke-action"[\s\S]*?aria-haspopup="dialog"[\s\S]*?setPendingRevokeToken\(/,
    'Botão Revogar deve abrir ConfirmDialog via setPendingRevokeToken()',
  );
  assert.match(
    panelSource,
    /<ConfirmDialog[\s\S]*?id="api-tokens-revoke-confirm-dialog"[\s\S]*?Token ID[\s\S]*?Identificador \/ Seat[\s\S]*?Escopos[\s\S]*?error=\{revokeConfirmError\}[\s\S]*?returnFocusTo=\{revokeTriggerRef\}[\s\S]*?fallbackFocusRef=\{tokensHeadingRef\}[\s\S]*?onConfirm=\{executeConfirmRevoke\}/,
    'api-tokens-panel.tsx deve montar ConfirmDialog com identificador, escopos, retorno de foco e executeConfirmRevoke',
  );
});

test('test_api_tokens_panel_wcag22_semantics_and_css_controls', () => {
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  const credentialsCss = readFileSync(join(cwd, 'app/credentials.css'), 'utf8');

  // 1. WCAG 2.2 SC 1.3.1: Escopos checkboxes programmatically grouped via <fieldset><legend> (or role="group" + aria-labelledby).
  const hasFieldsetLegend =
    /<fieldset\b[^>]*className="api-tokens-field-group"[^>]*>[\s\S]*?<legend\b[^>]*className="api-tokens-field-label"[^>]*>\s*Escopos\s*<\/legend>[\s\S]*?<\/fieldset>/.test(
      panelSource,
    );
  const hasRoleGroupLabelledBy =
    /role="group"[^>]*aria-labelledby="([^"]+)"[\s\S]*?Escopos/.test(panelSource);
  assert.ok(
    hasFieldsetLegend || hasRoleGroupLabelledBy,
    'Grupo de checkboxes Escopos deve usar <fieldset><legend> ou role="group" com aria-labelledby (WCAG 2.2 SC 1.3.1)',
  );
  assert.equal(
    /<div\s+className="api-tokens-field-group">\s*<span\s+className="api-tokens-field-label">Escopos<\/span>/.test(
      panelSource,
    ),
    false,
    'Escopos não deve mais usar <div><span> não semântico',
  );

  // 2. WCAG 2.2 SC 1.3.1: All 5 <th> headers in .nonce-table must declare scope="col".
  const theadMatch = panelSource.match(
    /<table\s+className="nonce-table">[\s\S]*?<thead>([\s\S]*?)<\/thead>/,
  );
  assert.ok(theadMatch, 'api-tokens-panel.tsx deve renderizar <table className="nonce-table"> com <thead>');
  const thTags = theadMatch[1].match(/<th\b[^>]*>/g) ?? [];
  assert.equal(thTags.length, 5, 'Tabela .nonce-table deve conter exatamente 5 cabeçalhos <th>');
  for (const thTag of thTags) {
    assert.match(
      thTag,
      /\bscope="col"/,
      `Cabeçalho de coluna da tabela .nonce-table deve declarar scope="col": ${thTag}`,
    );
  }

  // 3. WCAG 2.2 SC 1.3.1: Decorative Lucide icons must declare aria-hidden="true".
  for (const iconName of ['KeyRound', 'EyeOff', 'Eye']) {
    const iconTags = panelSource.match(new RegExp(`<${iconName}\\b[^>]*>`, 'g')) ?? [];
    assert.ok(iconTags.length > 0, `api-tokens-panel.tsx deve renderizar o ícone <${iconName}>`);
    for (const tag of iconTags) {
      assert.match(
        tag,
        /\baria-hidden="true"/,
        `Ícone decorativo <${iconName}> deve declarar aria-hidden="true": ${tag}`,
      );
    }
  }

  // 4. WCAG 2.2 SC 1.4.11 & SC 2.5.8: Tokenized CSS rules for ApiTokensPanel in credentials.css.
  const requiredSelectors = [
    '.api-tokens-workspace',
    '.api-tokens-grid',
    '.api-tokens-field-group',
    '.ttl-selector',
    '.ttl-option',
    '.token-copy-row',
    '.nonce-table-wrap',
    '.nonce-table',
    '.revoke-action',
  ];
  for (const selector of requiredSelectors) {
    const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    assert.match(
      credentialsCss,
      new RegExp(`${escaped}(?=[\\s{,:.[])`),
      `credentials.css deve definir regra CSS para ${selector}`,
    );
  }

  const extractRuleBody = selectorPattern => {
    const match = credentialsCss.match(new RegExp(`${selectorPattern}\\s*\\{([^}]*)\\}`));
    return match ? match[1] : null;
  };

  const ttlOptionBody = extractRuleBody('\\.ttl-option');
  assert.ok(ttlOptionBody, 'credentials.css deve definir bloco CSS para .ttl-option');
  const ttlMinHeightMatch = ttlOptionBody.match(/min-height\s*:\s*(\d+)px/);
  assert.ok(
    ttlMinHeightMatch && Number(ttlMinHeightMatch[1]) >= 32,
    `.ttl-option deve declarar min-height >= 32px (SC 2.5.8 >= 24x24px), encontrado: "${ttlOptionBody}"`,
  );
  assert.match(
    ttlOptionBody,
    /var\(--arkhe-input-border\)/,
    '.ttl-option deve usar var(--arkhe-input-border) para contraste >= 3:1 (SC 1.4.11)',
  );

  const ttlActiveBody =
    extractRuleBody('\\.ttl-option\\[aria-pressed=(?:"true"|true)\\](?:\\s*,\\s*\\.ttl-option\\.active)?') ??
    extractRuleBody('\\.ttl-option\\.active');
  assert.ok(
    ttlActiveBody,
    'credentials.css deve definir estado ativo para .ttl-option[aria-pressed="true"] (ou .ttl-option.active)',
  );
  assert.match(
    ttlActiveBody,
    /var\(--arkhe-primary\)/,
    'Estado ativo de .ttl-option deve usar var(--arkhe-primary)',
  );
  assert.match(
    ttlActiveBody,
    /var\(--arkhe-primary-fixed\)/,
    'Estado ativo de .ttl-option deve usar var(--arkhe-primary-fixed)',
  );

  const revokeActionBody = extractRuleBody('\\.revoke-action');
  assert.ok(revokeActionBody, 'credentials.css deve definir bloco CSS para .revoke-action');
  const revokeMinHeightMatch = revokeActionBody.match(/min-height\s*:\s*(\d+)px/);
  assert.ok(
    revokeMinHeightMatch && Number(revokeMinHeightMatch[1]) >= 32,
    `.revoke-action deve declarar min-height >= 32px (SC 2.5.8 >= 24x24px), encontrado: "${revokeActionBody}"`,
  );
  assert.match(
    revokeActionBody,
    /var\(--arkhe-/,
    '.revoke-action deve usar tokens semânticos var(--arkhe-*)',
  );

  // Focus-visible ring must be present and never suppressed.
  assert.match(
    credentialsCss,
    /\.ttl-option:focus-visible[\s\S]*?var\(--arkhe-focus-ring\)/,
    '.ttl-option:focus-visible deve preservar anel de foco com var(--arkhe-focus-ring)',
  );
  assert.match(
    credentialsCss,
    /\.revoke-action:focus-visible[\s\S]*?var\(--arkhe-focus-ring\)/,
    '.revoke-action:focus-visible deve preservar anel de foco com var(--arkhe-focus-ring)',
  );

  // No hardcoded hex colors in any ApiTokensPanel CSS rules.
  const apiTokensBlocks =
    credentialsCss.match(
      /(?:\.api-tokens-[^{}]+|\.ttl-[^{}]+|\.token-[^{}]+|\.nonce-[^{}]+|\.revoke-action[^{}]+|\.scope-badge[^{}]*)\{[^}]*\}/g,
    ) ?? [];
  assert.ok(apiTokensBlocks.length > 0, 'Esperados blocos CSS de ApiTokensPanel em credentials.css');
  for (const block of apiTokensBlocks) {
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b/.test(block),
      false,
      `Regra CSS de ApiTokensPanel não deve conter cor hex hardcoded (use tokens --arkhe-*): ${block}`,
    );
    assert.equal(
      /outline\s*:\s*(?:0|none)\b/.test(block),
      false,
      `Regra CSS de ApiTokensPanel não deve suprimir outline: ${block}`,
    );
  }
});

test('test_api_tokens_panel_clears_error_and_guards_clipboard_on_copy', async () => {
  const {
    CLIPBOARD_UNAVAILABLE_ERROR,
    CLIPBOARD_WRITE_ERROR,
    copyTextToClipboard,
  } = await import('../lib/client.ts');

  // 1. Helper puro copia o texto exato preservando o contexto `this` do objeto clipboard.
  const copiedValues = [];
  const clipboardStub = {
    marker: 'clipboard-instance',
    async writeText(value) {
      assert.equal(this.marker, 'clipboard-instance');
      copiedValues.push(value);
    },
  };
  const okResult = await copyTextToClipboard('Bearer arkhe_ct_guard_test_123', clipboardStub);
  assert.deepEqual(okResult, { ok: true });
  assert.deepEqual(copiedValues, ['Bearer arkhe_ct_guard_test_123']);

  // 2. Helper retorna { ok: false, error } em pt-BR (sem rejeição não tratada) quando clipboard.writeText estiver indisponível.
  for (const unavailable of [undefined, null, {}, { writeText: null }]) {
    const result = await copyTextToClipboard('Bearer arkhe_ct_guard_test_123', unavailable);
    assert.deepEqual(result, { ok: false, error: CLIPBOARD_UNAVAILABLE_ERROR });
  }

  // Simula navigator.clipboard = undefined sem segundo argumento: resolve com erro controlado em pt-BR.
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  try {
    Object.defineProperty(globalThis, 'navigator', {
      value: { clipboard: undefined },
      configurable: true,
    });
    const navUnavailableResult = await copyTextToClipboard('Bearer arkhe_ct_guard_test_123');
    assert.deepEqual(navUnavailableResult, { ok: false, error: CLIPBOARD_UNAVAILABLE_ERROR });
  } finally {
    if (originalNavigator) {
      Object.defineProperty(globalThis, 'navigator', originalNavigator);
    } else {
      delete globalThis.navigator;
    }
  }

  // 3. Helper captura rejeição de clipboard.writeText (ex.: permissão negada) e retorna erro amigável em pt-BR.
  const rejectedResult = await copyTextToClipboard('Bearer arkhe_ct_guard_test_123', {
    async writeText() {
      throw new Error('NotAllowedError');
    },
  });
  assert.deepEqual(rejectedResult, { ok: false, error: CLIPBOARD_WRITE_ERROR });

  // 4. Contrato consumidor em ApiTokensPanel:
  //    delega cópia do Bearer ao <CopyButton> (que usa useClipboardCopy -> copyTextToClipboard),
  //    limpa erro em onCopySuccess, exibe erro em pt-BR via onCopyError e remove handleCopyBearer duplicado.
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  assert.equal(
    panelSource.includes('navigator.clipboard.writeText'),
    false,
    'api-tokens-panel.tsx não deve chamar navigator.clipboard.writeText diretamente sem guarda',
  );
  assert.equal(
    panelSource.includes('handleCopyBearer'),
    false,
    'api-tokens-panel.tsx não deve manter handleCopyBearer duplicado após migração para CopyButton',
  );
  assert.match(
    panelSource,
    /<CopyButton[\s\S]*?value=\{issued \? `Bearer \$\{issued\.token\}` : ''\}[\s\S]*?disabled=\{!issued\}[\s\S]*?onCopySuccess=\{\(\) => setError\(''\)\}[\s\S]*?onCopyError=\{/,
    'api-tokens-panel.tsx deve delegar cópia do Bearer ao CopyButton com disabled={!issued}, onCopySuccess e onCopyError',
  );
});

test('test_api_tokens_panel_blocks_mint_form_fail_closed_on_config_error', () => {
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  const copyButtonSource = readFileSync(join(cwd, 'components/copy-button.tsx'), 'utf8');
  const uiSource = readFileSync(join(cwd, 'components/ui.tsx'), 'utf8');

  // 1. Contrato de interface: CopyButton aceita disabled e repassa para <button>.
  assert.match(
    copyButtonSource,
    /\breadonly\s+disabled\?:\s*boolean;/,
    'CopyButtonProps deve declarar disabled?: boolean',
  );
  assert.match(
    copyButtonSource,
    /if\s*\(\s*disabled\s*\)\s*\{\s*return;\s*\}/,
    'CopyButton.handleClick deve abortar quando disabled for true',
  );
  assert.match(
    copyButtonSource,
    /<button[\s\S]*?\bdisabled=\{disabled\}/,
    'CopyButton deve repassar disabled={disabled} ao elemento <button>',
  );

  // 2. Contrato de QueryPanelState em ui.tsx: bloqueia children em loading/error/empty.
  assert.match(
    uiSource,
    /if\s*\(\s*isPending\s*\)[\s\S]*?<LoadingCards\s*\/>[\s\S]*?if\s*\(\s*isError\s*\)[\s\S]*?<Notice\s+error>[\s\S]*?if\s*\(\s*isEmpty\s*&&\s*emptyMessage\s*\)/,
    'QueryPanelState deve bloquear children em isPending, isError e isEmpty',
  );

  // 3. Remoção estrita do fallback operacional DEFAULT_SEATS em api-tokens-panel.tsx.
  assert.equal(
    panelSource.includes('DEFAULT_SEATS'),
    false,
    'api-tokens-panel.tsx não deve definir nem usar DEFAULT_SEATS como fallback operacional',
  );
  for (const hardcodedSeat of ['prod-core-01', 'ci-runner-02', 'staging-edge-04']) {
    assert.equal(
      panelSource.includes(hardcodedSeat),
      false,
      `api-tokens-panel.tsx não deve conter seat hardcoded (${hardcodedSeat})`,
    );
  }

  // 4. Formulário de emissão envolvido em <QueryPanelState> vinculado a configQuery (fail-closed).
  assert.match(
    panelSource,
    /import\s*\{[^}]*\bQueryPanelState\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'api-tokens-panel.tsx deve importar QueryPanelState de @/components/ui',
  );
  assert.match(
    panelSource,
    /<QueryPanelState[\s\S]*?isPending=\{configQuery\.isPending\}[\s\S]*?isError=\{configQuery\.isError\}[\s\S]*?error=\{configQuery\.error\}[\s\S]*?onRetry=\{\(\) => void configQuery\.refetch\(\)\}[\s\S]*?retryDisabled=\{configQuery\.isFetching\}[\s\S]*?isEmpty=\{configQuery\.isSuccess && seats\.length === 0\}[\s\S]*?>[\s\S]*?<form\s+className="api-tokens-form"\s+onSubmit=\{handleMint\}>[\s\S]*?<\/form>[\s\S]*?<\/QueryPanelState>/,
    'api-tokens-panel.tsx deve envolver o formulário de emissão em <QueryPanelState> vinculado a configQuery com retry e estado vazio fail-closed',
  );

  // 5. Guarda fail-closed no submit: impede emissão sem configuração autoritativa carregada.
  assert.match(
    panelSource,
    /const\s+configReady\s*=\s*configQuery\.isSuccess\s*&&\s*seats\.length\s*>\s*0;/,
    'api-tokens-panel.tsx deve derivar configReady a partir de configQuery.isSuccess && seats.length > 0',
  );
  assert.match(
    panelSource,
    /async function handleMint\([^)]*\)\s*\{[\s\S]*?if\s*\(\s*!configReady\s*\|\|\s*!effectiveSeat\s*\)/,
    'handleMint deve bloquear emissão quando configReady ou effectiveSeat estiverem indisponíveis',
  );
  assert.match(
    panelSource,
    /<fieldset\s+disabled=\{busy\s*\|\|\s*!configReady\}>/,
    'fieldset do formulário deve permanecer desabilitado enquanto !configReady',
  );

  // 6. Remoção de handleCopyBearer e timers/estado duplicados de cópia.
  for (const removedSymbol of ['handleCopyBearer', 'copyTimerRef', 'setCopied', 'copyAnnouncement']) {
    assert.equal(
      panelSource.includes(removedSymbol),
      false,
      `api-tokens-panel.tsx não deve manter ${removedSymbol} após migração para <CopyButton>`,
    );
  }
  assert.equal(
    /import\s*\{[^}]*\bcopyTextToClipboard\b[^}]*\}/.test(panelSource),
    false,
    'api-tokens-panel.tsx não deve importar copyTextToClipboard diretamente após migrar para <CopyButton>',
  );
  assert.match(
    panelSource,
    /<CopyButton[\s\S]*?value=\{issued \? `Bearer \$\{issued\.token\}` : ''\}[\s\S]*?label="Copiar Bearer"[\s\S]*?copiedLabel="Copiado"[\s\S]*?className="button secondary token-copy-btn"[\s\S]*?disabled=\{!issued\}/,
    'api-tokens-panel.tsx deve renderizar <CopyButton> para o Bearer token com disabled={!issued}',
  );
});

test('ApiTokensPanel: unifica loading/erro/retry da lista de tokens em QueryPanelState com retryDisabled', () => {
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');

  // 1. Remoção do bloco manual de erro sem disabled
  assert.equal(
    panelSource.includes('className="api-tokens-error-state"'),
    false,
    'components/api-tokens-panel.tsx deve remover o bloco manual .api-tokens-error-state sem guarda de retry',
  );

  // 2. Reutilização de QueryPanelState na lista de tokens com retryDisabled={tokensQuery.isFetching}
  assert.match(
    panelSource,
    /<QueryPanelState[\s\S]*?isPending=\{listState\.kind === 'loading'\}[\s\S]*?isError=\{listState\.kind === 'error'\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+tokensQuery\.refetch\(\)\}[\s\S]*?retryDisabled=\{tokensQuery\.isFetching\}[\s\S]*?isEmpty=\{listState\.kind === 'empty'\}[\s\S]*?>[\s\S]*?<div\s+className="nonce-table-wrap">[\s\S]*?<\/QueryPanelState>/,
    'components/api-tokens-panel.tsx deve envolver a lista de tokens em <QueryPanelState> com onRetry e retryDisabled={tokensQuery.isFetching}',
  );
});

test('test_api_tokens_panel_filters_url_sync_and_token_id_copy', async () => {
  const {
    DEFAULT_CALLER_TOKEN_FILTERS,
    classifyCallerTokenStatus,
    filterCallerTokens,
    hasActiveCallerTokenFilters,
    parseCallerTokenFiltersFromSearchParams,
    serializeCallerTokenFiltersToSearchParams,
  } = await import('../lib/api-tokens.mjs');

  assert.deepEqual(DEFAULT_CALLER_TOKEN_FILTERS, { query: '', status: 'all' });

  // 1. Parse fail-closed de URL: preserva ctQ/ctStatus válidos e faz fallback determinístico para 'all' em ctStatus inválido.
  assert.deepEqual(
    parseCallerTokenFiltersFromSearchParams('tab=tokens&ctQ=%20ci-runner%20&ctStatus=revoked'),
    { query: 'ci-runner', status: 'revoked' },
  );
  assert.deepEqual(
    parseCallerTokenFiltersFromSearchParams(new URLSearchParams('tab=tokens&ctStatus=EXPIRED')),
    { query: '', status: 'expired' },
  );
  for (const invalidStatus of ['invalid', 'deleted', '__proto__', '123', '']) {
    assert.deepEqual(
      parseCallerTokenFiltersFromSearchParams({ ctQ: 'tok', ctStatus: invalidStatus }),
      { query: 'tok', status: 'all' },
      `ctStatus inválido (${invalidStatus}) deve fazer fallback determinístico para 'all'`,
    );
  }

  // 2. Serialização na URL preserva parâmetros existentes (tab=tokens) e remove ctQ/ctStatus quando voltam ao padrão.
  const serialized = serializeCallerTokenFiltersToSearchParams('tab=tokens&foo=bar', {
    query: '  verify:read  ',
    status: 'active',
  });
  assert.equal(serialized.get('tab'), 'tokens');
  assert.equal(serialized.get('foo'), 'bar');
  assert.equal(serialized.get('ctQ'), 'verify:read');
  assert.equal(serialized.get('ctStatus'), 'active');

  const cleared = serializeCallerTokenFiltersToSearchParams(serialized, {
    query: '   ',
    status: 'all',
  });
  assert.equal(cleared.get('tab'), 'tokens');
  assert.equal(cleared.get('foo'), 'bar');
  assert.equal(cleared.has('ctQ'), false);
  assert.equal(cleared.has('ctStatus'), false);

  const fallbackSerialized = serializeCallerTokenFiltersToSearchParams('tab=tokens', {
    query: '',
    status: /** @type {any} */ ('arbitrario'),
  });
  assert.equal(fallbackSerialized.get('tab'), 'tokens');
  assert.equal(fallbackSerialized.has('ctStatus'), false);

  assert.equal(hasActiveCallerTokenFilters({ query: '', status: 'all' }), false);
  assert.equal(hasActiveCallerTokenFilters({ query: 'abc', status: 'all' }), true);
  assert.equal(hasActiveCallerTokenFilters({ query: '', status: 'expired' }), true);

  // 3. Classificação unívoca AACA/F0.1 e filtragem em passagem única por token_id, label, seat, scopes e status.
  const nowSec = 1_750_000_000;
  const nowMs = nowSec * 1000;
  const sampleTokens = [
    {
      token_id: 'tok_active_001_abcdef',
      label: 'agent-verifier-ci',
      seat: 'prod-core-01',
      subject: 'agent-verifier-ci',
      scopes: ['verify:read'],
      created_at: nowSec - 600,
      expires_at: nowSec + 3600,
      revoked_at: null,
    },
    {
      token_id: 'tok_revoked_002_ghijkl',
      label: 'billing-worker',
      seat: 'staging-edge-04',
      subject: 'billing-worker',
      scopes: ['billing:read'],
      created_at: nowSec - 7200,
      expires_at: nowSec - 10, // expirado E revogado -> classificação unívoca deve ser 'revoked'
      revoked_at: nowSec - 300,
    },
    {
      token_id: 'tok_expired_003_mnopqr',
      label: 'nightly-audit',
      seat: 'ci-runner-02',
      subject: 'nightly-audit',
      scopes: ['verify:read', 'billing:read'],
      created_at: nowSec - 7200,
      expires_at: nowSec, // expires_at <= Math.floor(nowMs / 1000) -> 'expired'
      revoked_at: null,
    },
  ];

  assert.equal(classifyCallerTokenStatus(sampleTokens[0], nowMs), 'active');
  assert.equal(classifyCallerTokenStatus(sampleTokens[1], nowMs), 'revoked');
  assert.equal(classifyCallerTokenStatus(sampleTokens[2], nowMs), 'expired');

  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: '', status: 'active' }, nowMs).map(t => t.token_id),
    ['tok_active_001_abcdef'],
  );
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: '', status: 'revoked' }, nowMs).map(t => t.token_id),
    ['tok_revoked_002_ghijkl'],
  );
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: '', status: 'expired' }, nowMs).map(t => t.token_id),
    ['tok_expired_003_mnopqr'],
  );
  // Status inválido em filterCallerTokens faz fallback fail-closed para 'all'.
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: '', status: /** @type {any} */ ('bogus') }, nowMs).map(
      t => t.token_id,
    ),
    ['tok_active_001_abcdef', 'tok_revoked_002_ghijkl', 'tok_expired_003_mnopqr'],
  );
  // Busca textual em token_id, label, seat e scopes (case-insensitive, trimmed).
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: '  MNOPQR ', status: 'all' }, nowMs).map(t => t.token_id),
    ['tok_expired_003_mnopqr'],
  );
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: 'PROD-CORE-01', status: 'all' }, nowMs).map(
      t => t.token_id,
    ),
    ['tok_active_001_abcdef'],
  );
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: 'billing:read', status: 'all' }, nowMs).map(
      t => t.token_id,
    ),
    ['tok_revoked_002_ghijkl', 'tok_expired_003_mnopqr'],
  );
  assert.deepEqual(
    filterCallerTokens(sampleTokens, { query: 'inexistente', status: 'all' }, nowMs),
    [],
  );

  // 4. Contrato consumidor em ApiTokensPanel: SearchFilterField, URL sync, Limpar filtros,
  //    CopyButton para entry.token_id na tabela e onCopySuccess/onCopyError no CopyButton do cURL.
  const panelSource = readFileSync(join(cwd, 'components/api-tokens-panel.tsx'), 'utf8');
  assert.match(
    panelSource,
    /import\s*\{[^}]*\bSearchFilterField\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'api-tokens-panel.tsx deve importar SearchFilterField de @/components/ui',
  );
  assert.match(
    panelSource,
    /useSearchParams/,
    'api-tokens-panel.tsx deve sincronizar filtros com a URL via useSearchParams',
  );
  assert.match(
    panelSource,
    /router\.replace\(/,
    'api-tokens-panel.tsx deve atualizar a URL via router.replace',
  );
  assert.match(
    panelSource,
    /<SearchFilterField[\s\S]*?value=\{filters\.query\}/,
    'api-tokens-panel.tsx deve renderizar SearchFilterField conectado a filters.query',
  );
  assert.match(
    panelSource,
    /Limpar filtros/,
    'api-tokens-panel.tsx deve oferecer botão "Limpar filtros"',
  );
  assert.match(
    panelSource,
    /<CopyButton\s+value=\{entry\.token_id\}[\s\S]*?onCopySuccess=\{[\s\S]*?onCopyError=\{/,
    'api-tokens-panel.tsx deve renderizar <CopyButton value={entry.token_id} com onCopySuccess e onCopyError na tabela',
  );
  assert.match(
    panelSource,
    /<CopyButton[\s\S]*?value=\{curlSnippet\}[\s\S]*?onCopySuccess=\{[\s\S]*?onCopyError=\{/,
    'api-tokens-panel.tsx deve configurar onCopySuccess e onCopyError no <CopyButton> de Exemplo cURL',
  );
});

