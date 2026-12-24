import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === './client' && context.parentURL?.endsWith('/use-clipboard-copy.ts')) {
      return nextResolve('./client.ts', context);
    }
    return nextResolve(specifier, context);
  },
});

const cwd = fileURLToPath(new URL('..', import.meta.url));
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-api-keys-test-'));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });
const { handle } = await import('../lib/http.mjs');
const {
  DEFAULT_GRACE_SECONDS,
  MAX_GRACE_SECONDS,
  listApiKeys,
  createApiKey,
  rotateApiKey,
  revokeApiKey,
} = await import('../lib/api-keys.mjs');
const {
  clearResettableTimer,
  DEFAULT_API_KEY_FILTERS,
  inferApiKeyEnvironment,
  hasActiveApiKeyFilters,
  filterApiKeys,
  scheduleResettableTimer,
} = await import('../lib/api-keys-client.mjs');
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

test('api_keys_routes_reject_non_owner_roles_with_403', async () => {
  if (!ownerCookie) {
    const loginRes = await request('login', {
      method: 'POST',
      cookie: '',
      data: credentials.find(row => row.email.startsWith('owner@')),
    });
    assert.equal(loginRes.status, 200);
    ownerCookie = loginRes.response.headers.get('set-cookie').split(';')[0];
  }

  // Owner creates a target key to ensure non-owners cannot list, rotate, or revoke it
  const ownerKey = await request('credentials/api-keys', {
    method: 'POST',
    data: {
      name: 'Chave protegida de governança',
      seat: 'prod-guard-01',
      environment: 'live',
      scopes: ['verify:read'],
    },
  });
  assert.equal(ownerKey.status, 201);
  const targetId = ownerKey.data.key.id;

  const beforeCount = db().prepare('SELECT COUNT(*) AS count FROM api_keys').get().count;

  for (const rolePrefix of ['author@', 'reviewer@']) {
    const cred = credentials.find(row => row.email.startsWith(rolePrefix));
    assert.ok(cred, `Credencial esperada ausente: ${rolePrefix}`);
    const loginRes = await request('login', { method: 'POST', cookie: '', data: cred });
    assert.equal(loginRes.status, 200);
    const roleCookie = loginRes.response.headers.get('set-cookie').split(';')[0];
    const role = loginRes.data.role;
    assert.notEqual(role, 'owner');

    // HTTP routes (including enterprise and govtech origins inheriting @intra/lib/http.mjs)
    for (const source of [origin, 'http://127.0.0.1:3004', 'http://127.0.0.1:3012']) {
      const getRes = await request('credentials/api-keys', { cookie: roleCookie, source });
      assert.equal(getRes.status, 403);

      const postRes = await request('credentials/api-keys', {
        method: 'POST',
        cookie: roleCookie,
        source,
        data: {
          name: `Tentativa ${role}`,
          seat: 'unauth-seat-01',
          environment: 'live',
          scopes: ['verify:read'],
        },
      });
      assert.equal(postRes.status, 403);

      const rotateRes = await request(`credentials/api-keys/${targetId}/rotate`, {
        method: 'POST',
        cookie: roleCookie,
        source,
        data: { graceSeconds: 900 },
      });
      assert.equal(rotateRes.status, 403);

      const deleteRes = await request(`credentials/api-keys/${targetId}`, {
        method: 'DELETE',
        cookie: roleCookie,
        source,
      });
      assert.equal(deleteRes.status, 403);
    }

    // Direct function calls must also enforce requireOwner (403)
    const nonOwnerUser = { id: loginRes.data.id, role };
    assert.throws(() => listApiKeys(nonOwnerUser), err => err.status === 403);
    assert.throws(
      () => createApiKey(nonOwnerUser, { name: 'Direta', seat: 'direct-01', scopes: ['verify:read'] }),
      err => err.status === 403,
    );
    assert.throws(() => rotateApiKey(nonOwnerUser, targetId, { graceSeconds: 900 }), err => err.status === 403);
    assert.throws(() => revokeApiKey(nonOwnerUser, targetId), err => err.status === 403);
  }

  // Unauthenticated direct calls still fail with 401
  assert.throws(() => listApiKeys(null), err => err.status === 401);
  assert.throws(() => createApiKey(undefined, {}), err => err.status === 401);
  assert.throws(() => rotateApiKey(null, targetId), err => err.status === 401);
  assert.throws(() => revokeApiKey(undefined, targetId), err => err.status === 401);

  // Verify no keys were created, rotated, or revoked by non-owners
  const afterCount = db().prepare('SELECT COUNT(*) AS count FROM api_keys').get().count;
  assert.equal(afterCount, beforeCount);
  const targetRow = db().prepare('SELECT status, revoked_at, rotated_to_key_id FROM api_keys WHERE id=?').get(targetId);
  assert.equal(targetRow.status, 'active');
  assert.equal(targetRow.revoked_at, null);
  assert.equal(targetRow.rotated_to_key_id, null);
  assert.equal(auditIntegrity(), true);
});

test('inferApiKeyEnvironment classifies ark_live_ and ark_test_ prefixes', () => {
  assert.equal(inferApiKeyEnvironment('ark_live_1234'), 'live');
  assert.equal(inferApiKeyEnvironment('ark_test_abcd'), 'test');
  assert.equal(inferApiKeyEnvironment('ark_stage_99'), 'unknown');
  assert.equal(inferApiKeyEnvironment(''), 'unknown');
  assert.equal(inferApiKeyEnvironment(null), 'unknown');
  assert.equal(inferApiKeyEnvironment(undefined), 'unknown');
});

test('filterApiKeys filters by text query, environment, status, and hideRevoked', () => {
  const sampleKeys = [
    {
      id: 'k-1',
      name: 'Verifiable API Produção',
      seat: 'prod-core-01',
      keyPrefix: 'ark_live_a1b2',
      scopes: ['verify:read', 'billing:read'],
      status: 'active',
    },
    {
      id: 'k-2',
      name: 'Pipeline Homologação CI',
      seat: 'ci-runner-02',
      keyPrefix: 'ark_test_c3d4',
      scopes: ['verify:read'],
      status: 'rotating',
    },
    {
      id: 'k-3',
      name: 'Faturamento Legado',
      seat: 'prod-billing-09',
      keyPrefix: 'ark_live_e5f6',
      scopes: ['billing:manage', 'keys:manage'],
      status: 'revoked',
    },
    {
      id: 'k-4',
      name: 'Sandbox Auditoria',
      seat: 'qa-sandbox-01',
      keyPrefix: 'ark_test_g7h8',
      scopes: ['billing:read'],
      status: 'revoked',
    },
  ];

  // Default filters return all keys without mutating the source array
  assert.equal(hasActiveApiKeyFilters(DEFAULT_API_KEY_FILTERS), false);
  const all = filterApiKeys(sampleKeys, DEFAULT_API_KEY_FILTERS);
  assert.deepEqual(
    all.map(item => item.id),
    ['k-1', 'k-2', 'k-3', 'k-4'],
  );
  assert.notEqual(all, sampleKeys);

  // Case-insensitive search by name, seat, keyPrefix, and scope
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, query: '  produção ' }).map(i => i.id),
    ['k-1'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, query: 'PROD-CORE-01' }).map(i => i.id),
    ['k-1'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, query: 'ARK_TEST_C3D4' }).map(i => i.id),
    ['k-2'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, query: 'KEYS:MANAGE' }).map(i => i.id),
    ['k-3'],
  );
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, query: 'prod' }), true);

  // Environment filter
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, environment: 'live' }).map(i => i.id),
    ['k-1', 'k-3'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, environment: 'test' }).map(i => i.id),
    ['k-2', 'k-4'],
  );
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, environment: 'live' }), true);

  // Status filter
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, status: 'active' }).map(i => i.id),
    ['k-1'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, status: 'rotating' }).map(i => i.id),
    ['k-2'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, status: 'revoked' }).map(i => i.id),
    ['k-3', 'k-4'],
  );
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, status: 'rotating' }), true);

  // hideRevoked toggle
  assert.deepEqual(
    filterApiKeys(sampleKeys, { ...DEFAULT_API_KEY_FILTERS, hideRevoked: true }).map(i => i.id),
    ['k-1', 'k-2'],
  );
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, hideRevoked: true }), true);

  // Combined filters and empty match
  assert.deepEqual(
    filterApiKeys(sampleKeys, {
      query: 'verify:read',
      environment: 'test',
      status: 'rotating',
      hideRevoked: true,
    }).map(i => i.id),
    ['k-2'],
  );
  assert.deepEqual(
    filterApiKeys(sampleKeys, {
      query: 'inexistente',
      environment: 'live',
      status: 'all',
      hideRevoked: false,
    }),
    [],
  );
  assert.deepEqual(filterApiKeys(null, DEFAULT_API_KEY_FILTERS), []);
});

test('scheduleResettableTimer cancels prior pending timers on re-click and clears on unmount', () => {
  let nextHandle = 0;
  const scheduled = new Map();
  const cancelledHandles = [];
  const firedLabels = [];

  const scheduler = {
    schedule(callback, delayMs) {
      const handle = nextHandle++;
      scheduled.set(handle, { callback, delayMs });
      return handle;
    },
    cancel(handle) {
      cancelledHandles.push(handle);
      scheduled.delete(handle);
    },
  };

  const timerRef = { current: null };

  // Empty ref cleanup is a no-op
  assert.equal(clearResettableTimer(timerRef, scheduler), false);
  assert.deepEqual(cancelledHandles, []);

  // First click schedules handle 0 (verifies falsy numeric handle 0 is tracked and cancelled)
  const firstHandle = scheduleResettableTimer(
    timerRef,
    () => firedLabels.push('first'),
    2000,
    scheduler,
  );
  assert.equal(firstHandle, 0);
  assert.equal(timerRef.current, 0);
  assert.equal(scheduled.get(0)?.delayMs, 2000);

  // Re-click cancels handle 0 before scheduling handle 1
  const secondHandle = scheduleResettableTimer(
    timerRef,
    () => firedLabels.push('second'),
    2000,
    scheduler,
  );
  assert.equal(secondHandle, 1);
  assert.equal(timerRef.current, 1);
  assert.deepEqual(cancelledHandles, [0]);
  assert.equal(scheduled.has(0), false);

  // Firing handle 1 clears ref and runs callback
  scheduled.get(1).callback();
  assert.equal(timerRef.current, null);
  assert.deepEqual(firedLabels, ['second']);

  // Unmount cleanup cancels pending handle 2 and prevents callback execution
  const thirdHandle = scheduleResettableTimer(
    timerRef,
    () => firedLabels.push('third'),
    2000,
    scheduler,
  );
  assert.equal(thirdHandle, 2);
  assert.equal(clearResettableTimer(timerRef, scheduler), true);
  assert.equal(timerRef.current, null);
  assert.deepEqual(cancelledHandles, [0, 2]);
  assert.equal(scheduled.has(2), false);
  assert.deepEqual(firedLabels, ['second']);
});

test('api_keys_tab_clears_error_on_copy_success_and_cleans_up_copy_timers', async () => {
  const { createClipboardCopyController } = await import('../lib/use-clipboard-copy.ts');
  const tabSource = readFileSync(join(cwd, 'components/api-keys-tab.tsx'), 'utf8');

  // 1. Comportamento do controlador: limpa erro em sucesso, sinaliza erro em falha e cancela timers no dispose()
  let staleError = 'Erro anterior';
  const announcements = [];
  const secretController = createClipboardCopyController({
    getOptions: () => ({
      resetDelayMs: 25,
      copiedAnnouncement: 'Chave de API copiada para a área de transferência.',
      errorAnnouncement: 'Não foi possível copiar a chave de API.',
      clipboard: {
        writeText: async () => {},
      },
      onSuccess: () => {
        staleError = '';
      },
      onError: () => {
        staleError = 'Não foi possível copiar a chave. Confira a permissão do navegador.';
      },
      onAnnounce: message => {
        announcements.push(message);
      },
    }),
  });

  assert.equal(await secretController.copy('ark_live_secret'), true);
  assert.equal(staleError, '', 'Cópia bem-sucedida deve limpar erro anterior');
  assert.equal(secretController.getState().status, 'copied');
  assert.equal(
    announcements.at(-1),
    'Chave de API copiada para a área de transferência.',
  );
  await new Promise(resolve => setTimeout(resolve, 45));
  assert.equal(secretController.getState().status, 'idle');
  secretController.dispose();

  let curlError = '';
  let postDisposeUpdates = 0;
  let disposed = false;
  const failingController = createClipboardCopyController({
    getOptions: () => ({
      resetDelayMs: 25,
      copiedAnnouncement: 'Comando curl copiado para a área de transferência.',
      errorAnnouncement: 'Não foi possível copiar o comando curl.',
      clipboard: {
        writeText: async () => {
          throw new Error('Clipboard negado');
        },
      },
      onError: () => {
        curlError = 'Não foi possível copiar o comando curl. Confira a permissão do navegador.';
      },
    }),
    onStateChange: () => {
      if (disposed) postDisposeUpdates += 1;
    },
  });

  assert.equal(await failingController.copy('curl -X POST https://intra.arkhe.local/v1/verify'), false);
  assert.equal(failingController.getState().status, 'error');
  assert.equal(
    curlError,
    'Não foi possível copiar o comando curl. Confira a permissão do navegador.',
  );
  disposed = true;
  failingController.dispose();
  await new Promise(resolve => setTimeout(resolve, 45));
  assert.equal(postDisposeUpdates, 0, 'dispose() deve cancelar timers pendentes sem updates pós-desmontagem');

  // 2. Contrato no consumidor components/api-keys-tab.tsx: usa useClipboardCopy sem timers manuais
  assert.match(
    tabSource,
    /import\s*\{[^}]*\buseClipboardCopy\b[^}]*\}\s*from\s*['"]@\/lib\/use-clipboard-copy['"]/,
    'api-keys-tab.tsx deve importar useClipboardCopy de @/lib/use-clipboard-copy',
  );
  const hookCalls = tabSource.match(/\buseClipboardCopy\s*\(/g) ?? [];
  assert.equal(
    hookCalls.length,
    2,
    'api-keys-tab.tsx deve instanciar useClipboardCopy para os dois botões de cópia (chave e curl)',
  );

  // Nenhum timer manual, ref de timer ou chamada direta a navigator.clipboard deve permanecer
  assert.equal(/\bsetTimeout\s*\(/.test(tabSource), false, 'api-keys-tab.tsx não deve usar setTimeout manual');
  assert.doesNotMatch(tabSource, /secretCopyTimerRef|curlCopyTimerRef/, 'api-keys-tab.tsx não deve manter refs manuais de timer');
  assert.doesNotMatch(tabSource, /scheduleResettableTimer|clearResettableTimer/, 'api-keys-tab.tsx não deve gerenciar timers manuais de cópia');
  assert.doesNotMatch(tabSource, /navigator\.clipboard/, 'api-keys-tab.tsx não deve chamar navigator.clipboard diretamente');

  // Ambos os hooks limpam erro em onSuccess, registram erro em onError e anunciam via onAnnounce
  assert.match(tabSource, /onSuccess:\s*\(\)\s*=>\s*\{\s*setError\(''\);\s*\}/);
  assert.match(tabSource, /Não foi possível copiar a chave\. Confira a permissão do navegador\./);
  assert.match(tabSource, /Não foi possível copiar o comando curl\. Confira a permissão do navegador\./);

  // handleCopySecret e handleCopyCurl delegam ao hook useClipboardCopy
  const secretHandlerMatch = tabSource.match(
    /async function handleCopySecret\(\)\s*\{[\s\S]*?\n  \}/,
  );
  assert.ok(secretHandlerMatch, 'handleCopySecret deve existir em api-keys-tab.tsx');
  assert.match(
    secretHandlerMatch[0],
    /await\s+secretCopy\.copy\(reveal\.secret\);/,
    'handleCopySecret deve delegar para secretCopy.copy(reveal.secret)',
  );

  const curlHandlerMatch = tabSource.match(
    /async function handleCopyCurl\(\)\s*\{[\s\S]*?\n  \}/,
  );
  assert.ok(curlHandlerMatch, 'handleCopyCurl deve existir em api-keys-tab.tsx');
  assert.match(
    curlHandlerMatch[0],
    /await\s+curlCopy\.copy\(buildVerifyCurlSnippet\(reveal\.secret,\s*reveal\.seat\)\);/,
    'handleCopyCurl deve delegar para curlCopy.copy(buildVerifyCurlSnippet(...))',
  );
});
