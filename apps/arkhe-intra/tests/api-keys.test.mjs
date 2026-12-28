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
  API_KEY_FILTERS_STORAGE_KEY,
  clearResettableTimer,
  DEFAULT_API_KEY_FILTERS,
  formatApiKeyPrefixDisplay,
  inferApiKeyEnvironment,
  hasActiveApiKeyFilters,
  filterApiKeys,
  loadApiKeyFilters,
  parseApiKeyFilters,
  parseApiKeyFiltersFromSearchParams,
  resolveCopyableApiKeyPrefix,
  saveApiKeyFilters,
  scheduleResettableTimer,
  serializeApiKeyFiltersToSearchParams,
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

test('test_api_keys_filter_storage_roundtrip', () => {
  const backing = new Map();
  const mockSessionStorage = {
    getItem(key) {
      return backing.has(key) ? backing.get(key) : null;
    },
    setItem(key, value) {
      backing.set(key, String(value));
    },
    removeItem(key) {
      backing.delete(key);
    },
  };

  // Estado vazio retorna filtros padrão sem mutar DEFAULT_API_KEY_FILTERS
  assert.deepEqual(loadApiKeyFilters(mockSessionStorage), DEFAULT_API_KEY_FILTERS);

  // Roundtrip completo: salva filtros ativos e recarrega exatamente o mesmo estado
  const activeFilters = {
    query: 'prod-core',
    environment: 'live',
    status: 'rotating',
    hideRevoked: true,
  };
  assert.equal(saveApiKeyFilters(activeFilters, mockSessionStorage), true);
  assert.equal(backing.has(API_KEY_FILTERS_STORAGE_KEY), true);
  assert.deepEqual(loadApiKeyFilters(mockSessionStorage), activeFilters);

  // Voltar aos filtros padrão remove a chave do sessionStorage
  assert.equal(saveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS }, mockSessionStorage), true);
  assert.equal(backing.has(API_KEY_FILTERS_STORAGE_KEY), false);
  assert.deepEqual(loadApiKeyFilters(mockSessionStorage), DEFAULT_API_KEY_FILTERS);

  // Sanitização de payloads corrompidos, tipos inválidos e conflito status=revoked + hideRevoked=true
  backing.set(API_KEY_FILTERS_STORAGE_KEY, '{json-invalido');
  assert.deepEqual(loadApiKeyFilters(mockSessionStorage), DEFAULT_API_KEY_FILTERS);

  assert.deepEqual(
    parseApiKeyFilters({
      query: 123,
      environment: 'staging',
      status: 'revoked',
      hideRevoked: true,
    }),
    {
      query: '',
      environment: 'all',
      status: 'revoked',
      hideRevoked: false,
    },
  );
  assert.deepEqual(parseApiKeyFilters('["array"]'), DEFAULT_API_KEY_FILTERS);
  assert.deepEqual(parseApiKeyFilters(null), DEFAULT_API_KEY_FILTERS);

  // Falha resiliente quando sessionStorage não está disponível ou lança erro (modo privado/cota)
  assert.deepEqual(loadApiKeyFilters(null), DEFAULT_API_KEY_FILTERS);
  assert.equal(saveApiKeyFilters(activeFilters, null), false);

  const throwingStorage = {
    getItem() {
      throw new Error('SecurityError');
    },
    setItem() {
      throw new Error('QuotaExceededError');
    },
    removeItem() {
      throw new Error('SecurityError');
    },
  };
  assert.deepEqual(loadApiKeyFilters(throwingStorage), DEFAULT_API_KEY_FILTERS);
  assert.equal(saveApiKeyFilters(activeFilters, throwingStorage), false);

  // Contrato no consumidor components/api-keys-tab.tsx: substitui inicialização fixa e persiste via sessionStorage
  const tabSource = readFileSync(join(cwd, 'components/api-keys-tab.tsx'), 'utf8');
  assert.match(
    tabSource,
    /import\s*\{[^}]*\bloadApiKeyFilters\b[^}]*\bsaveApiKeyFilters\b[^}]*\}\s*from\s*['"]@\/lib\/api-keys-client\.mjs['"]/,
    'api-keys-tab.tsx deve importar loadApiKeyFilters e saveApiKeyFilters de @/lib/api-keys-client.mjs',
  );
  assert.match(
    tabSource,
    /useState<ApiKeyFilterState>\(\(\)\s*=>\s*\{[\s\S]*?\bloadApiKeyFilters\(\)[\s\S]*?\}\)/,
    'api-keys-tab.tsx deve inicializar filters com fallback via loadApiKeyFilters()',
  );
  assert.doesNotMatch(
    tabSource,
    /useState<ApiKeyFilterState>\(\{\s*\.\.\.DEFAULT_API_KEY_FILTERS\s*\}\)/,
    'api-keys-tab.tsx não deve manter inicialização fixa com DEFAULT_API_KEY_FILTERS',
  );
  assert.match(
    tabSource,
    /useEffect\(\(\)\s*=>\s*\{\s*saveApiKeyFilters\(filters\);\s*\},\s*\[filters\]\)/,
    'api-keys-tab.tsx deve persistir alterações de filters via saveApiKeyFilters(filters)',
  );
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

  // 3. Contrato fail-closed do prefixo copiável (O(1), nunca aceita segredo completo)
  assert.equal(resolveCopyableApiKeyPrefix('ark_live_a1b2'), 'ark_live_a1b2');
  assert.equal(resolveCopyableApiKeyPrefix('  ark_test_c3d4  '), 'ark_test_c3d4');
  assert.equal(formatApiKeyPrefixDisplay('ark_live_a1b2'), 'ark_live_a1b2...');
  assert.equal(
    resolveCopyableApiKeyPrefix(`ark_live_${'a'.repeat(48)}`),
    null,
    'resolveCopyableApiKeyPrefix deve rejeitar segredo completo em modo fail-closed',
  );
  assert.equal(
    formatApiKeyPrefixDisplay(`ark_live_${'a'.repeat(48)}`),
    '—',
    'formatApiKeyPrefixDisplay nunca deve exibir segredo completo',
  );
  assert.equal(resolveCopyableApiKeyPrefix(''), null);
  assert.equal(resolveCopyableApiKeyPrefix('   '), null);
  assert.equal(resolveCopyableApiKeyPrefix('ark live invalid'), null);
  assert.equal(resolveCopyableApiKeyPrefix(null), null);
  assert.equal(resolveCopyableApiKeyPrefix(undefined), null);
  assert.equal(formatApiKeyPrefixDisplay(null), '—');

  // 4. Célula de prefixo na tabela usa CopyButton acessível (aria-live="polite") exclusivamente com prefixo validado
  assert.match(
    tabSource,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'api-keys-tab.tsx deve importar CopyButton de @/components/ui',
  );
  assert.match(
    tabSource,
    /import\s*\{[^}]*\bformatApiKeyPrefixDisplay\b[^}]*\bresolveCopyableApiKeyPrefix\b[^}]*\}\s*from\s*['"]@\/lib\/api-keys-client\.mjs['"]/,
    'api-keys-tab.tsx deve importar formatApiKeyPrefixDisplay e resolveCopyableApiKeyPrefix de @/lib/api-keys-client.mjs',
  );
  assert.doesNotMatch(
    tabSource,
    /<td className="api-key-col-mono">\{item\.keyPrefix\}\.\.\.<\/td>/,
    'api-keys-tab.tsx deve remover a célula estática de item.keyPrefix sem CopyButton',
  );
  assert.match(
    tabSource,
    /const\s+copyablePrefix\s*=\s*resolveCopyableApiKeyPrefix\(item\.keyPrefix\);/,
    'api-keys-tab.tsx deve validar item.keyPrefix via resolveCopyableApiKeyPrefix antes de montar CopyButton',
  );
  assert.match(
    tabSource,
    /<CopyButton[\s\S]*?value=\{copyablePrefix\}[\s\S]*?ariaLabel=\{`Copiar prefixo \$\{copyablePrefix\}`\}[\s\S]*?copiedAnnouncement=\{`Prefixo \$\{copyablePrefix\} copiado para a área de transferência\.`\}[\s\S]*?failedAnnouncement="Não foi possível copiar o prefixo da chave de API\."[\s\S]*?onCopySuccess=\{\(\)\s*=>\s*setError\(''\)\}[\s\S]*?onCopyError=\{[\s\S]*?setError\(/,
    'api-keys-tab.tsx deve montar CopyButton para copyablePrefix com feedback acessível e propagação fail-closed de erro',
  );
});

test('infisical_secret_provider_bootstrap_fails_closed_without_leaking_secrets', async () => {
  const { createServer } = await import('node:http');
  const {
    bootstrapSecretProvider,
    redactSecretMaterial,
    resolveSecretProvider,
    SecretProviderError,
  } = await import('../lib/secret-provider.mjs');

  const clientSecret = 'infisical-super-secret-client-value-987654321';
  const leakedToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret-payload-token';
  const rawApiKey = 'ark_live_0123456789abcdef0123456789abcdef0123456789abcdef';

  // 1. Redação estrita remove clientSecret, Bearer tokens e chaves ark_*
  const redacted = redactSecretMaterial(
    `Erro Authorization: Bearer ${leakedToken} clientSecret=${clientSecret} key=${rawApiKey}`,
    [clientSecret, leakedToken],
  );
  assert.equal(redacted.includes(clientSecret), false);
  assert.equal(redacted.includes(leakedToken), false);
  assert.equal(redacted.includes(rawApiKey), false);
  assert.match(redacted, /\[REDACTED\]/);

  // 2. Credenciais ausentes quando Infisical está habilitado falham fechado sem vazar segredo
  assert.throws(
    () =>
      resolveSecretProvider({
        ARKHE_SECRET_PROVIDER: 'infisical',
        INFISICAL_SITE_URL: 'https://app.infisical.com',
        INFISICAL_CLIENT_SECRET: clientSecret,
      }),
    err => {
      assert.ok(err instanceof SecretProviderError);
      assert.equal(err.status, 503);
      assert.match(err.message, /^FAIL_CLOSED:/);
      assert.equal(err.message.includes(clientSecret), false);
      return true;
    },
  );

  // 3. Em produção, configuração parcial do Infisical falha fechado (nunca faz fallback silencioso)
  assert.throws(
    () =>
      resolveSecretProvider({
        NODE_ENV: 'production',
        INFISICAL_PROJECT_ID: 'proj-prod-01',
      }),
    err => err instanceof SecretProviderError && err.code === 'SECRET_PROVIDER_MISCONFIGURED',
  );

  // 4. Proteção anti-SSRF / HTTP fora de loopback falha fechado
  for (const badUrl of ['http://169.254.169.254', 'http://infisical.example.com']) {
    assert.throws(
      () =>
        resolveSecretProvider({
          ARKHE_SECRET_PROVIDER: 'infisical',
          INFISICAL_SITE_URL: badUrl,
          INFISICAL_CLIENT_ID: 'client-id-01',
          INFISICAL_CLIENT_SECRET: clientSecret,
          INFISICAL_PROJECT_ID: 'proj-01',
          INFISICAL_ENVIRONMENT: 'prod',
        }),
      err =>
        err instanceof SecretProviderError &&
        err.code === 'SECRET_PROVIDER_MISCONFIGURED' &&
        !err.message.includes(clientSecret),
    );
  }

  // 5. Erro HTTP 401 no servidor Infisical falha fechado no bootstrap sem vazar segredos
  const failingServer = createServer((req, res) => {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        message: `invalid clientSecret=${clientSecret} token=${leakedToken}`,
        accessToken: leakedToken,
      }),
    );
  });
  await new Promise(resolve => failingServer.listen(0, '127.0.0.1', resolve));
  const { port } = failingServer.address();

  try {
    await assert.rejects(
      () =>
        bootstrapSecretProvider({
          ARKHE_SECRET_PROVIDER: 'infisical',
          INFISICAL_SITE_URL: `http://127.0.0.1:${port}`,
          INFISICAL_CLIENT_ID: 'client-id-01',
          INFISICAL_CLIENT_SECRET: clientSecret,
          INFISICAL_PROJECT_ID: 'proj-01',
          INFISICAL_ENVIRONMENT: 'prod',
        }),
      err => {
        assert.ok(err instanceof SecretProviderError);
        assert.equal(err.code, 'SECRET_PROVIDER_AUTH_REJECTED');
        assert.equal(err.message.includes(clientSecret), false);
        assert.equal(err.message.includes(leakedToken), false);
        return true;
      },
    );
  } finally {
    await new Promise(resolve => failingServer.close(resolve));
  }

  // 6. Erro de rede (porta fechada) falha fechado sem vazar clientSecret
  await assert.rejects(
    () =>
      bootstrapSecretProvider({
        ARKHE_SECRET_PROVIDER: 'infisical',
        INFISICAL_SITE_URL: `http://127.0.0.1:${port}`,
        INFISICAL_CLIENT_ID: 'client-id-01',
        INFISICAL_CLIENT_SECRET: clientSecret,
        INFISICAL_PROJECT_ID: 'proj-01',
        INFISICAL_ENVIRONMENT: 'prod',
        INFISICAL_TIMEOUT_MS: '1000',
      }),
    err => {
      assert.ok(err instanceof SecretProviderError);
      assert.equal(err.code, 'SECRET_PROVIDER_AUTH_NETWORK_ERROR');
      assert.equal(err.message.includes(clientSecret), false);
      return true;
    },
  );
});

test('api_key_rotation_e2e_with_infisical_sync_enforces_grace_and_revocation_without_secret_leak', async () => {
  const { createServer } = await import('node:http');
  const { verifyApiKey } = await import('../lib/api-keys.mjs');
  const { bootstrapSecretProvider } = await import('../lib/secret-provider.mjs');

  if (!ownerCookie) {
    const loginRes = await request('login', {
      method: 'POST',
      cookie: '',
      data: credentials.find(row => row.email.startsWith('owner@')),
    });
    assert.equal(loginRes.status, 200);
    ownerCookie = loginRes.response.headers.get('set-cookie').split(';')[0];
  }

  const clientSecret = 'infisical-e2e-client-secret-abcdef123456';
  const issuedAccessToken = 'infisical-e2e-bearer-token-xyz987654321';
  const storedSecrets = new Map();
  let failWriteMode = false;

  const infisicalServer = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString('utf8');
    const bodyJson = bodyText ? JSON.parse(bodyText) : {};
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'POST' && parsedUrl.pathname === '/api/v1/auth/universal-auth/login') {
      if (bodyJson.clientId === 'arkhe-client' && bodyJson.clientSecret === clientSecret) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ accessToken: issuedAccessToken, expiresIn: 600 }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'unauthorized' }));
      return;
    }

    if (req.headers.authorization !== `Bearer ${issuedAccessToken}`) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'invalid bearer' }));
      return;
    }

    const secretMatch = /^\/api\/v3\/secrets\/raw\/([^/]+)$/.exec(parsedUrl.pathname);
    if (secretMatch) {
      const secretName = decodeURIComponent(secretMatch[1]);
      if (req.method === 'GET') {
        if (!storedSecrets.has(secretName)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'not found' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ secret: { secretKey: secretName, secretValue: storedSecrets.get(secretName) } }));
        return;
      }
      if (failWriteMode) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: `vault down for ${bodyJson.secretValue ?? ''}` }));
        return;
      }
      if (req.method === 'POST') {
        if (storedSecrets.has(secretName)) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'already exists' }));
          return;
        }
        storedSecrets.set(secretName, bodyJson.secretValue);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ secret: { secretKey: secretName } }));
        return;
      }
      if (req.method === 'PATCH') {
        if (!storedSecrets.has(secretName)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'not found' }));
          return;
        }
        storedSecrets.set(secretName, bodyJson.secretValue);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ secret: { secretKey: secretName } }));
        return;
      }
      if (req.method === 'DELETE') {
        storedSecrets.delete(secretName);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ deleted: true }));
        return;
      }
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'route not found' }));
  });

  await new Promise(resolve => infisicalServer.listen(0, '127.0.0.1', resolve));
  const { port } = infisicalServer.address();

  const envSnapshot = {
    ARKHE_SECRET_PROVIDER: process.env.ARKHE_SECRET_PROVIDER,
    INFISICAL_SITE_URL: process.env.INFISICAL_SITE_URL,
    INFISICAL_CLIENT_ID: process.env.INFISICAL_CLIENT_ID,
    INFISICAL_CLIENT_SECRET: process.env.INFISICAL_CLIENT_SECRET,
    INFISICAL_PROJECT_ID: process.env.INFISICAL_PROJECT_ID,
    INFISICAL_ENVIRONMENT: process.env.INFISICAL_ENVIRONMENT,
    INFISICAL_SECRET_PATH: process.env.INFISICAL_SECRET_PATH,
  };

  process.env.ARKHE_SECRET_PROVIDER = 'infisical';
  process.env.INFISICAL_SITE_URL = `http://127.0.0.1:${port}`;
  process.env.INFISICAL_CLIENT_ID = 'arkhe-client';
  process.env.INFISICAL_CLIENT_SECRET = clientSecret;
  process.env.INFISICAL_PROJECT_ID = 'arkhe-proj-01';
  process.env.INFISICAL_ENVIRONMENT = 'prod';
  process.env.INFISICAL_SECRET_PATH = '/arkhe/api-keys';

  try {
    // 1. Bootstrap bem-sucedido e provedor nunca serializa segredos privados
    const { provider, health } = await bootstrapSecretProvider(process.env);
    assert.equal(health.provider, 'infisical');
    assert.equal(health.enabled, true);
    assert.equal(health.ready, true);
    const serializedProvider = JSON.stringify(provider);
    assert.equal(serializedProvider.includes(clientSecret), false);
    assert.equal(serializedProvider.includes(issuedAccessToken), false);

    // 2. GET /api/credentials/api-keys expõe metadados não sensíveis do provedor
    const listedBefore = await request('credentials/api-keys');
    assert.equal(listedBefore.status, 200);
    assert.equal(listedBefore.data.secretProvider.provider, 'infisical');
    assert.equal(listedBefore.data.secretProvider.enabled, true);
    const listedBeforeJson = JSON.stringify(listedBefore.data);
    assert.equal(listedBeforeJson.includes(clientSecret), false);
    assert.equal(listedBeforeJson.includes(issuedAccessToken), false);

    // 3. Criar chave sincroniza no Infisical e verifyApiKey aceita a chave ativa
    const created = await request('credentials/api-keys', {
      method: 'POST',
      data: {
        name: 'Chave Infisical Produção',
        seat: 'infisical-seat-01',
        environment: 'live',
        scopes: ['verify:read'],
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.secretSync.provider, 'infisical');
    assert.equal(created.data.secretSync.synced, true);
    const secretName = 'ARKHE_API_KEY_LIVE_LOCAL_TENANT_INFISICAL_SEAT_01';
    assert.equal(created.data.secretSync.secretName, secretName);
    assert.equal(storedSecrets.get(secretName), created.data.secret);

    const verifyInitial = verifyApiKey(created.data.secret, { requiredScope: 'verify:read' });
    assert.equal(verifyInitial.valid, true);
    assert.equal(verifyInitial.reason, 'active');
    assert.equal(verifyInitial.key.id, created.data.key.id);
    assert.equal(JSON.stringify(verifyInitial).includes(created.data.secret), false);

    // 4. Rotacionar com janela de carência de 60s: Infisical recebe nova chave,
    //    nova chave aceita, antiga aceita apenas durante carência e rejeitada após expiração
    const rotateStartMs = Date.now();
    const rotated = await request(`credentials/api-keys/${created.data.key.id}/rotate`, {
      method: 'POST',
      data: { graceSeconds: 60 },
    });
    assert.equal(rotated.status, 200);
    assert.equal(rotated.data.secretSync.synced, true);
    assert.equal(storedSecrets.get(secretName), rotated.data.secret);

    const verifyNew = verifyApiKey(rotated.data.secret, { now: rotateStartMs + 10_000 });
    assert.equal(verifyNew.valid, true);
    assert.equal(verifyNew.reason, 'active');

    const verifyOldDuringGrace = verifyApiKey(created.data.secret, { now: rotateStartMs + 10_000 });
    assert.equal(verifyOldDuringGrace.valid, true);
    assert.equal(verifyOldDuringGrace.reason, 'grace_window');

    const verifyOldAfterGrace = verifyApiKey(created.data.secret, { now: rotateStartMs + 65_000 });
    assert.equal(verifyOldAfterGrace.valid, false);
    assert.equal(verifyOldAfterGrace.reason, 'grace_expired');
    assert.equal(verifyOldAfterGrace.key, null);

    // 5. Revogar chave antiga rejeita imediatamente mas preserva a nova chave ativa no Infisical
    const revokedOld = await request(`credentials/api-keys/${created.data.key.id}`, { method: 'DELETE' });
    assert.equal(revokedOld.status, 200);
    const verifyOldRevoked = verifyApiKey(created.data.secret, { now: rotateStartMs + 10_000 });
    assert.equal(verifyOldRevoked.valid, false);
    assert.equal(verifyOldRevoked.reason, 'revoked');
    assert.equal(storedSecrets.get(secretName), rotated.data.secret);

    // 6. Falha do Infisical durante rotação falha fechado com rollback local e sem vazar segredos
    failWriteMode = true;
    const failedRotate = await request(`credentials/api-keys/${rotated.data.key.id}/rotate`, {
      method: 'POST',
      data: { graceSeconds: 900 },
    });
    assert.equal(failedRotate.status, 503);
    const failedBody = JSON.stringify(failedRotate.data);
    assert.equal(failedBody.includes(clientSecret), false);
    assert.equal(failedBody.includes(issuedAccessToken), false);
    assert.equal(/ark_live_[a-f0-9]{48}/.test(failedBody), false);

    // A chave atual permanece ativa após compensação fail-closed
    const verifyAfterFailedRotate = verifyApiKey(rotated.data.secret);
    assert.equal(verifyAfterFailedRotate.valid, true);
    assert.equal(verifyAfterFailedRotate.reason, 'active');

    // 7. Nenhum segredo bruto persistido no SQLite, eventos ou listagem HTTP
    const allKeysDb = JSON.stringify(db().prepare('SELECT * FROM api_keys').all());
    const allEventsDb = JSON.stringify(db().prepare('SELECT * FROM events').all());
    const listedAfter = JSON.stringify((await request('credentials/api-keys')).data);
    for (const secret of [created.data.secret, rotated.data.secret, clientSecret, issuedAccessToken]) {
      assert.equal(allKeysDb.includes(secret), false);
      assert.equal(allEventsDb.includes(secret), false);
      assert.equal(listedAfter.includes(secret), false);
    }
    assert.equal(auditIntegrity(), true);

    // 8. Consumidor UI api-keys-tab.tsx integra secretProvider e secretSync em pt-BR
    const tabSource = readFileSync(join(cwd, 'components/api-keys-tab.tsx'), 'utf8');
    assert.match(tabSource, /secretProvider/);
    assert.match(tabSource, /Cofre Infisical ativo/);
    assert.match(tabSource, /Sincronizada no cofre Infisical/);
  } finally {
    for (const [key, value] of Object.entries(envSnapshot)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    await new Promise(resolve => infisicalServer.close(resolve));
  }
});

test('test_api_keys_tab_syncs_filters_with_url_search_params', () => {
  // 1. Parsing fail-closed: defaults, valores válidos, normalização de desconhecidos e conflito revoked/hideRevoked
  assert.deepEqual(parseApiKeyFiltersFromSearchParams(null), DEFAULT_API_KEY_FILTERS);
  assert.deepEqual(parseApiKeyFiltersFromSearchParams(undefined), DEFAULT_API_KEY_FILTERS);
  assert.deepEqual(parseApiKeyFiltersFromSearchParams(''), DEFAULT_API_KEY_FILTERS);
  assert.deepEqual(parseApiKeyFiltersFromSearchParams(new URLSearchParams()), DEFAULT_API_KEY_FILTERS);

  assert.deepEqual(
    parseApiKeyFiltersFromSearchParams(
      new URLSearchParams('tab=api-keys&keyQ=%20prod-core%20&keyEnv=live&keyStatus=active&hideRevoked=1'),
    ),
    {
      query: 'prod-core',
      environment: 'live',
      status: 'active',
      hideRevoked: true,
    },
  );

  assert.deepEqual(
    parseApiKeyFiltersFromSearchParams(
      new URLSearchParams('keyEnv=test&keyStatus=rotating&hideRevoked=true'),
    ),
    {
      query: '',
      environment: 'test',
      status: 'rotating',
      hideRevoked: true,
    },
  );

  // Valores desconhecidos ou inválidos normalizam em modo fail-closed para DEFAULT_API_KEY_FILTERS
  assert.deepEqual(
    parseApiKeyFiltersFromSearchParams(
      new URLSearchParams('keyQ=%20%20%20&keyEnv=staging&keyStatus=deleted&hideRevoked=yes'),
    ),
    DEFAULT_API_KEY_FILTERS,
  );

  // Quando keyStatus === 'revoked', hideRevoked deve ser sempre false
  assert.deepEqual(
    parseApiKeyFiltersFromSearchParams(
      new URLSearchParams('keyStatus=revoked&hideRevoked=1'),
    ),
    {
      query: '',
      environment: 'all',
      status: 'revoked',
      hideRevoked: false,
    },
  );
  assert.deepEqual(
    parseApiKeyFiltersFromSearchParams(
      new URLSearchParams('keyStatus=revoked&hideRevoked=true'),
    ),
    {
      query: '',
      environment: 'all',
      status: 'revoked',
      hideRevoked: false,
    },
  );

  // 2. Serialização pura e determinística: preserva tab=api-keys e parâmetros externos, omite defaults e não muta baseParams
  const baseParams = new URLSearchParams('tab=api-keys&from=dashboard&keyQ=antigo&keyEnv=test');
  const baseSnapshot = baseParams.toString();

  const serializedActive = serializeApiKeyFiltersToSearchParams(baseParams, {
    query: '  verify:read ',
    environment: 'live',
    status: 'rotating',
    hideRevoked: true,
  });
  assert.equal(baseParams.toString(), baseSnapshot, 'baseParams não deve ser mutado');
  assert.equal(serializedActive.get('tab'), 'api-keys');
  assert.equal(serializedActive.get('from'), 'dashboard');
  assert.equal(serializedActive.get('keyQ'), 'verify:read');
  assert.equal(serializedActive.get('keyEnv'), 'live');
  assert.equal(serializedActive.get('keyStatus'), 'rotating');
  assert.equal(serializedActive.get('hideRevoked'), '1');

  // Round-trip de parsing após serialização preserva o estado exato
  assert.deepEqual(parseApiKeyFiltersFromSearchParams(serializedActive), {
    query: 'verify:read',
    environment: 'live',
    status: 'rotating',
    hideRevoked: true,
  });

  // Retornar ao default remove keyQ, keyEnv, keyStatus e hideRevoked mantendo tab=api-keys e externos
  const serializedReset = serializeApiKeyFiltersToSearchParams(
    serializedActive,
    DEFAULT_API_KEY_FILTERS,
  );
  assert.equal(serializedReset.get('tab'), 'api-keys');
  assert.equal(serializedReset.get('from'), 'dashboard');
  assert.equal(serializedReset.has('keyQ'), false);
  assert.equal(serializedReset.has('keyEnv'), false);
  assert.equal(serializedReset.has('keyStatus'), false);
  assert.equal(serializedReset.has('hideRevoked'), false);

  // Serialização com status='revoked' nunca escreve hideRevoked
  const serializedRevoked = serializeApiKeyFiltersToSearchParams(
    new URLSearchParams('tab=api-keys&hideRevoked=1'),
    {
      query: '',
      environment: 'all',
      status: 'revoked',
      hideRevoked: true,
    },
  );
  assert.equal(serializedRevoked.get('tab'), 'api-keys');
  assert.equal(serializedRevoked.get('keyStatus'), 'revoked');
  assert.equal(serializedRevoked.has('hideRevoked'), false);

  // 3. Consumo direto em components/api-keys-tab.tsx
  const tabSource = readFileSync(join(cwd, 'components/api-keys-tab.tsx'), 'utf8');
  assert.match(
    tabSource,
    /import\s*\{[^}]*\buseSearchParams\b[^}]*\}\s*from\s*['"]next\/navigation['"]/,
    'api-keys-tab.tsx deve importar useSearchParams de next/navigation',
  );
  assert.match(
    tabSource,
    /import\s*\{[^}]*\buseRouter\b[^}]*\}\s*from\s*['"]next\/navigation['"]/,
    'api-keys-tab.tsx deve importar useRouter de next/navigation',
  );
  assert.match(
    tabSource,
    /\bparseApiKeyFiltersFromSearchParams\s*\(/,
    'api-keys-tab.tsx deve hidratar filtros via parseApiKeyFiltersFromSearchParams',
  );
  assert.match(
    tabSource,
    /\bserializeApiKeyFiltersToSearchParams\s*\(/,
    'api-keys-tab.tsx deve serializar filtros via serializeApiKeyFiltersToSearchParams',
  );
  assert.match(
    tabSource,
    /router\.replace\([\s\S]*?\{\s*scroll:\s*false\s*\}\)/,
    'api-keys-tab.tsx deve sincronizar URL via router.replace(..., { scroll: false })',
  );
  assert.doesNotMatch(
    tabSource,
    /useState<ApiKeyFilterState>\(\{\s*\.\.\.DEFAULT_API_KEY_FILTERS\s*\}\)/,
    'api-keys-tab.tsx deve remover a inicialização isolada sem URL search params',
  );

  // 3b. Botão inline "Limpar filtros" dentro de .api-keys-toolbar condicionado a hasActiveApiKeyFilters(filters)
  assert.equal(hasActiveApiKeyFilters(DEFAULT_API_KEY_FILTERS), false);
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, query: '   ' }), false);
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, query: 'prod' }), true);
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, environment: 'live' }), true);
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, status: 'active' }), true);
  assert.equal(hasActiveApiKeyFilters({ ...DEFAULT_API_KEY_FILTERS, hideRevoked: true }), true);

  const toolbarMatch = tabSource.match(
    /<div className="api-keys-toolbar"[\s\S]*?<span className="api-keys-count"/,
  );
  assert.ok(toolbarMatch, '.api-keys-toolbar deve existir em components/api-keys-tab.tsx');
  assert.match(
    toolbarMatch[0],
    /hasActiveApiKeyFilters\(filters\)\s*\?[\s\S]*?<button[\s\S]*?onClick=\{clearFilters\}[\s\S]*?>\s*Limpar filtros\s*<\/button>/,
    '.api-keys-toolbar deve renderizar botão inline "Limpar filtros" condicionado a hasActiveApiKeyFilters(filters) usando clearFilters',
  );
  assert.match(
    tabSource,
    /<Empty title="Nenhuma chave corresponde aos filtros">[\s\S]*?onClick=\{clearFilters\}[\s\S]*?Limpar filtros[\s\S]*?<\/Empty>/,
    'api-keys-tab.tsx deve reutilizar o handler unificado clearFilters no estado <Empty> sem duplicação inline',
  );
  const clearFilterButtonMatches =
    tabSource.match(/<button\b[^>]*\bonClick=\{clearFilters\}[^>]*>\s*Limpar filtros\s*<\/button>/g) ?? [];
  assert.equal(
    clearFilterButtonMatches.length,
    2,
    'api-keys-tab.tsx deve unificar o handler clearFilters no botão inline da toolbar e no estado vazio <Empty>',
  );

  // 4. Limpeza de parâmetros na troca de aba em app/credenciais/page.tsx
  const credenciaisSource = readFileSync(join(cwd, 'app/credenciais/page.tsx'), 'utf8');
  const handleTabChangeMatch = credenciaisSource.match(
    /function handleTabChange\([\s\S]*?\n  \}/,
  );
  assert.ok(handleTabChangeMatch, 'handleTabChange deve existir em app/credenciais/page.tsx');
  const handleTabChangeSrc = handleTabChangeMatch[0];
  assert.equal(
    handleTabChangeSrc.includes('serializeApiKeyFiltersToSearchParams') ||
      (['keyQ', 'keyEnv', 'keyStatus', 'hideRevoked'].every(key =>
        handleTabChangeSrc.includes(key),
      )),
    true,
    'handleTabChange deve limpar keyQ, keyEnv, keyStatus e hideRevoked ao sair da aba api-keys',
  );
  assert.match(
    handleTabChangeSrc,
    /api-keys/,
    'handleTabChange deve preservar filtros apenas na aba api-keys e limpá-los ao sair dela',
  );
});
