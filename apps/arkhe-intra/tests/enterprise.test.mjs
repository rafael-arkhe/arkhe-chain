import test, { after, before } from 'node:test';
import http from 'node:http';
import { sign, verify, createHash, generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { startMockArkheRuntime } from './runtime-mock.mjs';
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });

process.env.ARKHE_ENTERPRISE_PHASE = 'external';
process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-enterprise-'));
const cwd = fileURLToPath(new URL('..', import.meta.url));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });
const {
  computeRequestDigest,
  signGatewayResponse,
  HEADER_CLIENT_KEY_ID,
  HEADER_GATEWAY_KEY_ID,
  HEADER_TIMESTAMP,
  HEADER_NONCE,
  HEADER_SIGNATURE,
} = await import('../lib/pix-gateway-client.mjs');
const { handle } = await import('../lib/http.mjs');
const { db, auditIntegrity, events } = await import('../lib/store.mjs');
const { ENTERPRISE_TTL_MS, enterpriseTables, purgeExpiredEnterpriseRecords, tables } = await import('../lib/enterprise.mjs');
const { suggestSector, resolveSector, CNAE_PRIORITY, enterpriseOperationalPolicies } = await import('../lib/enterprise-catalog.mjs');
const {
  assertClosedKeys,
  assertWellFormedUtf8String,
  buildPurgeReceipt,
  sha256Canonical,
  canonicalizeJcsValue,
} = await import('../lib/lgpd-retention.mjs');
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const bootstrapPath = join(process.env.ARKHE_INTRA_DATA_DIR, 'accounts.json');
const bootstrap = JSON.parse(readFileSync(bootstrapPath));
bootstrap.push({ ...bootstrap.find((item) => item.role === 'owner'), id: 'ownerB', name: 'Owner B', email: 'ownerB@arkhe.local' });
writeFileSync(bootstrapPath, JSON.stringify(bootstrap));
credentials.push({ ...credentials.find((item) => item.email.startsWith('owner@')), email: 'ownerB@arkhe.local' });
const origin = 'http://127.0.0.1:3003';
const cookies = {};
const activeRegistry = { ni: '11222333000181', nomeEmpresarial: 'EMPRESA DE TESTE', situacaoCadastral: { codigo: '2' }, cnaePrincipal: { codigo: '6201501' } };
const TEST_ECNPJ_PEM = '-----BEGIN CERTIFICATE-----\nMIIBFakeTestFixtureOnlyNotForProduction\n-----END CERTIFICATE-----\n';

function makeEd25519KeypairHex() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return {
    privateKey,
    publicKey,
    seedHex: pkcs8.subarray(pkcs8.length - 32).toString('hex'),
    pubHex: spki.subarray(spki.length - 32).toString('hex'),
  };
}

async function startComplianceMocks(t, { gatewayHandler, custodyHandler } = {}) {
  const clientKeys = makeEd25519KeypairHex();
  const gatewayKeys = makeEd25519KeypairHex();
  const gwServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const clientKeyId = req.headers[HEADER_CLIENT_KEY_ID.toLowerCase()];
      const ts = req.headers[HEADER_TIMESTAMP.toLowerCase()];
      const nonce = req.headers[HEADER_NONCE.toLowerCase()];
      const sig = req.headers[HEADER_SIGNATURE.toLowerCase()];
      const digest = computeRequestDigest(req.method, req.url, String(clientKeyId), Number(ts), String(nonce), body);
      const ok = verify(null, digest, clientKeys.publicKey, Buffer.from(String(sig), 'base64url'));
      if (!ok) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const parsed = JSON.parse(body.toString('utf8'));
      const result = gatewayHandler
        ? gatewayHandler(req.url, parsed)
        : {
            status: 200,
            payload: {
              verified: true,
              kind: parsed.kind,
              cnpj: parsed.cnpj,
              certificate_sha256: createHash('sha256').update(parsed.certificate_pem).digest('hex'),
              public_key_sha256: 'b'.repeat(64),
              chain_checked: true,
              revocation_good_until: Math.floor(Date.now() / 1000) + 3600,
              valid_from: Math.floor(Date.now() / 1000) - 600,
              valid_until: Math.floor(Date.now() / 1000) + 86400,
              policy_oid_prefix: '2.16.76.1.',
            },
          };
      const respBody = Buffer.from(JSON.stringify(result.payload), 'utf8');
      const nowSecs = Math.floor(Date.now() / 1000);
      const respSig = signGatewayResponse(result.status, 'gw-ent-1', nowSecs, String(nonce), respBody, gatewayKeys.privateKey);
      res.writeHead(result.status, {
        'Content-Type': 'application/json',
        [HEADER_GATEWAY_KEY_ID]: 'gw-ent-1',
        [HEADER_TIMESTAMP]: String(nowSecs),
        [HEADER_NONCE]: String(nonce),
        [HEADER_SIGNATURE]: respSig,
      });
      res.end(respBody);
    });
  });

  const custodyServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.headers.authorization !== 'Bearer custody-test-secret') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const result = custodyHandler
        ? custodyHandler(req.url, parsed)
        : {
            status: 201,
            payload: {
              receipt_id: 'tsa-receipt-' + parsed.query_digest_hex.slice(0, 12),
              commitment_digest_hex: createHash('sha256').update(parsed.query_digest_hex).digest('hex'),
              created_at_unix: Math.floor(Date.now() / 1000),
              tsa_sealed: true,
              rekor_log_index: null,
              bitcoin_txid: null,
              bitcoin_confirmations: null,
            },
          };
      res.writeHead(result.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result.payload));
    });
  });

  await new Promise((resolve) => gwServer.listen(0, '127.0.0.1', resolve));
  await new Promise((resolve) => custodyServer.listen(0, '127.0.0.1', resolve));
  const gwPort = gwServer.address().port;
  const custodyPort = custodyServer.address().port;

  const envKeys = [
    'ARKHE_PIX_GATEWAY_URL',
    'ARKHE_PIX_GATEWAY_CLIENT_KEY_ID',
    'ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX',
    'ARKHE_PIX_GATEWAY_KEY_ID',
    'ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX',
    'ARKHE_CUSTODY_URL',
    'ARKHE_CUSTODY_BEARER_TOKEN',
  ];
  const prev = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
  process.env.ARKHE_PIX_GATEWAY_URL = `http://127.0.0.1:${gwPort}`;
  process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_ID = 'intra-ent-client';
  process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX = clientKeys.seedHex;
  process.env.ARKHE_PIX_GATEWAY_KEY_ID = 'gw-ent-1';
  process.env.ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX = gatewayKeys.pubHex;
  process.env.ARKHE_CUSTODY_URL = `http://127.0.0.1:${custodyPort}`;
  process.env.ARKHE_CUSTODY_BEARER_TOKEN = 'custody-test-secret';

  t.after(async () => {
    for (const k of envKeys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    await new Promise((resolve) => gwServer.close(resolve));
    await new Promise((resolve) => custodyServer.close(resolve));
  });
  return { gwUrl: process.env.ARKHE_PIX_GATEWAY_URL, custodyUrl: process.env.ARKHE_CUSTODY_URL };
}

function configureRegistry(t, answer = activeRegistry) {
  const previous = { key: process.env.ARKHE_SERPRO_CONSUMER_KEY, secret: process.env.ARKHE_SERPRO_CONSUMER_SECRET };
  process.env.ARKHE_SERPRO_CONSUMER_KEY = 'test-consumer-' + Math.random();
  process.env.ARKHE_SERPRO_CONSUMER_SECRET = 'test-secret';
  t.after(() => {
    if (previous.key === undefined) delete process.env.ARKHE_SERPRO_CONSUMER_KEY;
    else process.env.ARKHE_SERPRO_CONSUMER_KEY = previous.key;
    if (previous.secret === undefined) delete process.env.ARKHE_SERPRO_CONSUMER_SECRET;
    else process.env.ARKHE_SERPRO_CONSUMER_SECRET = previous.secret;
  });
  const realFetch = globalThis.fetch;
  return t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (typeof url === 'string' && url.startsWith('https://gateway.apiserpro.serpro.gov.br')) {
      assert.equal(options.redirect, 'error');
      assert.ok(options.signal);
      if (url === 'https://gateway.apiserpro.serpro.gov.br/token') return Response.json({ access_token: 'test-bearer' });
      assert.equal(url, 'https://gateway.apiserpro.serpro.gov.br/consulta-cnpj-df/v2/basica/11222333000181');
      return Response.json(answer);
    }
    return realFetch(url, options);
  });
}

async function request(path, role, data, source = origin, headers = {}) {
  const response = await handle(
    new Request(`${origin}/api/${path}`, {
      method: data === undefined ? 'GET' : 'POST',
      headers: { Origin: source, 'Content-Type': 'application/json', Cookie: cookies[role] || '', ...headers },
      ...(data === undefined ? {} : { body: JSON.stringify(data) }),
    }),
    path.split('/'),
  );
  return { status: response.status, value: await response.json(), response };
}

const configuration = { company: 'Empresa de teste', cnpj: '11.222.333/0001-81', cnae: '6201-5/01', sectorId: 'finance', departments: ['legal', 'engineering'], integrations: ['sso'] };

async function recordVerifiedRepresentation(role, preview, { kind = 'ECnpj', capacity = 'administrator' } = {}) {
  const docKinds = kind === 'PowerOfAttorney' ? ['constitution', 'identity', 'power-of-attorney'] : ['constitution', 'identity'];
  const documents = docKinds.map((k) => ({ kind: k, sha256: createHash('sha256').update('test fixture doc ' + k).digest('hex') }));
  const challenge = await request('enterprise/representation/challenge', role, {
    previewHash: preview.value.previewHash,
    kind,
    capacity: kind === 'PowerOfAttorney' ? 'attorney' : capacity,
    documents,
  });
  assert.equal(challenge.status, 200, challenge.value.error);
  const key = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem'));
  const signature = sign(null, Buffer.from(challenge.value.statement), key).toString('base64');
  const record = await request('enterprise/representation/record', role, {
    challengeId: challenge.value.id,
    signature,
    certificatePem: TEST_ECNPJ_PEM,
    intermediatePems: [],
  });
  assert.equal(record.status, 201, record.value.error);
  assert.equal(record.value.basis.powers_verified, true);
  assert.equal(record.value.basis.external_timestamp, true);
  assert.ok(record.value.basis.custody?.receipt_id);
  return record.value;
}

test('Enterprise: authenticated onboarding, verified ICP-Brasil + RFC 3161 representation and immutable profile', async (t) => {
  for (const role of ['owner', 'ownerB', 'author', 'reviewer']) {
    const login = await request('login', role, credentials.find((item) => item.email.startsWith(role + '@')));
    assert.equal(login.status, 200);
    cookies[role] = login.response.headers.get('set-cookie').split(';')[0];
  }

  await t.test('catalog requires session; changes require same origin', async () => {
    assert.equal((await request('enterprise')).status, 401);
    assert.equal((await request('enterprise/personas', 'author', { available: ['executive'], active: 'executive' }, 'https://evil.example')).status, 403);
    const result = await request('enterprise', 'author');
    assert.equal(result.value.sectors.length, 13);
    assert.equal(result.value.personas.length, 8);
    assert.equal(result.value.canConfigure, false);
    assert.equal(suggestSector('6511-1/01'), 'insurance');
    assert.equal(suggestSector('6201-5/01'), 'technology');
  });

  await t.test('GET /api/enterprise returns structured onboardingReadiness reflecting Serpro, gateway and custody configuration', async (t) => {
    const envKeys = [
      'ARKHE_SERPRO_CONSUMER_KEY',
      'ARKHE_SERPRO_CONSUMER_SECRET',
      'ARKHE_PIX_GATEWAY_URL',
      'ARKHE_PIX_GATEWAY_CLIENT_KEY_ID',
      'ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX',
      'ARKHE_PIX_GATEWAY_KEY_ID',
      'ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX',
      'ARKHE_CUSTODY_URL',
      'ARKHE_CUSTODY_BEARER_TOKEN',
    ];
    const prev = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
    t.after(() => {
      for (const k of envKeys) {
        if (prev[k] === undefined) delete process.env[k];
        else process.env[k] = prev[k];
      }
    });
    for (const k of envKeys) delete process.env[k];

    const noneConfigured = await request('enterprise', 'owner');
    assert.equal(noneConfigured.status, 200);
    assert.equal(noneConfigured.value.registryConfigured, false);
    assert.equal(noneConfigured.value.representationPolicy.gatewayConfigured, false);
    assert.equal(noneConfigured.value.representationPolicy.custodyConfigured, false);
    assert.equal(noneConfigured.value.representationPolicy.powersVerified, false);
    assert.equal(noneConfigured.value.onboardingReadiness.canCommit, false);
    assert.equal(noneConfigured.value.onboardingReadiness.mode, 'preview_only');
    assert.deepEqual(
      noneConfigured.value.onboardingReadiness.blockers.map((item) => item.code),
      ['serpro_unconfigured', 'gateway_unconfigured', 'custody_unconfigured'],
    );
    for (const blocker of noneConfigured.value.onboardingReadiness.blockers) {
      assert.equal(typeof blocker.title, 'string');
      assert.ok(blocker.title.length > 0);
      assert.equal(typeof blocker.detail, 'string');
      assert.ok(blocker.detail.length > 0);
    }

    await startComplianceMocks(t);
    const missingSerpro = await request('enterprise', 'owner');
    assert.equal(missingSerpro.value.registryConfigured, false);
    assert.equal(missingSerpro.value.representationPolicy.powersVerified, true);
    assert.equal(missingSerpro.value.onboardingReadiness.canCommit, false);
    assert.equal(missingSerpro.value.onboardingReadiness.mode, 'preview_only');
    assert.deepEqual(
      missingSerpro.value.onboardingReadiness.blockers.map((item) => item.code),
      ['serpro_unconfigured'],
    );

    configureRegistry(t);
    const allReady = await request('enterprise', 'owner');
    assert.equal(allReady.value.registryConfigured, true);
    assert.equal(allReady.value.representationPolicy.gatewayConfigured, true);
    assert.equal(allReady.value.representationPolicy.custodyConfigured, true);
    assert.equal(allReady.value.representationPolicy.powersVerified, true);
    assert.equal(allReady.value.onboardingReadiness.canCommit, true);
    assert.equal(allReady.value.onboardingReadiness.mode, 'ready');
    assert.deepEqual(allReady.value.onboardingReadiness.blockers, []);

    const savedCustodyUrl = process.env.ARKHE_CUSTODY_URL;
    delete process.env.ARKHE_CUSTODY_URL;
    const missingCustody = await request('enterprise', 'owner');
    assert.equal(missingCustody.value.onboardingReadiness.canCommit, false);
    assert.equal(missingCustody.value.onboardingReadiness.mode, 'preview_only');
    assert.deepEqual(
      missingCustody.value.onboardingReadiness.blockers.map((item) => item.code),
      ['custody_unconfigured'],
    );
    process.env.ARKHE_CUSTODY_URL = savedCustodyUrl;

    delete process.env.ARKHE_PIX_GATEWAY_URL;
    const missingGateway = await request('enterprise', 'owner');
    assert.equal(missingGateway.value.onboardingReadiness.canCommit, false);
    assert.equal(missingGateway.value.onboardingReadiness.mode, 'preview_only');
    assert.deepEqual(
      missingGateway.value.onboardingReadiness.blockers.map((item) => item.code),
      ['gateway_unconfigured'],
    );
  });

  await t.test('executive persona never grants owner privileges or changes another user', async () => {
    assert.equal((await request('enterprise/personas', 'author', { available: ['executive', 'audit'], active: 'executive', role: 'owner' })).status, 200);
    assert.equal((await request('enterprise', 'author')).value.preferences.active, 'executive');
    assert.equal((await request('enterprise', 'reviewer')).value.preferences.active, 'legal');
    assert.equal((await request('me', 'author')).value.role, 'author');
    assert.equal((await request('audit', 'author')).status, 403);
    assert.equal((await request('enterprise/preview', 'author', configuration)).status, 403);
    assert.equal((await request('enterprise/commit', 'reviewer', { confirm: true })).status, 403);
    assert.equal((await request('enterprise/personas', 'author', { available: [], active: 'legal' })).status, 400);
    assert.equal((await request('enterprise/personas', 'author', { available: ['legal'], active: 'owner' })).status, 400);
  });

  await t.test('validates company, CNPJ, CNAE, sector, departments and integrations', async () => {
    for (const invalid of [{ company: '' }, { cnpj: '11111111111111' }, { cnpj: '11222333000182' }, { cnae: '62' }, { sectorId: 'invalid' }, { departments: [] }, { integrations: ['unknown'] }]) {
      assert.equal((await request('enterprise/preview', 'owner', { ...configuration, ...invalid })).status, 400);
    }
    assert.equal((await request('enterprise', 'owner')).value.profile, null);
  });

  await t.test('GET /api/enterprise hydrates unexpired pendingPreview for owner only and clears it on commit', async () => {
    db().prepare('DELETE FROM enterprise_previews').run();
    const created = await request('enterprise/preview', 'owner', configuration);
    assert.equal(created.status, 200);

    const ownerState = await request('enterprise', 'owner');
    assert.equal(ownerState.status, 200);
    assert.deepEqual(ownerState.value.pendingPreview, created.value);

    const authorState = await request('enterprise', 'author');
    assert.equal(authorState.status, 200);
    assert.equal(authorState.value.pendingPreview, null);

    const otherOwnerState = await request('enterprise', 'ownerB');
    assert.equal(otherOwnerState.status, 200);
    assert.equal(otherOwnerState.value.pendingPreview, null);

    db().prepare('UPDATE enterprise_previews SET expires=?').run(Date.now() - 1000);
    const expiredState = await request('enterprise', 'owner');
    assert.equal(expiredState.status, 200);
    assert.equal(expiredState.value.pendingPreview, null);
    db().prepare('DELETE FROM enterprise_previews').run();
  });

  await t.test('commit requires exact, unexpired, owner-bound preview and acknowledgement', async () => {
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: 'fake', confirm: true })).status, 409);
    const first = await request('enterprise/preview', 'owner', configuration);
    assert.equal(first.status, 200);
    assert.equal(first.value.configuration.policyStatus, 'enforced');
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: first.value.previewHash })).status, 400);
    const second = await request('enterprise/preview', 'owner', { ...configuration, integrations: [] });
    assert.notEqual(first.value.previewHash, second.value.previewHash);
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: first.value.previewHash, confirm: true })).status, 409);
    db().prepare('UPDATE enterprise_previews SET expires=0').run();
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: second.value.previewHash, confirm: true })).status, 409);
  });

  await t.test('SelfDeclared and forged verification flags are rejected; compliance outages fail closed with HTTP 503', async (t) => {
    const alpha = await request('enterprise/preview', 'owner', { ...configuration, cnpj: '12.abc.345/01de-35' });
    assert.equal(alpha.status, 200);
    assert.equal(alpha.value.configuration.cnpj, '12ABC34501DE35');

    const p = await request('enterprise/preview', 'owner', { ...configuration, sectorId: 'finance' });
    // SelfDeclared is rejected.
    const docs = ['constitution', 'identity'].map((kind, i) => ({ kind, sha256: String(i + 1).repeat(64) }));
    assert.equal((await request('enterprise/representation/challenge', 'owner', { previewHash: p.value.previewHash, kind: 'SelfDeclared', capacity: 'administrator', documents: docs })).status, 403);
    // Forged representation_basis in commit is rejected.
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: p.value.previewHash, confirm: true, representation_basis: { kind: 'ECnpj', chain_verified: true, powers_verified: true } })).status, 403);

    // Disconnecting arkhe-pix-gateway or arkhe-custody fails closed with HTTP 503.
    const ch = await request('enterprise/representation/challenge', 'owner', { previewHash: p.value.previewHash, kind: 'ECnpj', capacity: 'administrator', documents: docs });
    assert.equal(ch.status, 200, ch.value.error);
    const key = readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'owner.private.pem'));
    const sig = sign(null, Buffer.from(ch.value.statement), key).toString('base64');

    delete process.env.ARKHE_PIX_GATEWAY_URL;
    assert.equal((await request('enterprise/representation/record', 'owner', { challengeId: ch.value.id, signature: sig, certificatePem: TEST_ECNPJ_PEM })).status, 503);
    assert.equal((await request('enterprise/commit', 'owner', { previewHash: p.value.previewHash, confirm: true, representationId: 'missing' })).status, 503);

    // Gateway reachable, but custody disconnected -> HTTP 503.
    await startComplianceMocks(t);
    process.env.ARKHE_CUSTODY_URL = 'http://127.0.0.1:1';
    assert.equal((await request('enterprise/representation/record', 'owner', { challengeId: ch.value.id, signature: sig, certificatePem: TEST_ECNPJ_PEM })).status, 503);
  });

  await t.test('preview idempotency replays exactly, rejects key reuse and replaced previews', async () => {
    const headers = { 'Idempotency-Key': 'preview-test-key-001' };
    const first = await request('enterprise/preview', 'owner', configuration, origin, headers);
    const retry = await request('enterprise/preview', 'owner', configuration, origin, headers);
    assert.deepEqual(retry.value, first.value);
    assert.equal((await request('enterprise/preview', 'owner', { ...configuration, company: 'Changed' }, origin, headers)).status, 409);
    await request('enterprise/preview', 'owner', { ...configuration, integrations: [] });
    assert.equal((await request('enterprise/preview', 'owner', configuration, origin, headers)).status, 409);
    assert.equal((await request('enterprise/preview', 'owner', configuration, origin, { 'Idempotency-Key': 'bad' })).status, 400);
    assert.equal((await request('metrics')).status, 401);
    assert.equal((await request('metrics', 'author')).status, 403);
    const metrics = await handle(new Request(origin + '/api/metrics', { headers: { Cookie: cookies.owner } }), ['metrics']);
    assert.equal(metrics.status, 200);
    assert.match(await metrics.text(), /arkhe_http_requests_total/);
    assert.equal((await request('ready')).status, 200);
    const marker = join(process.env.ARKHE_INTRA_DATA_DIR, 'draining-test');
    writeFileSync(marker, 'draining');
    process.env.ARKHE_DRAIN_FILE = marker;
    try {
      assert.equal((await request('ready')).status, 503);
      assert.equal((await request('health')).status, 200);
    } finally {
      delete process.env.ARKHE_DRAIN_FILE;
    }
  });

  await t.test('CNPJ gate fails closed without credentials and rejects mismatched, inactive or unavailable registry', async (t) => {
    await startComplianceMocks(t);
    delete process.env.ARKHE_SERPRO_CONSUMER_KEY;
    delete process.env.ARKHE_SERPRO_CONSUMER_SECRET;
    const preview = await request('enterprise/preview', 'owner', configuration);
    const recorded = await recordVerifiedRepresentation('owner', preview);
    const input = { previewHash: preview.value.previewHash, representationId: recorded.id, confirm: true };
    assert.equal((await request('enterprise/commit', 'owner', input)).status, 503);

    const fetchMock = configureRegistry(t);
    const realFetch = globalThis.fetch;
    for (const invalid of [{ ...activeRegistry, ni: '00000000000191' }, { ...activeRegistry, situacaoCadastral: { codigo: '8' } }, { ...activeRegistry, nomeEmpresarial: 'OUTRA EMPRESA' }, { ...activeRegistry, cnaePrincipal: { codigo: '6511101' } }]) {
      fetchMock.mock.mockImplementation(async (url, opts) => {
        if (typeof url === 'string' && url.startsWith('https://gateway.apiserpro.serpro.gov.br')) {
          return url.endsWith('/token') ? Response.json({ access_token: 'test-bearer' }) : Response.json(invalid);
        }
        return realFetch(url, opts);
      });
      assert.equal((await request('enterprise/commit', 'owner', input)).status, 422);
      assert.equal((await request('enterprise', 'owner')).value.profile, null);
    }
    for (const status of [401, 404, 429, 503]) {
      fetchMock.mock.mockImplementation(async (url, opts) => {
        if (typeof url === 'string' && url.startsWith('https://gateway.apiserpro.serpro.gov.br')) {
          return url.endsWith('/token') ? Response.json({ access_token: 'test-bearer' }) : Response.json({}, { status });
        }
        return realFetch(url, opts);
      });
      assert.equal((await request('enterprise/commit', 'owner', input)).status, status === 404 ? 422 : 503);
    }
    fetchMock.mock.mockImplementation(async (url, opts) => {
      if (typeof url === 'string' && url.startsWith('https://gateway.apiserpro.serpro.gov.br')) {
        throw new Error('private-secret-should-not-leak');
      }
      return realFetch(url, opts);
    });
    const unavailable = await request('enterprise/commit', 'owner', input);
    assert.equal(unavailable.status, 503);
    assert.doesNotMatch(unavailable.value.error, /private-secret/);
  });

  await t.test('regulated sector commit succeeds with verified e-CNPJ and RFC 3161 timestamp', async (t) => {
    await startComplianceMocks(t);
    configureRegistry(t);
    // Also verify health and government regulated sectors + PowerOfAttorney can record verified representation.
    for (const sectorId of ['health', 'government']) {
      const regPrev = await request('enterprise/preview', 'owner', { ...configuration, sectorId });
      assert.equal(regPrev.status, 200);
      const poaRec = await recordVerifiedRepresentation('owner', regPrev, { kind: 'PowerOfAttorney' });
      assert.equal(poaRec.basis.kind, 'PowerOfAttorney');
      assert.equal(poaRec.basis.powers_verified, true);
      assert.equal(poaRec.basis.external_timestamp, true);
    }

    // Concurrent commit on regulated sector `finance` with `phase: 'external'`.
    const a = await request('enterprise/preview', 'owner', { ...configuration, sectorId: 'finance' });
    const b = await request('enterprise/preview', 'ownerB', { ...configuration, sectorId: 'finance', integrations: [] });
    const repA = await recordVerifiedRepresentation('owner', a, { kind: 'ECnpj' });
    const repB = await recordVerifiedRepresentation('ownerB', b, { kind: 'ECnpj' });
    assert.notEqual(a.value.previewHash, b.value.previewHash);
    assert.equal(db().prepare('SELECT count(*) AS n FROM enterprise_previews').get().n, 2);

    const results = await Promise.all([
      request('enterprise/commit', 'owner', { previewHash: a.value.previewHash, representationId: repA.id, confirm: true }),
      request('enterprise/commit', 'ownerB', { previewHash: b.value.previewHash, representationId: repB.id, confirm: true }),
    ]);
    assert.deepEqual(results.map((result) => result.status).sort(), [201, 409]);
    const committed = results.find((result) => result.status === 201).value;
    assert.equal(committed.company, configuration.company);
    assert.equal(committed.sectorSnapshot.id, 'finance');
    assert.equal(committed.representation_basis.kind, 'ECnpj');
    assert.equal(committed.representation_basis.powers_verified, true);
    assert.equal(committed.representation_basis.external_timestamp, true);
    assert.ok(committed.representation_basis.custody.receipt_id.startsWith('tsa-receipt-'));

    const confirmedEvents = events().filter((row) => row.event.action === 'enterprise-profile-confirmed');
    assert.equal(confirmedEvents.length, 1);
    assert.equal(confirmedEvents[0].event.details.powersVerified, true);
    assert.equal(confirmedEvents[0].event.details.externalTimestamp, true);
    assert.equal(confirmedEvents[0].event.details.custodyReceiptId, committed.representation_basis.custody.receipt_id);
    assert.equal(auditIntegrity(), true);
    assert.equal((await request('enterprise', 'owner')).value.pendingPreview, null);
    assert.equal((await request('enterprise', 'ownerB')).value.pendingPreview, null);
    assert.throws(() => db().prepare('UPDATE enterprise_profile SET value=?').run('{}'), /immutable/);
    assert.throws(() => db().prepare('DELETE FROM enterprise_profile').run(), /immutable/);
  });
});

test('purgeExpiredEnterpriseRecords: purga determinística por TTL apenas nas tabelas mutáveis sem afetar registros ativos ou perfil imutável', () => {
  assert.equal(ENTERPRISE_TTL_MS, 15 * 60 * 1000);
  const cutoff = 1_800_000_000_000;
  const expiredAt = cutoff - 1;
  const exactBoundary = cutoff;
  const activeAt = cutoff + ENTERPRISE_TTL_MS;

  // Inicializa tabelas mutáveis e garante ambiente limpo para a asserção determinística
  purgeExpiredEnterpriseRecords(cutoff + ENTERPRISE_TTL_MS * 10);

  db()
    .prepare('INSERT INTO enterprise_previews(user_id, hash, value, expires) VALUES(?,?,?,?)')
    .run('ttl-expired-user', 'h-exp', '{}', expiredAt);
  db()
    .prepare('INSERT INTO enterprise_previews(user_id, hash, value, expires) VALUES(?,?,?,?)')
    .run('ttl-active-user', 'h-act', '{}', activeAt);

  db()
    .prepare('INSERT INTO enterprise_preview_requests(user_id, request_key, input_hash, response, expires) VALUES(?,?,?,?,?)')
    .run('ttl-expired-user', 'req-expired-key-0001', 'ih-exp', '{}', exactBoundary);
  db()
    .prepare('INSERT INTO enterprise_preview_requests(user_id, request_key, input_hash, response, expires) VALUES(?,?,?,?,?)')
    .run('ttl-active-user', 'req-active-key-00001', 'ih-act', '{}', activeAt);

  db()
    .prepare('INSERT INTO enterprise_representation_challenges(user_id, id, statement, expires) VALUES(?,?,?,?)')
    .run('ttl-expired-user', 'ch-exp', '{}', expiredAt);
  db()
    .prepare('INSERT INTO enterprise_representation_challenges(user_id, id, statement, expires) VALUES(?,?,?,?)')
    .run('ttl-active-user', 'ch-act', '{}', activeAt);

  const profileBefore = db().prepare('SELECT COUNT(*) AS n FROM enterprise_profile').get().n;
  const result = purgeExpiredEnterpriseRecords(cutoff);
  assert.equal(result.scope, 'enterprise-operational');
  assert.equal(result.policyStatus, 'enforced');
  assert.equal(result.executedAtMs, cutoff);
  assert.equal(result.totalDeleted, 3);
  assert.deepEqual(
    result.tables.map((t) => [t.table, t.deleted]),
    [
      ['enterprise_preview_requests', 1],
      ['enterprise_previews', 1],
      ['enterprise_representation_challenges', 1],
    ],
  );
  assert.match(result.digest, /^[a-f0-9]{64}$/);

  // Apenas registros ativos permanecem nas tabelas mutáveis
  assert.deepEqual(
    db().prepare('SELECT user_id FROM enterprise_previews ORDER BY user_id').all().map((r) => r.user_id),
    ['ttl-active-user'],
  );
  assert.deepEqual(
    db().prepare('SELECT user_id FROM enterprise_preview_requests ORDER BY user_id').all().map((r) => r.user_id),
    ['ttl-active-user'],
  );
  assert.deepEqual(
    db().prepare('SELECT user_id FROM enterprise_representation_challenges ORDER BY user_id').all().map((r) => r.user_id),
    ['ttl-active-user'],
  );
  // Tabela imutável enterprise_profile permanece intacta
  assert.equal(db().prepare('SELECT COUNT(*) AS n FROM enterprise_profile').get().n, profileBefore);

  // Segunda execução no mesmo instante é idempotente (0 linhas removidas)
  const second = purgeExpiredEnterpriseRecords(cutoff);
  assert.equal(second.totalDeleted, 0);

  // Limpeza determinística dos registros ativos do teste
  const cleanup = purgeExpiredEnterpriseRecords(activeAt);
  assert.equal(cleanup.totalDeleted, 3);
});

test('CNAE: ordered prefixes, overlapping rules, financial edge and explicit generic fallback', () => {
  assert.deepEqual(CNAE_PRIORITY.slice(0, 3).map((rule) => rule.prefix), ['65', '64', '66']);
  assert.equal(suggestSector('6499-9/99'), 'finance');
  assert.equal(suggestSector('6511-1/01'), 'insurance');
  assert.equal(suggestSector('6619-3/99'), 'finance');
  assert.equal(suggestSector('9999-9/99'), 'generic');
  assert.equal(suggestSector(''), 'generic');
  const overlapping = [{ prefix: '6', sectorId: 'first' }, { prefix: '64', sectorId: 'second' }, { prefix: '649', sectorId: 'third' }];
  assert.equal(resolveSector('6499-9/99', overlapping), 'first');
  assert.equal(resolveSector('6499-9/99', overlapping.toReversed()), 'third');
});

test('Enterprise: purgeExpiredEnterpriseRecords removes expired previews and challenges with deterministic receipt', () => {
  assert.deepEqual(
    enterpriseOperationalPolicies.map((p) => [p.table, p.policyStatus]),
    [
      ['enterprise_previews', 'enforced'],
      ['enterprise_preview_requests', 'enforced'],
      ['enterprise_representation_challenges', 'enforced'],
    ],
  );

  const conn = db();
  const nowMs = Date.UTC(2026, 11, 22, 12, 0, 0);
  const expiredMs = nowMs - 60_000;
  const activeMs = nowMs + 60_000;

  conn.prepare('DELETE FROM enterprise_previews').run();
  conn.prepare('DELETE FROM enterprise_preview_requests').run();
  conn.prepare('DELETE FROM enterprise_representation_challenges').run();

  conn
    .prepare('INSERT INTO enterprise_previews(user_id, hash, value, expires) VALUES(?,?,?,?)')
    .run('expired-owner', 'h-exp', JSON.stringify({ company: 'Exp', policyStatus: 'enforced' }), expiredMs);
  conn
    .prepare('INSERT INTO enterprise_previews(user_id, hash, value, expires) VALUES(?,?,?,?)')
    .run('active-owner', 'h-act', JSON.stringify({ company: 'Act', policyStatus: 'enforced' }), activeMs);

  conn
    .prepare('INSERT INTO enterprise_preview_requests(user_id, request_key, input_hash, response, expires) VALUES(?,?,?,?,?)')
    .run('expired-owner', 'req-expired-00000001', 'ih-exp', '{}', expiredMs);
  conn
    .prepare('INSERT INTO enterprise_preview_requests(user_id, request_key, input_hash, response, expires) VALUES(?,?,?,?,?)')
    .run('active-owner', 'req-active-00000001', 'ih-act', '{}', activeMs);

  conn
    .prepare('INSERT INTO enterprise_representation_challenges(user_id, id, statement, expires) VALUES(?,?,?,?)')
    .run('expired-owner', 'ch-exp', '{}', expiredMs);
  conn
    .prepare('INSERT INTO enterprise_representation_challenges(user_id, id, statement, expires) VALUES(?,?,?,?)')
    .run('active-owner', 'ch-act', '{}', activeMs);

  const receipt = purgeExpiredEnterpriseRecords(conn, nowMs);
  assert.equal(receipt.scope, 'enterprise-operational');
  assert.equal(receipt.policyStatus, 'enforced');
  assert.equal(receipt.executedAtMs, nowMs);
  assert.equal(receipt.totalDeleted, 3);
  assert.deepEqual(
    receipt.tables.map((t) => [t.table, t.deleted]),
    [
      ['enterprise_preview_requests', 1],
      ['enterprise_previews', 1],
      ['enterprise_representation_challenges', 1],
    ],
  );

  const expectedReceipt = buildPurgeReceipt({
    scope: 'enterprise-operational',
    policyStatus: 'enforced',
    nowMs,
    cutoffMs: nowMs,
    tables: receipt.tables,
  });
  assert.equal(receipt.digest, expectedReceipt.digest);
  assert.match(receipt.digest, /^[a-f0-9]{64}$/);

  assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM enterprise_previews').get().n, 1);
  assert.equal(conn.prepare('SELECT user_id FROM enterprise_previews').get().user_id, 'active-owner');
  assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM enterprise_preview_requests').get().n, 1);
  assert.equal(conn.prepare('SELECT user_id FROM enterprise_preview_requests').get().user_id, 'active-owner');
  assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM enterprise_representation_challenges').get().n, 1);
  assert.equal(conn.prepare('SELECT user_id FROM enterprise_representation_challenges').get().user_id, 'active-owner');

  const secondReceipt = purgeExpiredEnterpriseRecords(conn, nowMs);
  assert.equal(secondReceipt.totalDeleted, 0);
  assert.notEqual(secondReceipt.digest, receipt.digest);
});

test('buildPurgeReceipt enforces NFC-JCS canonicalization, rejects NaN/negative counts and unknown keys', () => {
  const nfcScope = 'escopo-caf\u00e9';
  const nfdScope = 'escopo-cafe\u0301';
  const nowMs = Date.UTC(2026, 11, 22, 15, 0, 0);

  // 1. Equivalência de hash NFC vs. NFD em sha256Canonical() e buildPurgeReceipt()
  assert.equal(
    sha256Canonical({ ['caf\u00e9']: 'a\u00e7\u00e3o', b: 1 }),
    sha256Canonical({ ['cafe\u0301']: 'ac\u0327a\u0303o', b: 1 }),
  );
  const receiptNfc = buildPurgeReceipt({
    scope: nfcScope,
    nowMs,
    tables: [
      { table: 'a_table', deleted: 2, anonymized: 0, shredded: 0 },
      { table: 'Z_table', deleted: 1, anonymized: 0, shredded: 0 },
    ],
  });
  const receiptNfd = buildPurgeReceipt({
    scope: nfdScope,
    nowMs,
    tables: [
      { table: 'Z_table', deleted: 1, anonymized: 0, shredded: 0 },
      { table: 'a_table', deleted: 2, anonymized: 0, shredded: 0 },
    ],
  });
  assert.equal(receiptNfc.scope, nfcScope);
  assert.equal(receiptNfd.scope, nfcScope);
  assert.equal(receiptNfc.digest, receiptNfd.digest);
  // Ordenação determinística por code units UTF-16 ('Z' 0x5A < 'a' 0x61), nunca localeCompare
  assert.deepEqual(
    receiptNfc.tables.map((entry) => entry.table),
    ['Z_table', 'a_table'],
  );

  // 2. Rejeição fail-closed de colisão de chaves pós-NFC
  assert.throws(
    () => sha256Canonical({ ['caf\u00e9']: 1, ['cafe\u0301']: 2 }),
    /colisão de chaves pós-NFC/i,
  );
  assert.throws(
    () => canonicalizeJcsValue({ ['caf\u00e9']: 1, ['cafe\u0301']: 2 }),
    /colisão de chaves pós-NFC/i,
  );

  // 3. Rejeição fail-closed de NaN, ±Infinity, tipos não-JSON e contadores inválidos
  for (const invalidValue of [NaN, Infinity, -Infinity, undefined, 1n, Symbol('x'), () => {}]) {
    assert.throws(() => sha256Canonical(invalidValue), /FAIL_CLOSED/);
    assert.throws(() => sha256Canonical({ nested: invalidValue }), /FAIL_CLOSED/);
  }
  for (const invalidEntry of [
    { table: 'enterprise_previews', deleted: -1 },
    { table: 'enterprise_previews', deleted: NaN },
    { table: 'enterprise_previews', deleted: Infinity },
    { table: 'enterprise_previews', deleted: 1.5 },
    { table: 'enterprise_previews', deleted: '1' },
    { table: 'enterprise_previews', deleted: null },
    { table: 'enterprise_previews', deleted: undefined },
    { table: 'enterprise_previews', deleted: 0, anonymized: -1 },
    { table: 'enterprise_previews', deleted: 0, shredded: NaN },
  ]) {
    assert.throws(
      () => buildPurgeReceipt({ scope: 'enterprise-operational', nowMs, tables: [invalidEntry] }),
      /FAIL_CLOSED/,
    );
  }

  // 4. Rejeição fail-closed de chaves desconhecidas e placeholders em buildPurgeReceipt() e tables
  assert.throws(
    () =>
      buildPurgeReceipt({
        scope: 'enterprise-operational',
        nowMs,
        tables: [],
        unknownKey: 'forged',
      }),
    /chave desconhecida/i,
  );
  assert.throws(
    () =>
      buildPurgeReceipt({
        scope: 'enterprise-operational',
        nowMs,
        tables: [{ table: 'enterprise_previews', deleted: 1, placeholder: true }],
      }),
    /chave desconhecida/i,
  );
  assert.throws(
    () =>
      buildPurgeReceipt({
        scope: 'TODO',
        nowMs,
        tables: [],
      }),
    /placeholder/i,
  );

  // 5. Rejeição fail-closed de surrogates UTF-16 isolados (U+D800..U+DFFF) em assertWellFormedUtf8String,
  //    canonicalizeJcsValue, sha256Canonical, assertClosedKeys e buildPurgeReceipt antes de NFC/JCS
  const loneSurrogates = [
    '\ud800',
    '\udfff',
    'prefix-\ud800',
    '\udfff-suffix',
    'prefix-\ud800-suffix',
    'prefix-\udfff-suffix',
    '\udfff\ud800',
  ];
  for (const malformed of loneSurrogates) {
    assert.throws(() => assertWellFormedUtf8String(malformed), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => assertWellFormedUtf8String(malformed, 'teste'), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => canonicalizeJcsValue(malformed), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => canonicalizeJcsValue({ [malformed]: 'ok' }), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => canonicalizeJcsValue({ key: malformed }), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => sha256Canonical({ [malformed]: 1 }), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => sha256Canonical({ key: malformed }), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(() => assertClosedKeys({ [malformed]: 1 }, [malformed]), /FAIL_CLOSED[\s\S]*surrogate/i);
    assert.throws(
      () => assertClosedKeys({ [malformed]: 1 }, ['scope'], 'teste'),
      /FAIL_CLOSED[\s\S]*surrogate/i,
    );
    assert.throws(
      () =>
        buildPurgeReceipt({
          scope: `enterprise-${malformed}`,
          nowMs,
          tables: [],
        }),
      /FAIL_CLOSED[\s\S]*surrogate/i,
    );
    assert.throws(
      () =>
        buildPurgeReceipt({
          scope: 'enterprise-operational',
          nowMs,
          tables: [{ table: `tbl_${malformed}`, deleted: 0 }],
        }),
      /FAIL_CLOSED[\s\S]*surrogate/i,
    );
  }
  // Pares surrogates válidos (plano suplementar Unicode, ex.: U+1F600) permanecem aceitos no pipeline UTF-8 -> NFC -> JCS
  assert.equal(assertWellFormedUtf8String('escopo-ok-\uD83D\uDE00', 'teste'), 'escopo-ok-😀');
  assert.equal(assertWellFormedUtf8String('ok-\ud83d\ude00'), 'ok-\ud83d\ude00');
  assert.equal(canonicalizeJcsValue('ok-\ud83d\ude00'), 'ok-\ud83d\ude00');
  assert.match(sha256Canonical({ emoji: '😀' }), /^[a-f0-9]{64}$/);
});

test('enterprise tables caches schema DDL per connection and handles rollback', () => {
  assert.equal(enterpriseTables, tables);
  const instrument = (conn) => {
    const counts = { ddl: 0, pragmaTableInfo: 0 };
    const origExec = conn.exec.bind(conn);
    const origPrepare = conn.prepare.bind(conn);
    conn.exec = (sql, ...args) => {
      if (/\b(?:CREATE\s+(?:TABLE|TRIGGER|INDEX)|ALTER\s+TABLE)\b/i.test(sql)) counts.ddl += 1;
      return origExec(sql, ...args);
    };
    conn.prepare = (sql, ...args) => {
      if (/PRAGMA\s+table_info/i.test(sql)) counts.pragmaTableInfo += 1;
      return origPrepare(sql, ...args);
    };
    return { counts, reset: () => { counts.ddl = 0; counts.pragmaTableInfo = 0; } };
  };

  const conn = new DatabaseSync(':memory:');
  const conn2 = new DatabaseSync(':memory:');
  const txConn = new DatabaseSync(':memory:');
  try {
    // 1. Primeira inicialização executa DDL; chamadas repetidas na mesma conexão são no-op
    const spy = instrument(conn);
    tables(conn);
    assert.ok(spy.counts.ddl > 0, 'primeira inicialização deve executar DDL');

    spy.reset();
    tables(conn);
    enterpriseTables(conn);
    assert.equal(spy.counts.ddl, 0, 'chamadas repetidas na mesma conexão não devem reexecutar DDL');
    assert.equal(spy.counts.pragmaTableInfo, 0);

    // 2. Conexão singleton db() já inicializada não reexecuta DDL em chamadas de purgeExpiredEnterpriseRecords
    tables();
    const singleton = db();
    const origSingletonExec = singleton.exec;
    const origSingletonPrepare = singleton.prepare;
    const singletonSpy = instrument(singleton);
    try {
      purgeExpiredEnterpriseRecords(singleton, Date.now());
      purgeExpiredEnterpriseRecords(singleton, Date.now());
      assert.equal(singletonSpy.counts.ddl, 0, 'purgeExpiredEnterpriseRecords não deve reexecutar DDL em conexão já inicializada');
    } finally {
      singleton.exec = origSingletonExec;
      singleton.prepare = origSingletonPrepare;
    }

    // 3. Nova conexão independente ainda inicializa o schema normalmente
    const spy2 = instrument(conn2);
    tables(conn2);
    assert.ok(spy2.counts.ddl > 0, 'nova conexão independente deve inicializar o schema');
    const entTables = conn2
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'enterprise_%' ORDER BY name")
      .all()
      .map((r) => r.name);
    assert.deepEqual(entTables, [
      'enterprise_personas',
      'enterprise_preview_requests',
      'enterprise_previews',
      'enterprise_profile',
      'enterprise_representation_challenges',
    ]);

    // 4. Transação revertida (ROLLBACK) não envenena o cache de runSchemaInitOnce
    txConn.exec('BEGIN IMMEDIATE');
    assert.equal(txConn.isTransaction, true);
    tables(txConn);
    txConn.exec('ROLLBACK');
    assert.equal(txConn.isTransaction, false);
    const afterRollback = txConn
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'enterprise_%'")
      .all();
    assert.equal(afterRollback.length, 0, 'ROLLBACK deve desfazer DDL criada dentro da transação');

    const txSpy = instrument(txConn);
    tables(txConn);
    assert.ok(txSpy.counts.ddl > 0, 'após ROLLBACK, próxima chamada fora da transação deve reinicializar o schema');
    assert.equal(
      txConn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='enterprise_profile'").all().length,
      1,
    );
    txSpy.reset();
    tables(txConn);
    assert.equal(txSpy.counts.ddl, 0);
  } finally {
    conn.close();
    conn2.close();
    txConn.close();
  }
});
