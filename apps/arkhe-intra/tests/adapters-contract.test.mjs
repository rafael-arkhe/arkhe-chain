import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  blake3Hex,
  computeRequestDigest,
  signGatewayResponse,
  HttpPixGatewayClient,
  ComplianceServiceError,
  validatePixVerifier,
  validateRepresentationVerifier,
  HEADER_CLIENT_KEY_ID,
  HEADER_GATEWAY_KEY_ID,
  HEADER_TIMESTAMP,
  HEADER_NONCE,
  HEADER_SIGNATURE,
} from '../lib/pix-gateway-client.mjs';
import {
  HttpCustodyClient,
  CustodyServiceError,
  validateTimestampSealer,
} from '../lib/custody-client.mjs';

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

test('pure-JS BLAKE3 matches official test vectors across single-chunk and multi-chunk inputs', () => {
  // Official BLAKE3 test vectors: "", "abc", and 2048 sequential bytes (0..250 repeating).
  assert.equal(blake3Hex(Buffer.alloc(0)), 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');
  assert.equal(blake3Hex(Buffer.from('abc')), '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');
  const seq = Buffer.alloc(2048);
  for (let i = 0; i < seq.length; i += 1) seq[i] = i % 251;
  assert.equal(blake3Hex(seq), 'e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a');
});

async function startSignedGatewayServer(handler) {
  const clientKeys = makeEd25519KeypairHex();
  const gatewayKeys = makeEd25519KeypairHex();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const clientKeyId = req.headers[HEADER_CLIENT_KEY_ID.toLowerCase()];
      const ts = req.headers[HEADER_TIMESTAMP.toLowerCase()];
      const nonce = req.headers[HEADER_NONCE.toLowerCase()];
      const sig = req.headers[HEADER_SIGNATURE.toLowerCase()];
      const digest = computeRequestDigest(req.method, req.url, String(clientKeyId), Number(ts), String(nonce), body);
      const sigOk = verify(null, digest, clientKeys.publicKey, Buffer.from(String(sig), 'base64url'));
      if (!sigOk) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad client signature' }));
        return;
      }
      const { status, payload, tamperSignature = false } = handler(req.url, JSON.parse(body.toString('utf8')));
      const respBody = Buffer.from(JSON.stringify(payload), 'utf8');
      const nowSecs = Math.floor(Date.now() / 1000);
      let respSig = signGatewayResponse(status, 'gw-contract-1', nowSecs, String(nonce), respBody, gatewayKeys.privateKey);
      if (tamperSignature) {
        const tampered = Buffer.from(respSig, 'base64url');
        tampered[0] ^= 0xff;
        respSig = tampered.toString('base64url');
      }
      res.writeHead(status, {
        'Content-Type': 'application/json',
        [HEADER_GATEWAY_KEY_ID]: 'gw-contract-1',
        [HEADER_TIMESTAMP]: String(nowSecs),
        [HEADER_NONCE]: String(nonce),
        [HEADER_SIGNATURE]: respSig,
      });
      res.end(respBody);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    clientKeys,
    gatewayKeys,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function startCustodyServer(expectedBearer, handler) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${expectedBearer}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      const { status, payload } = handler(req.url, JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

const VALID_E2EID = 'E1234567820261215120000000000001';
const UNSETTLED_E2EID = 'E1234567820261215120000000000002';
const SAMPLE_CERT_PEM = '-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n';
const SAMPLE_CERT_SHA = 'a'.repeat(64);
const SAMPLE_PUB_SHA = 'b'.repeat(64);

function runPixVerifierContract(label, makeImpl) {
  test(`PixVerifier contract [${label}]`, async (t) => {
    const { verifier, teardown } = await makeImpl();
    t.after(teardown);
    validatePixVerifier(verifier);

    const settled = await verifier.verifySettlement({ endToEndId: VALID_E2EID, tenantId: '11222333000181' });
    assert.equal(settled.settled, true);
    assert.equal(settled.endToEndId, VALID_E2EID);
    assert.equal(settled.valor, '150.00');

    const unsettled = await verifier.verifySettlement({ endToEndId: UNSETTLED_E2EID, tenantId: '11222333000181' });
    assert.equal(unsettled.settled, false);
  });
}

function runRepresentationVerifierContract(label, makeImpl) {
  test(`RepresentationVerifier contract [${label}]`, async (t) => {
    const { verifier, teardown } = await makeImpl();
    t.after(teardown);
    validateRepresentationVerifier(verifier);

    const ok = await verifier.verifyRepresentation({
      kind: 'ECnpj',
      certificatePem: SAMPLE_CERT_PEM,
      intermediatePems: [],
      cnpj: '11222333000181',
    });
    assert.equal(ok.verified, true);
    assert.equal(ok.chain_checked, true);
    assert.equal(ok.policy_oid_prefix, '2.16.76.1.');
  });
}

function runTimestampSealerContract(label, makeImpl) {
  test(`TimestampSealer contract [${label}]`, async (t) => {
    const { sealer, teardown } = await makeImpl();
    t.after(teardown);
    validateTimestampSealer(sealer);

    const receipt = await sealer.sealDigest({
      queryDigestHex: '1'.repeat(64),
      answerDigestHex: '2'.repeat(64),
      evidenceIds: ['repr-1'],
      mmrRootHex: '3'.repeat(64),
      snapshotCheckpoint: { tenant_id: '11222333000181', snapshot_id: 'snap-1', leaf_count: 1, issued_at: 1700000000 },
      tenantId: '11222333000181',
    });
    assert.equal(receipt.tsa_sealed, true);
    assert.ok(typeof receipt.receipt_id === 'string' && receipt.receipt_id.length > 0);
    assert.match(receipt.commitment_digest_hex, /^[a-f0-9]{64}$/);
  });
}

// 1. Fake in-memory test doubles
runPixVerifierContract('fake-double', async () => ({
  verifier: {
    async verifySettlement({ endToEndId }) {
      if (endToEndId === VALID_E2EID) {
        return { settled: true, refunded: false, endToEndId, valor: '150.00', horario: '2026-12-15T10:00:00Z' };
      }
      return { settled: false, endToEndId };
    },
  },
  teardown: () => {},
}));

runRepresentationVerifierContract('fake-double', async () => ({
  verifier: {
    async verifyRepresentation({ kind, cnpj }) {
      return {
        verified: true,
        kind,
        cnpj,
        certificate_sha256: SAMPLE_CERT_SHA,
        public_key_sha256: SAMPLE_PUB_SHA,
        chain_checked: true,
        revocation_good_until: Math.floor(Date.now() / 1000) + 3600,
        valid_from: Math.floor(Date.now() / 1000) - 600,
        valid_until: Math.floor(Date.now() / 1000) + 86400,
        policy_oid_prefix: '2.16.76.1.',
      };
    },
  },
  teardown: () => {},
}));

runTimestampSealerContract('fake-double', async () => ({
  sealer: {
    async sealDigest({ queryDigestHex }) {
      return {
        receipt_id: 'custody-fake-001',
        commitment_digest_hex: createHash('sha256').update(queryDigestHex).digest('hex'),
        created_at_unix: Math.floor(Date.now() / 1000),
        tsa_sealed: true,
        rekor_log_index: null,
        bitcoin_txid: null,
        bitcoin_confirmations: null,
      };
    },
  },
  teardown: () => {},
}));

// 2. Real HTTP adapters against live signed HTTP test servers
runPixVerifierContract('HttpPixGatewayClient', async () => {
  const srv = await startSignedGatewayServer((path, body) => {
    assert.equal(path, '/v1/pix/settlement');
    if (body.end_to_end_id === VALID_E2EID) {
      return {
        status: 200,
        payload: { endToEndId: VALID_E2EID, valor: '150.00', horario: '2026-12-15T10:00:00Z', devolucoes: [] },
      };
    }
    return { status: 404, payload: { error: 'not found' } };
  });
  const verifier = new HttpPixGatewayClient({
    baseUrl: srv.baseUrl,
    clientKeyId: 'intra-node-1',
    clientSigningKeyHex: srv.clientKeys.seedHex,
    gatewayKeyId: 'gw-contract-1',
    gatewayPublicKeyHex: srv.gatewayKeys.pubHex,
    certificateSha256: 'c'.repeat(64),
  });
  return { verifier, teardown: srv.close };
});

runRepresentationVerifierContract('HttpPixGatewayClient', async () => {
  const srv = await startSignedGatewayServer((path, body) => {
    assert.equal(path, '/v1/icp-brasil/verify');
    return {
      status: 200,
      payload: {
        verified: true,
        kind: body.kind,
        cnpj: body.cnpj,
        certificate_sha256: SAMPLE_CERT_SHA,
        public_key_sha256: SAMPLE_PUB_SHA,
        chain_checked: true,
        revocation_good_until: Math.floor(Date.now() / 1000) + 3600,
        valid_from: Math.floor(Date.now() / 1000) - 600,
        valid_until: Math.floor(Date.now() / 1000) + 86400,
        policy_oid_prefix: '2.16.76.1.',
      },
    };
  });
  const verifier = new HttpPixGatewayClient({
    baseUrl: srv.baseUrl,
    clientKeyId: 'intra-node-1',
    clientSigningKeyHex: srv.clientKeys.seedHex,
    gatewayKeyId: 'gw-contract-1',
    gatewayPublicKeyHex: srv.gatewayKeys.pubHex,
    certificateSha256: 'c'.repeat(64),
  });
  return { verifier, teardown: srv.close };
});

runTimestampSealerContract('HttpCustodyClient', async () => {
  const srv = await startCustodyServer('test-custody-token', (path, body) => {
    assert.equal(path, '/v1/custody/commit');
    return {
      status: 201,
      payload: {
        receipt_id: 'custody-live-001',
        commitment_digest_hex: createHash('sha256').update(body.query_digest_hex).digest('hex'),
        created_at_unix: Math.floor(Date.now() / 1000),
        tsa_sealed: true,
        rekor_log_index: null,
        bitcoin_txid: null,
        bitcoin_confirmations: null,
      },
    };
  });
  const sealer = new HttpCustodyClient({
    baseUrl: srv.baseUrl,
    bearerToken: 'test-custody-token',
  });
  return { sealer, teardown: srv.close };
});

test('HttpPixGatewayClient fails closed with 503 on tampered gateway signature', async (t) => {
  const srv = await startSignedGatewayServer(() => ({
    status: 200,
    payload: { endToEndId: VALID_E2EID, valor: '10.00', horario: '2026-12-15T10:00:00Z', devolucoes: [] },
    tamperSignature: true,
  }));
  t.after(srv.close);
  const client = new HttpPixGatewayClient({
    baseUrl: srv.baseUrl,
    clientKeyId: 'intra-node-1',
    clientSigningKeyHex: srv.clientKeys.seedHex,
    gatewayKeyId: 'gw-contract-1',
    gatewayPublicKeyHex: srv.gatewayKeys.pubHex,
    certificateSha256: 'c'.repeat(64),
  });
  await assert.rejects(
    () => client.verifySettlement({ endToEndId: VALID_E2EID, tenantId: '11222333000181' }),
    (err) => err instanceof ComplianceServiceError && err.status === 503,
  );
});

test('HttpCustodyClient fails closed with 503 when tsa_sealed is false or service returns 503', async (t) => {
  const srv = await startCustodyServer('secret-bearer', () => ({
    status: 201,
    payload: {
      receipt_id: 'unsealed-1',
      commitment_digest_hex: '4'.repeat(64),
      created_at_unix: 1700000000,
      tsa_sealed: false,
    },
  }));
  t.after(srv.close);
  const client = new HttpCustodyClient({ baseUrl: srv.baseUrl, bearerToken: 'secret-bearer' });
  await assert.rejects(
    () => client.sealDigest({
      queryDigestHex: '1'.repeat(64),
      answerDigestHex: '2'.repeat(64),
      evidenceIds: ['e1'],
      mmrRootHex: '3'.repeat(64),
      snapshotCheckpoint: { tenant_id: 't1' },
    }),
    (err) => err instanceof CustodyServiceError && err.status === 503,
  );
});

test('usf.telemetry.agi-studio.v2 shared JSON fixture parity (arkhe-ui <-> arkhe-intra) and O-06/step-2 fail-closed guard', async () => {
  const agi = await import('../lib/usf-agi-contract.ts');
  const here = dirname(fileURLToPath(import.meta.url));
  const fixtureRaw = readFileSync(join(here, 'fixtures/usf-agi-studio.v2.fixture.json'), 'utf8');
  const fixtureNowUtc = '2026-12-28T03:05:00Z';

  const evalV2 = agi.evaluateUsfAgiTelemetryJson(fixtureRaw, fixtureNowUtc, 'fixture:v2');
  assert.equal(evalV2.status, 'VERIFIED', evalV2.reason_pt_br);
  assert.equal(evalV2.snapshot?.schema_version, agi.SCHEMA_USF_AGI_TELEMETRY_V2);
  assert.equal(evalV2.snapshot?.governance.guardian_triumvirate.alpha.guardian_id, 'warden-alpha-01');
  assert.equal(evalV2.snapshot?.governance.guardian_triumvirate.divergence_detected, true);
  assert.equal(evalV2.snapshot?.governance.l8_authority.graduated_response_stage, 2);
  assert.equal(evalV2.snapshot?.governance.l10_federation.quorum_required, 4);
  assert.equal(evalV2.snapshot?.governance.l10_federation.quorum_total, 7);
  assert.equal(evalV2.snapshot?.governance.model_promotion_guard.o06_passed_48_of_48, true);
  assert.equal(evalV2.snapshot?.governance.model_promotion_guard.freeze_gate_authorized, false);

  // Legacy divergent v1 schema must fail closed as INVALID
  const legacyV1Raw = fixtureRaw.replace(
    '"schema_version": "usf.telemetry.agi-studio.v2"',
    '"schema_version": "usf.telemetry.agi-studio.v1"',
  );
  const evalLegacy = agi.evaluateUsfAgiTelemetryJson(legacyV1Raw, fixtureNowUtc, 'fixture:v1');
  assert.equal(evalLegacy.status, 'INVALID');
  assert.equal(evalLegacy.snapshot, null);

  const { current_hash, candidate_hash } = evalV2.snapshot.governance.model_promotion_guard;
  // Blocking agi-model-promotion without O-06 48/48 or without Step 2 confirmation
  const noO06 = agi.validateAgiModelPromotion({
    modelId: 'arkhe-nc1-candidate-v4',
    operation: 'promote',
    expressivity: 'NC1',
    pendingGatesCount: 0,
    freezeGateStatus: 'AUTHORIZED',
    evidenceDigest: candidate_hash,
    currentHash: current_hash,
    candidateHash: candidate_hash,
    o06Passed48Of48: false,
    freezeGateAuthorized: true,
    step2Confirmed: true,
  });
  assert.equal(noO06.allowed, false);
  assert.equal(noO06.verdict, 'BLOCKED_FAIL_CLOSED');

  const noStep2 = agi.validateAgiModelPromotion({
    modelId: 'arkhe-nc1-candidate-v4',
    operation: 'promote',
    expressivity: 'NC1',
    pendingGatesCount: 0,
    freezeGateStatus: 'AUTHORIZED',
    evidenceDigest: candidate_hash,
    currentHash: current_hash,
    candidateHash: candidate_hash,
    o06Passed48Of48: true,
    freezeGateAuthorized: true,
    step2Confirmed: false,
  });
  assert.equal(noStep2.allowed, false);
  assert.equal(noO06.blockedByO06Gate, true);
  assert.equal(noO06.hashDiff.status, 'CHANGED');
  assert.equal(noStep2.blockedByO06Gate, false);
  assert.equal(noStep2.hashDiff.status, 'CHANGED');

  assert.equal(agi.computeUsfAgiModelHashDiff(current_hash, current_hash).status, 'UNCHANGED');
  assert.equal(agi.computeUsfAgiModelHashDiff(null, candidate_hash).status, 'NEW_PIN');
  assert.equal(
    agi.computeUsfAgiModelHashDiff(current_hash, `sha256:${'0'.repeat(64)}`).status,
    'INVALID_CANDIDATE',
  );

  // Consumer check: Modal 4 (agi-model-promotion) must enforce 2-step ConfirmDialog + O-06 + hash diff
  const agiStudioSrc = readFileSync(join(here, '../components/usf-agi-studio.tsx'), 'utf8');
  assert.ok(
    agiStudioSrc.includes('id="agi-model-promotion-confirm-dialog"'),
    'usf-agi-studio.tsx deve montar ConfirmDialog 2 etapas para agi-model-promotion',
  );
  assert.ok(
    agiStudioSrc.includes('data-testid="agi-promo-o06-status"'),
    'usf-agi-studio.tsx deve exibir estado do gate O-06 (48/48) em Modal 4',
  );
  assert.ok(
    agiStudioSrc.includes('data-testid="agi-promo-hash-diff"'),
    'usf-agi-studio.tsx deve exibir diff de hash SHA-256 em Modal 4',
  );
  assert.ok(
    agiStudioSrc.includes('computeUsfAgiModelHashDiff'),
    'usf-agi-studio.tsx deve consumir computeUsfAgiModelHashDiff no Modal 4',
  );
  assert.ok(
    agiStudioSrc.includes('onConfirm={handleConfirmPromotionStep2}'),
    'ConfirmDialog de Modal 4 deve delegar validação final a handleConfirmPromotionStep2',
  );
});

test('FC-07 / ADV-SA-09: rejeita payloads econômicos (vuRjRlhmN9M, billing, DePIN) com vote_weight != 0 em L7, L10 Quórum e ModelRegistry com ECON_ISOLATION_VIOLATION e peso efetivo 0', async () => {
  const agi = await import('../lib/usf-agi-contract.ts');
  const here = dirname(fileURLToPath(import.meta.url));
  const fixtureRaw = readFileSync(join(here, 'fixtures/usf-agi-studio.v2.fixture.json'), 'utf8');
  const fixtureNowUtc = '2026-12-28T03:05:00Z';
  const baseEval = agi.evaluateUsfAgiTelemetryJson(fixtureRaw, fixtureNowUtc, 'fixture:fc07');
  assert.equal(baseEval.status, 'VERIFIED');
  assert.ok(baseEval.snapshot);

  const { current_hash, candidate_hash } = baseEval.snapshot.governance.model_promotion_guard;

  const adversarialPayloads = [
    {
      origin: agi.ECON_BILLING_ORIGIN_LOOP,
      source_ref: 'inv-vuRjRlhmN9M-2027-01',
      isolation_tag: agi.ECON_ISOLATION_TAG,
      vote_weight: 50,
      requested_governance_influence: true,
    },
    {
      origin: 'billing',
      source_ref: 'stripe-enterprise-sub-42',
      isolation_tag: null,
      vote_weight: 10,
      requested_governance_influence: true,
    },
    {
      origin: 'depin_job',
      source_ref: 'depin-gpu-job-09',
      isolation_tag: 'DEPIN_STAKE',
      vote_weight: 3,
      requested_governance_influence: true,
    },
    {
      origin: 'stake_payment',
      source_ref: 'stake-tx-0xbeef',
      isolation_tag: agi.ECON_ISOLATION_TAG,
      vote_weight: 1000,
      requested_governance_influence: true,
    },
  ];

  for (const payload of adversarialPayloads) {
    // 1. ModelRegistry (mesmo com O-06 48/48, Freeze Gate autorizado e etapa 2 confirmada)
    const mrRes = agi.validateAgiModelPromotion({
      modelId: 'arkhe-nc1-candidate-v4',
      operation: 'promote',
      expressivity: 'NC1',
      pendingGatesCount: 0,
      freezeGateStatus: 'AUTHORIZED',
      evidenceDigest: candidate_hash,
      currentHash: current_hash,
      candidateHash: candidate_hash,
      o06Passed48Of48: true,
      freezeGateAuthorized: true,
      step2Confirmed: true,
      economicPayload: payload,
    });
    assert.equal(mrRes.allowed, false);
    assert.equal(mrRes.verdict, 'BLOCKED_FAIL_CLOSED');
    assert.equal(mrRes.errorCode, agi.ECON_ISOLATION_VIOLATION_CODE);
    assert.equal(mrRes.effectiveVoteWeight, 0);
    assert.ok(mrRes.errors.some((e) => e.includes('ECON_ISOLATION_VIOLATION')));

    // 2. Receptor L7 Guardian Triumvirate
    const l7Res = agi.admitL7GuardianGovernancePayload(
      baseEval.snapshot.governance.guardian_triumvirate,
      payload,
    );
    assert.equal(l7Res.allowed, false);
    assert.equal(l7Res.verdict, 'BLOCKED_FAIL_CLOSED');
    assert.equal(l7Res.error_code, agi.ECON_ISOLATION_VIOLATION_CODE);
    assert.equal(l7Res.effective_vote_weight, 0);

    // 3. Receptor L10 Quórum Federado
    const l10Res = agi.admitL10QuorumGovernancePayload(
      baseEval.snapshot.governance.l10_federation,
      payload,
    );
    assert.equal(l10Res.allowed, false);
    assert.equal(l10Res.verdict, 'BLOCKED_FAIL_CLOSED');
    assert.equal(l10Res.error_code, agi.ECON_ISOLATION_VIOLATION_CODE);
    assert.equal(l10Res.effective_vote_weight, 0);
  }

  // 4. Injeção direta de nó econômico (vuRjRlhmN9M) ou vote_weight no JSON de telemetria L10/L7
  const injectedL10 = JSON.parse(fixtureRaw);
  injectedL10.governance.l10_federation.approving_nodes[0] = 'vuRjRlhmN9M-billing-node-01';
  const l10InjectedEval = agi.evaluateUsfAgiTelemetryJson(
    JSON.stringify(injectedL10),
    fixtureNowUtc,
    'fixture:fc07-l10',
  );
  assert.equal(l10InjectedEval.status, 'INVALID');
  assert.ok(l10InjectedEval.reason_pt_br.includes('ECON_ISOLATION_VIOLATION'));

  const injectedL7 = JSON.parse(fixtureRaw);
  injectedL7.governance.guardian_triumvirate.alpha.vote_weight = 25;
  const l7InjectedEval = agi.evaluateUsfAgiTelemetryJson(
    JSON.stringify(injectedL7),
    fixtureNowUtc,
    'fixture:fc07-l7',
  );
  assert.equal(l7InjectedEval.status, 'INVALID');
  assert.ok(l7InjectedEval.reason_pt_br.includes('ECON_ISOLATION_VIOLATION'));

  // 5. Payload legítimo de provisão (RESOURCE_PROVISIONING_ONLY + vote_weight === 0 + sem alvo de governança)
  const legitProvisioning = agi.evaluateEconomicIsolation({
    origin: agi.ECON_BILLING_ORIGIN_LOOP,
    source_ref: 'inv-vuRjRlhmN9M-quota-only',
    isolation_tag: agi.ECON_ISOLATION_TAG,
    vote_weight: 0,
    requested_governance_influence: false,
  });
  assert.equal(legitProvisioning.allowed, true);
  assert.equal(legitProvisioning.verdict, 'ALLOWED_PROVISIONING_ONLY');
  assert.equal(legitProvisioning.error_code, null);
  assert.equal(legitProvisioning.isolation_tag, 'RESOURCE_PROVISIONING_ONLY');
  assert.equal(legitProvisioning.effective_vote_weight, 0);

  // Sem tag RESOURCE_PROVISIONING_ONLY -> bloqueado com ECON_ISOLATION_VIOLATION
  const missingTag = agi.evaluateEconomicIsolation({
    origin: 'depin_job',
    source_ref: 'depin-job-missing-tag',
    isolation_tag: null,
    vote_weight: 0,
  });
  assert.equal(missingTag.allowed, false);
  assert.equal(missingTag.error_code, 'ECON_ISOLATION_VIOLATION');
  assert.equal(missingTag.effective_vote_weight, 0);
});

test('P4-R5: códigos canônicos literais P2 unificados e integridade executável do manifesto ADV-SA-01..ADV-SA-14', async () => {
  const { execFileSync } = await import('node:child_process');
  const path = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const agi = await import('../lib/usf-agi-contract.ts');
  const studio = await import('../lib/usf-studio.ts');
  const dev = await import('../lib/development.mjs');
  const manifestMod = await import('../../../scripts/adv_sa_manifest.mjs');

  const expectedCodes = [
    'BYPASS_ATTEMPT_DENIED',
    'TARGET_AUTH_REJECTED',
    'REVOKED_AT_USE',
    'ECON_ISOLATION_VIOLATION',
    'LEDGER_PERSISTENCE_FAILURE',
  ];

  // 1. Paridade literal dos 5 códigos P2 entre usf-agi-contract.ts, usf-studio.ts, development.mjs e manifesto.
  assert.deepEqual([...agi.P2_CANONICAL_ERROR_CODE_LIST], expectedCodes);
  assert.deepEqual([...manifestMod.P2_CANONICAL_ERROR_CODE_LIST], expectedCodes);
  for (const code of expectedCodes) {
    assert.equal(agi.P2_CANONICAL_ERROR_CODES[code], code);
    assert.equal(studio.USF_API_ERROR_CODES[code], code);
    assert.equal(dev.P2_CANONICAL_ERROR_CODES[code], code);
    assert.equal(agi.isP2CanonicalErrorCode(code), true);
  }
  assert.equal(agi.isP2CanonicalErrorCode('UNKNOWN_P2_CODE'), false);

  // 2. Classificação fail-closed determinística dos 5 tipos de violação em runtime.
  const runtimeChecks = [
    ['bypass_attempt', 'BYPASS_ATTEMPT_DENIED'],
    ['target_auth_rejected', 'TARGET_AUTH_REJECTED'],
    ['revoked_at_use', 'REVOKED_AT_USE'],
    ['econ_isolation_violation', 'ECON_ISOLATION_VIOLATION'],
    ['ledger_persistence_failure', 'LEDGER_PERSISTENCE_FAILURE'],
  ];
  for (const [kind, expectedCode] of runtimeChecks) {
    const envelope = agi.classifyP2FailClosedError(kind, `falha fail-closed ${kind}`);
    assert.equal(envelope.code, expectedCode);
    assert.equal(envelope.fail_closed, true);
    assert.ok(envelope.reason_pt_br.includes(expectedCode));
    assert.equal(dev.classifyUsfFailClosedP2Code(kind), expectedCode);
  }

  // 3. Validação negativa do contrato do manifesto (falha ao remover uma entrada ADV-SA).
  const incompleteManifest = {
    ...manifestMod.ADV_SA_MANIFEST,
    entries: manifestMod.ADV_SA_MANIFEST.entries.slice(0, 13),
  };
  const negativeContract = manifestMod.validateAdvSaManifestContract(incompleteManifest);
  assert.equal(negativeContract.ok, false);
  assert.ok(negativeContract.errors.some((err) => err.includes('ADV-SA-14')));

  // 4. Integridade executável real via CLI `node scripts/adv_sa_manifest.mjs --check --json`.
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
  const stdout = execFileSync(
    process.execPath,
    [path.join(repoRoot, 'scripts/adv_sa_manifest.mjs'), '--check', '--json'],
    { cwd: repoRoot, encoding: 'utf8' },
  );
  const report = JSON.parse(stdout);
  assert.equal(report.ok, true, `Erros no manifesto ADV-SA: ${JSON.stringify(report.errors)}`);
  assert.equal(report.schema_version, 'arkhe.adv-sa-manifest.v1');
  assert.equal(report.total_entries, 14);
  assert.equal(report.verified_entries.length, 14);
  assert.deepEqual(report.p2_codes, expectedCodes);
  assert.equal(
    report.verified_p2_contract_files.length,
    manifestMod.P2_RUNTIME_CONTRACT_FILES.length,
  );
});

