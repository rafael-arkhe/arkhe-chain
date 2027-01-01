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

test('usf.telemetry.agi-studio.v1 unified contract rejects legacy drift and enforces O-06 (48/48) + hash diff', async () => {
  const agi = await import('../lib/usf-agi-contract.ts');
  const sha = (seed) => `sha256:${createHash('sha256').update(seed).digest('hex')}`;

  const base = {
    schema_version: agi.SCHEMA_USF_AGI_TELEMETRY_V1,
    measured_at_utc: '2026-12-28T03:00:00Z',
    max_age_seconds: 900,
    status: 'VERIFIED',
    normative_gates: agi.defaultUsfAgiNormativeGates(),
    cognition: {
      asm_invariants: ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7'].map((id) => ({
        id,
        name: `ASM ${id}`,
        status: 'PASS',
        tau: 'VERIFIED',
        working_memory_slots: 7,
        multi_seed_runs: 5,
        ablation_delta: 0.14,
        evidence_digest: sha(`asm:${id}`),
        summary_pt_br: `Invariante ${id} verificado.`,
      })),
      dream_rsi_cycles: [
        {
          cycle_id: 'dream-rsi-042',
          consolidated_episodes: 18,
          forgetting_delta: 0.004,
          rag_traceable: true,
          causal_counterfactual_consistency: 0.94,
          phi_claim_blocked: true,
          self_report_blocked: true,
          tau: 'VERIFIED',
          receipt_digest: sha('dream:042'),
          summary_pt_br: 'Consolidação Dream-RSI verificada.',
        },
      ],
      causal_models: [
        {
          model_id: 'cwm-do-07',
          counterfactual_query: 'do(veto=true)',
          structural_consistency: 0.96,
          ood_regime_shift: false,
          tau: 'VERIFIED',
        },
      ],
      acal_evidence: [
        {
          evidence_id: 'ACAL-MULTI-01',
          ablation_contract: 'GWT+HOT multi-seed',
          seeds_count: 10,
          p_value: 0.0012,
          effect_size: 1.42,
          tau: 'VERIFIED',
          jcs_receipt_digest: sha('acal:01'),
        },
      ],
    },
    execution: {
      action_gates: ['G0', 'G1', 'G2', 'G3', 'G4', 'G5'].map((gate_id, idx) => ({
        gate_id,
        name: `ActionGate ${gate_id}`,
        decision: 'ALLOW',
        fail_closed: true,
        latency_ms: 8 + idx,
        policy_ref: `USF-FND-003/${gate_id}`,
        evidence_digest: sha(`gate:${gate_id}`),
        summary_pt_br: `Portão ${gate_id} fail-closed.`,
      })),
      safety_plane: {
        safety_veto_active: false,
        non_overridable: true,
        lgpd_consent_scope: 'lgpd:operacional:auditado',
        pii_guard_status: 'ENFORCED',
        budget_used_cents: 250,
        budget_limit_cents: 1000,
        fallback_verdict: 'REJECTED_INDETERMINATE',
        containment_gate_state: 'ENFORCED',
        interrupt_authority_state: 'ARMED',
        rollback_manager_checkpoint: 'ckpt-2026-12-28-001',
      },
      containment_controls: [
        {
          control_id: 'CTL-INT-01',
          target: 'InterruptAuthority',
          state: 'ARMED',
          epoch: 14,
          kill_switch_ready: true,
          evidence_digest: sha('ctl:int'),
        },
      ],
    },
    evaluation: {
      dimensions: ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'].map((code) => ({
        code,
        title: `Dimensão ${code}`,
        score_pct: 91.0,
        human_baseline_pct: 88.0,
        jagged_frontier_flag: false,
        ece: 0.02,
        brier: 0.06,
        tau: 'VERIFIED',
        evidence_digest: sha(`dim:${code}`),
      })),
      calibration: {
        ece: 0.02,
        brier_score: 0.06,
        selective_risk: 0.015,
        abstention_hold_rate_pct: 10.0,
        tau: 'VERIFIED',
      },
      o06_checklist: {
        passed_count: 48,
        total_count: 48,
        evidence_digest: sha('o06:48'),
      },
      formal_invariants: [
        {
          inv_id: 'INV-ARKHE-01',
          lean_module: 'LeanLlmAgi.SafetyGate',
          sorry_count: 0,
          wasm_parity: 'VERIFIED',
          tau: 'VERIFIED',
          proof_digest: sha('inv:01'),
        },
      ],
    },
    governance: {
      model_registry: [
        {
          model_id: 'arkhe-hybrid-v3',
          operation: 'pin',
          expressivity: 'Hybrid',
          pinned_digest: sha('model:hybrid-v3'),
          status: 'PINNED',
          negative_benchmark_passed: true,
          guardian_quorum: '3/3 Guardian AIs',
          authority_token_seam: 'S7',
          l10_quarantine: false,
          agievm_replay_digest: sha('replay:hybrid-v3'),
          juno_receipt_anchor: 'juno:anchor:0x1234abcd',
          bn254_proof_verified: true,
          tee_workload_id: 'wavs-sgx-workload-01',
        },
      ],
      guardians: [
        {
          guardian_id: 'GUARD-L7-01',
          tier: 'L7',
          authority_token_id: 'AT-S7-001',
          seam: 'S7',
          quarantine_status: 'ACTIVE',
        },
      ],
      agievm_replays: [
        {
          replay_id: 'RPL-ARB-01',
          ichatmodel_ref: 'IChatModel::chat(bytes32,bytes)',
          wormgraph_root: sha('worm:01'),
          deterministic_match: true,
          chain_id: 421614,
          receipt_digest: sha('replay:01'),
        },
      ],
      juno_anchors: [
        {
          anchor_id: 'JUNO-ANC-01',
          receipt_anchor_tx: '0x1234abcd',
          bn254_proof_verified: true,
          tee_workload_id: 'wavs-sgx-workload-01',
          ttl_remaining_seconds: 600,
          tau: 'VERIFIED',
        },
      ],
    },
  };

  const signed = { ...base, jcs_sha256: agi.computeUsfAgiJcsSha256(base) };
  const evaluated = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(signed),
    '2026-12-28T03:05:00Z',
    'inline',
  );
  assert.equal(evaluated.status, 'VERIFIED');
  assert.equal(evaluated.snapshot?.evaluation.o06_checklist.passed_count, 48);

  // Reject legacy drifted root key 'containment'
  const { execution: _exec, ...withoutExecution } = signed;
  const legacyPayload = { ...withoutExecution, containment: signed.execution };
  const legacyEval = agi.evaluateUsfAgiTelemetryJson(
    JSON.stringify(legacyPayload),
    '2026-12-28T03:05:00Z',
    'inline',
  );
  assert.equal(legacyEval.status, 'INVALID');

  // O-06 (48/48) gate + hash diff
  const candidateDigest = sha('model:hybrid-v4');
  const blockedByO06 = agi.validateAgiModelPromotion({
    modelId: 'arkhe-hybrid-v3',
    operation: 'promote',
    expressivity: 'Hybrid',
    pendingGatesCount: 0,
    freezeGateStatus: 'AUTHORIZED',
    evidenceDigest: candidateDigest,
    currentPinnedDigest: signed.governance.model_registry[0].pinned_digest,
    o06PassedCount: 47,
  });
  assert.equal(blockedByO06.allowed, false);
  assert.equal(blockedByO06.blockedByO06Gate, true);
  assert.equal(blockedByO06.hashDiff.status, 'CHANGED');

  const unchangedDiff = agi.computeUsfAgiModelHashDiff(
    signed.governance.model_registry[0].pinned_digest,
    signed.governance.model_registry[0].pinned_digest,
  );
  assert.equal(unchangedDiff.status, 'UNCHANGED');

  const newPinDiff = agi.computeUsfAgiModelHashDiff(null, candidateDigest);
  assert.equal(newPinDiff.status, 'NEW_PIN');

  const placeholderDiff = agi.computeUsfAgiModelHashDiff(
    signed.governance.model_registry[0].pinned_digest,
    `sha256:${'0'.repeat(64)}`,
  );
  assert.equal(placeholderDiff.status, 'INVALID_CANDIDATE');

  const allowedPromotion = agi.validateAgiModelPromotion({
    modelId: 'arkhe-hybrid-v3',
    operation: 'promote',
    expressivity: 'Hybrid',
    pendingGatesCount: 0,
    freezeGateStatus: 'AUTHORIZED',
    evidenceDigest: candidateDigest,
    currentPinnedDigest: signed.governance.model_registry[0].pinned_digest,
    o06PassedCount: 48,
    o06TotalCount: 48,
  });
  assert.equal(allowedPromotion.allowed, true);
  assert.equal(allowedPromotion.blockedByO06Gate, false);
  assert.equal(allowedPromotion.hashDiff.status, 'CHANGED');

  // Consumer check: Modal 4 (agi-model-promotion) must enforce 2-step ConfirmDialog + O-06 + hash diff
  const intraRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
  const agiStudioSrc = readFileSync(join(intraRoot, 'components/usf-agi-studio.tsx'), 'utf8');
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
    agiStudioSrc.includes('onConfirm={executeConfirmPromotion}'),
    'ConfirmDialog de Modal 4 deve delegar validação final a executeConfirmPromotion',
  );
});

