/**
 * @fileoverview Suíte adversarial e consumidora `ABSC-FX-001..ABSC-FX-024` para o PR 5 (Onda 2)
 * do Arkhe AGI Browser (`ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1` `0.1.0-draft`).
 *
 * Cobre:
 * - `ABSC-FX-001..010`: `ABSC-CAPABILITY-C14N-1` (27 campos TLV, `DOMAIN_SEPARATOR`,
 *   `token_id == nonce`, `audience_id != receiver_id`, Ed25519 inválido, expiração,
 *   replay, `max_uses`, chaves duplicadas, valores não finitos, consentimento adulterado).
 * - `ABSC-FX-011..018`: Máquina de estados estendida e ponto de linearização atômico
 *   (`ACK != COMPLETED`, revogação concorrente, KillSwitch/Containment, deriva de
 *   `navigation_generation`, troca de `origin`, imutabilidade de `CANCELLED_BEFORE_DISPATCH`,
 *   proibição de blind retry em `UNCONFIRMED`).
 * - `ABSC-FX-019..024`: P0-01 Recuperação de Service Worker MV3 (crash pós-`INTENT_DURABLE`,
 *   crash pós-`DISPATCHED` -> `UNCONFIRMED`, rejeição de `chrome.storage.session`, integridade
 *   SHA-256 no `IndexedDB`, políticas `AT_MOST_ONCE`, `IDEMPOTENT_RETRY` e `REMOTE_RECONCILIATION`).
 *
 * Zero dependências externas: utiliza exclusivamente `node:test`, `node:assert/strict` e `node:crypto`,
 * integrando-se com `trust_layer.mjs` e `browser_platform.mjs`.
 */

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

import {
  ABSC_ACTION_STATES,
  ABSC_CAPABILITY_FIELDS,
  ABSC_ERROR_CODES,
  AbscActionStateMachine,
  AbscCapabilityError,
  AbscCapabilityGate,
  AbscRecoveryError,
  AbscStateMachineError,
  DOMAIN_SEPARATOR,
  IndexedDbEffectJournalAdapter,
  JOURNAL_BACKEND_TYPES,
  Mv3RecoveryCoordinator,
  RECONCILIATION_POLICIES,
  assertDurableJournalBackend,
  computeCapabilityDigest,
  encodeCapabilityC14nPreimage,
  encodeCapabilityFieldTlv,
  parseAndHashRawAction,
  signCapabilityC14n,
  verifyCapabilityC14n,
  verifyHumanConsentBinding,
} from "../absc_c14n_recovery.mjs";

import {
  ContainmentManager,
  EffectLedger,
  GlobalKillSwitch,
  HumanApprovalGateway,
  OutcomeVerifier,
  SIGNATURE_ALGORITHMS,
  canonicalizeJcs,
} from "../trust_layer.mjs";

import {
  BROWSER_FAMILIES,
  LIFECYCLE_STATE,
  LifecycleManager,
  NAVIGATION_EVENTS,
  TabWindowManager,
} from "../browser_platform.mjs";

const FIXED_NOW_MS = 1_760_000_000_000;
const RECEIVER_ID = "arkhe-browser-extension://mv3-receiver-01";
const REMOTE_PROOF_DOMAIN = "ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0";

function generateEd25519KeyPair() {
  return crypto.generateKeyPairSync("ed25519");
}

function makeTargetBinding(overrides = {}) {
  return {
    browser_family: BROWSER_FAMILIES.CHROMIUM,
    profile_id: "profile-default",
    window_id: 1,
    tab_id: 42,
    frame_id: 0,
    origin: "https://app.arkhe.example",
    resource_url: "https://app.arkhe.example/checkout",
    navigation_generation: 1,
    ...overrides,
  };
}

function makeValidCapabilityFields(overrides = {}) {
  const rawAction = JSON.stringify({
    type: "dom.click",
    selector: "#confirm-order",
    amount_cents: 1500,
  });
  const parsed = parseAndHashRawAction(rawAction);
  const target = makeTargetBinding(overrides);

  return {
    token_version: "ABSC-CAPABILITY-C14N-1",
    token_id: crypto.randomBytes(16),
    nonce: crypto.randomBytes(32),
    issuer_id: "arkhe-policy-issuer-01",
    audience_id: RECEIVER_ID,
    principal_id: "usr-rafael-01",
    agent_id: "agent-browser-01",
    session_id: "sess-2026-01",
    task_id: "task-checkout-01",
    action_type: "dom.click",
    action_hash: parsed.action_hash,
    browser_family: target.browser_family,
    profile_id: target.profile_id,
    window_id: target.window_id,
    tab_id: target.tab_id,
    frame_id: target.frame_id,
    origin: target.origin,
    resource_url: target.resource_url,
    navigation_generation: target.navigation_generation,
    issued_at_ms: FIXED_NOW_MS - 1_000,
    expires_at_ms: FIXED_NOW_MS + 60_000,
    max_uses: 1,
    idempotency_key: "idem-checkout-001",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    approval_ref: "",
    policy_version: "pol-v0.1.0",
    risk_class: "HIGH",
    ...overrides,
  };
}

function createSharedIndexedDbBackingStore() {
  const rows = [];
  return {
    type: JOURNAL_BACKEND_TYPES.INDEXED_DB,
    durability: "PERSISTENT",
    _rows: rows,
    put(entry) {
      rows.push(structuredClone(entry));
    },
    getAll() {
      return rows.map((r) => structuredClone(r));
    },
  };
}

function signRemoteProof(payload, privateKey) {
  const digest = crypto
    .createHash("sha256")
    .update(Buffer.from(`${REMOTE_PROOF_DOMAIN}${canonicalizeJcs(payload)}`, "utf8"))
    .digest();
  const signature = crypto.sign(null, digest, privateKey).toString("hex");
  return { ...payload, signature };
}

/* ========================================================================== */
/* ABSC-FX-001..010: ABSC-CAPABILITY-C14N-1                                   */
/* ========================================================================== */

test("ABSC-FX-001: codificação binária TLV determinística dos 27 campos, DOMAIN_SEPARATOR e assinatura Ed25519(SHA256(preimage))", () => {
  assert.equal(ABSC_CAPABILITY_FIELDS.length, 27);
  assert.ok(DOMAIN_SEPARATOR.equals(Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii")));

  const { publicKey, privateKey } = generateEd25519KeyPair();
  const fields = makeValidCapabilityFields();

  // Pré-imagem determinístico mesmo se a ordem das chaves no objeto JS variar
  const reversedKeysObj = {};
  for (const key of Object.keys(fields).reverse()) {
    reversedKeysObj[key] = fields[key];
  }

  const preimageA = encodeCapabilityC14nPreimage(fields);
  const preimageB = encodeCapabilityC14nPreimage(reversedKeysObj);
  assert.ok(preimageA.equals(preimageB));

  // Valida prefixo exato DOMAIN_SEPARATOR e estrutura TLV U16BE(n) || U32BE(len) || bytes para n=1..27
  assert.ok(preimageA.subarray(0, DOMAIN_SEPARATOR.length).equals(DOMAIN_SEPARATOR));
  let offset = DOMAIN_SEPARATOR.length;
  for (let expectedN = 1; expectedN <= 27; expectedN += 1) {
    const fieldNum = preimageA.readUInt16BE(offset);
    const valueLen = preimageA.readUInt32BE(offset + 2);
    assert.equal(fieldNum, expectedN);
    offset += 6 + valueLen;
  }
  assert.equal(offset, preimageA.length);

  // Valida helper encodeCapabilityFieldTlv diretamente
  const sampleTlv = encodeCapabilityFieldTlv(1, Buffer.from("v1", "utf8"));
  assert.equal(sampleTlv.readUInt16BE(0), 1);
  assert.equal(sampleTlv.readUInt32BE(2), 2);
  assert.equal(sampleTlv.subarray(6).toString("utf8"), "v1");

  // Assinatura Ed25519 sobre SHA256(preimage) e verificação bem-sucedida
  const digest = computeCapabilityDigest(fields);
  const signed = signCapabilityC14n(fields, privateKey);
  assert.equal(signed.preimage_sha256, digest.toString("hex"));
  assert.equal(signed.signature_alg, "Ed25519");

  const verified = verifyCapabilityC14n(signed, {
    publicKey,
    receiverId: RECEIVER_ID,
    nowMs: FIXED_NOW_MS,
    expectedActionHash: fields.action_hash,
  });
  assert.equal(verified.valid, true);
  assert.equal(verified.preimage_sha256, digest.toString("hex"));
});

test("ABSC-FX-002: rejeita fail-closed token_id == nonce e comprimentos inválidos de token_id/nonce", () => {
  const same16 = crypto.randomBytes(16);
  assert.throws(
    () => encodeCapabilityC14nPreimage(makeValidCapabilityFields({ token_id: same16, nonce: same16 })),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_TOKEN_ID_EQUALS_NONCE,
  );

  const sameHex = crypto.randomBytes(32).toString("hex");
  assert.throws(
    () => encodeCapabilityC14nPreimage(makeValidCapabilityFields({ token_id: sameHex, nonce: sameHex })),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_TOKEN_ID_EQUALS_NONCE,
  );

  // Comprimentos inválidos (token_id != 16B ou nonce != 32B)
  assert.throws(
    () => encodeCapabilityC14nPreimage(makeValidCapabilityFields({ token_id: crypto.randomBytes(15) })),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
  );
  assert.throws(
    () => encodeCapabilityC14nPreimage(makeValidCapabilityFields({ nonce: crypto.randomBytes(16) })),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
  );
});

test("ABSC-FX-003: rejeita fail-closed quando audience_id != receiver_id", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signCapabilityC14n(
    makeValidCapabilityFields({ audience_id: "arkhe-browser-extension://outro-receptor" }),
    privateKey,
  );

  assert.throws(
    () =>
      verifyCapabilityC14n(signed, {
        publicKey,
        receiverId: RECEIVER_ID,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_AUDIENCE_MISMATCH,
  );
});

test("ABSC-FX-004: rejeita fail-closed assinatura Ed25519 inválida ou mutação de 1 byte nos campos", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const { publicKey: wrongPublicKey } = generateEd25519KeyPair();
  const signed = signCapabilityC14n(makeValidCapabilityFields(), privateKey);

  // Mutação de 1 bit na assinatura
  const sigBuf = Buffer.from(signed.signature, "hex");
  sigBuf[0] ^= 0x01;
  assert.throws(
    () =>
      verifyCapabilityC14n(
        { ...signed, signature: sigBuf.toString("hex") },
        { publicKey, receiverId: RECEIVER_ID, nowMs: FIXED_NOW_MS },
      ),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
  );

  // Chave pública diferente
  assert.throws(
    () =>
      verifyCapabilityC14n(signed, {
        publicKey: wrongPublicKey,
        receiverId: RECEIVER_ID,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
  );

  // Mutação de 1 campo (risk_class) mantendo assinatura original
  const tampered = {
    ...signed,
    fields: { ...signed.fields, risk_class: "LOW" },
  };
  assert.throws(
    () =>
      verifyCapabilityC14n(tampered, {
        publicKey,
        receiverId: RECEIVER_ID,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
  );
});

test("ABSC-FX-005: rejeita fail-closed capacidade expirada (fronteira exata now >= expires_at_ms)", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const fields = makeValidCapabilityFields({
    issued_at_ms: FIXED_NOW_MS - 10_000,
    expires_at_ms: FIXED_NOW_MS,
  });
  const signed = signCapabilityC14n(fields, privateKey);

  // Exatamente em expires_at_ms já é expirado (now >= expires_at_ms)
  assert.throws(
    () =>
      verifyCapabilityC14n(signed, {
        publicKey,
        receiverId: RECEIVER_ID,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_CAPABILITY_EXPIRED,
  );

  // 1 ms antes ainda é válido
  const ok = verifyCapabilityC14n(signed, {
    publicKey,
    receiverId: RECEIVER_ID,
    nowMs: FIXED_NOW_MS - 1,
  });
  assert.equal(ok.valid, true);
});

test("ABSC-FX-006: detecta e bloqueia replay de capacidade de uso único e reutilização de nonce", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const gate = new AbscCapabilityGate({
    publicKey,
    receiverId: RECEIVER_ID,
    clock: () => FIXED_NOW_MS,
  });

  const sharedNonce = crypto.randomBytes(32);
  const cap1 = signCapabilityC14n(makeValidCapabilityFields({ nonce: sharedNonce, max_uses: 1 }), privateKey);

  const first = gate.consumeAtLinearization(cap1);
  assert.equal(first.consumed, true);
  assert.equal(first.uses, 1);

  // Replay exato da mesma capacidade single-use
  assert.throws(
    () => gate.consumeAtLinearization(cap1),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_REPLAY_DETECTED,
  );

  // Outro token_id tentando reutilizar o mesmo nonce
  const cap2 = signCapabilityC14n(makeValidCapabilityFields({ nonce: sharedNonce, max_uses: 1 }), privateKey);
  assert.throws(
    () => gate.consumeAtLinearization(cap2),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_REPLAY_DETECTED,
  );
});

test("ABSC-FX-007: aplica limite estrito de max_uses e bloqueia no estouro (max_uses + 1)", () => {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const gate = new AbscCapabilityGate({
    publicKey,
    receiverId: RECEIVER_ID,
    clock: () => FIXED_NOW_MS,
  });

  const cap = signCapabilityC14n(makeValidCapabilityFields({ max_uses: 2 }), privateKey);

  const u1 = gate.consumeAtLinearization(cap, { dispatchNonce: "disp-001" });
  const u2 = gate.consumeAtLinearization(cap, { dispatchNonce: "disp-002" });
  assert.equal(u1.uses, 1);
  assert.equal(u2.uses, 2);

  // 3º uso excede max_uses=2
  assert.throws(
    () => gate.consumeAtLinearization(cap, { dispatchNonce: "disp-003" }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_MAX_USES_EXCEEDED,
  );
});

test("ABSC-FX-008: rejeita chaves duplicadas em JSON bruto de ação e campos ausentes/extras nos 27 campos", () => {
  const duplicateJson = '{"type":"dom.click","amount":10,"amount":999999}';
  assert.throws(
    () => parseAndHashRawAction(duplicateJson),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_DUPLICATE_JSON_KEY,
  );

  // Campo ausente
  const missing = makeValidCapabilityFields();
  delete missing.policy_version;
  assert.throws(
    () => encodeCapabilityC14nPreimage(missing),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_MISSING_FIELD,
  );

  // Campo extra
  const extra = makeValidCapabilityFields({ injected_privilege: "admin" });
  assert.throws(
    () => encodeCapabilityC14nPreimage(extra),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_EXTRA_FIELD,
  );
});

test("ABSC-FX-009: rejeita valores não finitos (NaN, Infinity, -Infinity) em ação e campos numéricos", () => {
  for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(
      () => parseAndHashRawAction({ type: "dom.type", value: badNum }),
      (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
    );

    assert.throws(
      () => encodeCapabilityC14nPreimage(makeValidCapabilityFields({ max_uses: badNum })),
      (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
    );
  }
});

test("ABSC-FX-010: consentimento humano criptográfico (ABSC-I28) vincula approval_ref a action_hash e alvo; mutação de 1 byte invalida", () => {
  const approvalKeys = generateEd25519KeyPair();
  const gateway = new HumanApprovalGateway({
    approver_id: "operador-humano-01",
    signature_alg: SIGNATURE_ALGORITHMS.ED25519,
    privateKey: approvalKeys.privateKey,
    publicKey: approvalKeys.publicKey,
    clock: () => FIXED_NOW_MS,
  });

  const action = { type: "dom.click", selector: "#transfer-confirm", amount_cents: 5000 };
  const targetBinding = makeTargetBinding();
  const approval = gateway.approve({
    action,
    target_binding: targetBinding,
    principal_id: "usr-rafael-01",
    task_id: "task-checkout-01",
    ttl_ms: 60_000,
  });

  const parsed = parseAndHashRawAction(action);
  const fields = makeValidCapabilityFields({
    action_hash: parsed.action_hash,
    approval_ref: approval.approval_id,
  });

  // Consentimento íntegro é aceito
  const ok = verifyHumanConsentBinding({
    capabilityFields: fields,
    action,
    targetBinding,
    approvalGateway: gateway,
    approvalObject: approval,
    nowMs: FIXED_NOW_MS,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.approval_ref, approval.approval_id);

  // Mutação de 1 byte no payload da ação (5000 -> 5001) invalida
  assert.throws(
    () =>
      verifyHumanConsentBinding({
        capabilityFields: fields,
        action: { ...action, amount_cents: 5001 },
        targetBinding,
        approvalGateway: gateway,
        approvalObject: approval,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
  );

  // Mutação de 1 byte no alvo (tab_id 42 -> 43) invalida
  assert.throws(
    () =>
      verifyHumanConsentBinding({
        capabilityFields: fields,
        action,
        targetBinding: makeTargetBinding({ tab_id: 43 }),
        approvalGateway: gateway,
        approvalObject: approval,
        nowMs: FIXED_NOW_MS,
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
  );
});

/* ========================================================================== */
/* ABSC-FX-011..018: Máquina de Estados Estendida e Ponto de Linearização     */
/* ========================================================================== */

function createStateMachineFixture() {
  const issuerKeys = generateEd25519KeyPair();
  const extKeys = generateEd25519KeyPair();
  const ledger = new EffectLedger({
    signature_alg: SIGNATURE_ALGORITHMS.ED25519,
    privateKey: extKeys.privateKey,
    publicKey: extKeys.publicKey,
    clock: () => FIXED_NOW_MS,
  });
  const killSwitch = new GlobalKillSwitch({
    effectLedger: ledger,
    externalAuthorityKey: { publicKey: extKeys.publicKey },
    clock: () => FIXED_NOW_MS,
  });
  const containment = new ContainmentManager({
    effectLedger: ledger,
    externalAuthorityKey: { publicKey: extKeys.publicKey },
    clock: () => FIXED_NOW_MS,
  });
  const tabManager = new TabWindowManager();
  tabManager.registerTab({
    browser_family: BROWSER_FAMILIES.CHROMIUM,
    profile_id: "profile-default",
    window_id: 1,
    tab_id: 42,
    frame_id: 0,
    url: "https://app.arkhe.example/checkout",
    origin: "https://app.arkhe.example",
  });
  const journal = new IndexedDbEffectJournalAdapter({ clock: () => FIXED_NOW_MS });
  const gate = new AbscCapabilityGate({
    publicKey: issuerKeys.publicKey,
    receiverId: RECEIVER_ID,
    clock: () => FIXED_NOW_MS,
  });
  const sm = new AbscActionStateMachine({
    capabilityGate: gate,
    tabWindowManager: tabManager,
    killSwitch,
    containmentManager: containment,
    outcomeVerifier: new OutcomeVerifier(),
    journal,
    clock: () => FIXED_NOW_MS,
  });
  return { issuerKeys, killSwitch, containment, tabManager, journal, gate, sm };
}

function advanceToDispatchReady(sm, actionId, capFields) {
  sm.createAction({
    action_id: actionId,
    idempotency_key: capFields.idempotency_key,
    reconciliation_policy: capFields.reconciliation_policy,
    action_hash: capFields.action_hash,
    target_binding: makeTargetBinding({
      origin: capFields.origin,
      resource_url: capFields.resource_url,
      navigation_generation: capFields.navigation_generation,
      tab_id: capFields.tab_id,
      frame_id: capFields.frame_id,
    }),
  });
  sm.transition(actionId, ABSC_ACTION_STATES.VALIDATING);
  sm.transition(actionId, ABSC_ACTION_STATES.AUTHORIZED);
  sm.transition(actionId, ABSC_ACTION_STATES.INTENT_DURABLE);
  return sm.transition(actionId, ABSC_ACTION_STATES.DISPATCH_READY);
}

test("ABSC-FX-011: ciclo completo canônico CREATED -> ... -> DISPATCHED -> ACKNOWLEDGED -> OUTCOME_PENDING -> COMPLETED com evidência verificada", () => {
  const { issuerKeys, sm, journal } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields();
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);

  advanceToDispatchReady(sm, "act-011", capFields);

  let dispatched = false;
  const dispatchOut = sm.linearizeAndDispatch({
    action_id: "act-011",
    signedCapability: signedCap,
    dispatchFn: () => {
      dispatched = true;
      return { sent: true };
    },
  });
  assert.equal(dispatched, true);
  assert.equal(dispatchOut.action.state, ABSC_ACTION_STATES.DISPATCHED);

  const acked = sm.recordAck("act-011", { ack: true });
  assert.equal(acked.state, ABSC_ACTION_STATES.ACKNOWLEDGED);

  const pending = sm.transition("act-011", ABSC_ACTION_STATES.OUTCOME_PENDING);
  assert.equal(pending.state, ABSC_ACTION_STATES.OUTCOME_PENDING);

  const completed = sm.completeWithVerifiedOutcome("act-011", {
    adapter_ack: { ack: true },
    evidence: {
      action_hash: capFields.action_hash,
      observed_origin: capFields.origin,
      observed_navigation_generation: capFields.navigation_generation,
      post_state_hash: crypto.createHash("sha256").update("dom-after-click").digest("hex"),
    },
  });
  assert.equal(completed.state, ABSC_ACTION_STATES.COMPLETED);
  assert.equal(journal.verifyIntegrity().valid, true);
});

test("ABSC-FX-012: ABSC-I13 impõe ACKNOWLEDGED != COMPLETED e rejeita saltos de estado inválidos", () => {
  const { issuerKeys, sm } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields();
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);

  // Salto inválido CREATED -> DISPATCHED diretamente
  sm.createAction({
    action_id: "act-012-jump",
    idempotency_key: "idem-jump",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    action_hash: capFields.action_hash,
    target_binding: makeTargetBinding(),
  });
  assert.throws(
    () => sm.transition("act-012-jump", ABSC_ACTION_STATES.DISPATCHED),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
  );

  // ACKNOWLEDGED sem evidência verificada NÃO pode ir para COMPLETED
  advanceToDispatchReady(sm, "act-012", capFields);
  sm.linearizeAndDispatch({
    action_id: "act-012",
    signedCapability: signedCap,
    dispatchFn: () => ({ ok: true }),
  });
  sm.recordAck("act-012", { ack: true });

  assert.throws(
    () => sm.transition("act-012", ABSC_ACTION_STATES.COMPLETED),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_ACK_NOT_COMPLETED,
  );

  assert.throws(
    () =>
      sm.completeWithVerifiedOutcome("act-012", {
        adapter_ack: { ack: true },
        evidence: null,
      }),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_ACK_NOT_COMPLETED,
  );
  assert.equal(sm.getAction("act-012").state, ABSC_ACTION_STATES.ACKNOWLEDGED);
});

test("ABSC-FX-013: revogação concorrente antes da linearização transita AUTHORIZED | INTENT_DURABLE | DISPATCH_READY -> CANCELLED_BEFORE_DISPATCH", () => {
  const { issuerKeys, gate, sm } = createStateMachineFixture();

  // Caso 1: cancelamento a partir de AUTHORIZED
  const f1 = makeValidCapabilityFields({ idempotency_key: "idem-013-a" });
  sm.createAction({
    action_id: "act-013-auth",
    idempotency_key: f1.idempotency_key,
    reconciliation_policy: f1.reconciliation_policy,
    action_hash: f1.action_hash,
    target_binding: makeTargetBinding(),
  });
  sm.transition("act-013-auth", ABSC_ACTION_STATES.VALIDATING);
  sm.transition("act-013-auth", ABSC_ACTION_STATES.AUTHORIZED);
  const cancelledAuth = sm.cancelBeforeDispatch("act-013-auth", "REVOKED_PRE_DURABLE");
  assert.equal(cancelledAuth.state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);

  // Caso 2: cancelamento a partir de INTENT_DURABLE
  const f2 = makeValidCapabilityFields({ idempotency_key: "idem-013-b" });
  sm.createAction({
    action_id: "act-013-durable",
    idempotency_key: f2.idempotency_key,
    reconciliation_policy: f2.reconciliation_policy,
    action_hash: f2.action_hash,
    target_binding: makeTargetBinding(),
  });
  sm.transition("act-013-durable", ABSC_ACTION_STATES.VALIDATING);
  sm.transition("act-013-durable", ABSC_ACTION_STATES.AUTHORIZED);
  sm.transition("act-013-durable", ABSC_ACTION_STATES.INTENT_DURABLE);
  const cancelledDurable = sm.cancelBeforeDispatch("act-013-durable", "REVOKED_POST_DURABLE");
  assert.equal(cancelledDurable.state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);

  // Caso 3: revogação concorrente no ponto de linearização em DISPATCH_READY
  const f3 = makeValidCapabilityFields({ idempotency_key: "idem-013-c" });
  const signed3 = signCapabilityC14n(f3, issuerKeys.privateKey);
  advanceToDispatchReady(sm, "act-013-ready", f3);
  gate.revoke(f3.token_id, "CONCURRENT_REVOKE");

  let dispatchCalled = false;
  assert.throws(
    () =>
      sm.linearizeAndDispatch({
        action_id: "act-013-ready",
        signedCapability: signed3,
        dispatchFn: () => {
          dispatchCalled = true;
        },
      }),
    (err) => err instanceof AbscCapabilityError && err.code === ABSC_ERROR_CODES.ABSC_CAPABILITY_REVOKED,
  );
  assert.equal(dispatchCalled, false);
  assert.equal(sm.getAction("act-013-ready").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);
});

test("ABSC-FX-014: GlobalKillSwitch e ContainmentManager ativos no ponto de linearização bloqueiam despacho e transitam para CANCELLED_BEFORE_DISPATCH", () => {
  // Cenário A: GlobalKillSwitch ativo
  {
    const { issuerKeys, killSwitch, sm } = createStateMachineFixture();
    const capFields = makeValidCapabilityFields({ idempotency_key: "idem-014-ks" });
    const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
    advanceToDispatchReady(sm, "act-014-ks", capFields);

    killSwitch.engage({ reason: "INCIDENTE_CRITICO", actor_id: "sec-ops" });
    let called = false;
    assert.throws(
      () =>
        sm.linearizeAndDispatch({
          action_id: "act-014-ks",
          signedCapability: signedCap,
          dispatchFn: () => {
            called = true;
          },
        }),
      (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_KILL_SWITCH_ACTIVE,
    );
    assert.equal(called, false);
    assert.equal(sm.getAction("act-014-ks").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);
  }

  // Cenário B: ContainmentManager ativo para o escopo de origem
  {
    const { issuerKeys, containment, sm } = createStateMachineFixture();
    const capFields = makeValidCapabilityFields({ idempotency_key: "idem-014-ct" });
    const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
    advanceToDispatchReady(sm, "act-014-ct", capFields);

    containment.engage({
      reason: "CONTENCAO_ORIGEM",
      actor_id: "sec-ops",
      scope: capFields.origin,
    });
    let called = false;
    assert.throws(
      () =>
        sm.linearizeAndDispatch({
          action_id: "act-014-ct",
          signedCapability: signedCap,
          dispatchFn: () => {
            called = true;
          },
        }),
      (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_CONTAINMENT_ACTIVE,
    );
    assert.equal(called, false);
    assert.equal(sm.getAction("act-014-ct").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);
  }
});

test("ABSC-FX-015: deriva de navigation_generation em TabWindowManager é bloqueada no ponto de linearização (ABSC-I15)", () => {
  const { issuerKeys, tabManager, sm } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields({ navigation_generation: 1 });
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
  advanceToDispatchReady(sm, "act-015", capFields);

  // Navegação concorrente incrementa navigation_generation para 2 mantendo mesma origem
  tabManager.recordNavigation(42, {
    event_type: NAVIGATION_EVENTS.RELOAD,
    url: "https://app.arkhe.example/checkout",
    origin: "https://app.arkhe.example",
  });

  let called = false;
  assert.throws(
    () =>
      sm.linearizeAndDispatch({
        action_id: "act-015",
        signedCapability: signedCap,
        dispatchFn: () => {
          called = true;
        },
      }),
    (err) =>
      err instanceof AbscStateMachineError &&
      err.code === ABSC_ERROR_CODES.ABSC_NAVIGATION_GENERATION_DRIFT,
  );
  assert.equal(called, false);
  assert.equal(sm.getAction("act-015").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);
});

test("ABSC-FX-016: troca de origin no navegador é bloqueada no ponto de linearização (ABSC-I15)", () => {
  const { issuerKeys, tabManager, sm } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields({ navigation_generation: 1 });
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
  advanceToDispatchReady(sm, "act-016", capFields);

  // Redirecionamento malicioso para outra origem antes do despacho
  tabManager.recordNavigation(42, {
    event_type: NAVIGATION_EVENTS.ORIGIN_CHANGE,
    url: "https://evil-phish.example/checkout",
    origin: "https://evil-phish.example",
  });

  let called = false;
  assert.throws(
    () =>
      sm.linearizeAndDispatch({
        action_id: "act-016",
        signedCapability: signedCap,
        dispatchFn: () => {
          called = true;
        },
      }),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_ORIGIN_MISMATCH,
  );
  assert.equal(called, false);
  assert.equal(sm.getAction("act-016").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);
});

test("ABSC-FX-017: CANCELLED_BEFORE_DISPATCH é estritamente terminal e rejeita despacho ou reabertura", () => {
  const { issuerKeys, sm } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields();
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
  advanceToDispatchReady(sm, "act-017", capFields);

  sm.cancelBeforeDispatch("act-017", "USER_ABORTED");
  assert.equal(sm.getAction("act-017").state, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH);

  assert.throws(
    () => sm.transition("act-017", ABSC_ACTION_STATES.DISPATCH_READY),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_TERMINAL_STATE_IMMUTABLE,
  );

  assert.throws(
    () =>
      sm.linearizeAndDispatch({
        action_id: "act-017",
        signedCapability: signedCap,
        dispatchFn: () => {},
      }),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_TERMINAL_STATE_IMMUTABLE,
  );
});

test("ABSC-FX-018: estado UNCONFIRMED bloqueia blind retry na máquina de estados (ABSC-I30)", () => {
  const { issuerKeys, sm } = createStateMachineFixture();
  const capFields = makeValidCapabilityFields();
  const signedCap = signCapabilityC14n(capFields, issuerKeys.privateKey);
  advanceToDispatchReady(sm, "act-018", capFields);

  sm.linearizeAndDispatch({
    action_id: "act-018",
    signedCapability: signedCap,
    dispatchFn: () => ({ sent: true }),
  });
  sm.transition("act-018", ABSC_ACTION_STATES.UNCONFIRMED, { reason: "TIMEOUT_NO_RECEIPT" });

  // Proibido tentar blind retry (UNCONFIRMED -> DISPATCHED)
  assert.throws(
    () => sm.transition("act-018", ABSC_ACTION_STATES.DISPATCHED),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
  );

  assert.throws(
    () =>
      sm.linearizeAndDispatch({
        action_id: "act-018",
        signedCapability: signedCap,
        dispatchFn: () => {},
      }),
    (err) => err instanceof AbscStateMachineError && err.code === ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
  );
});

/* ========================================================================== */
/* ABSC-FX-019..024: P0-01 Manifest V3 Service Worker Recovery                */
/* ========================================================================== */

test("ABSC-FX-019: P0-01 crash/suspensão MV3 pós-INTENT_DURABLE ou DISPATCH_READY reconcilia para CANCELLED_BEFORE_DISPATCH", () => {
  const sharedStore = createSharedIndexedDbBackingStore();
  const lifecycle = new LifecycleManager();

  // Worker 1 grava INTENT_DURABLE e DISPATCH_READY no IndexedDB e sofre crash antes do despacho
  const journalW1 = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS });
  const coordinatorW1 = new Mv3RecoveryCoordinator({
    journal: journalW1,
    lifecycleManager: lifecycle,
    clock: () => FIXED_NOW_MS,
  });

  const actionHash = parseAndHashRawAction({ type: "dom.click", id: "btn-1" }).action_hash;
  coordinatorW1.recordIntentDurable({
    action_id: "mv3-act-durable",
    idempotency_key: "idem-mv3-01",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    action_hash: actionHash,
    target_binding: makeTargetBinding(),
  });
  journalW1.appendEntry({
    action_id: "mv3-act-ready",
    idempotency_key: "idem-mv3-02",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    state: ABSC_ACTION_STATES.DISPATCH_READY,
    action_hash: actionHash,
    target_binding: makeTargetBinding(),
  });

  // Simula reinício do Service Worker MV3 lendo o mesmo IndexedDB persistente
  const journalW2 = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS + 5_000 });
  const coordinatorW2 = new Mv3RecoveryCoordinator({
    journal: journalW2,
    lifecycleManager: lifecycle,
    clock: () => FIXED_NOW_MS + 5_000,
  });

  const report = coordinatorW2.reconcileAfterCrash({ crashReason: "SW_IDLE_TERMINATION" });
  assert.equal(lifecycle.getState(), LIFECYCLE_STATE.SUSPENDED);
  assert.deepEqual([...report.cancelled_before_dispatch].sort(), ["mv3-act-durable", "mv3-act-ready"]);
  assert.equal(report.unconfirmed.length, 0);
  assert.equal(
    journalW2.getLatestByActionId("mv3-act-durable").state,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
  );
  assert.equal(
    journalW2.getLatestByActionId("mv3-act-ready").state,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
  );
  assert.equal(journalW2.verifyIntegrity().valid, true);
});

test("ABSC-FX-020: P0-01 crash pós-DISPATCHED / ACKNOWLEDGED / OUTCOME_PENDING reconcilia para UNCONFIRMED (nunca COMPLETED nem FAILED)", () => {
  const sharedStore = createSharedIndexedDbBackingStore();
  const journalW1 = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS });
  const actionHash = parseAndHashRawAction({ type: "dom.submit", form: "payment" }).action_hash;

  for (const [id, st] of [
    ["mv3-dispatched", ABSC_ACTION_STATES.DISPATCHED],
    ["mv3-acked", ABSC_ACTION_STATES.ACKNOWLEDGED],
    ["mv3-pending", ABSC_ACTION_STATES.OUTCOME_PENDING],
  ]) {
    journalW1.appendEntry({
      action_id: id,
      idempotency_key: `idem-${id}`,
      reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
      state: st,
      action_hash: actionHash,
      target_binding: makeTargetBinding(),
    });
  }

  // Reinício do Service Worker
  const journalW2 = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS + 3_000 });
  const coordinatorW2 = new Mv3RecoveryCoordinator({ journal: journalW2, clock: () => FIXED_NOW_MS + 3_000 });
  const report = coordinatorW2.reconcileAfterCrash({ crashReason: "SW_OOM_KILL" });

  assert.deepEqual([...report.unconfirmed].sort(), ["mv3-acked", "mv3-dispatched", "mv3-pending"]);
  assert.equal(report.cancelled_before_dispatch.length, 0);

  for (const id of ["mv3-dispatched", "mv3-acked", "mv3-pending"]) {
    const latest = journalW2.getLatestByActionId(id);
    assert.equal(latest.state, ABSC_ACTION_STATES.UNCONFIRMED);
    assert.notEqual(latest.state, ABSC_ACTION_STATES.COMPLETED);
    assert.notEqual(latest.state, ABSC_ACTION_STATES.FAILED);
    // Blind retry estritamente proibido
    assert.throws(
      () => coordinatorW2.attemptBlindRetry(id),
      (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
    );
  }
});

test("ABSC-FX-021: rejeita explicitamente e fail-closed chrome.storage.session ou qualquer backend volátil como ledger durável", () => {
  const sessionBackend = {
    type: JOURNAL_BACKEND_TYPES.CHROME_STORAGE_SESSION,
    api: "chrome.storage.session",
    durability: "SESSION_VOLATILE",
    isSessionStorage: true,
    put() {},
    getAll() {
      return [];
    },
  };

  assert.throws(
    () => assertDurableJournalBackend(sessionBackend),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
  );

  assert.throws(
    () => new IndexedDbEffectJournalAdapter({ backend: sessionBackend }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
  );

  const memoryBackend = {
    type: JOURNAL_BACKEND_TYPES.MEMORY_VOLATILE,
    durability: "VOLATILE",
    volatile: true,
    put() {},
    getAll() {
      return [];
    },
  };
  assert.throws(
    () => new IndexedDbEffectJournalAdapter({ backend: memoryBackend }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
  );
});

test("ABSC-FX-022: integridade SHA-256 append-only de EffectJournalEntry em IndexedDB detecta adulteração, truncamento e reordenação", () => {
  const sharedStore = createSharedIndexedDbBackingStore();
  const journal = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS });
  const actionHash = parseAndHashRawAction({ type: "dom.click", target: "#a" }).action_hash;

  journal.appendEntry({
    action_id: "act-chain-1",
    idempotency_key: "idem-c1",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    state: ABSC_ACTION_STATES.INTENT_DURABLE,
    action_hash: actionHash,
  });
  journal.appendEntry({
    action_id: "act-chain-1",
    idempotency_key: "idem-c1",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    state: ABSC_ACTION_STATES.DISPATCHED,
    action_hash: actionHash,
  });
  assert.equal(journal.verifyIntegrity().valid, true);

  // 1. Adulteração de 1 campo no payload persistido
  const backup = structuredClone(sharedStore._rows);
  sharedStore._rows[1].state = ABSC_ACTION_STATES.COMPLETED;
  assert.throws(
    () => journal.verifyIntegrity(),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
  );

  // 2. Reordenação de entradas
  sharedStore._rows.splice(0, sharedStore._rows.length, structuredClone(backup[1]), structuredClone(backup[0]));
  assert.throws(
    () => journal.verifyIntegrity(),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
  );

  // 3. Truncamento da entrada inicial (gênese removida)
  sharedStore._rows.splice(0, sharedStore._rows.length, structuredClone(backup[1]));
  assert.throws(
    () => journal.verifyIntegrity(),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
  );
});

test("ABSC-FX-023: políticas AT_MOST_ONCE e IDEMPOTENT_RETRY a partir de UNCONFIRMED (bloqueia retry em AT_MOST_ONCE e exige mesma idempotency_key em IDEMPOTENT_RETRY)", () => {
  const sharedStore = createSharedIndexedDbBackingStore();
  const journal = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS });
  const coordinator = new Mv3RecoveryCoordinator({ journal, clock: () => FIXED_NOW_MS });
  const actionHash = parseAndHashRawAction({ type: "api.submit", order_id: "ord-99" }).action_hash;

  // Ação 1: AT_MOST_ONCE em DISPATCHED -> crash -> UNCONFIRMED
  journal.appendEntry({
    action_id: "act-amo",
    idempotency_key: "idem-amo-01",
    reconciliation_policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    state: ABSC_ACTION_STATES.DISPATCHED,
    action_hash: actionHash,
  });

  // Ação 2: IDEMPOTENT_RETRY em DISPATCHED -> crash -> UNCONFIRMED
  journal.appendEntry({
    action_id: "act-idem",
    idempotency_key: "idem-retry-01",
    reconciliation_policy: RECONCILIATION_POLICIES.IDEMPOTENT_RETRY,
    state: ABSC_ACTION_STATES.DISPATCHED,
    action_hash: actionHash,
  });

  coordinator.reconcileAfterCrash();

  // AT_MOST_ONCE proíbe retryFn
  assert.throws(
    () =>
      coordinator.resolveUnconfirmed({
        action_id: "act-amo",
        policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
        retryFn: () => ({ verified: true }),
      }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
  );

  // AT_MOST_ONCE sem retry encerra explicitamente como FAILED
  const amoResolved = coordinator.resolveUnconfirmed({
    action_id: "act-amo",
    policy: RECONCILIATION_POLICIES.AT_MOST_ONCE,
    abortReason: "OPERATOR_CONFIRMED_NO_RETRY",
  });
  assert.equal(amoResolved.state, ABSC_ACTION_STATES.FAILED);

  // IDEMPOTENT_RETRY rejeita idempotency_key divergente
  assert.throws(
    () =>
      coordinator.resolveUnconfirmed({
        action_id: "act-idem",
        policy: RECONCILIATION_POLICIES.IDEMPOTENT_RETRY,
        idempotency_key: "idem-chave-diferente",
        retryFn: () => ({ verified: true }),
      }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_IDEMPOTENCY_KEY_MISMATCH,
  );

  // IDEMPOTENT_RETRY com a MESMA idempotency_key executa retry controlado e conclui com evidência
  let retriedKey = null;
  const idemResolved = coordinator.resolveUnconfirmed({
    action_id: "act-idem",
    policy: RECONCILIATION_POLICIES.IDEMPOTENT_RETRY,
    idempotency_key: "idem-retry-01",
    retryFn: (ctx) => {
      retriedKey = ctx.idempotency_key;
      return {
        verified: true,
        evidence_hash: crypto.createHash("sha256").update("idempotent-ok").digest("hex"),
      };
    },
  });
  assert.equal(retriedKey, "idem-retry-01");
  assert.equal(idemResolved.state, ABSC_ACTION_STATES.COMPLETED);
  assert.equal(journal.verifyIntegrity().valid, true);
});

test("ABSC-FX-024: política REMOTE_RECONCILIATION resolve UNCONFIRMED apenas com prova remota Ed25519 verificada", () => {
  const remoteKeys = generateEd25519KeyPair();
  const attackerKeys = generateEd25519KeyPair();
  const sharedStore = createSharedIndexedDbBackingStore();
  const journal = new IndexedDbEffectJournalAdapter({ backend: sharedStore, clock: () => FIXED_NOW_MS });
  const coordinator = new Mv3RecoveryCoordinator({
    journal,
    remoteReconciliationPublicKey: remoteKeys.publicKey,
    clock: () => FIXED_NOW_MS,
  });

  const actionHash = parseAndHashRawAction({ type: "payment.capture", tx: "tx-777" }).action_hash;
  journal.appendEntry({
    action_id: "act-remote-01",
    idempotency_key: "idem-remote-777",
    reconciliation_policy: RECONCILIATION_POLICIES.REMOTE_RECONCILIATION,
    state: ABSC_ACTION_STATES.DISPATCHED,
    action_hash: actionHash,
  });

  coordinator.reconcileAfterCrash();
  assert.equal(journal.getLatestByActionId("act-remote-01").state, ABSC_ACTION_STATES.UNCONFIRMED);

  // Prova forjada com chave do atacante é rejeitada
  const forgedProof = signRemoteProof(
    {
      action_id: "act-remote-01",
      idempotency_key: "idem-remote-777",
      action_hash: actionHash,
      final_state: ABSC_ACTION_STATES.COMPLETED,
    },
    attackerKeys.privateKey,
  );
  assert.throws(
    () =>
      coordinator.resolveUnconfirmed({
        action_id: "act-remote-01",
        policy: RECONCILIATION_POLICIES.REMOTE_RECONCILIATION,
        remote_proof: forgedProof,
      }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
  );

  // Prova com action_hash adulterado é rejeitada
  const mismatchedProof = signRemoteProof(
    {
      action_id: "act-remote-01",
      idempotency_key: "idem-remote-777",
      action_hash: "a".repeat(64),
      final_state: ABSC_ACTION_STATES.COMPLETED,
    },
    remoteKeys.privateKey,
  );
  assert.throws(
    () =>
      coordinator.resolveUnconfirmed({
        action_id: "act-remote-01",
        policy: RECONCILIATION_POLICIES.REMOTE_RECONCILIATION,
        remote_proof: mismatchedProof,
      }),
    (err) => err instanceof AbscRecoveryError && err.code === ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
  );

  // Prova remota válida assinada pela autoridade confiável resolve para COMPLETED
  const validProof = signRemoteProof(
    {
      action_id: "act-remote-01",
      idempotency_key: "idem-remote-777",
      action_hash: actionHash,
      final_state: ABSC_ACTION_STATES.COMPLETED,
    },
    remoteKeys.privateKey,
  );
  const resolved = coordinator.resolveUnconfirmed({
    action_id: "act-remote-01",
    policy: RECONCILIATION_POLICIES.REMOTE_RECONCILIATION,
    remote_proof: validProof,
  });
  assert.equal(resolved.state, ABSC_ACTION_STATES.COMPLETED);
  assert.equal(journal.verifyIntegrity().valid, true);
});
