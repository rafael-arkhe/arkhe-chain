/**
 * Suíte de testes consumidores e negativos (adversariais) para:
 *   browser/arkhe-agi-browser/companion_ipc.mjs
 *
 * Contratos verificados:
 * - ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1 (Gate G6)
 * - Protocolo IPC autenticado (WebExtensions Native Messaging stdio + JCS + Ed25519 + mTLS local)
 * - Custódia de chaves + AB-M27 (ContainmentManager) + AB-M28 (GlobalKillSwitch) sob Landlock/Firecracker
 * - Critérios explícitos de transição em ControlRegistry para CTRL-EXT-LIMIT-01..06
 * - Teste negativo obrigatório: desconexão ou falha de autenticação derruba dispatch para CONTAINED
 *   e rebaixa os 6 controles CTRL-EXT-LIMIT-01..06 para NOT_ENFORCEABLE_IN_SCOPE.
 *
 * Execução:
 *   node --test browser/arkhe-agi-browser/tests/companion_ipc.test.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

import {
  COMPANION_CONTRACT_ID,
  COMPANION_GATE_ID,
  NATIVE_MESSAGING_MAX_FRAME_BYTES,
  MIN_LANDLOCK_NET_ABI_VERSION,
  FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS,
  ISOLATION_BACKENDS,
  CONTROL_STATES,
  AUDIT_STATES,
  ACTION_STATES,
  COMPANION_SESSION_STATES,
  COMPANION_IPC_MESSAGE_TYPES,
  COMPANION_REJECTION_CODES,
  EXTENSION_ONLY_LIMIT_IDS,
  COMPANION_CONTROL_TRANSITION_CRITERIA,
  COMPANION_CONTRACT_SPEC,
  CompanionIpcError,
  canonicalizeJcs,
  parseStrictJsonObject,
  encodeNativeMessageFrame,
  decodeNativeMessageFrame,
  validateIsolationProfile,
  signCompanionEnvelope,
  verifyCompanionEnvelope,
  issueExternalAuthorityToken,
  IsolatedContainmentManager,
  IsolatedGlobalKillSwitch,
  CompanionControlRegistry,
  CompanionHostProcess,
  CompanionIpcBroker,
} from "../companion_ipc.mjs";

const ALL_SIX_CAPABILITIES = Object.freeze([
  "os_process_isolation_attested",
  "hardware_hsm_custody_attested",
  "os_egress_policy_enforced",
  "managed_policy_verified",
  "os_persistence_integrity_verified",
  "external_exfiltration_guard_verified",
]);

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function makeLandlockProfile() {
  return {
    backend: ISOLATION_BACKENDS.LANDLOCK_LSM,
    runtime_mode: "production",
    abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
    restrict_network: true,
    restrict_filesystem: true,
  };
}

function makeFirecrackerProfile() {
  return {
    backend: ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    runtime_mode: "production",
    seccomp_strict: true,
    jailer_binary: "/usr/bin/jailer",
    firecracker_binary: "/usr/bin/firecracker",
    kernel_digest: `sha256:${sha256("vmlinux-arkhe-companion")}`,
    rootfs_digest: `sha256:${sha256("rootfs-arkhe-companion")}`,
    cgroup_v2: {
      cpu_max: "50000 100000",
      pids_max: 16,
      swap_max: 0,
    },
  };
}

function createHarness(options = {}) {
  let currentNowMs = options.initialNowMs ?? 1_767_000_000_000;
  const clock = () => currentNowMs;
  const advanceMs = (delta) => {
    currentNowMs += delta;
  };

  const extensionKeyPair = crypto.generateKeyPairSync("ed25519");
  const companionKeyPair = crypto.generateKeyPairSync("ed25519");
  const externalAuthorityKeyPair = crypto.generateKeyPairSync("ed25519");

  const extensionMtls = sha256("mtls-client-extension-cert-v1");
  const companionMtls = sha256("mtls-server-companion-cert-v1");

  const host = new CompanionHostProcess({
    companion_id: "arkhe-companion-desktop-01",
    key_id: "companion-ed25519-k1",
    keyPair: companionKeyPair,
    mtls_fingerprint: companionMtls,
    trustedExtensionPublicKeys: new Map([["ext-ed25519-k1", extensionKeyPair.publicKey]]),
    expectedExtensionMtlsFingerprint: extensionMtls,
    isolationProfile: options.isolationProfile ?? makeLandlockProfile(),
    attestedCapabilities: options.attestedCapabilities ?? ALL_SIX_CAPABILITIES,
    externalAuthorityPublicKey: externalAuthorityKeyPair.publicKey,
    clock,
  });

  const transportWrapper = {
    interceptResponse: null,
    sendFrame(frame) {
      const response = host.handleNativeFrame(frame);
      if (typeof this.interceptResponse === "function") {
        return this.interceptResponse(response, frame);
      }
      return response;
    },
  };

  const broker = new CompanionIpcBroker({
    extension_id: "arkhe-agi-browser-ext",
    extension_key_id: "ext-ed25519-k1",
    extensionKeyPair,
    extension_mtls_fingerprint: extensionMtls,
    trustedCompanionPublicKeys: new Map([["companion-ed25519-k1", companionKeyPair.publicKey]]),
    expectedCompanionMtlsFingerprint: companionMtls,
    stdioTransport: transportWrapper,
    heartbeatTimeoutMs: options.heartbeatTimeoutMs ?? 10_000,
    clock,
  });

  function promoteAllSixControls() {
    for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
      broker.promoteControl(controlId, {
        target_state: CONTROL_STATES.ENFORCED_VERIFIED,
        audit_state: AUDIT_STATES.NOT_APPLICABLE,
        code_location: "browser/arkhe-agi-browser/companion_ipc.mjs",
        verification_method: "runtime_negative_test",
        evidence_hash: sha256(`evidence-${controlId}-${currentNowMs}`),
        verified_at: currentNowMs,
        negative_test_passed: true,
      });
    }
  }

  return {
    clock,
    advanceMs,
    host,
    broker,
    transportWrapper,
    extensionKeyPair,
    companionKeyPair,
    externalAuthorityKeyPair,
    extensionMtls,
    companionMtls,
    promoteAllSixControls,
  };
}

function assertAllSixNotEnforceable(registry) {
  for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
    const rec = registry.get(controlId);
    assert.ok(rec, `Registro ausente para ${controlId}`);
    assert.equal(
      rec.control_state,
      CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
      `${controlId} deve estar em NOT_ENFORCEABLE_IN_SCOPE`,
    );
    assert.equal(
      rec.audit_state,
      AUDIT_STATES.EXTERNAL_DEPENDENCY,
      `${controlId} deve estar com audit_state EXTERNAL_DEPENDENCY`,
    );
    assert.equal(rec.evidence_hash, null, `${controlId} não pode reter evidence_hash após rebaixamento`);
  }
}

test("1. Contrato normativo ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1 (Gate G6) define critérios explícitos para CTRL-EXT-LIMIT-01..06", () => {
  assert.equal(COMPANION_CONTRACT_SPEC.contract_id, COMPANION_CONTRACT_ID);
  assert.equal(COMPANION_CONTRACT_SPEC.gate_id, COMPANION_GATE_ID);
  assert.equal(COMPANION_CONTRACT_SPEC.ipc_protocol.max_frame_bytes, NATIVE_MESSAGING_MAX_FRAME_BYTES);
  assert.deepEqual(Object.keys(COMPANION_CONTROL_TRANSITION_CRITERIA), [...EXTENSION_ONLY_LIMIT_IDS]);

  for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
    const criteria = COMPANION_CONTROL_TRANSITION_CRITERIA[controlId];
    assert.equal(criteria.default_control_state, CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE);
    assert.equal(criteria.default_audit_state, AUDIT_STATES.EXTERNAL_DEPENDENCY);
    assert.equal(criteria.required_companion_state, COMPANION_SESSION_STATES.AUTHENTICATED);
    assert.ok(criteria.required_isolation_backends.includes(ISOLATION_BACKENDS.LANDLOCK_LSM));
    assert.ok(criteria.required_isolation_backends.includes(ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM));
  }
});

test("2. Framing WebExtensions Native Messaging (stdio uint32 LE) codifica/decodifica e rejeita frames corrompidos ou > 1 MiB", () => {
  const payload = canonicalizeJcs({ b: 2, a: 1 });
  assert.equal(payload, '{"a":1,"b":2}');
  const frame = encodeNativeMessageFrame(payload);
  assert.equal(frame.readUInt32LE(0), Buffer.byteLength(payload, "utf8"));

  const decoded = decodeNativeMessageFrame(frame);
  assert.equal(decoded.payload_utf8, payload);

  // Truncamento falha fechado
  assert.throws(
    () => decodeNativeMessageFrame(frame.subarray(0, frame.length - 1)),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
  );

  // Bytes excedentes falham fechado
  assert.throws(
    () => decodeNativeMessageFrame(Buffer.concat([frame, Buffer.from([0x20])])),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
  );

  // Payload acima de 1 MiB falha fechado
  assert.throws(
    () => encodeNativeMessageFrame("x".repeat(NATIVE_MESSAGING_MAX_FRAME_BYTES + 1)),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_FRAME_TOO_LARGE,
  );
});

test("3. Parser JSON estrito rejeita chaves duplicadas e verifyCompanionEnvelope rejeita replay e expiração", () => {
  assert.throws(
    () => parseStrictJsonObject('{"a":1,"a":2}'),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_DUPLICATE_KEY,
  );

  const pair = crypto.generateKeyPairSync("ed25519");
  const fp = sha256("mtls-peer-test");
  const now = 1_767_000_000_000;
  const env = signCompanionEnvelope({
    message_type: COMPANION_IPC_MESSAGE_TYPES.HEARTBEAT_PING,
    sender_id: "ext-1",
    session_id: "sess-1",
    key_id: "k1",
    mtls_peer_fingerprint: fp,
    nonce: "nonce-unique-0001",
    issued_at_ms: now,
    ttl_ms: 5_000,
    payload: { ping: true },
    privateKey: pair.privateKey,
  });

  const usedNonces = new Set();
  const verified = verifyCompanionEnvelope({
    rawJsonOrEnvelope: canonicalizeJcs(env),
    trustedPublicKeys: new Map([["k1", pair.publicKey]]),
    expectedMtlsFingerprint: fp,
    expectedSessionId: "sess-1",
    usedNonces,
    nowMs: now + 1_000,
  });
  assert.equal(verified.nonce, "nonce-unique-0001");

  // Replay do mesmo nonce deve falhar
  assert.throws(
    () =>
      verifyCompanionEnvelope({
        rawJsonOrEnvelope: canonicalizeJcs(env),
        trustedPublicKeys: new Map([["k1", pair.publicKey]]),
        expectedMtlsFingerprint: fp,
        expectedSessionId: "sess-1",
        usedNonces,
        nowMs: now + 1_500,
      }),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_REPLAY,
  );

  // Envelope expirado deve falhar
  assert.throws(
    () =>
      verifyCompanionEnvelope({
        rawJsonOrEnvelope: canonicalizeJcs(env),
        trustedPublicKeys: new Map([["k1", pair.publicKey]]),
        expectedMtlsFingerprint: fp,
        expectedSessionId: "sess-1",
        usedNonces: new Set(),
        nowMs: now + 10_000,
      }),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_EXPIRED_ENVELOPE,
  );
});

test("4. Validação de isolamento Landlock LSM / Firecracker rejeita fallback permissivo e configurações fracas", () => {
  const landlockOk = validateIsolationProfile(makeLandlockProfile(), {});
  assert.equal(landlockOk.backend, ISOLATION_BACKENDS.LANDLOCK_LSM);

  const firecrackerOk = validateIsolationProfile(makeFirecrackerProfile(), {});
  assert.equal(firecrackerOk.backend, ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM);

  // Cada uma das 5 variáveis de fallback permissivo em produção falha fechado
  for (const envVar of FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS) {
    assert.throws(
      () => validateIsolationProfile(makeLandlockProfile(), { [envVar]: "1" }),
      (err) =>
        err instanceof CompanionIpcError &&
        err.code === COMPANION_REJECTION_CODES.REJECTED_PERMISSIVE_SANDBOX_FALLBACK,
    );
  }

  // Landlock ABI < 4 falha fechado
  assert.throws(
    () => validateIsolationProfile({ ...makeLandlockProfile(), abi_version: 3 }, {}),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
  );

  // Firecracker sem seccomp_strict falha fechado
  assert.throws(
    () => validateIsolationProfile({ ...makeFirecrackerProfile(), seccomp_strict: false }, {}),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
  );
});

test("5. Sem companion presente e autenticado, CTRL-EXT-LIMIT-01..06 permanecem em NOT_ENFORCEABLE_IN_SCOPE", () => {
  const { broker, clock } = createHarness();
  assertAllSixNotEnforceable(broker.controlRegistry);

  for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
    assert.throws(
      () =>
        broker.promoteControl(controlId, {
          target_state: CONTROL_STATES.ENFORCED_VERIFIED,
          code_location: "browser/arkhe-agi-browser/companion_ipc.mjs",
          verification_method: "runtime_negative_test",
          evidence_hash: sha256(`unauth-${controlId}`),
          verified_at: clock(),
          negative_test_passed: true,
        }),
      (err) =>
        err instanceof CompanionIpcError &&
        err.code === COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
    );
  }
  assertAllSixNotEnforceable(broker.controlRegistry);
});

test("6. TESTE NEGATIVO OBRIGATÓRIO: desconexão do companion derruba imediatamente o dispatch para CONTAINED e rebaixa CTRL-EXT-LIMIT-01..06 para NOT_ENFORCEABLE_IN_SCOPE", () => {
  const { host, broker, promoteAllSixControls } = createHarness({
    isolationProfile: makeFirecrackerProfile(),
  });

  // 1. Handshake autenticado e promoção válida dos 6 controles
  const snap = broker.connectAndAuthenticate();
  assert.equal(snap.session_state, COMPANION_SESSION_STATES.AUTHENTICATED);
  assert.equal(snap.isolation_backend, ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM);

  promoteAllSixControls();
  for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
    assert.equal(broker.controlRegistry.get(controlId).control_state, CONTROL_STATES.ENFORCED_VERIFIED);
  }

  // 2. Dispatch autorizado funciona enquanto o companion está conectado e autenticado
  const okDispatch = broker.dispatchAction({
    action_id: "act-001",
    action_type: "READ_DOM_SUMMARY",
  });
  assert.equal(okDispatch.authorized, true);
  assert.equal(okDispatch.dispatch_state, ACTION_STATES.DISPATCHED);

  // 3. Desconexão súbita do processo companion (EOF no canal stdio)
  host.disconnect();

  // 4. Novo dispatch deve falhar fechado imediatamente e derrubar para CONTAINED
  assert.throws(
    () =>
      broker.dispatchAction({
        action_id: "act-002",
        action_type: "READ_DOM_SUMMARY",
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED,
  );

  const afterDisconnect = broker.getSessionSnapshot();
  assert.equal(afterDisconnect.dispatch_state, ACTION_STATES.CONTAINED);
  assert.equal(afterDisconnect.session_state, COMPANION_SESSION_STATES.CONTAINED);
  assert.equal(afterDisconnect.contained, true);

  // 5. Todos os 6 controles CTRL-EXT-LIMIT-01..06 devem ter sido rebaixados imediatamente
  assertAllSixNotEnforceable(broker.controlRegistry);

  // 6. Qualquer tentativa subsequente de dispatch permanece bloqueada em CONTAINED
  assert.throws(
    () => broker.dispatchAction({ action_id: "act-003", action_type: "READ_DOM_SUMMARY" }),
    (err) => err instanceof CompanionIpcError && err.code === COMPANION_REJECTION_CODES.REJECTED_CONTAINED,
  );
});

test("7. TESTE NEGATIVO OBRIGATÓRIO: falha de autenticação do companion (assinatura Ed25519 adulterada) derruba dispatch para CONTAINED e rebaixa CTRL-EXT-LIMIT-01..06", () => {
  const { broker, transportWrapper, promoteAllSixControls } = createHarness();

  broker.connectAndAuthenticate();
  promoteAllSixControls();
  for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
    assert.equal(broker.controlRegistry.get(controlId).control_state, CONTROL_STATES.ENFORCED_VERIFIED);
  }

  // Adultera 1 caractere da assinatura Ed25519 na resposta do companion
  transportWrapper.interceptResponse = (rawFrame) => {
    const decoded = decodeNativeMessageFrame(rawFrame);
    const parsed = JSON.parse(decoded.payload_utf8);
    const sig = parsed.signature;
    const tamperedChar = sig[0] === "A" ? "B" : "A";
    parsed.signature = tamperedChar + sig.slice(1);
    return encodeNativeMessageFrame(canonicalizeJcs(parsed));
  };

  assert.throws(
    () =>
      broker.dispatchAction({
        action_id: "act-tampered-sig",
        action_type: "CLICK_ELEMENT",
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
  );

  const snap = broker.getSessionSnapshot();
  assert.equal(snap.dispatch_state, ACTION_STATES.CONTAINED);
  assert.equal(snap.session_state, COMPANION_SESSION_STATES.CONTAINED);
  assert.equal(snap.contained, true);
  assertAllSixNotEnforceable(broker.controlRegistry);
});

test("8. TESTE NEGATIVO OBRIGATÓRIO: falha de mTLS local ou timeout de heartbeat derruba dispatch para CONTAINED e rebaixa CTRL-EXT-LIMIT-01..06", () => {
  // Caso A: fingerprint mTLS local divergente no handshake
  const badMtlsHarness = createHarness();
  badMtlsHarness.transportWrapper.interceptResponse = (rawFrame) => {
    const decoded = decodeNativeMessageFrame(rawFrame);
    const parsed = JSON.parse(decoded.payload_utf8);
    parsed.mtls_peer_fingerprint = sha256("forged-mtls-cert");
    return encodeNativeMessageFrame(canonicalizeJcs(parsed));
  };

  assert.throws(
    () => badMtlsHarness.broker.connectAndAuthenticate(),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_MTLS_FINGERPRINT_MISMATCH,
  );
  assert.equal(badMtlsHarness.broker.getSessionSnapshot().dispatch_state, ACTION_STATES.CONTAINED);
  assertAllSixNotEnforceable(badMtlsHarness.broker.controlRegistry);

  // Caso B: timeout de heartbeat após sessão autenticada e 6 controles promovidos
  const timeoutHarness = createHarness({ heartbeatTimeoutMs: 5_000 });
  timeoutHarness.broker.connectAndAuthenticate();
  timeoutHarness.promoteAllSixControls();
  timeoutHarness.advanceMs(6_000);

  assert.throws(
    () => timeoutHarness.broker.dispatchAction({ action_id: "act-stale-hb", action_type: "NAVIGATE" }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_HEARTBEAT_TIMEOUT,
  );
  assert.equal(timeoutHarness.broker.getSessionSnapshot().dispatch_state, ACTION_STATES.CONTAINED);
  assertAllSixNotEnforceable(timeoutHarness.broker.controlRegistry);
});

test("9. AB-M27 (ContainmentManager) e AB-M28 (GlobalKillSwitch) em processo isolado bloqueiam override pelo agente/extensão e só aceitam autoridade externa", () => {
  const { host, broker, externalAuthorityKeyPair, promoteAllSixControls, clock } = createHarness();

  broker.connectAndAuthenticate();
  promoteAllSixControls();

  // Ativa Kill Switch global (AB-M28) no processo companion isolado
  const ksState = host.killSwitch.engage({
    reason: "Anomalia crítica detectada fora do navegador",
    actor_id: "human-secops-01",
  });
  assert.equal(ksState.active, true);
  assert.equal(ksState.epoch, 1);

  // Tentativa da extensão/agente de resetar AB-M28 deve falhar
  assert.throws(
    () =>
      host.killSwitch.reset({
        actor_id: "arkhe-agi-browser-ext",
        actor_type: "EXTENSION",
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
  );
  assert.equal(host.killSwitch.isActive(), true);

  // Dispatch da extensão contra companion com AB-M28 ativo cai em CONTAINED e rebaixa os 6 controles
  assert.throws(
    () => broker.dispatchAction({ action_id: "act-under-ks", action_type: "SUBMIT_FORM" }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE,
  );
  assert.equal(broker.getSessionSnapshot().dispatch_state, ACTION_STATES.CONTAINED);
  assertAllSixNotEnforceable(broker.controlRegistry);

  // Reset legítimo com token de autoridade externa assinado (Ed25519) funciona e avança época
  const validToken = issueExternalAuthorityToken({
    action: "KILL_SWITCH_RESET",
    issuer_id: "human-secops-01",
    issued_at_ms: clock(),
    privateKey: externalAuthorityKeyPair.privateKey,
  });
  const resetState = host.killSwitch.reset({
    actor_id: "human-secops-01",
    actor_type: "HUMAN_OPERATOR",
    authority_token: validToken,
  });
  assert.equal(resetState.active, false);
  assert.equal(resetState.epoch, 2);

  // Mesmo bloqueio de override para AB-M27 (ContainmentManager)
  host.containmentManager.engage({ reason: "Incidente local", actor_id: "watchdog" });
  assert.throws(
    () =>
      host.containmentManager.disengage({
        actor_id: "agent-01",
        actor_type: "AGENT",
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
  );
});

test("10. Promoção com método documental/mock ou sem capacidade específica atestada falha fechado", () => {
  const { broker, clock } = createHarness({
    attestedCapabilities: ["os_process_isolation_attested"], // apenas CTRL-EXT-LIMIT-01 atestado
  });
  broker.connectAndAuthenticate();

  // Método documental proibido mesmo para controle com capacidade atestada
  assert.throws(
    () =>
      broker.promoteControl("CTRL-EXT-LIMIT-01", {
        target_state: CONTROL_STATES.ENFORCED_VERIFIED,
        code_location: "browser/arkhe-agi-browser/companion_ipc.mjs",
        verification_method: "DOCUMENTARY_ONLY",
        evidence_hash: sha256("doc-only"),
        verified_at: clock(),
        negative_test_passed: true,
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
  );

  // CTRL-EXT-LIMIT-02 (HSM) sem capacidade atestada permanece em NOT_ENFORCEABLE_IN_SCOPE
  assert.throws(
    () =>
      broker.promoteControl("CTRL-EXT-LIMIT-02", {
        target_state: CONTROL_STATES.ENFORCED_VERIFIED,
        code_location: "browser/arkhe-agi-browser/companion_ipc.mjs",
        verification_method: "runtime_negative_test",
        evidence_hash: sha256("hsm-missing"),
        verified_at: clock(),
        negative_test_passed: true,
      }),
    (err) =>
      err instanceof CompanionIpcError &&
      err.code === COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
  );
  assert.equal(
    broker.controlRegistry.get("CTRL-EXT-LIMIT-02").control_state,
    CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
  );
});
