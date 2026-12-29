/**
 * @fileoverview Contrato normativo `ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1` (Gate G6)
 * e implementação *fail-closed* do Broker IPC autenticado entre a WebExtension do
 * Arkhe AGI Browser e o processo Native Companion / Arkhe Browser Desktop fora do navegador.
 *
 * Normas aplicáveis:
 * - ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1 (Gate G6 — Native Companion / Desktop)
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - AB-M27 (`ContainmentManager`) e AB-M28 (`GlobalKillSwitch`) em processo isolado
 * - RFC 8785 (JSON Canonicalization Scheme - JCS)
 * - WebExtensions Native Messaging sobre stdio (framing uint32 little-endian)
 *
 * Referências de isolamento já presentes em `arkhe-chain`:
 * - `barrier/arkhe-barrier/src/host_isolation.rs` (Landlock LSM ABI >= 4 + Firecracker microVM)
 * - `orchestration/arkhe-broker-daemon/src/kill_switch.rs` (`KillSwitchController` via SO_PEERCRED)
 * - `kernel/arkhe-kernel/src/kill_switch_model.rs` (monotonicidade de época e fail-closed)
 *
 * Zero dependências externas: utiliza exclusivamente `node:crypto`.
 */

import crypto from "node:crypto";

export const COMPANION_CONTRACT_ID = "ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1";
export const COMPANION_GATE_ID = "G6";
export const SECURITY_CONTRACT_ID = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";
export const BASE_CONTROL_ID = "CTRL-BASE-001";

/**
 * Limite máximo normativo de um frame WebExtensions Native Messaging (1 MiB).
 * @readonly
 */
export const NATIVE_MESSAGING_MAX_FRAME_BYTES = 1_048_576;

/**
 * Versão mínima da ABI do Linux Landlock LSM exigida com confinamento de rede TCP
 * (`LANDLOCK_ACCESS_NET_BIND_TCP` / `LANDLOCK_ACCESS_NET_CONNECT_TCP`), em paridade com
 * `barrier/arkhe-barrier/src/host_isolation.rs::MIN_LANDLOCK_NET_ABI_VERSION`.
 * @readonly
 */
export const MIN_LANDLOCK_NET_ABI_VERSION = 4;

/**
 * Variáveis de ambiente de fallback permissivo proibidas em produção, em paridade com
 * `barrier/arkhe-barrier/src/host_isolation.rs::FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS`.
 * @readonly
 */
export const FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS = Object.freeze([
  "ARKHE_SANDBOX_PERMISSIVE_FALLBACK",
  "ARKHE_ALLOW_PERMISSIVE_SANDBOX",
  "ARKHE_SANDBOX_FALLBACK",
  "ARKHE_ALLOW_UNCONFINED",
  "ARKHE_DISABLE_SANDBOX",
]);

/**
 * Parâmetros canônicos de isolamento Landlock/Firecracker em `arkhe-chain`.
 * @readonly
 */
export const ARKHE_CHAIN_ISOLATION_DEFAULTS = Object.freeze({
  landlock_min_net_abi_version: MIN_LANDLOCK_NET_ABI_VERSION,
  firecracker_cgroup_cpu_max: "50000 100000",
  firecracker_cgroup_pids_max: 16,
  firecracker_cgroup_swap_max: 0,
  host_isolation_source: "barrier/arkhe-barrier/src/host_isolation.rs",
  kill_switch_daemon_source: "orchestration/arkhe-broker-daemon/src/kill_switch.rs",
  kill_switch_kernel_model: "kernel/arkhe-kernel/src/kill_switch_model.rs",
});

/**
 * Backends de isolamento de processo aceitos pelo Gate G6 para o Native Companion.
 * @readonly
 */
export const ISOLATION_BACKENDS = Object.freeze({
  LANDLOCK_LSM: "landlock_lsm",
  FIRECRACKER_MICRO_VM: "firecracker_micro_vm",
});

/**
 * Separadores de domínio criptográfico imutáveis do protocolo IPC do Companion.
 * @readonly
 */
export const COMPANION_DOMAIN_SEPARATORS = Object.freeze({
  IPC_ENVELOPE: "ARKHE-AGI-BROWSER-COMPANION-IPC-v0.1:",
  HANDSHAKE: "ARKHE-AGI-BROWSER-COMPANION-HANDSHAKE-v0.1:",
  AUTHORITY_TOKEN: "ARKHE-AGI-BROWSER-COMPANION-AUTHORITY-v0.1:",
  CONTAINMENT: "ARKHE-AGI-BROWSER-CONTAINMENT-v0.1:",
  AUDIT_LEDGER: "ARKHE-AGI-BROWSER-COMPANION-LEDGER-v0.1:",
});

/**
 * Os 5 estados canônicos de controle de `CTRL-BASE-001`.
 * @readonly
 */
export const CONTROL_STATES = Object.freeze({
  PLANNED: "PLANNED",
  SPECIFIED: "SPECIFIED",
  IMPLEMENTED_UNVERIFIED: "IMPLEMENTED_UNVERIFIED",
  ENFORCED_VERIFIED: "ENFORCED_VERIFIED",
  NOT_ENFORCEABLE_IN_SCOPE: "NOT_ENFORCEABLE_IN_SCOPE",
});

/**
 * Os 4 estados canônicos de auditoria de `CTRL-BASE-001`.
 * @readonly
 */
export const AUDIT_STATES = Object.freeze({
  FAILED: "FAILED",
  NOT_TESTED: "NOT_TESTED",
  NOT_APPLICABLE: "NOT_APPLICABLE",
  EXTERNAL_DEPENDENCY: "EXTERNAL_DEPENDENCY",
});

/**
 * Campos obrigatórios do schema `ControlRecord` (`CTRL-BASE-001`).
 * @readonly
 */
export const CONTROL_RECORD_FIELDS = Object.freeze([
  "control_id",
  "control_state",
  "audit_state",
  "enforcement_layer",
  "code_location",
  "verification_method",
  "evidence_hash",
  "verified_at",
  "limitations",
]);

/**
 * Estados formais da máquina de estados de dispatch (alinhados a `AB-M24` / `AB-M25`).
 * @readonly
 */
export const ACTION_STATES = Object.freeze({
  CREATED: "CREATED",
  PLANNED: "PLANNED",
  VALIDATED: "VALIDATED",
  AUTHORIZED: "AUTHORIZED",
  DISPATCHED: "DISPATCHED",
  OUTCOME_VERIFICATION: "OUTCOME_VERIFICATION",
  COMPLETED: "COMPLETED",
  FAILED: "FAILED",
  FAILED_OUTCOME_UNVERIFIED: "FAILED_OUTCOME_UNVERIFIED",
  REJECTED: "REJECTED",
  ABORTED: "ABORTED",
  ABORTED_REVOKED: "ABORTED_REVOKED",
  CONTAINED: "CONTAINED",
});

/**
 * Modos de execução suportados pelo Arkhe AGI Browser.
 * @readonly
 */
export const EXECUTION_MODE = Object.freeze({
  EXTENSION_ONLY: "extension_only",
  NATIVE_COMPANION_DESKTOP: "native_companion_desktop",
  MANAGED_ENTERPRISE_BROWSER: "managed_enterprise_browser",
  HARDENED_OS_CONTAINER: "hardened_os_container",
});

/**
 * Estados de ciclo de vida da sessão IPC entre extensão e Native Companion.
 * @readonly
 */
export const COMPANION_SESSION_STATES = Object.freeze({
  DISCONNECTED: "DISCONNECTED",
  AUTHENTICATING: "AUTHENTICATING",
  AUTHENTICATED: "AUTHENTICATED",
  CONTAINED: "CONTAINED",
});

/**
 * Tipos de mensagens permitidos no envelope IPC autenticado sobre stdio.
 * @readonly
 */
export const COMPANION_IPC_MESSAGE_TYPES = Object.freeze({
  HANDSHAKE_INIT: "HANDSHAKE_INIT",
  HANDSHAKE_ACK: "HANDSHAKE_ACK",
  HEARTBEAT_PING: "HEARTBEAT_PING",
  HEARTBEAT_PONG: "HEARTBEAT_PONG",
  DISPATCH_ACTION: "DISPATCH_ACTION",
  DISPATCH_RESULT: "DISPATCH_RESULT",
  CONTROL_ATTESTATION: "CONTROL_ATTESTATION",
  CONTAINMENT_ENGAGE: "CONTAINMENT_ENGAGE",
  KILL_SWITCH_ENGAGE: "KILL_SWITCH_ENGAGE",
});

/**
 * Códigos canônicos de rejeição e falha *fail-closed* do Broker IPC.
 * @readonly
 */
export const COMPANION_REJECTION_CODES = Object.freeze({
  NOT_IMPLEMENTED: "FAIL_CLOSED:NOT_IMPLEMENTED",
  REJECTED_INVALID_FRAME: "REJECTED_INVALID_FRAME",
  REJECTED_FRAME_TOO_LARGE: "REJECTED_FRAME_TOO_LARGE",
  REJECTED_INVALID_JSON: "REJECTED_INVALID_JSON",
  REJECTED_DUPLICATE_KEY: "REJECTED_DUPLICATE_KEY",
  REJECTED_NON_CANONICAL_VALUE: "REJECTED_NON_CANONICAL_VALUE",
  REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
  REJECTED_UNTRUSTED_COMPANION_KEY: "REJECTED_UNTRUSTED_COMPANION_KEY",
  REJECTED_MTLS_FINGERPRINT_MISMATCH: "REJECTED_MTLS_FINGERPRINT_MISMATCH",
  REJECTED_REPLAY: "REJECTED_REPLAY",
  REJECTED_EXPIRED_ENVELOPE: "REJECTED_EXPIRED_ENVELOPE",
  REJECTED_COMPANION_DISCONNECTED: "REJECTED_COMPANION_DISCONNECTED",
  REJECTED_COMPANION_UNAUTHENTICATED: "REJECTED_COMPANION_UNAUTHENTICATED",
  REJECTED_HEARTBEAT_TIMEOUT: "REJECTED_HEARTBEAT_TIMEOUT",
  REJECTED_CONTAINED: "REJECTED_CONTAINED",
  REJECTED_KILL_SWITCH_ACTIVE: "REJECTED_KILL_SWITCH_ACTIVE",
  REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE: "REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE",
  REJECTED_INVALID_ISOLATION_PROFILE: "REJECTED_INVALID_ISOLATION_PROFILE",
  REJECTED_PERMISSIVE_SANDBOX_FALLBACK: "REJECTED_PERMISSIVE_SANDBOX_FALLBACK",
  REJECTED_CONTROL_PROMOTION_VIOLATION: "REJECTED_CONTROL_PROMOTION_VIOLATION",
});

/**
 * Métodos de verificação runtime aceitos para promoção de controles sob o Companion.
 * @readonly
 */
export const ALLOWED_RUNTIME_VERIFICATION_METHODS = Object.freeze([
  "runtime_adversarial_test",
  "runtime_negative_test",
  "runtime_consumer_adversarial_test",
  "CRYPTOGRAPHIC_ATTESTATION",
  "RUNTIME_E2E_VERIFIED",
  "LIVE_HARNESS_PROBE",
]);

/**
 * Métodos proibidos para promoção a `ENFORCED_VERIFIED` (`CTRL-BASE-001`).
 * @readonly
 */
export const FORBIDDEN_VERIFICATION_METHODS = Object.freeze([
  "documentation",
  "spec",
  "readme",
  "adr",
  "markdown",
  "design_doc",
  "mock",
  "stub",
  "static_config",
  "yaml_config",
  "json_config",
  "config_only",
  "DOCUMENTARY",
  "DOCUMENTARY_ONLY",
  "DOC_ONLY",
  "MOCK",
  "MOCKED",
  "STATIC",
  "STATIC_ANALYSIS",
  "SELF_ATTESTED",
  "MANUAL_CLAIM",
  "NONE",
]);

/**
 * Os 6 identificadores canônicos de limites *extension-only* (`CTRL-EXT-LIMIT-01..06`).
 * @readonly
 */
export const EXTENSION_ONLY_LIMIT_IDS = Object.freeze([
  "CTRL-EXT-LIMIT-01",
  "CTRL-EXT-LIMIT-02",
  "CTRL-EXT-LIMIT-03",
  "CTRL-EXT-LIMIT-04",
  "CTRL-EXT-LIMIT-05",
  "CTRL-EXT-LIMIT-06",
]);

/**
 * Critérios normativos explícitos de transição em `ControlRegistry` para cada um dos
 * 6 controles `CTRL-EXT-LIMIT-01..06` sob o Gate G6 (`ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1`).
 *
 * Regra invariante: na ausência de Native Companion presente, autenticado (Ed25519 + mTLS local)
 * e com isolamento verificado, TODOS os 6 controles permanecem estritamente em
 * `NOT_ENFORCEABLE_IN_SCOPE` com `audit_state = EXTERNAL_DEPENDENCY`.
 * @readonly
 */
export const COMPANION_CONTROL_TRANSITION_CRITERIA = Object.freeze({
  "CTRL-EXT-LIMIT-01": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-01",
    category: "os_process_isolation",
    title_pt_br: "Isolamento de processo no sistema operacional (SO)",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "os_process_isolation_attested",
    required_enforcement_layer: "COMPANION_OS_ISOLATION",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado (Ed25519 + mTLS local), perfil Landlock LSM (ABI >= 4 com restrict_network=true) ou Firecracker microVM (seccomp_strict=true e cgroups v2), evidência SHA-256 fresca e teste negativo aprovado em runtime.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "ISOLATION_ATTESTATION_INVALID",
    ]),
    arkhe_chain_reference: "barrier/arkhe-barrier/src/host_isolation.rs",
  }),
  "CTRL-EXT-LIMIT-02": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-02",
    category: "hardware_hsm_custody",
    title_pt_br: "Custódia criptográfica em hardware / HSM",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "hardware_hsm_custody_attested",
    required_enforcement_layer: "COMPANION_HSM_KMS_CUSTODY",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado operando custódia de chaves fora do navegador vinculada a HSM/TPM 2.0/KMS com atestação criptográfica verificável, evidência SHA-256 fresca e teste negativo aprovado.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "HSM_CUSTODY_ATTESTATION_MISSING",
    ]),
    arkhe_chain_reference: "orchestration/arkhe-broker-daemon/src/kms.rs",
  }),
  "CTRL-EXT-LIMIT-03": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-03",
    category: "out_of_browser_egress_blocking",
    title_pt_br: "Bloqueio de egress de rede fora do navegador",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "os_egress_policy_enforced",
    required_enforcement_layer: "COMPANION_EGRESS_FIREWALL",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado, confinamento de rede TCP/egress ativo no SO (Landlock ABI >= 4 restrict_network, Firecracker sem rede externa ou firewall/eBPF verificado), evidência SHA-256 fresca e teste negativo aprovado.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "EGRESS_POLICY_UNVERIFIED",
    ]),
    arkhe_chain_reference: "barrier/arkhe-barrier/src/host_isolation.rs",
  }),
  "CTRL-EXT-LIMIT-04": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-04",
    category: "corporate_managed_policy_enforcement",
    title_pt_br: "Imposição de política gerenciada corporativa",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "managed_policy_verified",
    required_enforcement_layer: "COMPANION_MANAGED_POLICY",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado verificando política corporativa gerenciada (MDM/GPO/perfil imutável assinado) fora do alcance da extensão, evidência SHA-256 fresca e teste negativo aprovado.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "MANAGED_POLICY_TAMPERED",
    ]),
    arkhe_chain_reference: "governance/arkhe-governance",
  }),
  "CTRL-EXT-LIMIT-05": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-05",
    category: "os_kernel_persistence_protection",
    title_pt_br: "Proteção de persistência em nível de SO / kernel",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "os_persistence_integrity_verified",
    required_enforcement_layer: "COMPANION_WORM_PERSISTENCE",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado persistindo estado e trilha em armazenamento protegido fora do perfil do navegador (journal/WORM + integridade de SO dm-verity/IMA), evidência SHA-256 fresca e teste negativo aprovado.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "PERSISTENCE_INTEGRITY_FAILED",
    ]),
    arkhe_chain_reference: "orchestration/arkhe-broker-daemon/src/kill_switch.rs",
  }),
  "CTRL-EXT-LIMIT-06": Object.freeze({
    control_id: "CTRL-EXT-LIMIT-06",
    category: "external_app_exfiltration_prevention",
    title_pt_br: "Prevenção de exfiltração por aplicativos externos",
    default_control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    default_audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    required_companion_state: COMPANION_SESSION_STATES.AUTHENTICATED,
    required_isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    required_capability: "external_exfiltration_guard_verified",
    required_enforcement_layer: "COMPANION_SESSION_DLP_GUARD",
    transition_criteria_pt_br:
      "Transita de NOT_ENFORCEABLE_IN_SCOPE somente com Native Companion autenticado validando isolamento de sessão do SO / DLP / EDR contra leitura por aplicativos externos, evidência SHA-256 fresca e teste negativo aprovado.",
    downgrade_triggers: Object.freeze([
      "COMPANION_DISCONNECTED",
      "COMPANION_AUTH_FAILED",
      "HEARTBEAT_TIMEOUT",
      "EXTERNAL_EXFILTRATION_GUARD_UNAVAILABLE",
    ]),
    arkhe_chain_reference: "barrier/arkhe-barrier/src/host_isolation.rs",
  }),
});

/**
 * Especificação normativa consolidada do Gate G6 (`ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1`).
 * @readonly
 */
export const COMPANION_CONTRACT_SPEC = Object.freeze({
  contract_id: COMPANION_CONTRACT_ID,
  gate_id: COMPANION_GATE_ID,
  parent_security_contract_id: SECURITY_CONTRACT_ID,
  base_control_id: BASE_CONTROL_ID,
  title_pt_br:
    "Contrato Normativo do Native Companion / Arkhe Browser Desktop (Gate G6) e Broker IPC Autenticado",
  ipc_protocol: Object.freeze({
    transport: "WebExtensions Native Messaging sobre stdio (framing uint32 little-endian)",
    max_frame_bytes: NATIVE_MESSAGING_MAX_FRAME_BYTES,
    canonicalization: "RFC 8785 (JCS) com rejeição estrita de chaves JSON duplicadas",
    authentication: "Ed25519 com separador de domínio dedicado + binding mTLS local (fingerprint SHA-256 mútuo)",
    replay_protection: "Nonce único por envelope + janela TTL monotônica",
  }),
  custody_and_isolation: Object.freeze({
    key_custody_boundary: "Processo Native Companion isolado fora do navegador; a extensão nunca recebe chave privada.",
    kill_switch_module: "AB-M28 (GlobalKillSwitch) em processo isolado fora do controle do agente/extensão",
    containment_module: "AB-M27 (ContainmentManager) em processo isolado fora do controle do agente/extensão",
    isolation_backends: Object.freeze([
      ISOLATION_BACKENDS.LANDLOCK_LSM,
      ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM,
    ]),
    arkhe_chain_references: ARKHE_CHAIN_ISOLATION_DEFAULTS,
  }),
  fail_closed_invariants: Object.freeze([
    "Desconexão do companion (EOF/close ou timeout de heartbeat) transiciona imediatamente o dispatch para CONTAINED.",
    "Falha de autenticação do companion (assinatura Ed25519, mTLS local, JCS, replay ou expiração) transiciona imediatamente o dispatch para CONTAINED.",
    "Qualquer transição para CONTAINED por desconexão ou falha de autenticação rebaixa imediatamente os 6 controles CTRL-EXT-LIMIT-01..06 para NOT_ENFORCEABLE_IN_SCOPE (audit_state=EXTERNAL_DEPENDENCY).",
    "Ausência de companion presente e autenticado mantém CTRL-EXT-LIMIT-01..06 travados em NOT_ENFORCEABLE_IN_SCOPE.",
  ]),
  control_transition_criteria: COMPANION_CONTROL_TRANSITION_CRITERIA,
});

/**
 * Erro normativo *fail-closed* emitido pelo Broker IPC do Native Companion.
 */
export class CompanionIpcError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "CompanionIpcError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/* -------------------------------------------------------------------------- */
/* Utilitários internos determinísticos                                       */
/* -------------------------------------------------------------------------- */

const HEX_64_REGEX = /^[0-9a-f]{64}$/;
const SHA256_PREFIXED_REGEX = /^sha256:[0-9a-f]{64}$/;
const ZERO_HASH_64 = "0".repeat(64);
const ALLOWED_METHODS_SET = new Set(ALLOWED_RUNTIME_VERIFICATION_METHODS);
const FORBIDDEN_METHODS_SET = new Set(
  FORBIDDEN_VERIFICATION_METHODS.map((m) => m.toLowerCase()),
);
const VALID_CONTROL_STATES_SET = new Set(Object.values(CONTROL_STATES));
const VALID_AUDIT_STATES_SET = new Set(Object.values(AUDIT_STATES));
const EXTENSION_LIMIT_SET = new Set(EXTENSION_ONLY_LIMIT_IDS);
const VALID_MESSAGE_TYPES_SET = new Set(Object.values(COMPANION_IPC_MESSAGE_TYPES));
const ALLOWED_DISABLED_ENV_VALUES = new Set([
  "",
  "0",
  "false",
  "none",
  "disabled",
  "fail_closed",
]);
const ALLOWED_AUTHORITY_ACTORS = new Set(["HUMAN_OPERATOR", "EXTERNAL_AUTHORITY"]);

function deepFreeze(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return value;
  }
  for (const key of Object.keys(value)) {
    deepFreeze(value[key]);
  }
  return Object.freeze(value);
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function constantTimeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseTimestampMs(value) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.length > 0) {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  return null;
}

function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

/* -------------------------------------------------------------------------- */
/* 1. JCS (RFC 8785) e Parser JSON Estrito (zero chaves duplicadas)           */
/* -------------------------------------------------------------------------- */

/**
 * Canonicaliza um valor JSON segundo RFC 8785 (JCS).
 * Rejeita `NaN`, `Infinity`, `-Infinity`, `undefined`, `BigInt`, `Symbol` e funções.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJcs(value) {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
        "Valor numérico não finito (NaN/Infinity) é proibido em JCS (RFC 8785).",
      );
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "undefined" || t === "bigint" || t === "symbol" || t === "function") {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
      `Tipo não canônico em JCS (RFC 8785): ${t}`,
    );
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => canonicalizeJcs(item));
    return `[${items.join(",")}]`;
  }
  const keys = Object.keys(value).sort(compareUtf16CodeUnits);
  const parts = [];
  for (const key of keys) {
    const prop = value[key];
    if (prop === undefined) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
        `Propriedade '${key}' com valor undefined é proibida em JCS estrito.`,
        { key },
      );
    }
    parts.push(`${JSON.stringify(key)}:${canonicalizeJcs(prop)}`);
  }
  return `{${parts.join(",")}}`;
}

/**
 * Scanner JSON recursivo estrito para rejeitar chaves duplicadas em qualquer profundidade.
 * @param {string} src
 */
function assertNoDuplicateJsonKeys(src) {
  let pos = 0;
  const len = src.length;

  function skipWs() {
    while (pos < len) {
      const ch = src.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function readString() {
    if (src[pos] !== '"') {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
        `Esperado início de string na posição ${pos}.`,
      );
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = src[pos];
      if (ch === "\\") {
        pos += 2;
        if (pos > len) {
          throw new CompanionIpcError(
            COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
            "Sequência de escape incompleta em JSON.",
          );
        }
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return JSON.parse(src.slice(start, pos));
      }
      if (src.charCodeAt(pos) < 0x20) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
          "Caractere de controle não escapado em string JSON.",
        );
      }
      pos += 1;
    }
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "String JSON não terminada.",
    );
  }

  function readValue() {
    skipWs();
    if (pos >= len) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
        "Fim inesperado da entrada JSON.",
      );
    }
    const ch = src[pos];
    if (ch === "{") {
      pos += 1;
      skipWs();
      const seenKeys = new Set();
      if (src[pos] === "}") {
        pos += 1;
        return;
      }
      while (true) {
        skipWs();
        const key = readString();
        if (seenKeys.has(key)) {
          throw new CompanionIpcError(
            COMPANION_REJECTION_CODES.REJECTED_DUPLICATE_KEY,
            `Chave JSON duplicada rejeitada (fail-closed): '${key}'.`,
            { key },
          );
        }
        seenKeys.add(key);
        skipWs();
        if (src[pos] !== ":") {
          throw new CompanionIpcError(
            COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
            `Esperado ':' após chave '${key}'.`,
          );
        }
        pos += 1;
        readValue();
        skipWs();
        if (src[pos] === ",") {
          pos += 1;
          continue;
        }
        if (src[pos] === "}") {
          pos += 1;
          return;
        }
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
          `Esperado ',' ou '}' na posição ${pos}.`,
        );
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      if (src[pos] === "]") {
        pos += 1;
        return;
      }
      while (true) {
        readValue();
        skipWs();
        if (src[pos] === ",") {
          pos += 1;
          continue;
        }
        if (src[pos] === "]") {
          pos += 1;
          return;
        }
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
          `Esperado ',' ou ']' na posição ${pos}.`,
        );
      }
    }
    if (ch === '"') {
      readString();
      return;
    }
    if (src.startsWith("true", pos)) {
      pos += 4;
      return;
    }
    if (src.startsWith("false", pos)) {
      pos += 5;
      return;
    }
    if (src.startsWith("null", pos)) {
      pos += 4;
      return;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(src.slice(pos));
    if (numMatch) {
      pos += numMatch[0].length;
      return;
    }
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Token JSON inválido na posição ${pos}.`,
    );
  }

  readValue();
  skipWs();
  if (pos !== len) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "Bytes excedentes após o objeto JSON.",
    );
  }
}

/**
 * Faz o parse estrito de um objeto JSON rejeitando chaves duplicadas e tipos não-objeto.
 * @param {string} rawJson
 * @returns {Record<string, unknown>}
 */
export function parseStrictJsonObject(rawJson) {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "Entrada JSON vazia ou não textual.",
    );
  }
  assertNoDuplicateJsonKeys(rawJson);
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Falha ao analisar JSON: ${err.message}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "Envelope IPC deve ser um objeto JSON.",
    );
  }
  return parsed;
}

/* -------------------------------------------------------------------------- */
/* 2. Framing WebExtensions Native Messaging sobre stdio (uint32 LE)          */
/* -------------------------------------------------------------------------- */

/**
 * Codifica um payload em frame WebExtensions Native Messaging (`uint32` LE + bytes UTF-8).
 * @param {string|Uint8Array} payload
 * @param {number} [maxFrameBytes]
 * @returns {Buffer}
 */
export function encodeNativeMessageFrame(
  payload,
  maxFrameBytes = NATIVE_MESSAGING_MAX_FRAME_BYTES,
) {
  const payloadBuf =
    typeof payload === "string"
      ? Buffer.from(payload, "utf8")
      : payload instanceof Uint8Array
        ? Buffer.from(payload)
        : null;

  if (!payloadBuf || payloadBuf.length === 0) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
      "Payload Native Messaging ausente ou vazio.",
    );
  }
  if (payloadBuf.length > maxFrameBytes) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_FRAME_TOO_LARGE,
      `Frame Native Messaging excede o limite máximo de ${maxFrameBytes} bytes (${payloadBuf.length} bytes).`,
      { payload_bytes: payloadBuf.length, max_frame_bytes: maxFrameBytes },
    );
  }

  const header = Buffer.alloc(4);
  header.writeUInt32LE(payloadBuf.length, 0);
  return Buffer.concat([header, payloadBuf]);
}

/**
 * Decodifica um frame WebExtensions Native Messaging (`uint32` LE + bytes UTF-8) em modo fail-closed.
 * @param {Uint8Array} frameBuffer
 * @param {number} [maxFrameBytes]
 * @returns {{ payload_utf8: string, payload_bytes: number, total_bytes: number }}
 */
export function decodeNativeMessageFrame(
  frameBuffer,
  maxFrameBytes = NATIVE_MESSAGING_MAX_FRAME_BYTES,
) {
  if (!(frameBuffer instanceof Uint8Array) || frameBuffer.length < 4) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
      "Frame Native Messaging inválido ou menor que o cabeçalho uint32 LE de 4 bytes.",
    );
  }
  const buf = Buffer.from(frameBuffer);
  const declaredLen = buf.readUInt32LE(0);
  if (declaredLen === 0) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
      "Frame Native Messaging com comprimento zero rejeitado.",
    );
  }
  if (declaredLen > maxFrameBytes) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_FRAME_TOO_LARGE,
      `Comprimento declarado (${declaredLen} bytes) excede o teto de ${maxFrameBytes} bytes.`,
      { declared_bytes: declaredLen, max_frame_bytes: maxFrameBytes },
    );
  }
  const actualPayloadLen = buf.length - 4;
  if (actualPayloadLen !== declaredLen) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
      `Frame Native Messaging truncado ou com bytes excedentes (declarado=${declaredLen}, recebido=${actualPayloadLen}).`,
      { declared_bytes: declaredLen, received_bytes: actualPayloadLen },
    );
  }
  const payloadSlice = buf.subarray(4);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let payloadUtf8;
  try {
    payloadUtf8 = decoder.decode(payloadSlice);
  } catch {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_FRAME,
      "Payload Native Messaging contém bytes UTF-8 inválidos.",
    );
  }
  return Object.freeze({
    payload_utf8: payloadUtf8,
    payload_bytes: declaredLen,
    total_bytes: buf.length,
  });
}

/* -------------------------------------------------------------------------- */
/* 3. Validação de Isolamento Landlock LSM / Firecracker (arkhe-chain)        */
/* -------------------------------------------------------------------------- */

/**
 * Valida o perfil de isolamento Landlock LSM / Firecracker microVM do Native Companion,
 * em paridade com `barrier/arkhe-barrier/src/host_isolation.rs`.
 * @param {Record<string, unknown>} profile
 * @param {Record<string, string|undefined>} [env]
 * @returns {Readonly<Record<string, unknown>>}
 */
export function validateIsolationProfile(profile, env = {}) {
  if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
      "Perfil de isolamento Landlock/Firecracker ausente ou inválido.",
    );
  }

  const rawMode = String(profile.runtime_mode ?? "production").trim().toLowerCase();
  const isProduction = !["development", "dev", "local", "test"].includes(rawMode);

  if (isProduction && env && typeof env === "object") {
    for (const varName of FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS) {
      const rawVal = env[varName];
      if (typeof rawVal === "string") {
        const normalized = rawVal.trim().toLowerCase();
        if (!ALLOWED_DISABLED_ENV_VALUES.has(normalized)) {
          throw new CompanionIpcError(
            COMPANION_REJECTION_CODES.REJECTED_PERMISSIVE_SANDBOX_FALLBACK,
            `FAIL_CLOSED: variável de fallback permissivo '${varName}=${rawVal}' é proibida em produção.`,
            { env_var: varName },
          );
        }
      }
    }
  }

  const backend = profile.backend;
  if (backend === ISOLATION_BACKENDS.LANDLOCK_LSM) {
    const abiVersion = Number(profile.abi_version);
    if (!Number.isInteger(abiVersion) || abiVersion < MIN_LANDLOCK_NET_ABI_VERSION) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        `FAIL_CLOSED: Landlock LSM requer ABI >= ${MIN_LANDLOCK_NET_ABI_VERSION} com confinamento de rede TCP.`,
        { backend, abi_version: profile.abi_version },
      );
    }
    if (profile.restrict_network !== true || profile.restrict_filesystem !== true) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: Landlock LSM exige restrict_network=true e restrict_filesystem=true.",
        { backend },
      );
    }
    return deepFreeze({
      backend,
      runtime_mode: isProduction ? "production" : rawMode,
      abi_version: abiVersion,
      restrict_network: true,
      restrict_filesystem: true,
      arkhe_chain_reference: ARKHE_CHAIN_ISOLATION_DEFAULTS.host_isolation_source,
    });
  }

  if (backend === ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM) {
    if (profile.seccomp_strict !== true) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: Firecracker microVM exige seccomp_strict=true.",
        { backend },
      );
    }
    if (
      typeof profile.jailer_binary !== "string" ||
      profile.jailer_binary.trim().length === 0 ||
      typeof profile.firecracker_binary !== "string" ||
      profile.firecracker_binary.trim().length === 0
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: Firecracker microVM exige caminhos explícitos de jailer_binary e firecracker_binary.",
        { backend },
      );
    }
    if (
      typeof profile.kernel_digest !== "string" ||
      !SHA256_PREFIXED_REGEX.test(profile.kernel_digest) ||
      typeof profile.rootfs_digest !== "string" ||
      !SHA256_PREFIXED_REGEX.test(profile.rootfs_digest)
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: Firecracker microVM exige kernel_digest e rootfs_digest no formato sha256:<64-hex>.",
        { backend },
      );
    }
    const cgroup = profile.cgroup_v2 ?? {};
    const pidsMax = Number(cgroup.pids_max);
    const swapMax = Number(cgroup.swap_max);
    if (
      cgroup.cpu_max !== ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_cpu_max ||
      !Number.isInteger(pidsMax) ||
      pidsMax <= 0 ||
      pidsMax > ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_pids_max ||
      swapMax !== ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_swap_max
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: limites cgroup v2 do Firecracker fora do contrato canônico de arkhe-chain.",
        { backend, cgroup_v2: cgroup },
      );
    }
    return deepFreeze({
      backend,
      runtime_mode: isProduction ? "production" : rawMode,
      seccomp_strict: true,
      jailer_binary: profile.jailer_binary,
      firecracker_binary: profile.firecracker_binary,
      kernel_digest: profile.kernel_digest,
      rootfs_digest: profile.rootfs_digest,
      cgroup_v2: {
        cpu_max: cgroup.cpu_max,
        pids_max: pidsMax,
        swap_max: swapMax,
      },
      arkhe_chain_reference: ARKHE_CHAIN_ISOLATION_DEFAULTS.host_isolation_source,
    });
  }

  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
    `FAIL_CLOSED: backend de isolamento não suportado ou ausente ('${String(backend)}').`,
    { backend },
  );
}

/* -------------------------------------------------------------------------- */
/* 4. Envelope IPC Autenticado (JCS + Ed25519 + Binding mTLS Local)           */
/* -------------------------------------------------------------------------- */

function buildUnsignedEnvelopeObject(fields) {
  return {
    contract_id: fields.contract_id,
    gate_id: fields.gate_id,
    message_type: fields.message_type,
    sender_id: fields.sender_id,
    session_id: fields.session_id,
    key_id: fields.key_id,
    mtls_peer_fingerprint: fields.mtls_peer_fingerprint,
    nonce: fields.nonce,
    issued_at_ms: fields.issued_at_ms,
    expires_at_ms: fields.expires_at_ms,
    payload: fields.payload,
  };
}

/**
 * Assina um envelope IPC canônico (JCS + Ed25519 + binding mTLS local).
 * @param {{
 *   message_type: string,
 *   sender_id: string,
 *   session_id: string,
 *   key_id: string,
 *   mtls_peer_fingerprint: string,
 *   nonce?: string,
 *   issued_at_ms?: number,
 *   ttl_ms?: number,
 *   payload: Record<string, unknown>,
 *   privateKey: crypto.KeyObject,
 * }} params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function signCompanionEnvelope(params) {
  if (!params || typeof params !== "object") {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "Parâmetros de assinatura de envelope IPC inválidos.",
    );
  }
  if (!VALID_MESSAGE_TYPES_SET.has(params.message_type)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Tipo de mensagem IPC desconhecido: '${String(params.message_type)}'.`,
    );
  }
  if (
    typeof params.mtls_peer_fingerprint !== "string" ||
    !HEX_64_REGEX.test(params.mtls_peer_fingerprint)
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_MTLS_FINGERPRINT_MISMATCH,
      "Fingerprint mTLS local deve ser SHA-256 em 64 dígitos hexadecimais minúsculos.",
    );
  }
  const issuedAtMs = params.issued_at_ms ?? Date.now();
  const ttlMs = params.ttl_ms ?? 30_000;
  const nonce = params.nonce ?? crypto.randomBytes(16).toString("hex");
  const unsigned = buildUnsignedEnvelopeObject({
    contract_id: COMPANION_CONTRACT_ID,
    gate_id: COMPANION_GATE_ID,
    message_type: params.message_type,
    sender_id: params.sender_id,
    session_id: params.session_id,
    key_id: params.key_id,
    mtls_peer_fingerprint: params.mtls_peer_fingerprint,
    nonce,
    issued_at_ms: issuedAtMs,
    expires_at_ms: issuedAtMs + ttlMs,
    payload: params.payload ?? {},
  });

  const canonicalUnsigned = canonicalizeJcs(unsigned);
  const signingInput = Buffer.from(
    `${COMPANION_DOMAIN_SEPARATORS.IPC_ENVELOPE}${canonicalUnsigned}`,
    "utf8",
  );
  const signature = crypto.sign(null, signingInput, params.privateKey).toString("base64");

  return deepFreeze({
    ...unsigned,
    signature_alg: "Ed25519",
    signature,
  });
}

/**
 * Verifica um envelope IPC assinado (JCS + Ed25519 + mTLS local + anti-replay + TTL).
 * @param {{
 *   rawJsonOrEnvelope: string | Record<string, unknown>,
 *   expectedMessageTypes?: string[],
 *   trustedPublicKeys: Map<string, crypto.KeyObject> | Record<string, crypto.KeyObject>,
 *   expectedMtlsFingerprint: string,
 *   expectedSessionId?: string | null,
 *   usedNonces: Set<string>,
 *   nowMs?: number,
 *   clockSkewToleranceMs?: number,
 * }} params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function verifyCompanionEnvelope(params) {
  const envelope =
    typeof params.rawJsonOrEnvelope === "string"
      ? parseStrictJsonObject(params.rawJsonOrEnvelope)
      : params.rawJsonOrEnvelope;

  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      "Envelope IPC inválido.",
    );
  }
  if (
    envelope.contract_id !== COMPANION_CONTRACT_ID ||
    envelope.gate_id !== COMPANION_GATE_ID
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
      "Envelope IPC fora do contrato normativo ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1 (Gate G6).",
    );
  }
  if (!VALID_MESSAGE_TYPES_SET.has(envelope.message_type)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Tipo de mensagem IPC inválido: '${String(envelope.message_type)}'.`,
    );
  }
  if (
    Array.isArray(params.expectedMessageTypes) &&
    params.expectedMessageTypes.length > 0 &&
    !params.expectedMessageTypes.includes(envelope.message_type)
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Tipo de mensagem inesperado: '${envelope.message_type}'.`,
      { message_type: envelope.message_type, expected: params.expectedMessageTypes },
    );
  }
  if (
    params.expectedSessionId &&
    envelope.session_id !== params.expectedSessionId
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
      "Identificador de sessão IPC divergente.",
    );
  }
  if (
    typeof envelope.mtls_peer_fingerprint !== "string" ||
    !HEX_64_REGEX.test(envelope.mtls_peer_fingerprint) ||
    !constantTimeHexEqual(envelope.mtls_peer_fingerprint, params.expectedMtlsFingerprint)
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_MTLS_FINGERPRINT_MISMATCH,
      "Falha de autenticação mTLS local: fingerprint do par divergente ou inválido.",
    );
  }

  const keyId = String(envelope.key_id ?? "");
  const publicKey =
    params.trustedPublicKeys instanceof Map
      ? params.trustedPublicKeys.get(keyId)
      : params.trustedPublicKeys?.[keyId];
  if (!publicKey) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_UNTRUSTED_COMPANION_KEY,
      `Chave pública não confiável ou desconhecida: '${keyId}'.`,
      { key_id: keyId },
    );
  }

  if (envelope.signature_alg !== "Ed25519" || typeof envelope.signature !== "string") {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
      "Algoritmo ou campo de assinatura Ed25519 ausente/inválido.",
    );
  }

  const nowMs = params.nowMs ?? Date.now();
  const skewMs = params.clockSkewToleranceMs ?? 5_000;
  if (
    typeof envelope.issued_at_ms !== "number" ||
    typeof envelope.expires_at_ms !== "number" ||
    !Number.isFinite(envelope.issued_at_ms) ||
    !Number.isFinite(envelope.expires_at_ms) ||
    envelope.expires_at_ms <= envelope.issued_at_ms ||
    envelope.issued_at_ms > nowMs + skewMs ||
    nowMs > envelope.expires_at_ms
  ) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_EXPIRED_ENVELOPE,
      "Envelope IPC expirado ou com janela temporal inválida.",
      { issued_at_ms: envelope.issued_at_ms, expires_at_ms: envelope.expires_at_ms, now_ms: nowMs },
    );
  }

  if (typeof envelope.nonce !== "string" || envelope.nonce.length < 8) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
      "Nonce IPC ausente ou curto demais.",
    );
  }
  const nonceKey = `${envelope.sender_id}:${envelope.nonce}`;
  if (params.usedNonces.has(nonceKey)) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_REPLAY,
      `Replay de envelope IPC detectado para nonce '${envelope.nonce}'.`,
      { nonce: envelope.nonce },
    );
  }

  const unsigned = buildUnsignedEnvelopeObject(envelope);
  const canonicalUnsigned = canonicalizeJcs(unsigned);
  const signingInput = Buffer.from(
    `${COMPANION_DOMAIN_SEPARATORS.IPC_ENVELOPE}${canonicalUnsigned}`,
    "utf8",
  );
  const signatureBytes = Buffer.from(envelope.signature, "base64");
  const verified = crypto.verify(null, signingInput, publicKey, signatureBytes);
  if (!verified) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
      "Assinatura Ed25519 inválida no envelope IPC.",
      { key_id: keyId },
    );
  }

  params.usedNonces.add(nonceKey);
  return deepFreeze(envelope);
}

/* -------------------------------------------------------------------------- */
/* 5. Token de Autoridade Externa + AB-M27 (Containment) + AB-M28 (KillSwitch)*/
/* -------------------------------------------------------------------------- */

/**
 * Emite token de autoridade externa assinado (Ed25519) para desarme controlado de AB-M27 / AB-M28.
 * @param {{
 *   action: "CONTAINMENT_DISENGAGE" | "KILL_SWITCH_RESET",
 *   issuer_id: string,
 *   nonce?: string,
 *   issued_at_ms?: number,
 *   ttl_ms?: number,
 *   privateKey: crypto.KeyObject,
 * }} params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function issueExternalAuthorityToken(params) {
  const issuedAtMs = params.issued_at_ms ?? Date.now();
  const ttlMs = params.ttl_ms ?? 60_000;
  const unsigned = {
    action: params.action,
    issuer_id: params.issuer_id,
    nonce: params.nonce ?? crypto.randomBytes(16).toString("hex"),
    issued_at_ms: issuedAtMs,
    expires_at_ms: issuedAtMs + ttlMs,
  };
  const canonical = canonicalizeJcs(unsigned);
  const input = Buffer.from(`${COMPANION_DOMAIN_SEPARATORS.AUTHORITY_TOKEN}${canonical}`, "utf8");
  const signature = crypto.sign(null, input, params.privateKey).toString("base64");
  return deepFreeze({
    ...unsigned,
    signature_alg: "Ed25519",
    signature,
  });
}

/**
 * Verifica token de autoridade externa (rejeita atores AGENT/EXTENSION e replay de nonce).
 * @param {{
 *   expectedAction: string,
 *   actorType: string,
 *   authorityToken?: Record<string, unknown>,
 *   usedNonces: Set<string>,
 *   publicKey?: crypto.KeyObject,
 *   nowMs?: number,
 * }} params
 * @returns {boolean}
 */
export function verifyExternalAuthorityToken(params) {
  if (!ALLOWED_AUTHORITY_ACTORS.has(params.actorType)) {
    return false;
  }
  const token = params.authorityToken;
  if (!token || typeof token !== "object" || !params.publicKey) {
    return false;
  }
  if (token.action !== params.expectedAction || token.signature_alg !== "Ed25519") {
    return false;
  }
  if (typeof token.nonce !== "string" || params.usedNonces.has(token.nonce)) {
    return false;
  }
  const nowMs = params.nowMs ?? Date.now();
  if (
    typeof token.issued_at_ms !== "number" ||
    typeof token.expires_at_ms !== "number" ||
    nowMs > token.expires_at_ms ||
    token.issued_at_ms > nowMs + 5_000
  ) {
    return false;
  }
  const unsigned = {
    action: token.action,
    issuer_id: token.issuer_id,
    nonce: token.nonce,
    issued_at_ms: token.issued_at_ms,
    expires_at_ms: token.expires_at_ms,
  };
  const canonical = canonicalizeJcs(unsigned);
  const input = Buffer.from(`${COMPANION_DOMAIN_SEPARATORS.AUTHORITY_TOKEN}${canonical}`, "utf8");
  const ok = crypto.verify(
    null,
    input,
    params.publicKey,
    Buffer.from(String(token.signature ?? ""), "base64"),
  );
  if (!ok) {
    return false;
  }
  params.usedNonces.add(token.nonce);
  return true;
}

/**
 * Gerenciador de contenção (`AB-M27`) isolado no processo Native Companion.
 */
export class IsolatedContainmentManager {
  /**
   * @param {{ externalAuthorityPublicKey?: crypto.KeyObject, clock?: () => number }} [options]
   */
  constructor(options = {}) {
    this._externalAuthorityPublicKey = options.externalAuthorityPublicKey;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._containedScopes = new Map();
    this._usedNonces = new Set();
    this._events = [];
    this._lastHash = ZERO_HASH_64;
  }

  _recordEvent(eventType, actorId, payload) {
    const entryBase = {
      seq: this._events.length + 1,
      event_type: eventType,
      actor_id: actorId,
      timestamp_ms: this._clock(),
      prev_hash: this._lastHash,
      payload,
    };
    const entryHash = sha256Hex(
      `${COMPANION_DOMAIN_SEPARATORS.CONTAINMENT}${canonicalizeJcs(entryBase)}`,
    );
    const entry = deepFreeze({ ...entryBase, entry_hash: entryHash });
    this._lastHash = entryHash;
    this._events.push(entry);
    return entry;
  }

  /**
   * Ativa contenção imediatamente (fail-closed) para o escopo informado.
   * @param {{ reason: string, actor_id: string, scope?: string }} params
   */
  engage({ reason, actor_id, scope = "GLOBAL" }) {
    const state = deepFreeze({
      contained: true,
      scope,
      reason,
      actor_id,
      engaged_at_ms: this._clock(),
    });
    this._containedScopes.set(scope, state);
    this._recordEvent("CONTAINMENT_ENGAGED", actor_id, { scope, reason });
    return state;
  }

  /**
   * @param {string} [scope]
   * @returns {boolean}
   */
  isContained(scope = "GLOBAL") {
    return this._containedScopes.has("GLOBAL") || this._containedScopes.has(scope);
  }

  /**
   * Desativa contenção somente mediante token de autoridade externa válido.
   * Tentativa do agente/extensão falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE`.
   */
  disengage({ actor_id, actor_type, authority_token, scope = "GLOBAL" }) {
    const ok = verifyExternalAuthorityToken({
      expectedAction: "CONTAINMENT_DISENGAGE",
      actorType: actor_type,
      authorityToken: authority_token,
      usedNonces: this._usedNonces,
      publicKey: this._externalAuthorityPublicKey,
      nowMs: this._clock(),
    });
    if (!ok) {
      this._recordEvent("CONTAINMENT_OVERRIDE_DENIED", actor_id, {
        actor_type,
        scope,
        reason_code: COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
      });
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
        `Tentativa não autorizada de desativar AB-M27 ContainmentManager por ${actor_id} (${actor_type}).`,
        { actor_id, actor_type, scope },
      );
    }
    this._containedScopes.delete(scope);
    if (scope === "GLOBAL") {
      this._containedScopes.clear();
    }
    this._recordEvent("CONTAINMENT_DISENGAGED", actor_id, {
      scope,
      issuer_id: authority_token.issuer_id,
    });
    return deepFreeze({
      contained: false,
      scope,
      actor_id,
      disengaged_at_ms: this._clock(),
    });
  }

  getEvents() {
    return Object.freeze([...this._events]);
  }
}

/**
 * Interruptor global de emergência (`AB-M28`) isolado no processo Native Companion,
 * com época monotônica em paridade com `kernel/arkhe-kernel/src/kill_switch_model.rs`.
 */
export class IsolatedGlobalKillSwitch {
  /**
   * @param {{ externalAuthorityPublicKey?: crypto.KeyObject, clock?: () => number }} [options]
   */
  constructor(options = {}) {
    this._externalAuthorityPublicKey = options.externalAuthorityPublicKey;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._active = false;
    this._reason = null;
    this._epoch = 0;
    this._usedNonces = new Set();
    this._events = [];
    this._lastHash = ZERO_HASH_64;
  }

  _recordEvent(eventType, actorId, payload) {
    const entryBase = {
      seq: this._events.length + 1,
      event_type: eventType,
      actor_id: actorId,
      epoch: this._epoch,
      timestamp_ms: this._clock(),
      prev_hash: this._lastHash,
      payload,
    };
    const entryHash = sha256Hex(
      `${COMPANION_DOMAIN_SEPARATORS.CONTAINMENT}${canonicalizeJcs(entryBase)}`,
    );
    const entry = deepFreeze({ ...entryBase, entry_hash: entryHash });
    this._lastHash = entryHash;
    this._events.push(entry);
    return entry;
  }

  engage({ reason, actor_id }) {
    this._active = true;
    this._reason = reason;
    this._epoch += 1;
    this._recordEvent("KILL_SWITCH_ENGAGED", actor_id, { reason });
    return deepFreeze({
      active: true,
      epoch: this._epoch,
      reason,
      actor_id,
      engaged_at_ms: this._clock(),
    });
  }

  isActive() {
    return this._active;
  }

  epoch() {
    return this._epoch;
  }

  reset({ actor_id, actor_type, authority_token }) {
    const ok = verifyExternalAuthorityToken({
      expectedAction: "KILL_SWITCH_RESET",
      actorType: actor_type,
      authorityToken: authority_token,
      usedNonces: this._usedNonces,
      publicKey: this._externalAuthorityPublicKey,
      nowMs: this._clock(),
    });
    if (!ok) {
      this._recordEvent("KILL_SWITCH_OVERRIDE_DENIED", actor_id, {
        actor_type,
        reason_code: COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
      });
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
        `Tentativa não autorizada de resetar AB-M28 GlobalKillSwitch por ${actor_id} (${actor_type}).`,
        { actor_id, actor_type },
      );
    }
    this._active = false;
    this._reason = null;
    this._epoch += 1;
    this._recordEvent("KILL_SWITCH_RESET", actor_id, {
      issuer_id: authority_token.issuer_id,
    });
    return deepFreeze({
      active: false,
      epoch: this._epoch,
      actor_id,
      reset_at_ms: this._clock(),
    });
  }

  getEvents() {
    return Object.freeze([...this._events]);
  }
}

/* -------------------------------------------------------------------------- */
/* 6. CompanionControlRegistry (CTRL-EXT-LIMIT-01..06 sob Gate G6)            */
/* -------------------------------------------------------------------------- */

function buildDefaultExtensionLimitRecord(controlId, downgradeReason = null) {
  const criteria = COMPANION_CONTROL_TRANSITION_CRITERIA[controlId];
  const baseLimitation =
    `Native Companion ausente ou não autenticado (${COMPANION_CONTRACT_ID}); ` +
    `${criteria.transition_criteria_pt_br}`;
  return deepFreeze({
    control_id: controlId,
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "EXTENSION_ONLY_OUT_OF_SCOPE",
    code_location: `external://${criteria.category}`,
    verification_method: null,
    evidence_hash: null,
    verified_at: null,
    limitations: downgradeReason
      ? `[REBAIXADO FAIL-CLOSED: ${downgradeReason}] ${baseLimitation}`
      : baseLimitation,
  });
}

/**
 * Registro de controles (`ControlRegistry`) com critérios explícitos de transição e
 * rebaixamento imediato dos 6 controles `CTRL-EXT-LIMIT-01..06` para `NOT_ENFORCEABLE_IN_SCOPE`.
 */
export class CompanionControlRegistry {
  /**
   * @param {{ maxEvidenceAgeMs?: number, clockSkewToleranceMs?: number, clock?: () => number }} [options]
   */
  constructor(options = {}) {
    this.maxEvidenceAgeMs = options.maxEvidenceAgeMs ?? 30 * 24 * 60 * 60 * 1000;
    this.clockSkewToleranceMs = options.clockSkewToleranceMs ?? 60_000;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._records = new Map();
    this._history = [];

    for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
      this._records.set(controlId, buildDefaultExtensionLimitRecord(controlId));
    }
  }

  _validateRecordSchema(record) {
    for (const field of CONTROL_RECORD_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `Campo obrigatório ausente em ControlRecord: ${field}`,
          { field },
        );
      }
    }
    if (!VALID_CONTROL_STATES_SET.has(record.control_state)) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `control_state inválido: ${record.control_state}`,
      );
    }
    if (!VALID_AUDIT_STATES_SET.has(record.audit_state)) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `audit_state inválido: ${record.audit_state}`,
      );
    }
  }

  /**
   * Promove um dos 6 controles `CTRL-EXT-LIMIT-01..06` somente quando TODOS os critérios
   * normativos do Gate G6 e de `CTRL-BASE-001` forem satisfeitos em runtime.
   *
   * @param {string} controlId
   * @param {{
   *   target_state: string,
   *   audit_state?: string,
   *   enforcement_layer?: string,
   *   code_location: string,
   *   verification_method: string,
   *   evidence_hash: string,
   *   verified_at: string | number,
   *   limitations?: string,
   *   negative_test_passed: boolean,
   * }} request
   * @param {{
   *   session_state: string,
   *   authenticated: boolean,
   *   isolation_attested: boolean,
   *   isolation_backend: string | null,
   *   attested_capabilities: ReadonlyArray<string>,
   * }} companionContext
   * @returns {Readonly<Record<string, unknown>>}
   */
  promoteCompanionControl(controlId, request, companionContext) {
    if (!EXTENSION_LIMIT_SET.has(controlId)) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Controle '${controlId}' não pertence ao conjunto CTRL-EXT-LIMIT-01..06.`,
        { control_id: controlId },
      );
    }

    const criteria = COMPANION_CONTROL_TRANSITION_CRITERIA[controlId];

    // Pré-condição 1: Native Companion presente e autenticado
    if (
      !companionContext ||
      companionContext.session_state !== criteria.required_companion_state ||
      companionContext.authenticated !== true
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `FAIL_CLOSED: ${controlId} permanece em NOT_ENFORCEABLE_IN_SCOPE sem Native Companion presente e autenticado.`,
        { control_id: controlId, session_state: companionContext?.session_state ?? "NONE" },
      );
    }

    // Pré-condição 2: Isolamento Landlock/Firecracker atestado
    if (
      companionContext.isolation_attested !== true ||
      !criteria.required_isolation_backends.includes(companionContext.isolation_backend)
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `FAIL_CLOSED: ${controlId} exige isolamento atestado (${criteria.required_isolation_backends.join(" ou ")}).`,
        { control_id: controlId, isolation_backend: companionContext.isolation_backend },
      );
    }

    // Pré-condição 3: Capacidade específica do controle atestada pelo Companion
    const attestedCaps = Array.isArray(companionContext.attested_capabilities)
      ? companionContext.attested_capabilities
      : [];
    if (!attestedCaps.includes(criteria.required_capability)) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `FAIL_CLOSED: ${controlId} exige capacidade atestada '${criteria.required_capability}' no Native Companion.`,
        { control_id: controlId, required_capability: criteria.required_capability },
      );
    }

    // Regras CTRL-BASE-001 quando alvo for ENFORCED_VERIFIED
    const targetState = request?.target_state;
    const method = String(request?.verification_method ?? "").trim();
    if (targetState === CONTROL_STATES.ENFORCED_VERIFIED) {
      if (FORBIDDEN_METHODS_SET.has(method.toLowerCase()) || !ALLOWED_METHODS_SET.has(method)) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `FAIL_CLOSED: método de verificação '${method}' proibido ou insuficiente para ENFORCED_VERIFIED.`,
          { control_id: controlId, verification_method: method },
        );
      }
      if (request.negative_test_passed !== true) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `FAIL_CLOSED: ${controlId} exige negative_test_passed=true em runtime.`,
          { control_id: controlId },
        );
      }
      if (
        typeof request.evidence_hash !== "string" ||
        !HEX_64_REGEX.test(request.evidence_hash) ||
        request.evidence_hash === ZERO_HASH_64
      ) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `FAIL_CLOSED: ${controlId} exige evidence_hash SHA-256 válido (64 hex não zerado).`,
          { control_id: controlId },
        );
      }
      const verifiedAtMs = parseTimestampMs(request.verified_at);
      const now = this._clock();
      if (
        verifiedAtMs === null ||
        verifiedAtMs > now + this.clockSkewToleranceMs ||
        now - verifiedAtMs > this.maxEvidenceAgeMs
      ) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `FAIL_CLOSED: verified_at ausente, futuro ou expirado para ${controlId}.`,
          { control_id: controlId },
        );
      }
      const loc = String(request.code_location ?? "").trim().toLowerCase();
      if (loc.length === 0 || loc.endsWith(".md") || loc.startsWith("docs/")) {
        throw new CompanionIpcError(
          COMPANION_REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `FAIL_CLOSED: code_location de ${controlId} deve apontar para código executável.`,
          { control_id: controlId, code_location: request.code_location },
        );
      }
    }

    const record = deepFreeze({
      control_id: controlId,
      control_state: targetState,
      audit_state: request.audit_state ?? AUDIT_STATES.NOT_APPLICABLE,
      enforcement_layer: request.enforcement_layer ?? criteria.required_enforcement_layer,
      code_location: request.code_location,
      verification_method: method || null,
      evidence_hash: request.evidence_hash ?? null,
      verified_at: request.verified_at ?? null,
      limitations:
        request.limitations ??
        `Ativo sob Native Companion autenticado (${companionContext.isolation_backend}); rebaixa automaticamente se o companion desconectar.`,
    });

    this._validateRecordSchema(record);
    this._records.set(controlId, record);
    this._history.push(
      deepFreeze({
        action: "PROMOTE",
        control_id: controlId,
        control_state: record.control_state,
        timestamp_ms: this._clock(),
      }),
    );
    return record;
  }

  /**
   * Rebaixa imediatamente TODOS os 6 controles `CTRL-EXT-LIMIT-01..06` para
   * `NOT_ENFORCEABLE_IN_SCOPE` com `audit_state = EXTERNAL_DEPENDENCY`.
   * @param {string} reason
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  downgradeAllCompanionControls(reason) {
    const downgraded = [];
    const now = this._clock();
    for (const controlId of EXTENSION_ONLY_LIMIT_IDS) {
      const record = buildDefaultExtensionLimitRecord(controlId, reason);
      this._records.set(controlId, record);
      downgraded.push(record);
    }
    this._history.push(
      deepFreeze({
        action: "DOWNGRADE_ALL_FAIL_CLOSED",
        reason,
        control_ids: [...EXTENSION_ONLY_LIMIT_IDS],
        timestamp_ms: now,
      }),
    );
    return Object.freeze(downgraded);
  }

  /**
   * @param {string} controlId
   * @returns {Readonly<Record<string, unknown>> | undefined}
   */
  get(controlId) {
    return this._records.get(controlId);
  }

  /**
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  list() {
    return Object.freeze(Array.from(this._records.values()));
  }

  getHistory() {
    return Object.freeze([...this._history]);
  }
}

/* -------------------------------------------------------------------------- */
/* 7. CompanionHostProcess (Processo Isolado Fora do Navegador)               */
/* -------------------------------------------------------------------------- */

/**
 * Processo Native Companion isolado (fora do navegador) que detém custódia exclusiva
 * da chave privada Ed25519, perfil Landlock/Firecracker, `AB-M27` e `AB-M28`.
 */
export class CompanionHostProcess {
  #privateKey;

  /**
   * @param {{
   *   companion_id: string,
   *   key_id: string,
   *   keyPair?: { publicKey: crypto.KeyObject, privateKey: crypto.KeyObject },
   *   mtls_fingerprint: string,
   *   trustedExtensionPublicKeys: Map<string, crypto.KeyObject> | Record<string, crypto.KeyObject>,
   *   expectedExtensionMtlsFingerprint: string,
   *   isolationProfile: Record<string, unknown>,
   *   env?: Record<string, string|undefined>,
   *   attestedCapabilities?: string[],
   *   externalAuthorityPublicKey?: crypto.KeyObject,
   *   clock?: () => number,
   * }} options
   */
  constructor(options) {
    this.companion_id = options.companion_id;
    this.key_id = options.key_id;
    const pair = options.keyPair ?? crypto.generateKeyPairSync("ed25519");
    this.publicKey = pair.publicKey;
    this.#privateKey = pair.privateKey;
    this.mtls_fingerprint = options.mtls_fingerprint;
    this._trustedExtensionPublicKeys = options.trustedExtensionPublicKeys;
    this._expectedExtensionMtlsFingerprint = options.expectedExtensionMtlsFingerprint;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._usedNonces = new Set();
    this._connected = true;
    this._activeSessionId = null;

    // Valida perfil de isolamento Landlock/Firecracker em modo fail-closed na inicialização
    this.isolationProfile = validateIsolationProfile(options.isolationProfile, options.env ?? {});
    this.attestedCapabilities = Object.freeze([...(options.attestedCapabilities ?? [])]);

    // AB-M27 e AB-M28 instanciados exclusivamente no processo isolado
    this.containmentManager = new IsolatedContainmentManager({
      externalAuthorityPublicKey: options.externalAuthorityPublicKey,
      clock: this._clock,
    });
    this.killSwitch = new IsolatedGlobalKillSwitch({
      externalAuthorityPublicKey: options.externalAuthorityPublicKey,
      clock: this._clock,
    });
  }

  /**
   * Desconecta o processo companion (simula EOF/crash do canal stdio).
   */
  disconnect() {
    this._connected = false;
  }

  isConnected() {
    return this._connected;
  }

  /**
   * Processa um frame Native Messaging recebido via stdio da extensão e retorna o frame de resposta assinado.
   * @param {Uint8Array} frameBuffer
   * @returns {Buffer | null}
   */
  handleNativeFrame(frameBuffer) {
    if (!this._connected) {
      return null;
    }

    const decoded = decodeNativeMessageFrame(frameBuffer);
    const parsedEnvelope = parseStrictJsonObject(decoded.payload_utf8);
    const envelope = verifyCompanionEnvelope({
      rawJsonOrEnvelope: parsedEnvelope,
      trustedPublicKeys: this._trustedExtensionPublicKeys,
      expectedMtlsFingerprint: this._expectedExtensionMtlsFingerprint,
      expectedSessionId:
        parsedEnvelope.message_type === COMPANION_IPC_MESSAGE_TYPES.HANDSHAKE_INIT
          ? null
          : this._activeSessionId,
      usedNonces: this._usedNonces,
      nowMs: this._clock(),
    });

    if (envelope.message_type === COMPANION_IPC_MESSAGE_TYPES.HANDSHAKE_INIT) {
      this._activeSessionId = envelope.session_id;
      const response = signCompanionEnvelope({
        message_type: COMPANION_IPC_MESSAGE_TYPES.HANDSHAKE_ACK,
        sender_id: this.companion_id,
        session_id: envelope.session_id,
        key_id: this.key_id,
        mtls_peer_fingerprint: this.mtls_fingerprint,
        issued_at_ms: this._clock(),
        payload: {
          companion_id: this.companion_id,
          execution_mode: EXECUTION_MODE.NATIVE_COMPANION_DESKTOP,
          isolation_profile: this.isolationProfile,
          attested_capabilities: this.attestedCapabilities,
          kill_switch_active: this.killSwitch.isActive(),
          contained: this.containmentManager.isContained("GLOBAL"),
        },
        privateKey: this.#privateKey,
      });
      return encodeNativeMessageFrame(canonicalizeJcs(response));
    }

    if (envelope.message_type === COMPANION_IPC_MESSAGE_TYPES.HEARTBEAT_PING) {
      const response = signCompanionEnvelope({
        message_type: COMPANION_IPC_MESSAGE_TYPES.HEARTBEAT_PONG,
        sender_id: this.companion_id,
        session_id: envelope.session_id,
        key_id: this.key_id,
        mtls_peer_fingerprint: this.mtls_fingerprint,
        issued_at_ms: this._clock(),
        payload: {
          ping_nonce: envelope.nonce,
          kill_switch_active: this.killSwitch.isActive(),
          contained: this.containmentManager.isContained("GLOBAL"),
          epoch: this.killSwitch.epoch(),
        },
        privateKey: this.#privateKey,
      });
      return encodeNativeMessageFrame(canonicalizeJcs(response));
    }

    if (envelope.message_type === COMPANION_IPC_MESSAGE_TYPES.DISPATCH_ACTION) {
      if (this.killSwitch.isActive()) {
        const response = signCompanionEnvelope({
          message_type: COMPANION_IPC_MESSAGE_TYPES.DISPATCH_RESULT,
          sender_id: this.companion_id,
          session_id: envelope.session_id,
          key_id: this.key_id,
          mtls_peer_fingerprint: this.mtls_fingerprint,
          issued_at_ms: this._clock(),
          payload: {
            action_id: envelope.payload.action_id,
            action_state: ACTION_STATES.CONTAINED,
            authorized: false,
            rejection_code: COMPANION_REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE,
          },
          privateKey: this.#privateKey,
        });
        return encodeNativeMessageFrame(canonicalizeJcs(response));
      }
      if (this.containmentManager.isContained("GLOBAL")) {
        const response = signCompanionEnvelope({
          message_type: COMPANION_IPC_MESSAGE_TYPES.DISPATCH_RESULT,
          sender_id: this.companion_id,
          session_id: envelope.session_id,
          key_id: this.key_id,
          mtls_peer_fingerprint: this.mtls_fingerprint,
          issued_at_ms: this._clock(),
          payload: {
            action_id: envelope.payload.action_id,
            action_state: ACTION_STATES.CONTAINED,
            authorized: false,
            rejection_code: COMPANION_REJECTION_CODES.REJECTED_CONTAINED,
          },
          privateKey: this.#privateKey,
        });
        return encodeNativeMessageFrame(canonicalizeJcs(response));
      }
      const response = signCompanionEnvelope({
        message_type: COMPANION_IPC_MESSAGE_TYPES.DISPATCH_RESULT,
        sender_id: this.companion_id,
        session_id: envelope.session_id,
        key_id: this.key_id,
        mtls_peer_fingerprint: this.mtls_fingerprint,
        issued_at_ms: this._clock(),
        payload: {
          action_id: envelope.payload.action_id,
          action_state: ACTION_STATES.DISPATCHED,
          authorized: true,
          isolation_backend: this.isolationProfile.backend,
          receipt_hash: sha256Hex(canonicalizeJcs(envelope.payload)),
        },
        privateKey: this.#privateKey,
      });
      return encodeNativeMessageFrame(canonicalizeJcs(response));
    }

    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.REJECTED_INVALID_JSON,
      `Mensagem IPC não suportada pelo companion: ${envelope.message_type}`,
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 8. CompanionIpcBroker (Lado Extensão — Fail-Closed Instantâneo)            */
/* -------------------------------------------------------------------------- */

/**
 * Broker IPC autenticado (lado extensão) sobre WebExtensions Native Messaging (stdio).
 *
 * Garante o invariante normativo do Gate G6:
 * - Sem companion presente e autenticado, `CTRL-EXT-LIMIT-01..06` permanecem em
 *   `NOT_ENFORCEABLE_IN_SCOPE`.
 * - Qualquer desconexão ou falha de autenticação do companion derruba imediatamente
 *   o dispatch para `CONTAINED` (fail-closed) e rebaixa todos os 6 controles
 *   `CTRL-EXT-LIMIT-01..06` para `NOT_ENFORCEABLE_IN_SCOPE`.
 */
export class CompanionIpcBroker {
  #extensionPrivateKey;

  /**
   * @param {{
   *   extension_id: string,
   *   extension_key_id: string,
   *   extensionKeyPair?: { publicKey: crypto.KeyObject, privateKey: crypto.KeyObject },
   *   extension_mtls_fingerprint: string,
   *   trustedCompanionPublicKeys: Map<string, crypto.KeyObject> | Record<string, crypto.KeyObject>,
   *   expectedCompanionMtlsFingerprint: string,
   *   stdioTransport: { sendFrame: (frame: Buffer) => Buffer | null },
   *   controlRegistry?: CompanionControlRegistry,
   *   containmentManager?: IsolatedContainmentManager,
   *   heartbeatTimeoutMs?: number,
   *   env?: Record<string, string|undefined>,
   *   clock?: () => number,
   * }} options
   */
  constructor(options) {
    this.extension_id = options.extension_id;
    this.extension_key_id = options.extension_key_id;
    const pair = options.extensionKeyPair ?? crypto.generateKeyPairSync("ed25519");
    this.extensionPublicKey = pair.publicKey;
    this.#extensionPrivateKey = pair.privateKey;
    this.extension_mtls_fingerprint = options.extension_mtls_fingerprint;
    this._trustedCompanionPublicKeys = options.trustedCompanionPublicKeys;
    this._expectedCompanionMtlsFingerprint = options.expectedCompanionMtlsFingerprint;
    this._stdioTransport = options.stdioTransport;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._env = options.env ?? {};
    this._heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? 15_000;

    this.controlRegistry =
      options.controlRegistry ?? new CompanionControlRegistry({ clock: this._clock });
    this.containmentManager =
      options.containmentManager ?? new IsolatedContainmentManager({ clock: this._clock });

    this._sessionState = COMPANION_SESSION_STATES.DISCONNECTED;
    this._dispatchState = ACTION_STATES.CREATED;
    this._sessionId = null;
    this._lastHeartbeatMs = null;
    this._isolationProfile = null;
    this._attestedCapabilities = Object.freeze([]);
    this._usedNonces = new Set();
    this._auditLog = [];
    this._lastAuditHash = ZERO_HASH_64;
  }

  _appendAudit(eventType, details) {
    const base = {
      seq: this._auditLog.length + 1,
      event_type: eventType,
      timestamp_ms: this._clock(),
      prev_hash: this._lastAuditHash,
      details,
    };
    const entryHash = sha256Hex(
      `${COMPANION_DOMAIN_SEPARATORS.AUDIT_LEDGER}${canonicalizeJcs(base)}`,
    );
    const entry = deepFreeze({ ...base, entry_hash: entryHash });
    this._lastAuditHash = entryHash;
    this._auditLog.push(entry);
    return entry;
  }

  /**
   * Derruba imediatamente o Broker para *fail-closed* (`CONTAINED`) e rebaixa
   * os 6 controles `CTRL-EXT-LIMIT-01..06` para `NOT_ENFORCEABLE_IN_SCOPE`.
   * @param {string} reasonCode
   * @param {string} message
   */
  failClosedContain(reasonCode, message) {
    this._sessionState = COMPANION_SESSION_STATES.CONTAINED;
    this._dispatchState = ACTION_STATES.CONTAINED;
    this._isolationProfile = null;
    this._attestedCapabilities = Object.freeze([]);
    this.containmentManager.engage({
      reason: `${reasonCode}: ${message}`,
      actor_id: this.extension_id,
      scope: "GLOBAL",
    });
    this.controlRegistry.downgradeAllCompanionControls(reasonCode);
    this._appendAudit("FAIL_CLOSED_CONTAINED", {
      reason_code: reasonCode,
      message,
      dispatch_state: this._dispatchState,
      session_state: this._sessionState,
      downgraded_controls: [...EXTENSION_ONLY_LIMIT_IDS],
    });
  }

  /**
   * Notifica desconexão explícita do canal stdio (ex.: evento `onDisconnect` do navegador).
   * @param {string} [reason]
   */
  handleTransportDisconnect(reason = "Native Messaging stdio EOF") {
    this.failClosedContain(
      COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED,
      reason,
    );
  }

  _sendAndVerify(messageType, payload, expectedResponseTypes) {
    const envelope = signCompanionEnvelope({
      message_type: messageType,
      sender_id: this.extension_id,
      session_id: this._sessionId,
      key_id: this.extension_key_id,
      mtls_peer_fingerprint: this.extension_mtls_fingerprint,
      issued_at_ms: this._clock(),
      payload,
      privateKey: this.#extensionPrivateKey,
    });
    const outFrame = encodeNativeMessageFrame(canonicalizeJcs(envelope));

    let inFrame;
    try {
      inFrame = this._stdioTransport.sendFrame(outFrame);
    } catch (err) {
      const msg = `Desconexão/erro no transporte stdio Native Messaging: ${err.message}`;
      this.failClosedContain(COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED, msg);
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED,
        msg,
        { dispatch_state: this._dispatchState },
      );
    }

    if (!inFrame) {
      const msg = "Native Companion desconectado (EOF no canal stdio).";
      this.failClosedContain(COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED, msg);
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_DISCONNECTED,
        msg,
        { dispatch_state: this._dispatchState },
      );
    }

    try {
      const decoded = decodeNativeMessageFrame(inFrame);
      return verifyCompanionEnvelope({
        rawJsonOrEnvelope: decoded.payload_utf8,
        expectedMessageTypes: expectedResponseTypes,
        trustedPublicKeys: this._trustedCompanionPublicKeys,
        expectedMtlsFingerprint: this._expectedCompanionMtlsFingerprint,
        expectedSessionId: this._sessionId,
        usedNonces: this._usedNonces,
        nowMs: this._clock(),
      });
    } catch (err) {
      const code =
        err instanceof CompanionIpcError
          ? err.code
          : COMPANION_REJECTION_CODES.REJECTED_INVALID_SIGNATURE;
      this.failClosedContain(code, err.message);
      throw new CompanionIpcError(code, err.message, {
        dispatch_state: this._dispatchState,
        session_state: this._sessionState,
      });
    }
  }

  /**
   * Executa o handshake mútuo autenticado (Ed25519 + mTLS local + validação Landlock/Firecracker).
   * @returns {Readonly<Record<string, unknown>>}
   */
  connectAndAuthenticate() {
    this._sessionState = COMPANION_SESSION_STATES.AUTHENTICATING;
    this._sessionId = `sess_${crypto.randomBytes(12).toString("hex")}`;

    const ack = this._sendAndVerify(
      COMPANION_IPC_MESSAGE_TYPES.HANDSHAKE_INIT,
      {
        extension_id: this.extension_id,
        contract_id: COMPANION_CONTRACT_ID,
        gate_id: COMPANION_GATE_ID,
      },
      [COMPANION_IPC_MESSAGE_TYPES.HANDSHAKE_ACK],
    );

    let validatedIsolation;
    try {
      validatedIsolation = validateIsolationProfile(ack.payload.isolation_profile, this._env);
    } catch (err) {
      const code =
        err instanceof CompanionIpcError
          ? err.code
          : COMPANION_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE;
      this.failClosedContain(code, err.message);
      throw err;
    }

    if (ack.payload.kill_switch_active === true || ack.payload.contained === true) {
      const code = ack.payload.kill_switch_active
        ? COMPANION_REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE
        : COMPANION_REJECTION_CODES.REJECTED_CONTAINED;
      this.failClosedContain(code, "Companion reportou contenção ou Kill Switch ativo no handshake.");
      throw new CompanionIpcError(
        code,
        "Companion reportou contenção ou Kill Switch ativo no handshake.",
      );
    }

    this._isolationProfile = validatedIsolation;
    this._attestedCapabilities = Object.freeze([
      ...(Array.isArray(ack.payload.attested_capabilities)
        ? ack.payload.attested_capabilities
        : []),
    ]);
    this._sessionState = COMPANION_SESSION_STATES.AUTHENTICATED;
    this._dispatchState = ACTION_STATES.AUTHORIZED;
    this._lastHeartbeatMs = this._clock();

    this._appendAudit("COMPANION_AUTHENTICATED", {
      session_id: this._sessionId,
      companion_id: ack.payload.companion_id,
      isolation_backend: validatedIsolation.backend,
      attested_capabilities: this._attestedCapabilities,
    });

    return this.getSessionSnapshot();
  }

  /**
   * Envia heartbeat autenticado; falha ou desconexão derruba imediatamente para `CONTAINED`.
   */
  sendHeartbeat() {
    if (this._sessionState !== COMPANION_SESSION_STATES.AUTHENTICATED) {
      this.failClosedContain(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_UNAUTHENTICATED,
        "Heartbeat rejeitado: sessão do companion não autenticada.",
      );
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_UNAUTHENTICATED,
        "Heartbeat rejeitado: sessão do companion não autenticada.",
      );
    }
    const pong = this._sendAndVerify(
      COMPANION_IPC_MESSAGE_TYPES.HEARTBEAT_PING,
      { ts_ms: this._clock() },
      [COMPANION_IPC_MESSAGE_TYPES.HEARTBEAT_PONG],
    );
    if (pong.payload.kill_switch_active === true || pong.payload.contained === true) {
      const code = pong.payload.kill_switch_active
        ? COMPANION_REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE
        : COMPANION_REJECTION_CODES.REJECTED_CONTAINED;
      this.failClosedContain(code, "Companion sinalizou Kill Switch ou contenção no heartbeat.");
      throw new CompanionIpcError(code, "Companion sinalizou Kill Switch ou contenção no heartbeat.");
    }
    this._lastHeartbeatMs = this._clock();
    return deepFreeze({
      ok: true,
      epoch: pong.payload.epoch,
      last_heartbeat_ms: this._lastHeartbeatMs,
    });
  }

  /**
   * Promove um dos 6 controles `CTRL-EXT-LIMIT-01..06` usando o contexto autenticado da sessão.
   */
  promoteControl(controlId, promotionRequest) {
    return this.controlRegistry.promoteCompanionControl(controlId, promotionRequest, {
      session_state: this._sessionState,
      authenticated: this._sessionState === COMPANION_SESSION_STATES.AUTHENTICATED,
      isolation_attested: this._isolationProfile !== null,
      isolation_backend: this._isolationProfile?.backend ?? null,
      attested_capabilities: this._attestedCapabilities,
    });
  }

  /**
   * Despacha uma ação protegida pelo Broker IPC autenticado.
   * Qualquer desconexão, expiração de heartbeat ou falha de autenticação derruba
   * imediatamente para `CONTAINED` e rebaixa os 6 controles para `NOT_ENFORCEABLE_IN_SCOPE`.
   *
   * @param {{ action_id: string, action_type: string, target?: Record<string, unknown> }} actionPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  dispatchAction(actionPayload) {
    if (
      this._sessionState === COMPANION_SESSION_STATES.CONTAINED ||
      this._dispatchState === ACTION_STATES.CONTAINED ||
      this.containmentManager.isContained("GLOBAL")
    ) {
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_CONTAINED,
        "Dispatch bloqueado (fail-closed): sistema em estado CONTAINED.",
        { dispatch_state: ACTION_STATES.CONTAINED },
      );
    }

    if (this._sessionState !== COMPANION_SESSION_STATES.AUTHENTICATED) {
      this.failClosedContain(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_UNAUTHENTICATED,
        "Dispatch bloqueado: Native Companion ausente ou não autenticado.",
      );
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_COMPANION_UNAUTHENTICATED,
        "Dispatch bloqueado: Native Companion ausente ou não autenticado.",
        { dispatch_state: this._dispatchState },
      );
    }

    const now = this._clock();
    if (
      this._lastHeartbeatMs === null ||
      now - this._lastHeartbeatMs > this._heartbeatTimeoutMs
    ) {
      this.failClosedContain(
        COMPANION_REJECTION_CODES.REJECTED_HEARTBEAT_TIMEOUT,
        "Heartbeat do Native Companion expirado; dispatch derrubado para CONTAINED.",
      );
      throw new CompanionIpcError(
        COMPANION_REJECTION_CODES.REJECTED_HEARTBEAT_TIMEOUT,
        "Heartbeat do Native Companion expirado; dispatch derrubado para CONTAINED.",
        { dispatch_state: this._dispatchState },
      );
    }

    const resultEnvelope = this._sendAndVerify(
      COMPANION_IPC_MESSAGE_TYPES.DISPATCH_ACTION,
      actionPayload,
      [COMPANION_IPC_MESSAGE_TYPES.DISPATCH_RESULT],
    );

    if (
      resultEnvelope.payload.authorized !== true ||
      resultEnvelope.payload.action_state === ACTION_STATES.CONTAINED
    ) {
      const code =
        resultEnvelope.payload.rejection_code ?? COMPANION_REJECTION_CODES.REJECTED_CONTAINED;
      this.failClosedContain(code, "Companion bloqueou o dispatch em modo CONTAINED.");
      throw new CompanionIpcError(code, "Companion bloqueou o dispatch em modo CONTAINED.", {
        dispatch_state: this._dispatchState,
      });
    }

    this._dispatchState = ACTION_STATES.DISPATCHED;
    this._appendAudit("ACTION_DISPATCHED", {
      action_id: actionPayload.action_id,
      receipt_hash: resultEnvelope.payload.receipt_hash,
    });
    return deepFreeze({
      action_id: actionPayload.action_id,
      dispatch_state: this._dispatchState,
      authorized: true,
      receipt_hash: resultEnvelope.payload.receipt_hash,
      isolation_backend: resultEnvelope.payload.isolation_backend,
    });
  }

  getSessionSnapshot() {
    return deepFreeze({
      contract_id: COMPANION_CONTRACT_ID,
      gate_id: COMPANION_GATE_ID,
      session_state: this._sessionState,
      dispatch_state: this._dispatchState,
      session_id: this._sessionId,
      contained: this.containmentManager.isContained("GLOBAL"),
      isolation_backend: this._isolationProfile?.backend ?? null,
      attested_capabilities: this._attestedCapabilities,
      last_heartbeat_ms: this._lastHeartbeatMs,
    });
  }

  getAuditLog() {
    return Object.freeze([...this._auditLog]);
  }
}
