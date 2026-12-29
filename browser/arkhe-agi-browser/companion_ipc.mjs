/**
 * @fileoverview Contrato normativo `ARKHE-AGI-BROWSER-COMPANION-CONTRACT-v0.1` (Gate G6)
 * e interfaces do Broker IPC autenticado entre a WebExtension do Arkhe AGI Browser
 * e o processo Native Companion / Arkhe Browser Desktop fora do navegador.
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
/* Interfaces normativas do Broker IPC (implementação no Commit 2)            */
/* -------------------------------------------------------------------------- */

/**
 * Canonicaliza um valor JSON segundo RFC 8785 (JCS).
 * @param {unknown} _value
 * @returns {string}
 */
export function canonicalizeJcs(_value) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "canonicalizeJcs pendente de implementação no Commit 2.",
  );
}

/**
 * Faz o parse estrito de um objeto JSON rejeitando chaves duplicadas.
 * @param {string} _rawJson
 * @returns {Record<string, unknown>}
 */
export function parseStrictJsonObject(_rawJson) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "parseStrictJsonObject pendente de implementação no Commit 2.",
  );
}

/**
 * Codifica um payload em frame WebExtensions Native Messaging (`uint32` LE + bytes UTF-8).
 * @param {string|Uint8Array} _payload
 * @param {number} [_maxFrameBytes]
 * @returns {Buffer}
 */
export function encodeNativeMessageFrame(_payload, _maxFrameBytes = NATIVE_MESSAGING_MAX_FRAME_BYTES) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "encodeNativeMessageFrame pendente de implementação no Commit 2.",
  );
}

/**
 * Decodifica um frame WebExtensions Native Messaging (`uint32` LE + bytes UTF-8) em modo fail-closed.
 * @param {Uint8Array} _frameBuffer
 * @param {number} [_maxFrameBytes]
 * @returns {{ payload_utf8: string, payload_bytes: number, total_bytes: number }}
 */
export function decodeNativeMessageFrame(_frameBuffer, _maxFrameBytes = NATIVE_MESSAGING_MAX_FRAME_BYTES) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "decodeNativeMessageFrame pendente de implementação no Commit 2.",
  );
}

/**
 * Valida o perfil de isolamento Landlock LSM / Firecracker microVM do Native Companion.
 * @param {Record<string, unknown>} _profile
 * @param {Record<string, string|undefined>} [_env]
 * @returns {Readonly<Record<string, unknown>>}
 */
export function validateIsolationProfile(_profile, _env = {}) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "validateIsolationProfile pendente de implementação no Commit 2.",
  );
}

/**
 * Assina um envelope IPC canônico (JCS + Ed25519 + binding mTLS local).
 * @param {Record<string, unknown>} _params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function signCompanionEnvelope(_params) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "signCompanionEnvelope pendente de implementação no Commit 2.",
  );
}

/**
 * Verifica um envelope IPC assinado (JCS + Ed25519 + mTLS local + anti-replay + TTL).
 * @param {Record<string, unknown>} _params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function verifyCompanionEnvelope(_params) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "verifyCompanionEnvelope pendente de implementação no Commit 2.",
  );
}

/**
 * Emite token de autoridade externa assinado (Ed25519) para desarme controlado de AB-M27 / AB-M28.
 * @param {Record<string, unknown>} _params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function issueExternalAuthorityToken(_params) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "issueExternalAuthorityToken pendente de implementação no Commit 2.",
  );
}

/**
 * Verifica token de autoridade externa (rejeita atores AGENT/EXTENSION e replay de nonce).
 * @param {Record<string, unknown>} _params
 * @returns {boolean}
 */
export function verifyExternalAuthorityToken(_params) {
  throw new CompanionIpcError(
    COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
    "verifyExternalAuthorityToken pendente de implementação no Commit 2.",
  );
}

/**
 * Gerenciador de contenção (`AB-M27`) isolado no processo Native Companion.
 */
export class IsolatedContainmentManager {
  constructor(_options = {}) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
      "IsolatedContainmentManager pendente de implementação no Commit 2.",
    );
  }
}

/**
 * Interruptor global de emergência (`AB-M28`) isolado no processo Native Companion.
 */
export class IsolatedGlobalKillSwitch {
  constructor(_options = {}) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
      "IsolatedGlobalKillSwitch pendente de implementação no Commit 2.",
    );
  }
}

/**
 * Registro de controles (`ControlRegistry`) com critérios explícitos de transição e
 * rebaixamento imediato dos 6 controles `CTRL-EXT-LIMIT-01..06` para `NOT_ENFORCEABLE_IN_SCOPE`.
 */
export class CompanionControlRegistry {
  constructor(_options = {}) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
      "CompanionControlRegistry pendente de implementação no Commit 2.",
    );
  }
}

/**
 * Processo Native Companion isolado (fora do navegador) que detém custódia de chaves,
 * isolamento Landlock/Firecracker, `AB-M27` e `AB-M28`.
 */
export class CompanionHostProcess {
  constructor(_options = {}) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
      "CompanionHostProcess pendente de implementação no Commit 2.",
    );
  }
}

/**
 * Broker IPC autenticado (lado extensão) sobre WebExtensions Native Messaging (stdio).
 */
export class CompanionIpcBroker {
  constructor(_options = {}) {
    throw new CompanionIpcError(
      COMPANION_REJECTION_CODES.NOT_IMPLEMENTED,
      "CompanionIpcBroker pendente de implementação no Commit 2.",
    );
  }
}
