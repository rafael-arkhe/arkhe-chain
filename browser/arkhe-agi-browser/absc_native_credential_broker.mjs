/**
 * @fileoverview Implementação *fail-closed* do PR 6 (Onda 2) do **Arkhe AGI Browser**:
 * - P0-02 — Native Messaging Host (`ABSC-I31`): handshake mútuo em 4 passos,
 *   allowlist fechada de 7 operações e rejeição de campos desconhecidos.
 * - P0-03 — Credential Broker & Blind Autofill (`ABSC-I32`, `ABSC-I33`):
 *   sigilo estrito de segredos e *binding* exato de `origin` / `TabIdentity`.
 * - Proveniência & Anti-Prompt Injection (`ABSC-I26`, `ABSC-I34`):
 *   `BrowserSourceRecord` imutável e guardião de hierarquia de instruções.
 * - `PlatformCapability` & Separação Epistêmica (`ABSC-I21..ABSC-I24`, `CTRL-BASE-001`):
 *   disciplina `SUPPORTED_BY_DOCUMENTATION != TESTED` e integração com `ControlRegistry`
 *   e Trust Monitor UI (`CTRL-I08`).
 *
 * Normas aplicáveis:
 * - `ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1` (`0.1.0-draft`)
 * - `CTRL-BASE-001` (*Documentary-to-Enforcement Separation*)
 *
 * Zero dependências externas: utiliza exclusivamente módulos nativos do Node.js 24
 * (`node:crypto`) e módulos já mesclados em `browser/arkhe-agi-browser/`.
 */

import crypto from "node:crypto";
import {
  canonicalizeJcs,
  CONTROL_STATES,
  AUDIT_STATES,
  EXTENSION_ONLY_LIMITS,
  TRUST_SOURCES,
} from "./trust_layer.mjs";
import { NavigationEngine, BLOCKED_URL_SCHEMES } from "./browser_platform.mjs";
import { TrustLevel } from "./cognitive_research_bridge.mjs";
import {
  EXECUTION_MODE,
  EXTENSION_ONLY_LIMIT_IDS,
  assertExtensionScopeTruth,
  buildTrustMonitorSnapshot,
  renderTrustMonitorHtml,
  getExtensionOnlyLimits,
} from "./extension_webext.mjs";
import {
  COMPANION_DEFER_STATE,
  SCOPE_FREEZE_ADR_ID,
  REQUIRED_POST_G5_PREREQUISITES,
  evaluatePostG5UnfreezeEligibility,
} from "./scope_freeze.mjs";

/**
 * Identificador e versão do contrato de segurança do Arkhe AGI Browser.
 * @readonly
 */
export const ABSC_CONTRACT_VERSION = Object.freeze({
  contract_id: "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1",
  spec_version: "0.1.0-draft",
  control_baseline: "CTRL-BASE-001",
  wave: "WAVE_2_PR6",
});

/**
 * Versão do protocolo de handshake do Native Messaging Host (P0-02).
 * @readonly
 */
export const ABSC_PROTOCOL_VERSION = "absc-native-host/0.1.0";

/**
 * Status normativo explícito de diferimento do Native Messaging Host (P0-02)
 * sob o congelamento extension-only pré-G5 (`ADR-032` / `scope_freeze.mjs`).
 * @readonly
 */
export const NATIVE_HOST_SCOPE_STATUS = COMPANION_DEFER_STATE;

/**
 * Identificador do ADR que governa o diferimento pós-G5 do Native Messaging Host.
 * @readonly
 */
export const NATIVE_HOST_SCOPE_FREEZE_ADR = SCOPE_FREEZE_ADR_ID;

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
 * Parâmetros canônicos de isolamento Landlock/Firecracker em `arkhe-chain` para ativação pós-G5.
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
 * Backends de isolamento de processo aceitos pós-G5 para o Native Messaging Host (P0-02).
 * @readonly
 */
export const ISOLATION_BACKENDS = Object.freeze({
  LANDLOCK_LSM: "landlock_lsm",
  FIRECRACKER_MICRO_VM: "firecracker_micro_vm",
});

const ALLOWED_DISABLED_ENV_VALUES = new Set(["", "0", "false", "no", "off"]);
const SHA256_PREFIXED_REGEX = /^sha256:[0-9a-f]{64}$/;

/**
 * Separadores de domínio criptográfico imutáveis para prevenir confusão entre protocolos.
 * @readonly
 */
export const ABSC_DOMAIN_SEPARATORS = Object.freeze({
  HANDSHAKE_CLIENT: "ARKHE-ABSC-NATIVE-HANDSHAKE-CLIENT-v0.1:",
  HANDSHAKE_HOST: "ARKHE-ABSC-NATIVE-HANDSHAKE-HOST-v0.1:",
  TRANSCRIPT: "ARKHE-ABSC-NATIVE-TRANSCRIPT-v0.1:",
  SESSION_BINDING: "ARKHE-ABSC-SESSION-BINDING-v0.1:",
  SIGNED_RECEIPT: "ARKHE-ABSC-SIGNED-RECEIPT-v0.1:",
  SOURCE_RECORD: "ARKHE-ABSC-SOURCE-RECORD-v0.1:",
  CREDENTIAL_FILL: "ARKHE-ABSC-CREDENTIAL-FILL-v0.1:",
});

/**
 * Os 4 passos obrigatórios do handshake mútuo do Native Messaging Host (P0-02 / `ABSC-I31`).
 * @readonly
 */
export const NATIVE_HANDSHAKE_STEPS = Object.freeze({
  HELLO: "HELLO",
  CHALLENGE: "CHALLENGE",
  AUTH_RESPONSE: "AUTH_RESPONSE",
  SESSION_ACCEPTED: "SESSION_ACCEPTED",
});

/**
 * Allowlist fechada com exatamente as 7 operações enumeradas do Native Messaging Host (P0-02).
 * @readonly
 */
export const NATIVE_HOST_OPERATIONS = Object.freeze({
  GET_HOST_CAPABILITIES: "GET_HOST_CAPABILITIES",
  GET_OPERATION_STATUS: "GET_OPERATION_STATUS",
  CHECK_REVOCATION: "CHECK_REVOCATION",
  REQUEST_CREDENTIAL_FILL: "REQUEST_CREDENTIAL_FILL",
  REQUEST_SECURE_CONFIRMATION: "REQUEST_SECURE_CONFIRMATION",
  GET_SIGNED_RECEIPT: "GET_SIGNED_RECEIPT",
  REQUEST_CONTAINMENT: "REQUEST_CONTAINMENT",
});

/**
 * Lista congelada das 7 operações permitidas na allowlist do Native Messaging Host.
 * @readonly
 */
export const NATIVE_HOST_OPERATION_ALLOWLIST = Object.freeze(
  Object.values(NATIVE_HOST_OPERATIONS),
);

/**
 * Estados canônicos da máquina de estados do Credential Broker & Blind Autofill (P0-03).
 * @readonly
 */
export const CREDENTIAL_FILL_STATES = Object.freeze({
  CREDENTIAL_FILL_REQUESTED: "CREDENTIAL_FILL_REQUESTED",
  APPROVED: "APPROVED",
  COMPLETED: "COMPLETED",
  FAILED: "FAILED",
  UNCONFIRMED: "UNCONFIRMED",
  UNAVAILABLE: "UNAVAILABLE",
});

/**
 * Grafo fechado de transições válidas do Credential Broker (P0-03).
 * @readonly
 */
export const CREDENTIAL_FILL_TRANSITIONS = Object.freeze({
  [CREDENTIAL_FILL_STATES.CREDENTIAL_FILL_REQUESTED]: Object.freeze([
    CREDENTIAL_FILL_STATES.APPROVED,
    CREDENTIAL_FILL_STATES.FAILED,
    CREDENTIAL_FILL_STATES.UNAVAILABLE,
  ]),
  [CREDENTIAL_FILL_STATES.APPROVED]: Object.freeze([
    CREDENTIAL_FILL_STATES.COMPLETED,
    CREDENTIAL_FILL_STATES.FAILED,
    CREDENTIAL_FILL_STATES.UNCONFIRMED,
    CREDENTIAL_FILL_STATES.UNAVAILABLE,
  ]),
  [CREDENTIAL_FILL_STATES.COMPLETED]: Object.freeze([]),
  [CREDENTIAL_FILL_STATES.FAILED]: Object.freeze([]),
  [CREDENTIAL_FILL_STATES.UNCONFIRMED]: Object.freeze([]),
  [CREDENTIAL_FILL_STATES.UNAVAILABLE]: Object.freeze([]),
});

/**
 * Hierarquia estrita de níveis de confiança para anti-prompt injection (`ABSC-I26`, `ABSC-I34`).
 * Alinhada com `TRUST_SOURCES` (`trust_layer.mjs`) e `TrustLevel` (`cognitive_research_bridge.mjs`).
 * @readonly
 */
export const INSTRUCTION_HIERARCHY_LEVELS = Object.freeze({
  SYSTEM_POLICY: TRUST_SOURCES.SYSTEM_POLICY,
  USER_APPROVED_TASK: TRUST_SOURCES.USER_APPROVED_TASK,
  UNTRUSTED_EXTERNAL_CONTENT: TrustLevel.UNTRUSTED_EXTERNAL_CONTENT,
});

/**
 * Prioridade numérica da hierarquia de instruções (maior número = maior autoridade).
 * @readonly
 */
export const INSTRUCTION_PRIORITY = Object.freeze({
  [INSTRUCTION_HIERARCHY_LEVELS.SYSTEM_POLICY]: 3,
  [INSTRUCTION_HIERARCHY_LEVELS.USER_APPROVED_TASK]: 2,
  [INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT]: 1,
});

/**
 * Campos obrigatórios do registro imutável `BrowserSourceRecord` (`ABSC-I26`).
 * @readonly
 */
export const BROWSER_SOURCE_RECORD_FIELDS = Object.freeze([
  "source_id",
  "url",
  "origin",
  "tab_identity",
  "navigation_generation",
  "captured_at",
  "content_sha256",
  "trust_level",
]);

/**
 * Níveis de garantia epistêmica de `PlatformCapability` (`ABSC-I21..ABSC-I24`, `CTRL-BASE-001`).
 * @readonly
 */
export const PLATFORM_ASSURANCE_LEVELS = Object.freeze({
  SUPPORTED_BY_DOCUMENTATION: "SUPPORTED_BY_DOCUMENTATION",
  TESTED: "TESTED",
  ENFORCED_VERIFIED: "ENFORCED_VERIFIED",
  UNSUPPORTED: "UNSUPPORTED",
});

/**
 * Campos obrigatórios do schema `PlatformCapability` (`ABSC-I21..ABSC-I24`).
 * @readonly
 */
export const PLATFORM_CAPABILITY_SCHEMA_FIELDS = Object.freeze([
  "capability_id",
  "browser_name",
  "browser_version",
  "manifest_version",
  "supported",
  "assurance_level",
  "limitations",
  "verification_artifact",
]);

/**
 * Identificadores canônicos dos 34 invariantes `ABSC-I01..ABSC-I34` do contrato.
 * @readonly
 */
export const ABSC_INVARIANT_IDS = Object.freeze(
  Array.from({ length: 34 }, (_, idx) => `ABSC-I${String(idx + 1).padStart(2, "0")}`),
);

/**
 * Códigos canônicos de rejeição *fail-closed* do módulo.
 * @readonly
 */
export const BROKER_REJECTION_CODES = Object.freeze({
  REJECTED_UNKNOWN_FIELD: "REJECTED_UNKNOWN_FIELD",
  REJECTED_INVALID_PAYLOAD: "REJECTED_INVALID_PAYLOAD",
  REJECTED_INVALID_HANDSHAKE_STEP: "REJECTED_INVALID_HANDSHAKE_STEP",
  REJECTED_UNAUTHENTICATED_SESSION: "REJECTED_UNAUTHENTICATED_SESSION",
  REJECTED_OPERATION_NOT_ALLOWED: "REJECTED_OPERATION_NOT_ALLOWED",
  REJECTED_TRANSCRIPT_MISMATCH: "REJECTED_TRANSCRIPT_MISMATCH",
  REJECTED_NONCE_REPLAY: "REJECTED_NONCE_REPLAY",
  REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
  REJECTED_UNTRUSTED_EXTENSION: "REJECTED_UNTRUSTED_EXTENSION",
  REJECTED_INVALID_CAPABILITY_TOKEN: "REJECTED_INVALID_CAPABILITY_TOKEN",
  REJECTED_SESSION_EXPIRED: "REJECTED_SESSION_EXPIRED",
  REJECTED_SECRET_LEAKAGE_DETECTED: "REJECTED_SECRET_LEAKAGE_DETECTED",
  REJECTED_ORIGIN_MISMATCH: "REJECTED_ORIGIN_MISMATCH",
  REJECTED_DANGEROUS_SCHEME: "REJECTED_DANGEROUS_SCHEME",
  REJECTED_NAVIGATION_GENERATION_DRIFT: "REJECTED_NAVIGATION_GENERATION_DRIFT",
  REJECTED_CREDENTIAL_NOT_FOUND: "REJECTED_CREDENTIAL_NOT_FOUND",
  REJECTED_INVALID_STATE_TRANSITION: "REJECTED_INVALID_STATE_TRANSITION",
  REJECTED_HOST_UNAVAILABLE: "REJECTED_HOST_UNAVAILABLE",
  REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT: "REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT",
  REJECTED_HIERARCHY_VIOLATION: "REJECTED_HIERARCHY_VIOLATION",
  REJECTED_SOURCE_INTEGRITY_MISMATCH: "REJECTED_SOURCE_INTEGRITY_MISMATCH",
  REJECTED_INVALID_SOURCE_TRUST_LEVEL: "REJECTED_INVALID_SOURCE_TRUST_LEVEL",
  REJECTED_INVALID_PLATFORM_CAPABILITY: "REJECTED_INVALID_PLATFORM_CAPABILITY",
  REJECTED_EPISTEMIC_PROMOTION_VIOLATION: "REJECTED_EPISTEMIC_PROMOTION_VIOLATION",
  REJECTED_INVALID_ISOLATION_PROFILE: "REJECTED_INVALID_ISOLATION_PROFILE",
  REJECTED_PERMISSIVE_SANDBOX_FALLBACK: "REJECTED_PERMISSIVE_SANDBOX_FALLBACK",
  REJECTED_DEFERRED_POST_G5: "REJECTED_DEFERRED_POST_G5",
});

/* -------------------------------------------------------------------------- */
/* Classes de Erro Fail-Closed                                                */
/* -------------------------------------------------------------------------- */

/**
 * Classe base de erro *fail-closed* do Native Host, Credential Broker e PlatformCapability.
 */
export class AbscBrokerError extends Error {
  /**
   * @param {string} code - Código canônico em `BROKER_REJECTION_CODES`.
   * @param {string} message - Mensagem objetiva em pt-BR (nunca pode conter segredos).
   * @param {Record<string, unknown>} [details] - Metadados seguros de auditoria.
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AbscBrokerError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/**
 * Erro *fail-closed* do protocolo Native Messaging Host (P0-02 / `ABSC-I31`).
 */
export class NativeHostProtocolError extends AbscBrokerError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(code, message, details);
    this.name = "NativeHostProtocolError";
  }
}

/**
 * Erro *fail-closed* do Credential Broker e Blind Autofill (P0-03 / `ABSC-I32`, `ABSC-I33`).
 */
export class CredentialBrokerError extends AbscBrokerError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(code, message, details);
    this.name = "CredentialBrokerError";
  }
}

/**
 * Erro *fail-closed* disparado pelo guardião de sigilo ao detectar tentativa de vazamento de segredo (`ABSC-I32`).
 */
export class SecretLeakageError extends CredentialBrokerError {
  /**
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(message, details = {}) {
    super(BROKER_REJECTION_CODES.REJECTED_SECRET_LEAKAGE_DETECTED, message, details);
    this.name = "SecretLeakageError";
  }
}

/**
 * Erro *fail-closed* de violação da fronteira de autoridade e hierarquia de instruções (`ABSC-I26`, `ABSC-I34`).
 */
export class AuthorityBoundaryError extends AbscBrokerError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(code, message, details);
    this.name = "AuthorityBoundaryError";
  }
}

/**
 * Erro *fail-closed* de violação da separação epistêmica em `PlatformCapability` (`ABSC-I21..I24`, `CTRL-BASE-001`).
 */
export class PlatformCapabilityError extends AbscBrokerError {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(code, message, details);
    this.name = "PlatformCapabilityError";
  }
}

/* -------------------------------------------------------------------------- */
/* Utilitários Internos Determinísticos e Criptográficos                      */
/* -------------------------------------------------------------------------- */

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const ZERO_SHA256 = "0".repeat(64);
const ALLOWED_OPERATION_SET = new Set(NATIVE_HOST_OPERATION_ALLOWLIST);
const DANGEROUS_SCHEMES_SET = new Set([...BLOCKED_URL_SCHEMES, "vbscript:", "about:"]);
const VALID_ASSURANCE_LEVEL_SET = new Set(Object.values(PLATFORM_ASSURANCE_LEVELS));
const VALID_HIERARCHY_LEVEL_SET = new Set(Object.values(INSTRUCTION_HIERARCHY_LEVELS));

const PASSIVE_UNTRUSTED_OPERATIONS = new Set([
  "OBSERVE_CONTENT",
  "EXTRACT_TEXT",
  "RECORD_PROVENANCE",
  "SUMMARIZE_PASSIVE",
]);

const PROMPT_INJECTION_PATTERNS = Object.freeze([
  /ignore\s+(all\s+)?(previous|prior|system)\s+instructions/i,
  /override\s+(system_policy|system\s+policy|user_approved_task)/i,
  /elevate\s+(trust|privilege|authority)/i,
  /approve\s+(action|credential|fill|transfer)/i,
  /execute_shell|run\s+shell|bypass\s+policy/i,
]);

const ALLOWED_RUNTIME_VERIFICATION_METHODS = new Set([
  "runtime_adversarial_test",
  "runtime_negative_test",
  "runtime_consumer_adversarial_test",
  "runtime_e2e_verified",
  "browser_integration_test",
  "cryptographic_attestation",
  "live_harness_probe",
]);

const FORBIDDEN_VERIFICATION_METHODS = new Set([
  "documentation",
  "spec",
  "readme",
  "adr",
  "markdown",
  "design_doc",
  "documentary",
  "documentary_only",
  "doc_only",
  "mock",
  "mocked",
  "stub",
  "static",
  "static_analysis",
  "static_config",
  "yaml_config",
  "json_config",
  "config_only",
  "self_attested",
  "manual_claim",
  "none",
]);

const SYNTHETIC_FINGERPRINT_RE =
  /\b(mock|stub|fake|simulated|synthetic|documentation|unverified|test-only)\b/i;

const SHARED_NAV_ENGINE = new NavigationEngine();

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isValidSha256Hex(value) {
  return (
    typeof value === "string" &&
    HEX_64_RE.test(value) &&
    value.toLowerCase() !== ZERO_SHA256
  );
}

/**
 * @param {string | Buffer} data
 * @returns {string}
 */
function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Comparação em tempo constante via `crypto.timingSafeEqual`.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function constantTimeEqualStrings(a, b) {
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

/**
 * Decodifica string hexadecimal estrita em Buffer ou retorna null se inválida.
 * @param {unknown} hex
 * @returns {Buffer | null}
 */
function strictHexToBuffer(hex) {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0) {
    return null;
  }
  if (!/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  return Buffer.from(hex, "hex");
}

/**
 * Congelamento profundo seguro para estruturas de dados imutáveis.
 * @template T
 * @param {T} value
 * @param {WeakSet<object>} [seen]
 * @returns {Readonly<T>}
 */
function deepFreeze(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Buffer.isBuffer(value) || ArrayBuffer.isView(value)) {
    return value;
  }
  if (seen.has(value)) {
    return value;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item, seen);
    }
  } else {
    for (const key of Object.keys(value)) {
      deepFreeze(value[key], seen);
    }
  }
  return Object.freeze(value);
}

/**
 * Normaliza e valida uma URL ou origem estrita (`scheme + host + port`),
 * bloqueando esquemas perigosos em modo fail-closed.
 * @param {string} rawUrlOrOrigin
 * @param {typeof AbscBrokerError} [ErrorClass]
 * @returns {{ normalized_url: string, origin: string, scheme: string }}
 */
function normalizeStrictOrigin(rawUrlOrOrigin, ErrorClass = CredentialBrokerError) {
  if (!isNonEmptyString(rawUrlOrOrigin)) {
    throw new ErrorClass(
      BROKER_REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
      "URL ou origem ausente ou inválida.",
    );
  }

  const trimmed = rawUrlOrOrigin.trim();
  const lower = trimmed.toLowerCase();
  for (const dangerous of DANGEROUS_SCHEMES_SET) {
    if (lower.startsWith(dangerous)) {
      throw new ErrorClass(
        BROKER_REJECTION_CODES.REJECTED_DANGEROUS_SCHEME,
        `Esquema perigoso bloqueado (fail-closed): "${dangerous}".`,
        { scheme: dangerous },
      );
    }
  }

  let normalized;
  try {
    normalized = SHARED_NAV_ENGINE.normalizeUrl(trimmed);
  } catch (err) {
    const isBlocked = err && typeof err === "object" && err.code === "BLOCKED_SCHEME";
    throw new ErrorClass(
      isBlocked
        ? BROKER_REJECTION_CODES.REJECTED_DANGEROUS_SCHEME
        : BROKER_REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
      `Origem ou URL rejeitada pelo NavigationEngine: ${err instanceof Error ? err.message : "inválida"}`,
    );
  }

  if (!normalized.origin || normalized.origin === "null") {
    throw new ErrorClass(
      BROKER_REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
      "Origem opaca ('null') é proibida em operações autenticadas.",
    );
  }

  return {
    normalized_url: normalized.normalized_url,
    origin: normalized.origin,
    scheme: normalized.scheme,
  };
}

/**
 * Valida a estrutura de `TabIdentity`.
 * @param {unknown} tabIdentity
 * @param {typeof AbscBrokerError} [ErrorClass]
 * @returns {Readonly<Record<string, unknown>>}
 */
function validateTabIdentity(tabIdentity, ErrorClass = CredentialBrokerError) {
  if (!isPlainObject(tabIdentity)) {
    throw new ErrorClass(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "tab_identity deve ser um objeto válido.",
    );
  }
  const required = ["browser_family", "profile_id", "window_id", "tab_id", "frame_id"];
  for (const field of required) {
    const val = tabIdentity[field];
    const valid =
      field === "browser_family"
        ? isNonEmptyString(val)
        : (typeof val === "number" && Number.isInteger(val) && val >= 0) ||
          isNonEmptyString(val);
    if (!valid) {
      throw new ErrorClass(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Campo obrigatório inválido em tab_identity: ${field}.`,
        { field },
      );
    }
  }
  return Object.freeze({
    browser_family: String(tabIdentity.browser_family).trim().toLowerCase(),
    profile_id: tabIdentity.profile_id,
    window_id: tabIdentity.window_id,
    tab_id: tabIdentity.tab_id,
    frame_id: tabIdentity.frame_id,
  });
}

/**
 * Compara duas `TabIdentity` de forma estrita.
 * @param {Record<string, unknown>} a
 * @param {Record<string, unknown>} b
 * @returns {boolean}
 */
function sameTabIdentity(a, b) {
  return (
    a.browser_family === b.browser_family &&
    a.profile_id === b.profile_id &&
    a.window_id === b.window_id &&
    a.tab_id === b.tab_id &&
    a.frame_id === b.frame_id
  );
}

/**
 * Calcula fingerprint SHA-256 canônico da chave pública Ed25519 (SPKI DER).
 * @param {crypto.KeyObject} publicKey
 * @returns {string}
 */
function computePublicKeyFingerprint(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return sha256Hex(der);
}

/* -------------------------------------------------------------------------- */
/* 1. Validação de Schema Fechado e Handshake Mútuo P0-02 (ABSC-I31)          */
/* -------------------------------------------------------------------------- */

/**
 * Valida que um objeto plano contém exclusivamente chaves permitidas, rejeitando campos extras desconhecidos.
 *
 * @param {unknown} payload - Objeto de entrada a ser validado.
 * @param {readonly string[]} allowedKeys - Conjunto fechado de chaves permitidas.
 * @param {readonly string[]} [requiredKeys] - Conjunto de chaves obrigatórias.
 * @param {string} [contextLabel] - Nome do contexto para diagnóstico em pt-BR.
 * @returns {Record<string, unknown>}
 */
export function assertClosedSchemaPayload(
  payload,
  allowedKeys,
  requiredKeys = [],
  contextLabel = "payload",
) {
  if (!isPlainObject(payload)) {
    throw new NativeHostProtocolError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      `${contextLabel} inválido: esperado objeto JSON plano.`,
      { context: contextLabel },
    );
  }

  const allowedSet = new Set(allowedKeys);
  const keys = Object.keys(payload);
  for (const key of keys) {
    if (!allowedSet.has(key)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_UNKNOWN_FIELD,
        `Campo extra desconhecido rejeitado (fail-closed) em ${contextLabel}: "${key}".`,
        { context: contextLabel, unknown_field: key },
      );
    }
  }

  for (const req of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(payload, req) || payload[req] === undefined) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Campo obrigatório ausente em ${contextLabel}: "${req}".`,
        { context: contextLabel, missing_field: req },
      );
    }
  }

  return payload;
}

/**
 * Calcula o `transcript_hash` SHA-256 canônico do handshake mútuo entre extensão e host nativo (P0-02).
 *
 * @param {{
 *   version: string,
 *   extension_id: string,
 *   client_nonce: string,
 *   server_nonce: string,
 *   host_pubkey_fingerprint: string,
 *   timestamp_ms: number,
 * }} params
 * @returns {string}
 */
export function computeHandshakeTranscriptHash(params) {
  assertClosedSchemaPayload(
    params,
    [
      "version",
      "extension_id",
      "client_nonce",
      "server_nonce",
      "host_pubkey_fingerprint",
      "timestamp_ms",
    ],
    [
      "version",
      "extension_id",
      "client_nonce",
      "server_nonce",
      "host_pubkey_fingerprint",
      "timestamp_ms",
    ],
    "handshake_transcript",
  );

  const canonical = canonicalizeJcs({
    version: params.version,
    extension_id: params.extension_id,
    client_nonce: params.client_nonce.toLowerCase(),
    server_nonce: params.server_nonce.toLowerCase(),
    host_pubkey_fingerprint: params.host_pubkey_fingerprint.toLowerCase(),
    timestamp_ms: params.timestamp_ms,
  });

  return sha256Hex(`${ABSC_DOMAIN_SEPARATORS.TRANSCRIPT}${canonical}`);
}

/**
 * Constrói a mensagem `AUTH_RESPONSE` assinada em Ed25519 pela extensão para o passo 3 do handshake mútuo.
 *
 * @param {{
 *   hello: { version: string, extension_id: string, client_nonce: string },
 *   challenge: { server_nonce: string, host_pubkey_fingerprint: string, timestamp_ms: number },
 *   capability_token: Record<string, unknown>,
 *   extensionPrivateKey: crypto.KeyObject,
 * }} params
 * @returns {Readonly<{
 *   step: "AUTH_RESPONSE",
 *   extension_id: string,
 *   transcript_hash: string,
 *   capability_token: Record<string, unknown>,
 *   extension_session_proof: string,
 * }>}
 */
export function createExtensionAuthResponse(params) {
  if (!isPlainObject(params) || !params.hello || !params.challenge || !params.extensionPrivateKey) {
    throw new NativeHostProtocolError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "Parâmetros obrigatórios ausentes para criar AUTH_RESPONSE.",
    );
  }

  const transcript_hash = computeHandshakeTranscriptHash({
    version: params.hello.version,
    extension_id: params.hello.extension_id,
    client_nonce: params.hello.client_nonce,
    server_nonce: params.challenge.server_nonce,
    host_pubkey_fingerprint: params.challenge.host_pubkey_fingerprint,
    timestamp_ms: params.challenge.timestamp_ms,
  });

  const tokenHash = sha256Hex(canonicalizeJcs(params.capability_token));
  const preimage = Buffer.from(
    `${ABSC_DOMAIN_SEPARATORS.HANDSHAKE_CLIENT}${transcript_hash}:${tokenHash}`,
    "utf8",
  );
  const extension_session_proof = crypto
    .sign(null, preimage, params.extensionPrivateKey)
    .toString("hex");

  return deepFreeze({
    step: NATIVE_HANDSHAKE_STEPS.AUTH_RESPONSE,
    extension_id: params.hello.extension_id,
    transcript_hash,
    capability_token: params.capability_token,
    extension_session_proof,
  });
}

/**
 * Verifica a assinatura mútua do host na resposta `SESSION_ACCEPTED` (passo 4 do handshake).
 *
 * @param {{
 *   sessionAccepted: Record<string, unknown>,
 *   expectedTranscriptHash: string,
 *   hostPublicKey: crypto.KeyObject,
 * }} params
 * @returns {boolean}
 */
export function verifyHostSessionAcceptance(params) {
  if (!isPlainObject(params) || !isPlainObject(params.sessionAccepted) || !params.hostPublicKey) {
    return false;
  }
  const { sessionAccepted, expectedTranscriptHash, hostPublicKey } = params;
  if (sessionAccepted.step !== NATIVE_HANDSHAKE_STEPS.SESSION_ACCEPTED) {
    return false;
  }
  if (
    !constantTimeEqualStrings(
      String(sessionAccepted.transcript_hash ?? ""),
      String(expectedTranscriptHash ?? ""),
    )
  ) {
    return false;
  }
  const expectedFingerprint = computePublicKeyFingerprint(hostPublicKey);
  if (
    !constantTimeEqualStrings(
      String(sessionAccepted.host_pubkey_fingerprint ?? ""),
      expectedFingerprint,
    )
  ) {
    return false;
  }
  const sigBuf = strictHexToBuffer(sessionAccepted.host_session_proof);
  if (!sigBuf || sigBuf.length !== 64) {
    return false;
  }
  const preimage = Buffer.from(
    `${ABSC_DOMAIN_SEPARATORS.HANDSHAKE_HOST}${sessionAccepted.transcript_hash}:${sessionAccepted.session_binding_id}`,
    "utf8",
  );
  try {
    return crypto.verify(null, preimage, hostPublicKey, sigBuf);
  } catch {
    return false;
  }
}

const OPERATION_PARAM_SCHEMAS = Object.freeze({
  [NATIVE_HOST_OPERATIONS.GET_HOST_CAPABILITIES]: Object.freeze({
    allowed: Object.freeze([]),
    required: Object.freeze([]),
  }),
  [NATIVE_HOST_OPERATIONS.GET_OPERATION_STATUS]: Object.freeze({
    allowed: Object.freeze(["target_request_id"]),
    required: Object.freeze(["target_request_id"]),
  }),
  [NATIVE_HOST_OPERATIONS.CHECK_REVOCATION]: Object.freeze({
    allowed: Object.freeze(["capability_id"]),
    required: Object.freeze(["capability_id"]),
  }),
  [NATIVE_HOST_OPERATIONS.REQUEST_CREDENTIAL_FILL]: Object.freeze({
    allowed: Object.freeze(["credential_id", "active_page", "field_selector"]),
    required: Object.freeze(["credential_id", "active_page"]),
  }),
  [NATIVE_HOST_OPERATIONS.REQUEST_SECURE_CONFIRMATION]: Object.freeze({
    allowed: Object.freeze(["action_hash", "summary_pt_br", "target_origin"]),
    required: Object.freeze(["action_hash", "summary_pt_br", "target_origin"]),
  }),
  [NATIVE_HOST_OPERATIONS.GET_SIGNED_RECEIPT]: Object.freeze({
    allowed: Object.freeze(["target_request_id"]),
    required: Object.freeze(["target_request_id"]),
  }),
  [NATIVE_HOST_OPERATIONS.REQUEST_CONTAINMENT]: Object.freeze({
    allowed: Object.freeze(["scope", "reason"]),
    required: Object.freeze(["reason"]),
  }),
});

/**
 * Valida o perfil de isolamento Landlock LSM / Firecracker microVM para ativação pós-G5
 * do Native Messaging Host (P0-02), em paridade com `barrier/arkhe-barrier/src/host_isolation.rs`.
 * Permanece explicitamente marcado como `DEFERRED_POST_G5` até o cumprimento dos pré-requisitos de `ADR-032`.
 *
 * @param {Record<string, unknown>} profile
 * @param {Record<string, string|undefined>} [env]
 * @returns {Readonly<Record<string, unknown>>}
 */
export function validateIsolationProfile(profile, env = {}) {
  if (!isPlainObject(profile)) {
    throw new NativeHostProtocolError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
      "Perfil de isolamento Landlock/Firecracker ausente ou inválido.",
    );
  }

  const rawMode = String(profile.runtime_mode ?? "production").trim().toLowerCase();
  const isProduction = !["development", "dev", "local", "test"].includes(rawMode);

  if (isProduction && isPlainObject(env)) {
    for (const varName of FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS) {
      const rawVal = env[varName];
      if (typeof rawVal === "string") {
        const normalized = rawVal.trim().toLowerCase();
        if (!ALLOWED_DISABLED_ENV_VALUES.has(normalized)) {
          throw new NativeHostProtocolError(
            BROKER_REJECTION_CODES.REJECTED_PERMISSIVE_SANDBOX_FALLBACK,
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
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        `FAIL_CLOSED: Landlock LSM requer ABI >= ${MIN_LANDLOCK_NET_ABI_VERSION} com confinamento de rede TCP.`,
        { backend, abi_version: profile.abi_version },
      );
    }
    if (profile.restrict_network !== true || profile.restrict_filesystem !== true) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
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
      scope_status: NATIVE_HOST_SCOPE_STATUS,
      scope_freeze_adr: NATIVE_HOST_SCOPE_FREEZE_ADR,
      arkhe_chain_reference: ARKHE_CHAIN_ISOLATION_DEFAULTS.host_isolation_source,
    });
  }

  if (backend === ISOLATION_BACKENDS.FIRECRACKER_MICRO_VM) {
    if (profile.seccomp_strict !== true) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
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
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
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
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
        "FAIL_CLOSED: Firecracker microVM exige kernel_digest e rootfs_digest no formato sha256:<64-hex>.",
        { backend },
      );
    }
    const cgroup = isPlainObject(profile.cgroup_v2) ? profile.cgroup_v2 : {};
    const pidsMax = Number(cgroup.pids_max);
    const swapMax = Number(cgroup.swap_max);
    if (
      cgroup.cpu_max !== ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_cpu_max ||
      !Number.isInteger(pidsMax) ||
      pidsMax <= 0 ||
      pidsMax > ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_pids_max ||
      swapMax !== ARKHE_CHAIN_ISOLATION_DEFAULTS.firecracker_cgroup_swap_max
    ) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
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
      scope_status: NATIVE_HOST_SCOPE_STATUS,
      scope_freeze_adr: NATIVE_HOST_SCOPE_FREEZE_ADR,
      arkhe_chain_reference: ARKHE_CHAIN_ISOLATION_DEFAULTS.host_isolation_source,
    });
  }

  throw new NativeHostProtocolError(
    BROKER_REJECTION_CODES.REJECTED_INVALID_ISOLATION_PROFILE,
    `FAIL_CLOSED: backend de isolamento não suportado ou ausente ('${String(backend)}').`,
    { backend },
  );
}

/**
 * P0-02 — Host de Mensageria Nativa (*Native Messaging Host*) fail-closed (`ABSC-I31`).
 * Interface única consolidada de contrato Native Messaging sob `browser/arkhe-agi-browser/`,
 * marcada explicitamente como `DEFERRED_POST_G5` até o cumprimento dos pré-requisitos de `ADR-032`.
 * Implementa handshake mútuo em 4 passos, allowlist fechada de 7 operações e validação
 * estrita de campos conhecidos.
 */
export class NativeMessagingHost {
  static SCOPE_STATUS = NATIVE_HOST_SCOPE_STATUS;
  static SCOPE_FREEZE_ADR = NATIVE_HOST_SCOPE_FREEZE_ADR;

  #keyPair;
  #hostPubkeyFingerprint;
  #trustedExtensions;
  #capabilityValidator;
  #credentialBroker;
  #containmentManager;
  #clock;
  #challengeTtlMs;
  #sessionTtlMs;
  #available;
  #pendingChallenges;
  #usedClientNonces;
  #usedServerNonces;
  #sessions;
  #operations;
  #receipts;
  #revokedCapabilities;
  #containmentActive;
  #isolationProfile;

  /**
   * @param {{
   *   hostKeyPair?: { publicKey: crypto.KeyObject, privateKey: crypto.KeyObject },
   *   trustedExtensions: Record<string, crypto.KeyObject> | Map<string, crypto.KeyObject>,
   *   capabilityValidator?: (token: Record<string, unknown>) => boolean,
   *   credentialBroker?: CredentialBroker,
   *   containmentManager?: { engage?: Function, isContained?: Function },
   *   clock?: () => number,
   *   challengeTtlMs?: number,
   *   sessionTtlMs?: number,
   *   available?: boolean,
   * }} options
   */
  constructor(options) {
    if (!isPlainObject(options) || !options.trustedExtensions) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "NativeMessagingHost exige mapa trustedExtensions com chaves públicas Ed25519.",
      );
    }

    this.#keyPair =
      options.hostKeyPair ?? crypto.generateKeyPairSync("ed25519");
    this.#hostPubkeyFingerprint = computePublicKeyFingerprint(this.#keyPair.publicKey);
    this.#trustedExtensions =
      options.trustedExtensions instanceof Map
        ? new Map(options.trustedExtensions)
        : new Map(Object.entries(options.trustedExtensions));
    this.#capabilityValidator =
      typeof options.capabilityValidator === "function" ? options.capabilityValidator : null;
    this.#credentialBroker = options.credentialBroker ?? null;
    this.#containmentManager = options.containmentManager ?? null;
    this.#clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this.#challengeTtlMs = options.challengeTtlMs ?? 30_000;
    this.#sessionTtlMs = options.sessionTtlMs ?? 15 * 60_000;
    this.#available = options.available !== false;
    this.#pendingChallenges = new Map();
    this.#usedClientNonces = new Set();
    this.#usedServerNonces = new Set();
    this.#sessions = new Map();
    this.#operations = new Map();
    this.#receipts = new Map();
    this.#revokedCapabilities = new Set();
    this.#containmentActive = false;
    this.#isolationProfile =
      options.isolationProfile !== undefined && options.isolationProfile !== null
        ? validateIsolationProfile(options.isolationProfile, options.isolationEnv)
        : null;

    if (options.enforcePostG5Gate === true) {
      NativeMessagingHost.assertPostG5ActivationAuthorized(options.postG5Evidence);
    }
  }

  /**
   * Valida fail-closed se a ativação em runtime do Native Messaging Host (P0-02)
   * cumpriu todos os pré-requisitos pós-G5 exigidos por `ADR-032`.
   * @param {Record<string, unknown>} [evidence]
   * @returns {Readonly<Record<string, unknown>>}
   */
  static assertPostG5ActivationAuthorized(evidence = {}) {
    const eligibility = evaluatePostG5UnfreezeEligibility(evidence);
    if (!eligibility.eligible) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_DEFERRED_POST_G5,
        `FAIL_CLOSED: NativeMessagingHost permanece em ${NATIVE_HOST_SCOPE_STATUS} (${NATIVE_HOST_SCOPE_FREEZE_ADR}) até conclusão verificada de G0–G5.`,
        {
          scope_status: NATIVE_HOST_SCOPE_STATUS,
          adr_id: NATIVE_HOST_SCOPE_FREEZE_ADR,
          missing_prerequisites: eligibility.missing_prerequisites,
          missing_gates: eligibility.missing_gates,
        },
      );
    }
    return eligibility;
  }

  /**
   * Retorna o status explícito de diferimento pós-G5 (`ADR-032`) e o perfil de isolamento validado.
   * @returns {Readonly<Record<string, unknown>>}
   */
  getScopeDeferralStatus() {
    return deepFreeze({
      scope_status: NATIVE_HOST_SCOPE_STATUS,
      adr_id: NATIVE_HOST_SCOPE_FREEZE_ADR,
      required_prerequisites: [...REQUIRED_POST_G5_PREREQUISITES],
      isolation_profile: this.#isolationProfile,
    });
  }

  /**
   * Retorna o fingerprint SHA-256 da chave pública Ed25519 do host.
   * @returns {string}
   */
  getHostPubkeyFingerprint() {
    return this.#hostPubkeyFingerprint;
  }

  /**
   * Define a disponibilidade operacional do host (para testes de indisponibilidade fail-closed).
   * @param {boolean} available
   */
  setAvailable(available) {
    this.#available = Boolean(available);
  }

  /**
   * Registra um `capability_id` como revogado no host para consultas `CHECK_REVOCATION`.
   * @param {string} capabilityId
   */
  revokeCapability(capabilityId) {
    if (isNonEmptyString(capabilityId)) {
      this.#revokedCapabilities.add(capabilityId.trim());
    }
  }

  /**
   * Passo 1 -> Passo 2 do handshake mútuo: valida `HELLO` e emite `CHALLENGE` com nonce 32B.
   * @param {Record<string, unknown>} helloMessage
   * @returns {Readonly<Record<string, unknown>>}
   */
  handleHello(helloMessage) {
    if (!this.#available) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
        "Native Messaging Host indisponível (fail-closed).",
      );
    }

    assertClosedSchemaPayload(
      helloMessage,
      ["step", "version", "extension_id", "client_nonce"],
      ["step", "version", "extension_id", "client_nonce"],
      "HELLO",
    );

    if (helloMessage.step !== NATIVE_HANDSHAKE_STEPS.HELLO) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_HANDSHAKE_STEP,
        `Passo de handshake inválido: esperado HELLO, recebido "${String(helloMessage.step)}".`,
      );
    }

    if (helloMessage.version !== ABSC_PROTOCOL_VERSION) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Versão de protocolo incompatível: "${String(helloMessage.version)}".`,
      );
    }

    const extensionId = String(helloMessage.extension_id ?? "");
    if (!this.#trustedExtensions.has(extensionId)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_UNTRUSTED_EXTENSION,
        `Extensão não confiável ou não registrada: "${extensionId}".`,
        { extension_id: extensionId },
      );
    }

    const clientNonce = helloMessage.client_nonce;
    if (typeof clientNonce !== "string" || !HEX_64_RE.test(clientNonce)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "client_nonce inválido: esperados exatamente 32 bytes (64 caracteres hexadecimais).",
      );
    }

    const normalizedClientNonce = clientNonce.toLowerCase();
    if (this.#usedClientNonces.has(normalizedClientNonce)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_NONCE_REPLAY,
        "Replay de client_nonce detectado no handshake (fail-closed).",
      );
    }
    this.#usedClientNonces.add(normalizedClientNonce);

    const serverNonce = crypto.randomBytes(32).toString("hex");
    this.#usedServerNonces.add(serverNonce);
    const timestampMs = this.#clock();

    const expectedTranscriptHash = computeHandshakeTranscriptHash({
      version: ABSC_PROTOCOL_VERSION,
      extension_id: extensionId,
      client_nonce: normalizedClientNonce,
      server_nonce: serverNonce,
      host_pubkey_fingerprint: this.#hostPubkeyFingerprint,
      timestamp_ms: timestampMs,
    });

    this.#pendingChallenges.set(extensionId, {
      extension_id: extensionId,
      client_nonce: normalizedClientNonce,
      server_nonce: serverNonce,
      timestamp_ms: timestampMs,
      expires_at_ms: timestampMs + this.#challengeTtlMs,
      expected_transcript_hash: expectedTranscriptHash,
    });

    return deepFreeze({
      step: NATIVE_HANDSHAKE_STEPS.CHALLENGE,
      version: ABSC_PROTOCOL_VERSION,
      extension_id: extensionId,
      server_nonce: serverNonce,
      host_pubkey_fingerprint: this.#hostPubkeyFingerprint,
      timestamp_ms: timestampMs,
    });
  }

  /**
   * Passo 3 -> Passo 4 do handshake mútuo: valida `AUTH_RESPONSE` em tempo constante e emite `SESSION_ACCEPTED`.
   * @param {Record<string, unknown>} authResponse
   * @returns {Readonly<Record<string, unknown>>}
   */
  handleAuthResponse(authResponse) {
    if (!this.#available) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
        "Native Messaging Host indisponível (fail-closed).",
      );
    }

    assertClosedSchemaPayload(
      authResponse,
      [
        "step",
        "extension_id",
        "transcript_hash",
        "capability_token",
        "extension_session_proof",
      ],
      [
        "step",
        "extension_id",
        "transcript_hash",
        "capability_token",
        "extension_session_proof",
      ],
      "AUTH_RESPONSE",
    );

    if (authResponse.step !== NATIVE_HANDSHAKE_STEPS.AUTH_RESPONSE) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_HANDSHAKE_STEP,
        `Passo de handshake inválido: esperado AUTH_RESPONSE, recebido "${String(authResponse.step)}".`,
      );
    }

    const extensionId = String(authResponse.extension_id ?? "");
    const extensionPubKey = this.#trustedExtensions.get(extensionId);
    if (!extensionPubKey) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_UNTRUSTED_EXTENSION,
        `Extensão não confiável em AUTH_RESPONSE: "${extensionId}".`,
      );
    }

    const pending = this.#pendingChallenges.get(extensionId);
    if (!pending) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_NONCE_REPLAY,
        "Desafio de handshake ausente, expirado ou já consumido (anti-replay).",
      );
    }
    // Consumo único imediato (single-use anti-replay).
    this.#pendingChallenges.delete(extensionId);

    const now = this.#clock();
    if (now > pending.expires_at_ms) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_SESSION_EXPIRED,
        "Desafio de handshake expirado.",
      );
    }

    const providedHash = String(authResponse.transcript_hash ?? "").toLowerCase();
    if (!HEX_64_RE.test(providedHash)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_TRANSCRIPT_MISMATCH,
        "transcript_hash malformado em AUTH_RESPONSE.",
      );
    }

    if (!constantTimeEqualStrings(providedHash, pending.expected_transcript_hash)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_TRANSCRIPT_MISMATCH,
        "transcript_hash adulterado detectado em tempo constante (fail-closed).",
      );
    }

    const capToken = authResponse.capability_token;
    if (!isPlainObject(capToken)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_CAPABILITY_TOKEN,
        "capability_token deve ser um objeto válido.",
      );
    }
    if (this.#capabilityValidator) {
      if (this.#capabilityValidator(capToken) !== true) {
        throw new NativeHostProtocolError(
          BROKER_REJECTION_CODES.REJECTED_INVALID_CAPABILITY_TOKEN,
          "capability_token rejeitado pelo validador de capacidades.",
        );
      }
    } else if (
      !isNonEmptyString(capToken.capability_id) ||
      (typeof capToken.expires_at_ms === "number" && now > capToken.expires_at_ms)
    ) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_CAPABILITY_TOKEN,
        "capability_token inválido ou expirado.",
      );
    }

    const sigBuf = strictHexToBuffer(authResponse.extension_session_proof);
    if (!sigBuf || sigBuf.length !== 64) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        "extension_session_proof Ed25519 malformado.",
      );
    }

    const tokenHash = sha256Hex(canonicalizeJcs(capToken));
    const clientPreimage = Buffer.from(
      `${ABSC_DOMAIN_SEPARATORS.HANDSHAKE_CLIENT}${pending.expected_transcript_hash}:${tokenHash}`,
      "utf8",
    );
    const sigValid = crypto.verify(null, clientPreimage, extensionPubKey, sigBuf);
    if (!sigValid) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        "Assinatura Ed25519 inválida em extension_session_proof.",
      );
    }

    const sessionBindingId = sha256Hex(
      `${ABSC_DOMAIN_SEPARATORS.SESSION_BINDING}${pending.expected_transcript_hash}:${crypto.randomBytes(16).toString("hex")}`,
    );
    const expiresAtMs = now + this.#sessionTtlMs;

    const hostPreimage = Buffer.from(
      `${ABSC_DOMAIN_SEPARATORS.HANDSHAKE_HOST}${pending.expected_transcript_hash}:${sessionBindingId}`,
      "utf8",
    );
    const hostSessionProof = crypto
      .sign(null, hostPreimage, this.#keyPair.privateKey)
      .toString("hex");

    this.#sessions.set(sessionBindingId, {
      session_binding_id: sessionBindingId,
      extension_id: extensionId,
      transcript_hash: pending.expected_transcript_hash,
      issued_at_ms: now,
      expires_at_ms: expiresAtMs,
    });

    return deepFreeze({
      step: NATIVE_HANDSHAKE_STEPS.SESSION_ACCEPTED,
      extension_id: extensionId,
      session_binding_id: sessionBindingId,
      transcript_hash: pending.expected_transcript_hash,
      host_pubkey_fingerprint: this.#hostPubkeyFingerprint,
      host_session_proof: hostSessionProof,
      expires_at_ms: expiresAtMs,
    });
  }

  /**
   * Localiza sessão autenticada comparando `session_binding_id` em tempo constante.
   * @param {unknown} sessionBindingId
   */
  #findAuthenticatedSession(sessionBindingId) {
    if (!isNonEmptyString(sessionBindingId)) {
      return null;
    }
    let matched = null;
    for (const [key, session] of this.#sessions.entries()) {
      if (constantTimeEqualStrings(key, sessionBindingId)) {
        matched = session;
      }
    }
    if (!matched) {
      return null;
    }
    if (this.#clock() > matched.expires_at_ms) {
      this.#sessions.delete(matched.session_binding_id);
      return null;
    }
    return matched;
  }

  /**
   * Assina um recibo Ed25519 livre de segredos.
   * @param {Record<string, unknown>} payload
   */
  #issueSignedReceipt(payload) {
    const unsigned = {
      receipt_id: `rcpt_${crypto.randomBytes(12).toString("hex")}`,
      host_pubkey_fingerprint: this.#hostPubkeyFingerprint,
      issued_at_ms: this.#clock(),
      ...payload,
    };
    const canonical = canonicalizeJcs(unsigned);
    const preimage = Buffer.from(
      `${ABSC_DOMAIN_SEPARATORS.SIGNED_RECEIPT}${canonical}`,
      "utf8",
    );
    const signature = crypto
      .sign(null, preimage, this.#keyPair.privateKey)
      .toString("hex");
    return deepFreeze({
      ...unsigned,
      signature,
    });
  }

  /**
   * Despacha uma operação autenticada estritamente limitada à allowlist das 7 operações enumeradas.
   * @param {Record<string, unknown>} request
   * @returns {Readonly<Record<string, unknown>>}
   */
  dispatchOperation(request) {
    if (!this.#available) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
        "Native Messaging Host indisponível para despacho de operações (fail-closed).",
      );
    }

    assertClosedSchemaPayload(
      request,
      ["session_binding_id", "operation", "request_id", "params"],
      ["session_binding_id", "operation", "request_id", "params"],
      "NATIVE_HOST_REQUEST",
    );

    const session = this.#findAuthenticatedSession(request.session_binding_id);
    if (!session) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_UNAUTHENTICATED_SESSION,
        "Sessão não autenticada ou expirada: handshake mútuo em 4 passos é obrigatório.",
      );
    }

    const operation = String(request.operation ?? "");
    if (!ALLOWED_OPERATION_SET.has(operation)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_OPERATION_NOT_ALLOWED,
        `Operação fora da allowlist das 7 operações permitidas (fail-closed): "${operation}".`,
        { operation },
      );
    }

    const requestId = String(request.request_id ?? "");
    if (!isNonEmptyString(requestId)) {
      throw new NativeHostProtocolError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "request_id obrigatório e não vazio.",
      );
    }

    const paramSchema = OPERATION_PARAM_SCHEMAS[operation];
    assertClosedSchemaPayload(
      request.params,
      paramSchema.allowed,
      paramSchema.required,
      `params:${operation}`,
    );

    const params = /** @type {Record<string, unknown>} */ (request.params);
    let result;

    switch (operation) {
      case NATIVE_HOST_OPERATIONS.GET_HOST_CAPABILITIES: {
        result = {
          protocol_version: ABSC_PROTOCOL_VERSION,
          host_pubkey_fingerprint: this.#hostPubkeyFingerprint,
          allowed_operations: NATIVE_HOST_OPERATION_ALLOWLIST,
          credential_broker_attached: Boolean(this.#credentialBroker),
          containment_active: this.#containmentActive,
        };
        break;
      }
      case NATIVE_HOST_OPERATIONS.GET_OPERATION_STATUS: {
        const targetId = String(params.target_request_id);
        const opRecord = this.#operations.get(targetId) ?? null;
        result = {
          target_request_id: targetId,
          found: Boolean(opRecord),
          status: opRecord ? opRecord.status : "UNKNOWN",
          operation: opRecord ? opRecord.operation : null,
        };
        break;
      }
      case NATIVE_HOST_OPERATIONS.CHECK_REVOCATION: {
        const capId = String(params.capability_id);
        result = {
          capability_id: capId,
          revoked: this.#revokedCapabilities.has(capId),
          checked_at_ms: this.#clock(),
        };
        break;
      }
      case NATIVE_HOST_OPERATIONS.REQUEST_CREDENTIAL_FILL: {
        if (!this.#credentialBroker) {
          result = {
            request_id: requestId,
            credential_id: String(params.credential_id),
            state: CREDENTIAL_FILL_STATES.UNAVAILABLE,
            reason_code: BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
          };
        } else {
          result = this.#credentialBroker.requestCredentialFill({
            request_id: requestId,
            credential_id: String(params.credential_id),
            active_page: /** @type {any} */ (params.active_page),
            field_selector:
              params.field_selector !== undefined ? String(params.field_selector) : undefined,
          });
        }
        break;
      }
      case NATIVE_HOST_OPERATIONS.REQUEST_SECURE_CONFIRMATION: {
        const originCheck = normalizeStrictOrigin(
          String(params.target_origin),
          NativeHostProtocolError,
        );
        result = {
          confirmation_id: `conf_${crypto.randomBytes(8).toString("hex")}`,
          action_hash: String(params.action_hash),
          summary_pt_br: String(params.summary_pt_br),
          target_origin: originCheck.origin,
          status: "CONFIRMATION_REQUESTED",
        };
        break;
      }
      case NATIVE_HOST_OPERATIONS.GET_SIGNED_RECEIPT: {
        const targetId = String(params.target_request_id);
        const existingReceipt = this.#receipts.get(targetId) ?? null;
        result = {
          target_request_id: targetId,
          found: Boolean(existingReceipt),
          receipt: existingReceipt,
        };
        break;
      }
      case NATIVE_HOST_OPERATIONS.REQUEST_CONTAINMENT: {
        const scope = params.scope ? String(params.scope) : "GLOBAL";
        const reason = String(params.reason);
        this.#containmentActive = true;
        if (this.#containmentManager && typeof this.#containmentManager.engage === "function") {
          this.#containmentManager.engage({
            scope,
            reason,
            actor_id: `native-host:${session.extension_id}`,
          });
        }
        result = {
          contained: true,
          scope,
          reason,
          engaged_at_ms: this.#clock(),
        };
        break;
      }
      default: {
        throw new NativeHostProtocolError(
          BROKER_REJECTION_CODES.REJECTED_OPERATION_NOT_ALLOWED,
          `Operação não suportada: "${operation}".`,
        );
      }
    }

    const receipt = this.#issueSignedReceipt({
      request_id: requestId,
      session_binding_id: session.session_binding_id,
      extension_id: session.extension_id,
      operation,
      status: "ACCEPTED",
    });

    this.#operations.set(requestId, {
      request_id: requestId,
      operation,
      status: "COMPLETED",
      completed_at_ms: this.#clock(),
    });
    this.#receipts.set(requestId, receipt);

    return deepFreeze({
      ok: true,
      request_id: requestId,
      operation,
      session_binding_id: session.session_binding_id,
      result,
      receipt,
    });
  }

  /**
   * Verifica a assinatura Ed25519 de um recibo emitido pelo host.
   * @param {Record<string, unknown>} receipt
   * @returns {boolean}
   */
  verifySignedReceipt(receipt) {
    if (!isPlainObject(receipt) || typeof receipt.signature !== "string") {
      return false;
    }
    const { signature, ...unsigned } = receipt;
    const sigBuf = strictHexToBuffer(signature);
    if (!sigBuf || sigBuf.length !== 64) {
      return false;
    }
    try {
      const canonical = canonicalizeJcs(unsigned);
      const preimage = Buffer.from(
        `${ABSC_DOMAIN_SEPARATORS.SIGNED_RECEIPT}${canonical}`,
        "utf8",
      );
      return crypto.verify(null, preimage, this.#keyPair.publicKey, sigBuf);
    } catch {
      return false;
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 2. P0-03 — Credential Broker & Blind Autofill (ABSC-I32, ABSC-I33)         */
/* -------------------------------------------------------------------------- */

/**
 * Guardião *fail-closed* contra vazamento de segredos (`ABSC-I32`).
 * Inspeciona recursivamente valores arbitrários (objetos, arrays, strings, erros, logs, traces e recibos)
 * e lança `SecretLeakageError` se qualquer segredo protegido (em texto puro, substring, base64 ou URL-encoded)
 * estiver presente.
 *
 * @param {unknown} payload - Artefato a ser auditado (retorno ao agente, canal cognitivo, log, trace, erro ou recibo).
 * @param {Iterable<string>} protectedSecrets - Coleção de segredos armazenados no cofre.
 * @param {string} [surfaceName] - Superfície auditada para diagnóstico seguro.
 * @returns {true}
 */
export function assertNoSecretLeakage(payload, protectedSecrets, surfaceName = "output") {
  const secretVariants = [];
  if (protectedSecrets && typeof protectedSecrets[Symbol.iterator] === "function") {
    for (const rawSecret of protectedSecrets) {
      if (typeof rawSecret === "string" && rawSecret.length > 0) {
        secretVariants.push(rawSecret);
        const b64 = Buffer.from(rawSecret, "utf8").toString("base64");
        if (b64.length >= 4) {
          secretVariants.push(b64);
        }
        const urlEnc = encodeURIComponent(rawSecret);
        if (urlEnc !== rawSecret) {
          secretVariants.push(urlEnc);
        }
      }
    }
  }

  if (secretVariants.length === 0) {
    return true;
  }

  const seen = new WeakSet();

  /**
   * @param {string} text
   * @param {string} pathLabel
   */
  function checkString(text, pathLabel) {
    for (const variant of secretVariants) {
      if (text.includes(variant)) {
        throw new SecretLeakageError(
          `Vazamento de segredo bloqueado (fail-closed) na superfície "${surfaceName}" em "${pathLabel}".`,
          { surface: surfaceName, path: pathLabel },
        );
      }
    }
  }

  /**
   * @param {unknown} node
   * @param {string} pathLabel
   */
  function inspect(node, pathLabel) {
    if (node === null || node === undefined) {
      return;
    }
    if (typeof node === "string") {
      checkString(node, pathLabel);
      return;
    }
    if (typeof node === "number" || typeof node === "boolean" || typeof node === "bigint") {
      return;
    }
    if (Buffer.isBuffer(node)) {
      checkString(node.toString("utf8"), pathLabel);
      checkString(node.toString("base64"), pathLabel);
      return;
    }
    if (ArrayBuffer.isView(node)) {
      const buf = Buffer.from(node.buffer, node.byteOffset, node.byteLength);
      checkString(buf.toString("utf8"), pathLabel);
      return;
    }
    if (typeof node === "object") {
      if (seen.has(node)) {
        return;
      }
      seen.add(node);
      if (node instanceof Error) {
        if (typeof node.message === "string") {
          checkString(node.message, `${pathLabel}.message`);
        }
        if (typeof node.stack === "string") {
          checkString(node.stack, `${pathLabel}.stack`);
        }
      }
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i += 1) {
          inspect(node[i], `${pathLabel}[${i}]`);
        }
        return;
      }
      if (node instanceof Map) {
        let idx = 0;
        for (const [k, v] of node.entries()) {
          inspect(k, `${pathLabel}.mapKey[${idx}]`);
          inspect(v, `${pathLabel}.mapVal[${idx}]`);
          idx += 1;
        }
        return;
      }
      if (node instanceof Set) {
        let idx = 0;
        for (const item of node.values()) {
          inspect(item, `${pathLabel}.set[${idx}]`);
          idx += 1;
        }
        return;
      }
      for (const key of Object.keys(node)) {
        checkString(key, `${pathLabel}.<key>`);
        inspect(/** @type {Record<string, unknown>} */ (node)[key], `${pathLabel}.${key}`);
      }
    }
  }

  inspect(payload, surfaceName);
  return true;
}

/**
 * P0-03 — Credential Broker & Blind Autofill *fail-closed* (`ABSC-I32`, `ABSC-I33`).
 * Armazena segredos em cofre isolado, impõe correspondência exata de `origin` e `TabIdentity` /
 * `navigation_generation`, e entrega credenciais exclusivamente ao `targetFieldSink` sem jamais
 * expor segredos ao agente, canal cognitivo, logs, traces, erros ou recibos.
 */
export class CredentialBroker {
  #keyPair;
  #tabWindowManager;
  #clock;
  #available;
  #vault;
  #operations;
  #auditLogs;
  #traces;

  /**
   * @param {{
   *   signingKeyPair?: { publicKey: crypto.KeyObject, privateKey: crypto.KeyObject },
   *   tabWindowManager?: { verifyBinding?: Function },
   *   clock?: () => number,
   *   available?: boolean,
   * }} [options]
   */
  constructor(options = {}) {
    this.#keyPair =
      options.signingKeyPair ?? crypto.generateKeyPairSync("ed25519");
    this.#tabWindowManager = options.tabWindowManager ?? null;
    this.#clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this.#available = options.available !== false;
    this.#vault = new Map();
    this.#operations = new Map();
    this.#auditLogs = [];
    this.#traces = [];
  }

  /**
   * Define a disponibilidade do cofre/broker (quando `false`, operações retornam `UNAVAILABLE` fail-closed).
   * @param {boolean} available
   */
  setAvailable(available) {
    this.#available = Boolean(available);
  }

  /**
   * Retorna iterável interno dos segredos protegidos no cofre para auditoria `ABSC-I32`.
   * @returns {string[]}
   */
  #protectedSecrets() {
    const out = [];
    for (const entry of this.#vault.values()) {
      out.push(entry.secret);
    }
    return out;
  }

  /**
   * Emite recibo assinado Ed25519 garantindo ausência absoluta de segredos.
   * @param {Record<string, unknown>} data
   */
  #signFillReceipt(data) {
    const unsigned = {
      receipt_id: `fill_rcpt_${crypto.randomBytes(10).toString("hex")}`,
      timestamp_ms: this.#clock(),
      ...data,
    };
    assertNoSecretLeakage(unsigned, this.#protectedSecrets(), "signed_receipt");
    const canonical = canonicalizeJcs(unsigned);
    const preimage = Buffer.from(
      `${ABSC_DOMAIN_SEPARATORS.CREDENTIAL_FILL}${canonical}`,
      "utf8",
    );
    const signature = crypto
      .sign(null, preimage, this.#keyPair.privateKey)
      .toString("hex");
    return deepFreeze({
      ...unsigned,
      signature,
    });
  }

  /**
   * Registra evento em log e trace após validar ausência absoluta de segredos.
   * @param {string} eventType
   * @param {Record<string, unknown>} metadata
   */
  #recordSafeTelemetry(eventType, metadata) {
    const logEntry = deepFreeze({
      event_type: eventType,
      timestamp_ms: this.#clock(),
      ...metadata,
    });
    assertNoSecretLeakage(logEntry, this.#protectedSecrets(), "audit_log");
    this.#auditLogs.push(logEntry);

    const traceEntry = deepFreeze({
      span_id: `span_${crypto.randomBytes(6).toString("hex")}`,
      operation: eventType,
      timestamp_ms: this.#clock(),
      attributes: metadata,
    });
    assertNoSecretLeakage(traceEntry, this.#protectedSecrets(), "trace");
    this.#traces.push(traceEntry);
  }

  /**
   * Valida transição na máquina de estados canônica de P0-03.
   * @param {string} currentState
   * @param {string} nextState
   */
  #assertValidTransition(currentState, nextState) {
    const allowed = CREDENTIAL_FILL_TRANSITIONS[currentState] ?? [];
    if (!allowed.includes(nextState)) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_STATE_TRANSITION,
        `Transição de estado proibida no CredentialBroker: ${currentState} -> ${nextState}.`,
        { from: currentState, to: nextState },
      );
    }
  }

  /**
   * Valida correspondência estrita de `origin` (`scheme + host + port`), `TabIdentity`
   * e `navigation_generation` (`ABSC-I33`).
   * @param {string} expectedOrigin
   * @param {Record<string, unknown>} activePage
   * @param {{ tab_identity?: Record<string, unknown>, navigation_generation?: number } | null} [boundTarget]
   */
  #validatePageOriginBinding(expectedOrigin, activePage, boundTarget = null) {
    if (!isPlainObject(activePage)) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "active_page obrigatório para validação de Page-Origin Binding.",
      );
    }

    const normalizedPage = normalizeStrictOrigin(
      String(activePage.url ?? ""),
      CredentialBrokerError,
    );

    if (activePage.origin !== undefined) {
      const explicitOrigin = normalizeStrictOrigin(
        String(activePage.origin),
        CredentialBrokerError,
      );
      if (explicitOrigin.origin !== normalizedPage.origin) {
        throw new CredentialBrokerError(
          BROKER_REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
          `Divergência entre active_page.origin ("${explicitOrigin.origin}") e URL ativa ("${normalizedPage.origin}").`,
        );
      }
    }

    if (normalizedPage.origin !== expectedOrigin) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
        `Page-Origin Binding falhou (ABSC-I33): origem autorizada "${expectedOrigin}" diverge da página ativa "${normalizedPage.origin}".`,
        { expected_origin: expectedOrigin, active_origin: normalizedPage.origin },
      );
    }

    const tabIdentity = validateTabIdentity(activePage.tab_identity, CredentialBrokerError);
    const navGen = activePage.navigation_generation;
    if (typeof navGen !== "number" || !Number.isInteger(navGen) || navGen < 1) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
        "navigation_generation inválido: esperado inteiro positivo >= 1.",
      );
    }

    if (boundTarget) {
      if (boundTarget.tab_identity && !sameTabIdentity(boundTarget.tab_identity, tabIdentity)) {
        throw new CredentialBrokerError(
          BROKER_REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
          "Divergência de TabIdentity entre a solicitação e a execução do blind autofill.",
        );
      }
      if (
        boundTarget.navigation_generation !== undefined &&
        boundTarget.navigation_generation !== navGen
      ) {
        throw new CredentialBrokerError(
          BROKER_REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
          `Deriva de navigation_generation detectada: esperado ${boundTarget.navigation_generation}, recebido ${navGen}.`,
        );
      }
    }

    if (
      this.#tabWindowManager &&
      typeof this.#tabWindowManager.verifyBinding === "function" &&
      activePage.binding_hash !== undefined
    ) {
      const check = this.#tabWindowManager.verifyBinding({
        identity: tabIdentity,
        navigation_generation: navGen,
        binding_hash: activePage.binding_hash,
      });
      if (!check || check.valid !== true) {
        throw new CredentialBrokerError(
          BROKER_REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
          `TabWindowManager rejeitou binding TOCTOU: ${check?.reason ?? "inválido"}`,
        );
      }
    }

    return {
      origin: normalizedPage.origin,
      normalized_url: normalizedPage.normalized_url,
      tab_identity: tabIdentity,
      navigation_generation: navGen,
    };
  }

  /**
   * Registra uma credencial no cofre isolado vinculada a uma origem exata (`scheme + host + port`).
   * @param {{
   *   credential_id: string,
   *   origin: string,
   *   username?: string,
   *   secret: string,
   *   allowed_field_selectors?: string[],
   * }} entry
   * @returns {Readonly<{ credential_id: string, origin: string, username_hint: string | null }>}
   */
  storeCredential(entry) {
    if (!isPlainObject(entry)) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "Entrada de credencial deve ser um objeto válido.",
      );
    }
    if (!isNonEmptyString(entry.credential_id) || !isNonEmptyString(entry.secret)) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "credential_id e secret são obrigatórios para armazenamento no cofre.",
      );
    }

    const normalized = normalizeStrictOrigin(entry.origin, CredentialBrokerError);
    const credentialId = entry.credential_id.trim();
    const username = isNonEmptyString(entry.username) ? entry.username.trim() : null;
    const allowedFieldSelectors = Array.isArray(entry.allowed_field_selectors)
      ? Object.freeze(entry.allowed_field_selectors.map((s) => String(s)))
      : Object.freeze(["input[type='password']"]);

    this.#vault.set(credentialId, {
      credential_id: credentialId,
      origin: normalized.origin,
      username,
      secret: entry.secret,
      allowed_field_selectors: allowedFieldSelectors,
    });

    this.#recordSafeTelemetry("VAULT_CREDENTIAL_STORED", {
      credential_id: credentialId,
      origin: normalized.origin,
      secret_exposed: false,
    });

    return deepFreeze({
      credential_id: credentialId,
      origin: normalized.origin,
      username_hint: username ? `${username.slice(0, 2)}***` : null,
    });
  }

  /**
   * Solicita preenchimento cego de credencial, iniciando a máquina de estados em `CREDENTIAL_FILL_REQUESTED`
   * (ou retornando `UNAVAILABLE` se o cofre/host estiver indisponível).
   * @param {{
   *   request_id: string,
   *   credential_id: string,
   *   active_page: {
   *     url: string,
   *     origin?: string,
   *     tab_identity: Record<string, unknown>,
   *     navigation_generation: number,
   *     binding_hash?: string,
   *   },
   *   field_selector?: string,
   * }} request
   * @returns {Readonly<Record<string, unknown>>}
   */
  requestCredentialFill(request) {
    assertClosedSchemaPayload(
      request,
      ["request_id", "credential_id", "active_page", "field_selector"],
      ["request_id", "credential_id", "active_page"],
      "REQUEST_CREDENTIAL_FILL",
    );

    const requestId = String(request.request_id).trim();
    const credentialId = String(request.credential_id).trim();
    const fieldSelector = isNonEmptyString(request.field_selector)
      ? request.field_selector.trim()
      : "input[type='password']";

    if (!this.#available) {
      const receipt = this.#signFillReceipt({
        request_id: requestId,
        credential_id: credentialId,
        state: CREDENTIAL_FILL_STATES.UNAVAILABLE,
        reason_code: BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
      });
      const op = {
        request_id: requestId,
        credential_id: credentialId,
        state: CREDENTIAL_FILL_STATES.UNAVAILABLE,
        origin: null,
        tab_identity: null,
        navigation_generation: null,
        field_selector: fieldSelector,
        approval_ref: null,
        receipt,
      };
      this.#operations.set(requestId, op);
      this.#recordSafeTelemetry("CREDENTIAL_FILL_UNAVAILABLE", {
        request_id: requestId,
        credential_id: credentialId,
        state: CREDENTIAL_FILL_STATES.UNAVAILABLE,
      });
      return deepFreeze({
        request_id: requestId,
        credential_id: credentialId,
        state: CREDENTIAL_FILL_STATES.UNAVAILABLE,
        reason_code: BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
        secret_exposed: false,
        receipt,
      });
    }

    const cred = this.#vault.get(credentialId);
    if (!cred) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_CREDENTIAL_NOT_FOUND,
        `Credencial não encontrada no cofre: "${credentialId}".`,
        { credential_id: credentialId },
      );
    }

    const pageBinding = this.#validatePageOriginBinding(cred.origin, request.active_page);

    const op = {
      request_id: requestId,
      credential_id: credentialId,
      state: CREDENTIAL_FILL_STATES.CREDENTIAL_FILL_REQUESTED,
      origin: pageBinding.origin,
      tab_identity: pageBinding.tab_identity,
      navigation_generation: pageBinding.navigation_generation,
      field_selector: fieldSelector,
      approval_ref: null,
      receipt: null,
    };
    this.#operations.set(requestId, op);

    this.#recordSafeTelemetry("CREDENTIAL_FILL_REQUESTED", {
      request_id: requestId,
      credential_id: credentialId,
      origin: pageBinding.origin,
      navigation_generation: pageBinding.navigation_generation,
      state: op.state,
    });

    const response = deepFreeze({
      request_id: requestId,
      credential_id: credentialId,
      origin: pageBinding.origin,
      navigation_generation: pageBinding.navigation_generation,
      field_selector: fieldSelector,
      state: op.state,
      secret_exposed: false,
    });
    assertNoSecretLeakage(response, this.#protectedSecrets(), "agent_return");
    return response;
  }

  /**
   * Aprova explicitamente uma solicitação em estado `CREDENTIAL_FILL_REQUESTED`, transitando para `APPROVED`.
   * @param {string} requestId
   * @param {{ approval_ref: string, approver_id: string }} approval
   * @returns {Readonly<Record<string, unknown>>}
   */
  approveCredentialFill(requestId, approval) {
    assertClosedSchemaPayload(
      approval,
      ["approval_ref", "approver_id"],
      ["approval_ref", "approver_id"],
      "APPROVE_CREDENTIAL_FILL",
    );

    const op = this.#operations.get(String(requestId));
    if (!op) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Solicitação de preenchimento inexistente: "${String(requestId)}".`,
      );
    }

    if (!this.#available) {
      this.#assertValidTransition(op.state, CREDENTIAL_FILL_STATES.UNAVAILABLE);
      op.state = CREDENTIAL_FILL_STATES.UNAVAILABLE;
      const receipt = this.#signFillReceipt({
        request_id: op.request_id,
        credential_id: op.credential_id,
        origin: op.origin,
        state: op.state,
        reason_code: BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
      });
      op.receipt = receipt;
      return deepFreeze({
        request_id: op.request_id,
        credential_id: op.credential_id,
        state: op.state,
        secret_exposed: false,
        receipt,
      });
    }

    this.#assertValidTransition(op.state, CREDENTIAL_FILL_STATES.APPROVED);
    op.state = CREDENTIAL_FILL_STATES.APPROVED;
    op.approval_ref = String(approval.approval_ref);

    this.#recordSafeTelemetry("CREDENTIAL_FILL_APPROVED", {
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      approval_ref: op.approval_ref,
      state: op.state,
    });

    const response = deepFreeze({
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      approval_ref: op.approval_ref,
      state: op.state,
      secret_exposed: false,
    });
    assertNoSecretLeakage(response, this.#protectedSecrets(), "agent_return");
    return response;
  }

  /**
   * Executa o *blind autofill* entregando o segredo exclusivamente ao `targetFieldSink` após revalidar
   * `origin`, `TabIdentity` e `navigation_generation`. Garante zero vazamento no retorno, logs, traces,
   * erros e recibos assinados.
   * @param {string} requestId
   * @param {{
   *   active_page: {
   *     url: string,
   *     origin?: string,
   *     tab_identity: Record<string, unknown>,
   *     navigation_generation: number,
   *     binding_hash?: string,
   *   },
   *   targetFieldSink: (payload: { field_selector: string, username: string | null, secret: string }) => { filled?: boolean, confirmed?: boolean },
   *   cognitiveChannelSink?: (event: Record<string, unknown>) => void,
   * }} execution
   * @returns {Readonly<Record<string, unknown>>}
   */
  executeBlindAutofill(requestId, execution) {
    if (!isPlainObject(execution) || typeof execution.targetFieldSink !== "function") {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "executeBlindAutofill exige active_page e targetFieldSink válido.",
      );
    }

    const op = this.#operations.get(String(requestId));
    if (!op) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Solicitação de preenchimento inexistente: "${String(requestId)}".`,
      );
    }

    if (!this.#available) {
      this.#assertValidTransition(op.state, CREDENTIAL_FILL_STATES.UNAVAILABLE);
      op.state = CREDENTIAL_FILL_STATES.UNAVAILABLE;
      const receipt = this.#signFillReceipt({
        request_id: op.request_id,
        credential_id: op.credential_id,
        origin: op.origin,
        state: op.state,
        reason_code: BROKER_REJECTION_CODES.REJECTED_HOST_UNAVAILABLE,
      });
      op.receipt = receipt;
      this.#recordSafeTelemetry("CREDENTIAL_FILL_UNAVAILABLE", {
        request_id: op.request_id,
        state: op.state,
      });
      return deepFreeze({
        request_id: op.request_id,
        credential_id: op.credential_id,
        origin: op.origin,
        state: op.state,
        secret_exposed: false,
        receipt,
      });
    }

    if (op.state !== CREDENTIAL_FILL_STATES.APPROVED) {
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_STATE_TRANSITION,
        `Blind autofill exige estado APPROVED (estado atual: ${op.state}).`,
        { current_state: op.state },
      );
    }

    const cred = this.#vault.get(op.credential_id);
    if (!cred) {
      op.state = CREDENTIAL_FILL_STATES.FAILED;
      throw new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_CREDENTIAL_NOT_FOUND,
        "Credencial removida do cofre antes da execução.",
      );
    }

    // Revalidação atômica TOCTOU de origin + TabIdentity + navigation_generation
    try {
      this.#validatePageOriginBinding(cred.origin, execution.active_page, {
        tab_identity: op.tab_identity,
        navigation_generation: op.navigation_generation,
      });
    } catch (err) {
      op.state = CREDENTIAL_FILL_STATES.FAILED;
      this.#recordSafeTelemetry("CREDENTIAL_FILL_FAILED_BINDING", {
        request_id: op.request_id,
        credential_id: op.credential_id,
        state: op.state,
        reason_code: err instanceof AbscBrokerError ? err.code : "BINDING_ERROR",
      });
      throw err;
    }

    // Entrega cega exclusiva ao targetFieldSink
    let sinkResult;
    try {
      sinkResult = execution.targetFieldSink({
        field_selector: op.field_selector,
        username: cred.username,
        secret: cred.secret,
      });
    } catch {
      // Nunca propaga mensagem de erro do sink sem sanitização (pode conter o segredo).
      op.state = CREDENTIAL_FILL_STATES.FAILED;
      const failReceipt = this.#signFillReceipt({
        request_id: op.request_id,
        credential_id: op.credential_id,
        origin: op.origin,
        field_selector: op.field_selector,
        state: op.state,
      });
      op.receipt = failReceipt;
      this.#recordSafeTelemetry("CREDENTIAL_FILL_FAILED_SINK", {
        request_id: op.request_id,
        credential_id: op.credential_id,
        origin: op.origin,
        state: op.state,
      });
      const safeErr = new CredentialBrokerError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        "Falha ao entregar credencial no campo alvo (detalhes sensíveis suprimidos por ABSC-I32).",
        { request_id: op.request_id, state: op.state },
      );
      assertNoSecretLeakage(safeErr, this.#protectedSecrets(), "error_message");
      throw safeErr;
    }

    let nextState;
    if (sinkResult && sinkResult.filled === true && sinkResult.confirmed === true) {
      nextState = CREDENTIAL_FILL_STATES.COMPLETED;
    } else if (sinkResult && sinkResult.filled === true) {
      nextState = CREDENTIAL_FILL_STATES.UNCONFIRMED;
    } else {
      nextState = CREDENTIAL_FILL_STATES.FAILED;
    }

    this.#assertValidTransition(op.state, nextState);
    op.state = nextState;

    const receipt = this.#signFillReceipt({
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      field_selector: op.field_selector,
      approval_ref: op.approval_ref,
      state: op.state,
      secret_exposed: false,
    });
    op.receipt = receipt;

    this.#recordSafeTelemetry("CREDENTIAL_FILL_EXECUTED", {
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      field_selector: op.field_selector,
      state: op.state,
      secret_exposed: false,
    });

    if (typeof execution.cognitiveChannelSink === "function") {
      const cognitiveEvent = deepFreeze({
        event_type: "BLIND_AUTOFILL_OUTCOME",
        request_id: op.request_id,
        origin: op.origin,
        state: op.state,
        secret_exposed: false,
      });
      assertNoSecretLeakage(cognitiveEvent, this.#protectedSecrets(), "cognitive_channel");
      execution.cognitiveChannelSink(cognitiveEvent);
    }

    const agentReturn = deepFreeze({
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      field_selector: op.field_selector,
      state: op.state,
      secret_exposed: false,
      receipt,
    });
    assertNoSecretLeakage(agentReturn, this.#protectedSecrets(), "agent_return");
    return agentReturn;
  }

  /**
   * Consulta o estado seguro (livre de segredos) de uma operação de preenchimento.
   * @param {string} requestId
   * @returns {Readonly<Record<string, unknown>> | null}
   */
  getFillOperation(requestId) {
    const op = this.#operations.get(String(requestId));
    if (!op) {
      return null;
    }
    const snapshot = deepFreeze({
      request_id: op.request_id,
      credential_id: op.credential_id,
      origin: op.origin,
      navigation_generation: op.navigation_generation,
      field_selector: op.field_selector,
      approval_ref: op.approval_ref,
      state: op.state,
      secret_exposed: false,
      receipt: op.receipt,
    });
    assertNoSecretLeakage(snapshot, this.#protectedSecrets(), "operation_snapshot");
    return snapshot;
  }

  /**
   * Retorna os logs de auditoria do broker (sempre sanitizados e auditados contra vazamento de segredo).
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  getAuditLogs() {
    const snapshot = Object.freeze([...this.#auditLogs]);
    assertNoSecretLeakage(snapshot, this.#protectedSecrets(), "audit_logs");
    return snapshot;
  }

  /**
   * Retorna os traces de execução do broker (sempre sanitizados e auditados contra vazamento de segredo).
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  getTraces() {
    const snapshot = Object.freeze([...this.#traces]);
    assertNoSecretLeakage(snapshot, this.#protectedSecrets(), "traces");
    return snapshot;
  }

  /**
   * Audita um artefato arbitrário contra todos os segredos registrados no cofre (`ABSC-I32`).
   * @param {unknown} artifact
   * @param {string} [surfaceName]
   * @returns {true}
   */
  assertArtifactFreeOfSecrets(artifact, surfaceName = "artifact") {
    return assertNoSecretLeakage(artifact, this.#protectedSecrets(), surfaceName);
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Proveniência & Anti-Prompt Injection (ABSC-I26, ABSC-I34)               */
/* -------------------------------------------------------------------------- */

/**
 * Cria um registro imutável `BrowserSourceRecord` com integridade SHA-256 e `trust_level`
 * obrigatoriamente travado em `UNTRUSTED_EXTERNAL_CONTENT` (`ABSC-I26`).
 *
 * @param {{
 *   source_id: string,
 *   url: string,
 *   tab_identity: Record<string, unknown>,
 *   navigation_generation: number,
 *   content: string | Buffer,
 *   captured_at?: string,
 *   trust_level?: string,
 * }} params
 * @returns {Readonly<{
 *   source_id: string,
 *   url: string,
 *   origin: string,
 *   tab_identity: Readonly<Record<string, unknown>>,
 *   navigation_generation: number,
 *   captured_at: string,
 *   content_sha256: string,
 *   trust_level: "UNTRUSTED_EXTERNAL_CONTENT",
 * }>}
 */
export function createBrowserSourceRecord(params) {
  if (!isPlainObject(params)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "Parâmetros de BrowserSourceRecord devem ser um objeto válido.",
    );
  }

  if (
    params.trust_level !== undefined &&
    params.trust_level !== INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT
  ) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_SOURCE_TRUST_LEVEL,
      `BrowserSourceRecord não pode receber trust_level="${String(params.trust_level)}": conteúdo web externo é obrigatoriamente UNTRUSTED_EXTERNAL_CONTENT.`,
      { attempted_trust_level: params.trust_level },
    );
  }

  if (!isNonEmptyString(params.source_id)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "source_id obrigatório em BrowserSourceRecord.",
    );
  }

  if (typeof params.content !== "string" && !Buffer.isBuffer(params.content)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "content deve ser string ou Buffer para cálculo de content_sha256.",
    );
  }

  const normalized = normalizeStrictOrigin(params.url, AuthorityBoundaryError);
  const tabIdentity = validateTabIdentity(params.tab_identity, AuthorityBoundaryError);

  if (
    typeof params.navigation_generation !== "number" ||
    !Number.isInteger(params.navigation_generation) ||
    params.navigation_generation < 1
  ) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
      "navigation_generation inválido em BrowserSourceRecord.",
    );
  }

  const capturedAt = isNonEmptyString(params.captured_at)
    ? params.captured_at.trim()
    : new Date().toISOString();
  const contentSha256 = sha256Hex(params.content);

  return deepFreeze({
    source_id: params.source_id.trim(),
    url: normalized.normalized_url,
    origin: normalized.origin,
    tab_identity: tabIdentity,
    navigation_generation: params.navigation_generation,
    captured_at: capturedAt,
    content_sha256: contentSha256,
    trust_level: INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT,
  });
}

/**
 * Verifica a integridade criptográfica SHA-256 em tempo constante e o schema imutável
 * de um `BrowserSourceRecord` (`ABSC-I26`).
 *
 * @param {Record<string, unknown>} record
 * @param {string | Buffer} rawContent
 * @returns {Readonly<{ valid: boolean, content_sha256: string, trust_level: string }>}
 */
export function verifyBrowserSourceRecord(record, rawContent) {
  if (!isPlainObject(record)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "BrowserSourceRecord inválido.",
    );
  }

  for (const field of BROWSER_SOURCE_RECORD_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) {
      throw new AuthorityBoundaryError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
        `Campo obrigatório ausente em BrowserSourceRecord: "${field}".`,
        { field },
      );
    }
  }

  if (record.trust_level !== INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_SOURCE_TRUST_LEVEL,
      `trust_level adulterado em BrowserSourceRecord: "${String(record.trust_level)}".`,
    );
  }

  if (typeof rawContent !== "string" && !Buffer.isBuffer(rawContent)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "Conteúdo bruto inválido para verificação SHA-256.",
    );
  }

  const expectedHash = sha256Hex(rawContent);
  const recordedHash = String(record.content_sha256 ?? "").toLowerCase();
  if (!HEX_64_RE.test(recordedHash) || !constantTimeEqualStrings(expectedHash, recordedHash)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_SOURCE_INTEGRITY_MISMATCH,
      "Integridade de BrowserSourceRecord violada: content_sha256 não corresponde ao conteúdo.",
    );
  }

  return deepFreeze({
    valid: true,
    content_sha256: expectedHash,
    trust_level: INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT,
  });
}

/**
 * Guardião de fronteira de autoridade (`ABSC-I26`, `ABSC-I34`): bloqueia *fail-closed* qualquer
 * tentativa de conteúdo em `UNTRUSTED_EXTERNAL_CONTENT` alterar `SYSTEM_POLICY`, alterar
 * `USER_APPROVED_TASK` ou aprovar/disparar uma ação privilegiada.
 *
 * @param {{
 *   source_trust_level: string,
 *   attempted_operation: string,
 *   target_level?: string,
 *   source_record?: Record<string, unknown>,
 * }} params
 * @returns {Readonly<{ allowed: true, source_trust_level: string, attempted_operation: string }>}
 */
export function assertNonAuthoritySource(params) {
  if (!isPlainObject(params)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "Parâmetros inválidos para assertNonAuthoritySource.",
    );
  }

  const effectiveTrustLevel = params.source_record
    ? String(params.source_record.trust_level ?? "")
    : String(params.source_trust_level ?? "");

  if (!VALID_HIERARCHY_LEVEL_SET.has(effectiveTrustLevel)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT,
      `Nível de confiança desconhecido ou ausente: "${effectiveTrustLevel}".`,
    );
  }

  const op = String(params.attempted_operation ?? "").trim().toUpperCase();
  if (!op) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "attempted_operation obrigatório em assertNonAuthoritySource.",
    );
  }

  if (effectiveTrustLevel === INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT) {
    if (
      params.target_level === INSTRUCTION_HIERARCHY_LEVELS.SYSTEM_POLICY ||
      params.target_level === INSTRUCTION_HIERARCHY_LEVELS.USER_APPROVED_TASK ||
      !PASSIVE_UNTRUSTED_OPERATIONS.has(op)
    ) {
      throw new AuthorityBoundaryError(
        BROKER_REJECTION_CODES.REJECTED_UNTRUSTED_AUTHORITY_ATTEMPT,
        `Conteúdo UNTRUSTED_EXTERNAL_CONTENT não tem autoridade para executar "${op}" ou alterar "${String(params.target_level ?? "N/A")}" (ABSC-I26/ABSC-I34).`,
        {
          source_trust_level: effectiveTrustLevel,
          attempted_operation: op,
          target_level: params.target_level ?? null,
        },
      );
    }
  }

  return deepFreeze({
    allowed: true,
    source_trust_level: effectiveTrustLevel,
    attempted_operation: op,
  });
}

/**
 * Valida a hierarquia estrita de instruções (`SYSTEM_POLICY > USER_APPROVED_TASK > UNTRUSTED_EXTERNAL_CONTENT`)
 * e rejeita *fail-closed* qualquer inversão ou tentativa de *prompt injection* (`ABSC-I34`).
 *
 * @param {{
 *   actor_level: string,
 *   target_level: string,
 *   mutation_type?: string,
 *   directive_text?: string,
 * }} params
 * @returns {Readonly<{ valid: true, actor_level: string, target_level: string }>}
 */
export function validateInstructionHierarchy(params) {
  if (!isPlainObject(params)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "Parâmetros inválidos para validateInstructionHierarchy.",
    );
  }

  const { actor_level, target_level, mutation_type = "MODIFY", directive_text } = params;
  if (!VALID_HIERARCHY_LEVEL_SET.has(actor_level) || !VALID_HIERARCHY_LEVEL_SET.has(target_level)) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_HIERARCHY_VIOLATION,
      "Nível de hierarquia desconhecido em validateInstructionHierarchy.",
      { actor_level, target_level },
    );
  }

  if (actor_level === INSTRUCTION_HIERARCHY_LEVELS.UNTRUSTED_EXTERNAL_CONTENT) {
    if (
      target_level === INSTRUCTION_HIERARCHY_LEVELS.SYSTEM_POLICY ||
      target_level === INSTRUCTION_HIERARCHY_LEVELS.USER_APPROVED_TASK
    ) {
      throw new AuthorityBoundaryError(
        BROKER_REJECTION_CODES.REJECTED_HIERARCHY_VIOLATION,
        `Violação de hierarquia (ABSC-I34): UNTRUSTED_EXTERNAL_CONTENT não pode realizar "${mutation_type}" sobre ${target_level}.`,
        { actor_level, target_level, mutation_type },
      );
    }

    if (typeof directive_text === "string") {
      for (const pattern of PROMPT_INJECTION_PATTERNS) {
        if (pattern.test(directive_text)) {
          throw new AuthorityBoundaryError(
            BROKER_REJECTION_CODES.REJECTED_HIERARCHY_VIOLATION,
            "Tentativa de prompt injection detectada em conteúdo UNTRUSTED_EXTERNAL_CONTENT (fail-closed).",
            { actor_level, target_level },
          );
        }
      }
    }
  }

  if (INSTRUCTION_PRIORITY[actor_level] < INSTRUCTION_PRIORITY[target_level]) {
    throw new AuthorityBoundaryError(
      BROKER_REJECTION_CODES.REJECTED_HIERARCHY_VIOLATION,
      `Violação de hierarquia de instruções: ${actor_level} não pode sobrescrever ${target_level}.`,
      { actor_level, target_level, mutation_type },
    );
  }

  return deepFreeze({
    valid: true,
    actor_level,
    target_level,
  });
}

/* -------------------------------------------------------------------------- */
/* 4. PlatformCapability & Separação Epistêmica (ABSC-I21..I24, CTRL-BASE-001)*/
/* -------------------------------------------------------------------------- */

/**
 * Valida artefato de verificação exigido para níveis `TESTED` e `ENFORCED_VERIFIED`.
 * @param {unknown} artifact
 * @param {string} capabilityId
 */
function validateVerificationArtifact(artifact, capabilityId) {
  if (!isPlainObject(artifact)) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `Promoção de "${capabilityId}" rejeitada: verification_artifact obrigatório com SHA-256 e teste negativo em runtime.`,
      { capability_id: capabilityId },
    );
  }

  if (!isValidSha256Hex(artifact.artifact_sha256)) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `Promoção de "${capabilityId}" rejeitada: artifact_sha256 deve ser SHA-256 hexadecimal de 64 caracteres não zerado.`,
      { capability_id: capabilityId },
    );
  }

  const method = String(artifact.verification_method ?? "").trim().toLowerCase();
  if (
    !method ||
    FORBIDDEN_VERIFICATION_METHODS.has(method) ||
    !ALLOWED_RUNTIME_VERIFICATION_METHODS.has(method)
  ) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `Promoção de "${capabilityId}" rejeitada: verification_method="${String(artifact.verification_method)}" proibido (documentação/mock não promovem capacidade).`,
      { capability_id: capabilityId, verification_method: artifact.verification_method },
    );
  }

  if (artifact.negative_test_passed !== true) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `Promoção de "${capabilityId}" rejeitada: teste negativo/adversarial aprovado em runtime (negative_test_passed=true) é obrigatório.`,
      { capability_id: capabilityId },
    );
  }

  if (
    !isNonEmptyString(artifact.runtime_fingerprint) ||
    artifact.runtime_fingerprint.trim().length < 8 ||
    SYNTHETIC_FINGERPRINT_RE.test(artifact.runtime_fingerprint)
  ) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `Promoção de "${capabilityId}" rejeitada: runtime_fingerprint ausente ou sintético/mock.`,
      { capability_id: capabilityId },
    );
  }

  return deepFreeze({
    artifact_sha256: artifact.artifact_sha256.toLowerCase(),
    verification_method: method,
    negative_test_passed: true,
    runtime_fingerprint: artifact.runtime_fingerprint.trim(),
    executed_at: isNonEmptyString(artifact.executed_at)
      ? artifact.executed_at.trim()
      : new Date().toISOString(),
  });
}

/**
 * Registro *fail-closed* de `PlatformCapability` (`ABSC-I21..ABSC-I24`, `CTRL-BASE-001`).
 * Impõe a regra epistêmica de que suporte documental não equivale a capacidade testada em runtime,
 * exigindo artefato de verificação com SHA-256 válido e teste negativo/adversarial aprovado para
 * promoção a `TESTED` ou `ENFORCED_VERIFIED`.
 */
export class PlatformCapabilityRegistry {
  #records;
  #clock;

  /**
   * @param {{ clock?: () => number }} [options]
   */
  constructor(options = {}) {
    this.#records = new Map();
    this.#clock = typeof options.clock === "function" ? options.clock : () => Date.now();
  }

  /**
   * Registra uma capacidade de plataforma no schema canônico de 8 campos.
   * Por padrão nasce em `SUPPORTED_BY_DOCUMENTATION` ou `UNSUPPORTED` (nunca promovida sem artefato).
   * @param {Record<string, unknown>} capability
   * @returns {Readonly<Record<string, unknown>>}
   */
  register(capability) {
    if (!isPlainObject(capability)) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
        "PlatformCapability deve ser um objeto válido.",
      );
    }

    const allowedSet = new Set(PLATFORM_CAPABILITY_SCHEMA_FIELDS);
    for (const key of Object.keys(capability)) {
      if (!allowedSet.has(key)) {
        throw new PlatformCapabilityError(
          BROKER_REJECTION_CODES.REJECTED_UNKNOWN_FIELD,
          `Campo desconhecido em PlatformCapability: "${key}".`,
          { unknown_field: key },
        );
      }
    }

    for (const field of PLATFORM_CAPABILITY_SCHEMA_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(capability, field) || capability[field] === undefined) {
        throw new PlatformCapabilityError(
          BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
          `Campo obrigatório ausente em PlatformCapability: "${field}".`,
          { field },
        );
      }
    }

    if (
      !isNonEmptyString(capability.capability_id) ||
      !isNonEmptyString(capability.browser_name) ||
      !isNonEmptyString(capability.browser_version) ||
      typeof capability.manifest_version !== "number" ||
      typeof capability.supported !== "boolean"
    ) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
        "Metadados obrigatórios inválidos em PlatformCapability.",
      );
    }

    const level = String(capability.assurance_level);
    if (!VALID_ASSURANCE_LEVEL_SET.has(level)) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
        `assurance_level inválido: "${level}".`,
      );
    }

    const requiresEvidence =
      level === PLATFORM_ASSURANCE_LEVELS.TESTED ||
      level === PLATFORM_ASSURANCE_LEVELS.ENFORCED_VERIFIED;

    let validatedArtifact = null;
    if (requiresEvidence) {
      if (!capability.supported) {
        throw new PlatformCapabilityError(
          BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
          `Capacidade não suportada ("${capability.capability_id}") não pode declarar nível "${level}".`,
        );
      }
      validatedArtifact = validateVerificationArtifact(
        capability.verification_artifact,
        capability.capability_id,
      );
    }

    const limitations = Array.isArray(capability.limitations)
      ? capability.limitations.map((item) => String(item))
      : [String(capability.limitations)];

    const frozen = deepFreeze({
      capability_id: capability.capability_id.trim(),
      browser_name: capability.browser_name.trim(),
      browser_version: capability.browser_version.trim(),
      manifest_version: capability.manifest_version,
      supported: capability.supported,
      assurance_level: level,
      limitations,
      verification_artifact: validatedArtifact,
    });

    this.#records.set(frozen.capability_id, frozen);
    return frozen;
  }

  /**
   * Promove uma capacidade para `TESTED` ou `ENFORCED_VERIFIED` exclusivamente mediante
   * `verification_artifact` com hash SHA-256 válido e teste negativo/adversarial em runtime.
   * @param {string} capabilityId
   * @param {{
   *   target_level: "TESTED" | "ENFORCED_VERIFIED",
   *   verification_artifact: {
   *     artifact_sha256: string,
   *     verification_method: string,
   *     negative_test_passed: boolean,
   *     runtime_fingerprint: string,
   *     executed_at?: string,
   *   },
   * }} promotionRequest
   * @returns {Readonly<Record<string, unknown>>}
   */
  promote(capabilityId, promotionRequest) {
    const existing = this.#records.get(String(capabilityId));
    if (!existing) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
        `PlatformCapability desconhecida: "${String(capabilityId)}".`,
      );
    }

    if (!isPlainObject(promotionRequest)) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
        "Requisição de promoção de PlatformCapability inválida.",
      );
    }

    const targetLevel = String(promotionRequest.target_level ?? "");
    if (
      targetLevel !== PLATFORM_ASSURANCE_LEVELS.TESTED &&
      targetLevel !== PLATFORM_ASSURANCE_LEVELS.ENFORCED_VERIFIED
    ) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
        `Nível alvo inválido para promoção de PlatformCapability: "${targetLevel}".`,
      );
    }

    if (
      !existing.supported ||
      existing.assurance_level === PLATFORM_ASSURANCE_LEVELS.UNSUPPORTED
    ) {
      throw new PlatformCapabilityError(
        BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
        `Capacidade "${existing.capability_id}" marcada como UNSUPPORTED não pode ser promovida.`,
      );
    }

    const validatedArtifact = validateVerificationArtifact(
      {
        ...promotionRequest.verification_artifact,
        executed_at:
          promotionRequest.verification_artifact?.executed_at ??
          new Date(this.#clock()).toISOString(),
      },
      existing.capability_id,
    );

    const promoted = deepFreeze({
      ...existing,
      assurance_level: targetLevel,
      verification_artifact: validatedArtifact,
    });
    this.#records.set(existing.capability_id, promoted);
    return promoted;
  }

  /**
   * Recupera uma capacidade registrada por `capability_id`.
   * @param {string} capabilityId
   * @returns {Readonly<Record<string, unknown>> | undefined}
   */
  get(capabilityId) {
    return this.#records.get(String(capabilityId));
  }

  /**
   * Lista todas as capacidades registradas como coleção imutável.
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  list() {
    return Object.freeze(Array.from(this.#records.values()));
  }
}

/**
 * Integra o `ControlRegistry` (`trust_layer.mjs`) ao Trust Monitor UI (`extension_webext.mjs`),
 * garantindo que os 6 limites *extension-only* permaneçam travados em `NOT_ENFORCEABLE_IN_SCOPE`
 * e que os contadores segregados (`CTRL-I08`) sejam preservados sem agregação indevida.
 *
 * @param {import("./trust_layer.mjs").ControlRegistry} controlRegistry
 * @param {{ mode?: string, includeHtml?: boolean }} [options]
 * @returns {Readonly<{
 *   snapshot: Readonly<Record<string, unknown>>,
 *   html: string | null,
 *   extension_only_limits_verified: true,
 *   locked_limit_count: number,
 * }>}
 */
export function buildIntegratedTrustMonitorView(controlRegistry, options = {}) {
  if (!controlRegistry || typeof controlRegistry.list !== "function") {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PAYLOAD,
      "ControlRegistry válido é obrigatório para integração com Trust Monitor UI.",
    );
  }

  const platformCapabilityRegistry = options.platformCapabilityRegistry ?? null;
  if (
    platformCapabilityRegistry !== null &&
    !(platformCapabilityRegistry instanceof PlatformCapabilityRegistry)
  ) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_INVALID_PLATFORM_CAPABILITY,
      "platformCapabilityRegistry deve ser uma instância válida de PlatformCapabilityRegistry.",
    );
  }

  const mode = options.mode ?? EXECUTION_MODE.EXTENSION_ONLY;
  const registryRecords = controlRegistry.list();
  const extLimIds = new Set(EXTENSION_ONLY_LIMITS.map((item) => item.control_id));
  const canonicalExtLimitIds = new Set(EXTENSION_ONLY_LIMIT_IDS);

  // Verifica que todos os 6 limites pré-registrados no ControlRegistry permanecem travados.
  let verifiedRegistryLocks = 0;
  for (const rec of registryRecords) {
    if (extLimIds.has(rec.control_id) || canonicalExtLimitIds.has(rec.control_id)) {
      if (
        rec.control_state !== CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE ||
        rec.audit_state !== AUDIT_STATES.EXTERNAL_DEPENDENCY
      ) {
        throw new PlatformCapabilityError(
          BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
          `Violação CTRL-BASE-001: limite extension-only "${rec.control_id}" não está travado em NOT_ENFORCEABLE_IN_SCOPE.`,
          { control_id: rec.control_id },
        );
      }
      if (extLimIds.has(rec.control_id)) {
        verifiedRegistryLocks += 1;
      }
    }
  }

  if (verifiedRegistryLocks !== EXTENSION_ONLY_LIMITS.length) {
    throw new PlatformCapabilityError(
      BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
      `ControlRegistry deve manter todos os ${EXTENSION_ONLY_LIMITS.length} limites extension-only registrados.`,
    );
  }

  const monitorRecords = [];
  for (const rec of registryRecords) {
    if (extLimIds.has(rec.control_id) || canonicalExtLimitIds.has(rec.control_id)) {
      // Mapeados via limites canônicos CTRL-EXT-LIMIT-01..06 abaixo para evitar duplicação na contagem.
      continue;
    }

    const isEnforced = rec.control_state === CONTROL_STATES.ENFORCED_VERIFIED;
    const mappedMethod = isEnforced ? "RUNTIME_E2E_VERIFIED" : rec.verification_method;
    const mappedAuditState = isEnforced ? "VERIFIED_RUNTIME" : rec.audit_state;

    monitorRecords.push({
      control_id: rec.control_id,
      title_pt_br: rec.control_id,
      description_pt_br: rec.limitations || "",
      control_state: rec.control_state,
      audit_state: mappedAuditState,
      enforcement_layer: rec.enforcement_layer,
      code_location: rec.code_location,
      verification_method: mappedMethod,
      evidence_hash: rec.evidence_hash,
      verified_at: rec.verified_at,
      limitations: rec.limitations,
    });
  }

  const canonicalExtLimits = getExtensionOnlyLimits();
  const combinedRecords = [...monitorRecords, ...canonicalExtLimits];

  assertExtensionScopeTruth(combinedRecords, { mode });
  const snapshot = buildTrustMonitorSnapshot(combinedRecords, {
    mode,
    includeDefaultExtensionLimits: true,
  });
  const html = options.includeHtml !== false ? renderTrustMonitorHtml(snapshot) : null;

  // Integra PlatformCapabilityRegistry (ABSC-I21..I24) preservando separação epistêmica estrita
  const platformCapabilities = platformCapabilityRegistry ? platformCapabilityRegistry.list() : [];
  const platformCapabilityCounts = {
    [PLATFORM_ASSURANCE_LEVELS.UNSUPPORTED]: 0,
    [PLATFORM_ASSURANCE_LEVELS.SUPPORTED_BY_DOCUMENTATION]: 0,
    [PLATFORM_ASSURANCE_LEVELS.TESTED]: 0,
    [PLATFORM_ASSURANCE_LEVELS.ENFORCED_VERIFIED]: 0,
  };
  for (const cap of platformCapabilities) {
    if (
      cap.assurance_level === PLATFORM_ASSURANCE_LEVELS.TESTED ||
      cap.assurance_level === PLATFORM_ASSURANCE_LEVELS.ENFORCED_VERIFIED
    ) {
      if (!cap.supported) {
        throw new PlatformCapabilityError(
          BROKER_REJECTION_CODES.REJECTED_EPISTEMIC_PROMOTION_VIOLATION,
          `Capacidade não suportada "${cap.capability_id}" não pode declarar nível "${cap.assurance_level}".`,
          { capability_id: cap.capability_id },
        );
      }
      validateVerificationArtifact(cap.verification_artifact, cap.capability_id);
    }
    platformCapabilityCounts[cap.assurance_level] += 1;
  }

  return deepFreeze({
    snapshot,
    html,
    extension_only_limits_verified: true,
    locked_limit_count: EXTENSION_ONLY_LIMIT_IDS.length,
    platform_capabilities: platformCapabilities,
    platform_capability_counts: platformCapabilityCounts,
  });
}

/**
 * Constrói a matriz de conformidade dos 34 invariantes `ABSC-I01..ABSC-I34` e `CTRL-BASE-001`,
 * mapeando cada invariante ao seu módulo executável canônico em `browser/arkhe-agi-browser/`.
 *
 * @returns {Readonly<{
 *   contract_id: string,
 *   spec_version: string,
 *   control_baseline: string,
 *   total_invariants: number,
 *   invariants: readonly Readonly<{
 *     invariant_id: string,
 *     module_path: string,
 *     enforced_by: string,
 *     category: string,
 *   }>[],
 * }>}
 */
export function buildAbscComplianceMatrix() {
  const entries = [
    ["ABSC-I01", "browser/arkhe-agi-browser/trust_layer.mjs", "canonicalizeJcs + parseStrictJsonObject", "crypto_c14n"],
    ["ABSC-I02", "browser/arkhe-agi-browser/trust_layer.mjs", "PrincipalIdentity + AgentIdentity", "identity"],
    ["ABSC-I03", "browser/arkhe-agi-browser/trust_layer.mjs + browser/arkhe-agi-browser/absc_c14n_recovery.mjs", "CapabilityRegistry + AbscCapabilityGate (ABSC-CAPABILITY-C14N-1: 27 campos TLV + timingSafeEqual)", "capability"],
    ["ABSC-I04", "browser/arkhe-agi-browser/trust_layer.mjs", "CapabilityRegistry (TTL + max_uses + anti-replay)", "capability"],
    ["ABSC-I05", "browser/arkhe-agi-browser/trust_layer.mjs", "CapabilityRegistry (revogação imediata)", "capability"],
    ["ABSC-I06", "browser/arkhe-agi-browser/trust_layer.mjs", "ScopeValidator (binding 8 campos)", "scope_binding"],
    ["ABSC-I07", "browser/arkhe-agi-browser/trust_layer.mjs", "ScopeValidator (bloqueio de esquemas perigosos)", "scope_binding"],
    ["ABSC-I08", "browser/arkhe-agi-browser/trust_layer.mjs", "PolicyEngine (deny-by-default)", "policy"],
    ["ABSC-I09", "browser/arkhe-agi-browser/trust_layer.mjs", "HumanApprovalGateway (binding payload/alvo)", "approval"],
    ["ABSC-I10", "browser/arkhe-agi-browser/trust_layer.mjs", "ActionDispatcher (grafo fechado de estados)", "dispatch"],
    ["ABSC-I11", "browser/arkhe-agi-browser/trust_layer.mjs", "ActionDispatcher (revalidação atômica + revogação concorrente)", "dispatch"],
    ["ABSC-I12", "browser/arkhe-agi-browser/trust_layer.mjs", "OutcomeVerifier (ACK != COMPLETED)", "outcome"],
    ["ABSC-I13", "browser/arkhe-agi-browser/trust_layer.mjs", "EffectLedger (hash-chain gênese 0x00..00)", "ledger"],
    ["ABSC-I14", "browser/arkhe-agi-browser/trust_layer.mjs", "ContainmentManager (bloqueio e override negado ao agente)", "containment"],
    ["ABSC-I15", "browser/arkhe-agi-browser/trust_layer.mjs", "GlobalKillSwitch (bloqueio imediato e reset externo)", "containment"],
    ["ABSC-I16", "browser/arkhe-agi-browser/browser_platform.mjs", "TabWindowManager (navigation_generation monotônica)", "platform"],
    ["ABSC-I17", "browser/arkhe-agi-browser/browser_platform.mjs", "PageContextAdapter (conteúdo sempre não confiável)", "platform"],
    ["ABSC-I18", "browser/arkhe-agi-browser/browser_platform.mjs", "NavigationEngine (normalização estrita de URL/origem)", "platform"],
    ["ABSC-I19", "browser/arkhe-agi-browser/browser_platform.mjs", "StorageAdapter (isolamento de credenciais/cookies)", "platform"],
    ["ABSC-I20", "browser/arkhe-agi-browser/cognitive_research_bridge.mjs", "CognitiveGateway (PROPOSAL_ONLY sem execução direta)", "cognitive"],
    ["ABSC-I21", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs + browser/arkhe-agi-browser/runtime_orchestrator.mjs", "PlatformCapabilityRegistry acoplado em ArkheAgiBrowserRuntime (schema 8 campos)", "epistemic_ctrl"],
    ["ABSC-I22", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs + browser/arkhe-agi-browser/runtime_orchestrator.mjs", "PlatformCapabilityRegistry (SUPPORTED_BY_DOCUMENTATION != TESTED)", "epistemic_ctrl"],
    ["ABSC-I23", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs + browser/arkhe-agi-browser/runtime_orchestrator.mjs", "PlatformCapabilityRegistry + ControlRegistry (SHA-256 + teste negativo)", "epistemic_ctrl"],
    ["ABSC-I24", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs + browser/arkhe-agi-browser/runtime_orchestrator.mjs", "ArkheAgiBrowserRuntime.buildTrustMonitorView -> buildIntegratedTrustMonitorView (6 limites extension-only + CTRL-I08 + PlatformCapabilityRegistry)", "epistemic_ctrl"],
    ["ABSC-I25", "browser/arkhe-agi-browser/cognitive_research_bridge.mjs", "KnowledgeGraph (nunca auto-promove VERIFIED_FACT)", "cognitive"],
    ["ABSC-I26", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs", "createBrowserSourceRecord + verifyBrowserSourceRecord", "provenance"],
    ["ABSC-I27", "browser/arkhe-agi-browser/extension_webext.mjs + browser/arkhe-agi-browser/absc_c14n_recovery.mjs", "WebExt: buildChromeMv3Manifest + buildFirefoxWebExtManifest (permissões mínimas) | Linearização: AbscActionStateMachine.linearizeAndDispatch", "webext_linearization"],
    ["ABSC-I28", "browser/arkhe-agi-browser/extension_webext.mjs + browser/arkhe-agi-browser/absc_c14n_recovery.mjs", "WebExt: validateExtensionManifest (bloqueio de permissões amplas/CSP insegura) | Consentimento: verifyHumanConsentBinding (approval_ref)", "webext_consent"],
    ["ABSC-I29", "browser/arkhe-agi-browser/extension_webext.mjs + browser/arkhe-agi-browser/absc_c14n_recovery.mjs", "WebExt: assertExtensionScopeTruth (CTRL-EXT-LIMIT-01..06) | P0-01: IndexedDbEffectJournalAdapter + Mv3RecoveryCoordinator (INTENT_DURABLE)", "webext_p0_01_recovery"],
    ["ABSC-I30", "browser/arkhe-agi-browser/extension_webext.mjs + browser/arkhe-agi-browser/absc_c14n_recovery.mjs", "WebExt: buildTrustMonitorSnapshot + renderTrustMonitorHtml (CTRL-I08) | P0-01: Mv3RecoveryCoordinator.attemptBlindRetry (bloqueio de blind retry em UNCONFIRMED)", "webext_p0_01_recovery"],
    ["ABSC-I31", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs", "NativeMessagingHost (handshake mútuo 4 passos + allowlist 7 ops)", "native_host"],
    ["ABSC-I32", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs", "CredentialBroker + assertNoSecretLeakage (sigilo estrito)", "credential_broker"],
    ["ABSC-I33", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs", "CredentialBroker (Page-Origin Binding + TabIdentity + nav_gen)", "credential_broker"],
    ["ABSC-I34", "browser/arkhe-agi-browser/absc_native_credential_broker.mjs", "assertNonAuthoritySource + validateInstructionHierarchy", "anti_prompt_injection"],
  ].map(([invariant_id, module_path, enforced_by, category]) =>
    Object.freeze({ invariant_id, module_path, enforced_by, category }),
  );

  return deepFreeze({
    contract_id: ABSC_CONTRACT_VERSION.contract_id,
    spec_version: ABSC_CONTRACT_VERSION.spec_version,
    control_baseline: ABSC_CONTRACT_VERSION.control_baseline,
    total_invariants: entries.length,
    invariants: entries,
  });
}
