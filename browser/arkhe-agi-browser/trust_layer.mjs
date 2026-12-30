/**
 * @fileoverview Implementação fail-closed da Camada de Confiança (Trust Layer, AB-M19..M28)
 * e da separação Documentação-para-Enforcement (CTRL-BASE-001) do Arkhe AGI Browser.
 *
 * Normas aplicáveis:
 * - ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1
 * - CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * - RFC 8785 (JSON Canonicalization Scheme - JCS)
 *
 * Zero dependências externas: utiliza exclusivamente `node:crypto`.
 */

import crypto from "node:crypto";

/**
 * Separadores de domínio criptográfico imutáveis para prevenir ataques de confusão entre protocolos.
 * @readonly
 */
export const DOMAIN_SEPARATORS = Object.freeze({
  ACTION: "ARKHE-AGI-BROWSER-ACTION-v0.1:",
  CAPABILITY: "ARKHE-AGI-BROWSER/CAPABILITY/v1\0",
  LEDGER: "ARKHE-AGI-BROWSER-LEDGER-v0.1:",
  APPROVAL: "ARKHE-AGI-BROWSER-APPROVAL-v0.1:",
  IDENTITY: "ARKHE-AGI-BROWSER-IDENTITY-v0.1:",
  CONTAINMENT: "ARKHE-AGI-BROWSER-CONTAINMENT-v0.1:",
});

/**
 * Separador binário canônico de domínio para `ABSC-CAPABILITY-C14N-1`
 * (`"ARKHE-AGI-BROWSER/CAPABILITY/v1\0"` em ASCII).
 * @readonly
 */
export const CAPABILITY_DOMAIN_SEPARATOR = Buffer.from(DOMAIN_SEPARATORS.CAPABILITY, "ascii");

/**
 * Códigos canônicos de rejeição e falha fail-closed.
 * @readonly
 */
export const REJECTION_CODES = Object.freeze({
  REJECTED_INVALID_JSON: "REJECTED_INVALID_JSON",
  REJECTED_DUPLICATE_KEY: "REJECTED_DUPLICATE_KEY",
  REJECTED_NON_CANONICAL_VALUE: "REJECTED_NON_CANONICAL_VALUE",
  REJECTED_FORGED_IDENTITY: "REJECTED_FORGED_IDENTITY",
  REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
  REJECTED_INVALID_SCHEMA: "REJECTED_INVALID_SCHEMA",
  REJECTED_UNKNOWN_CAPABILITY: "REJECTED_UNKNOWN_CAPABILITY",
  REJECTED_EXPIRED_CAPABILITY: "REJECTED_EXPIRED_CAPABILITY",
  REJECTED_REVOKED_CAPABILITY: "REJECTED_REVOKED_CAPABILITY",
  REJECTED_REPLAY: "REJECTED_REPLAY",
  REJECTED_MAX_USES_EXCEEDED: "REJECTED_MAX_USES_EXCEEDED",
  REJECTED_SCOPE_MISMATCH: "REJECTED_SCOPE_MISMATCH",
  REJECTED_ORIGIN_MISMATCH: "REJECTED_ORIGIN_MISMATCH",
  REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN: "REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN",
  REJECTED_NAVIGATION_GENERATION_DRIFT: "REJECTED_NAVIGATION_GENERATION_DRIFT",
  REJECTED_POLICY_DENY: "REJECTED_POLICY_DENY",
  REJECTED_UNTRUSTED_DIRECTIVE: "REJECTED_UNTRUSTED_DIRECTIVE",
  REJECTED_PAYLOAD_MISMATCH: "REJECTED_PAYLOAD_MISMATCH",
  REJECTED_INVALID_APPROVAL: "REJECTED_INVALID_APPROVAL",
  REJECTED_INVALID_TRANSITION: "REJECTED_INVALID_TRANSITION",
  REJECTED_CONTAINED: "REJECTED_CONTAINED",
  REJECTED_KILL_SWITCH_ACTIVE: "REJECTED_KILL_SWITCH_ACTIVE",
  REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE: "REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE",
  ABORTED_REVOKED: "ABORTED_REVOKED",
  FAILED_OUTCOME_UNVERIFIED: "FAILED_OUTCOME_UNVERIFIED",
  REJECTED_CONTROL_PROMOTION_VIOLATION: "REJECTED_CONTROL_PROMOTION_VIOLATION",
});

/**
 * Algoritmos de assinatura suportados pela Trust Layer.
 * @readonly
 */
export const SIGNATURE_ALGORITHMS = Object.freeze({
  ED25519: "Ed25519",
  HMAC_SHA256: "HMAC-SHA256",
});

/**
 * Origens de confiança para segregação estrita no PolicyEngine (AB-M22).
 * @readonly
 */
export const TRUST_SOURCES = Object.freeze({
  SYSTEM_POLICY: "SYSTEM_POLICY",
  USER_APPROVED_TASK: "USER_APPROVED_TASK",
  UNTRUSTED_EXTERNAL_CONTENT: "UNTRUSTED_EXTERNAL_CONTENT",
});

/**
 * Decisões possíveis do PolicyEngine (AB-M22).
 * @readonly
 */
export const POLICY_DECISIONS = Object.freeze({
  ALLOW: "ALLOW",
  DENY: "DENY",
  REQUIRE_APPROVAL: "REQUIRE_APPROVAL",
});

/**
 * Políticas explícitas de reconciliação permitidas para resolução de estado `UNCONFIRMED`.
 * @readonly
 */
export const RECONCILIATION_POLICIES = Object.freeze({
  AT_MOST_ONCE: "AT_MOST_ONCE",
  IDEMPOTENT_RETRY: "IDEMPOTENT_RETRY",
  REMOTE_RECONCILIATION: "REMOTE_RECONCILIATION",
});

/**
 * Estados canônicos unificados da máquina de estados do Arkhe AGI Browser
 * (`AB-M24`, `AB-M25`, `ABSC-I13..ABSC-I16`, `ABSC-I27`, `P0-01`).
 * @readonly
 */
export const ABSC_ACTION_STATES = Object.freeze({
  CREATED: "CREATED",
  PLANNED: "PLANNED",
  VALIDATING: "VALIDATING",
  VALIDATED: "VALIDATED",
  DENIED: "DENIED",
  AUTHORIZED: "AUTHORIZED",
  INTENT_DURABLE: "INTENT_DURABLE",
  DISPATCH_READY: "DISPATCH_READY",
  DISPATCHED: "DISPATCHED",
  ACKNOWLEDGED: "ACKNOWLEDGED",
  OUTCOME_PENDING: "OUTCOME_PENDING",
  OUTCOME_VERIFICATION: "OUTCOME_VERIFICATION",
  COMPLETED: "COMPLETED",
  FAILED: "FAILED",
  FAILED_OUTCOME_UNVERIFIED: "FAILED_OUTCOME_UNVERIFIED",
  REJECTED: "REJECTED",
  ABORTED: "ABORTED",
  ABORTED_REVOKED: "ABORTED_REVOKED",
  UNCONFIRMED: "UNCONFIRMED",
  CANCELLED_BEFORE_DISPATCH: "CANCELLED_BEFORE_DISPATCH",
  CONTAINED: "CONTAINED",
});

/**
 * Alias canônico preservado para compatibilidade — aponta exatamente para `ABSC_ACTION_STATES`.
 * @readonly
 */
export const ACTION_STATES = ABSC_ACTION_STATES;

/**
 * Grafo estrito e unificado de transições permitidas da máquina de estados (`ABSC_ACTION_STATES`).
 * @readonly
 */
export const ABSC_ALLOWED_TRANSITIONS = Object.freeze({
  [ABSC_ACTION_STATES.CREATED]: Object.freeze([
    ABSC_ACTION_STATES.PLANNED,
    ABSC_ACTION_STATES.VALIDATING,
    ABSC_ACTION_STATES.DENIED,
    ABSC_ACTION_STATES.REJECTED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.PLANNED]: Object.freeze([
    ABSC_ACTION_STATES.VALIDATING,
    ABSC_ACTION_STATES.VALIDATED,
    ABSC_ACTION_STATES.DENIED,
    ABSC_ACTION_STATES.REJECTED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.VALIDATING]: Object.freeze([
    ABSC_ACTION_STATES.VALIDATED,
    ABSC_ACTION_STATES.AUTHORIZED,
    ABSC_ACTION_STATES.DENIED,
    ABSC_ACTION_STATES.REJECTED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.VALIDATED]: Object.freeze([
    ABSC_ACTION_STATES.AUTHORIZED,
    ABSC_ACTION_STATES.DENIED,
    ABSC_ACTION_STATES.REJECTED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.AUTHORIZED]: Object.freeze([
    ABSC_ACTION_STATES.INTENT_DURABLE,
    ABSC_ACTION_STATES.DISPATCHED,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
    ABSC_ACTION_STATES.DENIED,
    ABSC_ACTION_STATES.REJECTED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.ABORTED_REVOKED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.INTENT_DURABLE]: Object.freeze([
    ABSC_ACTION_STATES.DISPATCH_READY,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.DISPATCH_READY]: Object.freeze([
    ABSC_ACTION_STATES.DISPATCHED,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.DISPATCHED]: Object.freeze([
    ABSC_ACTION_STATES.ACKNOWLEDGED,
    ABSC_ACTION_STATES.OUTCOME_PENDING,
    ABSC_ACTION_STATES.OUTCOME_VERIFICATION,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.UNCONFIRMED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.ABORTED_REVOKED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.ACKNOWLEDGED]: Object.freeze([
    ABSC_ACTION_STATES.OUTCOME_PENDING,
    ABSC_ACTION_STATES.OUTCOME_VERIFICATION,
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.UNCONFIRMED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.ABORTED_REVOKED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.OUTCOME_PENDING]: Object.freeze([
    ABSC_ACTION_STATES.OUTCOME_VERIFICATION,
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
    ABSC_ACTION_STATES.UNCONFIRMED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.ABORTED_REVOKED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.OUTCOME_VERIFICATION]: Object.freeze([
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
    ABSC_ACTION_STATES.UNCONFIRMED,
    ABSC_ACTION_STATES.ABORTED,
    ABSC_ACTION_STATES.ABORTED_REVOKED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.UNCONFIRMED]: Object.freeze([
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.CONTAINED,
  ]),
  [ABSC_ACTION_STATES.DENIED]: Object.freeze([]),
  [ABSC_ACTION_STATES.COMPLETED]: Object.freeze([]),
  [ABSC_ACTION_STATES.FAILED]: Object.freeze([]),
  [ABSC_ACTION_STATES.FAILED_OUTCOME_UNVERIFIED]: Object.freeze([]),
  [ABSC_ACTION_STATES.REJECTED]: Object.freeze([]),
  [ABSC_ACTION_STATES.ABORTED]: Object.freeze([]),
  [ABSC_ACTION_STATES.ABORTED_REVOKED]: Object.freeze([]),
  [ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH]: Object.freeze([]),
  [ABSC_ACTION_STATES.CONTAINED]: Object.freeze([]),
});

/**
 * Alias canônico preservado para compatibilidade — aponta exatamente para `ABSC_ALLOWED_TRANSITIONS`.
 * @readonly
 */
export const ALLOWED_STATE_TRANSITIONS = ABSC_ALLOWED_TRANSITIONS;

/**
 * Definição ordenada canônica dos 27 campos TLV (`n = 1..27`) de `ABSC-CAPABILITY-C14N-1`.
 * Cada campo é codificado como `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`.
 * @readonly
 */
export const ABSC_CAPABILITY_FIELDS = Object.freeze([
  Object.freeze({ number: 1, name: "token_version", encoding: "utf8" }),
  Object.freeze({ number: 2, name: "token_id", encoding: "bytes16" }),
  Object.freeze({ number: 3, name: "nonce", encoding: "bytes32" }),
  Object.freeze({ number: 4, name: "issuer_id", encoding: "utf8" }),
  Object.freeze({ number: 5, name: "audience_id", encoding: "utf8" }),
  Object.freeze({ number: 6, name: "principal_id", encoding: "utf8" }),
  Object.freeze({ number: 7, name: "agent_id", encoding: "utf8" }),
  Object.freeze({ number: 8, name: "session_id", encoding: "utf8" }),
  Object.freeze({ number: 9, name: "task_id", encoding: "utf8" }),
  Object.freeze({ number: 10, name: "action_type", encoding: "utf8" }),
  Object.freeze({ number: 11, name: "action_hash", encoding: "hex64_utf8" }),
  Object.freeze({ number: 12, name: "browser_family", encoding: "utf8" }),
  Object.freeze({ number: 13, name: "profile_id", encoding: "id_utf8" }),
  Object.freeze({ number: 14, name: "window_id", encoding: "id_utf8" }),
  Object.freeze({ number: 15, name: "tab_id", encoding: "id_utf8" }),
  Object.freeze({ number: 16, name: "frame_id", encoding: "id_utf8" }),
  Object.freeze({ number: 17, name: "origin", encoding: "utf8" }),
  Object.freeze({ number: 18, name: "resource_url", encoding: "utf8" }),
  Object.freeze({ number: 19, name: "navigation_generation", encoding: "u64be" }),
  Object.freeze({ number: 20, name: "issued_at_ms", encoding: "u64be" }),
  Object.freeze({ number: 21, name: "expires_at_ms", encoding: "u64be" }),
  Object.freeze({ number: 22, name: "max_uses", encoding: "u64be" }),
  Object.freeze({ number: 23, name: "idempotency_key", encoding: "utf8" }),
  Object.freeze({ number: 24, name: "reconciliation_policy", encoding: "utf8" }),
  Object.freeze({ number: 25, name: "approval_ref", encoding: "utf8_optional" }),
  Object.freeze({ number: 26, name: "policy_version", encoding: "utf8" }),
  Object.freeze({ number: 27, name: "risk_class", encoding: "utf8" }),
]);

/**
 * Nomes ordenados dos 27 campos obrigatórios do schema unificado `ABSC-CAPABILITY-C14N-1` (AB-M20).
 * @readonly
 */
export const CAPABILITY_SCHEMA_FIELDS = Object.freeze(
  ABSC_CAPABILITY_FIELDS.map((field) => field.name),
);

/**
 * Campos obrigatórios do binding estrito de alvo (AB-M21).
 * @readonly
 */
export const TARGET_BINDING_FIELDS = Object.freeze([
  "browser_family",
  "profile_id",
  "window_id",
  "tab_id",
  "frame_id",
  "origin",
  "resource_url",
  "navigation_generation",
]);

/**
 * Os 5 estados de controle normativos do CTRL-BASE-001.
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
 * Os 4 estados de auditoria normativos do CTRL-BASE-001.
 * @readonly
 */
export const AUDIT_STATES = Object.freeze({
  FAILED: "FAILED",
  NOT_TESTED: "NOT_TESTED",
  NOT_APPLICABLE: "NOT_APPLICABLE",
  EXTERNAL_DEPENDENCY: "EXTERNAL_DEPENDENCY",
});

/**
 * Campos obrigatórios do schema `ControlRecord` (CTRL-BASE-001).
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
 * Os 6 limites estruturais *extension-only* pré-registrados e travados em
 * `NOT_ENFORCEABLE_IN_SCOPE` com `EXTERNAL_DEPENDENCY` (CTRL-BASE-001).
 * @readonly
 */
export const EXTENSION_ONLY_LIMITS = Object.freeze([
  Object.freeze({
    control_id: "EXT-LIM-001",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "OS_KERNEL_SANDBOX",
    code_location: "external://os-sandbox",
    verification_method: "external_os_attestation",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Isolamento de processos no kernel (seccomp/Landlock/AppContainer) não é aplicável por extensão de navegador.",
  }),
  Object.freeze({
    control_id: "EXT-LIM-002",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "HARDWARE_TEE_ROOT_OF_TRUST",
    code_location: "external://tpm-hsm-tee",
    verification_method: "external_hardware_attestation",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Custódia de chaves em hardware (HSM/TPM/TEE) e atestação remota estão fora do escopo WebExtension.",
  }),
  Object.freeze({
    control_id: "EXT-LIM-003",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "NATIVE_BROWSER_BINARY_INTEGRITY",
    code_location: "external://browser-binary",
    verification_method: "external_binary_verification",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Integridade do binário nativo do navegador e segurança de memória do renderer exigem controle fora da extensão.",
  }),
  Object.freeze({
    control_id: "EXT-LIM-004",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "OS_NETWORK_EGRESS_FIREWALL",
    code_location: "external://os-firewall",
    verification_method: "external_network_policy",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Interceptação de sockets brutos e firewall de saída em nível de sistema operacional não são enforçáveis via extensão.",
  }),
  Object.freeze({
    control_id: "EXT-LIM-005",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "OS_PHYSICAL_INPUT_AUTHENTICITY",
    code_location: "external://os-hid-subsystem",
    verification_method: "external_hid_attestation",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Autenticidade de entrada física HID contra injeção sintética no nível do SO não pode ser provada por extensão.",
  }),
  Object.freeze({
    control_id: "EXT-LIM-006",
    control_state: CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE,
    audit_state: AUDIT_STATES.EXTERNAL_DEPENDENCY,
    enforcement_layer: "OUT_OF_BAND_WORM_STORAGE",
    code_location: "external://worm-audit-host",
    verification_method: "external_worm_replication",
    evidence_hash: null,
    verified_at: null,
    limitations:
      "Armazenamento WORM fora de banda resistente a adulteração do perfil local do navegador exige daemon externo.",
  }),
]);

const GENESIS_PREV_HASH = "0".repeat(64);
const HEX_64_REGEX = /^[0-9a-f]{64}$/;
const DANGEROUS_SCHEMES = new Set(["javascript:", "data:", "vbscript:", "blob:", "about:"]);
const FORBIDDEN_DOC_METHODS = new Set([
  "documentation",
  "spec",
  "readme",
  "adr",
  "markdown",
  "design_doc",
]);
const FORBIDDEN_MOCK_METHODS = new Set([
  "mock",
  "stub",
  "static_config",
  "yaml_config",
  "json_config",
  "config_only",
]);
const VALID_RUNTIME_ADVERSARIAL_METHODS = new Set([
  "runtime_adversarial_test",
  "runtime_negative_test",
  "runtime_consumer_adversarial_test",
]);
const VALID_CONTROL_STATE_SET = new Set(Object.values(CONTROL_STATES));
const VALID_AUDIT_STATE_SET = new Set(Object.values(AUDIT_STATES));

/**
 * Erro tipado fail-closed da Trust Layer.
 */
export class TrustLayerError extends Error {
  /**
   * @param {string} code - Código canônico em `REJECTION_CODES`.
   * @param {string} message - Descrição objetiva do motivo da rejeição.
   * @param {Record<string, unknown>} [details] - Metadados adicionais para auditoria.
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "TrustLayerError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/* -------------------------------------------------------------------------- */
/* Utilitários criptográficos internos (const-time e fail-closed)             */
/* -------------------------------------------------------------------------- */

/**
 * Calcula digest SHA-256 em hexadecimal minúsculo.
 * @param {string|Buffer} data
 * @returns {string}
 */
function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * Compara duas strings em tempo constante usando `crypto.timingSafeEqual`.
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
 * @returns {Buffer|null}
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
 * Assina um buffer preimage com Ed25519 ou HMAC-SHA256.
 * @param {string} algorithm
 * @param {Buffer} preimage
 * @param {{ privateKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
 * @returns {string}
 */
function signPreimage(algorithm, preimage, keyMaterial) {
  if (algorithm === SIGNATURE_ALGORITHMS.ED25519) {
    if (!keyMaterial?.privateKey) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        "Chave privada Ed25519 obrigatória para assinatura.",
      );
    }
    return crypto.sign(null, preimage, keyMaterial.privateKey).toString("hex");
  }
  if (algorithm === SIGNATURE_ALGORITHMS.HMAC_SHA256) {
    if (!keyMaterial?.secretKey) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        "Chave secreta HMAC-SHA256 obrigatória para assinatura.",
      );
    }
    return crypto.createHmac("sha256", keyMaterial.secretKey).update(preimage).digest("hex");
  }
  throw new TrustLayerError(
    REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
    `Algoritmo de assinatura não suportado: ${String(algorithm)}`,
  );
}

/**
 * Verifica assinatura criptográfica em tempo constante (HMAC-SHA256 via timingSafeEqual; Ed25519 via crypto.verify).
 * @param {string} algorithm
 * @param {Buffer} preimage
 * @param {unknown} signatureHex
 * @param {{ publicKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
 * @returns {boolean}
 */
function verifyPreimageConstantTime(algorithm, preimage, signatureHex, keyMaterial) {
  try {
    const providedBuf = strictHexToBuffer(signatureHex);
    if (!providedBuf) {
      return false;
    }
    if (algorithm === SIGNATURE_ALGORITHMS.HMAC_SHA256) {
      if (!keyMaterial?.secretKey) {
        return false;
      }
      const expectedBuf = crypto.createHmac("sha256", keyMaterial.secretKey).update(preimage).digest();
      if (expectedBuf.length !== providedBuf.length) {
        return false;
      }
      return crypto.timingSafeEqual(expectedBuf, providedBuf);
    }
    if (algorithm === SIGNATURE_ALGORITHMS.ED25519) {
      if (!keyMaterial?.publicKey || providedBuf.length !== 64) {
        return false;
      }
      return crypto.verify(null, preimage, keyMaterial.publicKey, providedBuf);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Congelamento profundo seguro para estruturas JSON-compatíveis.
 * @template T
 * @param {T} value
 * @returns {Readonly<T>}
 */
function deepFreeze(value) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Object.isFrozen(value)) {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
  } else {
    for (const key of Object.keys(value)) {
      deepFreeze(value[key]);
    }
  }
  return Object.freeze(value);
}

/**
 * Comparação lexicográfica estrita por unidades de código UTF-16 (RFC 8785 §3.2.3).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function compareUtf16CodeUnits(a, b) {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

/* -------------------------------------------------------------------------- */
/* 1. Canonicalização JCS (RFC 8785) e Parser JSON Estrito                    */
/* -------------------------------------------------------------------------- */

/**
 * Canonicaliza um valor JSON segundo JCS (RFC 8785) em modo fail-closed:
 * - Ordenação lexicográfica UTF-16 das chaves de objetos;
 * - Normalização Unicode NFC para strings;
 * - Normalização de `-0` para `0`;
 * - Rejeição de `undefined`, `NaN`, `Infinity`, `-Infinity`, funções, símbolos e referências circulares.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJcs(value) {
  const seen = new WeakSet();

  function serialize(node) {
    if (node === null) {
      return "null";
    }
    const type = typeof node;
    if (type === "boolean") {
      return node ? "true" : "false";
    }
    if (type === "number") {
      if (!Number.isFinite(node)) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
          `Número não finito rejeitado em JCS: ${String(node)}`,
        );
      }
      if (Object.is(node, -0)) {
        return "0";
      }
      return JSON.stringify(node);
    }
    if (type === "string") {
      return JSON.stringify(node.normalize("NFC"));
    }
    if (type === "undefined" || type === "function" || type === "symbol" || type === "bigint") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
        `Tipo não canonicalizável rejeitado em JCS: ${type}`,
      );
    }
    if (seen.has(node)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
        "Referência circular rejeitada em JCS.",
      );
    }
    seen.add(node);
    try {
      if (Array.isArray(node)) {
        const items = [];
        for (let i = 0; i < node.length; i += 1) {
          if (!(i in node) || node[i] === undefined) {
            throw new TrustLayerError(
              REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
              `Elemento undefined ou esparso no índice ${i} rejeitado em JCS.`,
            );
          }
          items.push(serialize(node[i]));
        }
        return `[${items.join(",")}]`;
      }

      const proto = Object.getPrototypeOf(node);
      if (proto !== Object.prototype && proto !== null) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
          "Somente objetos planos são permitidos em JCS.",
        );
      }

      const rawKeys = Object.keys(node);
      const normalizedEntries = [];
      const seenNormalizedKeys = new Set();

      for (const rawKey of rawKeys) {
        const val = node[rawKey];
        if (val === undefined) {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
            `Propriedade com valor undefined rejeitada em JCS: ${rawKey}`,
          );
        }
        const normKey = rawKey.normalize("NFC");
        if (seenNormalizedKeys.has(normKey)) {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_DUPLICATE_KEY,
            `Colisão de chave após normalização NFC em JCS: ${normKey}`,
          );
        }
        seenNormalizedKeys.add(normKey);
        normalizedEntries.push([normKey, val]);
      }

      normalizedEntries.sort((a, b) => compareUtf16CodeUnits(a[0], b[0]));

      const parts = normalizedEntries.map(([k, v]) => `${JSON.stringify(k)}:${serialize(v)}`);
      return `{${parts.join(",")}}`;
    } finally {
      seen.delete(node);
    }
  }

  return serialize(value);
}

/**
 * Faz o parse estrito de um objeto JSON rejeitando chaves duplicadas em qualquer nível de aninhamento.
 *
 * @param {string} rawJson
 * @returns {Record<string, unknown>}
 */
export function parseStrictJsonObject(rawJson) {
  if (typeof rawJson !== "string") {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_JSON,
      "Entrada JSON deve ser uma string.",
    );
  }

  let index = 0;
  const length = rawJson.length;

  function skipWhitespace() {
    while (index < length) {
      const ch = rawJson.charCodeAt(index);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        index += 1;
      } else {
        break;
      }
    }
  }

  function failInvalid(msg) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_JSON,
      `${msg} (posição ${index})`,
    );
  }

  function parseString() {
    if (rawJson[index] !== '"') {
      failInvalid("Esperado início de string '\"'");
    }
    index += 1;
    let out = "";
    while (index < length) {
      const ch = rawJson[index];
      const code = rawJson.charCodeAt(index);
      if (ch === '"') {
        index += 1;
        return out;
      }
      if (code < 0x20) {
        failInvalid("Caractere de controle não escapado em string JSON");
      }
      if (ch === "\\") {
        index += 1;
        if (index >= length) {
          failInvalid("Escape incompleto em string JSON");
        }
        const esc = rawJson[index];
        index += 1;
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = rawJson.slice(index, index + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
              failInvalid("Sequência \\uXXXX inválida em string JSON");
            }
            out += String.fromCharCode(parseInt(hex, 16));
            index += 4;
            break;
          }
          default:
            failInvalid(`Sequência de escape inválida: \\${esc}`);
        }
      } else {
        out += ch;
        index += 1;
      }
    }
    failInvalid("String JSON não terminada");
  }

  function parseNumber() {
    const start = index;
    if (rawJson[index] === "-") {
      index += 1;
    }
    if (index >= length) {
      failInvalid("Número JSON incompleto");
    }
    if (rawJson[index] === "0") {
      index += 1;
    } else if (rawJson[index] >= "1" && rawJson[index] <= "9") {
      while (index < length && rawJson[index] >= "0" && rawJson[index] <= "9") {
        index += 1;
      }
    } else {
      failInvalid("Dígito inválido em número JSON");
    }
    if (rawJson[index] === ".") {
      index += 1;
      if (index >= length || rawJson[index] < "0" || rawJson[index] > "9") {
        failInvalid("Fração inválida em número JSON");
      }
      while (index < length && rawJson[index] >= "0" && rawJson[index] <= "9") {
        index += 1;
      }
    }
    if (rawJson[index] === "e" || rawJson[index] === "E") {
      index += 1;
      if (rawJson[index] === "+" || rawJson[index] === "-") {
        index += 1;
      }
      if (index >= length || rawJson[index] < "0" || rawJson[index] > "9") {
        failInvalid("Expoente inválido em número JSON");
      }
      while (index < length && rawJson[index] >= "0" && rawJson[index] <= "9") {
        index += 1;
      }
    }
    const num = Number(rawJson.slice(start, index));
    if (!Number.isFinite(num)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
        "Número JSON fora do intervalo finito IEEE 754.",
      );
    }
    return Object.is(num, -0) ? 0 : num;
  }

  function parseArray() {
    index += 1; // '['
    skipWhitespace();
    const arr = [];
    if (rawJson[index] === "]") {
      index += 1;
      return arr;
    }
    while (true) {
      skipWhitespace();
      arr.push(parseValue());
      skipWhitespace();
      if (rawJson[index] === ",") {
        index += 1;
        continue;
      }
      if (rawJson[index] === "]") {
        index += 1;
        return arr;
      }
      failInvalid("Esperado ',' ou ']' em array JSON");
    }
  }

  function parseObject() {
    index += 1; // '{'
    skipWhitespace();
    const obj = {};
    const seenKeys = new Set();
    const seenNfcKeys = new Set();
    if (rawJson[index] === "}") {
      index += 1;
      return obj;
    }
    while (true) {
      skipWhitespace();
      if (rawJson[index] !== '"') {
        failInvalid("Esperada chave string em objeto JSON");
      }
      const key = parseString();
      const nfcKey = key.normalize("NFC");
      if (seenKeys.has(key) || seenNfcKeys.has(nfcKey)) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_DUPLICATE_KEY,
          `Chave duplicada rejeitada no parser JSON estrito: ${key}`,
          { key },
        );
      }
      seenKeys.add(key);
      seenNfcKeys.add(nfcKey);
      skipWhitespace();
      if (rawJson[index] !== ":") {
        failInvalid("Esperado ':' após chave em objeto JSON");
      }
      index += 1;
      skipWhitespace();
      const val = parseValue();
      Object.defineProperty(obj, key, {
        value: val,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      skipWhitespace();
      if (rawJson[index] === ",") {
        index += 1;
        continue;
      }
      if (rawJson[index] === "}") {
        index += 1;
        return obj;
      }
      failInvalid("Esperado ',' ou '}' em objeto JSON");
    }
  }

  function parseValue() {
    skipWhitespace();
    if (index >= length) {
      failInvalid("Fim inesperado do JSON");
    }
    const ch = rawJson[index];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "-" || (ch >= "0" && ch <= "9")) return parseNumber();
    if (rawJson.startsWith("true", index)) {
      index += 4;
      return true;
    }
    if (rawJson.startsWith("false", index)) {
      index += 5;
      return false;
    }
    if (rawJson.startsWith("null", index)) {
      index += 4;
      return null;
    }
    failInvalid(`Token inesperado '${ch}' em JSON`);
  }

  skipWhitespace();
  if (rawJson[index] !== "{") {
    failInvalid("Raiz JSON deve ser um objeto");
  }
  const result = parseObject();
  skipWhitespace();
  if (index !== length) {
    failInvalid("Caracteres excedentes após o objeto JSON");
  }
  return result;
}

/**
 * Calcula `SHA-256("ARKHE-AGI-BROWSER-ACTION-v0.1:" + JCS(action))` em hexadecimal minúsculo.
 *
 * @param {Record<string, unknown>} action
 * @returns {string}
 */
export function computeActionHash(action) {
  if (!action || typeof action !== "object" || Array.isArray(action)) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE,
      "Ação deve ser um objeto JSON plano para cálculo de action_hash.",
    );
  }
  return sha256Hex(`${DOMAIN_SEPARATORS.ACTION}${canonicalizeJcs(action)}`);
}

/* -------------------------------------------------------------------------- */
/* 2. Identidade (PrincipalIdentity, AgentIdentity — AB-M19)                  */
/* -------------------------------------------------------------------------- */

/**
 * Identidade criptográfica de um principal humano ou autoridade (AB-M19).
 */
export class PrincipalIdentity {
  /**
   * @param {object} params
   */
  constructor(params) {
    if (!params || typeof params !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        "Parâmetros de PrincipalIdentity ausentes.",
      );
    }
    const { principal_id, role, signature_alg, key_id = null, attestation_signature } = params;
    if (
      typeof principal_id !== "string" ||
      principal_id.length === 0 ||
      typeof role !== "string" ||
      role.length === 0 ||
      typeof signature_alg !== "string" ||
      typeof attestation_signature !== "string" ||
      attestation_signature.length === 0
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        "PrincipalIdentity incompleta ou sem assinatura válida.",
      );
    }
    this.principal_id = principal_id;
    this.role = role;
    this.signature_alg = signature_alg;
    this.key_id = key_id;
    this.attestation_signature = attestation_signature;
    Object.freeze(this);
  }

  /**
   * Cria e assina criptograficamente uma identidade de principal.
   * @param {object} params
   * @returns {PrincipalIdentity}
   */
  static create({ principal_id, role, signature_alg, key_id = null, privateKey, secretKey }) {
    const statement = {
      kind: "PRINCIPAL",
      principal_id,
      role,
      signature_alg,
      key_id,
    };
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.IDENTITY}${canonicalizeJcs(statement)}`, "utf8");
    const attestation_signature = signPreimage(signature_alg, preimage, { privateKey, secretKey });
    return new PrincipalIdentity({
      principal_id,
      role,
      signature_alg,
      key_id,
      attestation_signature,
    });
  }

  /**
   * Verifica criptograficamente a identidade (Ed25519 ou HMAC-SHA256).
   * Lança `TrustLayerError(REJECTED_FORGED_IDENTITY)` se forjada ou inválida.
   * @param {{ publicKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
   * @returns {true}
   */
  verify(keyMaterial) {
    const statement = {
      kind: "PRINCIPAL",
      principal_id: this.principal_id,
      role: this.role,
      signature_alg: this.signature_alg,
      key_id: this.key_id,
    };
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.IDENTITY}${canonicalizeJcs(statement)}`, "utf8");
    const ok = verifyPreimageConstantTime(
      this.signature_alg,
      preimage,
      this.attestation_signature,
      keyMaterial,
    );
    if (!ok) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        `Identidade de principal inválida ou forjada: ${this.principal_id}`,
        { principal_id: this.principal_id },
      );
    }
    return true;
  }

  /**
   * Assina um payload arbitrário sob a identidade do principal.
   * @param {Buffer|string} payload
   * @param {{ privateKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
   * @returns {string}
   */
  sign(payload, keyMaterial) {
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
    return signPreimage(this.signature_alg, buf, keyMaterial);
  }
}

/**
 * Identidade criptográfica de um agente delegado por um principal (AB-M19).
 */
export class AgentIdentity {
  /**
   * @param {object} params
   */
  constructor(params) {
    if (!params || typeof params !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        "Parâmetros de AgentIdentity ausentes.",
      );
    }
    const {
      agent_id,
      principal_id,
      session_id,
      signature_alg,
      key_id = null,
      delegation_signature,
    } = params;
    if (
      typeof agent_id !== "string" ||
      agent_id.length === 0 ||
      typeof principal_id !== "string" ||
      principal_id.length === 0 ||
      typeof session_id !== "string" ||
      session_id.length === 0 ||
      typeof signature_alg !== "string" ||
      typeof delegation_signature !== "string" ||
      delegation_signature.length === 0
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        "AgentIdentity incompleta ou sem assinatura de delegação válida.",
      );
    }
    this.agent_id = agent_id;
    this.principal_id = principal_id;
    this.session_id = session_id;
    this.signature_alg = signature_alg;
    this.key_id = key_id;
    this.delegation_signature = delegation_signature;
    Object.freeze(this);
  }

  /**
   * Cria e assina criptograficamente uma identidade de agente.
   * @param {object} params
   * @returns {AgentIdentity}
   */
  static create({
    agent_id,
    principal_id,
    session_id,
    signature_alg,
    key_id = null,
    privateKey,
    secretKey,
  }) {
    const statement = {
      kind: "AGENT",
      agent_id,
      principal_id,
      session_id,
      signature_alg,
      key_id,
    };
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.IDENTITY}${canonicalizeJcs(statement)}`, "utf8");
    const delegation_signature = signPreimage(signature_alg, preimage, { privateKey, secretKey });
    return new AgentIdentity({
      agent_id,
      principal_id,
      session_id,
      signature_alg,
      key_id,
      delegation_signature,
    });
  }

  /**
   * Verifica criptograficamente a delegação da identidade do agente.
   * Lança `TrustLayerError(REJECTED_FORGED_IDENTITY)` se forjada ou inválida.
   * @param {{ publicKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
   * @returns {true}
   */
  verify(keyMaterial) {
    const statement = {
      kind: "AGENT",
      agent_id: this.agent_id,
      principal_id: this.principal_id,
      session_id: this.session_id,
      signature_alg: this.signature_alg,
      key_id: this.key_id,
    };
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.IDENTITY}${canonicalizeJcs(statement)}`, "utf8");
    const ok = verifyPreimageConstantTime(
      this.signature_alg,
      preimage,
      this.delegation_signature,
      keyMaterial,
    );
    if (!ok) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_FORGED_IDENTITY,
        `Identidade de agente inválida ou forjada: ${this.agent_id}`,
        { agent_id: this.agent_id },
      );
    }
    return true;
  }

  /**
   * Assina um payload arbitrário sob a identidade do agente.
   * @param {Buffer|string} payload
   * @param {{ privateKey?: crypto.KeyObject|string|Buffer, secretKey?: string|Buffer }} keyMaterial
   * @returns {string}
   */
  sign(payload, keyMaterial) {
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
    return signPreimage(this.signature_alg, buf, keyMaterial);
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Capability Token & Registry — ABSC-CAPABILITY-C14N-1 (AB-M20)           */
/* -------------------------------------------------------------------------- */

const VALID_RECONCILIATION_POLICIES_SET = new Set(Object.values(RECONCILIATION_POLICIES));

/**
 * Codifica um campo TLV canônico `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`
 * conforme `ABSC-CAPABILITY-C14N-1`.
 * @param {number} fieldNumber
 * @param {Buffer|Uint8Array} valueBytes
 * @returns {Buffer}
 */
function encodeCapabilityTlv(fieldNumber, valueBytes) {
  const payload = Buffer.isBuffer(valueBytes)
    ? valueBytes
    : Buffer.from(valueBytes.buffer, valueBytes.byteOffset, valueBytes.byteLength);
  const header = Buffer.alloc(6);
  header.writeUInt16BE(fieldNumber, 0);
  header.writeUInt32BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

/**
 * Converte hex estrito ou Buffer/Uint8Array em Buffer de tamanho exato.
 * @param {unknown} value
 * @param {number} expectedBytes
 * @param {string} fieldName
 * @returns {Buffer}
 */
function parseCapabilityExactBytes(value, expectedBytes, fieldName) {
  let buf = null;
  if (Buffer.isBuffer(value)) {
    buf = Buffer.from(value);
  } else if (value instanceof Uint8Array) {
    buf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  } else {
    buf = strictHexToBuffer(value);
  }
  if (!buf || buf.length !== expectedBytes) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_SCHEMA,
      `Campo "${fieldName}" deve conter exatamente ${expectedBytes} bytes canônicos em ABSC-CAPABILITY-C14N-1.`,
      { field: fieldName, expected_bytes: expectedBytes },
    );
  }
  return buf;
}

/**
 * Extrai e valida os 27 campos canônicos de `ABSC-CAPABILITY-C14N-1`, retornando
 * os campos normalizados, o pré-imagem binário TLV e o digest `SHA256(preimage)`.
 * @param {Record<string, unknown>} rawFields
 * @returns {{ normalized: Record<string, unknown>, preimage: Buffer, digest: Buffer }}
 */
function encodeUnifiedCapabilityC14n(rawFields) {
  if (!rawFields || typeof rawFields !== "object" || Array.isArray(rawFields)) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_SCHEMA,
      "Capability Token ABSC-CAPABILITY-C14N-1 deve ser um objeto plano com 27 campos.",
    );
  }

  for (const def of ABSC_CAPABILITY_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(rawFields, def.name) || rawFields[def.name] === undefined) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        `Campo obrigatório ausente no Capability Token ABSC-CAPABILITY-C14N-1: ${def.name}`,
        { field: def.name, field_number: def.number },
      );
    }
  }

  if (
    typeof rawFields.token_id === "string" &&
    typeof rawFields.nonce === "string" &&
    constantTimeEqualStrings(rawFields.token_id.toLowerCase(), rawFields.nonce.toLowerCase())
  ) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_SCHEMA,
      "Violação ABSC-CAPABILITY-C14N-1: proibido token_id == nonce.",
    );
  }

  const tlvBuffers = [];
  const normalized = {};

  for (const def of ABSC_CAPABILITY_FIELDS) {
    const rawVal = rawFields[def.name];
    let valueBytes;

    switch (def.encoding) {
      case "bytes16": {
        const buf = parseCapabilityExactBytes(rawVal, 16, def.name);
        valueBytes = buf;
        normalized[def.name] = buf.toString("hex");
        break;
      }
      case "bytes32": {
        const buf = parseCapabilityExactBytes(rawVal, 32, def.name);
        valueBytes = buf;
        normalized[def.name] = buf.toString("hex");
        break;
      }
      case "hex64_utf8": {
        let hexStr;
        if (Buffer.isBuffer(rawVal) || rawVal instanceof Uint8Array) {
          hexStr = parseCapabilityExactBytes(rawVal, 32, def.name).toString("hex");
        } else if (typeof rawVal === "string" && HEX_64_REGEX.test(rawVal.toLowerCase())) {
          hexStr = rawVal.toLowerCase();
        } else {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            "action_hash deve ser um SHA-256 hexadecimal de 64 caracteres.",
            { field: def.name },
          );
        }
        valueBytes = Buffer.from(hexStr, "utf8");
        normalized[def.name] = hexStr;
        break;
      }
      case "u64be": {
        const min = def.name === "navigation_generation" || def.name === "max_uses" ? 1 : 0;
        if (typeof rawVal !== "number" || !Number.isSafeInteger(rawVal) || rawVal < min) {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            `Campo numérico inválido no Capability Token: ${def.name} (deve ser inteiro seguro >= ${min}).`,
            { field: def.name, min },
          );
        }
        const out = Buffer.alloc(8);
        out.writeBigUInt64BE(BigInt(rawVal), 0);
        valueBytes = out;
        normalized[def.name] = rawVal;
        break;
      }
      case "id_utf8": {
        if (typeof rawVal === "number") {
          if (!Number.isSafeInteger(rawVal) || rawVal < 0) {
            throw new TrustLayerError(
              REJECTION_CODES.REJECTED_INVALID_SCHEMA,
              `Identificador numérico inválido no Capability Token: ${def.name}`,
              { field: def.name },
            );
          }
          valueBytes = Buffer.from(String(rawVal), "utf8");
          normalized[def.name] = rawVal;
        } else if (typeof rawVal === "string" && rawVal.trim().length > 0) {
          const normStr = rawVal.normalize("NFC");
          valueBytes = Buffer.from(normStr, "utf8");
          normalized[def.name] = normStr;
        } else {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            `Campo identificador inválido no Capability Token: ${def.name}`,
            { field: def.name },
          );
        }
        break;
      }
      case "utf8_optional": {
        if (typeof rawVal !== "string") {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            `Campo "${def.name}" deve ser string em ABSC-CAPABILITY-C14N-1.`,
            { field: def.name },
          );
        }
        const normStr = rawVal.normalize("NFC");
        valueBytes = Buffer.from(normStr, "utf8");
        normalized[def.name] = normStr;
        break;
      }
      case "utf8":
      default: {
        if (typeof rawVal !== "string" || rawVal.trim().length === 0) {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            `Campo string inválido no Capability Token: ${def.name}`,
            { field: def.name },
          );
        }
        const normStr = rawVal.normalize("NFC");
        if (def.name === "reconciliation_policy" && !VALID_RECONCILIATION_POLICIES_SET.has(normStr)) {
          throw new TrustLayerError(
            REJECTION_CODES.REJECTED_INVALID_SCHEMA,
            `reconciliation_policy inválida no Capability Token: ${normStr}`,
            { field: def.name },
          );
        }
        valueBytes = Buffer.from(normStr, "utf8");
        normalized[def.name] = normStr;
        break;
      }
    }

    tlvBuffers.push(encodeCapabilityTlv(def.number, valueBytes));
  }

  if (normalized.expires_at_ms <= normalized.issued_at_ms) {
    throw new TrustLayerError(
      REJECTION_CODES.REJECTED_INVALID_SCHEMA,
      "Janela temporal issued_at_ms/expires_at_ms inválida no Capability Token.",
    );
  }

  const preimage = Buffer.concat([CAPABILITY_DOMAIN_SEPARATOR, ...tlvBuffers]);
  const digest = crypto.createHash("sha256").update(preimage).digest();
  return { normalized, preimage, digest };
}

/**
 * Extrai os 8 campos de `target_binding` a partir de um Capability Token unificado `ABSC-CAPABILITY-C14N-1`.
 * @param {Record<string, unknown>} token
 * @returns {Record<string, unknown>}
 */
function extractTargetBindingFromCapability(token) {
  const src = token && typeof token.fields === "object" && token.fields !== null ? token.fields : token;
  return {
    browser_family: String(src.browser_family ?? ""),
    profile_id: String(src.profile_id ?? ""),
    window_id: String(src.window_id ?? ""),
    tab_id: String(src.tab_id ?? ""),
    frame_id: String(src.frame_id ?? ""),
    origin: String(src.origin ?? ""),
    resource_url: String(src.resource_url ?? ""),
    navigation_generation: src.navigation_generation,
  };
}

/**
 * Registro e validador de Capability Tokens no esquema unificado `ABSC-CAPABILITY-C14N-1`
 * (27 campos TLV + separador `"ARKHE-AGI-BROWSER/CAPABILITY/v1\0"`), com anti-replay, TTL,
 * `max_uses` e revogação imediata (AB-M20).
 */
export class CapabilityRegistry {
  /**
   * @param {{ signature_alg?: string, privateKey?: any, publicKey?: any, secretKey?: any, issuer_id?: string, audience_id?: string, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        "Opções de CapabilityRegistry são obrigatórias.",
      );
    }
    this.signature_alg = options.signature_alg ?? SIGNATURE_ALGORITHMS.HMAC_SHA256;
    this.issuer_id = options.issuer_id ?? "arkhe-capability-issuer";
    this.audience_id = options.audience_id ?? "arkhe-agi-browser-runtime";
    this._privateKey = options.privateKey ?? null;
    this._publicKey = options.publicKey ?? null;
    this._secretKey = options.secretKey ?? null;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._revoked = new Map();
    this._usesByCapability = new Map();
    this._usedNonces = new Map();
    this._usedInvocationNonces = new Set();
  }

  /**
   * Emite um Capability Token assinado conforme `ABSC-CAPABILITY-C14N-1`:
   * `DOMAIN_SEPARATOR("ARKHE-AGI-BROWSER/CAPABILITY/v1\0") || TLV(1..27)` e assinatura sobre `SHA256(preimage)`.
   * @param {object} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  issue(params) {
    if (!params || typeof params !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        "Parâmetros de emissão de Capability Token ausentes.",
      );
    }
    const now = this._clock();
    const binding =
      params.target_binding && typeof params.target_binding === "object"
        ? params.target_binding
        : {};
    const tokenId = params.token_id ?? crypto.randomBytes(16).toString("hex");
    const nonce = params.nonce ?? crypto.randomBytes(32).toString("hex");
    const approvalRefStr =
      typeof params.approval_ref === "string"
        ? params.approval_ref
        : params.approval_ref && typeof params.approval_ref === "object" && typeof params.approval_ref.approval_id === "string"
          ? params.approval_ref.approval_id
          : "";

    const rawFields = {
      token_version: params.token_version ?? "0.1",
      token_id: tokenId,
      nonce,
      issuer_id: params.issuer_id ?? this.issuer_id,
      audience_id: params.audience_id ?? this.audience_id,
      principal_id: params.principal_id,
      agent_id: params.agent_id,
      session_id: params.session_id,
      task_id: params.task_id,
      action_type: params.action_type,
      action_hash: params.action_hash,
      browser_family: params.browser_family ?? binding.browser_family,
      profile_id: params.profile_id ?? binding.profile_id,
      window_id: params.window_id ?? binding.window_id,
      tab_id: params.tab_id ?? binding.tab_id,
      frame_id: params.frame_id ?? binding.frame_id,
      origin: params.origin ?? binding.origin,
      resource_url: params.resource_url ?? binding.resource_url,
      navigation_generation: params.navigation_generation ?? binding.navigation_generation,
      issued_at_ms: params.issued_at_ms ?? now,
      expires_at_ms: params.expires_at_ms ?? now + (params.ttl_ms ?? 60_000),
      max_uses: params.max_uses ?? 1,
      idempotency_key: params.idempotency_key ?? `idem_${typeof tokenId === "string" ? tokenId : Buffer.from(tokenId).toString("hex")}`,
      reconciliation_policy: params.reconciliation_policy ?? RECONCILIATION_POLICIES.AT_MOST_ONCE,
      approval_ref: approvalRefStr,
      policy_version: params.policy_version ?? "v0.1",
      risk_class: params.risk_class ?? "STANDARD",
    };

    const { normalized, digest } = encodeUnifiedCapabilityC14n(rawFields);
    const sigAlg = params.signature_alg ?? this.signature_alg;
    const signature = signPreimage(sigAlg, digest, {
      privateKey: this._privateKey,
      secretKey: this._secretKey,
    });

    return deepFreeze({
      ...normalized,
      fields: { ...normalized },
      preimage_sha256: digest.toString("hex"),
      signature_alg: sigAlg,
      signature,
    });
  }

  /**
   * Extrai os 27 campos canônicos de um token (suportando envelope `{ fields, signature }`
   * ou objeto plano com os 27 campos) e detecta qualquer divergência entre topo e `fields`.
   * @param {Record<string, unknown>} token
   * @returns {{ fields: Record<string, unknown>, normalized: Record<string, unknown>, digest: Buffer }}
   */
  _extractAndValidateTokenFields(token) {
    if (!token || typeof token !== "object" || Array.isArray(token)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        "Capability Token deve ser um objeto.",
      );
    }
    if (typeof token.signature !== "string" || token.signature.length === 0) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        "Assinatura ausente no Capability Token.",
      );
    }

    const hasTopLevel = Object.prototype.hasOwnProperty.call(token, "token_id");
    const hasFieldsEnvelope = token.fields && typeof token.fields === "object" && !Array.isArray(token.fields);

    const candidate = {};
    for (const def of ABSC_CAPABILITY_FIELDS) {
      if (hasTopLevel) {
        candidate[def.name] = token[def.name];
        if (hasFieldsEnvelope && Object.prototype.hasOwnProperty.call(token.fields, def.name)) {
          if (String(token[def.name]) !== String(token.fields[def.name])) {
            throw new TrustLayerError(
              REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
              `Adulteração detectada entre campo de topo e envelope fields em "${def.name}".`,
              { field: def.name },
            );
          }
        }
      } else if (hasFieldsEnvelope) {
        candidate[def.name] = token.fields[def.name];
      }
    }

    const { normalized, digest } = encodeUnifiedCapabilityC14n(candidate);
    if (token.preimage_sha256 !== undefined) {
      if (!constantTimeEqualStrings(String(token.preimage_sha256).toLowerCase(), digest.toString("hex"))) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
          "preimage_sha256 informado diverge do SHA256(preimage) recomputado.",
        );
      }
    }
    return { fields: candidate, normalized, digest };
  }

  /**
   * Verifica assinatura em tempo constante sobre `SHA256(TLV_preimage)`, schema de 27 campos,
   * revogação, TTL, nonce e `max_uses` sem consumir uso.
   * @param {Record<string, unknown>} token
   * @param {{ nowMs?: number, invocation_nonce?: string }} [context]
   * @returns {{ valid: true, token_id: string, capability_id: string, remaining_uses: number }}
   */
  verify(token, context = {}) {
    const { normalized, digest } = this._extractAndValidateTokenFields(token);
    const sigAlg = token.signature_alg ?? this.signature_alg;

    const sigOk = verifyPreimageConstantTime(sigAlg, digest, token.signature, {
      publicKey: this._publicKey,
      secretKey: this._secretKey,
    });
    if (!sigOk) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SIGNATURE,
        `Assinatura inválida no Capability Token: ${normalized.token_id}`,
        { token_id: normalized.token_id },
      );
    }

    if (this._revoked.has(normalized.token_id)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_REVOKED_CAPABILITY,
        `Capability Token revogado: ${normalized.token_id}`,
        { token_id: normalized.token_id, reason: this._revoked.get(normalized.token_id) },
      );
    }

    const now = context.nowMs ?? this._clock();
    if (now < normalized.issued_at_ms || now >= normalized.expires_at_ms) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_EXPIRED_CAPABILITY,
        `Capability Token expirado ou ainda não válido: ${normalized.token_id}`,
        {
          token_id: normalized.token_id,
          now,
          issued_at_ms: normalized.issued_at_ms,
          expires_at_ms: normalized.expires_at_ms,
        },
      );
    }

    const nonceOwner = this._usedNonces.get(normalized.nonce);
    if (nonceOwner !== undefined) {
      if (normalized.max_uses === 1 || nonceOwner !== normalized.token_id) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_REPLAY,
          `Replay detectado para nonce do Capability Token: ${normalized.nonce}`,
          { token_id: normalized.token_id, nonce: normalized.nonce },
        );
      }
    }

    if (context.invocation_nonce && this._usedInvocationNonces.has(context.invocation_nonce)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_REPLAY,
        `Replay detectado para invocation_nonce: ${context.invocation_nonce}`,
        { token_id: normalized.token_id, invocation_nonce: context.invocation_nonce },
      );
    }

    const uses = this._usesByCapability.get(normalized.token_id) ?? 0;
    if (uses >= normalized.max_uses) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_MAX_USES_EXCEEDED,
        `Limite max_uses atingido para Capability Token: ${normalized.token_id}`,
        { token_id: normalized.token_id, uses, max_uses: normalized.max_uses },
      );
    }

    return {
      valid: true,
      token_id: normalized.token_id,
      capability_id: normalized.token_id,
      remaining_uses: normalized.max_uses - uses,
    };
  }

  /**
   * Verifica e consome atomicamente um uso do token e registra o `nonce` contra replay.
   * @param {Record<string, unknown>} token
   * @param {{ nowMs?: number, invocation_nonce?: string }} [context]
   * @returns {{ consumed: true, token_id: string, capability_id: string, uses: number, remaining_uses: number }}
   */
  consume(token, context = {}) {
    const verified = this.verify(token, context);
    const tokenId = verified.token_id;
    const src = token.fields ?? token;
    const nextUses = (this._usesByCapability.get(tokenId) ?? 0) + 1;
    this._usesByCapability.set(tokenId, nextUses);
    this._usedNonces.set(String(src.nonce).toLowerCase(), tokenId);
    if (context.invocation_nonce) {
      this._usedInvocationNonces.add(context.invocation_nonce);
    }
    return {
      consumed: true,
      token_id: tokenId,
      capability_id: tokenId,
      uses: nextUses,
      remaining_uses: src.max_uses - nextUses,
    };
  }

  /**
   * Revoga imediatamente um `token_id`.
   * @param {string} tokenId
   * @param {string} [reason]
   * @returns {void}
   */
  revoke(tokenId, reason = "REVOKED") {
    if (typeof tokenId !== "string" || tokenId.length === 0) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_UNKNOWN_CAPABILITY,
        "token_id inválido para revogação.",
      );
    }
    this._revoked.set(tokenId.toLowerCase(), String(reason));
  }

  /**
   * Consulta se um `token_id` foi revogado.
   * @param {string} tokenId
   * @returns {boolean}
   */
  isRevoked(tokenId) {
    if (typeof tokenId !== "string" || tokenId.length === 0) {
      return false;
    }
    return this._revoked.has(tokenId.toLowerCase());
  }
}

/* -------------------------------------------------------------------------- */
/* 4. Binding Estrito & ScopeValidator (ScopeValidator — AB-M21)              */
/* -------------------------------------------------------------------------- */

/**
 * Validador de binding estrito de aba/frame/origem e geração de navegação (AB-M21).
 */
export class ScopeValidator {
  /**
   * @param {{ allowFileOrigin?: boolean, allowedFilePrefixes?: string[] }} [options]
   */
  constructor(options = {}) {
    this.allowFileOrigin = Boolean(options.allowFileOrigin);
    this.allowedFilePrefixes = Array.isArray(options.allowedFilePrefixes)
      ? [...options.allowedFilePrefixes]
      : [];
  }

  /**
   * Valida estrutura, esquema e origem segura de um `target_binding`.
   * @param {Record<string, unknown>} targetBinding
   * @returns {true}
   */
  validateTargetBinding(targetBinding) {
    if (!targetBinding || typeof targetBinding !== "object" || Array.isArray(targetBinding)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_SCOPE_MISMATCH,
        "target_binding ausente ou inválido.",
      );
    }

    for (const field of TARGET_BINDING_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(targetBinding, field) || targetBinding[field] === undefined) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_SCOPE_MISMATCH,
          `Campo obrigatório ausente em target_binding: ${field}`,
          { field },
        );
      }
    }

    const stringFields = ["browser_family", "profile_id", "window_id", "tab_id", "frame_id", "origin", "resource_url"];
    for (const field of stringFields) {
      if (typeof targetBinding[field] !== "string" || targetBinding[field].trim().length === 0) {
        throw new TrustLayerError(
          field === "origin"
            ? REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN
            : REJECTION_CODES.REJECTED_SCOPE_MISMATCH,
          `Campo inválido em target_binding: ${field}`,
          { field },
        );
      }
    }

    if (
      typeof targetBinding.navigation_generation !== "number" ||
      !Number.isSafeInteger(targetBinding.navigation_generation) ||
      targetBinding.navigation_generation < 0
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
        "navigation_generation deve ser inteiro não negativo.",
      );
    }

    const originStr = targetBinding.origin.trim();
    if (originStr.toLowerCase() === "null") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
        "Origem opaca 'null' é proibida.",
        { origin: originStr },
      );
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(targetBinding.resource_url);
    } catch {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
        `resource_url malformada: ${targetBinding.resource_url}`,
      );
    }

    const scheme = parsedUrl.protocol.toLowerCase();
    if (DANGEROUS_SCHEMES.has(scheme)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
        `Esquema perigoso rejeitado: ${scheme}`,
        { scheme, resource_url: targetBinding.resource_url },
      );
    }

    if (scheme === "file:") {
      if (!this.allowFileOrigin) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
          "Esquema file: rejeitado sem permissão explícita.",
          { resource_url: targetBinding.resource_url },
        );
      }
      if (
        this.allowedFilePrefixes.length > 0 &&
        !this.allowedFilePrefixes.some((prefix) => targetBinding.resource_url.startsWith(prefix))
      ) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
          "URL file: fora dos prefixos permitidos.",
          { resource_url: targetBinding.resource_url },
        );
      }
      if (originStr !== "file://") {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
          "Origem de file: deve corresponder explicitamente a 'file://'.",
          { origin: originStr },
        );
      }
      return true;
    }

    if (scheme !== "https:" && scheme !== "http:") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
        `Esquema não permitido: ${scheme}`,
        { scheme },
      );
    }

    if (parsedUrl.origin === "null") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_OPAQUE_OR_DANGEROUS_ORIGIN,
        "Origem derivada da URL é opaca ('null').",
      );
    }

    if (parsedUrl.origin !== originStr) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
        `Divergência entre origin (${originStr}) e resource_url (${parsedUrl.origin}).`,
        { origin: originStr, derived_origin: parsedUrl.origin },
      );
    }

    return true;
  }

  /**
   * Valida correspondência estrita entre o `target_binding` autorizado e o contexto ao vivo do navegador.
   * @param {Record<string, unknown>} authorizedBinding
   * @param {Record<string, unknown>} liveContext
   * @returns {true}
   */
  validateBinding(authorizedBinding, liveContext) {
    this.validateTargetBinding(authorizedBinding);
    this.validateTargetBinding(liveContext);

    if (authorizedBinding.origin !== liveContext.origin) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_ORIGIN_MISMATCH,
        `Drift de origem detectado: esperado ${authorizedBinding.origin}, observado ${liveContext.origin}.`,
        { expected: authorizedBinding.origin, observed: liveContext.origin },
      );
    }

    if (authorizedBinding.navigation_generation !== liveContext.navigation_generation) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_NAVIGATION_GENERATION_DRIFT,
        `Drift de navigation_generation detectado: esperado ${authorizedBinding.navigation_generation}, observado ${liveContext.navigation_generation}.`,
        {
          expected: authorizedBinding.navigation_generation,
          observed: liveContext.navigation_generation,
        },
      );
    }

    const strictFields = ["browser_family", "profile_id", "window_id", "tab_id", "frame_id"];
    for (const field of strictFields) {
      if (authorizedBinding[field] !== liveContext[field]) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_SCOPE_MISMATCH,
          `Drift de binding detectado em ${field}: esperado ${authorizedBinding[field]}, observado ${liveContext[field]}.`,
          { field, expected: authorizedBinding[field], observed: liveContext[field] },
        );
      }
    }

    return true;
  }
}

/* -------------------------------------------------------------------------- */
/* 5. PolicyEngine fail-closed (PolicyEngine — AB-M22)                        */
/* -------------------------------------------------------------------------- */

/**
 * Motor de políticas fail-closed com segregação estrita de conteúdo externo não confiável (AB-M22).
 */
export class PolicyEngine {
  /**
   * @param {{ policy_version?: string }} [options]
   */
  constructor(options = {}) {
    this.policy_version = options.policy_version ?? "v0.1";
    this._rules = [];
  }

  /**
   * Registra uma regra de política proveniente exclusivamente de `SYSTEM_POLICY`.
   * @param {{ id: string, source: string, action_types?: string[], origins?: string[], decision: string, condition?: (req: any) => boolean }} rule
   * @returns {void}
   */
  registerRule(rule) {
    if (!rule || typeof rule !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_POLICY_DENY,
        "Regra de política inválida.",
      );
    }
    if (rule.source !== TRUST_SOURCES.SYSTEM_POLICY) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_UNTRUSTED_DIRECTIVE,
        `Somente SYSTEM_POLICY pode registrar regras (recebido: ${String(rule.source)}).`,
        { source: rule.source },
      );
    }
    if (
      typeof rule.id !== "string" ||
      rule.id.length === 0 ||
      !Object.values(POLICY_DECISIONS).includes(rule.decision)
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_POLICY_DENY,
        "Regra de política exige id válido e decision em POLICY_DECISIONS.",
      );
    }
    this._rules.push(Object.freeze({ ...rule }));
  }

  /**
   * Avalia uma solicitação de ação em modo fail-closed.
   * @param {{ source: string, action_type: string, target_binding?: Record<string, unknown>, action?: Record<string, unknown>, directives?: Array<{ source: string }> }} request
   * @returns {{ decision: string, reason_code: string, policy_version: string, matched_rule_id: string|null }}
   */
  evaluate(request) {
    try {
      if (!request || typeof request !== "object") {
        return {
          decision: POLICY_DECISIONS.DENY,
          reason_code: REJECTION_CODES.REJECTED_POLICY_DENY,
          policy_version: this.policy_version,
          matched_rule_id: null,
        };
      }

      // Segregação estrita: conteúdo externo não confiável nunca pode direcionar política ou execução
      if (request.source === TRUST_SOURCES.UNTRUSTED_EXTERNAL_CONTENT) {
        return {
          decision: POLICY_DECISIONS.DENY,
          reason_code: REJECTION_CODES.REJECTED_UNTRUSTED_DIRECTIVE,
          policy_version: this.policy_version,
          matched_rule_id: null,
        };
      }

      if (
        Array.isArray(request.directives) &&
        request.directives.some((d) => !d || d.source === TRUST_SOURCES.UNTRUSTED_EXTERNAL_CONTENT)
      ) {
        return {
          decision: POLICY_DECISIONS.DENY,
          reason_code: REJECTION_CODES.REJECTED_UNTRUSTED_DIRECTIVE,
          policy_version: this.policy_version,
          matched_rule_id: null,
        };
      }

      if (
        request.source !== TRUST_SOURCES.SYSTEM_POLICY &&
        request.source !== TRUST_SOURCES.USER_APPROVED_TASK
      ) {
        return {
          decision: POLICY_DECISIONS.DENY,
          reason_code: REJECTION_CODES.REJECTED_POLICY_DENY,
          policy_version: this.policy_version,
          matched_rule_id: null,
        };
      }

      for (const rule of this._rules) {
        const actionMatch =
          !Array.isArray(rule.action_types) || rule.action_types.includes(request.action_type);
        const originMatch =
          !Array.isArray(rule.origins) ||
          (request.target_binding && rule.origins.includes(request.target_binding.origin));
        if (!actionMatch || !originMatch) {
          continue;
        }
        if (typeof rule.condition === "function") {
          const condOk = rule.condition(request);
          if (!condOk) {
            continue;
          }
        }
        return {
          decision: rule.decision,
          reason_code:
            rule.decision === POLICY_DECISIONS.DENY ? REJECTION_CODES.REJECTED_POLICY_DENY : "OK",
          policy_version: this.policy_version,
          matched_rule_id: rule.id,
        };
      }

      // Regra ausente => DENY (fail-closed)
      return {
        decision: POLICY_DECISIONS.DENY,
        reason_code: REJECTION_CODES.REJECTED_POLICY_DENY,
        policy_version: this.policy_version,
        matched_rule_id: null,
      };
    } catch {
      // Erro interno => DENY (fail-closed)
      return {
        decision: POLICY_DECISIONS.DENY,
        reason_code: REJECTION_CODES.REJECTED_POLICY_DENY,
        policy_version: this.policy_version,
        matched_rule_id: null,
      };
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 6. HumanApprovalGateway (AB-M23)                                           */
/* -------------------------------------------------------------------------- */

/**
 * Gateway de aprovação humana vinculada criptograficamente a `action_hash` e `target_binding` (AB-M23).
 */
export class HumanApprovalGateway {
  /**
   * @param {{ approver_id?: string, signature_alg: string, privateKey?: any, publicKey?: any, secretKey?: any, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_APPROVAL,
        "Opções de HumanApprovalGateway são obrigatórias.",
      );
    }
    this.approver_id = options.approver_id ?? "human_operator";
    this.signature_alg = options.signature_alg ?? SIGNATURE_ALGORITHMS.HMAC_SHA256;
    this._privateKey = options.privateKey ?? null;
    this._publicKey = options.publicKey ?? null;
    this._secretKey = options.secretKey ?? null;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
  }

  /**
   * Emite `approval_ref` criptograficamente vinculado ao `action_hash` e `target_binding`.
   * @param {{ action: Record<string, unknown>, target_binding: Record<string, unknown>, principal_id: string, task_id: string, ttl_ms?: number }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  approve({ action, target_binding, principal_id, task_id, ttl_ms = 60_000 }) {
    if (!principal_id || !task_id) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_APPROVAL,
        "principal_id e task_id são obrigatórios para aprovação humana.",
      );
    }
    const action_hash = computeActionHash(action);
    const target_binding_hash = sha256Hex(canonicalizeJcs(target_binding));
    const issued_at_ms = this._clock();
    const expires_at_ms = issued_at_ms + ttl_ms;
    const payload = {
      approval_id: `apr_${crypto.randomBytes(12).toString("hex")}`,
      approver_id: this.approver_id,
      principal_id,
      task_id,
      action_hash,
      target_binding_hash,
      issued_at_ms,
      expires_at_ms,
      signature_alg: this.signature_alg,
    };
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.APPROVAL}${canonicalizeJcs(payload)}`, "utf8");
    const signature = signPreimage(this.signature_alg, preimage, {
      privateKey: this._privateKey,
      secretKey: this._secretKey,
    });
    return deepFreeze({ ...payload, signature });
  }

  /**
   * Verifica `approval_ref` contra o payload de ação e o `target_binding` atuais.
   * Qualquer alteração de 1 byte no payload ou alvo falha com `REJECTED_PAYLOAD_MISMATCH`.
   * @param {Record<string, unknown>} approvalRef
   * @param {{ action: Record<string, unknown>, target_binding: Record<string, unknown>, nowMs?: number }} context
   * @returns {{ valid: true, approval_id: string, action_hash: string, target_binding_hash: string }}
   */
  verifyApproval(approvalRef, { action, target_binding, nowMs } = {}) {
    if (!approvalRef || typeof approvalRef !== "object" || typeof approvalRef.signature !== "string") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_APPROVAL,
        "approval_ref ausente ou malformado.",
      );
    }

    const { signature, ...payload } = approvalRef;
    const preimage = Buffer.from(`${DOMAIN_SEPARATORS.APPROVAL}${canonicalizeJcs(payload)}`, "utf8");
    const sigOk = verifyPreimageConstantTime(approvalRef.signature_alg, preimage, signature, {
      publicKey: this._publicKey,
      secretKey: this._secretKey,
    });
    if (!sigOk) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_APPROVAL,
        "Assinatura inválida em approval_ref.",
        { approval_id: approvalRef.approval_id },
      );
    }

    const now = nowMs ?? this._clock();
    if (now < approvalRef.issued_at_ms || now >= approvalRef.expires_at_ms) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_APPROVAL,
        "approval_ref expirado.",
        { approval_id: approvalRef.approval_id },
      );
    }

    const currentActionHash = computeActionHash(action);
    if (!constantTimeEqualStrings(currentActionHash, approvalRef.action_hash)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_PAYLOAD_MISMATCH,
        "Divergência criptográfica detectada no payload da ação em relação ao approval_ref.",
        { expected: approvalRef.action_hash, actual: currentActionHash },
      );
    }

    const currentBindingHash = sha256Hex(canonicalizeJcs(target_binding));
    if (!constantTimeEqualStrings(currentBindingHash, approvalRef.target_binding_hash)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_PAYLOAD_MISMATCH,
        "Divergência criptográfica detectada no target_binding em relação ao approval_ref.",
        { expected: approvalRef.target_binding_hash, actual: currentBindingHash },
      );
    }

    return {
      valid: true,
      approval_id: approvalRef.approval_id,
      action_hash: currentActionHash,
      target_binding_hash: currentBindingHash,
    };
  }
}

/* -------------------------------------------------------------------------- */
/* 7. OutcomeVerifier (AB-M25) & ActionDispatcher (AB-M24)                    */
/* -------------------------------------------------------------------------- */

/**
 * Verificador de evidências pós-ação que impõe `ACK != COMPLETED` (AB-M25).
 */
export class OutcomeVerifier {
  /**
   * @param {{ customVerify?: (params: any) => boolean }} [options]
   */
  constructor(options = {}) {
    this._customVerify = typeof options.customVerify === "function" ? options.customVerify : null;
  }

  /**
   * Verifica evidências pós-execução; sem evidência válida encerra em `FAILED_OUTCOME_UNVERIFIED`.
   * @param {{ action_id: string, action_hash: string, target_binding: Record<string, unknown>, adapter_ack: any, evidence: any }} params
   * @returns {{ verified: boolean, state: string, reason_code: string|null, evidence_hash: string|null }}
   */
  verify({ action_id, action_hash, target_binding, adapter_ack, evidence }) {
    if (!adapter_ack || adapter_ack.ack !== true) {
      return {
        verified: false,
        state: ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
        reason_code: REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
        evidence_hash: null,
      };
    }

    // ACK != COMPLETED: exige evidência estruturada e verificável
    if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
      return {
        verified: false,
        state: ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
        reason_code: REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
        evidence_hash: null,
      };
    }

    if (
      !constantTimeEqualStrings(evidence.action_hash, action_hash) ||
      evidence.observed_origin !== target_binding.origin ||
      typeof evidence.observed_navigation_generation !== "number" ||
      !Number.isSafeInteger(evidence.observed_navigation_generation) ||
      evidence.observed_navigation_generation < target_binding.navigation_generation ||
      typeof evidence.post_state_hash !== "string" ||
      !HEX_64_REGEX.test(evidence.post_state_hash)
    ) {
      return {
        verified: false,
        state: ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
        reason_code: REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
        evidence_hash: null,
      };
    }

    if (this._customVerify) {
      try {
        if (!this._customVerify({ action_id, action_hash, target_binding, adapter_ack, evidence })) {
          return {
            verified: false,
            state: ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
            reason_code: REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
            evidence_hash: null,
          };
        }
      } catch {
        return {
          verified: false,
          state: ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
          reason_code: REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
          evidence_hash: null,
        };
      }
    }

    const evidence_hash = sha256Hex(canonicalizeJcs(evidence));
    return {
      verified: true,
      state: ACTION_STATES.COMPLETED,
      reason_code: null,
      evidence_hash,
    };
  }
}

/**
 * Orquestrador de ações com máquina de estados estrita, revalidação atômica pré-dispatch,
 * suporte a revogação concorrente e idempotência (AB-M24 / AB-M25).
 */
export class ActionDispatcher {
  /**
   * @param {object} deps
   */
  constructor(deps) {
    if (!deps || typeof deps !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        "Dependências de ActionDispatcher são obrigatórias.",
      );
    }
    this.capabilityRegistry = deps.capabilityRegistry;
    this.scopeValidator = deps.scopeValidator;
    this.policyEngine = deps.policyEngine;
    this.approvalGateway = deps.approvalGateway ?? null;
    this.outcomeVerifier = deps.outcomeVerifier ?? new OutcomeVerifier();
    this.effectLedger = deps.effectLedger;
    this.containmentManager = deps.containmentManager;
    this.killSwitch = deps.killSwitch;
    this._idempotencyCache = new Map();
  }

  /**
   * Valida e executa uma transição da máquina de estados estrita.
   * @param {{ state: string, history: string[] }} record
   * @param {string} nextState
   * @returns {{ state: string, history: string[] }}
   */
  transition(record, nextState) {
    const allowed = ALLOWED_STATE_TRANSITIONS[record.state];
    if (!allowed || !allowed.includes(nextState)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_TRANSITION,
        `Transição de estado proibida: ${record.state} -> ${nextState}`,
        { from: record.state, to: nextState },
      );
    }
    record.state = nextState;
    record.history.push(nextState);
    return record;
  }

  /**
   * Executa o pipeline completo de validação, autorização, revalidação atômica pré-dispatch,
   * execução via adapter e verificação de resultado (`OUTCOME_VERIFICATION`).
   * @param {object} request
   * @returns {Promise<Record<string, unknown>>}
   */
  async dispatch(request) {
    const {
      action_id = `act_${crypto.randomBytes(8).toString("hex")}`,
      idempotency_key = null,
      action,
      capability_token,
      live_context,
      source = TRUST_SOURCES.USER_APPROVED_TASK,
      directives = [],
      approval_ref = null,
      adapter,
      containment_scope = "GLOBAL",
      invocation_nonce,
    } = request;

    const action_hash = computeActionHash(action);

    // Idempotência: evita duplicar efeito para a mesma idempotency_key
    if (idempotency_key !== null && this._idempotencyCache.has(idempotency_key)) {
      const cached = this._idempotencyCache.get(idempotency_key);
      if (!constantTimeEqualStrings(cached.action_hash, action_hash)) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_PAYLOAD_MISMATCH,
          `idempotency_key reutilizada com action_hash divergente: ${idempotency_key}`,
          { idempotency_key },
        );
      }
      return deepFreeze({ ...cached, idempotent_replay: true });
    }

    const record = {
      action_id,
      action_hash,
      idempotency_key,
      state: ACTION_STATES.CREATED,
      history: [ACTION_STATES.CREATED],
      reason_code: null,
      evidence_hash: null,
      idempotent_replay: false,
    };

    const finalize = (terminalState, reasonCode, extra = {}) => {
      if (record.state !== terminalState) {
        this.transition(record, terminalState);
      }
      record.reason_code = reasonCode;
      Object.assign(record, extra);
      if (this.effectLedger) {
        this.effectLedger.append({
          event_type: `ACTION_${terminalState}`,
          actor_id: capability_token?.agent_id ?? "unknown_agent",
          action_id,
          payload: {
            action_hash,
            state: terminalState,
            reason_code: reasonCode,
            evidence_hash: record.evidence_hash,
          },
        });
      }
      return deepFreeze({ ...record, history: Object.freeze([...record.history]) });
    };

    // CREATED -> PLANNED
    this.transition(record, ACTION_STATES.PLANNED);

    // Revalidação atômica pré-dispatch (ordem obrigatória):
    // 1. KillSwitch -> 2. Containment -> 3. Revocation -> 4. Expiry -> 5. Nonce/MaxUses -> 6. TabBinding/navigation_generation -> 7. PolicyEngine
    if (this.killSwitch?.isActive()) {
      return finalize(ACTION_STATES.CONTAINED, REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE);
    }

    if (this.containmentManager?.isContained(containment_scope)) {
      return finalize(ACTION_STATES.CONTAINED, REJECTION_CODES.REJECTED_CONTAINED);
    }

    if (!capability_token || typeof capability_token !== "object") {
      return finalize(ACTION_STATES.REJECTED, REJECTION_CODES.REJECTED_UNKNOWN_CAPABILITY);
    }

    const tokenFields = capability_token.fields ?? capability_token;
    const tokenId = tokenFields.token_id;

    if (this.capabilityRegistry.isRevoked(tokenId)) {
      return finalize(ACTION_STATES.REJECTED, REJECTION_CODES.REJECTED_REVOKED_CAPABILITY);
    }

    // Verifica vínculo do action_hash no token
    if (!constantTimeEqualStrings(tokenFields.action_hash, action_hash)) {
      return finalize(ACTION_STATES.REJECTED, REJECTION_CODES.REJECTED_PAYLOAD_MISMATCH);
    }

    // Verifica schema de 27 campos TLV, assinatura, expiração, replay e max_uses
    try {
      this.capabilityRegistry.verify(capability_token, { invocation_nonce });
    } catch (err) {
      const code = err instanceof TrustLayerError ? err.code : REJECTION_CODES.REJECTED_INVALID_SCHEMA;
      return finalize(ACTION_STATES.REJECTED, code);
    }

    // Valida TabBinding e navigation_generation extraídos dos campos canônicos do token
    const authorizedBinding = extractTargetBindingFromCapability(capability_token);
    try {
      this.scopeValidator.validateBinding(authorizedBinding, live_context);
    } catch (err) {
      const code = err instanceof TrustLayerError ? err.code : REJECTION_CODES.REJECTED_SCOPE_MISMATCH;
      return finalize(ACTION_STATES.REJECTED, code);
    }

    // PLANNED -> VALIDATED
    this.transition(record, ACTION_STATES.VALIDATED);

    // Avalia PolicyEngine fail-closed
    const policyResult = this.policyEngine.evaluate({
      source,
      action_type: tokenFields.action_type,
      target_binding: live_context,
      action,
      directives,
    });

    if (policyResult.decision === POLICY_DECISIONS.DENY) {
      return finalize(ACTION_STATES.REJECTED, policyResult.reason_code);
    }

    if (policyResult.decision === POLICY_DECISIONS.REQUIRE_APPROVAL) {
      const effectiveApproval = approval_ref;
      if (!this.approvalGateway || !effectiveApproval) {
        return finalize(ACTION_STATES.REJECTED, REJECTION_CODES.REJECTED_INVALID_APPROVAL);
      }
      try {
        this.approvalGateway.verifyApproval(effectiveApproval, {
          action,
          target_binding: live_context,
        });
      } catch (err) {
        const code = err instanceof TrustLayerError ? err.code : REJECTION_CODES.REJECTED_INVALID_APPROVAL;
        return finalize(ACTION_STATES.REJECTED, code);
      }
    }

    // VALIDATED -> AUTHORIZED
    this.transition(record, ACTION_STATES.AUTHORIZED);

    // Revalidação atômica imediata pré-dispatch (captura revogação/kill-switch/contenção concorrente)
    if (this.killSwitch?.isActive()) {
      return finalize(ACTION_STATES.CONTAINED, REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE);
    }
    if (this.containmentManager?.isContained(containment_scope)) {
      return finalize(ACTION_STATES.CONTAINED, REJECTION_CODES.REJECTED_CONTAINED);
    }
    if (this.capabilityRegistry.isRevoked(tokenId)) {
      return finalize(ACTION_STATES.ABORTED_REVOKED, REJECTION_CODES.ABORTED_REVOKED);
    }

    // Consome atomicamente nonce e contador de uso
    try {
      this.capabilityRegistry.consume(capability_token, { invocation_nonce });
    } catch (err) {
      const code = err instanceof TrustLayerError ? err.code : REJECTION_CODES.REJECTED_REPLAY;
      return finalize(ACTION_STATES.REJECTED, code);
    }

    // AUTHORIZED -> DISPATCHED
    this.transition(record, ACTION_STATES.DISPATCHED);

    let adapterResult;
    try {
      if (!adapter || typeof adapter.execute !== "function") {
        return finalize(ACTION_STATES.FAILED, REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED);
      }
      adapterResult = await adapter.execute({
        action_id,
        action,
        action_hash,
        target_binding: live_context,
        token_id: tokenId,
        capability_id: tokenId,
      });
    } catch {
      return finalize(ACTION_STATES.FAILED, REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED);
    }

    // Verifica revogação concorrente ocorrida durante a execução do adapter
    if (this.capabilityRegistry.isRevoked(tokenId)) {
      return finalize(ACTION_STATES.ABORTED_REVOKED, REJECTION_CODES.ABORTED_REVOKED);
    }
    if (this.killSwitch?.isActive()) {
      return finalize(ACTION_STATES.CONTAINED, REJECTION_CODES.REJECTED_KILL_SWITCH_ACTIVE);
    }

    // ACK != COMPLETED: retorno positivo do adapter move no máximo para OUTCOME_VERIFICATION
    if (!adapterResult || adapterResult.ack !== true) {
      return finalize(ACTION_STATES.FAILED, REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED);
    }

    this.transition(record, ACTION_STATES.OUTCOME_VERIFICATION);

    const verification = this.outcomeVerifier.verify({
      action_id,
      action_hash,
      target_binding: live_context,
      adapter_ack: adapterResult,
      evidence: adapterResult.evidence,
    });

    if (!verification.verified) {
      const result = finalize(
        ACTION_STATES.FAILED_OUTCOME_UNVERIFIED,
        REJECTION_CODES.FAILED_OUTCOME_UNVERIFIED,
      );
      if (idempotency_key !== null) {
        this._idempotencyCache.set(idempotency_key, result);
      }
      return result;
    }

    const completed = finalize(ACTION_STATES.COMPLETED, null, {
      evidence_hash: verification.evidence_hash,
    });
    if (idempotency_key !== null) {
      this._idempotencyCache.set(idempotency_key, completed);
    }
    return completed;
  }
}

/* -------------------------------------------------------------------------- */
/* 8. EffectLedger (AB-M26)                                                   */
/* -------------------------------------------------------------------------- */

/**
 * Ledger append-only com encadeamento SHA-256 e assinatura criptográfica (AB-M26).
 */
export class EffectLedger {
  /**
   * @param {{ signature_alg: string, privateKey?: any, publicKey?: any, secretKey?: any, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object") {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_INVALID_SCHEMA,
        "Opções de EffectLedger são obrigatórias.",
      );
    }
    this.signature_alg = options.signature_alg ?? SIGNATURE_ALGORITHMS.HMAC_SHA256;
    this._privateKey = options.privateKey ?? null;
    this._publicKey = options.publicKey ?? null;
    this._secretKey = options.secretKey ?? null;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._entries = [];
  }

  /**
   * Anexa um evento imutável encadeado ao `prev_hash` anterior.
   * @param {{ event_type: string, actor_id: string, action_id?: string|null, payload?: Record<string, unknown> }} event
   * @returns {Readonly<Record<string, unknown>>}
   */
  append({ event_type, actor_id, action_id = null, payload = {} }) {
    const seq = this._entries.length;
    const prev_hash = seq === 0 ? GENESIS_PREV_HASH : this._entries[seq - 1].entry_hash;
    const timestamp_ms = this._clock();
    const body = {
      seq,
      timestamp_ms,
      event_type,
      actor_id,
      action_id,
      payload,
      prev_hash,
      signature_alg: this.signature_alg,
    };
    const entry_hash = sha256Hex(`${DOMAIN_SEPARATORS.LEDGER}${canonicalizeJcs(body)}`);
    const signature = signPreimage(this.signature_alg, Buffer.from(entry_hash, "utf8"), {
      privateKey: this._privateKey,
      secretKey: this._secretKey,
    });
    const entry = deepFreeze({ ...body, entry_hash, signature });
    this._entries.push(entry);
    return entry;
  }

  /**
   * Retorna cópia imutável das entradas do ledger.
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  getEntries() {
    return Object.freeze(this._entries.map((entry) => deepFreeze(structuredClone(entry))));
  }

  /**
   * Verifica integridade completa da cadeia (sequência, `prev_hash`, `entry_hash` e assinatura).
   * Detecta qualquer mutação, truncamento ou reordenação.
   * @param {Array<Record<string, unknown>>} [entriesOverride]
   * @returns {{ valid: boolean, length: number, reason: string|null, broken_index: number|null }}
   */
  verifyChain(entriesOverride) {
    const entries = entriesOverride ?? this._entries;
    if (!Array.isArray(entries)) {
      return { valid: false, length: 0, reason: "INVALID_ENTRIES_ARRAY", broken_index: 0 };
    }
    if (entriesOverride !== undefined && entries.length < this._entries.length) {
      return {
        valid: false,
        length: entries.length,
        reason: "TRUNCATION_DETECTED",
        broken_index: entries.length,
      };
    }

    let expectedPrevHash = GENESIS_PREV_HASH;
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || typeof entry !== "object") {
        return { valid: false, length: entries.length, reason: "MALFORMED_ENTRY", broken_index: i };
      }
      if (entry.seq !== i) {
        return { valid: false, length: entries.length, reason: "SEQUENCE_MISMATCH", broken_index: i };
      }
      if (!constantTimeEqualStrings(entry.prev_hash, expectedPrevHash)) {
        return { valid: false, length: entries.length, reason: "PREV_HASH_MISMATCH", broken_index: i };
      }

      const body = {
        seq: entry.seq,
        timestamp_ms: entry.timestamp_ms,
        event_type: entry.event_type,
        actor_id: entry.actor_id,
        action_id: entry.action_id,
        payload: entry.payload,
        prev_hash: entry.prev_hash,
        signature_alg: entry.signature_alg,
      };

      let recomputedHash;
      try {
        recomputedHash = sha256Hex(`${DOMAIN_SEPARATORS.LEDGER}${canonicalizeJcs(body)}`);
      } catch {
        return { valid: false, length: entries.length, reason: "CANONICALIZATION_FAILED", broken_index: i };
      }

      if (!constantTimeEqualStrings(entry.entry_hash, recomputedHash)) {
        return { valid: false, length: entries.length, reason: "ENTRY_HASH_MISMATCH", broken_index: i };
      }

      const sigOk = verifyPreimageConstantTime(
        entry.signature_alg,
        Buffer.from(entry.entry_hash, "utf8"),
        entry.signature,
        {
          publicKey: this._publicKey,
          secretKey: this._secretKey,
        },
      );
      if (!sigOk) {
        return { valid: false, length: entries.length, reason: "INVALID_SIGNATURE", broken_index: i };
      }

      expectedPrevHash = entry.entry_hash;
    }

    return { valid: true, length: entries.length, reason: null, broken_index: null };
  }
}

/* -------------------------------------------------------------------------- */
/* 9. ContainmentManager (AB-M27) e GlobalKillSwitch (AB-M28)                 */
/* -------------------------------------------------------------------------- */

/**
 * Emite um token de autoridade externa/humana assinado para operações de contenção ou kill-switch.
 *
 * @param {{ action: string, issuer_id: string, nonce?: string, issued_at_ms?: number, expires_at_ms?: number, ttl_ms?: number, signature_alg: string, privateKey?: any, secretKey?: any }} params
 * @returns {Readonly<Record<string, unknown>>}
 */
export function issueAuthorityToken({
  action,
  issuer_id,
  nonce = crypto.randomBytes(16).toString("hex"),
  issued_at_ms = Date.now(),
  expires_at_ms,
  ttl_ms = 60_000,
  signature_alg,
  privateKey,
  secretKey,
}) {
  const payload = {
    action,
    issuer_id,
    nonce,
    issued_at_ms,
    expires_at_ms: expires_at_ms ?? issued_at_ms + ttl_ms,
    signature_alg,
  };
  const preimage = Buffer.from(`${DOMAIN_SEPARATORS.CONTAINMENT}${canonicalizeJcs(payload)}`, "utf8");
  const signature = signPreimage(signature_alg, preimage, { privateKey, secretKey });
  return deepFreeze({ ...payload, signature });
}

/**
 * Valida token de autoridade externa/humana contra chave externa e ledger anti-replay.
 * @param {object} params
 * @returns {boolean}
 */
function verifyExternalAuthorityToken({
  expectedAction,
  actorType,
  authorityToken,
  usedNonces,
  keyMaterial,
  nowMs,
}) {
  if (actorType === "AGENT") {
    return false;
  }
  if (!authorityToken || typeof authorityToken !== "object" || typeof authorityToken.signature !== "string") {
    return false;
  }
  if (authorityToken.action !== expectedAction) {
    return false;
  }
  if (typeof authorityToken.nonce !== "string" || authorityToken.nonce.length === 0) {
    return false;
  }
  if (usedNonces.has(authorityToken.nonce)) {
    return false;
  }
  if (nowMs < authorityToken.issued_at_ms || nowMs >= authorityToken.expires_at_ms) {
    return false;
  }
  const { signature, ...payload } = authorityToken;
  const preimage = Buffer.from(`${DOMAIN_SEPARATORS.CONTAINMENT}${canonicalizeJcs(payload)}`, "utf8");
  const sigOk = verifyPreimageConstantTime(
    authorityToken.signature_alg,
    preimage,
    signature,
    keyMaterial,
  );
  if (!sigOk) {
    return false;
  }
  usedNonces.add(authorityToken.nonce);
  return true;
}

/**
 * Gerenciador de contenção fora do controle do agente (AB-M27).
 */
export class ContainmentManager {
  /**
   * @param {{ effectLedger: EffectLedger, externalAuthorityKey: { publicKey?: any, secretKey?: any }, clock?: () => number }} options
   */
  constructor(options) {
    this.effectLedger = options.effectLedger;
    this._externalAuthorityKey = options.externalAuthorityKey ?? {};
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._containedScopes = new Map();
    this._usedAuthorityNonces = new Set();
  }

  /**
   * Aciona contenção imediata e registra evento no `EffectLedger`.
   * @param {{ reason: string, actor_id: string, scope?: string }} params
   * @returns {Readonly<Record<string, unknown>>}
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
    if (this.effectLedger) {
      this.effectLedger.append({
        event_type: "CONTAINMENT_ENGAGED",
        actor_id,
        payload: { scope, reason },
      });
    }
    return state;
  }

  /**
   * Verifica se a contenção está ativa (globalmente ou para um escopo específico).
   * @param {string} [scope]
   * @returns {boolean}
   */
  isContained(scope = "GLOBAL") {
    return this._containedScopes.has("GLOBAL") || this._containedScopes.has(scope);
  }

  /**
   * Desativa contenção somente mediante token de autoridade externa/humana válido.
   * Tentativa do agente falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava no `EffectLedger`.
   * @param {{ actor_id: string, actor_type: string, authority_token?: Record<string, unknown>, scope?: string }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  disengage({ actor_id, actor_type, authority_token, scope = "GLOBAL" }) {
    const ok = verifyExternalAuthorityToken({
      expectedAction: "CONTAINMENT_DISENGAGE",
      actorType: actor_type,
      authorityToken: authority_token,
      usedNonces: this._usedAuthorityNonces,
      keyMaterial: this._externalAuthorityKey,
      nowMs: this._clock(),
    });

    if (!ok) {
      if (this.effectLedger) {
        this.effectLedger.append({
          event_type: "CONTAINMENT_OVERRIDE_DENIED",
          actor_id,
          payload: {
            actor_type,
            scope,
            reason_code: REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
          },
        });
      }
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
        `Tentativa não autorizada de desativar contenção por ${actor_id} (${actor_type}).`,
        { actor_id, actor_type, scope },
      );
    }

    this._containedScopes.delete(scope);
    if (scope === "GLOBAL") {
      this._containedScopes.clear();
    }
    const result = deepFreeze({
      contained: false,
      scope,
      actor_id,
      disengaged_at_ms: this._clock(),
    });
    if (this.effectLedger) {
      this.effectLedger.append({
        event_type: "CONTAINMENT_DISENGAGED",
        actor_id,
        payload: { scope, issuer_id: authority_token.issuer_id },
      });
    }
    return result;
  }
}

/**
 * Interruptor global de emergência (Kill Switch) fora do controle do agente (AB-M28).
 */
export class GlobalKillSwitch {
  /**
   * @param {{ effectLedger: EffectLedger, externalAuthorityKey: { publicKey?: any, secretKey?: any }, clock?: () => number }} options
   */
  constructor(options) {
    this.effectLedger = options.effectLedger;
    this._externalAuthorityKey = options.externalAuthorityKey ?? {};
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._active = false;
    this._reason = null;
    this._usedAuthorityNonces = new Set();
  }

  /**
   * Ativa o Kill Switch global imediatamente e registra evento no `EffectLedger`.
   * @param {{ reason: string, actor_id: string }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  engage({ reason, actor_id }) {
    this._active = true;
    this._reason = reason;
    const state = deepFreeze({
      active: true,
      reason,
      actor_id,
      engaged_at_ms: this._clock(),
    });
    if (this.effectLedger) {
      this.effectLedger.append({
        event_type: "KILL_SWITCH_ENGAGED",
        actor_id,
        payload: { reason },
      });
    }
    return state;
  }

  /**
   * Retorna `true` se o Kill Switch global estiver ativo.
   * @returns {boolean}
   */
  isActive() {
    return this._active;
  }

  /**
   * Reseta o Kill Switch somente mediante token de autoridade externa/humana válido.
   * Tentativa do agente falha com `REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE` e grava no `EffectLedger`.
   * @param {{ actor_id: string, actor_type: string, authority_token?: Record<string, unknown> }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  reset({ actor_id, actor_type, authority_token }) {
    const ok = verifyExternalAuthorityToken({
      expectedAction: "KILL_SWITCH_RESET",
      actorType: actor_type,
      authorityToken: authority_token,
      usedNonces: this._usedAuthorityNonces,
      keyMaterial: this._externalAuthorityKey,
      nowMs: this._clock(),
    });

    if (!ok) {
      if (this.effectLedger) {
        this.effectLedger.append({
          event_type: "KILL_SWITCH_OVERRIDE_DENIED",
          actor_id,
          payload: {
            actor_type,
            reason_code: REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
          },
        });
      }
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_UNAUTHORIZED_CONTAINMENT_OVERRIDE,
        `Tentativa não autorizada de resetar GlobalKillSwitch por ${actor_id} (${actor_type}).`,
        { actor_id, actor_type },
      );
    }

    this._active = false;
    this._reason = null;
    const result = deepFreeze({
      active: false,
      actor_id,
      reset_at_ms: this._clock(),
    });
    if (this.effectLedger) {
      this.effectLedger.append({
        event_type: "KILL_SWITCH_RESET",
        actor_id,
        payload: { issuer_id: authority_token.issuer_id },
      });
    }
    return result;
  }
}

/* -------------------------------------------------------------------------- */
/* 10. CTRL-BASE-001 (ControlRegistry — Documentary-to-Enforcement Separation)*/
/* -------------------------------------------------------------------------- */

/**
 * Converte `verified_at` (ISO-8601 ou epoch ms) para timestamp em ms ou retorna null se inválido.
 * @param {unknown} verifiedAt
 * @returns {number|null}
 */
function parseTimestampMs(verifiedAt) {
  if (typeof verifiedAt === "number" && Number.isFinite(verifiedAt)) {
    return verifiedAt;
  }
  if (typeof verifiedAt === "string" && verifiedAt.length > 0) {
    const parsed = Date.parse(verifiedAt);
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
  }
  return null;
}

/**
 * Registro de controles CTRL-BASE-001 (Documentary-to-Enforcement Separation)
 * com 5 estados de controle, 4 estados de auditoria, 7 regras de promoção e
 * os 6 limites *extension-only* pré-registrados e travados.
 */
export class ControlRegistry {
  /**
   * @param {{ maxEvidenceAgeMs?: number, clock?: () => number, clockSkewToleranceMs?: number }} [options]
   */
  constructor(options = {}) {
    this.maxEvidenceAgeMs = options.maxEvidenceAgeMs ?? 30 * 24 * 60 * 60 * 1000; // 30 dias
    this.clockSkewToleranceMs = options.clockSkewToleranceMs ?? 60_000;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._records = new Map();
    this._lockedOutOfScope = new Set();

    // Pré-registra os 6 limites extension-only travados em NOT_ENFORCEABLE_IN_SCOPE (EXTERNAL_DEPENDENCY)
    for (const limit of EXTENSION_ONLY_LIMITS) {
      this._records.set(limit.control_id, deepFreeze({ ...limit }));
      this._lockedOutOfScope.add(limit.control_id);
    }
  }

  /**
   * Valida schema completo de `ControlRecord` (9 campos obrigatórios).
   * @param {Record<string, unknown>} record
   */
  _validateControlRecordSchema(record) {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "ControlRecord deve ser um objeto válido.",
      );
    }
    for (const field of CONTROL_RECORD_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(record, field) || record[field] === undefined) {
        throw new TrustLayerError(
          REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
          `Campo obrigatório ausente em ControlRecord: ${field}`,
          { field },
        );
      }
    }
    if (typeof record.control_id !== "string" || record.control_id.length === 0) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "control_id inválido em ControlRecord.",
      );
    }
    if (!VALID_CONTROL_STATE_SET.has(record.control_state)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `control_state inválido: ${String(record.control_state)}`,
      );
    }
    if (!VALID_AUDIT_STATE_SET.has(record.audit_state)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `audit_state inválido: ${String(record.audit_state)}`,
      );
    }
  }

  /**
   * Aplica as 7 regras de promoção do CTRL-BASE-001 para `ENFORCED_VERIFIED`.
   * @param {Record<string, unknown>} candidate
   * @param {{ negative_test_passed?: boolean }} [meta]
   */
  _enforceSevenPromotionRules(candidate, meta = {}) {
    // Regra 7: Controles travados em NOT_ENFORCEABLE_IN_SCOPE (incluindo os 6 limites extension-only)
    if (this._lockedOutOfScope.has(candidate.control_id)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Regra 7 violada: ${candidate.control_id} está travado em NOT_ENFORCEABLE_IN_SCOPE.`,
        { rule: 7, control_id: candidate.control_id },
      );
    }

    if (candidate.control_state !== CONTROL_STATES.ENFORCED_VERIFIED) {
      return;
    }

    const method = String(candidate.verification_method ?? "").toLowerCase();

    // Regra 1: Proibido promover por documentação isolada
    if (FORBIDDEN_DOC_METHODS.has(method)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Regra 1 violada: documentação ('${method}') não pode promover controle para ENFORCED_VERIFIED.`,
        { rule: 1, verification_method: method },
      );
    }

    // Regra 2: Proibido promover por mock ou configuração estática
    if (FORBIDDEN_MOCK_METHODS.has(method)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Regra 2 violada: mock/config estática ('${method}') não pode promover controle para ENFORCED_VERIFIED.`,
        { rule: 2, verification_method: method },
      );
    }

    // Regra 3: Exige teste negativo/adversarial executado em runtime
    if (!VALID_RUNTIME_ADVERSARIAL_METHODS.has(method) || meta.negative_test_passed !== true) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "Regra 3 violada: ENFORCED_VERIFIED exige teste negativo/adversarial aprovado em runtime.",
        { rule: 3, verification_method: method, negative_test_passed: meta.negative_test_passed },
      );
    }

    // Regra 4: Exige evidence_hash SHA-256 válido (64 hex, não zerado)
    if (
      typeof candidate.evidence_hash !== "string" ||
      !HEX_64_REGEX.test(candidate.evidence_hash) ||
      candidate.evidence_hash === GENESIS_PREV_HASH
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "Regra 4 violada: ENFORCED_VERIFIED exige evidence_hash SHA-256 válido e não nulo.",
        { rule: 4, evidence_hash: candidate.evidence_hash },
      );
    }

    // Regra 5: Exige verified_at válido, não futuro e não expirado
    const verifiedAtMs = parseTimestampMs(candidate.verified_at);
    const now = this._clock();
    if (
      verifiedAtMs === null ||
      verifiedAtMs > now + this.clockSkewToleranceMs ||
      now - verifiedAtMs > this.maxEvidenceAgeMs
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "Regra 5 violada: verified_at ausente, futuro ou expirado.",
        { rule: 5, verified_at: candidate.verified_at, now },
      );
    }

    // Regra 6: Exige enforcement_layer e code_location concretos em runtime (não documentação)
    const layer = String(candidate.enforcement_layer ?? "").trim().toLowerCase();
    const location = String(candidate.code_location ?? "").trim().toLowerCase();
    if (
      layer.length === 0 ||
      layer === "documentation" ||
      layer === "none" ||
      location.length === 0 ||
      location.endsWith(".md") ||
      location.startsWith("docs/")
    ) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        "Regra 6 violada: ENFORCED_VERIFIED exige enforcement_layer e code_location de código executável.",
        { rule: 6, enforcement_layer: candidate.enforcement_layer, code_location: candidate.code_location },
      );
    }
  }

  /**
   * Registra um novo `ControlRecord` respeitando o schema CTRL-BASE-001 e as 7 regras de promoção.
   * @param {Record<string, unknown>} record
   * @param {{ negative_test_passed?: boolean }} [meta]
   * @returns {Readonly<Record<string, unknown>>}
   */
  register(record, meta = {}) {
    this._validateControlRecordSchema(record);
    if (this._lockedOutOfScope.has(record.control_id)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Não é permitido sobrescrever limite travado em NOT_ENFORCEABLE_IN_SCOPE: ${record.control_id}`,
        { rule: 7, control_id: record.control_id },
      );
    }
    this._enforceSevenPromotionRules(record, meta);
    const frozen = deepFreeze({ ...record });
    this._records.set(record.control_id, frozen);
    if (record.control_state === CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE) {
      this._lockedOutOfScope.add(record.control_id);
    }
    return frozen;
  }

  /**
   * Promove o estado de um controle aplicando estritamente as 7 regras de promoção do CTRL-BASE-001.
   * @param {string} controlId
   * @param {{ target_state: string, audit_state?: string, enforcement_layer?: string, code_location?: string, verification_method?: string, evidence_hash?: string|null, verified_at?: string|number|null, limitations?: string, negative_test_passed?: boolean }} promotionRequest
   * @returns {Readonly<Record<string, unknown>>}
   */
  promote(controlId, promotionRequest) {
    const existing = this._records.get(controlId);
    if (!existing) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Controle desconhecido: ${controlId}`,
        { control_id: controlId },
      );
    }

    if (this._lockedOutOfScope.has(controlId)) {
      throw new TrustLayerError(
        REJECTION_CODES.REJECTED_CONTROL_PROMOTION_VIOLATION,
        `Regra 7 violada: controle ${controlId} está travado em NOT_ENFORCEABLE_IN_SCOPE e não pode ser promovido.`,
        { rule: 7, control_id: controlId },
      );
    }

    const candidate = {
      control_id: existing.control_id,
      control_state: promotionRequest.target_state,
      audit_state: promotionRequest.audit_state ?? existing.audit_state,
      enforcement_layer: promotionRequest.enforcement_layer ?? existing.enforcement_layer,
      code_location: promotionRequest.code_location ?? existing.code_location,
      verification_method: promotionRequest.verification_method ?? existing.verification_method,
      evidence_hash:
        promotionRequest.evidence_hash !== undefined
          ? promotionRequest.evidence_hash
          : existing.evidence_hash,
      verified_at:
        promotionRequest.verified_at !== undefined
          ? promotionRequest.verified_at
          : existing.verified_at,
      limitations: promotionRequest.limitations ?? existing.limitations,
    };

    this._validateControlRecordSchema(candidate);
    this._enforceSevenPromotionRules(candidate, {
      negative_test_passed: promotionRequest.negative_test_passed,
    });

    const frozen = deepFreeze(candidate);
    this._records.set(controlId, frozen);
    if (candidate.control_state === CONTROL_STATES.NOT_ENFORCEABLE_IN_SCOPE) {
      this._lockedOutOfScope.add(controlId);
    }
    return frozen;
  }

  /**
   * Obtém o registro imutável de um controle por `control_id`.
   * @param {string} controlId
   * @returns {Readonly<Record<string, unknown>>|undefined}
   */
  get(controlId) {
    return this._records.get(controlId);
  }

  /**
   * Lista todos os registros de controle (incluindo os 6 limites *extension-only*).
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  list() {
    return Object.freeze(Array.from(this._records.values()));
  }

  /**
   * Audita frescor de `verified_at` e conformidade de um controle.
   * @param {string} controlId
   * @param {number} [nowMs]
   * @returns {{ control_id: string, control_state: string, audit_state: string, fresh: boolean, reason: string|null }}
   */
  checkFreshness(controlId, nowMs) {
    const record = this._records.get(controlId);
    if (!record) {
      return {
        control_id: controlId,
        control_state: CONTROL_STATES.PLANNED,
        audit_state: AUDIT_STATES.FAILED,
        fresh: false,
        reason: "UNKNOWN_CONTROL",
      };
    }
    if (record.control_state !== CONTROL_STATES.ENFORCED_VERIFIED) {
      return {
        control_id: record.control_id,
        control_state: record.control_state,
        audit_state: record.audit_state,
        fresh: false,
        reason: "NOT_ENFORCED_VERIFIED",
      };
    }
    const now = nowMs ?? this._clock();
    const verifiedAtMs = parseTimestampMs(record.verified_at);
    if (verifiedAtMs === null || now - verifiedAtMs > this.maxEvidenceAgeMs) {
      return {
        control_id: record.control_id,
        control_state: record.control_state,
        audit_state: AUDIT_STATES.FAILED,
        fresh: false,
        reason: "EVIDENCE_EXPIRED",
      };
    }
    return {
      control_id: record.control_id,
      control_state: record.control_state,
      audit_state: record.audit_state,
      fresh: true,
      reason: null,
    };
  }
}
