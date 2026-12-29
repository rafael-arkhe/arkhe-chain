/**
 * @fileoverview Implementação fail-closed de `ABSC-CAPABILITY-C14N-1`, Máquina de Estados
 * Estendida com Ponto de Linearização Atômico e Recuperação P0-01 de Service Worker MV3
 * do Arkhe AGI Browser (`ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1` `0.1.0-draft`).
 *
 * Normas e invariantes cobertas:
 * - `ABSC-I03..ABSC-I10`, `ABSC-I28`: Canonicalização binária TLV determinística de 27 campos,
 *   assinatura `Ed25519(sk_issuer, SHA256(preimage))`, verificação em tempo constante e
 *   vínculo criptográfico de consentimento humano (`approval_ref`).
 * - `ABSC-I13..ABSC-I16`, `ABSC-I27`: Máquina de estados estendida fail-closed
 *   (`ACKNOWLEDGED != COMPLETED`) e ponto de linearização atômico pré-despacho.
 * - `ABSC-I29`, `ABSC-I30`: Persistência durável `INTENT_DURABLE` em `IndexedDB` antes do
 *   despacho, rejeição fail-closed de `chrome.storage.session`, reconciliação pós-crash do
 *   Service Worker MV3 e proibição estrita de *blind retry* a partir de `UNCONFIRMED`.
 *
 * Zero dependências externas: utiliza exclusivamente módulos nativos do Node.js (`node:crypto`)
 * e integra-se com `trust_layer.mjs` e `browser_platform.mjs`.
 */

import crypto from "node:crypto";
import {
  OutcomeVerifier,
  REJECTION_CODES,
  TrustLayerError,
  canonicalizeJcs,
  computeActionHash,
  parseStrictJsonObject,
} from "./trust_layer.mjs";
import {
  BrowserPlatformError,
  LIFECYCLE_STATE,
  NavigationEngine,
} from "./browser_platform.mjs";

/**
 * Identificador canônico do contrato de segurança do Arkhe AGI Browser.
 * @readonly
 */
export const ABSC_CONTRACT_VERSION = "ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1";

/**
 * Revisão normativa da especificação `ABSC-CAPABILITY-C14N-1` e P0-01.
 * @readonly
 */
export const ABSC_SPEC_REVISION = "0.1.0-draft";

/**
 * Separador de domínio criptográfico binário obrigatório para o pré-imagem de
 * `ABSC-CAPABILITY-C14N-1` (`"ARKHE-AGI-BROWSER/CAPABILITY/v1\0"` em ASCII).
 * @readonly
 */
export const DOMAIN_SEPARATOR = Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii");

const INTERNAL_DOMAIN_SEPARATOR = Buffer.from("ARKHE-AGI-BROWSER/CAPABILITY/v1\0", "ascii");
const INTERNAL_JOURNAL_DOMAIN = "ARKHE-AGI-BROWSER/EFFECT-JOURNAL/v1\0";
const INTERNAL_REMOTE_PROOF_DOMAIN = "ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0";
const GENESIS_PREV_HASH = "0".repeat(64);
const HEX_RE = /^[0-9a-fA-F]+$/;
const HEX_64_LOWER_RE = /^[0-9a-f]{64}$/;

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

const EXPECTED_FIELD_NAMES = new Set(ABSC_CAPABILITY_FIELDS.map((f) => f.name));

/**
 * Políticas explícitas de reconciliação permitidas para resolução de estado `UNCONFIRMED`.
 * @readonly
 */
export const RECONCILIATION_POLICIES = Object.freeze({
  AT_MOST_ONCE: "AT_MOST_ONCE",
  IDEMPOTENT_RETRY: "IDEMPOTENT_RETRY",
  REMOTE_RECONCILIATION: "REMOTE_RECONCILIATION",
});

const VALID_RECONCILIATION_POLICIES = new Set(Object.values(RECONCILIATION_POLICIES));

/**
 * Estados canônicos da máquina de estados estendida (`ABSC-I13..ABSC-I16`, `ABSC-I27`).
 * @readonly
 */
export const ABSC_ACTION_STATES = Object.freeze({
  CREATED: "CREATED",
  VALIDATING: "VALIDATING",
  DENIED: "DENIED",
  AUTHORIZED: "AUTHORIZED",
  INTENT_DURABLE: "INTENT_DURABLE",
  DISPATCH_READY: "DISPATCH_READY",
  DISPATCHED: "DISPATCHED",
  ACKNOWLEDGED: "ACKNOWLEDGED",
  OUTCOME_PENDING: "OUTCOME_PENDING",
  COMPLETED: "COMPLETED",
  FAILED: "FAILED",
  UNCONFIRMED: "UNCONFIRMED",
  CANCELLED_BEFORE_DISPATCH: "CANCELLED_BEFORE_DISPATCH",
});

const TERMINAL_STATES = new Set([
  ABSC_ACTION_STATES.DENIED,
  ABSC_ACTION_STATES.COMPLETED,
  ABSC_ACTION_STATES.FAILED,
  ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
]);

const PRE_LINEARIZATION_CANCELLABLE_STATES = new Set([
  ABSC_ACTION_STATES.AUTHORIZED,
  ABSC_ACTION_STATES.INTENT_DURABLE,
  ABSC_ACTION_STATES.DISPATCH_READY,
]);

const IN_FLIGHT_UNCERTAIN_STATES = new Set([
  ABSC_ACTION_STATES.DISPATCHED,
  ABSC_ACTION_STATES.ACKNOWLEDGED,
  ABSC_ACTION_STATES.OUTCOME_PENDING,
]);

const PRE_DISPATCH_CRASH_STATES = new Set([
  ABSC_ACTION_STATES.INTENT_DURABLE,
  ABSC_ACTION_STATES.DISPATCH_READY,
]);

/**
 * Grafo estrito e fechado de transições permitidas na máquina de estados estendida.
 * @readonly
 */
export const ABSC_ALLOWED_TRANSITIONS = Object.freeze({
  [ABSC_ACTION_STATES.CREATED]: Object.freeze([
    ABSC_ACTION_STATES.VALIDATING,
    ABSC_ACTION_STATES.DENIED,
  ]),
  [ABSC_ACTION_STATES.VALIDATING]: Object.freeze([
    ABSC_ACTION_STATES.AUTHORIZED,
    ABSC_ACTION_STATES.DENIED,
  ]),
  [ABSC_ACTION_STATES.AUTHORIZED]: Object.freeze([
    ABSC_ACTION_STATES.INTENT_DURABLE,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
    ABSC_ACTION_STATES.DENIED,
  ]),
  [ABSC_ACTION_STATES.INTENT_DURABLE]: Object.freeze([
    ABSC_ACTION_STATES.DISPATCH_READY,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
  ]),
  [ABSC_ACTION_STATES.DISPATCH_READY]: Object.freeze([
    ABSC_ACTION_STATES.DISPATCHED,
    ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
  ]),
  [ABSC_ACTION_STATES.DISPATCHED]: Object.freeze([
    ABSC_ACTION_STATES.ACKNOWLEDGED,
    ABSC_ACTION_STATES.OUTCOME_PENDING,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.UNCONFIRMED,
  ]),
  [ABSC_ACTION_STATES.ACKNOWLEDGED]: Object.freeze([
    ABSC_ACTION_STATES.OUTCOME_PENDING,
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.UNCONFIRMED,
  ]),
  [ABSC_ACTION_STATES.OUTCOME_PENDING]: Object.freeze([
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
    ABSC_ACTION_STATES.UNCONFIRMED,
  ]),
  [ABSC_ACTION_STATES.UNCONFIRMED]: Object.freeze([
    ABSC_ACTION_STATES.COMPLETED,
    ABSC_ACTION_STATES.FAILED,
  ]),
  [ABSC_ACTION_STATES.DENIED]: Object.freeze([]),
  [ABSC_ACTION_STATES.COMPLETED]: Object.freeze([]),
  [ABSC_ACTION_STATES.FAILED]: Object.freeze([]),
  [ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH]: Object.freeze([]),
});

/**
 * Tipos reconhecidos de backends de armazenamento para o diário de efeitos (P0-01).
 * Apenas `INDEXED_DB` com durabilidade `PERSISTENT` é aceito como ledger durável.
 * @readonly
 */
export const JOURNAL_BACKEND_TYPES = Object.freeze({
  INDEXED_DB: "indexeddb",
  CHROME_STORAGE_SESSION: "chrome.storage.session",
  MEMORY_VOLATILE: "memory.volatile",
});

/**
 * Códigos canônicos de erro e rejeição fail-closed de `ABSC-CAPABILITY-C14N-1`,
 * da máquina de estados estendida e da recuperação P0-01 de MV3.
 * @readonly
 */
export const ABSC_ERROR_CODES = Object.freeze({
  ABSC_INVALID_SCHEMA: "ABSC_INVALID_SCHEMA",
  ABSC_MISSING_FIELD: "ABSC_MISSING_FIELD",
  ABSC_EXTRA_FIELD: "ABSC_EXTRA_FIELD",
  ABSC_INVALID_FIELD_VALUE: "ABSC_INVALID_FIELD_VALUE",
  ABSC_NON_FINITE_VALUE: "ABSC_NON_FINITE_VALUE",
  ABSC_DUPLICATE_JSON_KEY: "ABSC_DUPLICATE_JSON_KEY",
  ABSC_TOKEN_ID_EQUALS_NONCE: "ABSC_TOKEN_ID_EQUALS_NONCE",
  ABSC_AUDIENCE_MISMATCH: "ABSC_AUDIENCE_MISMATCH",
  ABSC_INVALID_SIGNATURE: "ABSC_INVALID_SIGNATURE",
  ABSC_CAPABILITY_EXPIRED: "ABSC_CAPABILITY_EXPIRED",
  ABSC_CAPABILITY_REVOKED: "ABSC_CAPABILITY_REVOKED",
  ABSC_REPLAY_DETECTED: "ABSC_REPLAY_DETECTED",
  ABSC_MAX_USES_EXCEEDED: "ABSC_MAX_USES_EXCEEDED",
  ABSC_CONSENT_INVALID: "ABSC_CONSENT_INVALID",
  ABSC_CONSENT_TAMPERED: "ABSC_CONSENT_TAMPERED",
  ABSC_INVALID_TRANSITION: "ABSC_INVALID_TRANSITION",
  ABSC_ACK_NOT_COMPLETED: "ABSC_ACK_NOT_COMPLETED",
  ABSC_KILL_SWITCH_ACTIVE: "ABSC_KILL_SWITCH_ACTIVE",
  ABSC_CONTAINMENT_ACTIVE: "ABSC_CONTAINMENT_ACTIVE",
  ABSC_TARGET_BINDING_DRIFT: "ABSC_TARGET_BINDING_DRIFT",
  ABSC_ORIGIN_MISMATCH: "ABSC_ORIGIN_MISMATCH",
  ABSC_NAVIGATION_GENERATION_DRIFT: "ABSC_NAVIGATION_GENERATION_DRIFT",
  ABSC_TERMINAL_STATE_IMMUTABLE: "ABSC_TERMINAL_STATE_IMMUTABLE",
  ABSC_VOLATILE_LEDGER_REJECTED: "ABSC_VOLATILE_LEDGER_REJECTED",
  ABSC_JOURNAL_INTEGRITY_VIOLATION: "ABSC_JOURNAL_INTEGRITY_VIOLATION",
  ABSC_INTENT_NOT_DURABLE: "ABSC_INTENT_NOT_DURABLE",
  ABSC_BLIND_RETRY_FORBIDDEN: "ABSC_BLIND_RETRY_FORBIDDEN",
  ABSC_RECONCILIATION_POLICY_VIOLATION: "ABSC_RECONCILIATION_POLICY_VIOLATION",
  ABSC_IDEMPOTENCY_KEY_MISMATCH: "ABSC_IDEMPOTENCY_KEY_MISMATCH",
  ABSC_REMOTE_PROOF_INVALID: "ABSC_REMOTE_PROOF_INVALID",
});

/**
 * Erro fail-closed para violações de canonicalização, assinatura, consentimento ou
 * verificação de capacidades em `ABSC-CAPABILITY-C14N-1`.
 */
export class AbscCapabilityError extends Error {
  /**
   * @param {string} code - Código canônico em `ABSC_ERROR_CODES`.
   * @param {string} message - Descrição objetiva em pt-BR do motivo da rejeição.
   * @param {Record<string, unknown>} [details] - Metadados adicionais imutáveis para auditoria.
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AbscCapabilityError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/**
 * Erro fail-closed para violações da máquina de estados estendida e do ponto de
 * linearização atômico pré-despacho (`ABSC-I13..ABSC-I16`, `ABSC-I27`).
 */
export class AbscStateMachineError extends Error {
  /**
   * @param {string} code - Código canônico em `ABSC_ERROR_CODES`.
   * @param {string} message - Descrição objetiva em pt-BR do motivo da rejeição.
   * @param {Record<string, unknown>} [details] - Metadados adicionais imutáveis para auditoria.
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AbscStateMachineError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/**
 * Erro fail-closed para violações de durabilidade, integridade de journal IndexedDB,
 * reconciliação pós-crash do Service Worker MV3 ou tentativa de *blind retry* (P0-01).
 */
export class AbscRecoveryError extends Error {
  /**
   * @param {string} code - Código canônico em `ABSC_ERROR_CODES`.
   * @param {string} message - Descrição objetiva em pt-BR do motivo da rejeição.
   * @param {Record<string, unknown>} [details] - Metadados adicionais imutáveis para auditoria.
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AbscRecoveryError";
    this.code = code;
    this.details = Object.freeze({ ...details });
  }
}

/* -------------------------------------------------------------------------- */
/* Utilitários internos determinísticos e em tempo constante                  */
/* -------------------------------------------------------------------------- */

const navEngine = new NavigationEngine();

/**
 * Congelamento profundo seguro para snapshots imutáveis.
 * @template T
 * @param {T} value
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
 * Calcula digest SHA-256 em Buffer (32 bytes).
 * @param {string|Buffer|Uint8Array} data
 * @returns {Buffer}
 */
function sha256Buffer(data) {
  return crypto.createHash("sha256").update(data).digest();
}

/**
 * Calcula digest SHA-256 em hexadecimal minúsculo (64 caracteres).
 * @param {string|Buffer|Uint8Array} data
 * @returns {string}
 */
function sha256Hex(data) {
  return sha256Buffer(data).toString("hex");
}

/**
 * Comparação em tempo constante entre duas strings UTF-8 usando `crypto.timingSafeEqual`.
 * @param {unknown} a
 * @param {unknown} b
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
 * Comparação em tempo constante entre dois Buffers usando `crypto.timingSafeEqual`.
 * @param {Buffer|Uint8Array} a
 * @param {Buffer|Uint8Array} b
 * @returns {boolean}
 */
function constantTimeEqualBuffers(a, b) {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(a);
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Converte hex estrito ou Buffer/Uint8Array para Buffer. Retorna `null` se inválido.
 * @param {unknown} value
 * @returns {Buffer|null}
 */
function toRawBytesLoose(value) {
  if (Buffer.isBuffer(value)) {
    return Buffer.from(value);
  }
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string" && value.length > 0 && value.length % 2 === 0 && HEX_RE.test(value)) {
    return Buffer.from(value, "hex");
  }
  return null;
}

/**
 * Converte valor binário obrigatório para Buffer com tamanho exato em bytes.
 * @param {unknown} value
 * @param {number} expectedBytes
 * @param {string} fieldName
 * @returns {Buffer}
 */
function parseExactBytes(value, expectedBytes, fieldName) {
  const buf = toRawBytesLoose(value);
  if (!buf || buf.length !== expectedBytes) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      `Campo "${fieldName}" deve conter exatamente ${expectedBytes} bytes canônicos.`,
      { field: fieldName, expected_bytes: expectedBytes, actual_bytes: buf ? buf.length : null },
    );
  }
  return buf;
}

/**
 * Valida inteiro não negativo finito e seguro e codifica em `U64BE` (8 bytes).
 * @param {unknown} value
 * @param {string} fieldName
 * @param {{ min?: number }} [options]
 * @returns {Buffer}
 */
function encodeU64BeField(value, fieldName, { min = 0 } = {}) {
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
      `Valor numérico não finito rejeitado no campo "${fieldName}": ${String(value)}.`,
      { field: fieldName },
    );
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      `Campo "${fieldName}" deve ser um inteiro seguro >= ${min}.`,
      { field: fieldName, min },
    );
  }
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value), 0);
  return out;
}

/**
 * Valida e codifica um identificador (string não vazia ou inteiro não negativo seguro) em UTF-8 NFC.
 * @param {unknown} value
 * @param {string} fieldName
 * @returns {Buffer}
 */
function encodeIdField(value, fieldName) {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
        `Valor numérico não finito rejeitado no campo "${fieldName}".`,
        { field: fieldName },
      );
    }
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        `Identificador numérico inválido no campo "${fieldName}".`,
        { field: fieldName },
      );
    }
    return Buffer.from(String(value), "utf8");
  }
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      `Campo identificador "${fieldName}" deve ser string não vazia ou inteiro não negativo.`,
      { field: fieldName },
    );
  }
  return Buffer.from(value.normalize("NFC"), "utf8");
}

/**
 * Valida se `token_id` e `nonce` são iguais (em string ou bytes), rejeitando fail-closed.
 * @param {unknown} tokenId
 * @param {unknown} nonce
 */
function assertTokenIdNotEqualNonce(tokenId, nonce) {
  if (typeof tokenId === "string" && typeof nonce === "string") {
    if (constantTimeEqualStrings(tokenId.toLowerCase(), nonce.toLowerCase())) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_TOKEN_ID_EQUALS_NONCE,
        "Violação ABSC-CAPABILITY-C14N-1: proibido token_id == nonce.",
      );
    }
  }
  const tidBuf = toRawBytesLoose(tokenId);
  const nonceBuf = toRawBytesLoose(nonce);
  if (tidBuf && nonceBuf && tidBuf.length === nonceBuf.length && constantTimeEqualBuffers(tidBuf, nonceBuf)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_TOKEN_ID_EQUALS_NONCE,
      "Violação ABSC-CAPABILITY-C14N-1: proibido token_id == nonce.",
    );
  }
}

/**
 * Normaliza e valida todos os 27 campos da capacidade `ABSC-CAPABILITY-C14N-1`.
 * @param {Record<string, unknown>} capabilityFields
 * @returns {{ normalized: Record<string, unknown>, tlvBuffers: Buffer[], tokenIdHex: string, nonceHex: string }}
 */
function validateAndEncodeAll27Fields(capabilityFields) {
  if (!capabilityFields || typeof capabilityFields !== "object" || Array.isArray(capabilityFields)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
      "Capacidade ABSC-CAPABILITY-C14N-1 deve ser um objeto plano com exatamente 27 campos.",
    );
  }

  const proto = Object.getPrototypeOf(capabilityFields);
  if (proto !== Object.prototype && proto !== null) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
      "Capacidade ABSC-CAPABILITY-C14N-1 aceita somente objetos planos.",
    );
  }

  const keys = Object.keys(capabilityFields);
  for (const key of keys) {
    if (!EXPECTED_FIELD_NAMES.has(key)) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_EXTRA_FIELD,
        `Campo extra não permitido em ABSC-CAPABILITY-C14N-1: "${key}".`,
        { field: key },
      );
    }
  }

  for (const def of ABSC_CAPABILITY_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(capabilityFields, def.name) || capabilityFields[def.name] === undefined) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_MISSING_FIELD,
        `Campo obrigatório ausente em ABSC-CAPABILITY-C14N-1: "${def.name}" (#${def.number}).`,
        { field: def.name, field_number: def.number },
      );
    }
  }

  // Verificação prioritária: proibido token_id == nonce antes de validar comprimentos
  assertTokenIdNotEqualNonce(capabilityFields.token_id, capabilityFields.nonce);

  const tlvBuffers = [];
  const normalized = {};
  let tokenIdHex = "";
  let nonceHex = "";

  for (const def of ABSC_CAPABILITY_FIELDS) {
    const rawVal = capabilityFields[def.name];
    let valueBytes;

    switch (def.encoding) {
      case "bytes16": {
        const buf = parseExactBytes(rawVal, 16, def.name);
        valueBytes = buf;
        tokenIdHex = buf.toString("hex");
        normalized[def.name] = tokenIdHex;
        break;
      }
      case "bytes32": {
        const buf = parseExactBytes(rawVal, 32, def.name);
        valueBytes = buf;
        nonceHex = buf.toString("hex");
        normalized[def.name] = nonceHex;
        break;
      }
      case "hex64_utf8": {
        let hexStr;
        if (Buffer.isBuffer(rawVal) || rawVal instanceof Uint8Array) {
          const b = parseExactBytes(rawVal, 32, def.name);
          hexStr = b.toString("hex");
        } else if (typeof rawVal === "string" && HEX_64_LOWER_RE.test(rawVal.toLowerCase())) {
          hexStr = rawVal.toLowerCase();
        } else {
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
            `Campo "${def.name}" deve ser digest SHA-256 hexadecimal de 64 caracteres ou Buffer de 32 bytes.`,
            { field: def.name },
          );
        }
        valueBytes = Buffer.from(hexStr, "utf8");
        normalized[def.name] = hexStr;
        break;
      }
      case "u64be": {
        const min = def.name === "navigation_generation" || def.name === "max_uses" ? 1 : 0;
        valueBytes = encodeU64BeField(rawVal, def.name, { min });
        normalized[def.name] = rawVal;
        break;
      }
      case "id_utf8": {
        valueBytes = encodeIdField(rawVal, def.name);
        normalized[def.name] = typeof rawVal === "string" ? rawVal.normalize("NFC") : rawVal;
        break;
      }
      case "utf8_optional": {
        if (typeof rawVal !== "string") {
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
            `Campo "${def.name}" deve ser uma string (vazia apenas quando aprovação não exigida).`,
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
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
            `Campo "${def.name}" deve ser uma string UTF-8 não vazia.`,
            { field: def.name },
          );
        }
        const normStr = rawVal.normalize("NFC");
        if (def.name === "reconciliation_policy" && !VALID_RECONCILIATION_POLICIES.has(normStr)) {
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
            `Política de reconciliação inválida: "${normStr}".`,
            { field: def.name, value: normStr },
          );
        }
        if (def.name === "origin" || def.name === "resource_url") {
          try {
            navEngine.normalizeUrl(normStr);
          } catch (err) {
            throw new AbscCapabilityError(
              ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
              `URL/origem inválida ou perigosa no campo "${def.name}": ${err instanceof Error ? err.message : String(err)}`,
              { field: def.name },
            );
          }
        }
        valueBytes = Buffer.from(normStr, "utf8");
        normalized[def.name] = normStr;
        break;
      }
    }

    tlvBuffers.push(encodeCapabilityFieldTlv(def.number, valueBytes));
  }

  // Coerência temporal: expires_at_ms > issued_at_ms
  if (normalized.expires_at_ms <= normalized.issued_at_ms) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      "expires_at_ms deve ser estritamente maior que issued_at_ms.",
      { issued_at_ms: normalized.issued_at_ms, expires_at_ms: normalized.expires_at_ms },
    );
  }

  // Coerência de origem entre origin e resource_url
  const parsedOrigin = navEngine.normalizeUrl(normalized.origin).origin;
  const parsedResourceOrigin = navEngine.normalizeUrl(normalized.resource_url).origin;
  if (parsedOrigin !== parsedResourceOrigin) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_ORIGIN_MISMATCH,
      `Divergência entre origin ("${parsedOrigin}") e resource_url ("${parsedResourceOrigin}").`,
      { origin: parsedOrigin, resource_origin: parsedResourceOrigin },
    );
  }

  return { normalized, tlvBuffers, tokenIdHex, nonceHex };
}

/* -------------------------------------------------------------------------- */
/* 1. ABSC-CAPABILITY-C14N-1 (ABSC-I03..ABSC-I10, ABSC-I28)                   */
/* -------------------------------------------------------------------------- */

/**
 * Faz o parse estrito de uma ação JSON bruta (rejeitando chaves duplicadas e valores
 * não finitos) e calcula o `action_hash` SHA-256 canônico.
 *
 * @param {string|Record<string, unknown>} rawAction - String JSON bruta ou objeto plano de ação.
 * @returns {Readonly<{ action: Record<string, unknown>, canonical_json: string, action_hash: string }>}
 */
export function parseAndHashRawAction(rawAction) {
  let actionObj;
  if (typeof rawAction === "string") {
    try {
      actionObj = parseStrictJsonObject(rawAction);
    } catch (err) {
      if (err instanceof TrustLayerError) {
        if (err.code === REJECTION_CODES.REJECTED_DUPLICATE_KEY) {
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_DUPLICATE_JSON_KEY,
            `Chave duplicada rejeitada no JSON bruto de ação: ${err.message}`,
          );
        }
        if (err.code === REJECTION_CODES.REJECTED_NON_CANONICAL_VALUE) {
          throw new AbscCapabilityError(
            ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
            `Valor não finito rejeitado no JSON bruto de ação: ${err.message}`,
          );
        }
      }
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        `JSON de ação inválido: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  } else if (rawAction && typeof rawAction === "object" && !Array.isArray(rawAction)) {
    actionObj = rawAction;
  } else {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
      "Ação deve ser uma string JSON de objeto ou um objeto plano.",
    );
  }

  let canonicalJson;
  try {
    canonicalJson = canonicalizeJcs(actionObj);
  } catch (err) {
    if (err instanceof TrustLayerError && err.code === REJECTION_CODES.REJECTED_DUPLICATE_KEY) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_DUPLICATE_JSON_KEY,
        `Colisão de chave NFC na ação: ${err.message}`,
      );
    }
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
      `Valor não canonicalizável/não finito na ação: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const actionHash = computeActionHash(actionObj);
  return deepFreeze({
    action: structuredClone(actionObj),
    canonical_json: canonicalJson,
    action_hash: actionHash,
  });
}

/**
 * Codifica um único campo TLV determinístico: `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`.
 *
 * @param {number} fieldNumber - Número canônico do campo (`1..27`).
 * @param {Buffer|Uint8Array} valueBytes - Bytes canônicos do valor do campo.
 * @returns {Buffer}
 */
export function encodeCapabilityFieldTlv(fieldNumber, valueBytes) {
  if (typeof fieldNumber !== "number" || !Number.isInteger(fieldNumber) || fieldNumber < 1 || fieldNumber > 27) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      `Número de campo TLV fora da faixa canônica 1..27: ${String(fieldNumber)}.`,
      { field_number: fieldNumber },
    );
  }
  if (!Buffer.isBuffer(valueBytes) && !(valueBytes instanceof Uint8Array)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
      "valueBytes deve ser Buffer ou Uint8Array para codificação TLV.",
      { field_number: fieldNumber },
    );
  }
  const payload = Buffer.isBuffer(valueBytes)
    ? valueBytes
    : Buffer.from(valueBytes.buffer, valueBytes.byteOffset, valueBytes.byteLength);
  const header = Buffer.alloc(6);
  header.writeUInt16BE(fieldNumber, 0);
  header.writeUInt32BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

/**
 * Valida estritamente os 27 campos da capacidade e produz o pré-imagem binário
 * determinístico `DOMAIN_SEPARATOR || FIELD(1) || ... || FIELD(27)`.
 *
 * @param {Record<string, unknown>} capabilityFields - Objeto contendo exatamente os 27 campos canônicos.
 * @returns {Buffer}
 */
export function encodeCapabilityC14nPreimage(capabilityFields) {
  const { tlvBuffers } = validateAndEncodeAll27Fields(capabilityFields);
  return Buffer.concat([INTERNAL_DOMAIN_SEPARATOR, ...tlvBuffers]);
}

/**
 * Calcula o digest `SHA256(preimage)` de uma capacidade `ABSC-CAPABILITY-C14N-1`.
 *
 * @param {Record<string, unknown>} capabilityFields - Objeto contendo exatamente os 27 campos canônicos.
 * @returns {Buffer}
 */
export function computeCapabilityDigest(capabilityFields) {
  const preimage = encodeCapabilityC14nPreimage(capabilityFields);
  return sha256Buffer(preimage);
}

/**
 * Assina uma capacidade `ABSC-CAPABILITY-C14N-1` com `Ed25519(sk_issuer, SHA256(preimage))`.
 *
 * @param {Record<string, unknown>} capabilityFields - Os 27 campos obrigatórios da capacidade.
 * @param {import("node:crypto").KeyObject|string|Buffer} privateKey - Chave privada Ed25519 do emissor.
 * @returns {Readonly<{ fields: Record<string, unknown>, preimage_sha256: string, signature: string, signature_alg: "Ed25519" }>}
 */
export function signCapabilityC14n(capabilityFields, privateKey) {
  if (!privateKey) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      "Chave privada Ed25519 obrigatória para assinar capacidade ABSC-CAPABILITY-C14N-1.",
    );
  }
  const { normalized, tlvBuffers } = validateAndEncodeAll27Fields(capabilityFields);
  const preimage = Buffer.concat([INTERNAL_DOMAIN_SEPARATOR, ...tlvBuffers]);
  const digest = sha256Buffer(preimage);

  let sigBuf;
  try {
    sigBuf = crypto.sign(null, digest, privateKey);
  } catch (err) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      `Falha ao assinar capacidade com Ed25519: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  return deepFreeze({
    fields: normalized,
    preimage_sha256: digest.toString("hex"),
    signature: sigBuf.toString("hex"),
    signature_alg: "Ed25519",
  });
}

/**
 * Verifica assinatura Ed25519, separador de domínio, integridade TLV dos 27 campos,
 * `audience_id == receiver_id`, `token_id != nonce`, expiração e digests em tempo constante.
 *
 * @param {{ fields: Record<string, unknown>, preimage_sha256?: string, signature: string, signature_alg?: string }} signedCapability
 * @param {{ publicKey: import("node:crypto").KeyObject|string|Buffer, receiverId: string, nowMs?: number, expectedActionHash?: string }} options
 * @returns {Readonly<{ valid: true, preimage_sha256: string, token_id_hex: string, nonce_hex: string, fields: Record<string, unknown> }>}
 */
export function verifyCapabilityC14n(signedCapability, options) {
  if (!signedCapability || typeof signedCapability !== "object" || !signedCapability.fields) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
      "Objeto de capacidade assinada ausente ou malformado.",
    );
  }
  if (!options || typeof options !== "object" || !options.publicKey) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      "Chave pública Ed25519 obrigatória para verificação de capacidade.",
    );
  }
  if (typeof options.receiverId !== "string" || options.receiverId.trim().length === 0) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_AUDIENCE_MISMATCH,
      "receiverId obrigatório para validar audience_id da capacidade.",
    );
  }
  if (signedCapability.signature_alg && signedCapability.signature_alg !== "Ed25519") {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      `Algoritmo não suportado em ABSC-CAPABILITY-C14N-1: ${String(signedCapability.signature_alg)}.`,
    );
  }

  const { normalized, tlvBuffers, tokenIdHex, nonceHex } = validateAndEncodeAll27Fields(
    signedCapability.fields,
  );
  const preimage = Buffer.concat([INTERNAL_DOMAIN_SEPARATOR, ...tlvBuffers]);
  const computedDigest = sha256Buffer(preimage);
  const computedDigestHex = computedDigest.toString("hex");

  // Verificação em tempo constante de audience_id == receiver_id
  if (!constantTimeEqualStrings(normalized.audience_id, options.receiverId.normalize("NFC"))) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_AUDIENCE_MISMATCH,
      `audience_id ("${normalized.audience_id}") diverge do receiver_id ("${options.receiverId}").`,
      { audience_id: normalized.audience_id, receiver_id: options.receiverId },
    );
  }

  // Verificação em tempo constante do preimage_sha256 se presente no envelope
  if (signedCapability.preimage_sha256 !== undefined) {
    const providedDigest = toRawBytesLoose(signedCapability.preimage_sha256);
    if (!providedDigest || !constantTimeEqualBuffers(providedDigest, computedDigest)) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
        "Digest preimage_sha256 informado diverge do SHA256(preimage) recomputado.",
      );
    }
  }

  // Verificação em tempo constante de expectedActionHash quando fornecido
  if (options.expectedActionHash !== undefined) {
    if (
      typeof options.expectedActionHash !== "string" ||
      !HEX_64_LOWER_RE.test(options.expectedActionHash.toLowerCase()) ||
      !constantTimeEqualStrings(normalized.action_hash, options.expectedActionHash.toLowerCase())
    ) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        "action_hash da capacidade diverge do hash canônico esperado da ação.",
      );
    }
  }

  // Verificação da assinatura Ed25519 sobre SHA256(preimage)
  const sigBuf = toRawBytesLoose(signedCapability.signature);
  if (!sigBuf || sigBuf.length !== 64) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      "Assinatura Ed25519 ausente ou com tamanho diferente de 64 bytes.",
    );
  }

  let sigOk = false;
  try {
    sigOk = crypto.verify(null, computedDigest, options.publicKey, sigBuf);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
      "Assinatura Ed25519 inválida para SHA256(preimage) de ABSC-CAPABILITY-C14N-1.",
    );
  }

  // Verificação estrita de janela temporal (now >= expires_at_ms rejeita fail-closed)
  const now = options.nowMs !== undefined ? options.nowMs : Date.now();
  if (typeof now !== "number" || !Number.isFinite(now)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_NON_FINITE_VALUE,
      "Timestamp de verificação nowMs deve ser número finito.",
    );
  }
  if (now >= normalized.expires_at_ms || now < normalized.issued_at_ms) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CAPABILITY_EXPIRED,
      `Capacidade expirada ou ainda não vigente (now=${now}, janela=[${normalized.issued_at_ms}, ${normalized.expires_at_ms})).`,
      { now_ms: now, issued_at_ms: normalized.issued_at_ms, expires_at_ms: normalized.expires_at_ms },
    );
  }

  return deepFreeze({
    valid: true,
    preimage_sha256: computedDigestHex,
    token_id_hex: tokenIdHex,
    nonce_hex: nonceHex,
    fields: normalized,
  });
}

/**
 * Verifica o vínculo criptográfico de consentimento humano (`ABSC-I28`) ligando `approval_ref`
 * ao `action_hash` e ao alvo (`target_binding`), rejeitando qualquer mutação de 1 byte.
 *
 * @param {{ capabilityFields: Record<string, unknown>, action: string|Record<string, unknown>, targetBinding: Record<string, unknown>, approvalGateway: unknown, approvalObject: Record<string, unknown>, nowMs?: number }} params
 * @returns {Readonly<{ valid: true, approval_id: string, approval_ref: string, action_hash: string, target_binding_hash: string }>}
 */
export function verifyHumanConsentBinding({
  capabilityFields,
  action,
  targetBinding,
  approvalGateway,
  approvalObject,
  nowMs,
}) {
  if (!capabilityFields || typeof capabilityFields !== "object") {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_INVALID,
      "capabilityFields obrigatório para verificação de consentimento humano.",
    );
  }
  if (typeof capabilityFields.approval_ref !== "string" || capabilityFields.approval_ref.trim().length === 0) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_INVALID,
      "approval_ref ausente ou vazio na capacidade.",
    );
  }
  if (!approvalGateway || typeof approvalGateway.verifyApproval !== "function") {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_INVALID,
      "HumanApprovalGateway válido é obrigatório para verificar consentimento humano.",
    );
  }
  if (!approvalObject || typeof approvalObject !== "object") {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_INVALID,
      "Objeto approvalObject obrigatório para verificar consentimento humano.",
    );
  }

  const parsedAction = parseAndHashRawAction(action);

  let verifiedApproval;
  try {
    verifiedApproval = approvalGateway.verifyApproval(approvalObject, {
      action: parsedAction.action,
      target_binding: targetBinding,
      nowMs,
    });
  } catch (err) {
    if (err instanceof TrustLayerError && err.code === REJECTION_CODES.REJECTED_PAYLOAD_MISMATCH) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
        `Adulteração detectada no consentimento humano (action_hash ou target_binding): ${err.message}`,
      );
    }
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_INVALID,
      `Consentimento humano inválido: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  // Vincula approval_ref da capacidade ao approval_id do consentimento verificado em tempo constante
  if (!constantTimeEqualStrings(capabilityFields.approval_ref, verifiedApproval.approval_id)) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
      "approval_ref da capacidade não corresponde ao approval_id criptograficamente verificado.",
    );
  }

  // Vincula action_hash da capacidade ao action_hash verificado em tempo constante
  if (
    typeof capabilityFields.action_hash !== "string" ||
    !constantTimeEqualStrings(capabilityFields.action_hash.toLowerCase(), verifiedApproval.action_hash)
  ) {
    throw new AbscCapabilityError(
      ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
      "action_hash da capacidade diverge do action_hash aprovado pelo operador humano.",
    );
  }

  // Verifica vínculo completo dos 8 campos de alvo entre capabilityFields e targetBinding
  const bindingKeys = [
    "browser_family",
    "profile_id",
    "window_id",
    "tab_id",
    "frame_id",
    "origin",
    "resource_url",
    "navigation_generation",
  ];
  for (const key of bindingKeys) {
    if (!targetBinding || String(capabilityFields[key]) !== String(targetBinding[key])) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_CONSENT_TAMPERED,
        `Campo de alvo "${key}" da capacidade diverge do target_binding aprovado.`,
        { field: key },
      );
    }
  }

  return deepFreeze({
    valid: true,
    approval_id: verifiedApproval.approval_id,
    approval_ref: capabilityFields.approval_ref,
    action_hash: verifiedApproval.action_hash,
    target_binding_hash: verifiedApproval.target_binding_hash,
  });
}

/**
 * Portão stateful de verificação de capacidades `ABSC-CAPABILITY-C14N-1`, aplicando
 * anti-replay (por `nonce` e `token_id`), controle estrito de `max_uses` e revogação imediata.
 */
export class AbscCapabilityGate {
  /**
   * @param {{ publicKey: import("node:crypto").KeyObject|string|Buffer, receiverId: string, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object" || !options.publicKey) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_INVALID_SIGNATURE,
        "publicKey Ed25519 obrigatória na inicialização de AbscCapabilityGate.",
      );
    }
    if (typeof options.receiverId !== "string" || options.receiverId.trim().length === 0) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_AUDIENCE_MISMATCH,
        "receiverId obrigatório na inicialização de AbscCapabilityGate.",
      );
    }
    this._publicKey = options.publicKey;
    this._receiverId = options.receiverId;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._revokedTokens = new Map();
    this._nonceToToken = new Map();
    this._usedDispatchNonces = new Set();
    this._tokenUseCounts = new Map();
  }

  /**
   * Revoga imediatamente um `token_id` (em hex ou Buffer de 16 bytes).
   * @param {string|Buffer|Uint8Array} tokenId
   * @param {string} [reason]
   * @returns {Readonly<{ token_id_hex: string, revoked_at_ms: number, reason: string }>}
   */
  revoke(tokenId, reason = "REVOKED_BY_AUTHORITY") {
    const tidHex = parseExactBytes(tokenId, 16, "token_id").toString("hex");
    const rec = Object.freeze({
      token_id_hex: tidHex,
      revoked_at_ms: this._clock(),
      reason: String(reason),
    });
    this._revokedTokens.set(tidHex, rec);
    return rec;
  }

  /**
   * Verifica se um `token_id` está revogado.
   * @param {string|Buffer|Uint8Array} tokenId
   * @returns {boolean}
   */
  isRevoked(tokenId) {
    const buf = toRawBytesLoose(tokenId);
    if (!buf || buf.length !== 16) {
      return false;
    }
    return this._revokedTokens.has(buf.toString("hex"));
  }

  /**
   * Valida a capacidade sem consumir uso nem registrar replay (checagem pré-linearização).
   * @param {{ fields: Record<string, unknown>, signature: string, preimage_sha256?: string }} signedCapability
   * @param {{ nowMs?: number, expectedActionHash?: string }} [context]
   * @returns {Readonly<Record<string, unknown>>}
   */
  validate(signedCapability, context = {}) {
    const nowMs = context.nowMs !== undefined ? context.nowMs : this._clock();
    const verified = verifyCapabilityC14n(signedCapability, {
      publicKey: this._publicKey,
      receiverId: this._receiverId,
      nowMs,
      expectedActionHash: context.expectedActionHash,
    });

    if (this._revokedTokens.has(verified.token_id_hex)) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_CAPABILITY_REVOKED,
        `Capacidade revogada: token_id=${verified.token_id_hex}.`,
        { token_id: verified.token_id_hex },
      );
    }

    return verified;
  }

  /**
   * Valida e consome atomicamente um uso da capacidade no ponto de linearização,
   * aplicando detecção de replay e limite `max_uses`.
   * @param {{ fields: Record<string, unknown>, signature: string, preimage_sha256?: string }} signedCapability
   * @param {{ nowMs?: number, expectedActionHash?: string, dispatchNonce?: string }} [context]
   * @returns {Readonly<{ consumed: true, uses: number, max_uses: number, token_id_hex: string, nonce_hex: string, preimage_sha256: string }>}
   */
  consumeAtLinearization(signedCapability, context = {}) {
    const verified = this.validate(signedCapability, context);
    const { token_id_hex: tidHex, nonce_hex: nonceHex, fields } = verified;
    const maxUses = /** @type {number} */ (fields.max_uses);

    // Detecção de replay de nonce vinculado a outro token_id
    const existingTokenForNonce = this._nonceToToken.get(nonceHex);
    if (existingTokenForNonce && existingTokenForNonce !== tidHex) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_REPLAY_DETECTED,
        "Replay detectado: nonce já utilizado por outro token_id.",
        { token_id: tidHex },
      );
    }

    // Detecção de replay explícito de dispatchNonce
    if (context.dispatchNonce !== undefined) {
      if (typeof context.dispatchNonce !== "string" || context.dispatchNonce.length === 0) {
        throw new AbscCapabilityError(
          ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
          "dispatchNonce deve ser string não vazia quando informado.",
        );
      }
      if (this._usedDispatchNonces.has(context.dispatchNonce)) {
        throw new AbscCapabilityError(
          ABSC_ERROR_CODES.ABSC_REPLAY_DETECTED,
          "Replay detectado: dispatchNonce já consumido.",
          { token_id: tidHex },
        );
      }
    }

    const currentUses = this._tokenUseCounts.get(tidHex) ?? 0;

    // Para capacidades single-use (max_uses === 1), reenvio do mesmo nonce/token é replay
    if (maxUses === 1 && currentUses >= 1) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_REPLAY_DETECTED,
        "Replay detectado: capacidade de uso único já foi consumida.",
        { token_id: tidHex, uses: currentUses, max_uses: maxUses },
      );
    }

    // Para capacidades multi-use (max_uses > 1), exceder max_uses falha com ABSC_MAX_USES_EXCEEDED
    if (currentUses >= maxUses) {
      throw new AbscCapabilityError(
        ABSC_ERROR_CODES.ABSC_MAX_USES_EXCEEDED,
        `Limite max_uses (${maxUses}) excedido para token_id=${tidHex}.`,
        { token_id: tidHex, uses: currentUses, max_uses: maxUses },
      );
    }

    const nextUses = currentUses + 1;
    this._nonceToToken.set(nonceHex, tidHex);
    this._tokenUseCounts.set(tidHex, nextUses);
    if (context.dispatchNonce !== undefined) {
      this._usedDispatchNonces.add(context.dispatchNonce);
    }

    return Object.freeze({
      consumed: true,
      uses: nextUses,
      max_uses: maxUses,
      token_id_hex: tidHex,
      nonce_hex: nonceHex,
      preimage_sha256: verified.preimage_sha256,
    });
  }
}

/* -------------------------------------------------------------------------- */
/* 2. Máquina de Estados Estendida e Ponto de Linearização (ABSC-I13..I16)    */
/* -------------------------------------------------------------------------- */

/**
 * Máquina de estados estendida fail-closed com ponto de linearização atômico pré-despacho
 * (`ABSC-I13..ABSC-I16`, `ABSC-I27`).
 */
export class AbscActionStateMachine {
  /**
   * @param {{ capabilityGate: AbscCapabilityGate, tabWindowManager?: unknown, killSwitch?: unknown, containmentManager?: unknown, outcomeVerifier?: unknown, journal?: IndexedDbEffectJournalAdapter, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object" || !(options.capabilityGate instanceof AbscCapabilityGate)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "AbscCapabilityGate válido é obrigatório para AbscActionStateMachine.",
      );
    }
    this._capabilityGate = options.capabilityGate;
    this._tabWindowManager = options.tabWindowManager ?? null;
    this._killSwitch = options.killSwitch ?? null;
    this._containmentManager = options.containmentManager ?? null;
    this._outcomeVerifier = options.outcomeVerifier ?? new OutcomeVerifier();
    this._journal = options.journal ?? null;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
    this._actions = new Map();
  }

  #snapshot(record) {
    return deepFreeze({
      action_id: record.action_id,
      idempotency_key: record.idempotency_key,
      reconciliation_policy: record.reconciliation_policy,
      action_hash: record.action_hash,
      target_binding: record.target_binding,
      state: record.state,
      intent_durable_persisted: record.intent_durable_persisted,
      linearized: record.linearized,
      history: [...record.history],
    });
  }

  #requireRecord(actionId) {
    const rec = this._actions.get(actionId);
    if (!rec) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        `Ação não encontrada na máquina de estados: "${String(actionId)}".`,
        { action_id: actionId },
      );
    }
    return rec;
  }

  /**
   * Cria uma nova instância de ação no estado inicial `CREATED`.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, action_hash: string, target_binding: Record<string, unknown> }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  createAction(params) {
    if (!params || typeof params !== "object") {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "Parâmetros de criação da ação são obrigatórios.",
      );
    }
    const { action_id, idempotency_key, reconciliation_policy, action_hash, target_binding } = params;
    if (typeof action_id !== "string" || action_id.trim().length === 0 || this._actions.has(action_id)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        `action_id inválido ou duplicado: "${String(action_id)}".`,
      );
    }
    if (typeof idempotency_key !== "string" || idempotency_key.trim().length === 0) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        "idempotency_key obrigatório para criação da ação.",
      );
    }
    if (!VALID_RECONCILIATION_POLICIES.has(reconciliation_policy)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        `reconciliation_policy inválida: "${String(reconciliation_policy)}".`,
      );
    }
    if (typeof action_hash !== "string" || !HEX_64_LOWER_RE.test(action_hash.toLowerCase())) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        "action_hash deve ser SHA-256 hexadecimal de 64 caracteres.",
      );
    }
    if (!target_binding || typeof target_binding !== "object") {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        "target_binding obrigatório para criação da ação.",
      );
    }

    const record = {
      action_id,
      idempotency_key,
      reconciliation_policy,
      action_hash: action_hash.toLowerCase(),
      target_binding: structuredClone(target_binding),
      state: ABSC_ACTION_STATES.CREATED,
      intent_durable_persisted: false,
      linearized: false,
      history: [
        {
          from: null,
          to: ABSC_ACTION_STATES.CREATED,
          at_ms: this._clock(),
          metadata: {},
        },
      ],
    };

    this._actions.set(action_id, record);
    return this.#snapshot(record);
  }

  /**
   * Retorna o snapshot congelado atual de uma ação.
   * @param {string} actionId
   * @returns {Readonly<Record<string, unknown>>}
   */
  getAction(actionId) {
    return this.#snapshot(this.#requireRecord(actionId));
  }

  /**
   * Executa transição controlada seguindo `ABSC_ALLOWED_TRANSITIONS`, impondo
   * `ACKNOWLEDGED != COMPLETED` e imutabilidade de estados terminais.
   * @param {string} actionId
   * @param {string} nextState
   * @param {Record<string, unknown>} [metadata]
   * @returns {Readonly<Record<string, unknown>>}
   */
  transition(actionId, nextState, metadata = {}) {
    const rec = this.#requireRecord(actionId);
    const current = rec.state;

    if (TERMINAL_STATES.has(current)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_TERMINAL_STATE_IMMUTABLE,
        `Estado terminal "${current}" é imutável; transição para "${String(nextState)}" proibida.`,
        { action_id: actionId, current_state: current, attempted_state: nextState },
      );
    }

    // Proibição explícita de blind retry a partir de UNCONFIRMED
    if (current === ABSC_ACTION_STATES.UNCONFIRMED && nextState === ABSC_ACTION_STATES.DISPATCHED) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
        "Violação ABSC-I30: proibido blind retry a partir de UNCONFIRMED.",
        { action_id: actionId },
      );
    }

    const allowed = ABSC_ALLOWED_TRANSITIONS[current] ?? [];
    if (!allowed.includes(nextState)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
        `Transição proibida de "${current}" para "${String(nextState)}".`,
        { action_id: actionId, from: current, to: nextState },
      );
    }

    // ABSC-I13: ACKNOWLEDGED != COMPLETED — conclusão exige verificação explícita de resultado
    if (nextState === ABSC_ACTION_STATES.COMPLETED && metadata?.verified_outcome !== true) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_ACK_NOT_COMPLETED,
        "Violação ABSC-I13: ACKNOWLEDGED != COMPLETED; transição para COMPLETED exige evidência verificada.",
        { action_id: actionId, from: current },
      );
    }

    // UNCONFIRMED só resolve com política/prova explícita
    if (current === ABSC_ACTION_STATES.UNCONFIRMED && metadata?.explicit_reconciliation !== true) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_RECONCILIATION_POLICY_VIOLATION,
        "Resolução de UNCONFIRMED exige política de reconciliação explícita verificada.",
        { action_id: actionId, to: nextState },
      );
    }

    if (nextState === ABSC_ACTION_STATES.INTENT_DURABLE) {
      if (this._journal) {
        this._journal.appendEntry({
          action_id: rec.action_id,
          idempotency_key: rec.idempotency_key,
          reconciliation_policy: rec.reconciliation_policy,
          state: ABSC_ACTION_STATES.INTENT_DURABLE,
          action_hash: rec.action_hash,
          target_binding: rec.target_binding,
          metadata,
        });
      }
      rec.intent_durable_persisted = true;
    } else if (
      this._journal &&
      (nextState === ABSC_ACTION_STATES.DISPATCH_READY ||
        nextState === ABSC_ACTION_STATES.DISPATCHED ||
        nextState === ABSC_ACTION_STATES.ACKNOWLEDGED ||
        nextState === ABSC_ACTION_STATES.OUTCOME_PENDING ||
        nextState === ABSC_ACTION_STATES.COMPLETED ||
        nextState === ABSC_ACTION_STATES.FAILED ||
        nextState === ABSC_ACTION_STATES.UNCONFIRMED ||
        nextState === ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH)
    ) {
      this._journal.appendEntry({
        action_id: rec.action_id,
        idempotency_key: rec.idempotency_key,
        reconciliation_policy: rec.reconciliation_policy,
        state: nextState,
        action_hash: rec.action_hash,
        target_binding: rec.target_binding,
        metadata,
      });
    }

    rec.state = nextState;
    rec.history.push({
      from: current,
      to: nextState,
      at_ms: this._clock(),
      metadata: { ...metadata },
    });
    return this.#snapshot(rec);
  }

  /**
   * Cancela uma ação antes da linearização (`AUTHORIZED | INTENT_DURABLE | DISPATCH_READY -> CANCELLED_BEFORE_DISPATCH`).
   * @param {string} actionId
   * @param {string} reason
   * @returns {Readonly<Record<string, unknown>>}
   */
  cancelBeforeDispatch(actionId, reason = "CANCELLED_BEFORE_LINEARIZATION") {
    const rec = this.#requireRecord(actionId);
    if (TERMINAL_STATES.has(rec.state)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_TERMINAL_STATE_IMMUTABLE,
        `Ação em estado terminal "${rec.state}" não pode ser cancelada.`,
        { action_id: actionId, state: rec.state },
      );
    }
    if (!PRE_LINEARIZATION_CANCELLABLE_STATES.has(rec.state)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
        `CANCELLED_BEFORE_DISPATCH permitido apenas a partir de AUTHORIZED, INTENT_DURABLE ou DISPATCH_READY (atual: "${rec.state}").`,
        { action_id: actionId, state: rec.state },
      );
    }
    return this.transition(actionId, ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH, { reason });
  }

  /**
   * Executa o ponto de linearização atômico pré-despacho (`ABSC-I14`, `ABSC-I15`):
   * valida durabilidade de `INTENT_DURABLE`, `GlobalKillSwitch`, `ContainmentManager`,
   * revogação, expiração, nonce/`max_uses` e binding vivo em `TabWindowManager`.
   *
   * @param {{ action_id: string, signedCapability: Record<string, unknown>, dispatchFn: (ctx: Record<string, unknown>) => unknown, nowMs?: number, dispatchNonce?: string }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  linearizeAndDispatch({ action_id, signedCapability, dispatchFn, nowMs, dispatchNonce }) {
    const rec = this.#requireRecord(action_id);

    if (TERMINAL_STATES.has(rec.state)) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_TERMINAL_STATE_IMMUTABLE,
        `Ação em estado terminal "${rec.state}" não pode ser despachada.`,
        { action_id, state: rec.state },
      );
    }

    if (rec.state === ABSC_ACTION_STATES.UNCONFIRMED) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
        "Violação ABSC-I30: proibido blind retry a partir de UNCONFIRMED.",
        { action_id },
      );
    }

    if (rec.state !== ABSC_ACTION_STATES.DISPATCH_READY) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
        `Ponto de linearização exige estado DISPATCH_READY (atual: "${rec.state}").`,
        { action_id, state: rec.state },
      );
    }

    if (!rec.intent_durable_persisted) {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INTENT_NOT_DURABLE,
        "Violação ABSC-I29: INTENT_DURABLE deve ser gravado antes da linearização e do despacho.",
        { action_id },
      );
    }

    if (this._journal) {
      const latestJournal = this._journal.getLatestByActionId(action_id);
      if (!latestJournal) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_INTENT_NOT_DURABLE,
          "Violação ABSC-I29: entrada INTENT_DURABLE ausente no IndexedDbEffectJournalAdapter.",
          { action_id },
        );
      }
    }

    if (typeof dispatchFn !== "function") {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "dispatchFn obrigatória para execução no ponto de linearização.",
      );
    }

    // 1. Checagem de GlobalKillSwitch (ABSC-I14)
    if (this._killSwitch && typeof this._killSwitch.isActive === "function" && this._killSwitch.isActive()) {
      this.cancelBeforeDispatch(action_id, "KILL_SWITCH_ACTIVE_AT_LINEARIZATION");
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_KILL_SWITCH_ACTIVE,
        "GlobalKillSwitch ativo no ponto de linearização: ação cancelada em CANCELLED_BEFORE_DISPATCH.",
        { action_id },
      );
    }

    // 2. Checagem de ContainmentManager (ABSC-I14)
    if (
      this._containmentManager &&
      typeof this._containmentManager.isContained === "function" &&
      this._containmentManager.isContained(rec.target_binding.origin)
    ) {
      this.cancelBeforeDispatch(action_id, "CONTAINMENT_ACTIVE_AT_LINEARIZATION");
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_CONTAINMENT_ACTIVE,
        "ContainmentManager ativo no ponto de linearização: ação cancelada em CANCELLED_BEFORE_DISPATCH.",
        { action_id, scope: rec.target_binding.origin },
      );
    }

    // 3. Pré-validação de capacidade (assinatura, audience, revogação, expiração, action_hash)
    let validatedCap;
    try {
      validatedCap = this._capabilityGate.validate(signedCapability, {
        nowMs,
        expectedActionHash: rec.action_hash,
      });
    } catch (err) {
      if (
        err instanceof AbscCapabilityError &&
        (err.code === ABSC_ERROR_CODES.ABSC_CAPABILITY_REVOKED ||
          err.code === ABSC_ERROR_CODES.ABSC_CAPABILITY_EXPIRED)
      ) {
        this.cancelBeforeDispatch(action_id, err.code);
      }
      throw err;
    }

    // 4. Checagem de binding vivo no navegador (ABSC-I15): tab_id, frame_id, origin, navigation_generation
    const capFields = validatedCap.fields;
    if (this._tabWindowManager && typeof this._tabWindowManager.getCurrentBinding === "function") {
      let liveBinding;
      try {
        liveBinding = this._tabWindowManager.getCurrentBinding(capFields.tab_id);
      } catch (err) {
        this.cancelBeforeDispatch(action_id, "TAB_NOT_FOUND_AT_LINEARIZATION");
        throw new AbscStateMachineError(
          ABSC_ERROR_CODES.ABSC_TARGET_BINDING_DRIFT,
          `Aba alvo indisponível no ponto de linearização: ${err instanceof BrowserPlatformError ? err.message : String(err)}`,
          { action_id, tab_id: capFields.tab_id },
        );
      }

      if (!liveBinding || !liveBinding.active || !liveBinding.identity) {
        this.cancelBeforeDispatch(action_id, "TAB_INACTIVE_AT_LINEARIZATION");
        throw new AbscStateMachineError(
          ABSC_ERROR_CODES.ABSC_TARGET_BINDING_DRIFT,
          "Aba alvo encerrada ou inativa no ponto de linearização.",
          { action_id, tab_id: capFields.tab_id },
        );
      }

      const id = liveBinding.identity;
      if (
        String(id.browser_family) !== String(capFields.browser_family) ||
        String(id.profile_id) !== String(capFields.profile_id) ||
        String(id.window_id) !== String(capFields.window_id) ||
        String(id.tab_id) !== String(capFields.tab_id) ||
        String(id.frame_id) !== String(capFields.frame_id)
      ) {
        this.cancelBeforeDispatch(action_id, "TARGET_IDENTITY_DRIFT");
        throw new AbscStateMachineError(
          ABSC_ERROR_CODES.ABSC_TARGET_BINDING_DRIFT,
          "Divergência de tab_id/frame_id/window_id/profile_id/browser_family no ponto de linearização.",
          { action_id },
        );
      }

      if (liveBinding.origin !== capFields.origin) {
        this.cancelBeforeDispatch(action_id, "ORIGIN_MISMATCH_AT_LINEARIZATION");
        throw new AbscStateMachineError(
          ABSC_ERROR_CODES.ABSC_ORIGIN_MISMATCH,
          `Troca de origin detectada no ponto de linearização (esperado="${capFields.origin}", atual="${liveBinding.origin}").`,
          { action_id, expected_origin: capFields.origin, actual_origin: liveBinding.origin },
        );
      }

      if (liveBinding.navigation_generation !== capFields.navigation_generation) {
        this.cancelBeforeDispatch(action_id, "NAVIGATION_GENERATION_DRIFT");
        throw new AbscStateMachineError(
          ABSC_ERROR_CODES.ABSC_NAVIGATION_GENERATION_DRIFT,
          `Deriva de navigation_generation detectada (esperado=${capFields.navigation_generation}, atual=${liveBinding.navigation_generation}).`,
          {
            action_id,
            expected_generation: capFields.navigation_generation,
            actual_generation: liveBinding.navigation_generation,
          },
        );
      }
    }

    // 5. Consumo atômico de nonce / max_uses no ponto de linearização
    const consumed = this._capabilityGate.consumeAtLinearization(signedCapability, {
      nowMs,
      expectedActionHash: rec.action_hash,
      dispatchNonce,
    });

    // 6. Transição atômica DISPATCH_READY -> DISPATCHED (ponto sem retorno)
    rec.linearized = true;
    const dispatchedSnapshot = this.transition(action_id, ABSC_ACTION_STATES.DISPATCHED, {
      token_id_hex: consumed.token_id_hex,
      uses: consumed.uses,
      max_uses: consumed.max_uses,
    });

    const dispatchResult = dispatchFn({
      action_id,
      action_hash: rec.action_hash,
      idempotency_key: rec.idempotency_key,
      target_binding: rec.target_binding,
    });

    return deepFreeze({
      action: dispatchedSnapshot,
      capability_consumption: consumed,
      dispatch_result: dispatchResult ?? null,
    });
  }

  /**
   * Registra confirmação de recebimento (`ACKNOWLEDGED`), sem jamais promover para `COMPLETED`.
   * @param {string} actionId
   * @param {Record<string, unknown>} ackPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  recordAck(actionId, ackPayload = {}) {
    return this.transition(actionId, ABSC_ACTION_STATES.ACKNOWLEDGED, {
      ack_received: true,
      ack_payload: ackPayload,
    });
  }

  /**
   * Finaliza a ação em `COMPLETED` somente mediante evidência verificada de efeito (`ABSC-I13`).
   * @param {string} actionId
   * @param {{ adapter_ack: Record<string, unknown>, evidence: Record<string, unknown> }} verificationPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  completeWithVerifiedOutcome(actionId, verificationPayload) {
    const rec = this.#requireRecord(actionId);
    if (
      rec.state !== ABSC_ACTION_STATES.ACKNOWLEDGED &&
      rec.state !== ABSC_ACTION_STATES.OUTCOME_PENDING
    ) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
        `Conclusão com evidência exige estado ACKNOWLEDGED ou OUTCOME_PENDING (atual: "${rec.state}").`,
        { action_id: actionId, state: rec.state },
      );
    }

    const result = this._outcomeVerifier.verify({
      action_id: rec.action_id,
      action_hash: rec.action_hash,
      target_binding: rec.target_binding,
      adapter_ack: verificationPayload?.adapter_ack,
      evidence: verificationPayload?.evidence,
    });

    if (!result || result.verified !== true) {
      throw new AbscStateMachineError(
        ABSC_ERROR_CODES.ABSC_ACK_NOT_COMPLETED,
        "Violação ABSC-I13: ACK sem evidência verificada de efeito não pode concluir ação em COMPLETED.",
        { action_id: actionId, reason_code: result?.reason_code ?? null },
      );
    }

    return this.transition(actionId, ABSC_ACTION_STATES.COMPLETED, {
      verified_outcome: true,
      evidence_hash: result.evidence_hash,
    });
  }
}

/* -------------------------------------------------------------------------- */
/* 3. P0-01 — Recuperação de Service Worker MV3 (ABSC-I29, ABSC-I30)          */
/* -------------------------------------------------------------------------- */

/**
 * Cria um store persistente em memória compatível com a interface de transação
 * de `IndexedDB` para execução determinística em Node.js sem dependências externas.
 * @returns {{ type: "indexeddb", durability: "PERSISTENT", put: (entry: Record<string, unknown>) => void, getAll: () => Record<string, unknown>[] }}
 */
function createDefaultIndexedDbBackingStore() {
  /** @type {Record<string, unknown>[]} */
  const records = [];
  return {
    type: JOURNAL_BACKEND_TYPES.INDEXED_DB,
    durability: "PERSISTENT",
    put(entry) {
      records.push(structuredClone(entry));
    },
    getAll() {
      return records.map((r) => structuredClone(r));
    },
  };
}

/**
 * Valida fail-closed que o backend fornecido para o diário de efeitos é durável (`indexeddb`),
 * rejeitando explicitamente `chrome.storage.session` ou qualquer armazenamento volátil.
 *
 * @param {Record<string, unknown>} backend
 * @returns {true}
 */
export function assertDurableJournalBackend(backend) {
  if (!backend || typeof backend !== "object") {
    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
      "Backend de journal ausente ou inválido; apenas IndexedDB persistente é permitido.",
    );
  }

  const rawType = typeof backend.type === "string" ? backend.type.trim().toLowerCase() : "";
  const rawApi = typeof backend.api === "string" ? backend.api.trim().toLowerCase() : "";
  const durability = typeof backend.durability === "string" ? backend.durability.trim().toUpperCase() : "";

  if (
    rawType === JOURNAL_BACKEND_TYPES.CHROME_STORAGE_SESSION ||
    rawApi === JOURNAL_BACKEND_TYPES.CHROME_STORAGE_SESSION ||
    rawType.includes("session") ||
    rawApi.includes("session") ||
    backend.isSessionStorage === true ||
    backend.volatile === true
  ) {
    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
      "Violação ABSC-I29: chrome.storage.session e backends voláteis são proibidos como ledger durável.",
      { backend_type: rawType || rawApi || "volatile" },
    );
  }

  if (rawType !== JOURNAL_BACKEND_TYPES.INDEXED_DB || durability !== "PERSISTENT") {
    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
      `Backend não durável rejeitado (esperado type="indexeddb" e durability="PERSISTENT", recebido type="${rawType}", durability="${durability}").`,
      { backend_type: rawType, durability },
    );
  }

  if (typeof backend.put !== "function" || typeof backend.getAll !== "function") {
    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
      "Adaptador IndexedDB deve expor operações duráveis put() e getAll().",
    );
  }

  return true;
}

/**
 * Calcula o hash SHA-256 canônico de uma `EffectJournalEntry` (sem o campo `entry_hash`).
 * @param {Record<string, unknown>} entryWithoutHash
 * @returns {string}
 */
function computeJournalEntryHash(entryWithoutHash) {
  return sha256Hex(`${INTERNAL_JOURNAL_DOMAIN}${canonicalizeJcs(entryWithoutHash)}`);
}

/**
 * Adaptador durável em `IndexedDB` para gravação *append-only* encadeada por SHA-256
 * de `EffectJournalEntry` antes do envio ao navegador (`INTENT_DURABLE`, `ABSC-I29`).
 */
export class IndexedDbEffectJournalAdapter {
  /**
   * @param {{ backend?: Record<string, unknown>, storeName?: string, clock?: () => number }} [options]
   */
  constructor(options = {}) {
    const backend = options.backend ?? createDefaultIndexedDbBackingStore();
    assertDurableJournalBackend(backend);
    this._backend = backend;
    this._storeName = options.storeName ?? "absc_effect_journal";
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
  }

  /**
   * Anexa uma entrada `EffectJournalEntry` imutável e encadeada por SHA-256 ao store IndexedDB.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, state: string, action_hash: string, target_binding?: Record<string, unknown>, metadata?: Record<string, unknown> }} entryInput
   * @returns {Readonly<Record<string, unknown>>}
   */
  appendEntry(entryInput) {
    if (!entryInput || typeof entryInput !== "object") {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "Entrada de EffectJournalEntry inválida.",
      );
    }

    const integrity = this.verifyIntegrity();
    const existing = this._backend.getAll();
    const seq = existing.length;
    const prevHash = seq === 0 ? GENESIS_PREV_HASH : integrity.head_hash;

    const coreEntry = {
      store_name: this._storeName,
      seq,
      timestamp_ms: this._clock(),
      action_id: String(entryInput.action_id),
      idempotency_key: String(entryInput.idempotency_key),
      reconciliation_policy: String(entryInput.reconciliation_policy),
      state: String(entryInput.state),
      action_hash: String(entryInput.action_hash).toLowerCase(),
      target_binding: entryInput.target_binding ? structuredClone(entryInput.target_binding) : null,
      metadata: entryInput.metadata ? structuredClone(entryInput.metadata) : {},
      prev_hash: prevHash,
    };

    const entryHash = computeJournalEntryHash(coreEntry);
    const fullEntry = { ...coreEntry, entry_hash: entryHash };
    this._backend.put(fullEntry);
    return deepFreeze(fullEntry);
  }

  /**
   * Retorna todas as entradas persistidas no diário em ordem sequencial.
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  getEntries() {
    const raw = this._backend.getAll();
    return deepFreeze(raw);
  }

  /**
   * Retorna a última entrada persistida para um `action_id` específico.
   * @param {string} actionId
   * @returns {Readonly<Record<string, unknown>>|null}
   */
  getLatestByActionId(actionId) {
    const entries = this._backend.getAll();
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      if (entries[i].action_id === actionId) {
        return deepFreeze(entries[i]);
      }
    }
    return null;
  }

  /**
   * Verifica a integridade criptográfica de toda a cadeia SHA-256 *append-only* no IndexedDB,
   * detectando adulteração de payload, corrupção de hash, truncamento ou reordenação.
   * @returns {Readonly<{ valid: true, count: number, head_hash: string }>}
   */
  verifyIntegrity() {
    const entries = this._backend.getAll();
    let expectedPrevHash = GENESIS_PREV_HASH;

    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || typeof entry !== "object") {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
          `Entrada corrompida no índice ${i} do IndexedDB journal.`,
          { index: i },
        );
      }

      if (entry.seq !== i) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
          `Quebra de sequência (truncamento ou reordenação) no índice ${i}: seq=${String(entry.seq)}.`,
          { index: i, expected_seq: i, actual_seq: entry.seq },
        );
      }

      if (
        typeof entry.prev_hash !== "string" ||
        !constantTimeEqualStrings(entry.prev_hash, expectedPrevHash)
      ) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
          `Quebra de encadeamento prev_hash no índice ${i}.`,
          { index: i },
        );
      }

      const { entry_hash: providedHash, ...withoutHash } = entry;
      if (typeof providedHash !== "string" || !HEX_64_LOWER_RE.test(providedHash)) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
          `entry_hash ausente ou malformado no índice ${i}.`,
          { index: i },
        );
      }

      const expectedHash = computeJournalEntryHash(withoutHash);
      if (!constantTimeEqualStrings(providedHash, expectedHash)) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_JOURNAL_INTEGRITY_VIOLATION,
          `Adulteração detectada em EffectJournalEntry no índice ${i} (digest SHA-256 divergente).`,
          { index: i, action_id: entry.action_id },
        );
      }

      expectedPrevHash = providedHash;
    }

    return Object.freeze({
      valid: true,
      count: entries.length,
      head_hash: expectedPrevHash,
    });
  }
}

/**
 * Coordenador de recuperação P0-01 para suspensão/crash do Service Worker Manifest V3
 * (`ABSC-I29`, `ABSC-I30`), integrado ao `IndexedDbEffectJournalAdapter` e `LifecycleManager`.
 */
export class Mv3RecoveryCoordinator {
  /**
   * @param {{ journal: IndexedDbEffectJournalAdapter, lifecycleManager?: unknown, remoteReconciliationPublicKey?: import("node:crypto").KeyObject|string|Buffer, clock?: () => number }} options
   */
  constructor(options) {
    if (!options || typeof options !== "object" || !(options.journal instanceof IndexedDbEffectJournalAdapter)) {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_VOLATILE_LEDGER_REJECTED,
        "IndexedDbEffectJournalAdapter durável é obrigatório para Mv3RecoveryCoordinator.",
      );
    }
    this._journal = options.journal;
    this._lifecycleManager = options.lifecycleManager ?? null;
    this._remoteReconciliationPublicKey = options.remoteReconciliationPublicKey ?? null;
    this._clock = typeof options.clock === "function" ? options.clock : () => Date.now();
  }

  /**
   * Persiste duravelmente a intenção (`INTENT_DURABLE`) no `IndexedDB` antes do despacho.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, action_hash: string, target_binding: Record<string, unknown>, metadata?: Record<string, unknown> }} intent
   * @returns {Readonly<Record<string, unknown>>}
   */
  recordIntentDurable(intent) {
    if (!intent || typeof intent !== "object") {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "Intenção obrigatória para persistência INTENT_DURABLE.",
      );
    }
    if (!VALID_RECONCILIATION_POLICIES.has(intent.reconciliation_policy)) {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INVALID_FIELD_VALUE,
        `Política de reconciliação inválida para INTENT_DURABLE: "${String(intent.reconciliation_policy)}".`,
      );
    }
    return this._journal.appendEntry({
      action_id: intent.action_id,
      idempotency_key: intent.idempotency_key,
      reconciliation_policy: intent.reconciliation_policy,
      state: ABSC_ACTION_STATES.INTENT_DURABLE,
      action_hash: intent.action_hash,
      target_binding: intent.target_binding,
      metadata: { ...(intent.metadata ?? {}), durable_before_dispatch: true },
    });
  }

  /**
   * Reconcilia entradas em aberto após crash ou suspensão do Service Worker MV3:
   * - `INTENT_DURABLE` / `DISPATCH_READY` -> `CANCELLED_BEFORE_DISPATCH`
   * - `DISPATCHED` / `ACKNOWLEDGED` / `OUTCOME_PENDING` -> `UNCONFIRMED` (nunca `COMPLETED` nem `FAILED`).
   *
   * @param {{ crashReason?: string }} [options]
   * @returns {Readonly<{ reconciled: ReadonlyArray<Readonly<Record<string, unknown>>>, cancelled_before_dispatch: ReadonlyArray<string>, unconfirmed: ReadonlyArray<string> }>}
   */
  reconcileAfterCrash(options = {}) {
    const crashReason = options.crashReason ?? "MV3_SERVICE_WORKER_CRASH_OR_SUSPENSION";

    // Fail-closed: integridade da cadeia SHA-256 deve ser íntegra antes da reconciliação
    this._journal.verifyIntegrity();

    if (
      this._lifecycleManager &&
      typeof this._lifecycleManager.getState === "function" &&
      this._lifecycleManager.getState() === LIFECYCLE_STATE.ACTIVE &&
      typeof this._lifecycleManager.suspend === "function"
    ) {
      this._lifecycleManager.suspend(crashReason);
    }

    const entries = this._journal.getEntries();
    /** @type {Map<string, Record<string, unknown>>} */
    const latestByAction = new Map();
    for (const entry of entries) {
      latestByAction.set(/** @type {string} */ (entry.action_id), entry);
    }

    const reconciled = [];
    const cancelledBeforeDispatch = [];
    const unconfirmed = [];

    for (const [actionId, latest] of latestByAction.entries()) {
      const state = /** @type {string} */ (latest.state);
      if (PRE_DISPATCH_CRASH_STATES.has(state)) {
        const entry = this._journal.appendEntry({
          action_id: actionId,
          idempotency_key: /** @type {string} */ (latest.idempotency_key),
          reconciliation_policy: /** @type {string} */ (latest.reconciliation_policy),
          state: ABSC_ACTION_STATES.CANCELLED_BEFORE_DISPATCH,
          action_hash: /** @type {string} */ (latest.action_hash),
          target_binding: /** @type {Record<string, unknown>} */ (latest.target_binding),
          metadata: {
            reconciled_from: state,
            crash_reason: crashReason,
          },
        });
        reconciled.push(entry);
        cancelledBeforeDispatch.push(actionId);
      } else if (IN_FLIGHT_UNCERTAIN_STATES.has(state)) {
        const entry = this._journal.appendEntry({
          action_id: actionId,
          idempotency_key: /** @type {string} */ (latest.idempotency_key),
          reconciliation_policy: /** @type {string} */ (latest.reconciliation_policy),
          state: ABSC_ACTION_STATES.UNCONFIRMED,
          action_hash: /** @type {string} */ (latest.action_hash),
          target_binding: /** @type {Record<string, unknown>} */ (latest.target_binding),
          metadata: {
            reconciled_from: state,
            crash_reason: crashReason,
            blind_retry_prohibited: true,
          },
        });
        reconciled.push(entry);
        unconfirmed.push(actionId);
      }
    }

    return deepFreeze({
      reconciled,
      cancelled_before_dispatch: cancelledBeforeDispatch,
      unconfirmed,
    });
  }

  /**
   * Rejeita explicitamente qualquer tentativa de *blind retry* a partir de `UNCONFIRMED` (`ABSC-I30`).
   * @param {string} actionId
   * @returns {never}
   */
  attemptBlindRetry(actionId) {
    const latest = this._journal.getLatestByActionId(actionId);
    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
      `Violação ABSC-I30: blind retry estritamente proibido para ação "${String(actionId)}" (estado atual: "${latest?.state ?? "UNKNOWN"}").`,
      { action_id: actionId, current_state: latest?.state ?? null },
    );
  }

  /**
   * Resolve uma ação em estado `UNCONFIRMED` estritamente segundo sua `reconciliation_policy`:
   * - `AT_MOST_ONCE`: proíbe reexecução; encerra explicitamente como `FAILED` sem retry.
   * - `IDEMPOTENT_RETRY`: autoriza retry controlado apenas com a mesma `idempotency_key`.
   * - `REMOTE_RECONCILIATION`: resolve para `COMPLETED` ou `FAILED` apenas com prova remota Ed25519 verificada
   *   sobre `SHA256("ARKHE-AGI-BROWSER/REMOTE-RECONCILIATION/v1\0" || canonicalizeJcs(payload))`.
   *
   * @param {{ action_id: string, policy?: string, idempotency_key?: string, remote_proof?: Record<string, unknown>, retryFn?: (ctx: Record<string, unknown>) => unknown, abortReason?: string }} params
   * @returns {Readonly<Record<string, unknown>>}
   */
  resolveUnconfirmed(params) {
    if (!params || typeof params !== "object" || typeof params.action_id !== "string") {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INVALID_SCHEMA,
        "Parâmetros de resolução de UNCONFIRMED inválidos.",
      );
    }

    this._journal.verifyIntegrity();
    const latest = this._journal.getLatestByActionId(params.action_id);
    if (!latest || latest.state !== ABSC_ACTION_STATES.UNCONFIRMED) {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_INVALID_TRANSITION,
        `Ação "${params.action_id}" não está em estado UNCONFIRMED (estado atual: "${latest?.state ?? "INEXISTENTE"}").`,
        { action_id: params.action_id, state: latest?.state ?? null },
      );
    }

    const declaredPolicy = /** @type {string} */ (latest.reconciliation_policy);
    if (params.policy !== undefined && params.policy !== declaredPolicy) {
      throw new AbscRecoveryError(
        ABSC_ERROR_CODES.ABSC_RECONCILIATION_POLICY_VIOLATION,
        `Política solicitada ("${params.policy}") diverge da reconciliation_policy declarada ("${declaredPolicy}").`,
        { action_id: params.action_id, declared_policy: declaredPolicy, requested_policy: params.policy },
      );
    }

    if (declaredPolicy === RECONCILIATION_POLICIES.AT_MOST_ONCE) {
      if (params.retryFn !== undefined) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_BLIND_RETRY_FORBIDDEN,
          "Política AT_MOST_ONCE proíbe qualquer reexecução a partir de UNCONFIRMED.",
          { action_id: params.action_id, policy: declaredPolicy },
        );
      }
      return this._journal.appendEntry({
        action_id: params.action_id,
        idempotency_key: /** @type {string} */ (latest.idempotency_key),
        reconciliation_policy: declaredPolicy,
        state: ABSC_ACTION_STATES.FAILED,
        action_hash: /** @type {string} */ (latest.action_hash),
        target_binding: /** @type {Record<string, unknown>} */ (latest.target_binding),
        metadata: {
          resolution: "AT_MOST_ONCE_ABORTED_NO_RETRY",
          reason: params.abortReason ?? "AT_MOST_ONCE_REQUIRES_NO_REEXECUTION",
          explicit_reconciliation: true,
        },
      });
    }

    if (declaredPolicy === RECONCILIATION_POLICIES.IDEMPOTENT_RETRY) {
      if (
        typeof params.idempotency_key !== "string" ||
        !constantTimeEqualStrings(params.idempotency_key, /** @type {string} */ (latest.idempotency_key))
      ) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_IDEMPOTENCY_KEY_MISMATCH,
          "IDEMPOTENT_RETRY exige exatamente a mesma idempotency_key da intenção original.",
          { action_id: params.action_id },
        );
      }
      if (typeof params.retryFn !== "function") {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_RECONCILIATION_POLICY_VIOLATION,
          "IDEMPOTENT_RETRY exige função retryFn controlada para reexecução idempotente.",
          { action_id: params.action_id },
        );
      }

      const retryOutcome = params.retryFn({
        action_id: params.action_id,
        idempotency_key: latest.idempotency_key,
        action_hash: latest.action_hash,
        target_binding: latest.target_binding,
      });

      const finalState =
        retryOutcome && typeof retryOutcome === "object" && retryOutcome.verified === true
          ? ABSC_ACTION_STATES.COMPLETED
          : ABSC_ACTION_STATES.FAILED;

      return this._journal.appendEntry({
        action_id: params.action_id,
        idempotency_key: /** @type {string} */ (latest.idempotency_key),
        reconciliation_policy: declaredPolicy,
        state: finalState,
        action_hash: /** @type {string} */ (latest.action_hash),
        target_binding: /** @type {Record<string, unknown>} */ (latest.target_binding),
        metadata: {
          resolution: "IDEMPOTENT_RETRY_EXECUTED",
          explicit_reconciliation: true,
          verified_outcome: finalState === ABSC_ACTION_STATES.COMPLETED,
          evidence_hash: retryOutcome?.evidence_hash ?? null,
        },
      });
    }

    if (declaredPolicy === RECONCILIATION_POLICIES.REMOTE_RECONCILIATION) {
      if (!this._remoteReconciliationPublicKey) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
          "Chave pública de reconciliação remota ausente no Mv3RecoveryCoordinator.",
        );
      }
      const proof = params.remote_proof;
      if (!proof || typeof proof !== "object" || typeof proof.signature !== "string") {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
          "REMOTE_RECONCILIATION exige prova remota assinada com Ed25519.",
        );
      }

      const { signature, ...proofPayload } = proof;
      if (
        proofPayload.action_id !== params.action_id ||
        !constantTimeEqualStrings(proofPayload.idempotency_key, latest.idempotency_key) ||
        !constantTimeEqualStrings(
          typeof proofPayload.action_hash === "string" ? proofPayload.action_hash.toLowerCase() : "",
          latest.action_hash,
        ) ||
        (proofPayload.final_state !== ABSC_ACTION_STATES.COMPLETED &&
          proofPayload.final_state !== ABSC_ACTION_STATES.FAILED)
      ) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
          "Prova remota diverge em action_id, idempotency_key, action_hash ou final_state.",
          { action_id: params.action_id },
        );
      }

      const sigBuf = toRawBytesLoose(signature);
      if (!sigBuf || sigBuf.length !== 64) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
          "Assinatura Ed25519 da prova remota malformada.",
        );
      }

      const proofDigest = sha256Buffer(
        Buffer.from(`${INTERNAL_REMOTE_PROOF_DOMAIN}${canonicalizeJcs(proofPayload)}`, "utf8"),
      );

      let sigValid = false;
      try {
        sigValid = crypto.verify(null, proofDigest, this._remoteReconciliationPublicKey, sigBuf);
      } catch {
        sigValid = false;
      }

      if (!sigValid) {
        throw new AbscRecoveryError(
          ABSC_ERROR_CODES.ABSC_REMOTE_PROOF_INVALID,
          "Assinatura Ed25519 da prova de reconciliação remota inválida.",
          { action_id: params.action_id },
        );
      }

      return this._journal.appendEntry({
        action_id: params.action_id,
        idempotency_key: /** @type {string} */ (latest.idempotency_key),
        reconciliation_policy: declaredPolicy,
        state: proofPayload.final_state,
        action_hash: /** @type {string} */ (latest.action_hash),
        target_binding: /** @type {Record<string, unknown>} */ (latest.target_binding),
        metadata: {
          resolution: "REMOTE_RECONCILIATION_VERIFIED",
          explicit_reconciliation: true,
          verified_outcome: proofPayload.final_state === ABSC_ACTION_STATES.COMPLETED,
          proof_digest: proofDigest.toString("hex"),
        },
      });
    }

    throw new AbscRecoveryError(
      ABSC_ERROR_CODES.ABSC_RECONCILIATION_POLICY_VIOLATION,
      `Política de reconciliação desconhecida: "${String(declaredPolicy)}".`,
    );
  }
}
