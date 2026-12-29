/**
 * @fileoverview Contrato de interfaces para `ABSC-CAPABILITY-C14N-1`, Máquina de Estados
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
 * Políticas explícitas de reconciliação permitidas para resolução de estado `UNCONFIRMED`.
 * @readonly
 */
export const RECONCILIATION_POLICIES = Object.freeze({
  AT_MOST_ONCE: "AT_MOST_ONCE",
  IDEMPOTENT_RETRY: "IDEMPOTENT_RETRY",
  REMOTE_RECONCILIATION: "REMOTE_RECONCILIATION",
});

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
/* Interfaces de ABSC-CAPABILITY-C14N-1 (ABSC-I03..ABSC-I10, ABSC-I28)        */
/* -------------------------------------------------------------------------- */

/**
 * Faz o parse estrito de uma ação JSON bruta (rejeitando chaves duplicadas e valores
 * não finitos) e calcula o `action_hash` SHA-256 canônico.
 *
 * @param {string|Record<string, unknown>} rawAction - String JSON bruta ou objeto plano de ação.
 * @returns {Readonly<{ action: Record<string, unknown>, canonical_json: string, action_hash: string }>}
 */
export function parseAndHashRawAction(_rawAction) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Codifica um único campo TLV determinístico: `U16BE(n) || U32BE(len(value_bytes)) || value_bytes`.
 *
 * @param {number} fieldNumber - Número canônico do campo (`1..27`).
 * @param {Buffer|Uint8Array} valueBytes - Bytes canônicos do valor do campo.
 * @returns {Buffer}
 */
export function encodeCapabilityFieldTlv(_fieldNumber, _valueBytes) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Valida estritamente os 27 campos da capacidade e produz o pré-imagem binário
 * determinístico `DOMAIN_SEPARATOR || FIELD(1) || ... || FIELD(27)`.
 *
 * @param {Record<string, unknown>} capabilityFields - Objeto contendo exatamente os 27 campos canônicos.
 * @returns {Buffer}
 */
export function encodeCapabilityC14nPreimage(_capabilityFields) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Calcula o digest `SHA256(preimage)` de uma capacidade `ABSC-CAPABILITY-C14N-1`.
 *
 * @param {Record<string, unknown>} capabilityFields - Objeto contendo exatamente os 27 campos canônicos.
 * @returns {Buffer}
 */
export function computeCapabilityDigest(_capabilityFields) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Assina uma capacidade `ABSC-CAPABILITY-C14N-1` com `Ed25519(sk_issuer, SHA256(preimage))`.
 *
 * @param {Record<string, unknown>} capabilityFields - Os 27 campos obrigatórios da capacidade.
 * @param {import("node:crypto").KeyObject|string|Buffer} privateKey - Chave privada Ed25519 do emissor.
 * @returns {Readonly<{ fields: Record<string, unknown>, preimage_sha256: string, signature: string, signature_alg: "Ed25519" }>}
 */
export function signCapabilityC14n(_capabilityFields, _privateKey) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Verifica assinatura Ed25519, separador de domínio, integridade TLV dos 27 campos,
 * `audience_id == receiver_id`, `token_id != nonce`, expiração e digests em tempo constante.
 *
 * @param {{ fields: Record<string, unknown>, preimage_sha256?: string, signature: string, signature_alg?: string }} signedCapability
 * @param {{ publicKey: import("node:crypto").KeyObject|string|Buffer, receiverId: string, nowMs?: number, expectedActionHash?: string }} options
 * @returns {Readonly<{ valid: true, preimage_sha256: string, token_id_hex: string, nonce_hex: string, fields: Record<string, unknown> }>}
 */
export function verifyCapabilityC14n(_signedCapability, _options) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Verifica o vínculo criptográfico de consentimento humano (`ABSC-I28`) ligando `approval_ref`
 * ao `action_hash` e ao alvo (`target_binding`), rejeitando qualquer mutação de 1 byte.
 *
 * @param {{ capabilityFields: Record<string, unknown>, action: string|Record<string, unknown>, targetBinding: Record<string, unknown>, approvalGateway: unknown, approvalObject: Record<string, unknown>, nowMs?: number }} params
 * @returns {Readonly<{ valid: true, approval_id: string, approval_ref: string, action_hash: string, target_binding_hash: string }>}
 */
export function verifyHumanConsentBinding(_params) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Portão stateful de verificação de capacidades `ABSC-CAPABILITY-C14N-1`, aplicando
 * anti-replay (por `nonce` e `token_id`), controle estrito de `max_uses` e revogação imediata.
 */
export class AbscCapabilityGate {
  /**
   * @param {{ publicKey: import("node:crypto").KeyObject|string|Buffer, receiverId: string, clock?: () => number }} _options
   */
  constructor(_options) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Revoga imediatamente um `token_id` (em hex ou Buffer de 16 bytes).
   * @param {string|Buffer|Uint8Array} _tokenId
   * @param {string} [_reason]
   * @returns {Readonly<{ token_id_hex: string, revoked_at_ms: number, reason: string }>}
   */
  revoke(_tokenId, _reason) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Verifica se um `token_id` está revogado.
   * @param {string|Buffer|Uint8Array} _tokenId
   * @returns {boolean}
   */
  isRevoked(_tokenId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Valida a capacidade sem consumir uso nem registrar replay (checagem pré-linearização).
   * @param {{ fields: Record<string, unknown>, signature: string, preimage_sha256?: string }} _signedCapability
   * @param {{ nowMs?: number, expectedActionHash?: string }} [_context]
   * @returns {Readonly<Record<string, unknown>>}
   */
  validate(_signedCapability, _context) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Valida e consome atomicamente um uso da capacidade no ponto de linearização,
   * aplicando detecção de replay e limite `max_uses`.
   * @param {{ fields: Record<string, unknown>, signature: string, preimage_sha256?: string }} _signedCapability
   * @param {{ nowMs?: number, expectedActionHash?: string, dispatchNonce?: string }} [_context]
   * @returns {Readonly<{ consumed: true, uses: number, max_uses: number, token_id_hex: string, nonce_hex: string, preimage_sha256: string }>}
   */
  consumeAtLinearization(_signedCapability, _context) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/* -------------------------------------------------------------------------- */
/* Interfaces da Máquina de Estados Estendida e Linearização (ABSC-I13..I16)  */
/* -------------------------------------------------------------------------- */

/**
 * Máquina de estados estendida fail-closed com ponto de linearização atômico pré-despacho
 * (`ABSC-I13..ABSC-I16`, `ABSC-I27`).
 */
export class AbscActionStateMachine {
  /**
   * @param {{ capabilityGate: AbscCapabilityGate, tabWindowManager?: unknown, killSwitch?: unknown, containmentManager?: unknown, outcomeVerifier?: unknown, journal?: IndexedDbEffectJournalAdapter, clock?: () => number }} _options
   */
  constructor(_options) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Cria uma nova instância de ação no estado inicial `CREATED`.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, action_hash: string, target_binding: Record<string, unknown> }} _params
   * @returns {Readonly<Record<string, unknown>>}
   */
  createAction(_params) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna o snapshot congelado atual de uma ação.
   * @param {string} _actionId
   * @returns {Readonly<Record<string, unknown>>}
   */
  getAction(_actionId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Executa transição controlada seguindo `ABSC_ALLOWED_TRANSITIONS`, impondo
   * `ACKNOWLEDGED != COMPLETED` e imutabilidade de estados terminais.
   * @param {string} _actionId
   * @param {string} _nextState
   * @param {Record<string, unknown>} [_metadata]
   * @returns {Readonly<Record<string, unknown>>}
   */
  transition(_actionId, _nextState, _metadata) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Cancela uma ação antes da linearização (`AUTHORIZED | INTENT_DURABLE | DISPATCH_READY -> CANCELLED_BEFORE_DISPATCH`).
   * @param {string} _actionId
   * @param {string} _reason
   * @returns {Readonly<Record<string, unknown>>}
   */
  cancelBeforeDispatch(_actionId, _reason) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Executa o ponto de linearização atômico pré-despacho (`ABSC-I14`, `ABSC-I15`):
   * valida durabilidade de `INTENT_DURABLE`, `GlobalKillSwitch`, `ContainmentManager`,
   * revogação, expiração, nonce/`max_uses` e binding vivo em `TabWindowManager`.
   *
   * @param {{ action_id: string, signedCapability: Record<string, unknown>, dispatchFn: (ctx: Record<string, unknown>) => unknown, nowMs?: number }} _params
   * @returns {Readonly<Record<string, unknown>>}
   */
  linearizeAndDispatch(_params) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Registra confirmação de recebimento (`ACKNOWLEDGED`), sem jamais promover para `COMPLETED`.
   * @param {string} _actionId
   * @param {Record<string, unknown>} _ackPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  recordAck(_actionId, _ackPayload) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Finaliza a ação em `COMPLETED` somente mediante evidência verificada de efeito (`ABSC-I13`).
   * @param {string} _actionId
   * @param {{ adapter_ack: Record<string, unknown>, evidence: Record<string, unknown> }} _verificationPayload
   * @returns {Readonly<Record<string, unknown>>}
   */
  completeWithVerifiedOutcome(_actionId, _verificationPayload) {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/* -------------------------------------------------------------------------- */
/* Interfaces de P0-01 — Recuperação de Service Worker MV3 (ABSC-I29..I30)    */
/* -------------------------------------------------------------------------- */

/**
 * Valida fail-closed que o backend fornecido para o diário de efeitos é durável (`indexeddb`),
 * rejeitando explicitamente `chrome.storage.session` ou qualquer armazenamento volátil.
 *
 * @param {Record<string, unknown>} _backend
 * @returns {true}
 */
export function assertDurableJournalBackend(_backend) {
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Adaptador durável em `IndexedDB` para gravação *append-only* encadeada por SHA-256
 * de `EffectJournalEntry` antes do envio ao navegador (`INTENT_DURABLE`, `ABSC-I29`).
 */
export class IndexedDbEffectJournalAdapter {
  /**
   * @param {{ backend?: Record<string, unknown>, storeName?: string, clock?: () => number }} [_options]
   */
  constructor(_options) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Anexa uma entrada `EffectJournalEntry` imutável e encadeada por SHA-256 ao store IndexedDB.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, state: string, action_hash: string, target_binding?: Record<string, unknown>, metadata?: Record<string, unknown> }} _entryInput
   * @returns {Readonly<Record<string, unknown>>}
   */
  appendEntry(_entryInput) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna todas as entradas persistidas no diário em ordem sequencial.
   * @returns {ReadonlyArray<Readonly<Record<string, unknown>>>}
   */
  getEntries() {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna a última entrada persistida para um `action_id` específico.
   * @param {string} _actionId
   * @returns {Readonly<Record<string, unknown>>|null}
   */
  getLatestByActionId(_actionId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Verifica a integridade criptográfica de toda a cadeia SHA-256 *append-only* no IndexedDB,
   * detectando adulteração de payload, corrupção de hash, truncamento ou reordenação.
   * @returns {Readonly<{ valid: true, count: number, head_hash: string }>}
   */
  verifyIntegrity() {
    throw new Error("NOT_IMPLEMENTED");
  }
}

/**
 * Coordenador de recuperação P0-01 para suspensão/crash do Service Worker Manifest V3
 * (`ABSC-I29`, `ABSC-I30`), integrado ao `IndexedDbEffectJournalAdapter` e `LifecycleManager`.
 */
export class Mv3RecoveryCoordinator {
  /**
   * @param {{ journal: IndexedDbEffectJournalAdapter, lifecycleManager?: unknown, remoteReconciliationPublicKey?: import("node:crypto").KeyObject|string|Buffer, clock?: () => number }} _options
   */
  constructor(_options) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Persiste duravelmente a intenção (`INTENT_DURABLE`) no `IndexedDB` antes do despacho.
   * @param {{ action_id: string, idempotency_key: string, reconciliation_policy: string, action_hash: string, target_binding: Record<string, unknown>, metadata?: Record<string, unknown> }} _intent
   * @returns {Readonly<Record<string, unknown>>}
   */
  recordIntentDurable(_intent) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Reconcilia entradas em aberto após crash ou suspensão do Service Worker MV3:
   * - `INTENT_DURABLE` / `DISPATCH_READY` -> `CANCELLED_BEFORE_DISPATCH`
   * - `DISPATCHED` / `ACKNOWLEDGED` / `OUTCOME_PENDING` -> `UNCONFIRMED` (nunca `COMPLETED` nem `FAILED`).
   *
   * @param {{ crashReason?: string }} [_options]
   * @returns {Readonly<{ reconciled: ReadonlyArray<Readonly<Record<string, unknown>>>, cancelled_before_dispatch: ReadonlyArray<string>, unconfirmed: ReadonlyArray<string> }>}
   */
  reconcileAfterCrash(_options) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Rejeita explicitamente qualquer tentativa de *blind retry* a partir de `UNCONFIRMED` (`ABSC-I30`).
   * @param {string} _actionId
   * @returns {never}
   */
  attemptBlindRetry(_actionId) {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Resolve uma ação em estado `UNCONFIRMED` estritamente segundo sua `reconciliation_policy`:
   * - `AT_MOST_ONCE`: proíbe reexecução; encerra explicitamente como `FAILED` sem retry.
   * - `IDEMPOTENT_RETRY`: autoriza retry controlado apenas com a mesma `idempotency_key`.
   * - `REMOTE_RECONCILIATION`: resolve para `COMPLETED` ou `FAILED` apenas com prova remota Ed25519 verificada.
   *
   * @param {{ action_id: string, policy?: string, idempotency_key?: string, remote_proof?: Record<string, unknown>, retryFn?: (ctx: Record<string, unknown>) => unknown, abortReason?: string }} _params
   * @returns {Readonly<Record<string, unknown>>}
   */
  resolveUnconfirmed(_params) {
    throw new Error("NOT_IMPLEMENTED");
  }
}
