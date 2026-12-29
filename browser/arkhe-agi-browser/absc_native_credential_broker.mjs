/**
 * @fileoverview Contrato de interface e implementação *fail-closed* do PR 6 (Onda 2)
 * do **Arkhe AGI Browser**:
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
 * @readonly
 */
export const INSTRUCTION_HIERARCHY_LEVELS = Object.freeze({
  SYSTEM_POLICY: "SYSTEM_POLICY",
  USER_APPROVED_TASK: "USER_APPROVED_TASK",
  UNTRUSTED_EXTERNAL_CONTENT: "UNTRUSTED_EXTERNAL_CONTENT",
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
});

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
  void payload;
  void allowedKeys;
  void requiredKeys;
  void contextLabel;
  throw new Error("NOT_IMPLEMENTED");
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
  void params;
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Constrói a mensagem `AUTH_RESPONSE` assinada em Ed25519 pela extensão para o passo 3 do handshake mútuo.
 *
 * @param {{
 *   hello: { version: string, extension_id: string, client_nonce: string },
 *   challenge: { server_nonce: string, host_pubkey_fingerprint: string, timestamp_ms: number },
 *   capability_token: Record<string, unknown>,
 *   extensionPrivateKey: import("node:crypto").KeyObject,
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
  void params;
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Verifica a assinatura mútua do host na resposta `SESSION_ACCEPTED` (passo 4 do handshake).
 *
 * @param {{
 *   sessionAccepted: Record<string, unknown>,
 *   expectedTranscriptHash: string,
 *   hostPublicKey: import("node:crypto").KeyObject,
 * }} params
 * @returns {boolean}
 */
export function verifyHostSessionAcceptance(params) {
  void params;
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * P0-02 — Host de Mensageria Nativa (*Native Messaging Host*) fail-closed (`ABSC-I31`).
 * Implementa handshake mútuo em 4 passos, allowlist fechada de 7 operações e validação
 * estrita de campos conhecidos.
 */
export class NativeMessagingHost {
  /**
   * @param {{
   *   hostKeyPair?: { publicKey: import("node:crypto").KeyObject, privateKey: import("node:crypto").KeyObject },
   *   trustedExtensions: Record<string, import("node:crypto").KeyObject> | Map<string, import("node:crypto").KeyObject>,
   *   capabilityValidator?: (token: Record<string, unknown>) => boolean,
   *   credentialBroker?: CredentialBroker,
   *   containmentManager?: unknown,
   *   clock?: () => number,
   *   challengeTtlMs?: number,
   *   sessionTtlMs?: number,
   *   available?: boolean,
   * }} options
   */
  constructor(options) {
    void options;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna o fingerprint SHA-256 da chave pública Ed25519 do host.
   * @returns {string}
   */
  getHostPubkeyFingerprint() {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Define a disponibilidade operacional do host (para testes de indisponibilidade fail-closed).
   * @param {boolean} available
   */
  setAvailable(available) {
    void available;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Passo 1 -> Passo 2 do handshake mútuo: valida `HELLO` e emite `CHALLENGE` com nonce 32B.
   * @param {Record<string, unknown>} helloMessage
   * @returns {Readonly<Record<string, unknown>>}
   */
  handleHello(helloMessage) {
    void helloMessage;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Passo 3 -> Passo 4 do handshake mútuo: valida `AUTH_RESPONSE` em tempo constante e emite `SESSION_ACCEPTED`.
   * @param {Record<string, unknown>} authResponse
   * @returns {Readonly<Record<string, unknown>>}
   */
  handleAuthResponse(authResponse) {
    void authResponse;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Despacha uma operação autenticada estritamente limitada à allowlist das 7 operações enumeradas.
   * @param {Record<string, unknown>} request
   * @returns {Readonly<Record<string, unknown>>}
   */
  dispatchOperation(request) {
    void request;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Verifica a assinatura Ed25519 de um recibo emitido pelo host.
   * @param {Record<string, unknown>} receipt
   * @returns {boolean}
   */
  verifySignedReceipt(receipt) {
    void receipt;
    throw new Error("NOT_IMPLEMENTED");
  }
}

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
  void payload;
  void protectedSecrets;
  void surfaceName;
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * P0-03 — Credential Broker & Blind Autofill *fail-closed* (`ABSC-I32`, `ABSC-I33`).
 * Armazena segredos em cofre isolado, impõe correspondência exata de `origin` e `TabIdentity` /
 * `navigation_generation`, e entrega credenciais exclusivamente ao `targetFieldSink` sem jamais
 * expor segredos ao agente, canal cognitivo, logs, traces, erros ou recibos.
 */
export class CredentialBroker {
  /**
   * @param {{
   *   signingKeyPair?: { publicKey: import("node:crypto").KeyObject, privateKey: import("node:crypto").KeyObject },
   *   tabWindowManager?: unknown,
   *   clock?: () => number,
   *   available?: boolean,
   * }} [options]
   */
  constructor(options = {}) {
    void options;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Define a disponibilidade do cofre/broker (quando `false`, operações retornam `UNAVAILABLE` fail-closed).
   * @param {boolean} available
   */
  setAvailable(available) {
    void available;
    throw new Error("NOT_IMPLEMENTED");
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
    void entry;
    throw new Error("NOT_IMPLEMENTED");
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
    void request;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Aprova explicitamente uma solicitação em estado `CREDENTIAL_FILL_REQUESTED`, transitando para `APPROVED`.
   * @param {string} requestId
   * @param {{ approval_ref: string, approver_id: string }} approval
   * @returns {Readonly<Record<string, unknown>>}
   */
  approveCredentialFill(requestId, approval) {
    void requestId;
    void approval;
    throw new Error("NOT_IMPLEMENTED");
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
    void requestId;
    void execution;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Consulta o estado seguro (livre de segredos) de uma operação de preenchimento.
   * @param {string} requestId
   * @returns {Readonly<Record<string, unknown>> | null}
   */
  getFillOperation(requestId) {
    void requestId;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna os logs de auditoria do broker (sempre sanitizados e auditados contra vazamento de segredo).
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  getAuditLogs() {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Retorna os traces de execução do broker (sempre sanitizados e auditados contra vazamento de segredo).
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  getTraces() {
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Audita um artefato arbitrário contra todos os segredos registrados no cofre (`ABSC-I32`).
   * @param {unknown} artifact
   * @param {string} [surfaceName]
   * @returns {true}
   */
  assertArtifactFreeOfSecrets(artifact, surfaceName = "artifact") {
    void artifact;
    void surfaceName;
    throw new Error("NOT_IMPLEMENTED");
  }
}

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
  void params;
  throw new Error("NOT_IMPLEMENTED");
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
  void record;
  void rawContent;
  throw new Error("NOT_IMPLEMENTED");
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
  void params;
  throw new Error("NOT_IMPLEMENTED");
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
  void params;
  throw new Error("NOT_IMPLEMENTED");
}

/**
 * Registro *fail-closed* de `PlatformCapability` (`ABSC-I21..ABSC-I24`, `CTRL-BASE-001`).
 * Impõe a regra epistêmica de que suporte documental não equivale a capacidade testada em runtime,
 * exigindo artefato de verificação com SHA-256 válido e teste negativo/adversarial aprovado para
 * promoção a `TESTED` ou `ENFORCED_VERIFIED`.
 */
export class PlatformCapabilityRegistry {
  /**
   * @param {{ clock?: () => number }} [options]
   */
  constructor(options = {}) {
    void options;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Registra uma capacidade de plataforma no schema canônico de 8 campos.
   * Por padrão nasce em `SUPPORTED_BY_DOCUMENTATION` ou `UNSUPPORTED` (nunca promovida sem artefato).
   * @param {Record<string, unknown>} capability
   * @returns {Readonly<Record<string, unknown>>}
   */
  register(capability) {
    void capability;
    throw new Error("NOT_IMPLEMENTED");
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
    void capabilityId;
    void promotionRequest;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Recupera uma capacidade registrada por `capability_id`.
   * @param {string} capabilityId
   * @returns {Readonly<Record<string, unknown>> | undefined}
   */
  get(capabilityId) {
    void capabilityId;
    throw new Error("NOT_IMPLEMENTED");
  }

  /**
   * Lista todas as capacidades registradas como coleção imutável.
   * @returns {readonly Readonly<Record<string, unknown>>[]}
   */
  list() {
    throw new Error("NOT_IMPLEMENTED");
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
  void controlRegistry;
  void options;
  throw new Error("NOT_IMPLEMENTED");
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
  throw new Error("NOT_IMPLEMENTED");
}
