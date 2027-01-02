/**
 * Contratos normativos do pacote `@arkhe/p2p-browser-sdk`.
 *
 * Invariantes e critérios cobertos:
 * - `I-01`: Estado exibido deriva estritamente de evidência viva da sessão (zero métricas sintéticas).
 * - `I-11`: Identidade criptográfica local (`DID/Ed25519`) sem exposição de segredo privado (`extractable: false`).
 * - `I-13`: Limitações estruturais do Browser Node declaradas explicitamente na telemetria.
 * - `P2P-AC01`, `P2P-AC22..AC24`, `P2P-AC28`, `P2P-AC30`: Núcleo Browser Node desacoplado,
 *   handshake autenticado com relays P2 sob allowlist explícita e comportamento fail-closed desconectado.
 */

export const P2P_BROWSER_PROTOCOL_VERSION = "arkhe-p2p-browser/1" as const;
export const P2P_BROWSER_HANDSHAKE_PATH = "/p2p/browser-handshake" as const;

export type BrowserActiveTransport =
  | "webrtc"
  | "webtransport"
  | "circuit-relay-v2";

export const P2P_BROWSER_INVARIANTS = Object.freeze([
  "I-01",
  "I-11",
  "I-13",
  "P2P-AC01",
  "P2P-AC22",
  "P2P-AC23",
  "P2P-AC24",
  "P2P-AC28",
  "P2P-AC30",
] as const);

export type P2PErrorCode =
  | "WEBCRYPTO_UNAVAILABLE"
  | "KEY_EXTRACTABLE_VIOLATION"
  | "IDENTITY_NOT_INITIALIZED"
  | "INVALID_DID_FORMAT"
  | "UNSUPPORTED_IDENTITY_ALGORITHM"
  | "INVALID_IDENTITY_KEY_MATERIAL"
  | "PQC_PROVIDER_UNAVAILABLE"
  | "RELAY_NOT_ALLOWLISTED"
  | "INSECURE_RELAY_SCHEME"
  | "HANDSHAKE_CHALLENGE_INVALID"
  | "HANDSHAKE_SIGNATURE_INVALID"
  | "HANDSHAKE_TIMEOUT"
  | "DISCONNECTED_FAIL_CLOSED"
  | "TELEMETRY_INTEGRITY_VIOLATION"
  | "INVALID_RELAY_MESSAGE";

/**
 * Erro determinístico fail-closed emitido por `@arkhe/p2p-browser-sdk`.
 */
export class FailClosedBrowserP2PError extends Error {
  public readonly code: P2PErrorCode;
  public readonly failClosed = true as const;

  constructor(code: P2PErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "FailClosedBrowserP2PError";
    this.code = code;
  }
}

export type IdentityStorageBackend = "indexeddb" | "ephemeral-webcrypto";

/**
 * Conjunto fechado de algoritmos de identidade suportados no Browser Node (Lote 1 PQC pós-2027).
 * Qualquer valor fora deste conjunto DEVE ser rejeitado fail-closed.
 */
export type IdentityAlgorithm =
  | "ED25519"
  | "HYBRID_ED25519_ML_DSA_65"
  | "ML_DSA_65";

export const SUPPORTED_IDENTITY_ALGORITHMS: readonly IdentityAlgorithm[] = Object.freeze([
  "ED25519",
  "HYBRID_ED25519_ML_DSA_65",
  "ML_DSA_65",
] as const);

/** Comprimento exato em bytes das chaves públicas por algoritmo (FIPS 204 para ML-DSA-65). */
export const IDENTITY_PUBLIC_KEY_LENGTHS: Readonly<Record<IdentityAlgorithm, number>> =
  Object.freeze({
    ED25519: 32,
    ML_DSA_65: 1952,
    HYBRID_ED25519_ML_DSA_65: 1984,
  });

/** Versão canônica do schema crypto-ágil de identidade persistida em IndexedDB. */
export const IDENTITY_SCHEMA_VERSION = 2 as const;

/**
 * Material de chave PQC (ML-DSA-65 / FIPS 204) persistido no registro crypto-ágil de identidade.
 * Nunca deve ser exposto em `BrowserIdentityRecord` ou telemetria.
 */
export interface PqcKeyMaterial {
  readonly algorithm: "ML_DSA_65";
  /** Chave pública ML-DSA-65 bruta (exatamente 1952 bytes). */
  readonly publicKeyRaw: Uint8Array;
  /**
   * Handle opaco ou material de chave privada mantido sob custódia do provedor PQC/IndexedDB.
   * Nunca exportado para `BrowserIdentityRecord` nem para logs/telemetria.
   */
  readonly privateKeyHandle?: CryptoKey | Uint8Array;
}

/**
 * Registro versionado (v2) persistido em IndexedDB para identidades crypto-ágeis.
 */
export interface IdentityRecord {
  readonly schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  readonly algorithm: IdentityAlgorithm;
  readonly createdAt: string;
  /** Presente quando o registro foi migrado automaticamente do formato legado v1 (`primary-ed25519`). */
  readonly migratedFromVersion?: 1;
  /** Par WebCrypto Ed25519 não-extraível (presente em `ED25519` e `HYBRID_ED25519_ML_DSA_65`). */
  readonly ed25519KeyPair?: CryptoKeyPair;
  /** Material ML-DSA-65 (presente em `HYBRID_ED25519_ML_DSA_65` e `ML_DSA_65`). */
  readonly pqcKeyMaterial?: PqcKeyMaterial;
}

/**
 * Provedor plugável para geração, assinatura e verificação PQC (ML-DSA-65 / FIPS 204)
 * quando o navegador ainda não expõe ML-DSA-65 nativamente na SubtleCrypto.
 */
export interface PqcIdentityProvider {
  readonly algorithm: "ML_DSA_65";
  generateKeyMaterial(): Promise<PqcKeyMaterial>;
  sign(payload: Uint8Array, material: PqcKeyMaterial): Promise<Uint8Array>;
  verify(
    payload: Uint8Array,
    signature: Uint8Array,
    publicKeyRaw: Uint8Array
  ): Promise<boolean>;
}

/**
 * Registro público da identidade DID crypto-ágil do Browser Node.
 * Nunca contém material de chave privada (apenas chaves públicas e metadados).
 */
export interface BrowserIdentityRecord {
  /** Identificador descentralizado W3C `did:key:z6Mk...` (ou `did:arkhe:ml-dsa-65:...` em modo PQC puro). */
  readonly did: string;
  /** Versão do schema de persistência de identidade (`2`). */
  readonly schemaVersion: typeof IDENTITY_SCHEMA_VERSION;
  /** Algoritmo canônico crypto-ágil da identidade. */
  readonly algorithm: IdentityAlgorithm;
  /** Algoritmo criptográfico da chave local (mantém `"Ed25519"` em modo legado/ED25519 por retrocompatibilidade). */
  readonly keyAlgorithm: "Ed25519" | "HYBRID_ED25519_ML_DSA_65" | "ML_DSA_65";
  /** Garantia em tipo e runtime de que a chave privada WebCrypto é não-extraível. */
  readonly extractable: false;
  /** Chave pública primária bruta (32 bytes Ed25519 para ED25519/HYBRID, 1952 bytes para ML_DSA_65). */
  readonly publicKeyRaw: Uint8Array;
  /** Chave pública primária em hexadecimal. */
  readonly publicKeyHex: string;
  /** Chave pública ML-DSA-65 bruta (1952 bytes) quando `algorithm` inclui PQC. */
  readonly pqcPublicKeyRaw?: Uint8Array;
  /** Chave pública ML-DSA-65 em hexadecimal quando `algorithm` inclui PQC. */
  readonly pqcPublicKeyHex?: string;
  /** Chave pública composta canônica (32B para ED25519, 1952B para ML_DSA_65, 1984B para HYBRID_ED25519_ML_DSA_65). */
  readonly compositePublicKeyRaw: Uint8Array;
  /** Origem de persistência do par de chaves. */
  readonly storageBackend: IdentityStorageBackend;
  /** Instante ISO-8601 UTC de criação da identidade na sessão/armazenamento. */
  readonly createdAt: string;
  /** Indica se este registro foi migrado de um slot legado v1 (`primary-ed25519`) sem perda de dados. */
  readonly migratedFromLegacy?: boolean;
}

/**
 * Armazenamento e assinatura de identidade DID/Ed25519 via WebCrypto não-extraível.
 */
export interface BrowserIdentityStore {
  /**
   * Recupera a identidade existente ou gera um novo par Ed25519 com `extractable: false`.
   * Falha fechado (`WEBCRYPTO_UNAVAILABLE` ou `KEY_EXTRACTABLE_VIOLATION`) se o ambiente
   * não suportar WebCrypto Ed25519 não-extraível.
   */
  getOrCreateIdentity(): Promise<BrowserIdentityRecord>;

  /** Retorna o registro público atual, ou `null` se nenhuma identidade foi inicializada. */
  getIdentity(): Promise<BrowserIdentityRecord | null>;

  /** Assina `payload` com a chave privada Ed25519 não-extraível. */
  sign(payload: Uint8Array): Promise<Uint8Array>;

  /** Verifica assinatura Ed25519 contra a chave pública local (ou uma chave pública explícita). */
  verify(
    payload: Uint8Array,
    signature: Uint8Array,
    publicKeyRaw?: Uint8Array
  ): Promise<boolean>;

  /**
   * Prova em runtime que a chave privada local possui `extractable === false` e que
   * tentativas de exportação (`pkcs8` e `jwk`) são rejeitadas pela WebCrypto API.
   */
  assertNonExtractable(): Promise<void>;

  /** Remove a identidade da sessão e do backend de persistência local. */
  clearIdentity(): Promise<void>;
}

export type BrowserNodeLimitationCode =
  | "NO_RAW_TCP_UDP_SOCKETS"
  | "RELAY_ASSISTED_CONNECTIVITY_ONLY"
  | "NO_KADEMLIA_DHT_AUTHORITY"
  | "CSP_CONNECT_SRC_ALLOWLIST_BOUND"
  | "NO_HARDWARE_STRONGBOX_ATTESTATION"
  | "NO_CONSENSUS_VALIDATOR_AUTHORITY";

export interface BrowserNodeLimitation {
  readonly code: BrowserNodeLimitationCode;
  readonly summary: string;
  readonly invariant: "I-11" | "I-13" | "P2P-AC01" | "P2P-AC22" | "P2P-AC28";
}

/**
 * Catálogo normativo e imutável das limitações estruturais de um Browser Node.
 * Exposto em todo snapshot de `HonestNetworkTelemetry` para impedir afirmações falsas de paridade com nó nativo.
 */
export const BROWSER_NODE_LIMITATIONS: readonly BrowserNodeLimitation[] = Object.freeze([
  Object.freeze({
    code: "NO_RAW_TCP_UDP_SOCKETS",
    summary: "Navegadores não permitem sockets TCP/UDP brutos nem escuta direta de portas P2P.",
    invariant: "I-13",
  }),
  Object.freeze({
    code: "RELAY_ASSISTED_CONNECTIVITY_ONLY",
    summary: "Conectividade limitada a relays P2 autenticados via TLS (wss://) ou canais mediados.",
    invariant: "P2P-AC22",
  }),
  Object.freeze({
    code: "NO_KADEMLIA_DHT_AUTHORITY",
    summary: "Browser Node opera como cliente leve e não exerce autoridade de tabela de roteamento DHT Kademlia.",
    invariant: "I-13",
  }),
  Object.freeze({
    code: "CSP_CONNECT_SRC_ALLOWLIST_BOUND",
    summary: "Destinos de rede são estritamente limitados à allowlist explícita compatível com CSP connect-src.",
    invariant: "P2P-AC28",
  }),
  Object.freeze({
    code: "NO_HARDWARE_STRONGBOX_ATTESTATION",
    summary: "Chave Ed25519 não-extraível reside na WebCrypto/IndexedDB do navegador sem atestação física StrongBox/TEE.",
    invariant: "I-11",
  }),
  Object.freeze({
    code: "NO_CONSENSUS_VALIDATOR_AUTHORITY",
    summary: "Browser Node não participa de quórum BFT nem emite decisões finais de consenso.",
    invariant: "P2P-AC01",
  }),
]);

export type ConnectionState =
  | "DISCONNECTED"
  | "CONNECTING"
  | "CONNECTED"
  | "DEGRADED"
  | "ERROR";

export type TelemetrySource = "live-session" | "offline-fail-closed";

/**
 * Telemetria estritamente honesta da sessão P2P do Browser Node.
 *
 * Regras fail-closed:
 * - Não possui campos mockáveis nem flags de simulação.
 * - Quando `connectionState !== "CONNECTED"`, `connectedPeerCount` DEVE ser `0`,
 *   `connectedRelayUrl` e `authenticatedRelaySessionId` DEVEM ser `null`, e
 *   `telemetrySource` DEVE ser `"offline-fail-closed"`.
 */
export interface HonestNetworkTelemetry {
  readonly nodeRole: "browser-light-client";
  readonly protocolVersion: typeof P2P_BROWSER_PROTOCOL_VERSION;
  readonly connectionState: ConnectionState;
  readonly telemetrySource: TelemetrySource;
  readonly did: string | null;
  readonly keyExtractable: false;
  readonly connectedRelayUrl: string | null;
  readonly connectedRelayPeerId: string | null;
  readonly authenticatedRelaySessionId: string | null;
  readonly connectedPeerCount: number;
  readonly verifiedPeerIds: readonly string[];
  readonly lastHandshakeAt: string | null;
  readonly lastErrorCode: P2PErrorCode | null;
  readonly lastErrorMessage: string | null;
  readonly limitations: readonly BrowserNodeLimitation[];
  readonly invariants: readonly string[];
}

export interface RelayHelloMessage {
  readonly type: "hello";
  readonly protocolVersion: typeof P2P_BROWSER_PROTOCOL_VERSION;
  readonly clientRole: "browser-light-client";
  readonly did: string;
  readonly publicKeyHex: string;
  readonly relayUrl?: string;
}

export interface RelayHandshakeChallenge {
  readonly type: "challenge";
  readonly relayId: string;
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly challengeSignatureHex: string;
}

export interface RelayAuthenticateMessage {
  readonly type: "authenticate";
  readonly did: string;
  readonly nonce: string;
  readonly signatureHex: string;
}

export interface RelayHandshakeReceipt {
  readonly type: "authenticated";
  readonly relayId: string;
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly sessionId: string;
  readonly nonce: string;
  readonly clientDid: string;
  readonly activeTransport: BrowserActiveTransport;
  readonly verifiedPeerIds: readonly string[];
  readonly verifiedPeerCount: number;
  readonly serverTime: string;
  readonly receiptSignatureHex: string;
}

export interface SignedP2PFrame {
  readonly type: "signed-frame";
  readonly frameType: string;
  readonly did: string;
  readonly sessionId: string;
  readonly sentAt: string;
  readonly payloadBase64: string;
  readonly signatureHex: string;
}

export type RelayInboundMessage =
  | RelayHandshakeChallenge
  | RelayHandshakeReceipt
  | {
      readonly type: "peer-count";
      readonly verifiedPeerCount: number;
    }
  | {
      readonly type: "error";
      readonly code: string;
      readonly message: string;
    };

export type RelayOutboundMessage =
  | RelayHelloMessage
  | RelayAuthenticateMessage
  | SignedP2PFrame;

/**
 * Conexão de transporte bidirecional abstrata (implementada sobre WebSocket real no navegador
 * ou sobre transporte loopback em testes headless).
 */
export interface P2PTransportConnection {
  send(message: RelayOutboundMessage): void;
  close(code?: number, reason?: string): void;
  onMessage(listener: (message: RelayInboundMessage) => void): () => void;
  onClose(listener: (info: { code: number; reason: string }) => void): () => void;
  onError(listener: (error: Error) => void): () => void;
}

export interface P2PTransportAdapter {
  connect(relayUrl: string, signal?: AbortSignal): Promise<P2PTransportConnection>;
}

export interface BrowserP2PClientConfig {
  /** Allowlist explícita de URLs de relays P2 permitidos (paridade com CSP `connect-src`). */
  readonly allowedRelays: readonly string[];
  /**
   * Mapeamento opcional de pinagem `relayUrl -> relayPeerId` (libp2p Ed25519 `12D3KooW...`).
   * Quando definido para uma URL, o handshake rejeita fail-closed qualquer `relayPeerId` divergente.
   */
  readonly expectedRelayPeerIds?: Readonly<Record<string, string>>;
  /** Armazenamento de identidade DID/Ed25519 não-extraível. */
  readonly identityStore: BrowserIdentityStore;
  /** Adaptador de transporte (padrão: WebSocket nativo). */
  readonly transport?: P2PTransportAdapter;
  /** Tempo máximo (ms) para concluir o handshake autenticado com o relay (padrão: 5000 ms). */
  readonly handshakeTimeoutMs?: number;
  /**
   * Permite `ws://` exclusivamente em `127.0.0.1`, `localhost` ou `[::1]` em testes locais.
   * Padrão estrito: `false` (somente `wss://`).
   */
  readonly allowInsecureLoopbackForTesting?: boolean;
}

export type TelemetryListener = (snapshot: HonestNetworkTelemetry) => void;

/**
 * Cliente P2P do Browser Node com handshake autenticado por Ed25519 e degradação fail-closed.
 */
export interface BrowserP2PClient {
  /** Retorna um snapshot imutável da telemetria real atual. */
  getTelemetry(): HonestNetworkTelemetry;

  /** Inscreve observador para transições reais de telemetria; retorna função de cancelamento. */
  subscribe(listener: TelemetryListener): () => void;

  /**
   * Conecta a um relay P2 da allowlist e executa handshake autenticado desafio-resposta.
   * Em qualquer falha, rebaixa fail-closed para estado desconectado com 0 peers.
   */
  connect(relayUrl: string): Promise<HonestNetworkTelemetry>;

  /** Encerra a sessão ativa e zera todos os contadores de conectividade (fail-closed). */
  disconnect(): Promise<HonestNetworkTelemetry>;

  /**
   * Assina e envia um frame autenticado pelo canal conectado.
   * Lança `FailClosedBrowserP2PError("DISCONNECTED_FAIL_CLOSED")` se não estiver conectado.
   */
  signAndSendFrame(frameType: string, payload: Uint8Array): Promise<SignedP2PFrame>;

  /** Retorna o `BrowserIdentityStore` associado a este cliente. */
  getIdentityStore(): BrowserIdentityStore;
}
