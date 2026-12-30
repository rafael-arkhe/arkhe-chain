import {
  BROWSER_NODE_LIMITATIONS,
  type BrowserIdentityStore,
  type BrowserP2PClient,
  type BrowserP2PClientConfig,
  type ConnectionState,
  FailClosedBrowserP2PError,
  type HonestNetworkTelemetry,
  P2P_BROWSER_INVARIANTS,
  P2P_BROWSER_PROTOCOL_VERSION,
  type P2PErrorCode,
  type P2PTransportAdapter,
  type P2PTransportConnection,
  type RelayHandshakeChallenge,
  type RelayHandshakeReceipt,
  type RelayInboundMessage,
  type RelayOutboundMessage,
  type SignedP2PFrame,
  type TelemetryListener,
} from "./contracts.js";
import {
  buildChallengeTranscript,
  buildHandshakeTranscript,
  buildReceiptTranscript,
  buildSignedFrameTranscript,
  bytesToBase64,
  bytesToHex,
  decodeEd25519PeerId,
  hexToBytes,
} from "./did.js";

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 5_000;
const MIN_CHALLENGE_NONCE_LENGTH = 32;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function normalizeRelayUrl(
  rawUrl: string,
  allowInsecureLoopbackForTesting: boolean
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (error) {
    throw new FailClosedBrowserP2PError(
      "RELAY_NOT_ALLOWLISTED",
      `URL de relay P2 inválida: '${rawUrl}'.`,
      { cause: error }
    );
  }

  if (parsed.username !== "" || parsed.password !== "") {
    throw new FailClosedBrowserP2PError(
      "RELAY_NOT_ALLOWLISTED",
      "URLs de relay P2 não podem conter credenciais embutidas."
    );
  }

  const isSecureWs = parsed.protocol === "wss:";
  const isLoopbackWs =
    parsed.protocol === "ws:" &&
    allowInsecureLoopbackForTesting &&
    LOOPBACK_HOSTS.has(parsed.hostname);

  if (!isSecureWs && !isLoopbackWs) {
    throw new FailClosedBrowserP2PError(
      "INSECURE_RELAY_SCHEME",
      `Esquema de transporte proibido '${parsed.protocol}'; relays P2 de Browser Node exigem wss://.`
    );
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, "") || "/";
  return `${parsed.protocol}//${parsed.host}${normalizedPath}${parsed.search}`;
}

async function validateChallenge(
  challenge: RelayHandshakeChallenge,
  did: string,
  expectedRelayPeerId: string | undefined,
  identityStore: BrowserIdentityStore
): Promise<Uint8Array> {
  if (
    typeof challenge.relayId !== "string" ||
    challenge.relayId.trim().length === 0 ||
    typeof challenge.relayPeerId !== "string" ||
    challenge.relayPeerId.trim().length === 0 ||
    challenge.relayId !== challenge.relayPeerId
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      "Desafio do relay P2 ausente, sem relayPeerId ou com relayId divergente."
    );
  }

  if (expectedRelayPeerId && challenge.relayPeerId !== expectedRelayPeerId) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      "relayPeerId recebido diverge do pin configurado na allowlist (fail-closed)."
    );
  }

  const relayPubKeyRaw = decodeEd25519PeerId(challenge.relayPeerId);
  const expectedPubKeyHex = bytesToHex(relayPubKeyRaw);
  if (
    typeof challenge.relayPublicKeyHex !== "string" ||
    challenge.relayPublicKeyHex.toLowerCase() !== expectedPubKeyHex
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      "relayPublicKeyHex diverge da chave pública derivada do relayPeerId Ed25519."
    );
  }

  if (
    typeof challenge.nonce !== "string" ||
    challenge.nonce.length < MIN_CHALLENGE_NONCE_LENGTH ||
    !/^[0-9a-fA-F]+$/.test(challenge.nonce)
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      `Nonce do desafio P2 inválido; mínimo obrigatório de ${MIN_CHALLENGE_NONCE_LENGTH} caracteres hexadecimais.`
    );
  }

  const expiresMs = Date.parse(challenge.expiresAt);
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      "Desafio do relay P2 expirado ou com timestamp inválido."
    );
  }

  if (
    typeof challenge.challengeSignatureHex !== "string" ||
    challenge.challengeSignatureHex.length !== 128
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Desafio do relay P2 sem assinatura Ed25519 válida (fail-closed)."
    );
  }

  const challengeSig = hexToBytes(challenge.challengeSignatureHex);
  const challengeTranscript = buildChallengeTranscript({
    relayPeerId: challenge.relayPeerId,
    relayPublicKeyHex: challenge.relayPublicKeyHex,
    clientDid: did,
    nonce: challenge.nonce,
    issuedAt: challenge.issuedAt,
    expiresAt: challenge.expiresAt,
  });

  const verified = await identityStore.verify(
    challengeTranscript,
    challengeSig,
    relayPubKeyRaw
  );
  if (!verified) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Assinatura Ed25519 do desafio do relay P2 inválida ou forjada (fail-closed)."
    );
  }

  return relayPubKeyRaw;
}

async function validateReceipt(
  receipt: RelayHandshakeReceipt,
  params: {
    expectedRelayPeerId: string;
    relayPubKeyRaw: Uint8Array;
    expectedNonce: string;
    expectedClientDid: string;
    identityStore: BrowserIdentityStore;
  }
): Promise<readonly string[]> {
  if (
    typeof receipt.sessionId !== "string" ||
    receipt.sessionId.trim().length < 8
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Recibo de autenticação do relay P2 sem sessionId válido."
    );
  }

  if (
    receipt.relayPeerId !== params.expectedRelayPeerId ||
    receipt.relayId !== params.expectedRelayPeerId
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "relayPeerId no recibo diverge do desafio autenticado."
    );
  }

  if (
    typeof receipt.relayPublicKeyHex !== "string" ||
    receipt.relayPublicKeyHex.toLowerCase() !== bytesToHex(params.relayPubKeyRaw)
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "relayPublicKeyHex no recibo diverge da identidade Ed25519 do relay."
    );
  }

  if (receipt.nonce !== params.expectedNonce) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Nonce do recibo diverge do desafio autenticado."
    );
  }

  if (receipt.clientDid !== params.expectedClientDid) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "clientDid do recibo diverge do DID local do Browser Node."
    );
  }

  if (
    receipt.activeTransport !== "webrtc" &&
    receipt.activeTransport !== "webtransport" &&
    receipt.activeTransport !== "circuit-relay-v2"
  ) {
    throw new FailClosedBrowserP2PError(
      "TELEMETRY_INTEGRITY_VIOLATION",
      "Transporte reportado no recibo do relay P2 não é suportado."
    );
  }

  if (
    !Array.isArray(receipt.verifiedPeerIds) ||
    !Number.isInteger(receipt.verifiedPeerCount) ||
    receipt.verifiedPeerCount < 0 ||
    receipt.verifiedPeerCount !== receipt.verifiedPeerIds.length
  ) {
    throw new FailClosedBrowserP2PError(
      "TELEMETRY_INTEGRITY_VIOLATION",
      "Lista verifiedPeerIds ou contagem de peers retornada pelo relay P2 é inválida."
    );
  }

  const seenPeers = new Set<string>();
  for (const peerId of receipt.verifiedPeerIds) {
    if (typeof peerId !== "string" || seenPeers.has(peerId)) {
      throw new FailClosedBrowserP2PError(
        "TELEMETRY_INTEGRITY_VIOLATION",
        "Lista verifiedPeerIds contém entrada inválida ou duplicada."
      );
    }
    decodeEd25519PeerId(peerId);
    seenPeers.add(peerId);
  }

  if (
    typeof receipt.receiptSignatureHex !== "string" ||
    receipt.receiptSignatureHex.length !== 128
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Recibo do relay P2 sem assinatura Ed25519 válida (fail-closed)."
    );
  }

  const receiptSig = hexToBytes(receipt.receiptSignatureHex);
  const receiptTranscript = buildReceiptTranscript({
    relayPeerId: receipt.relayPeerId,
    sessionId: receipt.sessionId,
    clientDid: receipt.clientDid,
    nonce: receipt.nonce,
    activeTransport: receipt.activeTransport,
    verifiedPeerIds: receipt.verifiedPeerIds,
    verifiedPeerCount: receipt.verifiedPeerCount,
    serverTime: receipt.serverTime,
  });

  const verified = await params.identityStore.verify(
    receiptTranscript,
    receiptSig,
    params.relayPubKeyRaw
  );
  if (!verified) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Assinatura Ed25519 do recibo do relay P2 inválida ou forjada (fail-closed)."
    );
  }

  return Object.freeze([...receipt.verifiedPeerIds]);
}

function createWebSocketTransportAdapter(): P2PTransportAdapter {
  return {
    connect(relayUrl: string, signal?: AbortSignal): Promise<P2PTransportConnection> {
      if (typeof WebSocket === "undefined") {
        return Promise.reject(
          new FailClosedBrowserP2PError(
            "WEBCRYPTO_UNAVAILABLE",
            "WebSocket nativo indisponível neste ambiente."
          )
        );
      }

      return new Promise<P2PTransportConnection>((resolve, reject) => {
        const ws = new WebSocket(relayUrl);
        let settled = false;

        const messageListeners = new Set<(message: RelayInboundMessage) => void>();
        const closeListeners = new Set<(info: { code: number; reason: string }) => void>();
        const errorListeners = new Set<(error: Error) => void>();

        const onAbort = () => {
          if (!settled) {
            settled = true;
            ws.close(1000, "handshake-aborted");
            reject(
              new FailClosedBrowserP2PError(
                "HANDSHAKE_TIMEOUT",
                "Conexão ao relay P2 cancelada por timeout."
              )
            );
          }
        };

        if (signal) {
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });
        }

        const connection: P2PTransportConnection = {
          send(message: RelayOutboundMessage) {
            ws.send(JSON.stringify(message));
          },
          close(code = 1000, reason = "client-disconnect") {
            if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
              ws.close(code, reason);
            }
          },
          onMessage(listener) {
            messageListeners.add(listener);
            return () => messageListeners.delete(listener);
          },
          onClose(listener) {
            closeListeners.add(listener);
            return () => closeListeners.delete(listener);
          },
          onError(listener) {
            errorListeners.add(listener);
            return () => errorListeners.delete(listener);
          },
        };

        ws.addEventListener("open", () => {
          if (settled) {
            return;
          }
          settled = true;
          signal?.removeEventListener("abort", onAbort);
          resolve(connection);
        });

        ws.addEventListener("message", (event) => {
          try {
            const raw = typeof event.data === "string" ? event.data : String(event.data);
            const parsed = JSON.parse(raw) as RelayInboundMessage;
            for (const listener of messageListeners) {
              listener(parsed);
            }
          } catch (error) {
            const err = new FailClosedBrowserP2PError(
              "INVALID_RELAY_MESSAGE",
              "Mensagem JSON malformada recebida do relay P2.",
              { cause: error }
            );
            for (const listener of errorListeners) {
              listener(err);
            }
          }
        });

        ws.addEventListener("close", (event) => {
          if (!settled) {
            settled = true;
            signal?.removeEventListener("abort", onAbort);
            reject(
              new FailClosedBrowserP2PError(
                "DISCONNECTED_FAIL_CLOSED",
                `Conexão encerrada antes da abertura do canal (código ${event.code}).`
              )
            );
            return;
          }
          for (const listener of closeListeners) {
            listener({ code: event.code, reason: event.reason });
          }
        });

        ws.addEventListener("error", () => {
          const err = new FailClosedBrowserP2PError(
            "DISCONNECTED_FAIL_CLOSED",
            "Erro de transporte WebSocket ao comunicar com o relay P2."
          );
          if (!settled) {
            settled = true;
            signal?.removeEventListener("abort", onAbort);
            reject(err);
            return;
          }
          for (const listener of errorListeners) {
            listener(err);
          }
        });
      });
    },
  };
}

/**
 * Cliente P2P do Browser Node com allowlist estrita, handshake Ed25519 autenticado
 * e telemetria imutável `HonestNetworkTelemetry` com degradação fail-closed.
 */
export class ArkheBrowserP2PClient implements BrowserP2PClient {
  private readonly allowedRelays: Set<string>;
  private readonly expectedRelayPeerIds: Map<string, string>;
  private readonly identityStore: BrowserIdentityStore;
  private readonly transport: P2PTransportAdapter;
  private readonly handshakeTimeoutMs: number;
  private readonly allowInsecureLoopbackForTesting: boolean;

  private readonly listeners = new Set<TelemetryListener>();
  private connection: P2PTransportConnection | null = null;
  private unbindTransport: Array<() => void> = [];
  private telemetry: HonestNetworkTelemetry;

  constructor(config: BrowserP2PClientConfig) {
    this.allowInsecureLoopbackForTesting =
      config.allowInsecureLoopbackForTesting ?? false;
    this.allowedRelays = new Set(
      config.allowedRelays.map((url) =>
        normalizeRelayUrl(url, this.allowInsecureLoopbackForTesting)
      )
    );
    this.expectedRelayPeerIds = new Map();
    if (config.expectedRelayPeerIds) {
      for (const [rawUrl, peerId] of Object.entries(config.expectedRelayPeerIds)) {
        decodeEd25519PeerId(peerId);
        const normalized = normalizeRelayUrl(
          rawUrl,
          this.allowInsecureLoopbackForTesting
        );
        this.expectedRelayPeerIds.set(normalized, peerId);
      }
    }
    this.identityStore = config.identityStore;
    this.transport = config.transport ?? createWebSocketTransportAdapter();
    this.handshakeTimeoutMs =
      config.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;

    this.telemetry = this.buildTelemetrySnapshot({
      connectionState: "DISCONNECTED",
      did: null,
      connectedRelayUrl: null,
      connectedRelayPeerId: null,
      authenticatedRelaySessionId: null,
      connectedPeerCount: 0,
      verifiedPeerIds: Object.freeze([]),
      lastHandshakeAt: null,
      lastErrorCode: null,
      lastErrorMessage: null,
    });
  }

  public getIdentityStore(): BrowserIdentityStore {
    return this.identityStore;
  }

  public getTelemetry(): HonestNetworkTelemetry {
    return this.telemetry;
  }

  public subscribe(listener: TelemetryListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private buildTelemetrySnapshot(params: {
    connectionState: ConnectionState;
    did: string | null;
    connectedRelayUrl: string | null;
    connectedRelayPeerId: string | null;
    authenticatedRelaySessionId: string | null;
    connectedPeerCount: number;
    verifiedPeerIds: readonly string[];
    lastHandshakeAt: string | null;
    lastErrorCode: P2PErrorCode | null;
    lastErrorMessage: string | null;
  }): HonestNetworkTelemetry {
    const isConnected = params.connectionState === "CONNECTED";

    // Imposição fail-closed: fora do estado CONNECTED é proibido expor peers, relay ativo ou sessão.
    const safeConnectedPeerCount = isConnected
      ? Math.max(0, Math.trunc(params.connectedPeerCount))
      : 0;
    const safeVerifiedPeerIds = isConnected
      ? Object.freeze([...params.verifiedPeerIds])
      : Object.freeze([]);
    const safeRelayUrl = isConnected ? params.connectedRelayUrl : null;
    const safeRelayPeerId = isConnected ? params.connectedRelayPeerId : null;
    const safeSessionId = isConnected ? params.authenticatedRelaySessionId : null;
    const telemetrySource = isConnected ? "live-session" : "offline-fail-closed";

    return Object.freeze({
      nodeRole: "browser-light-client" as const,
      protocolVersion: P2P_BROWSER_PROTOCOL_VERSION,
      connectionState: params.connectionState,
      telemetrySource,
      did: params.did,
      keyExtractable: false as const,
      connectedRelayUrl: safeRelayUrl,
      connectedRelayPeerId: safeRelayPeerId,
      authenticatedRelaySessionId: safeSessionId,
      connectedPeerCount: safeConnectedPeerCount,
      verifiedPeerIds: safeVerifiedPeerIds,
      lastHandshakeAt: params.lastHandshakeAt,
      lastErrorCode: params.lastErrorCode,
      lastErrorMessage: params.lastErrorMessage,
      limitations: BROWSER_NODE_LIMITATIONS,
      invariants: P2P_BROWSER_INVARIANTS,
    });
  }

  private publishTelemetry(next: HonestNetworkTelemetry): HonestNetworkTelemetry {
    this.telemetry = next;
    for (const listener of this.listeners) {
      listener(next);
    }
    return next;
  }

  private cleanupTransport(): void {
    for (const unbind of this.unbindTransport) {
      unbind();
    }
    this.unbindTransport = [];
    if (this.connection) {
      const conn = this.connection;
      this.connection = null;
      conn.close(1000, "client-cleanup");
    }
  }

  private failClosedToError(
    error: unknown,
    did: string | null
  ): FailClosedBrowserP2PError {
    this.cleanupTransport();
    const typed =
      error instanceof FailClosedBrowserP2PError
        ? error
        : new FailClosedBrowserP2PError(
            "DISCONNECTED_FAIL_CLOSED",
            error instanceof Error ? error.message : "Falha desconhecida de conectividade P2P.",
            { cause: error }
          );

    this.publishTelemetry(
      this.buildTelemetrySnapshot({
        connectionState: "ERROR",
        did,
        connectedRelayUrl: null,
        connectedRelayPeerId: null,
        authenticatedRelaySessionId: null,
        connectedPeerCount: 0,
        verifiedPeerIds: Object.freeze([]),
        lastHandshakeAt: this.telemetry.lastHandshakeAt,
        lastErrorCode: typed.code,
        lastErrorMessage: typed.message,
      })
    );
    return typed;
  }

  public async connect(relayUrl: string): Promise<HonestNetworkTelemetry> {
    let normalizedUrl: string;
    try {
      normalizedUrl = normalizeRelayUrl(
        relayUrl,
        this.allowInsecureLoopbackForTesting
      );
      if (!this.allowedRelays.has(normalizedUrl)) {
        throw new FailClosedBrowserP2PError(
          "RELAY_NOT_ALLOWLISTED",
          `Relay '${normalizedUrl}' não pertence à allowlist explícita compatível com CSP connect-src.`
        );
      }
    } catch (error) {
      throw this.failClosedToError(error, this.telemetry.did);
    }

    // Encerra qualquer sessão anterior antes de iniciar novo handshake.
    this.cleanupTransport();

    const identity = await this.identityStore.getOrCreateIdentity();
    await this.identityStore.assertNonExtractable();

    this.publishTelemetry(
      this.buildTelemetrySnapshot({
        connectionState: "CONNECTING",
        did: identity.did,
        connectedRelayUrl: null,
        connectedRelayPeerId: null,
        authenticatedRelaySessionId: null,
        connectedPeerCount: 0,
        verifiedPeerIds: Object.freeze([]),
        lastHandshakeAt: this.telemetry.lastHandshakeAt,
        lastErrorCode: null,
        lastErrorMessage: null,
      })
    );

    const abortController = new AbortController();
    const timeoutId = setTimeout(() => {
      abortController.abort();
    }, this.handshakeTimeoutMs);

    try {
      const conn = await this.transport.connect(
        normalizedUrl,
        abortController.signal
      );
      this.connection = conn;

      const receipt = await this.performAuthenticatedHandshake(
        conn,
        normalizedUrl,
        identity.did,
        identity.publicKeyHex,
        abortController.signal
      );

      clearTimeout(timeoutId);

      // Vincula listeners de sessão ativa após handshake bem-sucedido.
      this.unbindTransport.push(
        conn.onMessage((message) => {
          if (message.type === "peer-count") {
            if (
              !Number.isInteger(message.verifiedPeerCount) ||
              message.verifiedPeerCount < 0
            ) {
              this.failClosedToError(
                new FailClosedBrowserP2PError(
                  "TELEMETRY_INTEGRITY_VIOLATION",
                  "Relay emitiu peer-count inválido."
                ),
                identity.did
              );
              return;
            }
            this.publishTelemetry(
              this.buildTelemetrySnapshot({
                connectionState: "CONNECTED",
                did: identity.did,
                connectedRelayUrl: normalizedUrl,
                connectedRelayPeerId: receipt.relayPeerId,
                authenticatedRelaySessionId: receipt.sessionId,
                connectedPeerCount: message.verifiedPeerCount,
                verifiedPeerIds: this.telemetry.verifiedPeerIds,
                lastHandshakeAt: this.telemetry.lastHandshakeAt,
                lastErrorCode: null,
                lastErrorMessage: null,
              })
            );
          }
        }),
        conn.onClose(() => {
          if (this.connection === conn) {
            this.cleanupTransport();
            this.publishTelemetry(
              this.buildTelemetrySnapshot({
                connectionState: "DISCONNECTED",
                did: identity.did,
                connectedRelayUrl: null,
                connectedRelayPeerId: null,
                authenticatedRelaySessionId: null,
                connectedPeerCount: 0,
                verifiedPeerIds: Object.freeze([]),
                lastHandshakeAt: this.telemetry.lastHandshakeAt,
                lastErrorCode: null,
                lastErrorMessage: null,
              })
            );
          }
        }),
        conn.onError((error) => {
          if (this.connection === conn) {
            this.failClosedToError(error, identity.did);
          }
        })
      );

      return this.publishTelemetry(
        this.buildTelemetrySnapshot({
          connectionState: "CONNECTED",
          did: identity.did,
          connectedRelayUrl: normalizedUrl,
          connectedRelayPeerId: receipt.relayPeerId,
          authenticatedRelaySessionId: receipt.sessionId,
          connectedPeerCount: receipt.verifiedPeerCount,
          verifiedPeerIds: receipt.verifiedPeerIds,
          lastHandshakeAt: new Date().toISOString(),
          lastErrorCode: null,
          lastErrorMessage: null,
        })
      );
    } catch (error) {
      clearTimeout(timeoutId);
      throw this.failClosedToError(error, identity.did);
    }
  }

  private performAuthenticatedHandshake(
    conn: P2PTransportConnection,
    normalizedUrl: string,
    did: string,
    publicKeyHex: string,
    signal: AbortSignal
  ): Promise<RelayHandshakeReceipt> {
    return new Promise<RelayHandshakeReceipt>((resolve, reject) => {
      let awaitingReceipt = false;
      let expectedNonce: string | null = null;
      let authenticatedRelayPeerId: string | null = null;
      let authenticatedRelayPubKeyRaw: Uint8Array | null = null;
      let done = false;
      const pinnedRelayPeerId = this.expectedRelayPeerIds.get(normalizedUrl);

      const finish = (cb: () => void) => {
        if (done) {
          return;
        }
        done = true;
        offMessage();
        offClose();
        offError();
        signal.removeEventListener("abort", onAbort);
        cb();
      };

      const onAbort = () => {
        finish(() =>
          reject(
            new FailClosedBrowserP2PError(
              "HANDSHAKE_TIMEOUT",
              `Handshake autenticado com '${normalizedUrl}' excedeu ${this.handshakeTimeoutMs} ms.`
            )
          )
        );
      };

      signal.addEventListener("abort", onAbort, { once: true });

      const offError = conn.onError((error) => {
        finish(() => reject(error));
      });

      const offClose = conn.onClose((info) => {
        finish(() =>
          reject(
            new FailClosedBrowserP2PError(
              "DISCONNECTED_FAIL_CLOSED",
              `Relay encerrou a conexão durante o handshake (${info.code}: ${info.reason}).`
            )
          )
        );
      });

      const offMessage = conn.onMessage((message) => {
        if (message.type === "error") {
          finish(() =>
            reject(
              new FailClosedBrowserP2PError(
                "HANDSHAKE_SIGNATURE_INVALID",
                `Relay rejeitou o handshake (${message.code}): ${message.message}`
              )
            )
          );
          return;
        }

        if (!awaitingReceipt && message.type === "challenge") {
          awaitingReceipt = true;
          expectedNonce = message.nonce;

          void validateChallenge(
            message,
            did,
            pinnedRelayPeerId,
            this.identityStore
          )
            .then(async (relayPubKeyRaw) => {
              if (done || expectedNonce !== message.nonce) {
                return;
              }
              authenticatedRelayPeerId = message.relayPeerId;
              authenticatedRelayPubKeyRaw = relayPubKeyRaw;
              const transcript = buildHandshakeTranscript({
                relayUrl: normalizedUrl,
                relayId: message.relayId,
                did,
                nonce: message.nonce,
                issuedAt: message.issuedAt,
                expiresAt: message.expiresAt,
              });
              const signatureBytes = await this.identityStore.sign(transcript);
              if (done || expectedNonce !== message.nonce) {
                return;
              }
              conn.send({
                type: "authenticate",
                did,
                nonce: message.nonce,
                signatureHex: bytesToHex(signatureBytes),
              });
            })
            .catch((error) => {
              finish(() => reject(error));
            });
          return;
        }

        if (awaitingReceipt && message.type === "authenticated") {
          if (
            !authenticatedRelayPeerId ||
            !authenticatedRelayPubKeyRaw ||
            !expectedNonce
          ) {
            finish(() =>
              reject(
                new FailClosedBrowserP2PError(
                  "HANDSHAKE_SIGNATURE_INVALID",
                  "Recibo recebido antes da verificação criptográfica do desafio do relay."
                )
              )
            );
            return;
          }
          void validateReceipt(message, {
            expectedRelayPeerId: authenticatedRelayPeerId,
            relayPubKeyRaw: authenticatedRelayPubKeyRaw,
            expectedNonce,
            expectedClientDid: did,
            identityStore: this.identityStore,
          })
            .then((verifiedPeerIds) => {
              finish(() =>
                resolve({
                  ...message,
                  verifiedPeerIds,
                  verifiedPeerCount: verifiedPeerIds.length,
                })
              );
            })
            .catch((error) => {
              finish(() => reject(error));
            });
          return;
        }

        finish(() =>
          reject(
            new FailClosedBrowserP2PError(
              "INVALID_RELAY_MESSAGE",
              `Mensagem inesperada '${message.type}' durante handshake autenticado.`
            )
          )
        );
      });

      conn.send({
        type: "hello",
        protocolVersion: P2P_BROWSER_PROTOCOL_VERSION,
        clientRole: "browser-light-client",
        did,
        publicKeyHex,
        relayUrl: normalizedUrl,
      });
    });
  }

  public async disconnect(): Promise<HonestNetworkTelemetry> {
    this.cleanupTransport();
    return this.publishTelemetry(
      this.buildTelemetrySnapshot({
        connectionState: "DISCONNECTED",
        did: this.telemetry.did,
        connectedRelayUrl: null,
        connectedRelayPeerId: null,
        authenticatedRelaySessionId: null,
        connectedPeerCount: 0,
        verifiedPeerIds: Object.freeze([]),
        lastHandshakeAt: this.telemetry.lastHandshakeAt,
        lastErrorCode: null,
        lastErrorMessage: null,
      })
    );
  }

  public async signAndSendFrame(
    frameType: string,
    payload: Uint8Array
  ): Promise<SignedP2PFrame> {
    if (
      !this.connection ||
      this.telemetry.connectionState !== "CONNECTED" ||
      !this.telemetry.did ||
      !this.telemetry.authenticatedRelaySessionId
    ) {
      throw new FailClosedBrowserP2PError(
        "DISCONNECTED_FAIL_CLOSED",
        "Não é possível enviar frame P2P fora do estado CONNECTED autenticado (fail-closed)."
      );
    }

    const sentAt = new Date().toISOString();
    const payloadBase64 = bytesToBase64(payload);
    const transcript = buildSignedFrameTranscript({
      frameType,
      did: this.telemetry.did,
      sessionId: this.telemetry.authenticatedRelaySessionId,
      sentAt,
      payloadBase64,
    });
    const signature = await this.identityStore.sign(transcript);
    const frame: SignedP2PFrame = Object.freeze({
      type: "signed-frame" as const,
      frameType,
      did: this.telemetry.did,
      sessionId: this.telemetry.authenticatedRelaySessionId,
      sentAt,
      payloadBase64,
      signatureHex: bytesToHex(signature),
    });

    this.connection.send(frame);
    return frame;
  }
}
