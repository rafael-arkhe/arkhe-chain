import { FailClosedBrowserP2PError } from "./contracts.js";

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>(
  Array.from(BASE58_ALPHABET).map((char, index) => [char, index])
);

/** Prefixo multicodec canônico para chave pública Ed25519 (0xed 0x01). */
const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);
const ED25519_PUBLIC_KEY_LENGTH = 32;

/**
 * Prefixo canônico de PeerId libp2p Ed25519 (Identity multihash 0x00, len 0x24 = 36 bytes,
 * protobuf PublicKey { Type = Ed25519 (0x08 0x01), Data = 32 bytes (0x12 0x20) }).
 */
const LIBP2P_ED25519_PEER_ID_PREFIX = new Uint8Array([
  0x00, 0x24, 0x08, 0x01, 0x12, 0x20,
]);

const CHALLENGE_DOMAIN_SEPARATOR = "arkhe-p2p-browser-challenge-v1";
const HANDSHAKE_DOMAIN_SEPARATOR = "arkhe-p2p-browser-handshake-v1";
const RECEIPT_DOMAIN_SEPARATOR = "arkhe-p2p-browser-receipt-v1";
const FRAME_DOMAIN_SEPARATOR = "arkhe-p2p-browser-frame-v1";

/**
 * Codifica bytes arbitrários em Base58BTC (sem dependência externa).
 */
export function encodeBase58Btc(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return "";
  }

  let leadingZeros = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      leadingZeros += 1;
    } else {
      break;
    }
  }

  const digits: number[] = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i += 1) {
      const current = digits[i] ?? 0;
      const value = current * 256 + carry;
      digits[i] = value % 58;
      carry = Math.floor(value / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let result = "1".repeat(leadingZeros);
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    const digit = digits[i] ?? 0;
    result += BASE58_ALPHABET[digit] ?? "";
  }
  return result;
}

/**
 * Decodifica string Base58BTC em `Uint8Array`, falhando fechado para caracteres inválidos.
 */
export function decodeBase58Btc(encoded: string): Uint8Array {
  if (encoded.length === 0) {
    throw new FailClosedBrowserP2PError(
      "INVALID_DID_FORMAT",
      "Identificador Base58BTC vazio não é permitido."
    );
  }

  let leadingZeros = 0;
  for (const char of encoded) {
    if (char === "1") {
      leadingZeros += 1;
    } else {
      break;
    }
  }

  const bytes: number[] = [0];
  for (const char of encoded) {
    const value = BASE58_MAP.get(char);
    if (value === undefined) {
      throw new FailClosedBrowserP2PError(
        "INVALID_DID_FORMAT",
        `Caractere inválido '${char}' em identificador Base58BTC.`
      );
    }
    let carry = value;
    for (let i = 0; i < bytes.length; i += 1) {
      const current = bytes[i] ?? 0;
      const next = current * 58 + carry;
      bytes[i] = next & 0xff;
      carry = next >> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  while (bytes.length > 1 && bytes[bytes.length - 1] === 0) {
    bytes.pop();
  }

  const decoded = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    decoded[leadingZeros + i] = bytes[bytes.length - 1 - i] ?? 0;
  }
  return decoded;
}

/**
 * Deriva um identificador W3C `did:key:z6Mk...` a partir de uma chave pública Ed25519 (32 bytes).
 */
export function encodeEd25519DidKey(publicKeyRaw: Uint8Array): string {
  if (publicKeyRaw.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new FailClosedBrowserP2PError(
      "INVALID_DID_FORMAT",
      `Chave pública Ed25519 deve ter exatamente ${ED25519_PUBLIC_KEY_LENGTH} bytes (recebido ${publicKeyRaw.length}).`
    );
  }
  const prefixed = new Uint8Array(
    ED25519_MULTICODEC_PREFIX.length + publicKeyRaw.length
  );
  prefixed.set(ED25519_MULTICODEC_PREFIX, 0);
  prefixed.set(publicKeyRaw, ED25519_MULTICODEC_PREFIX.length);
  return `did:key:z${encodeBase58Btc(prefixed)}`;
}

/**
 * Decodifica `did:key:z6Mk...` de volta para os 32 bytes brutos da chave pública Ed25519.
 */
export function decodeEd25519DidKey(did: string): Uint8Array {
  if (!did.startsWith("did:key:z")) {
    throw new FailClosedBrowserP2PError(
      "INVALID_DID_FORMAT",
      "DID deve usar o método W3C did:key com multibase Base58BTC ('did:key:z...')."
    );
  }
  const decoded = decodeBase58Btc(did.slice("did:key:z".length));
  if (
    decoded.length !== ED25519_MULTICODEC_PREFIX.length + ED25519_PUBLIC_KEY_LENGTH ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX[0] ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX[1]
  ) {
    throw new FailClosedBrowserP2PError(
      "INVALID_DID_FORMAT",
      "Prefixo multicodec Ed25519 (0xed01) ou comprimento de chave inválido no DID."
    );
  }
  return decoded.slice(ED25519_MULTICODEC_PREFIX.length);
}

/**
 * Codifica uma chave pública Ed25519 bruta (32 bytes) no formato canônico `PeerId` libp2p (`12D3KooW...`).
 */
export function encodeEd25519PeerId(publicKeyRaw: Uint8Array): string {
  if (publicKeyRaw.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      `Chave pública Ed25519 para PeerId deve ter exatamente ${ED25519_PUBLIC_KEY_LENGTH} bytes.`
    );
  }
  const encoded = new Uint8Array(
    LIBP2P_ED25519_PEER_ID_PREFIX.length + ED25519_PUBLIC_KEY_LENGTH
  );
  encoded.set(LIBP2P_ED25519_PEER_ID_PREFIX, 0);
  encoded.set(publicKeyRaw, LIBP2P_ED25519_PEER_ID_PREFIX.length);
  return encodeBase58Btc(encoded);
}

/**
 * Decodifica um `PeerId` libp2p Ed25519 (`12D3KooW...`) para os 32 bytes brutos da chave pública.
 * Rejeita fail-closed PeerIDs placeholder ou com multihash/protobuf inválido.
 */
export function decodeEd25519PeerId(peerId: string): Uint8Array {
  if (
    typeof peerId !== "string" ||
    peerId.trim().length === 0 ||
    /ArkheRelayDomainBP2|placeholder/i.test(peerId)
  ) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      `PeerId de relay inválido ou placeholder proibido: '${String(peerId)}'.`
    );
  }
  let decoded: Uint8Array;
  try {
    decoded = decodeBase58Btc(peerId);
  } catch (error) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      `PeerId de relay não é Base58BTC válido: '${peerId}'.`,
      { cause: error }
    );
  }
  const expectedLen =
    LIBP2P_ED25519_PEER_ID_PREFIX.length + ED25519_PUBLIC_KEY_LENGTH;
  if (decoded.length !== expectedLen) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_CHALLENGE_INVALID",
      `PeerId Ed25519 inválido (esperados ${expectedLen} bytes, recebidos ${decoded.length}).`
    );
  }
  for (let i = 0; i < LIBP2P_ED25519_PEER_ID_PREFIX.length; i += 1) {
    if (decoded[i] !== LIBP2P_ED25519_PEER_ID_PREFIX[i]) {
      throw new FailClosedBrowserP2PError(
        "HANDSHAKE_CHALLENGE_INVALID",
        "Prefixo multihash/protobuf Ed25519 inválido no PeerId do relay."
      );
    }
  }
  return decoded.slice(LIBP2P_ED25519_PEER_ID_PREFIX.length);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new FailClosedBrowserP2PError(
      "HANDSHAKE_SIGNATURE_INVALID",
      "Representação hexadecimal inválida."
    );
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  if (typeof btoa === "function") {
    return btoa(binary);
  }
  throw new FailClosedBrowserP2PError(
    "WEBCRYPTO_UNAVAILABLE",
    "Codificação Base64 (btoa) indisponível neste ambiente."
  );
}

export interface ChallengeTranscriptInput {
  readonly relayPeerId: string;
  readonly relayPublicKeyHex: string;
  readonly clientDid: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

/**
 * Serializa de forma determinística o transcript assinado pela chave Ed25519 do relay
 * ao emitir `RelayHandshakeChallenge`.
 */
export function buildChallengeTranscript(
  input: ChallengeTranscriptInput
): Uint8Array {
  const canonical = [
    CHALLENGE_DOMAIN_SEPARATOR,
    `relayPeerId=${input.relayPeerId}`,
    `relayPublicKeyHex=${input.relayPublicKeyHex}`,
    `clientDid=${input.clientDid}`,
    `nonce=${input.nonce}`,
    `issuedAt=${input.issuedAt}`,
    `expiresAt=${input.expiresAt}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export interface HandshakeTranscriptInput {
  readonly relayUrl: string;
  readonly relayId: string;
  readonly did: string;
  readonly nonce: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

/**
 * Serializa de forma determinística e com separação de domínio o transcript
 * assinado pela chave privada Ed25519 não-extraível durante o handshake P2.
 */
export function buildHandshakeTranscript(
  input: HandshakeTranscriptInput
): Uint8Array {
  const canonical = [
    HANDSHAKE_DOMAIN_SEPARATOR,
    `relayUrl=${input.relayUrl}`,
    `relayId=${input.relayId}`,
    `did=${input.did}`,
    `nonce=${input.nonce}`,
    `issuedAt=${input.issuedAt}`,
    `expiresAt=${input.expiresAt}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export interface ReceiptTranscriptInput {
  readonly relayPeerId: string;
  readonly sessionId: string;
  readonly clientDid: string;
  readonly nonce: string;
  readonly activeTransport: string;
  readonly verifiedPeerIds: readonly string[];
  readonly verifiedPeerCount: number;
  readonly serverTime: string;
}

/**
 * Serializa de forma determinística o transcript assinado pela chave Ed25519 do relay
 * ao emitir `RelayHandshakeReceipt`.
 */
export function buildReceiptTranscript(
  input: ReceiptTranscriptInput
): Uint8Array {
  const canonical = [
    RECEIPT_DOMAIN_SEPARATOR,
    `relayPeerId=${input.relayPeerId}`,
    `sessionId=${input.sessionId}`,
    `clientDid=${input.clientDid}`,
    `nonce=${input.nonce}`,
    `activeTransport=${input.activeTransport}`,
    `verifiedPeerIds=${input.verifiedPeerIds.join(",")}`,
    `verifiedPeerCount=${input.verifiedPeerCount}`,
    `serverTime=${input.serverTime}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}

export interface SignedFrameTranscriptInput {
  readonly frameType: string;
  readonly did: string;
  readonly sessionId: string;
  readonly sentAt: string;
  readonly payloadBase64: string;
}

/**
 * Serializa de forma determinística o payload autenticado de um frame P2P.
 */
export function buildSignedFrameTranscript(
  input: SignedFrameTranscriptInput
): Uint8Array {
  const canonical = [
    FRAME_DOMAIN_SEPARATOR,
    `frameType=${input.frameType}`,
    `did=${input.did}`,
    `sessionId=${input.sessionId}`,
    `sentAt=${input.sentAt}`,
    `payloadBase64=${input.payloadBase64}`,
  ].join("\n");
  return new TextEncoder().encode(canonical);
}
