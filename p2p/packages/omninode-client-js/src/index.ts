import {
  blake3Hash,
  blake3Hex,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrictLower,
} from "./blake3";
import {
  hchacha20,
  xchacha20Poly1305Decrypt as xchacha20Poly1305DecryptRaw,
  xchacha20Poly1305Encrypt as xchacha20Poly1305EncryptRaw,
} from "./xchacha20poly1305";

export { blake3Hash, blake3Hex, hchacha20 };
export {
  AEAD_ALG_XCHACHA20_POLY1305,
  DEFAULT_MAX_STORAGE_BYTES,
  ENVELOPE_VERSION,
  hashMerklePair,
  KuboIpfsPinningClient,
  LotusFilecoinProofVerifier,
  openEncryptedPayload,
  P4EncryptedStorageClient,
  P4StorageError,
  POLY1305_TAG_BYTES,
  rejectRawPlaintextUpload,
  sealEncryptedPayload,
  sealEncryptedPayloadWithNonce,
  validateEncryptedUploadEnvelope,
  verifyMerkleInclusionProof,
  XCHACHA20_KEY_BYTES,
  XCHACHA20_NONCE_BYTES,
  xchacha20Poly1305Decrypt,
  xchacha20Poly1305Encrypt,
} from "./p4-storage";
export type {
  DealVerdict,
  EncryptedStorageEnvelope,
  FilecoinDealProof,
  FilecoinDealQuery,
  FilecoinProofVerifier,
  IpfsPinningClient,
  KuboIpfsClientOptions,
  LotusFilecoinVerifierOptions,
  MerkleInclusionProof,
  MerkleSide,
  MerkleStep,
  P4StorageErrorCode,
  P4StorageErrorDetails,
  PinReceipt,
  PinStatus,
} from "./p4-storage";

/** Versão canônica CIDv1 compatível com `arkhe-omninode-client` em Rust. */
export const CID_V1_VERSION = 1 as const;

/** Codec CIDv1 `raw` (0x55) compatível com `CidV1::CODEC_RAW`. */
export const CID_V1_CODEC_RAW = 0x55 as const;

/** Código multihash BLAKE3-256 (0x1e) compatível com `CidV1::MULTIHASH_BLAKE3`. */
export const CID_V1_MULTIHASH_BLAKE3 = 0x1e as const;

/** Prefixo textual canônico gerado por `CidV1::to_string_repr()` em Rust. */
export const CID_V1_BLAKE3_PREFIX = "bafk2-blake3-" as const;

/** Tamanho em bytes de um digest BLAKE3-256. */
export const BLAKE3_DIGEST_BYTES = 32 as const;

/** Tamanho em caracteres hexadecimais de um digest BLAKE3-256. */
export const BLAKE3_DIGEST_HEX_LEN = 64 as const;

/** Limite padrão de tamanho de chunk (4 MiB), alinhado a `MAX_CHUNK_FRAME_BYTES`. */
export const DEFAULT_MAX_CHUNK_BYTES = 4 * 1024 * 1024;

/** Algoritmo AEAD canônico da Fase 4A (XChaCha20-Poly1305). */
export const AEAD_ALGORITHM_XCHACHA20_POLY1305 = "xchacha20-poly1305" as const;

/** Versão canônica do envelope criptografado client-side. */
export const ENCRYPTED_ENVELOPE_VERSION = 1 as const;

/** Domínio canônico vinculado ao AAD em todas as operações AEAD v1. */
export const ENVELOPE_AAD_DOMAIN_V1 = "arkhe-p2p:aead:v1:xchacha20-poly1305" as const;

/** Tamanho em bytes da chave simétrica XChaCha20-Poly1305. */
export const AEAD_KEY_BYTES = 32 as const;

/** Tamanho em bytes do nonce XChaCha20-Poly1305 (192 bits). */
export const AEAD_NONCE_BYTES = 24 as const;

/** Tamanho em bytes da tag Poly1305 (128 bits). */
export const AEAD_TAG_BYTES = 16 as const;

const STRICT_HEX_64_RE = /^[0-9a-f]{64}$/;
const ANY_CASE_HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const CANONICAL_CID_RE = /^bafk2-blake3-([0-9a-f]{64})$/;

/**
 * Códigos de erro tipados para verificação criptográfica fail-closed de chunks OmniNode,
 * envelopes AEAD client-side, pinning IPFS Kubo e verificação fail-closed de deals Filecoin.
 */
export type ChunkVerificationErrorCode =
  | "MALFORMED_CID"
  | "INTEGRITY_MISMATCH"
  | "TRUNCATED_RESPONSE"
  | "PAYLOAD_TOO_LARGE"
  | "NOT_FOUND"
  | "HTTP_ERROR"
  | "TRANSPORT_ERROR"
  | "INVALID_CONFIG"
  | "INVALID_ENVELOPE"
  | "AEAD_ENCRYPTION_FAILED"
  | "AEAD_AUTHENTICATION_FAILED"
  | "CIPHERTEXT_BLAKE3_MISMATCH"
  | "PLAINTEXT_BLAKE3_MISMATCH"
  | "IPFS_PINNING_FAILED"
  | "FILECOIN_VERIFIER_NOT_CONFIGURED"
  | "UNVERIFIED_FILECOIN_DEAL";

export interface ChunkVerificationErrorDetails {
  cid?: string;
  expectedDigestHex?: string;
  actualDigestHex?: string;
  httpStatus?: number;
  expectedLength?: number;
  actualLength?: number;
  maxChunkBytes?: number;
  cause?: unknown;
}

/**
 * Erro tipado lançado em modo fail-closed sempre que um CID for inválido,
 * o transporte falhar ou os bytes recebidos não corresponderem ao digest BLAKE3 esperado.
 */
export class ChunkVerificationError extends Error {
  public readonly code: ChunkVerificationErrorCode;
  public readonly cid?: string;
  public readonly expectedDigestHex?: string;
  public readonly actualDigestHex?: string;
  public readonly httpStatus?: number;
  public readonly expectedLength?: number;
  public readonly actualLength?: number;
  public readonly maxChunkBytes?: number;

  constructor(
    code: ChunkVerificationErrorCode,
    message: string,
    details: ChunkVerificationErrorDetails = {}
  ) {
    super(message);
    this.name = "ChunkVerificationError";
    this.code = code;
    this.cid = details.cid;
    this.expectedDigestHex = details.expectedDigestHex;
    this.actualDigestHex = details.actualDigestHex;
    this.httpStatus = details.httpStatus;
    this.expectedLength = details.expectedLength;
    this.actualLength = details.actualLength;
    this.maxChunkBytes = details.maxChunkBytes;
    if (details.cause !== undefined) {
      (this as Error & { cause?: unknown }).cause = details.cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Representação validada de um CIDv1 BLAKE3-256 (`bafk2-blake3-<64-hex>`). */
export interface ParsedCidV1 {
  readonly cid: string;
  readonly version: typeof CID_V1_VERSION;
  readonly codec: typeof CID_V1_CODEC_RAW;
  readonly multihashCode: typeof CID_V1_MULTIHASH_BLAKE3;
  readonly digestHex: string;
  readonly digestBytes: Uint8Array;
}

/** Opções de configuração do cliente OmniNode JS. */
export interface OmniNodeClientOptions {
  /** Limite máximo de bytes aceitos por chunk (padrão: 4 MiB). */
  maxChunkBytes?: number;
  /** Implementação customizada de `fetch` (opcional; padrão: `globalThis.fetch`). */
  fetchImpl?: typeof fetch;
}

/**
 * Contrato público fail-closed para clientes de chunks endereçados por conteúdo (BLAKE3 / CIDv1).
 * Nenhum byte remoto pode ser retornado ao consumidor sem verificação criptográfica independente.
 */
export interface ContentAddressedChunkClient {
  formatCidV1(blake3DigestHex: string): string;
  parseCidV1(cid: string): ParsedCidV1;
  computeCidV1(data: Uint8Array): string;
  verifyChunkBytes(cid: string, data: Uint8Array): ParsedCidV1;
  fetchChunk(cid: string): Promise<Uint8Array>;
}

/**
 * Envelope criptografado client-side (Fase 4A: XChaCha20-Poly1305 + BLAKE3).
 */
export interface EncryptedBlobEnvelope {
  readonly version: typeof ENCRYPTED_ENVELOPE_VERSION;
  readonly algorithm: typeof AEAD_ALGORITHM_XCHACHA20_POLY1305;
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly ciphertextBlake3: string;
  readonly plaintextBlake3: string;
  readonly plaintextLen: number;
  readonly aad: Uint8Array;
}

/**
 * Descritor de verificação sem payload de ciphertext embutido, usado para recuperar e
 * decifrar um CID previamente pinado no IPFS Kubo.
 */
export interface EncryptedBlobDescriptor {
  readonly version: typeof ENCRYPTED_ENVELOPE_VERSION;
  readonly algorithm: typeof AEAD_ALGORITHM_XCHACHA20_POLY1305;
  readonly nonce: Uint8Array;
  readonly ciphertextBlake3: string;
  readonly plaintextBlake3: string;
  readonly plaintextLen: number;
  readonly ciphertextLen: number;
  readonly aad: Uint8Array;
}

/** Recibo verificável de pinning no IPFS Kubo. */
export interface IpfsPinReceipt {
  readonly cid: string;
  readonly pinned: boolean;
  readonly ciphertextBlake3: string;
  readonly plaintextBlake3: string;
  readonly ciphertextLen: number;
  readonly plaintextLen: number;
}

/** Resultado de upload cifrado + pinning confirmado no IPFS Kubo. */
export interface PinnedEncryptedBlob {
  readonly receipt: IpfsPinReceipt;
  readonly descriptor: EncryptedBlobDescriptor;
}

/**
 * Porta de escrita/leitura cifrada e pinning em IPFS Kubo (Invariantes I-07 e I-08).
 * Não expõe nenhum caminho de escrita em plaintext.
 */
export interface IpfsPinningPort {
  uploadAndPinPlaintext(
    plaintext: Uint8Array,
    key: Uint8Array,
    aad?: Uint8Array
  ): Promise<PinnedEncryptedBlob>;
  pinEncryptedBlob(envelope: EncryptedBlobEnvelope): Promise<IpfsPinReceipt>;
  fetchAndDecrypt(
    cid: string,
    descriptor: EncryptedBlobDescriptor,
    key: Uint8Array
  ): Promise<Uint8Array>;
}

/** Requisição de verificação de deal Filecoin (Fase 4B — Lotus/Boost). */
export interface FilecoinDealVerificationRequest {
  readonly cid: string;
  readonly dealId: string;
  readonly pieceCid: string;
}

/** Recibo de verificação criptográfica de deal Filecoin. */
export interface FilecoinDealVerificationReceipt {
  readonly cid: string;
  readonly dealId: string;
  readonly pieceCid: string;
  readonly verifiedEpoch: number;
  readonly dealVerified: boolean;
}

/**
 * Porta de verificação de deals Filecoin.
 * Na Fase 4A permanece estritamente fail-closed (P2P-AC18) até a integração Lotus/Boost (Fase 4B).
 */
export interface FilecoinDealVerifierPort {
  ensureConfigured(): void;
  verifyDeal(request: FilecoinDealVerificationRequest): FilecoinDealVerificationReceipt;
}

/** Formata um digest BLAKE3-256 hexadecimal (64 chars) como CIDv1 canônico (`bafk2-blake3-<hex>`). */
export function formatCidV1(blake3DigestHex: string): string {
  if (typeof blake3DigestHex !== "string" || !ANY_CASE_HEX_64_RE.test(blake3DigestHex)) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      "FAIL_CLOSED: digest BLAKE3-256 inválido; esperados exatamente 64 caracteres hexadecimais"
    );
  }
  return `${CID_V1_BLAKE3_PREFIX}${blake3DigestHex.toLowerCase()}`;
}

/** Valida e extrai o digest BLAKE3-256 de um CIDv1 canônico (`bafk2-blake3-<64-hex-lowercase>`). */
export function parseCidV1(cid: string): ParsedCidV1 {
  if (typeof cid !== "string") {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      "FAIL_CLOSED: CID ausente ou não textual"
    );
  }

  const match = CANONICAL_CID_RE.exec(cid);
  if (!match) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      `FAIL_CLOSED: CID malformado ou sem digest BLAKE3-256 verificável (esperado '${CID_V1_BLAKE3_PREFIX}<64-hex-lowercase>')`,
      { cid }
    );
  }

  const digestHex = match[1];
  if (!STRICT_HEX_64_RE.test(digestHex)) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      "FAIL_CLOSED: digest BLAKE3-256 não canônico no CID",
      { cid }
    );
  }

  const digestBytes = hexToBytesStrictLower(digestHex);
  if (!digestBytes || digestBytes.byteLength !== BLAKE3_DIGEST_BYTES) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      "FAIL_CLOSED: falha ao decodificar digest BLAKE3-256 de 32 bytes",
      { cid }
    );
  }

  return {
    cid,
    version: CID_V1_VERSION,
    codec: CID_V1_CODEC_RAW,
    multihashCode: CID_V1_MULTIHASH_BLAKE3,
    digestHex,
    digestBytes,
  };
}

/** Calcula o CIDv1 BLAKE3-256 canônico diretamente a partir dos bytes de um chunk. */
export function computeCidV1(data: Uint8Array): string {
  if (!(data instanceof Uint8Array)) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      "FAIL_CLOSED: dados do chunk devem ser uma instância de Uint8Array"
    );
  }
  return `${CID_V1_BLAKE3_PREFIX}${blake3Hex(data)}`;
}

/**
 * Verifica criptograficamente em modo fail-closed que os bytes fornecidos produzem
 * exatamente o digest BLAKE3-256 codificado no CID informado.
 */
export function verifyChunkBytes(cid: string, data: Uint8Array): ParsedCidV1 {
  const parsed = parseCidV1(cid);

  if (!(data instanceof Uint8Array)) {
    throw new ChunkVerificationError(
      "INTEGRITY_MISMATCH",
      "FAIL_CLOSED: payload do chunk ausente ou não é Uint8Array",
      { cid: parsed.cid, expectedDigestHex: parsed.digestHex }
    );
  }

  const actualDigestBytes = blake3Hash(data);
  if (!constantTimeEqual(actualDigestBytes, parsed.digestBytes)) {
    const actualDigestHex = bytesToHex(actualDigestBytes);
    throw new ChunkVerificationError(
      "INTEGRITY_MISMATCH",
      `FAIL_CLOSED: falha de integridade BLAKE3 para chunk ${parsed.cid} (esperado ${parsed.digestHex}, obtido ${actualDigestHex})`,
      {
        cid: parsed.cid,
        expectedDigestHex: parsed.digestHex,
        actualDigestHex,
      }
    );
  }

  return parsed;
}

function normalizeNodeUrl(nodeUrl: string): string {
  if (typeof nodeUrl !== "string" || nodeUrl.trim().length === 0) {
    throw new ChunkVerificationError(
      "INVALID_CONFIG",
      "FAIL_CLOSED: URL base do OmniNode ausente ou vazia"
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(nodeUrl);
  } catch (err) {
    throw new ChunkVerificationError(
      "INVALID_CONFIG",
      `FAIL_CLOSED: URL base do OmniNode inválida: ${nodeUrl}`,
      { cause: err }
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ChunkVerificationError(
      "INVALID_CONFIG",
      `FAIL_CLOSED: esquema de URL não suportado para OmniNode: ${parsed.protocol}`
    );
  }
  return nodeUrl.replace(/\/+$/, "");
}

function parseContentLengthHeader(raw: string | null): number | null {
  if (raw === null) {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return null;
  }
  return parsed;
}

async function readBoundedResponseBytes(
  res: Response,
  cid: string,
  maxChunkBytes: number
): Promise<Uint8Array> {
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const parts: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (!(value instanceof Uint8Array)) {
          continue;
        }
        totalBytes += value.byteLength;
        if (totalBytes > maxChunkBytes) {
          await reader.cancel().catch(() => undefined);
          throw new ChunkVerificationError(
            "PAYLOAD_TOO_LARGE",
            `FAIL_CLOSED: chunk ${cid} excede o limite máximo de ${maxChunkBytes} bytes`,
            { cid, maxChunkBytes, actualLength: totalBytes }
          );
        }
        parts.push(value);
      }
    } catch (err) {
      if (err instanceof ChunkVerificationError) {
        throw err;
      }
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        `FAIL_CLOSED: falha ao ler fluxo HTTP do chunk ${cid}`,
        { cid, cause: err }
      );
    }

    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of parts) {
      merged.set(part, offset);
      offset += part.byteLength;
    }
    return merged;
  }

  let buf: ArrayBuffer;
  try {
    buf = await res.arrayBuffer();
  } catch (err) {
    throw new ChunkVerificationError(
      "TRANSPORT_ERROR",
      `FAIL_CLOSED: falha ao ler corpo HTTP do chunk ${cid}`,
      { cid, cause: err }
    );
  }

  const bytes = new Uint8Array(buf);
  if (bytes.byteLength > maxChunkBytes) {
    throw new ChunkVerificationError(
      "PAYLOAD_TOO_LARGE",
      `FAIL_CLOSED: chunk ${cid} excede o limite máximo de ${maxChunkBytes} bytes`,
      { cid, maxChunkBytes, actualLength: bytes.byteLength }
    );
  }
  return bytes;
}

/**
 * Cliente HTTP OmniNode P2P com endereçamento por conteúdo e verificação BLAKE3 fail-closed.
 */
export class OmniNodeClientJs implements ContentAddressedChunkClient {
  protected readonly nodeUrl: string;
  protected readonly maxChunkBytes: number;
  protected readonly fetchImpl?: typeof fetch;

  constructor(
    nodeUrl: string = "http://localhost:9001",
    options: OmniNodeClientOptions = {}
  ) {
    this.nodeUrl = normalizeNodeUrl(nodeUrl);
    const maxBytes = options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES;
    if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
      throw new ChunkVerificationError(
        "INVALID_CONFIG",
        "FAIL_CLOSED: maxChunkBytes deve ser um inteiro positivo seguro",
        { maxChunkBytes: maxBytes }
      );
    }
    this.maxChunkBytes = maxBytes;
    this.fetchImpl = options.fetchImpl;
  }

  formatCidV1(blake3DigestHex: string): string {
    return formatCidV1(blake3DigestHex);
  }

  parseCidV1(cid: string): ParsedCidV1 {
    return parseCidV1(cid);
  }

  computeCidV1(data: Uint8Array): string {
    return computeCidV1(data);
  }

  verifyChunkBytes(cid: string, data: Uint8Array): ParsedCidV1 {
    return verifyChunkBytes(cid, data);
  }

  /**
   * Busca um chunk em `/chunks/${cid}` e valida criptograficamente seu digest BLAKE3-256
   * em modo fail-closed antes de entregar os bytes ao consumidor.
   */
  async fetchChunk(cid: string): Promise<Uint8Array> {
    // 1. Fail-closed antes da rede: rejeita CID malformado ou sem digest verificável.
    const parsed = parseCidV1(cid);

    const fetchFn = this.fetchImpl ?? globalThis.fetch;
    if (typeof fetchFn !== "function") {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        "FAIL_CLOSED: implementação de fetch indisponível no ambiente atual",
        { cid: parsed.cid }
      );
    }

    let res: Response;
    try {
      res = await fetchFn(`${this.nodeUrl}/chunks/${parsed.cid}`);
    } catch (err) {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        `FAIL_CLOSED: erro de transporte ao buscar chunk ${parsed.cid}`,
        { cid: parsed.cid, cause: err }
      );
    }

    if (res.status === 404) {
      throw new ChunkVerificationError(
        "NOT_FOUND",
        `FAIL_CLOSED: chunk ${parsed.cid} não encontrado no OmniNode (HTTP 404)`,
        { cid: parsed.cid, httpStatus: res.status }
      );
    }

    if (res.status !== 200) {
      throw new ChunkVerificationError(
        "HTTP_ERROR",
        `FAIL_CLOSED: status HTTP inesperado ${res.status} ao buscar chunk ${parsed.cid}`,
        { cid: parsed.cid, httpStatus: res.status }
      );
    }

    const declaredLength = parseContentLengthHeader(
      res.headers ? res.headers.get("content-length") : null
    );
    if (declaredLength !== null && declaredLength > this.maxChunkBytes) {
      throw new ChunkVerificationError(
        "PAYLOAD_TOO_LARGE",
        `FAIL_CLOSED: Content-Length (${declaredLength}) do chunk ${parsed.cid} excede o limite de ${this.maxChunkBytes} bytes`,
        {
          cid: parsed.cid,
          expectedLength: declaredLength,
          maxChunkBytes: this.maxChunkBytes,
        }
      );
    }

    const bytes = await readBoundedResponseBytes(res, parsed.cid, this.maxChunkBytes);

    if (declaredLength !== null && bytes.byteLength !== declaredLength) {
      throw new ChunkVerificationError(
        "TRUNCATED_RESPONSE",
        `FAIL_CLOSED: resposta truncada para chunk ${parsed.cid} (esperados ${declaredLength} bytes, recebidos ${bytes.byteLength} bytes)`,
        {
          cid: parsed.cid,
          expectedLength: declaredLength,
          actualLength: bytes.byteLength,
        }
      );
    }

    // 2. Verificação criptográfica BLAKE3 obrigatória antes de entregar bytes ao consumidor.
    verifyChunkBytes(parsed.cid, bytes);

    return bytes;
  }
}

const VALID_IPFS_CID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const TEXT_ENCODER = new TextEncoder();
const ENVELOPE_AAD_DOMAIN_BYTES = TEXT_ENCODER.encode(ENVELOPE_AAD_DOMAIN_V1);

function assertValidAeadKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.byteLength !== AEAD_KEY_BYTES) {
    throw new ChunkVerificationError(
      "INVALID_CONFIG",
      `FAIL_CLOSED: chave AEAD deve ser Uint8Array de exatamente ${AEAD_KEY_BYTES} bytes`
    );
  }
  let allZero = 0;
  for (let i = 0; i < key.byteLength; i += 1) {
    allZero |= key[i];
  }
  if (allZero === 0) {
    throw new ChunkVerificationError(
      "INVALID_CONFIG",
      "FAIL_CLOSED: chave AEAD totalmente zerada rejeitada"
    );
  }
}

function buildCanonicalAad(callerAad: Uint8Array): Uint8Array {
  const out = new Uint8Array(
    ENVELOPE_AAD_DOMAIN_BYTES.byteLength + 8 + callerAad.byteLength
  );
  out.set(ENVELOPE_AAD_DOMAIN_BYTES, 0);
  let len = BigInt(callerAad.byteLength);
  for (let i = 0; i < 8; i += 1) {
    out[ENVELOPE_AAD_DOMAIN_BYTES.byteLength + i] = Number(len & 0xffn);
    len >>= 8n;
  }
  out.set(callerAad, ENVELOPE_AAD_DOMAIN_BYTES.byteLength + 8);
  return out;
}

function generateCsprngBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new ChunkVerificationError(
      "AEAD_ENCRYPTION_FAILED",
      "FAIL_CLOSED: CSPRNG (crypto.getRandomValues) indisponível"
    );
  }
  cryptoObj.getRandomValues(buf);
  return buf;
}

function validateIpfsCid(cid: string): void {
  if (typeof cid !== "string" || !VALID_IPFS_CID_RE.test(cid)) {
    throw new ChunkVerificationError(
      "MALFORMED_CID",
      `FAIL_CLOSED: CID IPFS inválido ou malformado: ${String(cid)}`,
      { cid: typeof cid === "string" ? cid : undefined }
    );
  }
}

/**
 * Cifra `plaintext` client-side usando XChaCha20-Poly1305 e calcula compromissos
 * BLAKE3 para `plaintext` e `ciphertext`.
 */
export function sealEncryptedBlobEnvelope(
  plaintext: Uint8Array,
  key: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
  nonceOverride?: Uint8Array
): EncryptedBlobEnvelope {
  if (!(plaintext instanceof Uint8Array) || !(aad instanceof Uint8Array)) {
    throw new ChunkVerificationError(
      "INVALID_ENVELOPE",
      "FAIL_CLOSED: plaintext e aad devem ser Uint8Array"
    );
  }
  assertValidAeadKey(key);

  let nonce: Uint8Array;
  if (nonceOverride !== undefined) {
    if (!(nonceOverride instanceof Uint8Array) || nonceOverride.byteLength !== AEAD_NONCE_BYTES) {
      throw new ChunkVerificationError(
        "INVALID_ENVELOPE",
        `FAIL_CLOSED: nonce AEAD deve ter exatamente ${AEAD_NONCE_BYTES} bytes`
      );
    }
    nonce = new Uint8Array(nonceOverride);
  } else {
    nonce = generateCsprngBytes(AEAD_NONCE_BYTES);
  }

  const plaintextBlake3 = blake3Hex(plaintext);
  const canonicalAad = buildCanonicalAad(aad);
  let ciphertext: Uint8Array;
  try {
    ciphertext = xchacha20Poly1305EncryptRaw(key, nonce, plaintext, canonicalAad);
  } catch (err) {
    throw new ChunkVerificationError(
      "AEAD_ENCRYPTION_FAILED",
      "FAIL_CLOSED: falha na cifragem AEAD XChaCha20-Poly1305",
      { cause: err }
    );
  }
  const ciphertextBlake3 = blake3Hex(ciphertext);

  return {
    version: ENCRYPTED_ENVELOPE_VERSION,
    algorithm: AEAD_ALGORITHM_XCHACHA20_POLY1305,
    nonce,
    ciphertext,
    ciphertextBlake3,
    plaintextBlake3,
    plaintextLen: plaintext.byteLength,
    aad: new Uint8Array(aad),
  };
}

/** Extrai o descritor verificável (sem payload de ciphertext) a partir de um envelope. */
export function toEncryptedBlobDescriptor(
  envelope: EncryptedBlobEnvelope
): EncryptedBlobDescriptor {
  return {
    version: envelope.version,
    algorithm: envelope.algorithm,
    nonce: new Uint8Array(envelope.nonce),
    ciphertextBlake3: envelope.ciphertextBlake3,
    plaintextBlake3: envelope.plaintextBlake3,
    plaintextLen: envelope.plaintextLen,
    ciphertextLen: envelope.ciphertext.byteLength,
    aad: new Uint8Array(envelope.aad),
  };
}

function validateDescriptorAndCiphertext(
  descriptor: EncryptedBlobDescriptor,
  ciphertext: Uint8Array
): void {
  if (
    !descriptor ||
    descriptor.version !== ENCRYPTED_ENVELOPE_VERSION ||
    descriptor.algorithm !== AEAD_ALGORITHM_XCHACHA20_POLY1305 ||
    !(descriptor.nonce instanceof Uint8Array) ||
    descriptor.nonce.byteLength !== AEAD_NONCE_BYTES ||
    !(descriptor.aad instanceof Uint8Array) ||
    !(ciphertext instanceof Uint8Array)
  ) {
    throw new ChunkVerificationError(
      "INVALID_ENVELOPE",
      "FAIL_CLOSED: descritor de envelope AEAD inválido ou algoritmo não suportado"
    );
  }

  const expectedCtDigest = hexToBytesStrictLower(descriptor.ciphertextBlake3);
  const expectedPtDigest = hexToBytesStrictLower(descriptor.plaintextBlake3);
  if (!expectedCtDigest || !expectedPtDigest) {
    throw new ChunkVerificationError(
      "INVALID_ENVELOPE",
      "FAIL_CLOSED: digests BLAKE3 do envelope devem ter 64 caracteres hexadecimais minúsculos"
    );
  }

  if (
    ciphertext.byteLength < AEAD_TAG_BYTES ||
    ciphertext.byteLength !== descriptor.ciphertextLen ||
    descriptor.ciphertextLen !== descriptor.plaintextLen + AEAD_TAG_BYTES
  ) {
    throw new ChunkVerificationError(
      "CIPHERTEXT_BLAKE3_MISMATCH",
      "FAIL_CLOSED: comprimento do ciphertext divergente do descritor AEAD",
      {
        expectedLength: descriptor.ciphertextLen,
        actualLength: ciphertext.byteLength,
      }
    );
  }

  const actualCtDigest = blake3Hash(ciphertext);
  if (!constantTimeEqual(actualCtDigest, expectedCtDigest)) {
    throw new ChunkVerificationError(
      "CIPHERTEXT_BLAKE3_MISMATCH",
      "FAIL_CLOSED: divergência de ciphertext_blake3 antes da decifragem AEAD",
      {
        expectedDigestHex: descriptor.ciphertextBlake3,
        actualDigestHex: bytesToHex(actualCtDigest),
      }
    );
  }
}

/**
 * Valida `ciphertextBlake3`, autentica/decifra com XChaCha20-Poly1305 e valida
 * `plaintextBlake3` em tempo constante antes de devolver o plaintext.
 */
export function verifyAndDecryptBlob(
  descriptor: EncryptedBlobDescriptor,
  ciphertext: Uint8Array,
  key: Uint8Array
): Uint8Array {
  assertValidAeadKey(key);
  validateDescriptorAndCiphertext(descriptor, ciphertext);

  const canonicalAad = buildCanonicalAad(descriptor.aad);
  const plaintext = xchacha20Poly1305DecryptRaw(
    key,
    descriptor.nonce,
    ciphertext,
    canonicalAad
  );
  if (plaintext === null) {
    throw new ChunkVerificationError(
      "AEAD_AUTHENTICATION_FAILED",
      "FAIL_CLOSED: falha de autenticação AEAD XChaCha20-Poly1305"
    );
  }

  if (plaintext.byteLength !== descriptor.plaintextLen) {
    throw new ChunkVerificationError(
      "PLAINTEXT_BLAKE3_MISMATCH",
      "FAIL_CLOSED: comprimento do plaintext divergente do descritor",
      {
        expectedLength: descriptor.plaintextLen,
        actualLength: plaintext.byteLength,
      }
    );
  }

  const expectedPtDigest = hexToBytesStrictLower(descriptor.plaintextBlake3)!;
  const actualPtDigest = blake3Hash(plaintext);
  if (!constantTimeEqual(actualPtDigest, expectedPtDigest)) {
    throw new ChunkVerificationError(
      "PLAINTEXT_BLAKE3_MISMATCH",
      "FAIL_CLOSED: divergência de plaintext_blake3 após decifragem AEAD",
      {
        expectedDigestHex: descriptor.plaintextBlake3,
        actualDigestHex: bytesToHex(actualPtDigest),
      }
    );
  }

  return plaintext;
}

/** Abre e verifica um `EncryptedBlobEnvelope` completo em modo fail-closed. */
export function openEncryptedBlobEnvelope(
  envelope: EncryptedBlobEnvelope,
  key: Uint8Array
): Uint8Array {
  return verifyAndDecryptBlob(
    toEncryptedBlobDescriptor(envelope),
    envelope.ciphertext,
    key
  );
}

function buildMultipartCiphertextPayload(ciphertext: Uint8Array): {
  boundary: string;
  body: Uint8Array;
} {
  const boundary = `----ArkheIpfsKuboBoundary${bytesToHex(generateCsprngBytes(16))}`;
  const header = TEXT_ENCODER.encode(
    `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="file"; filename="encrypted.bin"\r\n` +
      `Content-Type: application/octet-stream\r\n\r\n`
  );
  const footer = TEXT_ENCODER.encode(`\r\n--${boundary}--\r\n`);
  const body = new Uint8Array(header.byteLength + ciphertext.byteLength + footer.byteLength);
  body.set(header, 0);
  body.set(ciphertext, header.byteLength);
  body.set(footer, header.byteLength + ciphertext.byteLength);
  return { boundary, body };
}

/**
 * Cliente IPFS Kubo RPC (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`)
 * com cifragem AEAD client-side obrigatória e verificação estrita BLAKE3.
 */
export class IpfsKuboClientJs implements IpfsPinningPort {
  private readonly apiUrl: string;
  private readonly maxChunkBytes: number;
  private readonly fetchImpl?: typeof fetch;

  constructor(
    apiUrl: string = "http://127.0.0.1:5001",
    options: OmniNodeClientOptions = {}
  ) {
    this.apiUrl = normalizeNodeUrl(apiUrl);
    const maxBytes = options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES;
    if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
      throw new ChunkVerificationError(
        "INVALID_CONFIG",
        "FAIL_CLOSED: maxChunkBytes deve ser um inteiro positivo seguro",
        { maxChunkBytes: maxBytes }
      );
    }
    this.maxChunkBytes = maxBytes;
    this.fetchImpl = options.fetchImpl;
  }

  private getFetch(): typeof fetch {
    const fn = this.fetchImpl ?? globalThis.fetch;
    if (typeof fn !== "function") {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        "FAIL_CLOSED: implementação de fetch indisponível no ambiente atual"
      );
    }
    return fn;
  }

  async uploadAndPinPlaintext(
    plaintext: Uint8Array,
    key: Uint8Array,
    aad: Uint8Array = new Uint8Array(0)
  ): Promise<PinnedEncryptedBlob> {
    if (plaintext.byteLength + AEAD_TAG_BYTES > this.maxChunkBytes) {
      throw new ChunkVerificationError(
        "PAYLOAD_TOO_LARGE",
        `FAIL_CLOSED: payload excede o limite de ${this.maxChunkBytes} bytes`,
        { maxChunkBytes: this.maxChunkBytes, actualLength: plaintext.byteLength + AEAD_TAG_BYTES }
      );
    }
    const envelope = sealEncryptedBlobEnvelope(plaintext, key, aad);
    const descriptor = toEncryptedBlobDescriptor(envelope);
    const receipt = await this.pinEncryptedBlob(envelope);
    return { receipt, descriptor };
  }

  async pinEncryptedBlob(envelope: EncryptedBlobEnvelope): Promise<IpfsPinReceipt> {
    const descriptor = toEncryptedBlobDescriptor(envelope);
    validateDescriptorAndCiphertext(descriptor, envelope.ciphertext);

    if (envelope.ciphertext.byteLength > this.maxChunkBytes) {
      throw new ChunkVerificationError(
        "PAYLOAD_TOO_LARGE",
        `FAIL_CLOSED: ciphertext excede o limite de ${this.maxChunkBytes} bytes`,
        { maxChunkBytes: this.maxChunkBytes, actualLength: envelope.ciphertext.byteLength }
      );
    }

    const fetchFn = this.getFetch();
    const { boundary, body } = buildMultipartCiphertextPayload(envelope.ciphertext);

    let addRes: Response;
    try {
      addRes = await fetchFn(`${this.apiUrl}/api/v0/add?pin=false&cid-version=1`, {
        method: "POST",
        headers: {
          "content-type": `multipart/form-data; boundary=${boundary}`,
        },
        body,
      });
    } catch (err) {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        "FAIL_CLOSED: erro de transporte em /api/v0/add",
        { cause: err }
      );
    }

    if (addRes.status !== 200) {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        `FAIL_CLOSED: /api/v0/add retornou HTTP ${addRes.status}`,
        { httpStatus: addRes.status }
      );
    }

    let addJson: { Hash?: unknown };
    try {
      addJson = (await addRes.json()) as { Hash?: unknown };
    } catch (err) {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        "FAIL_CLOSED: resposta JSON inválida de /api/v0/add",
        { cause: err }
      );
    }

    if (typeof addJson.Hash !== "string") {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        "FAIL_CLOSED: campo Hash ausente na resposta de /api/v0/add"
      );
    }
    const cid = addJson.Hash;
    validateIpfsCid(cid);

    let pinRes: Response;
    try {
      pinRes = await fetchFn(
        `${this.apiUrl}/api/v0/pin/add?arg=${encodeURIComponent(cid)}`,
        { method: "POST" }
      );
    } catch (err) {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        `FAIL_CLOSED: erro de transporte em /api/v0/pin/add para ${cid}`,
        { cid, cause: err }
      );
    }

    if (pinRes.status !== 200) {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        `FAIL_CLOSED: /api/v0/pin/add retornou HTTP ${pinRes.status} para ${cid}`,
        { cid, httpStatus: pinRes.status }
      );
    }

    let pinJson: { Pins?: unknown };
    try {
      pinJson = (await pinRes.json()) as { Pins?: unknown };
    } catch (err) {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        `FAIL_CLOSED: resposta JSON inválida de /api/v0/pin/add para ${cid}`,
        { cid, cause: err }
      );
    }

    const pins = Array.isArray(pinJson.Pins) ? pinJson.Pins : [];
    if (!pins.includes(cid)) {
      throw new ChunkVerificationError(
        "IPFS_PINNING_FAILED",
        `FAIL_CLOSED: CID ${cid} não confirmado em /api/v0/pin/add`,
        { cid }
      );
    }

    return {
      cid,
      pinned: true,
      ciphertextBlake3: envelope.ciphertextBlake3,
      plaintextBlake3: envelope.plaintextBlake3,
      ciphertextLen: envelope.ciphertext.byteLength,
      plaintextLen: envelope.plaintextLen,
    };
  }

  async fetchAndDecrypt(
    cid: string,
    descriptor: EncryptedBlobDescriptor,
    key: Uint8Array
  ): Promise<Uint8Array> {
    validateIpfsCid(cid);
    assertValidAeadKey(key);

    if (descriptor.ciphertextLen > this.maxChunkBytes) {
      throw new ChunkVerificationError(
        "PAYLOAD_TOO_LARGE",
        `FAIL_CLOSED: ciphertext esperado (${descriptor.ciphertextLen}) excede ${this.maxChunkBytes} bytes`,
        { cid, maxChunkBytes: this.maxChunkBytes, expectedLength: descriptor.ciphertextLen }
      );
    }

    const fetchFn = this.getFetch();
    let catRes: Response;
    try {
      catRes = await fetchFn(
        `${this.apiUrl}/api/v0/cat?arg=${encodeURIComponent(cid)}`,
        { method: "POST" }
      );
    } catch (err) {
      throw new ChunkVerificationError(
        "TRANSPORT_ERROR",
        `FAIL_CLOSED: erro de transporte em /api/v0/cat para ${cid}`,
        { cid, cause: err }
      );
    }

    if (catRes.status !== 200) {
      throw new ChunkVerificationError(
        "HTTP_ERROR",
        `FAIL_CLOSED: /api/v0/cat retornou HTTP ${catRes.status} para ${cid}`,
        { cid, httpStatus: catRes.status }
      );
    }

    const ciphertext = await readBoundedResponseBytes(catRes, cid, this.maxChunkBytes);
    return verifyAndDecryptBlob(descriptor, ciphertext, key);
  }
}

/**
 * Implementação padrão fail-closed da Fase 4A para `FilecoinDealVerifierPort`.
 * Rejeita explicitamente todas as verificações sem qualquer mock ou fallback `dealVerified = true`.
 */
export class FailClosedFilecoinDealVerifier implements FilecoinDealVerifierPort {
  ensureConfigured(): void {
    throw new ChunkVerificationError(
      "FILECOIN_VERIFIER_NOT_CONFIGURED",
      "FAIL_CLOSED: FilecoinVerifierNotConfigured (adaptador Lotus/Boost pendente na Fase 4B)"
    );
  }

  verifyDeal(request: FilecoinDealVerificationRequest): FilecoinDealVerificationReceipt {
    throw new ChunkVerificationError(
      "UNVERIFIED_FILECOIN_DEAL",
      `FAIL_CLOSED: UnverifiedFilecoinDeal (${request.dealId}) — FilecoinVerifierNotConfigured até a Fase 4B`,
      { cid: request.cid }
    );
  }
}
