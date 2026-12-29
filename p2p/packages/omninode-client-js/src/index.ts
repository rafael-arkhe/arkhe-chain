import {
  blake3Hash,
  blake3Hex,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrictLower,
} from "./blake3";

export { blake3Hash, blake3Hex };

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
