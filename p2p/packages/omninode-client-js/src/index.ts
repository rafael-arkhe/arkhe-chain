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

/**
 * Códigos de erro tipados para verificação criptográfica fail-closed de chunks OmniNode.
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
  | "NOT_IMPLEMENTED";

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
  formatCidV1(blake3Hex: string): string;
  parseCidV1(cid: string): ParsedCidV1;
  computeCidV1(data: Uint8Array): string;
  verifyChunkBytes(cid: string, data: Uint8Array): ParsedCidV1;
  fetchChunk(cid: string): Promise<Uint8Array>;
}

/** Formata um digest BLAKE3-256 hexadecimal (64 chars) como CIDv1 canônico (`bafk2-blake3-<hex>`). */
export function formatCidV1(_blake3Hex: string): string {
  throw new ChunkVerificationError(
    "NOT_IMPLEMENTED",
    "FAIL_CLOSED: formatCidV1 ainda não implementado"
  );
}

/** Valida e extrai o digest BLAKE3-256 de um CIDv1 canônico (`bafk2-blake3-<64-hex-lowercase>`). */
export function parseCidV1(_cid: string): ParsedCidV1 {
  throw new ChunkVerificationError(
    "NOT_IMPLEMENTED",
    "FAIL_CLOSED: parseCidV1 ainda não implementado"
  );
}

/** Calcula o CIDv1 BLAKE3-256 canônico diretamente a partir dos bytes de um chunk. */
export function computeCidV1(_data: Uint8Array): string {
  throw new ChunkVerificationError(
    "NOT_IMPLEMENTED",
    "FAIL_CLOSED: computeCidV1 ainda não implementado"
  );
}

/**
 * Verifica criptograficamente em modo fail-closed que os bytes fornecidos produzem
 * exatamente o digest BLAKE3-256 codificado no CID informado.
 */
export function verifyChunkBytes(_cid: string, _data: Uint8Array): ParsedCidV1 {
  throw new ChunkVerificationError(
    "NOT_IMPLEMENTED",
    "FAIL_CLOSED: verifyChunkBytes ainda não implementado"
  );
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
    this.nodeUrl = nodeUrl;
    this.maxChunkBytes = options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES;
    this.fetchImpl = options.fetchImpl;
  }

  formatCidV1(blake3Hex: string): string {
    return formatCidV1(blake3Hex);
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

  async fetchChunk(cid: string): Promise<Uint8Array> {
    throw new ChunkVerificationError(
      "NOT_IMPLEMENTED",
      "FAIL_CLOSED: fetchChunk com verificação BLAKE3 ainda não implementado",
      { cid }
    );
  }
}
