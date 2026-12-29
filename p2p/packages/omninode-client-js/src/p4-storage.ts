/**
 * Contratos e interfaces do plano P4 (Armazenamento Distribuído) em TypeScript:
 * cifragem AEAD client-side obrigatória (`XChaCha20-Poly1305` + `BLAKE3-256`),
 * pinning real em IPFS Kubo e verificação de prova de deal Filecoin em modo fail-closed.
 */

/** Versão canônica do envelope criptografado P4. */
export const ENVELOPE_VERSION = 1 as const;

/** Algoritmo AEAD obrigatório para envelopes P4. */
export const AEAD_ALG_XCHACHA20_POLY1305 = "xchacha20-poly1305" as const;

/** Tamanho da chave XChaCha20-Poly1305 em bytes. */
export const XCHACHA20_KEY_BYTES = 32 as const;

/** Tamanho do nonce XChaCha20-Poly1305 em bytes. */
export const XCHACHA20_NONCE_BYTES = 24 as const;

/** Tamanho da tag Poly1305 em bytes. */
export const POLY1305_TAG_BYTES = 16 as const;

/** Estado de pinning no nó IPFS Kubo. */
export type PinStatus = "pinned" | "unpinned" | "rejected";

/** Recibo de escrita e pinning no IPFS Kubo. */
export interface PinReceipt {
  readonly cid: string;
  readonly pin_status: PinStatus;
  readonly size_bytes: number;
}

/** Lado do nó irmão na prova Merkle binária. */
export type MerkleSide = "left" | "right";

/** Passo de uma prova de inclusão Merkle. */
export interface MerkleStep {
  readonly sibling_hex: string;
  readonly side: MerkleSide;
}

/** Prova de inclusão Merkle vinculando `leaf_blake3` (ciphertext) à `inclusion_root`. */
export interface MerkleInclusionProof {
  readonly leaf_blake3: string;
  readonly inclusion_root: string;
  readonly path: readonly MerkleStep[];
}

/** Veredito explícito da verificação de deal Filecoin (`P2P-AC18`). */
export type DealVerdict = "VERIFIED" | "HOLD" | "REJECT";

/** Consulta para verificação de deal Filecoin via Lotus/Boost JSON-RPC. */
export interface FilecoinDealQuery {
  readonly deal_id: number;
  readonly expected_piece_cid: string;
  readonly expected_piece_size?: number;
  readonly expected_provider?: string;
  readonly current_epoch?: number;
  readonly inclusion_proof?: MerkleInclusionProof | null;
}

/** Prova verificada de deal Filecoin. */
export interface FilecoinDealProof {
  readonly deal_id: number;
  readonly piece_cid: string;
  readonly piece_size: number;
  readonly provider: string;
  readonly client: string;
  readonly verified_deal: boolean;
  readonly sector_start_epoch: number;
  readonly end_epoch: number;
  readonly slash_epoch: number;
  readonly inclusion_root: string;
  readonly verdict: DealVerdict;
}

/**
 * Envelope canônico de armazenamento distribuído cifrado no cliente (P4).
 */
export interface EncryptedStorageEnvelope {
  readonly version: typeof ENVELOPE_VERSION;
  readonly aead_alg: typeof AEAD_ALG_XCHACHA20_POLY1305;
  readonly nonce: string;
  readonly ciphertext_blake3: string;
  readonly plaintext_blake3: string;
  readonly cid: string;
  readonly pin_status: PinStatus;
  readonly filecoin_deal_proof: FilecoinDealProof | null;
}

/** Códigos de erro fail-closed do armazenamento distribuído P4. */
export type P4StorageErrorCode =
  | "PlaintextUploadForbidden"
  | "DigestMismatch"
  | "UnverifiedDealProof"
  | "InvalidEnvelope"
  | "AeadFailure"
  | "CidMismatch"
  | "PinFailed"
  | "InvalidEndpoint"
  | "PayloadTooLarge"
  | "HttpError"
  | "TransportError";

export interface P4StorageErrorDetails {
  readonly verdict?: DealVerdict;
  readonly expected?: string;
  readonly actual?: string;
  readonly httpStatus?: number;
  readonly cause?: unknown;
}

/**
 * Erro tipado fail-closed para violações de `I-07`, `I-08`, `P2P-AC16`, `P2P-AC17` e `P2P-AC18`.
 */
export class P4StorageError extends Error {
  public readonly code: P4StorageErrorCode;
  public readonly verdict?: DealVerdict;
  public readonly expected?: string;
  public readonly actual?: string;
  public readonly httpStatus?: number;

  constructor(
    code: P4StorageErrorCode,
    message: string,
    details: P4StorageErrorDetails = {}
  ) {
    super(message);
    this.name = "P4StorageError";
    this.code = code;
    this.verdict = details.verdict;
    this.expected = details.expected;
    this.actual = details.actual;
    this.httpStatus = details.httpStatus;
    if (details.cause !== undefined) {
      (this as Error & { cause?: unknown }).cause = details.cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Contrato de cliente IPFS Kubo com upload/pinning e leitura verificada por digest. */
export interface IpfsPinningClient {
  addAndPinEncrypted(
    envelope: EncryptedStorageEnvelope,
    ciphertext: Uint8Array
  ): Promise<PinReceipt>;
  fetchVerifiedCiphertext(
    envelope: EncryptedStorageEnvelope
  ): Promise<Uint8Array>;
}

/** Contrato de verificador independente de provas de deal Filecoin (`P2P-AC18`). */
export interface FilecoinProofVerifier {
  verifyDealProof(
    envelope: EncryptedStorageEnvelope,
    query: FilecoinDealQuery
  ): Promise<FilecoinDealProof>;
}
