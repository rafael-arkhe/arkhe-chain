/**
 * Contratos e implementação do plano P4 (Armazenamento Distribuído) em TypeScript:
 * cifragem AEAD client-side obrigatória (`XChaCha20-Poly1305` + `BLAKE3-256`),
 * pinning real em IPFS Kubo e verificação de prova de deal Filecoin em modo fail-closed.
 */

import {
  blake3Hash,
  blake3Hex,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrictLower,
} from "./blake3";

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

/** Limite padrão de payload cifrado por operação (16 MiB). */
export const DEFAULT_MAX_STORAGE_BYTES = 16 * 1024 * 1024;

const MERKLE_NODE_DOMAIN = new TextEncoder().encode("arkhe-p4-merkle-node-v1");
const FILECOIN_COMMP_PREFIX = "baga6ea4seaq";
const VALID_CID_TOKEN_RE = /^[A-Za-z0-9_-]{1,256}$/;
const VALID_PIECE_CID_RE = /^baga6ea4seaq[a-z0-9]{28,116}$/;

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

// ---------------------------------------------------------------------------
// Implementação pura XChaCha20-Poly1305 (RFC 8439 + draft-irtf-cfrg-xchacha)
// Zero dependências externas, paridade bit-a-bit com Rust `chacha20poly1305`.
// ---------------------------------------------------------------------------

const CHACHA_SIGMA = new Uint32Array([
  0x61707865,
  0x3320646e,
  0x79622d32,
  0x6b206574,
]);

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0
  );
}

function writeU32LE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 7);
}

function chacha20Rounds(state: Uint32Array): void {
  for (let i = 0; i < 10; i += 1) {
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
}

function hchacha20(key: Uint8Array, nonce16: Uint8Array): Uint8Array {
  const state = new Uint32Array(16);
  state[0] = CHACHA_SIGMA[0];
  state[1] = CHACHA_SIGMA[1];
  state[2] = CHACHA_SIGMA[2];
  state[3] = CHACHA_SIGMA[3];
  for (let i = 0; i < 8; i += 1) {
    state[4 + i] = readU32LE(key, i * 4);
  }
  for (let i = 0; i < 4; i += 1) {
    state[12 + i] = readU32LE(nonce16, i * 4);
  }
  chacha20Rounds(state);
  const subkey = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) {
    writeU32LE(subkey, i * 4, state[i]);
    writeU32LE(subkey, 16 + i * 4, state[12 + i]);
  }
  return subkey;
}

function chacha20Block(key: Uint8Array, counter: number, nonce12: Uint8Array): Uint8Array {
  const init = new Uint32Array(16);
  init[0] = CHACHA_SIGMA[0];
  init[1] = CHACHA_SIGMA[1];
  init[2] = CHACHA_SIGMA[2];
  init[3] = CHACHA_SIGMA[3];
  for (let i = 0; i < 8; i += 1) {
    init[4 + i] = readU32LE(key, i * 4);
  }
  init[12] = counter >>> 0;
  init[13] = readU32LE(nonce12, 0);
  init[14] = readU32LE(nonce12, 4);
  init[15] = readU32LE(nonce12, 8);

  const working = new Uint32Array(init);
  chacha20Rounds(working);

  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i += 1) {
    writeU32LE(out, i * 4, (working[i] + init[i]) >>> 0);
  }
  return out;
}

function chacha20Xor(
  key: Uint8Array,
  initialCounter: number,
  nonce12: Uint8Array,
  input: Uint8Array
): Uint8Array {
  const output = new Uint8Array(input.byteLength);
  let counter = initialCounter >>> 0;
  for (let offset = 0; offset < input.byteLength; offset += 64) {
    const block = chacha20Block(key, counter, nonce12);
    counter = (counter + 1) >>> 0;
    const len = Math.min(64, input.byteLength - offset);
    for (let i = 0; i < len; i += 1) {
      output[offset + i] = input[offset + i] ^ block[i];
    }
  }
  return output;
}

const POLY1305_P = (1n << 130n) - 5n;
const POLY1305_R_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.byteLength - 1; i >= 0; i -= 1) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function poly1305Mac(otk: Uint8Array, msg: Uint8Array): Uint8Array {
  const r = bytesToBigIntLE(otk.subarray(0, 16)) & POLY1305_R_CLAMP;
  const s = bytesToBigIntLE(otk.subarray(16, 32));
  let acc = 0n;

  for (let offset = 0; offset < msg.byteLength; offset += 16) {
    const end = Math.min(offset + 16, msg.byteLength);
    const chunk = msg.subarray(offset, end);
    const n = bytesToBigIntLE(chunk) | (1n << BigInt(chunk.byteLength * 8));
    acc = ((acc + n) * r) % POLY1305_P;
  }

  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  let tmp = acc;
  for (let i = 0; i < 16; i += 1) {
    tag[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return tag;
}

function buildPoly1305MacInput(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const aadPad = (16 - (aad.byteLength % 16)) % 16;
  const ctPad = (16 - (ciphertext.byteLength % 16)) % 16;
  const total = aad.byteLength + aadPad + ciphertext.byteLength + ctPad + 16;
  const out = new Uint8Array(total);
  let offset = 0;
  out.set(aad, offset);
  offset += aad.byteLength + aadPad;
  out.set(ciphertext, offset);
  offset += ciphertext.byteLength + ctPad;
  const dv = new DataView(out.buffer, out.byteOffset + offset, 16);
  dv.setBigUint64(0, BigInt(aad.byteLength), true);
  dv.setBigUint64(8, BigInt(ciphertext.byteLength), true);
  return out;
}

/** Cifra com XChaCha20-Poly1305 retornando `ciphertext || tag(16)`. */
export function xchacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (key.byteLength !== XCHACHA20_KEY_BYTES || nonce.byteLength !== XCHACHA20_NONCE_BYTES) {
    throw new P4StorageError(
      "AeadFailure",
      "FAIL_CLOSED: chave (32 bytes) ou nonce (24 bytes) inválido para XChaCha20-Poly1305"
    );
  }
  const subkey = hchacha20(key, nonce.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce.subarray(16, 24), 4);

  const otk = chacha20Block(subkey, 0, nonce12).subarray(0, 32);
  const ct = chacha20Xor(subkey, 1, nonce12, plaintext);
  const macInput = buildPoly1305MacInput(aad, ct);
  const tag = poly1305Mac(otk, macInput);

  const combined = new Uint8Array(ct.byteLength + POLY1305_TAG_BYTES);
  combined.set(ct, 0);
  combined.set(tag, ct.byteLength);
  return combined;
}

/** Autentica e decifra `ciphertext || tag(16)` com XChaCha20-Poly1305 em tempo constante. */
export function xchacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array
): Uint8Array {
  if (
    key.byteLength !== XCHACHA20_KEY_BYTES ||
    nonce.byteLength !== XCHACHA20_NONCE_BYTES ||
    ciphertextWithTag.byteLength < POLY1305_TAG_BYTES
  ) {
    throw new P4StorageError(
      "AeadFailure",
      "FAIL_CLOSED: parâmetros ou ciphertext inválidos para XChaCha20-Poly1305"
    );
  }
  const ctLen = ciphertextWithTag.byteLength - POLY1305_TAG_BYTES;
  const ct = ciphertextWithTag.subarray(0, ctLen);
  const providedTag = ciphertextWithTag.subarray(ctLen);

  const subkey = hchacha20(key, nonce.subarray(0, 16));
  const nonce12 = new Uint8Array(12);
  nonce12.set(nonce.subarray(16, 24), 4);

  const otk = chacha20Block(subkey, 0, nonce12).subarray(0, 32);
  const macInput = buildPoly1305MacInput(aad, ct);
  const expectedTag = poly1305Mac(otk, macInput);

  if (!constantTimeEqual(expectedTag, providedTag)) {
    throw new P4StorageError(
      "AeadFailure",
      "FAIL_CLOSED: falha de autenticação AEAD XChaCha20-Poly1305"
    );
  }

  return chacha20Xor(subkey, 1, nonce12, ct);
}

// ---------------------------------------------------------------------------
// Envelope AEAD, validação fail-closed (I-07 / I-08) e prova Merkle
// ---------------------------------------------------------------------------

function canonicalAeadAad(plaintextBlake3: string): Uint8Array {
  return new TextEncoder().encode(
    `arkhe-p4-v${ENVELOPE_VERSION}|${AEAD_ALG_XCHACHA20_POLY1305}|${plaintextBlake3}`
  );
}

function decodeHexFixed(hex: string, expectedBytes: number): Uint8Array | null {
  if (typeof hex !== "string" || hex.length !== expectedBytes * 2) {
    return null;
  }
  const bytes = hexToBytesStrictLower(hex);
  if (!bytes || bytes.byteLength !== expectedBytes) {
    return null;
  }
  return bytes;
}

/** Bloqueia explicitamente qualquer tentativa de upload de payload em texto claro (`I-07`). */
export function rejectRawPlaintextUpload(_rawPlaintext: Uint8Array): never {
  throw new P4StorageError(
    "PlaintextUploadForbidden",
    "FAIL_CLOSED: upload direto em texto claro proibido; cifre o payload com XChaCha20-Poly1305 antes do envio"
  );
}

/** Cifra `plaintext` no cliente com nonce aleatório de 24 bytes. */
export function sealEncryptedPayload(
  key: Uint8Array,
  plaintext: Uint8Array
): { envelope: EncryptedStorageEnvelope; ciphertext: Uint8Array } {
  const nonce = new Uint8Array(XCHACHA20_NONCE_BYTES);
  globalThis.crypto.getRandomValues(nonce);
  return sealEncryptedPayloadWithNonce(key, nonce, plaintext);
}

/** Cifra `plaintext` no cliente com nonce explícito de 24 bytes (determinístico para vetores). */
export function sealEncryptedPayloadWithNonce(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array
): { envelope: EncryptedStorageEnvelope; ciphertext: Uint8Array } {
  const plaintextBlake3 = blake3Hex(plaintext);
  const aad = canonicalAeadAad(plaintextBlake3);
  const ciphertext = xchacha20Poly1305Encrypt(key, nonce, plaintext, aad);
  const ciphertextBlake3 = blake3Hex(ciphertext);

  return {
    envelope: {
      version: ENVELOPE_VERSION,
      aead_alg: AEAD_ALG_XCHACHA20_POLY1305,
      nonce: bytesToHex(nonce),
      ciphertext_blake3: ciphertextBlake3,
      plaintext_blake3: plaintextBlake3,
      cid: "",
      pin_status: "unpinned",
      filecoin_deal_proof: null,
    },
    ciphertext,
  };
}

/** Valida fail-closed o envelope e o ciphertext antes de upload/pinning ou decifragem (`I-07`, `I-08`). */
export function validateEncryptedUploadEnvelope(
  envelope: EncryptedStorageEnvelope,
  ciphertext: Uint8Array
): void {
  if (!envelope || envelope.version !== ENVELOPE_VERSION) {
    throw new P4StorageError(
      "InvalidEnvelope",
      `FAIL_CLOSED: versão de envelope inválida (esperada ${ENVELOPE_VERSION})`
    );
  }
  if (envelope.aead_alg !== AEAD_ALG_XCHACHA20_POLY1305) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      `FAIL_CLOSED: algoritmo AEAD inválido ou ausente ('${String(envelope.aead_alg)}')`
    );
  }
  if (!decodeHexFixed(envelope.nonce, XCHACHA20_NONCE_BYTES)) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      "FAIL_CLOSED: nonce XChaCha20-Poly1305 ausente ou malformado"
    );
  }
  const plaintextDigest = decodeHexFixed(envelope.plaintext_blake3, 32);
  if (!plaintextDigest) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      "FAIL_CLOSED: plaintext_blake3 ausente ou malformado"
    );
  }
  const expectedCtDigest = decodeHexFixed(envelope.ciphertext_blake3, 32);
  if (!expectedCtDigest) {
    throw new P4StorageError(
      "InvalidEnvelope",
      "FAIL_CLOSED: ciphertext_blake3 ausente ou malformado"
    );
  }
  if (constantTimeEqual(expectedCtDigest, plaintextDigest)) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      "FAIL_CLOSED: ciphertext_blake3 coincide com plaintext_blake3 (payload não cifrado)"
    );
  }
  if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength < POLY1305_TAG_BYTES) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      "FAIL_CLOSED: ciphertext menor que a tag Poly1305 obrigatória de 16 bytes"
    );
  }

  const actualCtHash = blake3Hash(ciphertext);
  if (constantTimeEqual(actualCtHash, plaintextDigest)) {
    throw new P4StorageError(
      "PlaintextUploadForbidden",
      "FAIL_CLOSED: bytes fornecidos correspondem ao plaintext sem cifragem AEAD"
    );
  }
  if (!constantTimeEqual(actualCtHash, expectedCtDigest)) {
    throw new P4StorageError(
      "DigestMismatch",
      "FAIL_CLOSED: divergência BLAKE3-256 no ciphertext",
      {
        expected: envelope.ciphertext_blake3,
        actual: bytesToHex(actualCtHash),
      }
    );
  }
}

/** Verifica digests BLAKE3, autentica e decifra o ciphertext via XChaCha20-Poly1305 (`I-07`, `I-08`). */
export function openEncryptedPayload(
  key: Uint8Array,
  envelope: EncryptedStorageEnvelope,
  ciphertext: Uint8Array
): Uint8Array {
  validateEncryptedUploadEnvelope(envelope, ciphertext);

  const nonce = decodeHexFixed(envelope.nonce, XCHACHA20_NONCE_BYTES);
  const expectedPtDigest = decodeHexFixed(envelope.plaintext_blake3, 32);
  if (!nonce || !expectedPtDigest) {
    throw new P4StorageError("InvalidEnvelope", "FAIL_CLOSED: envelope malformado");
  }

  const aad = canonicalAeadAad(envelope.plaintext_blake3);
  const plaintext = xchacha20Poly1305Decrypt(key, nonce, ciphertext, aad);
  const actualPtHash = blake3Hash(plaintext);

  if (!constantTimeEqual(actualPtHash, expectedPtDigest)) {
    throw new P4StorageError(
      "DigestMismatch",
      "FAIL_CLOSED: divergência BLAKE3-256 no plaintext decifrado",
      {
        expected: envelope.plaintext_blake3,
        actual: bytesToHex(actualPtHash),
      }
    );
  }

  return plaintext;
}

/** Combina dois nós Merkle de 32 bytes com separação de domínio `arkhe-p4-merkle-node-v1`. */
export function hashMerklePair(left: Uint8Array, right: Uint8Array): Uint8Array {
  const buf = new Uint8Array(MERKLE_NODE_DOMAIN.byteLength + 64);
  buf.set(MERKLE_NODE_DOMAIN, 0);
  buf.set(left, MERKLE_NODE_DOMAIN.byteLength);
  buf.set(right, MERKLE_NODE_DOMAIN.byteLength + 32);
  return blake3Hash(buf);
}

/** Verifica uma prova de inclusão Merkle binária contra `expectedLeafBlake3`. */
export function verifyMerkleInclusionProof(
  proof: MerkleInclusionProof,
  expectedLeafBlake3: string
): void {
  const expectedLeaf = decodeHexFixed(expectedLeafBlake3, 32);
  const leaf = decodeHexFixed(proof.leaf_blake3, 32);
  const expectedRoot = decodeHexFixed(proof.inclusion_root, 32);

  if (!expectedLeaf || !leaf || !expectedRoot) {
    throw new P4StorageError(
      "UnverifiedDealProof",
      "FAIL_CLOSED: digest Merkle malformado na prova de inclusão",
      { verdict: "REJECT" }
    );
  }
  if (!constantTimeEqual(leaf, expectedLeaf)) {
    throw new P4StorageError(
      "UnverifiedDealProof",
      "FAIL_CLOSED: leaf_blake3 não corresponde ao ciphertext_blake3 do envelope",
      { verdict: "REJECT" }
    );
  }

  let current = leaf;
  for (const step of proof.path) {
    const sibling = decodeHexFixed(step.sibling_hex, 32);
    if (!sibling) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: sibling_hex malformado na prova Merkle",
        { verdict: "REJECT" }
      );
    }
    current =
      step.side === "left"
        ? hashMerklePair(sibling, current)
        : hashMerklePair(current, sibling);
  }

  if (!constantTimeEqual(current, expectedRoot)) {
    throw new P4StorageError(
      "UnverifiedDealProof",
      "FAIL_CLOSED: raiz Merkle recalculada diverge da inclusion_root declarada",
      {
        verdict: "REJECT",
        expected: proof.inclusion_root,
        actual: bytesToHex(current),
      }
    );
  }
}

// ---------------------------------------------------------------------------
// Adaptador HTTP real para IPFS Kubo (/api/v0/add, /api/v0/pin/add, /api/v0/cat)
// ---------------------------------------------------------------------------

export interface KuboIpfsClientOptions {
  readonly maxStorageBytes?: number;
  readonly fetchImpl?: typeof fetch;
}

function normalizeHttpEndpoint(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (err) {
    throw new P4StorageError(
      "InvalidEndpoint",
      `FAIL_CLOSED: URL inválida: ${rawUrl}`,
      { cause: err }
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new P4StorageError(
      "InvalidEndpoint",
      `FAIL_CLOSED: esquema não suportado: ${parsed.protocol}`
    );
  }
  return rawUrl.replace(/\/+$/, "");
}

function buildMultipartBody(boundary: string, ciphertext: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const head = enc.encode(
    `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="file"; filename="encrypted.bin"\r\n` +
      `Content-Type: application/octet-stream\r\n\r\n`
  );
  const tail = enc.encode(`\r\n--${boundary}--\r\n`);
  const body = new Uint8Array(head.byteLength + ciphertext.byteLength + tail.byteLength);
  body.set(head, 0);
  body.set(ciphertext, head.byteLength);
  body.set(tail, head.byteLength + ciphertext.byteLength);
  return body;
}

/** Cliente HTTP real para IPFS Kubo (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`). */
export class KuboIpfsPinningClient implements IpfsPinningClient {
  private readonly baseUrl: string;
  private readonly maxStorageBytes: number;
  private readonly fetchImpl?: typeof fetch;

  constructor(baseUrl: string, options: KuboIpfsClientOptions = {}) {
    this.baseUrl = normalizeHttpEndpoint(baseUrl);
    const maxBytes = options.maxStorageBytes ?? DEFAULT_MAX_STORAGE_BYTES;
    if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
      throw new P4StorageError(
        "InvalidEndpoint",
        "FAIL_CLOSED: maxStorageBytes deve ser inteiro positivo seguro"
      );
    }
    this.maxStorageBytes = maxBytes;
    this.fetchImpl = options.fetchImpl;
  }

  private getFetch(): typeof fetch {
    const fn = this.fetchImpl ?? globalThis.fetch;
    if (typeof fn !== "function") {
      throw new P4StorageError(
        "TransportError",
        "FAIL_CLOSED: implementação de fetch indisponível"
      );
    }
    return fn;
  }

  async addAndPinEncrypted(
    envelope: EncryptedStorageEnvelope,
    ciphertext: Uint8Array
  ): Promise<PinReceipt> {
    // 1. Fail-closed antes de qualquer chamada de rede (`I-07`).
    validateEncryptedUploadEnvelope(envelope, ciphertext);
    if (ciphertext.byteLength > this.maxStorageBytes) {
      throw new P4StorageError(
        "PayloadTooLarge",
        `FAIL_CLOSED: ciphertext excede limite de ${this.maxStorageBytes} bytes`
      );
    }

    const fetchFn = this.getFetch();
    const boundary = `ArkheP4Boundary${envelope.ciphertext_blake3.slice(0, 16)}`;
    const body = buildMultipartBody(boundary, ciphertext);

    // 2. POST /api/v0/add?pin=true&cid-version=1
    let addResp: Response;
    try {
      addResp = await fetchFn(`${this.baseUrl}/api/v0/add?pin=true&cid-version=1`, {
        method: "POST",
        headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
        body,
      });
    } catch (err) {
      throw new P4StorageError("TransportError", "FAIL_CLOSED: erro de transporte em /api/v0/add", {
        cause: err,
      });
    }

    if (!addResp.ok) {
      throw new P4StorageError(
        "HttpError",
        `FAIL_CLOSED: status HTTP ${addResp.status} em /api/v0/add`,
        { httpStatus: addResp.status }
      );
    }

    const addJson = (await addResp.json()) as { Hash?: unknown; Size?: unknown };
    const cid = typeof addJson.Hash === "string" ? addJson.Hash : "";
    if (!VALID_CID_TOKEN_RE.test(cid) || cid.includes("..")) {
      throw new P4StorageError(
        "PinFailed",
        `FAIL_CLOSED: CID inválido retornado por /api/v0/add: '${cid}'`
      );
    }
    if (envelope.cid && envelope.cid !== cid) {
      throw new P4StorageError(
        "CidMismatch",
        `FAIL_CLOSED: CID divergente (esperado ${envelope.cid}, obtido ${cid})`,
        { expected: envelope.cid, actual: cid }
      );
    }

    // 3. POST /api/v0/pin/add?arg=<cid>
    let pinResp: Response;
    try {
      pinResp = await fetchFn(
        `${this.baseUrl}/api/v0/pin/add?arg=${encodeURIComponent(cid)}`,
        { method: "POST" }
      );
    } catch (err) {
      throw new P4StorageError(
        "TransportError",
        "FAIL_CLOSED: erro de transporte em /api/v0/pin/add",
        { cause: err }
      );
    }

    if (!pinResp.ok) {
      throw new P4StorageError(
        "HttpError",
        `FAIL_CLOSED: status HTTP ${pinResp.status} em /api/v0/pin/add`,
        { httpStatus: pinResp.status }
      );
    }

    const pinJson = (await pinResp.json()) as { Pins?: unknown };
    const pins = Array.isArray(pinJson.Pins) ? pinJson.Pins : [];
    if (!pins.includes(cid)) {
      throw new P4StorageError(
        "PinFailed",
        `FAIL_CLOSED: CID ${cid} não confirmado em /api/v0/pin/add`
      );
    }

    const parsedSize =
      typeof addJson.Size === "string" && /^\d+$/.test(addJson.Size)
        ? Number(addJson.Size)
        : ciphertext.byteLength;

    return {
      cid,
      pin_status: "pinned",
      size_bytes: parsedSize,
    };
  }

  async fetchVerifiedCiphertext(envelope: EncryptedStorageEnvelope): Promise<Uint8Array> {
    if (
      !envelope ||
      envelope.version !== ENVELOPE_VERSION ||
      envelope.aead_alg !== AEAD_ALG_XCHACHA20_POLY1305 ||
      !VALID_CID_TOKEN_RE.test(envelope.cid) ||
      envelope.cid.includes("..")
    ) {
      throw new P4StorageError(
        "InvalidEnvelope",
        "FAIL_CLOSED: envelope sem CID válido ou metadados AEAD obrigatórios"
      );
    }
    const expectedCtDigest = decodeHexFixed(envelope.ciphertext_blake3, 32);
    if (!expectedCtDigest) {
      throw new P4StorageError(
        "InvalidEnvelope",
        "FAIL_CLOSED: ciphertext_blake3 inválido no envelope"
      );
    }

    const fetchFn = this.getFetch();
    let resp: Response;
    try {
      resp = await fetchFn(
        `${this.baseUrl}/api/v0/cat?arg=${encodeURIComponent(envelope.cid)}`,
        { method: "POST" }
      );
    } catch (err) {
      throw new P4StorageError("TransportError", "FAIL_CLOSED: erro de transporte em /api/v0/cat", {
        cause: err,
      });
    }

    if (!resp.ok) {
      throw new P4StorageError(
        "HttpError",
        `FAIL_CLOSED: status HTTP ${resp.status} em /api/v0/cat`,
        { httpStatus: resp.status }
      );
    }

    const bytes = new Uint8Array(await resp.arrayBuffer());
    if (bytes.byteLength > this.maxStorageBytes) {
      throw new P4StorageError(
        "PayloadTooLarge",
        `FAIL_CLOSED: ciphertext baixado excede limite de ${this.maxStorageBytes} bytes`
      );
    }

    const actualCtHash = blake3Hash(bytes);
    if (!constantTimeEqual(actualCtHash, expectedCtDigest)) {
      throw new P4StorageError(
        "DigestMismatch",
        "FAIL_CLOSED: divergência BLAKE3-256 no download de /api/v0/cat",
        {
          expected: envelope.ciphertext_blake3,
          actual: bytesToHex(actualCtHash),
        }
      );
    }

    return bytes;
  }
}

// ---------------------------------------------------------------------------
// Verificador real de prova de deal Filecoin (Lotus / Boost JSON-RPC)
// ---------------------------------------------------------------------------

export interface LotusFilecoinVerifierOptions {
  readonly bearerToken?: string;
  readonly fetchImpl?: typeof fetch;
}

interface LotusDealRpcResponse {
  readonly result?: {
    readonly Proposal?: {
      readonly PieceCID?: { readonly "/"?: string };
      readonly PieceSize?: number;
      readonly VerifiedDeal?: boolean;
      readonly Client?: string;
      readonly Provider?: string;
      readonly EndEpoch?: number;
    };
    readonly State?: {
      readonly SectorStartEpoch?: number;
      readonly SlashEpoch?: number;
    };
  } | null;
  readonly error?: {
    readonly code?: number;
    readonly message?: string;
  };
}

/** Verificador real de provas de deal Filecoin via Lotus/Boost JSON-RPC (`P2P-AC18`). */
export class LotusFilecoinProofVerifier implements FilecoinProofVerifier {
  private readonly rpcUrl: string;
  private readonly bearerToken?: string;
  private readonly fetchImpl?: typeof fetch;

  constructor(rpcUrl: string, options: LotusFilecoinVerifierOptions = {}) {
    this.rpcUrl = normalizeHttpEndpoint(rpcUrl);
    this.bearerToken = options.bearerToken;
    this.fetchImpl = options.fetchImpl;
  }

  async verifyDealProof(
    envelope: EncryptedStorageEnvelope,
    query: FilecoinDealQuery
  ): Promise<FilecoinDealProof> {
    if (!VALID_PIECE_CID_RE.test(query.expected_piece_cid)) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: expected_piece_cid inválido (esperado '${FILECOIN_COMMP_PREFIX}...')`,
        { verdict: "REJECT" }
      );
    }

    if (!query.inclusion_proof) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: prova de inclusão Merkle ausente na consulta de deal Filecoin",
        { verdict: "HOLD" }
      );
    }
    verifyMerkleInclusionProof(query.inclusion_proof, envelope.ciphertext_blake3);

    const fetchFn = this.fetchImpl ?? globalThis.fetch;
    if (typeof fetchFn !== "function") {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: implementação de fetch indisponível para Lotus JSON-RPC",
        { verdict: "HOLD" }
      );
    }

    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (this.bearerToken) {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }

    let resp: Response;
    try {
      resp = await fetchFn(this.rpcUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "Filecoin.StateMarketStorageDeal",
          params: [query.deal_id, null],
        }),
      });
    } catch (err) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: falha de transporte ao consultar Lotus/Boost JSON-RPC",
        { verdict: "HOLD", cause: err }
      );
    }

    if (!resp.ok) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: Lotus/Boost JSON-RPC retornou status HTTP ${resp.status}`,
        { verdict: "HOLD", httpStatus: resp.status }
      );
    }

    let rpc: LotusDealRpcResponse;
    try {
      rpc = (await resp.json()) as LotusDealRpcResponse;
    } catch (err) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: resposta JSON-RPC Filecoin malformada",
        { verdict: "REJECT", cause: err }
      );
    }

    if (rpc.error) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: erro JSON-RPC Filecoin (${rpc.error.code ?? "?"}): ${rpc.error.message ?? ""}`,
        { verdict: "HOLD" }
      );
    }

    const proposal = rpc.result?.Proposal;
    const state = rpc.result?.State;
    if (!proposal || !state) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: deal ${query.deal_id} não encontrado no estado do mercado`,
        { verdict: "HOLD" }
      );
    }

    const onchainPieceCid = proposal.PieceCID?.["/"] ?? "";
    if (!VALID_PIECE_CID_RE.test(onchainPieceCid) || onchainPieceCid !== query.expected_piece_cid) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: PieceCID divergente (esperado ${query.expected_piece_cid}, on-chain ${onchainPieceCid})`,
        { verdict: "REJECT", expected: query.expected_piece_cid, actual: onchainPieceCid }
      );
    }

    const pieceSize = proposal.PieceSize ?? 0;
    const isPowerOfTwo =
      Number.isSafeInteger(pieceSize) && pieceSize >= 128 && (pieceSize & (pieceSize - 1)) === 0;
    if (!isPowerOfTwo) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: PieceSize inválido: ${pieceSize}`,
        { verdict: "REJECT" }
      );
    }
    if (query.expected_piece_size !== undefined && pieceSize !== query.expected_piece_size) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: PieceSize divergente (esperado ${query.expected_piece_size}, on-chain ${pieceSize})`,
        { verdict: "REJECT" }
      );
    }

    const provider = typeof proposal.Provider === "string" ? proposal.Provider : "";
    if (provider.trim().length === 0) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        "FAIL_CLOSED: Provider ausente na proposta do deal Filecoin",
        { verdict: "REJECT" }
      );
    }
    if (query.expected_provider !== undefined && provider !== query.expected_provider) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: Provider divergente (esperado ${query.expected_provider}, on-chain ${provider})`,
        { verdict: "REJECT" }
      );
    }

    const slashEpoch = state.SlashEpoch ?? 0;
    if (slashEpoch >= 0) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: deal ${query.deal_id} punido (SlashEpoch=${slashEpoch})`,
        { verdict: "REJECT" }
      );
    }

    const sectorStartEpoch = state.SectorStartEpoch ?? -1;
    if (sectorStartEpoch <= 0) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: deal ${query.deal_id} ainda não selado em setor ativo (SectorStartEpoch=${sectorStartEpoch})`,
        { verdict: "HOLD" }
      );
    }

    const endEpoch = proposal.EndEpoch ?? 0;
    if (query.current_epoch !== undefined && query.current_epoch > endEpoch) {
      throw new P4StorageError(
        "UnverifiedDealProof",
        `FAIL_CLOSED: deal ${query.deal_id} expirado`,
        { verdict: "REJECT" }
      );
    }

    return {
      deal_id: query.deal_id,
      piece_cid: onchainPieceCid,
      piece_size: pieceSize,
      provider,
      client: typeof proposal.Client === "string" ? proposal.Client : "",
      verified_deal: Boolean(proposal.VerifiedDeal),
      sector_start_epoch: sectorStartEpoch,
      end_epoch: endEpoch,
      slash_epoch: slashEpoch,
      inclusion_root: query.inclusion_proof.inclusion_root,
      verdict: "VERIFIED",
    };
  }
}

/** Orquestrador ponta a ponta P4 (AEAD client-side + IPFS Kubo + Filecoin Verifier). */
export class P4EncryptedStorageClient {
  private readonly ipfs: IpfsPinningClient;
  private readonly filecoin: FilecoinProofVerifier;

  constructor(ipfs: IpfsPinningClient, filecoin: FilecoinProofVerifier) {
    this.ipfs = ipfs;
    this.filecoin = filecoin;
  }

  async encryptAndStore(
    key: Uint8Array,
    plaintext: Uint8Array
  ): Promise<EncryptedStorageEnvelope> {
    const { envelope, ciphertext } = sealEncryptedPayload(key, plaintext);
    const receipt = await this.ipfs.addAndPinEncrypted(envelope, ciphertext);
    return {
      ...envelope,
      cid: receipt.cid,
      pin_status: receipt.pin_status,
    };
  }

  async fetchAndDecrypt(
    key: Uint8Array,
    envelope: EncryptedStorageEnvelope
  ): Promise<Uint8Array> {
    const ciphertext = await this.ipfs.fetchVerifiedCiphertext(envelope);
    return openEncryptedPayload(key, envelope, ciphertext);
  }

  async verifyAndAttachDealProof(
    envelope: EncryptedStorageEnvelope,
    query: FilecoinDealQuery
  ): Promise<EncryptedStorageEnvelope> {
    const proof = await this.filecoin.verifyDealProof(envelope, query);
    return {
      ...envelope,
      filecoin_deal_proof: proof,
    };
  }
}
