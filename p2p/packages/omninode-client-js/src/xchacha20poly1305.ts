/**
 * Implementação pura em TypeScript de XChaCha20-Poly1305
 * (draft-irtf-cfrg-xchacha-03 + RFC 8439), sem dependências externas em runtime.
 *
 * Paridade bit-a-bit com `chacha20poly1305::XChaCha20Poly1305` em Rust.
 */

import { constantTimeEqual } from "./blake3";

const CHACHA_CONSTANTS = new Uint32Array([
  0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
]);

const POLY1305_P = (1n << 130n) - 5n;
const POLY1305_R_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function readU32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

function writeU32LE(out: Uint8Array, offset: number, v: number): void {
  out[offset] = v & 0xff;
  out[offset + 1] = (v >>> 8) & 0xff;
  out[offset + 2] = (v >>> 16) & 0xff;
  out[offset + 3] = (v >>> 24) & 0xff;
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

/**
 * HChaCha20 (draft-irtf-cfrg-xchacha-03 §2.2): deriva subchave de 32 bytes
 * a partir de chave de 32 bytes e primeiros 16 bytes do nonce de 24 bytes.
 */
export function hchacha20(key: Uint8Array, nonce16: Uint8Array): Uint8Array {
  if (key.byteLength !== 32 || nonce16.byteLength !== 16) {
    throw new RangeError("hchacha20 requer chave de 32 bytes e nonce de 16 bytes");
  }
  const state = new Uint32Array(16);
  state.set(CHACHA_CONSTANTS, 0);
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
  const initial = new Uint32Array(16);
  initial.set(CHACHA_CONSTANTS, 0);
  for (let i = 0; i < 8; i += 1) {
    initial[4 + i] = readU32LE(key, i * 4);
  }
  initial[12] = counter >>> 0;
  initial[13] = readU32LE(nonce12, 0);
  initial[14] = readU32LE(nonce12, 4);
  initial[15] = readU32LE(nonce12, 8);

  const working = new Uint32Array(initial);
  chacha20Rounds(working);

  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i += 1) {
    writeU32LE(out, i * 4, (working[i] + initial[i]) >>> 0);
  }
  return out;
}

function chacha20Xor(
  key: Uint8Array,
  initialCounter: number,
  nonce12: Uint8Array,
  input: Uint8Array
): Uint8Array {
  const out = new Uint8Array(input.byteLength);
  let counter = initialCounter >>> 0;
  for (let offset = 0; offset < input.byteLength; offset += 64) {
    const keystream = chacha20Block(key, counter, nonce12);
    counter = (counter + 1) >>> 0;
    const blockLen = Math.min(64, input.byteLength - offset);
    for (let i = 0; i < blockLen; i += 1) {
      out[offset + i] = input[offset + i] ^ keystream[i];
    }
  }
  return out;
}

function bytesToBigIntLE(bytes: Uint8Array, start: number, length: number): bigint {
  let result = 0n;
  for (let i = length - 1; i >= 0; i -= 1) {
    result = (result << 8n) | BigInt(bytes[start + i]);
  }
  return result;
}

function bigIntToBytesLE16(value: bigint): Uint8Array {
  const out = new Uint8Array(16);
  let v = value;
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function writeU64LE(out: Uint8Array, offset: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 8; i += 1) {
    out[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function poly1305Tag(otk32: Uint8Array, message: Uint8Array): Uint8Array {
  const r = bytesToBigIntLE(otk32, 0, 16) & POLY1305_R_CLAMP;
  const s = bytesToBigIntLE(otk32, 16, 16);
  let acc = 0n;

  for (let offset = 0; offset < message.byteLength; offset += 16) {
    const chunkLen = Math.min(16, message.byteLength - offset);
    const n = bytesToBigIntLE(message, offset, chunkLen) | (1n << BigInt(chunkLen * 8));
    acc = ((acc + n) * r) % POLY1305_P;
  }

  acc = (acc + s) & ((1n << 128n) - 1n);
  return bigIntToBytesLE16(acc);
}

function buildPoly1305AeadInput(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const aadPad = (16 - (aad.byteLength % 16)) % 16;
  const ctPad = (16 - (ciphertext.byteLength % 16)) % 16;
  const totalLen = aad.byteLength + aadPad + ciphertext.byteLength + ctPad + 16;
  const macData = new Uint8Array(totalLen);

  let pos = 0;
  macData.set(aad, pos);
  pos += aad.byteLength + aadPad;
  macData.set(ciphertext, pos);
  pos += ciphertext.byteLength + ctPad;
  writeU64LE(macData, pos, aad.byteLength);
  writeU64LE(macData, pos + 8, ciphertext.byteLength);
  return macData;
}

function deriveSubkeyAndIetfNonce(
  key: Uint8Array,
  nonce24: Uint8Array
): { subkey: Uint8Array; ietfNonce: Uint8Array } {
  if (key.byteLength !== 32) {
    throw new RangeError("XChaCha20-Poly1305 requer chave de 32 bytes");
  }
  if (nonce24.byteLength !== 24) {
    throw new RangeError("XChaCha20-Poly1305 requer nonce de 24 bytes");
  }
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce = new Uint8Array(12);
  ietfNonce.set(nonce24.subarray(16, 24), 4);
  return { subkey, ietfNonce };
}

/**
 * Cifra e autentica com XChaCha20-Poly1305, retornando `ciphertext || tag (16 bytes)`.
 */
export function xchacha20Poly1305Encrypt(
  key: Uint8Array,
  nonce24: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Uint8Array {
  const { subkey, ietfNonce } = deriveSubkeyAndIetfNonce(key, nonce24);
  const otk = chacha20Block(subkey, 0, ietfNonce).subarray(0, 32);
  const ciphertext = chacha20Xor(subkey, 1, ietfNonce, plaintext);
  const macInput = buildPoly1305AeadInput(aad, ciphertext);
  const tag = poly1305Tag(otk, macInput);

  const out = new Uint8Array(ciphertext.byteLength + 16);
  out.set(ciphertext, 0);
  out.set(tag, ciphertext.byteLength);
  return out;
}

/**
 * Autentica e decifra `ciphertext || tag` com XChaCha20-Poly1305.
 * Retorna `null` em caso de falha de autenticação (comparação em tempo constante).
 */
export function xchacha20Poly1305Decrypt(
  key: Uint8Array,
  nonce24: Uint8Array,
  ciphertextWithTag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Uint8Array | null {
  if (ciphertextWithTag.byteLength < 16) {
    return null;
  }
  const { subkey, ietfNonce } = deriveSubkeyAndIetfNonce(key, nonce24);
  const ciphertextLen = ciphertextWithTag.byteLength - 16;
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextLen);
  const providedTag = ciphertextWithTag.subarray(ciphertextLen);

  const otk = chacha20Block(subkey, 0, ietfNonce).subarray(0, 32);
  const macInput = buildPoly1305AeadInput(aad, ciphertext);
  const expectedTag = poly1305Tag(otk, macInput);

  if (!constantTimeEqual(expectedTag, providedTag)) {
    return null;
  }

  return chacha20Xor(subkey, 1, ietfNonce, ciphertext);
}
