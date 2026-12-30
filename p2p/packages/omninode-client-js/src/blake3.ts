/**
 * Implementação pura em TypeScript de BLAKE3-256 (modo padrão, saída de 32 bytes),
 * compatível bit-a-bit com `blake3::hash` / `arkhe_core::hash_blake3` em Rust.
 *
 * Usa apenas `Uint8Array`, `Uint32Array` e `DataView` (sem dependência de `Buffer`),
 * funcionando de forma idêntica em Node.js e navegadores.
 */

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8] as const;

const CHUNK_LEN = 1024;
const BLOCK_LEN = 64;

const CHUNK_START = 1 << 0;
const CHUNK_END = 1 << 1;
const PARENT = 1 << 2;
const ROOT = 1 << 3;

interface OutputNode {
  cv: Uint32Array;
  blockWords: Uint32Array;
  counter: number;
  blockLen: number;
  flags: number;
}

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number
): Uint32Array {
  const state = new Uint32Array([
    cv[0],
    cv[1],
    cv[2],
    cv[3],
    cv[4],
    cv[5],
    cv[6],
    cv[7],
    IV[0],
    IV[1],
    IV[2],
    IV[3],
    counter >>> 0,
    Math.floor(counter / 0x100000000) >>> 0,
    blockLen >>> 0,
    flags >>> 0,
  ]);

  let m = blockWords;
  for (let round = 0; round < 7; round += 1) {
    // Colunas
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonais
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);

    if (round < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) {
        next[i] = m[MSG_PERMUTATION[i]];
      }
      m = next;
    }
  }

  for (let i = 0; i < 8; i += 1) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }

  return state;
}

function bytesToWords(bytes: Uint8Array, offset: number, length: number): Uint32Array {
  const words = new Uint32Array(16);
  const view = new DataView(bytes.buffer, bytes.byteOffset + offset, length);
  let i = 0;
  for (; i + 4 <= length; i += 4) {
    words[i >> 2] = view.getUint32(i, true);
  }
  if (i < length) {
    let rem = 0;
    for (let j = 0; i + j < length; j += 1) {
      rem |= bytes[offset + i + j] << (8 * j);
    }
    words[i >> 2] = rem >>> 0;
  }
  return words;
}

function wordsToBytes32(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    view.setUint32(i * 4, words[i], true);
  }
  return out;
}

function parentOutput(leftCv: Uint32Array, rightCv: Uint32Array): OutputNode {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return {
    cv: IV,
    blockWords,
    counter: 0,
    blockLen: BLOCK_LEN,
    flags: PARENT,
  };
}

function outputChainingValue(node: OutputNode): Uint32Array {
  return compress(node.cv, node.blockWords, node.counter, node.blockLen, node.flags).subarray(
    0,
    8
  );
}

function outputRootBytes(node: OutputNode): Uint8Array {
  const state = compress(
    node.cv,
    node.blockWords,
    node.counter,
    node.blockLen,
    node.flags | ROOT
  );
  return wordsToBytes32(state.subarray(0, 8));
}

function chunkOutput(
  input: Uint8Array,
  chunkOffset: number,
  chunkLen: number,
  chunkCounter: number
): OutputNode {
  let cv: Uint32Array = new Uint32Array(IV);
  const blocks = Math.max(1, Math.ceil(chunkLen / BLOCK_LEN));
  for (let b = 0; b < blocks; b += 1) {
    const start = b * BLOCK_LEN;
    const len = Math.min(BLOCK_LEN, chunkLen - start);
    const words = bytesToWords(input, chunkOffset + start, len);
    let flags = 0;
    if (b === 0) {
      flags |= CHUNK_START;
    }
    if (b === blocks - 1) {
      flags |= CHUNK_END;
      return { cv, blockWords: words, counter: chunkCounter, blockLen: len, flags };
    }
    cv = compress(cv, words, chunkCounter, len, flags).subarray(0, 8);
  }
  throw new Error("Estado inalcançável no compressor BLAKE3");
}

/** Calcula o digest BLAKE3-256 (32 bytes) para o vetor de bytes informado. */
export function blake3Hash(input: Uint8Array): Uint8Array {
  if (!(input instanceof Uint8Array)) {
    throw new TypeError("Entrada BLAKE3 deve ser uma instância de Uint8Array");
  }

  if (input.byteLength <= CHUNK_LEN) {
    return outputRootBytes(chunkOutput(input, 0, input.byteLength, 0));
  }

  const cvStack: Uint32Array[] = [];
  let offset = 0;
  let chunkCounter = 0;

  while (input.byteLength - offset > CHUNK_LEN) {
    let cv = outputChainingValue(chunkOutput(input, offset, CHUNK_LEN, chunkCounter));
    chunkCounter += 1;
    let totalChunks = chunkCounter;
    while ((totalChunks & 1) === 0) {
      const left = cvStack.pop();
      if (!left) {
        break;
      }
      cv = outputChainingValue(parentOutput(left, cv));
      totalChunks >>>= 1;
    }
    cvStack.push(cv);
    offset += CHUNK_LEN;
  }

  let out = chunkOutput(input, offset, input.byteLength - offset, chunkCounter);
  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    out = parentOutput(left, outputChainingValue(out));
  }

  return outputRootBytes(out);
}

/** Converte um `Uint8Array` para string hexadecimal minúscula. */
export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/** Calcula o digest BLAKE3-256 em representação hexadecimal minúscula (64 caracteres). */
export function blake3Hex(input: Uint8Array): string {
  return bytesToHex(blake3Hash(input));
}

/** Decodifica hexadecimal estrito (comprimento par, caracteres `[0-9a-f]`) para `Uint8Array`. */
export function hexToBytesStrictLower(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Compara dois digests em tempo constante para evitar vazamento por temporização. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
