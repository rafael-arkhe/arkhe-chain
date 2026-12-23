import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { Fault } from './documents.mjs';

const REQUEST_AUTH_DOMAIN = Buffer.from('arkhe-pix-bcb:gateway-req:v1\0', 'utf8');
const RESPONSE_AUTH_DOMAIN = Buffer.from('arkhe-pix-bcb:gateway-resp:v1\0', 'utf8');

export const HEADER_CLIENT_KEY_ID = 'X-Arkhe-Client-Key-Id';
export const HEADER_GATEWAY_KEY_ID = 'X-Arkhe-Gateway-Key-Id';
export const HEADER_TIMESTAMP = 'X-Arkhe-Timestamp';
export const HEADER_NONCE = 'X-Arkhe-Nonce';
export const HEADER_SIGNATURE = 'X-Arkhe-Signature';

export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024;
export const DEFAULT_MAX_CLOCK_SKEW_SECS = 60;

// RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys.
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// ---------------------------------------------------------------------------
// Pure-JS BLAKE3 (256-bit) matching `blake3::hash` in `arkhe-pix-bcb::gateway`
// ---------------------------------------------------------------------------
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(state, a, b, c, d, mx, my) {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function compress(cv, blockWords, counter, blockLen, flags) {
  const state = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3],
    cv[4], cv[5], cv[6], cv[7],
    B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
    counter >>> 0, Math.floor(counter / 0x100000000) >>> 0,
    blockLen >>> 0, flags >>> 0,
  ]);
  let m = blockWords;
  for (let round = 0; round < 7; round += 1) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
    if (round < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) next[i] = m[B3_PERM[i]];
      m = next;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return state;
}

function bytesToWords(bytes, offset, length) {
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

function wordsToBuffer(words) {
  const out = Buffer.allocUnsafe(32);
  for (let i = 0; i < 8; i += 1) {
    out.writeUInt32LE(words[i], i * 4);
  }
  return out;
}

function parentOutput(leftCv, rightCv) {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return { cv: B3_IV, blockWords, counter: 0, blockLen: 64, flags: PARENT };
}

function outputChainingValue(out) {
  return compress(out.cv, out.blockWords, out.counter, out.blockLen, out.flags).subarray(0, 8);
}

function outputRootBytes(out) {
  const state = compress(out.cv, out.blockWords, out.counter, out.blockLen, out.flags | ROOT);
  return wordsToBuffer(state.subarray(0, 8));
}

function chunkOutput(input, chunkOffset, chunkLen, chunkCounter) {
  let cv = new Uint32Array(B3_IV);
  const blocks = Math.max(1, Math.ceil(chunkLen / 64));
  for (let b = 0; b < blocks; b += 1) {
    const start = b * 64;
    const len = Math.min(64, chunkLen - start);
    const words = bytesToWords(input, chunkOffset + start, len);
    let flags = 0;
    if (b === 0) flags |= CHUNK_START;
    if (b === blocks - 1) {
      flags |= CHUNK_END;
      return { cv, blockWords: words, counter: chunkCounter, blockLen: len, flags };
    }
    cv = compress(cv, words, chunkCounter, len, flags).subarray(0, 8);
  }
  throw new Error('unreachable');
}

export function blake3(input) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (bytes.length <= 1024) {
    return outputRootBytes(chunkOutput(bytes, 0, bytes.length, 0));
  }
  const cvStack = [];
  let offset = 0;
  let chunkCounter = 0;
  while (bytes.length - offset > 1024) {
    let cv = outputChainingValue(chunkOutput(bytes, offset, 1024, chunkCounter));
    chunkCounter += 1;
    let totalChunks = chunkCounter;
    while ((totalChunks & 1) === 0) {
      const left = cvStack.pop();
      cv = outputChainingValue(parentOutput(left, cv));
      totalChunks >>>= 1;
    }
    cvStack.push(cv);
    offset += 1024;
  }
  let out = chunkOutput(bytes, offset, bytes.length - offset, chunkCounter);
  while (cvStack.length > 0) {
    const left = cvStack.pop();
    out = parentOutput(left, outputChainingValue(out));
  }
  return outputRootBytes(out);
}

export function blake3Hex(input) {
  return blake3(input).toString('hex');
}

/**
 * Cria um hasher BLAKE3 incremental em streaming (RAM O(log N)) compatível
 * bit-a-bit com `blake3Hex`.
 */
export function createBlake3Hasher() {
  const chunkBuf = Buffer.allocUnsafe(1024);
  let chunkLen = 0;
  let chunkCounter = 0;
  const cvStack = [];
  let totalBytes = 0;

  return {
    update(input) {
      const bytes = Buffer.isBuffer(input)
        ? input
        : typeof input === 'string'
          ? Buffer.from(input, 'utf8')
          : Buffer.from(input);
      if (bytes.length === 0) return this;
      totalBytes += bytes.length;
      let offset = 0;
      while (offset < bytes.length) {
        if (chunkLen === 1024) {
          let cv = outputChainingValue(chunkOutput(chunkBuf, 0, 1024, chunkCounter));
          chunkCounter += 1;
          let totalChunks = chunkCounter;
          while ((totalChunks & 1) === 0) {
            const left = cvStack.pop();
            cv = outputChainingValue(parentOutput(left, cv));
            totalChunks >>>= 1;
          }
          cvStack.push(cv);
          chunkLen = 0;
        }
        const take = Math.min(1024 - chunkLen, bytes.length - offset);
        bytes.copy(chunkBuf, chunkLen, offset, offset + take);
        chunkLen += take;
        offset += take;
      }
      return this;
    },
    bytesWritten() {
      return totalBytes;
    },
    digest() {
      let out = chunkOutput(chunkBuf, 0, chunkLen, chunkCounter);
      for (let i = cvStack.length - 1; i >= 0; i -= 1) {
        out = parentOutput(cvStack[i], outputChainingValue(out));
      }
      return outputRootBytes(out);
    },
    digestHex() {
      return this.digest().toString('hex');
    },
  };
}

// ---------------------------------------------------------------------------
// Gateway Ed25519 Mutual Authentication Protocol Helpers
// ---------------------------------------------------------------------------
export function ed25519PrivateKeyFromSeedHex(seedHex) {
  if (typeof seedHex !== 'string' || !/^[a-fA-F0-9]{64}$/.test(seedHex)) {
    throw new ComplianceServiceError(503, 'Chave Ed25519 do cliente do gateway inválida.');
  }
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, 'hex')]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function ed25519PublicKeyFromHex(pubHex) {
  if (typeof pubHex !== 'string' || !/^[a-fA-F0-9]{64}$/.test(pubHex)) {
    throw new ComplianceServiceError(503, 'Chave pública Ed25519 do gateway inválida.');
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

export function computeRequestDigest(method, path, clientKeyId, timestamp, nonce, bodyBytes) {
  const bodyHash = blake3Hex(bodyBytes);
  const payload = Buffer.concat([
    REQUEST_AUTH_DOMAIN,
    Buffer.from(method, 'utf8'), Buffer.from([0]),
    Buffer.from(path, 'utf8'), Buffer.from([0]),
    Buffer.from(clientKeyId, 'utf8'), Buffer.from([0]),
    Buffer.from(String(timestamp), 'utf8'), Buffer.from([0]),
    Buffer.from(nonce, 'utf8'), Buffer.from([0]),
    Buffer.from(bodyHash, 'utf8'),
  ]);
  return blake3(payload);
}

export function computeResponseDigest(status, gatewayKeyId, timestamp, nonce, bodyBytes) {
  const bodyHash = blake3Hex(bodyBytes);
  const payload = Buffer.concat([
    RESPONSE_AUTH_DOMAIN,
    Buffer.from(String(status), 'utf8'), Buffer.from([0]),
    Buffer.from(gatewayKeyId, 'utf8'), Buffer.from([0]),
    Buffer.from(String(timestamp), 'utf8'), Buffer.from([0]),
    Buffer.from(nonce, 'utf8'), Buffer.from([0]),
    Buffer.from(bodyHash, 'utf8'),
  ]);
  return blake3(payload);
}

export function signGatewayRequest(method, path, clientKeyId, timestamp, nonce, bodyBytes, privateKey) {
  const digest = computeRequestDigest(method, path, clientKeyId, timestamp, nonce, bodyBytes);
  return sign(null, digest, privateKey).toString('base64url');
}

export function signGatewayResponse(status, gatewayKeyId, timestamp, nonce, bodyBytes, privateKey) {
  const digest = computeResponseDigest(status, gatewayKeyId, timestamp, nonce, bodyBytes);
  return sign(null, digest, privateKey).toString('base64url');
}

export function verifyGatewayResponse({
  status,
  headers,
  bodyBytes,
  expectedNonce,
  expectedGatewayKeyId,
  gatewayPublicKey,
  nowSecs = Math.floor(Date.now() / 1000),
  maxClockSkewSecs = DEFAULT_MAX_CLOCK_SKEW_SECS,
}) {
  const getHeader = (name) => {
    if (typeof headers?.get === 'function') return headers.get(name);
    const lower = name.toLowerCase();
    for (const [k, v] of Object.entries(headers || {})) {
      if (k.toLowerCase() === lower) return v;
    }
    return null;
  };
  const gatewayKeyId = getHeader(HEADER_GATEWAY_KEY_ID);
  const tsStr = getHeader(HEADER_TIMESTAMP);
  const nonce = getHeader(HEADER_NONCE);
  const sigStr = getHeader(HEADER_SIGNATURE);

  if (!gatewayKeyId || !tsStr || !nonce || !sigStr) {
    throw new ComplianceServiceError(503, 'Resposta do gateway Pix sem cabeçalhos de autenticação.');
  }
  if (expectedGatewayKeyId && gatewayKeyId !== expectedGatewayKeyId) {
    throw new ComplianceServiceError(503, 'Identificador de chave do gateway Pix divergente.');
  }
  if (nonce !== expectedNonce) {
    throw new ComplianceServiceError(503, 'Nonce da resposta do gateway Pix divergente.');
  }
  if (!/^\d+$/.test(tsStr)) {
    throw new ComplianceServiceError(503, 'Timestamp da resposta do gateway Pix inválido.');
  }
  const timestamp = Number(tsStr);
  if (Math.abs(timestamp - nowSecs) > maxClockSkewSecs) {
    throw new ComplianceServiceError(503, 'Timestamp da resposta do gateway Pix fora da janela permitida.');
  }
  const sigBytes = Buffer.from(sigStr, 'base64url');
  if (sigBytes.length !== 64 || sigBytes.toString('base64url') !== sigStr) {
    throw new ComplianceServiceError(503, 'Assinatura Ed25519 do gateway Pix malformada.');
  }
  const digest = computeResponseDigest(status, gatewayKeyId, timestamp, nonce, bodyBytes);
  const ok = verify(null, digest, gatewayPublicKey, sigBytes);
  if (!ok) {
    throw new ComplianceServiceError(503, 'Assinatura Ed25519 da resposta do gateway Pix inválida.');
  }
}

// ---------------------------------------------------------------------------
// Error & Adapter Interfaces (PixVerifier, RepresentationVerifier)
// ---------------------------------------------------------------------------
export class ComplianceServiceError extends Fault {
  constructor(status, message, code = 'REJECTED_INDETERMINATE') {
    super(status, message);
    this.name = 'ComplianceServiceError';
    this.code = code;
  }
}

export class PixVerifier {
  /** @param {{ endToEndId: string, tenantId: string }} _input */
  async verifySettlement(_input) {
    throw new Error('PixVerifier.verifySettlement must be implemented');
  }
}

export class RepresentationVerifier {
  /** @param {{ kind: 'ECnpj' | 'PowerOfAttorney', certificatePem: string, intermediatePems?: string[], cnpj: string, scopeDocumentSha256?: string }} _input */
  async verifyRepresentation(_input) {
    throw new Error('RepresentationVerifier.verifyRepresentation must be implemented');
  }
}

export function validatePixVerifier(impl) {
  if (!impl || typeof impl.verifySettlement !== 'function') {
    throw new TypeError('PixVerifier implementation must expose async verifySettlement(input)');
  }
  return impl;
}

export function validateRepresentationVerifier(impl) {
  if (!impl || typeof impl.verifyRepresentation !== 'function') {
    throw new TypeError('RepresentationVerifier implementation must expose async verifyRepresentation(input)');
  }
  return impl;
}

// ---------------------------------------------------------------------------
// Bounded HTTP body reader
// ---------------------------------------------------------------------------
async function readBoundedBytes(response, maxBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  const reader = response.body?.getReader();
  if (!reader) {
    throw new ComplianceServiceError(503, 'Resposta vazia do gateway Pix.');
  }
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ComplianceServiceError(503, 'Resposta do gateway Pix excedeu o limite permitido.');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

// ---------------------------------------------------------------------------
// Live HTTP Adapter for `arkhe-pix-gateway`
// ---------------------------------------------------------------------------
export class HttpPixGatewayClient {
  constructor({
    baseUrl,
    clientKeyId,
    clientSigningKeyHex,
    gatewayKeyId,
    gatewayPublicKeyHex,
    certificateSha256,
    environment = 'Pix',
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
    maxClockSkewSecs = DEFAULT_MAX_CLOCK_SKEW_SECS,
  }) {
    if (typeof baseUrl !== 'string' || !/^https?:\/\/.+/.test(baseUrl)) {
      throw new ComplianceServiceError(503, 'URL do gateway Pix inválida ou não configurada.');
    }
    if (typeof clientKeyId !== 'string' || !clientKeyId.trim()) {
      throw new ComplianceServiceError(503, 'Identificador de chave do cliente do gateway Pix não configurado.');
    }
    if (typeof gatewayKeyId !== 'string' || !gatewayKeyId.trim()) {
      throw new ComplianceServiceError(503, 'Identificador de chave do gateway Pix não configurado.');
    }
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.clientKeyId = clientKeyId.trim();
    this.clientPrivateKey = ed25519PrivateKeyFromSeedHex(clientSigningKeyHex);
    this.gatewayKeyId = gatewayKeyId.trim();
    this.gatewayPublicKey = ed25519PublicKeyFromHex(gatewayPublicKeyHex);
    this.certificateSha256 = typeof certificateSha256 === 'string' ? certificateSha256.trim().toLowerCase() : '';
    this.environment = environment;
    this.timeoutMs = timeoutMs;
    this.maxResponseBytes = maxResponseBytes;
    this.maxClockSkewSecs = maxClockSkewSecs;
  }

  async postSigned(path, payload) {
    const bodyBytes = Buffer.from(JSON.stringify(payload), 'utf8');
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = randomBytes(16).toString('hex');
    const signature = signGatewayRequest(
      'POST',
      path,
      this.clientKeyId,
      timestamp,
      nonce,
      bodyBytes,
      this.clientPrivateKey,
    );

    let response;
    let rawBody;
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method: 'POST',
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          [HEADER_CLIENT_KEY_ID]: this.clientKeyId,
          [HEADER_TIMESTAMP]: String(timestamp),
          [HEADER_NONCE]: nonce,
          [HEADER_SIGNATURE]: signature,
        },
        body: bodyBytes,
      });
      rawBody = await readBoundedBytes(response, this.maxResponseBytes);
    } catch (error) {
      if (error instanceof ComplianceServiceError) throw error;
      throw new ComplianceServiceError(503, 'Gateway Pix indisponível ou tempo limite excedido.');
    }

    verifyGatewayResponse({
      status: response.status,
      headers: response.headers,
      bodyBytes: rawBody,
      expectedNonce: nonce,
      expectedGatewayKeyId: this.gatewayKeyId,
      gatewayPublicKey: this.gatewayPublicKey,
      nowSecs: Math.floor(Date.now() / 1000),
      maxClockSkewSecs: this.maxClockSkewSecs,
    });

    let parsed;
    try {
      parsed = JSON.parse(rawBody.toString('utf8'));
    } catch {
      throw new ComplianceServiceError(503, 'Resposta JSON inválida do gateway Pix.');
    }
    return { status: response.status, body: parsed };
  }

  async verifySettlement({ endToEndId }) {
    if (!/^[a-f0-9]{64}$/.test(this.certificateSha256)) {
      throw new ComplianceServiceError(503, 'Impressão digital CERTPIC não configurada para consulta de liquidação Pix.');
    }
    if (typeof endToEndId !== 'string' || !/^E[A-Za-z0-9]{31}$/.test(endToEndId)) {
      throw new ComplianceServiceError(400, 'endToEndId Pix inválido.', 'INVALID_E2EID');
    }
    const { status, body } = await this.postSigned('/v1/pix/settlement', {
      certificate_sha256: this.certificateSha256,
      environment: this.environment,
      end_to_end_id: endToEndId,
    });

    if (status === 404) {
      return { settled: false, endToEndId };
    }
    if (status !== 200) {
      throw new ComplianceServiceError(503, 'Consulta de liquidação Pix no gateway falhou.');
    }
    if (
      !body ||
      typeof body !== 'object' ||
      body.endToEndId !== endToEndId ||
      typeof body.valor !== 'string' ||
      !/^\d+\.\d{2}$/.test(body.valor) ||
      typeof body.horario !== 'string' ||
      !body.horario.trim()
    ) {
      throw new ComplianceServiceError(503, 'Resposta de liquidação Pix malformada.');
    }
    const devolucoes = Array.isArray(body.devolucoes) ? body.devolucoes : [];
    const refunded = devolucoes.some((d) => d && d.status === 'DEVOLVIDO');
    return {
      settled: !refunded,
      refunded,
      endToEndId: body.endToEndId,
      txid: typeof body.txid === 'string' ? body.txid : null,
      valor: body.valor,
      horario: body.horario,
      chave: typeof body.chave === 'string' ? body.chave : null,
    };
  }

  async verifyRepresentation({ kind, certificatePem, intermediatePems = [], cnpj, scopeDocumentSha256 }) {
    if (kind !== 'ECnpj' && kind !== 'PowerOfAttorney') {
      throw new ComplianceServiceError(400, 'Tipo de representação ICP-Brasil inválido.', 'INVALID_KIND');
    }
    if (typeof certificatePem !== 'string' || !certificatePem.includes('-----BEGIN CERTIFICATE-----')) {
      throw new ComplianceServiceError(400, 'Certificado X.509 PEM obrigatório.', 'INVALID_CERT');
    }
    const payload = {
      kind,
      certificate_pem: certificatePem,
      intermediate_pems: Array.isArray(intermediatePems) ? intermediatePems : [],
      cnpj,
      ...(scopeDocumentSha256 ? { scope_document_sha256: scopeDocumentSha256 } : {}),
    };
    const { status, body } = await this.postSigned('/v1/icp-brasil/verify', payload);
    if (status === 400 || status === 422 || status === 403) {
      throw new ComplianceServiceError(422, 'Certificado ICP-Brasil rejeitado na validação de cadeia ou política.', 'CERT_REJECTED');
    }
    if (status !== 200) {
      throw new ComplianceServiceError(503, 'Validação ICP-Brasil indisponível ou revogação indeterminada.');
    }
    if (
      !body ||
      body.verified !== true ||
      body.chain_checked !== true ||
      body.cnpj !== cnpj ||
      body.kind !== kind ||
      typeof body.certificate_sha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(body.certificate_sha256) ||
      typeof body.public_key_sha256 !== 'string' ||
      !/^[a-f0-9]{64}$/.test(body.public_key_sha256) ||
      typeof body.revocation_good_until !== 'number' ||
      typeof body.valid_from !== 'number' ||
      typeof body.valid_until !== 'number' ||
      typeof body.policy_oid_prefix !== 'string' ||
      !body.policy_oid_prefix.startsWith('2.16.76.1.')
    ) {
      throw new ComplianceServiceError(503, 'Resposta de verificação ICP-Brasil inválida.');
    }
    return body;
  }
}

export function isPixGatewayConfigured() {
  return Boolean(
    process.env.ARKHE_PIX_GATEWAY_URL &&
    process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_ID &&
    /^[a-fA-F0-9]{64}$/.test(process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX || '') &&
    process.env.ARKHE_PIX_GATEWAY_KEY_ID &&
    /^[a-fA-F0-9]{64}$/.test(process.env.ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX || ''),
  );
}

export function createPixGatewayClientFromEnv() {
  if (!isPixGatewayConfigured()) {
    throw new ComplianceServiceError(503, 'Serviço arkhe-pix-gateway não configurado no servidor.');
  }
  return new HttpPixGatewayClient({
    baseUrl: process.env.ARKHE_PIX_GATEWAY_URL,
    clientKeyId: process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_ID,
    clientSigningKeyHex: process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX,
    gatewayKeyId: process.env.ARKHE_PIX_GATEWAY_KEY_ID,
    gatewayPublicKeyHex: process.env.ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX,
    certificateSha256: process.env.ARKHE_PIX_CERTIFICATE_SHA256 || '',
    environment: process.env.ARKHE_PIX_ENVIRONMENT || 'Pix',
  });
}
