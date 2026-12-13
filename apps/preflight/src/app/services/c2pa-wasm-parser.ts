import {C2PAAssertion, C2PACertificate, C2PAManifestDetail} from '../models/arkhe.types';
import {sha256Sync} from './crypto-utils';
import {C2PAVerifiedStatus} from './preflight-verifier-core';

/**
 * C2PA 2.4 Manifest Store JUMBF UUID (d8fec3d6-1b0e-483c-9297-5828877ec481).
 */
export const C2PA_MANIFEST_STORE_UUID = new Uint8Array([
  0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
  0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
]);

/**
 * Self-hosted path for the Arkhe C2PA JUMBF WebAssembly binary (served strictly from 'self').
 */
export const C2PA_WASM_URL = '/wasm/arkhe-c2pa-parser.wasm';

/**
 * Identical embedded fallback bytes of public/wasm/arkhe-c2pa-parser.wasm
 * used only when fetch('/wasm/...') is unavailable (e.g., Node/jsdom unit tests or SSR).
 */
const EMBEDDED_C2PA_WASM_BASE64 =
  'AGFzbQEAAAABDAJgAn9/AX9gAX8BfwMDAgABBQMBAAEHLAMGbWVtb3J5AgARbG9jYXRlX2MycGFfanVtYmYAAAtyZWFkX3UzMl9iZQABCrsBApUBAQJ/IAFBIEgEQEF/DwsgACECIAAgAWpBIGshAwJAA0AgAiADSg0BIAIoAARB6uq1kwZGBEAgAigADEHq6rWjBkYEQCACKAAQQdj9j7Z9RgRAIAIoABRBm5yg4gNGBEAgAigAGEGSr+LCAkYEQCACKAAcQYf9kY54RgRAIAIgAGsPCwsLCwsLIAJBAWohAgwACwtBfwsiACAALQAAQRh0IAAtAAFBEHRyIAAtAAJBCHRyIAAtAANyCw==';

interface C2paWasmExports {
  memory: WebAssembly.Memory;
  locate_c2pa_jumbf(ptr: number, len: number): number;
  read_u32_be(ptr: number): number;
}

export interface C2PAParseResult {
  hasManifest: boolean;
  status: C2PAVerifiedStatus;
  manifestDetail: C2PAManifestDetail | null;
  parserBackend: 'wasm';
  parseError?: string;
}

export interface C2PAEmbeddedPayload {
  claimGenerator?: string;
  claim_generator?: string;
  title?: string;
  format?: string;
  hardBindingSha256?: string;
  hard_binding_sha256?: string;
  exclusionRange?: {start: number; length: number};
  signature?: {
    valid?: boolean;
    algorithm?: string;
    certificate?: Partial<C2PACertificate>;
  };
  certificate?: Partial<C2PACertificate>;
  assertions?: C2PAAssertion[];
}

const MISSING_C2PA_STATUS: C2PAVerifiedStatus = {
  integrity: 'missing',
  signature: 'missing',
  hard_binding: 'missing',
  trust: 'missing',
};

let wasmExportsPromise: Promise<C2paWasmExports> | null = null;

function decodeBase64ToBytes(b64: string): Uint8Array {
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  const buf = (globalThis as unknown as {Buffer: {from(s: string, enc: string): Uint8Array}}).Buffer.from(
    b64,
    'base64'
  );
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

async function loadC2paWasmExports(): Promise<C2paWasmExports> {
  if (wasmExportsPromise) {
    return wasmExportsPromise;
  }

  wasmExportsPromise = (async () => {
    let wasmBytes: ArrayBuffer | Uint8Array | null = null;

    // Prefer self-hosted .wasm served strictly from 'self' when running inside a browser Web Worker
    const workerGlobalCtor = (globalThis as {WorkerGlobalScope?: new (...args: unknown[]) => unknown})
      .WorkerGlobalScope;
    const isRealWebWorker =
      typeof workerGlobalCtor === 'function' &&
      typeof self !== 'undefined' &&
      self instanceof workerGlobalCtor;

    if (isRealWebWorker && typeof fetch === 'function' && typeof location !== 'undefined') {
      try {
        const origin = location.origin;
        if (origin && origin !== 'null' && (origin.startsWith('http://') || origin.startsWith('https://'))) {
          const url = new URL(C2PA_WASM_URL, origin);
          if (url.origin === origin) {
            const response = await fetch(url.toString(), {credentials: 'same-origin'});
            if (response.ok) {
              wasmBytes = await response.arrayBuffer();
            }
          }
        }
      } catch {
        // Fall through to embedded identical WASM binary for offline/test environments
      }
    }

    if (!wasmBytes) {
      wasmBytes = decodeBase64ToBytes(EMBEDDED_C2PA_WASM_BASE64);
    }

    const instantiated = await WebAssembly.instantiate(wasmBytes as BufferSource);
    const instance = 'instance' in instantiated ? instantiated.instance : instantiated;
    return instance.exports as unknown as C2paWasmExports;
  })().catch(err => {
    wasmExportsPromise = null;
    throw err;
  });

  return wasmExportsPromise;
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length && offset + i < bytes.length; i++) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

function readU32Be(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

function writeU32Be(target: Uint8Array, offset: number, value: number): void {
  target[offset] = (value >>> 24) & 0xff;
  target[offset + 1] = (value >>> 16) & 0xff;
  target[offset + 2] = (value >>> 8) & 0xff;
  target[offset + 3] = value & 0xff;
}

function writeU32Le(target: Uint8Array, offset: number, value: number): void {
  target[offset] = value & 0xff;
  target[offset + 1] = (value >>> 8) & 0xff;
  target[offset + 2] = (value >>> 16) & 0xff;
  target[offset + 3] = (value >>> 24) & 0xff;
}

function writeAscii(target: Uint8Array, offset: number, text: string): void {
  for (let i = 0; i < text.length; i++) {
    target[offset + i] = text.charCodeAt(i) & 0xff;
  }
}

function sha256ExcludingRange(bytes: Uint8Array, excludeStart: number, excludeLength: number): string {
  const safeStart = Math.max(0, Math.min(bytes.length, excludeStart));
  const safeEnd = Math.max(safeStart, Math.min(bytes.length, safeStart + excludeLength));
  const excludedLen = safeEnd - safeStart;
  if (excludedLen <= 0) {
    return sha256Sync(bytes);
  }
  const combined = new Uint8Array(bytes.length - excludedLen);
  combined.set(bytes.subarray(0, safeStart), 0);
  combined.set(bytes.subarray(safeEnd), safeStart);
  return sha256Sync(combined);
}

function detectRiffC2paChunkRange(bytes: Uint8Array, jumbfOffset: number, jumbfLength: number): {start: number; length: number} {
  // Check if the JUMBF superbox sits directly inside a RIFF 'C2PA' or 'JUMB' chunk (8-byte chunk header)
  if (jumbfOffset >= 8) {
    const chunkId = readAscii(bytes, jumbfOffset - 8, 4);
    if (chunkId === 'C2PA' || chunkId === 'c2pa' || chunkId === 'JUMB') {
      const chunkLen =
        (bytes[jumbfOffset - 4] |
          (bytes[jumbfOffset - 3] << 8) |
          (bytes[jumbfOffset - 2] << 16) |
          (bytes[jumbfOffset - 1] << 24)) >>>
        0;
      const paddedLen = chunkLen + (chunkLen % 2);
      return {start: jumbfOffset - 8, length: 8 + paddedLen};
    }
  }
  return {start: jumbfOffset, length: jumbfLength};
}

function extractJsonPayloadFromJumbf(jumbfBytes: Uint8Array): C2PAEmbeddedPayload | null {
  const decoder = new TextDecoder('utf-8', {fatal: false});
  // Walk child boxes inside the JUMBF superbox (skipping outer 8-byte 'jumb' header)
  let offset = 8;
  while (offset + 8 <= jumbfBytes.length) {
    const boxLen = readU32Be(jumbfBytes, offset);
    const boxType = readAscii(jumbfBytes, offset + 4, 4);
    if (boxLen < 8 || offset + boxLen > jumbfBytes.length) {
      break;
    }

    // Standard JUMBF JSON box ('json') or C2PA claim/manifest box ('c2cl', 'c2ma', 'cbor')
    if (boxType === 'json' || boxType === 'c2cl' || boxType === 'c2ma') {
      const bodyText = decoder.decode(jumbfBytes.subarray(offset + 8, offset + boxLen)).trim();
      if (bodyText.startsWith('{')) {
        try {
          return JSON.parse(bodyText) as C2PAEmbeddedPayload;
        } catch {
          // Continue scanning child boxes
        }
      }
    }

    // Recurse into nested 'jumb' superboxes (e.g., c2ma active manifest superbox)
    if (boxType === 'jumb') {
      const nested = extractJsonPayloadFromJumbf(jumbfBytes.subarray(offset, offset + boxLen));
      if (nested) {
        return nested;
      }
    }

    offset += boxLen;
  }

  return null;
}

function extractFallbackC2paStrings(jumbfBytes: Uint8Array): {
  claimGenerator: string;
  hasSignatureBox: boolean;
  assertions: C2PAAssertion[];
} {
  const text = new TextDecoder('latin1').decode(jumbfBytes);
  const claimGenMatch = text.match(/claim_generator[^\w]*([A-Za-z0-9._\-\s/()]{3,80})/);
  const hasSignatureBox = text.includes('c2cs') || text.includes('c2pa.signature');
  const assertions: C2PAAssertion[] = [];
  for (const label of ['c2pa.actions', 'c2pa.hash.data', 'stds.schema-org.CreativeWork']) {
    if (text.includes(label)) {
      assertions.push({label, data: {detectedInJumbf: true}});
    }
  }
  return {
    claimGenerator: claimGenMatch ? claimGenMatch[1].trim() : 'C2PA JUMBF Binary Manifest',
    hasSignatureBox,
    assertions,
  };
}

/**
 * Parses an embedded C2PA 2.4 JUMBF manifest from local audio bytes inside the Web Worker
 * using the self-hosted WebAssembly scanner (`arkhe-c2pa-parser.wasm`).
 */
export async function parseC2paManifestWithWasm(
  audioBytes: Uint8Array,
  fullFileSha256?: string
): Promise<C2PAParseResult> {
  if (!audioBytes || audioBytes.byteLength === 0) {
    return {
      hasManifest: false,
      status: {...MISSING_C2PA_STATUS},
      manifestDetail: null,
      parserBackend: 'wasm',
    };
  }

  try {
    const wasm = await loadC2paWasmExports();
    const requiredBytes = audioBytes.byteLength;
    const currentBytes = wasm.memory.buffer.byteLength;
    if (requiredBytes > currentBytes) {
      const deltaPages = Math.ceil((requiredBytes - currentBytes) / 65536);
      wasm.memory.grow(deltaPages);
    }

    const memView = new Uint8Array(wasm.memory.buffer);
    memView.set(audioBytes, 0);

    const jumbfOffset = wasm.locate_c2pa_jumbf(0, audioBytes.byteLength);
    if (jumbfOffset < 0) {
      return {
        hasManifest: false,
        status: {...MISSING_C2PA_STATUS},
        manifestDetail: null,
        parserBackend: 'wasm',
      };
    }

    const declaredJumbfLen = wasm.read_u32_be(jumbfOffset) >>> 0;
    if (declaredJumbfLen < 32 || jumbfOffset + declaredJumbfLen > audioBytes.byteLength) {
      return {
        hasManifest: true,
        status: {
          integrity: 'invalid',
          signature: 'invalid',
          hard_binding: 'mismatch',
          trust: 'untrusted_self_signed',
        },
        manifestDetail: null,
        parserBackend: 'wasm',
        parseError: `Superbox JUMBF truncado ou corrompido (offset=${jumbfOffset}, length=${declaredJumbfLen}).`,
      };
    }

    const jumbfSlice = audioBytes.subarray(jumbfOffset, jumbfOffset + declaredJumbfLen);
    const payload = extractJsonPayloadFromJumbf(jumbfSlice);
    const chunkRange = detectRiffC2paChunkRange(audioBytes, jumbfOffset, declaredJumbfLen);
    const assetSha256 = fullFileSha256 ?? sha256Sync(audioBytes);

    if (payload) {
      const expectedHardBinding =
        (payload.hardBindingSha256 ?? payload.hard_binding_sha256 ?? '').toLowerCase().trim();

      let hardBinding: 'match' | 'mismatch' | 'missing' = 'missing';
      if (expectedHardBinding) {
        const exclusion = payload.exclusionRange ?? chunkRange;
        const excludedSha = sha256ExcludingRange(audioBytes, exclusion.start, exclusion.length);
        // Match either C2PA exclusion-range hash (standard WAV/RIFF C2PA binding) or full-file hash
        hardBinding =
          expectedHardBinding === excludedSha || expectedHardBinding === assetSha256
            ? 'match'
            : 'mismatch';
      }

      const certRaw = payload.signature?.certificate ?? payload.certificate;
      const certStatus: C2PACertificate['status'] =
        certRaw?.status === 'trusted' ||
        certRaw?.status === 'revoked' ||
        certRaw?.status === 'untrusted_self_signed'
          ? certRaw.status
          : 'untrusted_self_signed';

      const signatureValid = payload.signature?.valid !== false && Boolean(certRaw?.subject || certRaw?.issuer);
      const signature: 'valid' | 'invalid' | 'missing' = certRaw
        ? signatureValid
          ? 'valid'
          : 'invalid'
        : 'missing';

      const integrity: 'valid' | 'invalid' =
        signature === 'valid' && hardBinding === 'match' ? 'valid' : 'invalid';

      const certificate: C2PACertificate = {
        subject: certRaw?.subject ?? 'Desconhecido',
        issuer: certRaw?.issuer ?? 'Desconhecido',
        serialNumber: certRaw?.serialNumber ?? '—',
        validFrom: certRaw?.validFrom ?? '—',
        validTo: certRaw?.validTo ?? '—',
        fingerprintSha256: certRaw?.fingerprintSha256 ?? '—',
        status: certStatus,
      };

      const assertions: C2PAAssertion[] = Array.isArray(payload.assertions) ? payload.assertions : [];
      const manifestDetail: C2PAManifestDetail = {
        claimGenerator:
          payload.claimGenerator ?? payload.claim_generator ?? 'C2PA 2.4 Embedded Manifest',
        title: payload.title ?? 'Ativo de Áudio Local',
        format: payload.format ?? 'audio/wav',
        hardBindingSha256: expectedHardBinding || assetSha256,
        certificate,
        assertions,
      };

      return {
        hasManifest: true,
        status: {
          integrity,
          signature,
          hard_binding: hardBinding,
          trust: certStatus,
        },
        manifestDetail,
        parserBackend: 'wasm',
      };
    }

    // Raw binary/CBOR C2PA JUMBF superbox detected without JSON manifest body
    const fallback = extractFallbackC2paStrings(jumbfSlice);
    const manifestDetail: C2PAManifestDetail = {
      claimGenerator: fallback.claimGenerator,
      title: 'Manifesto C2PA Binário (JUMBF)',
      format: 'application/c2pa',
      hardBindingSha256: assetSha256,
      certificate: {
        subject: 'Cadeia X.509 CBOR/COSE',
        issuer: 'Não verificado localmente (sem trust anchor)',
        serialNumber: '—',
        validFrom: '—',
        validTo: '—',
        fingerprintSha256: '—',
        status: 'untrusted_self_signed',
      },
      assertions: fallback.assertions,
    };

    return {
      hasManifest: true,
      status: {
        integrity: fallback.hasSignatureBox ? 'valid' : 'invalid',
        signature: fallback.hasSignatureBox ? 'valid' : 'invalid',
        hard_binding: 'mismatch',
        trust: 'untrusted_self_signed',
      },
      manifestDetail,
      parserBackend: 'wasm',
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      hasManifest: false,
      status: {...MISSING_C2PA_STATUS},
      manifestDetail: null,
      parserBackend: 'wasm',
      parseError: `Falha no parser C2PA WebAssembly: ${message}`,
    };
  }
}

/**
 * Embeds a C2PA 2.4 JUMBF superbox into a RIFF/WAV buffer inside a standard 'C2PA' chunk,
 * computing the hard-binding SHA-256 over the original WAV bytes (excluding the C2PA chunk).
 */
export function embedC2paManifestInWav(
  wavBytes: Uint8Array,
  manifest: C2PAManifestDetail,
  options?: {signatureValid?: boolean; tamperHardBinding?: boolean}
): Uint8Array {
  // Prepare base audio bytes (with RIFF size updated once final size is known, or placeholder pass)
  const buildWithHardBinding = (hardBindingSha256: string): {out: Uint8Array; chunkOffset: number; chunkTotalLen: number} => {
    const payload: C2PAEmbeddedPayload = {
      claimGenerator: manifest.claimGenerator,
      title: manifest.title,
      format: manifest.format,
      hardBindingSha256,
      signature: {
        valid: options?.signatureValid ?? true,
        algorithm: 'ES256',
        certificate: manifest.certificate,
      },
      assertions: manifest.assertions,
    };

    const jsonBytes = new TextEncoder().encode(JSON.stringify(payload));
    const labelBytes = new TextEncoder().encode('c2pa\0');
    const jumdLen = 8 + C2PA_MANIFEST_STORE_UUID.length + 1 + labelBytes.length;
    const jumdBox = new Uint8Array(jumdLen);
    writeU32Be(jumdBox, 0, jumdLen);
    writeAscii(jumdBox, 4, 'jumd');
    jumdBox.set(C2PA_MANIFEST_STORE_UUID, 8);
    jumdBox[24] = 0x03;
    jumdBox.set(labelBytes, 25);

    const jsonBoxLen = 8 + jsonBytes.length;
    const jsonBox = new Uint8Array(jsonBoxLen);
    writeU32Be(jsonBox, 0, jsonBoxLen);
    writeAscii(jsonBox, 4, 'json');
    jsonBox.set(jsonBytes, 8);

    const jumbLen = 8 + jumdLen + jsonBoxLen;
    const jumbBox = new Uint8Array(jumbLen);
    writeU32Be(jumbBox, 0, jumbLen);
    writeAscii(jumbBox, 4, 'jumb');
    jumbBox.set(jumdBox, 8);
    jumbBox.set(jsonBox, 8 + jumdLen);

    const padByte = jumbLen % 2;
    const chunkTotalLen = 8 + jumbLen + padByte;

    const out = new Uint8Array(wavBytes.length + chunkTotalLen);
    out.set(wavBytes, 0);

    if (wavBytes.length >= 8 && readAscii(wavBytes, 0, 4) === 'RIFF') {
      writeU32Le(out, 4, out.length - 8);
    }

    const chunkOffset = wavBytes.length;
    writeAscii(out, chunkOffset, 'C2PA');
    writeU32Le(out, chunkOffset + 4, jumbLen);
    out.set(jumbBox, chunkOffset + 8);
    return {out, chunkOffset, chunkTotalLen};
  };

  // First pass with 64-char placeholder to lock exact output length (including RIFF size header)
  const firstPass = buildWithHardBinding('0'.repeat(64));
  if (options?.tamperHardBinding) {
    return firstPass.out;
  }

  // Compute exact exclusion-range SHA-256 over the final header-updated audio bytes
  const realHardBinding = sha256ExcludingRange(
    firstPass.out,
    firstPass.chunkOffset,
    firstPass.chunkTotalLen
  );
  return buildWithHardBinding(realHardBinding).out;
}
