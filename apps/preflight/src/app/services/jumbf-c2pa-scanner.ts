/**
 * Pure TypeScript, zero-dependency JUMBF / C2PA structural scanner (ISO 19566-5 & C2PA 2.4).
 *
 * Inspects audio containers (RIFF WAV, MP4/M4A ISOBMFF, MP3 ID3v2, FLAC, or raw JUMBF)
 * to detect embedded C2PA superboxes and extract claim metadata and hard-binding digests.
 *
 * SECURITY GUARDRAIL:
 * This module performs STRUCTURAL inspection only. It NEVER performs cryptographic COSE
 * signature verification or X.509 certificate trust-chain validation.
 */

export type JumbfContainerType =
  | 'wav'
  | 'mp4'
  | 'mp3-id3'
  | 'flac'
  | 'raw-jumbf'
  | 'unknown';

export interface JumbfScanResult {
  detected: boolean;
  container: JumbfContainerType;
  boxType?: string;
  c2paLabel?: string;
  claimGenerator?: string;
  title?: string;
  format?: string;
  hardBindingHashAlg?: string;
  hardBindingDigestHex?: string;
  assertionLabels: string[];
  boxCount: number;
  jumbfByteLength: number;
  structuralOnly: true;
}

// C2PA JUMBF UUID in ISO BMFF uuid boxes: d8fec3d6-1b0e-483c-9297-5828877ec481
const C2PA_ISOBMFF_UUID = new Uint8Array([
  0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
  0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
]);

// C2PA JUMBF Manifest Store Type UUID: 63327061-0011-0010-8000-00aa00389b71 ("c2pa"...)
const C2PA_JUMBF_UUID_PREFIX = [0x63, 0x32, 0x70, 0x61]; // "c2pa"
const C2PA_MANIFEST_UUID_PREFIX = [0x63, 0x32, 0x6d, 0x61]; // "c2ma"
const C2PA_CLAIM_UUID_PREFIX = [0x63, 0x32, 0x63, 0x6c]; // "c2cl"
const C2PA_ASSERTION_STORE_UUID_PREFIX = [0x63, 0x32, 0x61, 0x73]; // "c2as"
const C2PA_SIGNATURE_UUID_PREFIX = [0x63, 0x32, 0x63, 0x73]; // "c2cs"

const MAX_BOX_DEPTH = 12;
const MAX_BOXES_VISITED = 512;
const MAX_CBOR_DEPTH = 16;

const textDecoder = new TextDecoder('utf-8', {fatal: false});

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  if (offset < 0 || length <= 0 || offset + length > bytes.length) return '';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3]) >>>
    0
  );
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

function readUint64BEAsSafeNumber(bytes: Uint8Array, offset: number): number {
  const high = readUint32BE(bytes, offset);
  const low = readUint32BE(bytes, offset + 4);
  return high * 0x100000000 + low;
}

function readSynchsafe32(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] & 0x7f) << 21) |
    ((bytes[offset + 1] & 0x7f) << 14) |
    ((bytes[offset + 2] & 0x7f) << 7) |
    (bytes[offset + 3] & 0x7f)
  );
}

function bytesEqualAt(bytes: Uint8Array, offset: number, expected: readonly number[] | Uint8Array): boolean {
  if (offset < 0 || offset + expected.length > bytes.length) return false;
  for (let i = 0; i < expected.length; i++) {
    if (bytes[offset + i] !== expected[i]) return false;
  }
  return true;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return hex;
}

function isC2paUuid(bytes: Uint8Array, offset: number): boolean {
  return (
    bytesEqualAt(bytes, offset, C2PA_JUMBF_UUID_PREFIX) ||
    bytesEqualAt(bytes, offset, C2PA_MANIFEST_UUID_PREFIX) ||
    bytesEqualAt(bytes, offset, C2PA_CLAIM_UUID_PREFIX) ||
    bytesEqualAt(bytes, offset, C2PA_ASSERTION_STORE_UUID_PREFIX) ||
    bytesEqualAt(bytes, offset, C2PA_SIGNATURE_UUID_PREFIX)
  );
}

// --- Minimal Zero-Dependency CBOR Decoder ---

interface CborCursor {
  bytes: Uint8Array;
  offset: number;
  end: number;
}

function readCborAdditional(cursor: CborCursor, ai: number): number | null {
  if (ai < 24) return ai;
  if (ai === 24) {
    if (cursor.offset + 1 > cursor.end) return null;
    return cursor.bytes[cursor.offset++];
  }
  if (ai === 25) {
    if (cursor.offset + 2 > cursor.end) return null;
    const v = (cursor.bytes[cursor.offset] << 8) | cursor.bytes[cursor.offset + 1];
    cursor.offset += 2;
    return v;
  }
  if (ai === 26) {
    if (cursor.offset + 4 > cursor.end) return null;
    const v = readUint32BE(cursor.bytes, cursor.offset);
    cursor.offset += 4;
    return v;
  }
  if (ai === 27) {
    if (cursor.offset + 8 > cursor.end) return null;
    const v = readUint64BEAsSafeNumber(cursor.bytes, cursor.offset);
    cursor.offset += 8;
    return v;
  }
  return null;
}

function decodeCborValue(cursor: CborCursor, depth = 0): unknown {
  if (depth > MAX_CBOR_DEPTH || cursor.offset >= cursor.end) {
    return undefined;
  }
  const initial = cursor.bytes[cursor.offset++];
  const major = initial >> 5;
  const ai = initial & 0x1f;

  // Indefinite-length containers (ai === 31)
  if (ai === 31) {
    if (major === 4) {
      const arr: unknown[] = [];
      while (cursor.offset < cursor.end && cursor.bytes[cursor.offset] !== 0xff) {
        arr.push(decodeCborValue(cursor, depth + 1));
      }
      if (cursor.offset < cursor.end && cursor.bytes[cursor.offset] === 0xff) {
        cursor.offset++;
      }
      return arr;
    }
    if (major === 5) {
      const obj: Record<string, unknown> = {};
      while (cursor.offset < cursor.end && cursor.bytes[cursor.offset] !== 0xff) {
        const key = decodeCborValue(cursor, depth + 1);
        const val = decodeCborValue(cursor, depth + 1);
        if (typeof key === 'string' || typeof key === 'number') {
          obj[String(key)] = val;
        }
      }
      if (cursor.offset < cursor.end && cursor.bytes[cursor.offset] === 0xff) {
        cursor.offset++;
      }
      return obj;
    }
    return undefined;
  }

  switch (major) {
    case 0: {
      // Unsigned integer
      return readCborAdditional(cursor, ai);
    }
    case 1: {
      // Negative integer
      const n = readCborAdditional(cursor, ai);
      return n === null ? undefined : -1 - n;
    }
    case 2: {
      // Byte string
      const len = readCborAdditional(cursor, ai);
      if (len === null || cursor.offset + len > cursor.end) return undefined;
      const slice = cursor.bytes.subarray(cursor.offset, cursor.offset + len);
      cursor.offset += len;
      return slice;
    }
    case 3: {
      // UTF-8 text string
      const len = readCborAdditional(cursor, ai);
      if (len === null || cursor.offset + len > cursor.end) return undefined;
      const slice = cursor.bytes.subarray(cursor.offset, cursor.offset + len);
      cursor.offset += len;
      return textDecoder.decode(slice);
    }
    case 4: {
      // Array
      const len = readCborAdditional(cursor, ai);
      if (len === null || len > 1024) return undefined;
      const arr: unknown[] = [];
      for (let i = 0; i < len && cursor.offset < cursor.end; i++) {
        arr.push(decodeCborValue(cursor, depth + 1));
      }
      return arr;
    }
    case 5: {
      // Map
      const len = readCborAdditional(cursor, ai);
      if (len === null || len > 1024) return undefined;
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < len && cursor.offset < cursor.end; i++) {
        const key = decodeCborValue(cursor, depth + 1);
        const val = decodeCborValue(cursor, depth + 1);
        if (typeof key === 'string' || typeof key === 'number') {
          obj[String(key)] = val;
        }
      }
      return obj;
    }
    case 6: {
      // Semantic tag: consume tag number and decode tagged item
      const tag = readCborAdditional(cursor, ai);
      if (tag === null) return undefined;
      return decodeCborValue(cursor, depth + 1);
    }
    case 7: {
      // Simple / Float
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      if (ai === 23) return undefined;
      if (ai === 24) {
        if (cursor.offset + 1 > cursor.end) return undefined;
        return cursor.bytes[cursor.offset++];
      }
      if (ai === 25) {
        if (cursor.offset + 2 > cursor.end) return undefined;
        cursor.offset += 2;
        return 0;
      }
      if (ai === 26) {
        if (cursor.offset + 4 > cursor.end) return undefined;
        const view = new DataView(
          cursor.bytes.buffer,
          cursor.bytes.byteOffset + cursor.offset,
          4
        );
        cursor.offset += 4;
        return view.getFloat32(0, false);
      }
      if (ai === 27) {
        if (cursor.offset + 8 > cursor.end) return undefined;
        const view = new DataView(
          cursor.bytes.buffer,
          cursor.bytes.byteOffset + cursor.offset,
          8
        );
        cursor.offset += 8;
        return view.getFloat64(0, false);
      }
      return undefined;
    }
    default:
      return undefined;
  }
}

export function decodeCbor(bytes: Uint8Array): unknown {
  try {
    return decodeCborValue({bytes, offset: 0, end: bytes.length}, 0);
  } catch {
    return undefined;
  }
}

// --- JUMBF Box Parsing (ISO 19566-5) ---

interface JumbfBoxHeader {
  type: string;
  headerSize: number;
  boxSize: number;
  dataStart: number;
  dataEnd: number;
}

function readBoxHeader(bytes: Uint8Array, offset: number, limit: number): JumbfBoxHeader | null {
  if (offset + 8 > limit) return null;
  const rawSize = readUint32BE(bytes, offset);
  const type = readAscii(bytes, offset + 4, 4);
  if (!/^[\x20-\x7e]{4}$/.test(type)) return null;

  let headerSize = 8;
  let boxSize = rawSize;

  if (rawSize === 1) {
    if (offset + 16 > limit) return null;
    headerSize = 16;
    boxSize = readUint64BEAsSafeNumber(bytes, offset + 8);
  } else if (rawSize === 0) {
    boxSize = limit - offset;
  }

  if (boxSize < headerSize || offset + boxSize > limit) {
    return null;
  }

  return {
    type,
    headerSize,
    boxSize,
    dataStart: offset + headerSize,
    dataEnd: offset + boxSize,
  };
}

interface JumbfDescription {
  isC2pa: boolean;
  label?: string;
}

function parseJumdBox(bytes: Uint8Array, start: number, end: number): JumbfDescription | null {
  // 16-byte UUID + 1-byte toggles
  if (end - start < 17) return null;
  const isC2pa = isC2paUuid(bytes, start);
  const toggles = bytes[start + 16];
  const hasLabel = (toggles & 0x02) !== 0;

  let label: string | undefined;
  if (hasLabel) {
    let pos = start + 17;
    while (pos < end && bytes[pos] !== 0) {
      pos++;
    }
    if (pos > start + 17) {
      label = textDecoder.decode(bytes.subarray(start + 17, pos));
    }
  }

  return {
    isC2pa: isC2pa || (typeof label === 'string' && label.toLowerCase().includes('c2pa')),
    label,
  };
}

interface ExtractionAccumulator {
  detectedC2pa: boolean;
  c2paLabel?: string;
  claimGenerator?: string;
  title?: string;
  format?: string;
  hardBindingHashAlg?: string;
  hardBindingDigestHex?: string;
  assertionLabels: Set<string>;
  boxCount: number;
}

function extractHashHex(val: unknown): string | undefined {
  if (val instanceof Uint8Array && val.length >= 16) {
    return bytesToHex(val);
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return trimmed.toLowerCase();
    }
    // Try base64 decoding if 32-byte digest was JSON-encoded as base64
    if (/^[A-Za-z0-9+/=]{43,44}$/.test(trimmed) && typeof atob === 'function') {
      try {
        const bin = atob(trimmed);
        if (bin.length === 32) {
          const buf = new Uint8Array(32);
          for (let i = 0; i < 32; i++) buf[i] = bin.charCodeAt(i);
          return bytesToHex(buf);
        }
      } catch {
        // Ignore non-base64 strings
      }
    }
  }
  return undefined;
}

function extractMetadataFromObject(
  obj: unknown,
  currentLabel: string | undefined,
  acc: ExtractionAccumulator
): void {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
  const rec = obj as Record<string, unknown>;

  // Claim generator (C2PA v1 `claim_generator` or v2 `claim_generator_info`)
  if (!acc.claimGenerator) {
    if (typeof rec['claim_generator'] === 'string' && rec['claim_generator'].trim()) {
      acc.claimGenerator = rec['claim_generator'].trim();
    } else if (Array.isArray(rec['claim_generator_info']) && rec['claim_generator_info'].length > 0) {
      const first = rec['claim_generator_info'][0] as Record<string, unknown> | undefined;
      if (first && typeof first['name'] === 'string') {
        const ver = typeof first['version'] === 'string' ? `/${first['version']}` : '';
        acc.claimGenerator = `${first['name']}${ver}`;
      }
    } else if (
      rec['claim_generator_info'] &&
      typeof rec['claim_generator_info'] === 'object' &&
      !Array.isArray(rec['claim_generator_info'])
    ) {
      const info = rec['claim_generator_info'] as Record<string, unknown>;
      if (typeof info['name'] === 'string') {
        const ver = typeof info['version'] === 'string' ? `/${info['version']}` : '';
        acc.claimGenerator = `${info['name']}${ver}`;
      }
    }
  }

  // Title (`dc:title` or `title`)
  if (!acc.title) {
    const titleCandidate = rec['dc:title'] ?? rec['title'];
    if (typeof titleCandidate === 'string' && titleCandidate.trim()) {
      acc.title = titleCandidate.trim();
    }
  }

  // Format (`dc:format` or `format`)
  if (!acc.format) {
    const formatCandidate = rec['dc:format'] ?? rec['format'];
    if (typeof formatCandidate === 'string' && formatCandidate.trim()) {
      acc.format = formatCandidate.trim();
    }
  }

  // Hard binding (`c2pa.hash.data` or `c2pa.hash.bmff` fields: `alg` + `hash`)
  const isHashLabel =
    !currentLabel ||
    currentLabel.includes('hash.data') ||
    currentLabel.includes('hash.bmff') ||
    currentLabel.includes('hash.boxes');
  if (isHashLabel && !acc.hardBindingDigestHex && 'hash' in rec) {
    const hex = extractHashHex(rec['hash']);
    if (hex) {
      acc.hardBindingDigestHex = hex;
      if (typeof rec['alg'] === 'string' && rec['alg'].trim()) {
        acc.hardBindingHashAlg = rec['alg'].trim().toLowerCase();
      } else {
        acc.hardBindingHashAlg = 'sha256';
      }
    }
  }

  // Also check `assertions` array inside claim for labels
  if (Array.isArray(rec['assertions'])) {
    for (const item of rec['assertions']) {
      if (item && typeof item === 'object' && typeof (item as Record<string, unknown>)['url'] === 'string') {
        const url = (item as Record<string, unknown>)['url'] as string;
        const lastSeg = url.split('/').pop();
        if (lastSeg) acc.assertionLabels.add(lastSeg);
      }
    }
  }
}

function walkJumbfRange(
  bytes: Uint8Array,
  start: number,
  end: number,
  depth: number,
  parentLabel: string | undefined,
  acc: ExtractionAccumulator
): void {
  if (depth > MAX_BOX_DEPTH || acc.boxCount >= MAX_BOXES_VISITED) return;

  let offset = start;
  let currentLabel = parentLabel;

  while (offset + 8 <= end && acc.boxCount < MAX_BOXES_VISITED) {
    const box = readBoxHeader(bytes, offset, end);
    if (!box) break;
    acc.boxCount++;

    if (box.type === 'jumd') {
      const desc = parseJumdBox(bytes, box.dataStart, box.dataEnd);
      if (desc) {
        if (desc.isC2pa) {
          acc.detectedC2pa = true;
        }
        if (desc.label) {
          currentLabel = desc.label;
          if (!acc.c2paLabel && desc.isC2pa) {
            acc.c2paLabel = desc.label;
          }
          if (desc.label !== 'c2pa') {
            acc.assertionLabels.add(desc.label);
          }
        }
      }
    } else if (box.type === 'jumb') {
      walkJumbfRange(bytes, box.dataStart, box.dataEnd, depth + 1, currentLabel, acc);
    } else if (box.type === 'cbor') {
      const decoded = decodeCbor(bytes.subarray(box.dataStart, box.dataEnd));
      extractMetadataFromObject(decoded, currentLabel, acc);
    } else if (box.type === 'json') {
      try {
        const rawText = textDecoder.decode(bytes.subarray(box.dataStart, box.dataEnd));
        const parsed = JSON.parse(rawText);
        extractMetadataFromObject(parsed, currentLabel, acc);
      } catch {
        // Ignore malformed JSON box
      }
    }

    offset = box.dataEnd;
  }
}

// --- Container Extractors ---

interface ExtractedPayload {
  container: JumbfContainerType;
  boxType: string;
  payload: Uint8Array;
}

function extractFromWav(bytes: Uint8Array): ExtractedPayload | null {
  if (bytes.length < 12) return null;
  if (readAscii(bytes, 0, 4) !== 'RIFF' || readAscii(bytes, 8, 4) !== 'WAVE') {
    return null;
  }

  let offset = 12;
  while (offset + 8 <= bytes.length) {
    const chunkId = readAscii(bytes, offset, 4);
    const chunkSize = readUint32LE(bytes, offset + 4);
    const dataStart = offset + 8;
    const dataEnd = Math.min(bytes.length, dataStart + chunkSize);

    const upper = chunkId.toUpperCase();
    if (upper === 'C2PA' || upper === 'JUMB') {
      return {
        container: 'wav',
        boxType: chunkId,
        payload: bytes.subarray(dataStart, dataEnd),
      };
    }

    if (upper === 'ID3 ' && dataEnd > dataStart + 10) {
      const fromId3 = extractFromId3(bytes.subarray(dataStart, dataEnd));
      if (fromId3) {
        return {...fromId3, container: 'wav'};
      }
    }

    // RIFF chunks are word-aligned (padded to even byte boundary)
    const paddedSize = chunkSize + (chunkSize & 1);
    if (paddedSize <= 0 && chunkSize > 0) break;
    offset = dataStart + paddedSize;
  }

  return null;
}

function extractFromMp4Range(
  bytes: Uint8Array,
  start: number,
  end: number,
  depth: number
): ExtractedPayload | null {
  if (depth > 4) return null;
  let offset = start;

  while (offset + 8 <= end) {
    const box = readBoxHeader(bytes, offset, end);
    if (!box) break;

    if (box.type === 'uuid' && box.dataEnd - box.dataStart >= 16) {
      if (bytesEqualAt(bytes, box.dataStart, C2PA_ISOBMFF_UUID)) {
        // C2PA ISOBMFF uuid box has 16-byte UUID, optionally followed by 4-byte version/flags or purpose
        const afterUuid = box.dataStart + 16;
        // Check if jumb starts immediately after UUID or after a 4-byte purpose/flags header
        if (afterUuid + 8 <= box.dataEnd && readAscii(bytes, afterUuid + 4, 4) === 'jumb') {
          return {
            container: 'mp4',
            boxType: 'uuid',
            payload: bytes.subarray(afterUuid, box.dataEnd),
          };
        }
        // Look for first `jumb` inside uuid payload (e.g., after version/flags + purpose string)
        const maxScan = Math.min(box.dataEnd - 8, afterUuid + 64);
        for (let p = afterUuid; p <= maxScan; p++) {
          if (readAscii(bytes, p + 4, 4) === 'jumb') {
            return {
              container: 'mp4',
              boxType: 'uuid',
              payload: bytes.subarray(p, box.dataEnd),
            };
          }
        }
        return {
          container: 'mp4',
          boxType: 'uuid',
          payload: bytes.subarray(afterUuid, box.dataEnd),
        };
      }
    } else if (box.type === 'jumb') {
      return {
        container: 'mp4',
        boxType: 'jumb',
        payload: bytes.subarray(offset, box.dataEnd),
      };
    } else if (box.type === 'moov' || box.type === 'udta') {
      const nested = extractFromMp4Range(bytes, box.dataStart, box.dataEnd, depth + 1);
      if (nested) return nested;
    } else if (box.type === 'meta' && box.dataStart + 4 < box.dataEnd) {
      // ISO BMFF `meta` is a FullBox (4-byte version+flags)
      const nested = extractFromMp4Range(bytes, box.dataStart + 4, box.dataEnd, depth + 1);
      if (nested) return nested;
    }

    offset = box.dataEnd;
  }

  return null;
}

function extractFromMp4(bytes: Uint8Array): ExtractedPayload | null {
  if (bytes.length < 12) return null;
  if (readAscii(bytes, 4, 4) !== 'ftyp') return null;
  return extractFromMp4Range(bytes, 0, bytes.length, 0);
}

function skipNullTerminated(bytes: Uint8Array, start: number, end: number, isUtf16: boolean): number {
  let pos = start;
  if (isUtf16) {
    while (pos + 1 < end) {
      if (bytes[pos] === 0 && bytes[pos + 1] === 0) return pos + 2;
      pos += 2;
    }
    return end;
  }
  while (pos < end) {
    if (bytes[pos] === 0) return pos + 1;
    pos++;
  }
  return end;
}

function extractFromId3(bytes: Uint8Array): ExtractedPayload | null {
  if (bytes.length < 10 || readAscii(bytes, 0, 3) !== 'ID3') return null;

  const majorVersion = bytes[3];
  if (majorVersion !== 3 && majorVersion !== 4) return null;

  const tagSize = readSynchsafe32(bytes, 6);
  const tagEnd = Math.min(bytes.length, 10 + tagSize);
  let offset = 10;

  while (offset + 10 <= tagEnd) {
    const frameId = readAscii(bytes, offset, 4);
    if (!/^[A-Z0-9]{4}$/.test(frameId)) break;

    const frameSize =
      majorVersion === 4
        ? readSynchsafe32(bytes, offset + 4)
        : readUint32BE(bytes, offset + 4);
    const dataStart = offset + 10;
    const dataEnd = Math.min(tagEnd, dataStart + frameSize);
    if (frameSize <= 0 || dataEnd <= dataStart) break;

    if (frameId === 'GEOB' && dataStart + 4 < dataEnd) {
      const encoding = bytes[dataStart];
      const isUtf16 = encoding === 1 || encoding === 2;
      const mimeEnd = skipNullTerminated(bytes, dataStart + 1, dataEnd, false);
      const mime = readAscii(bytes, dataStart + 1, Math.max(0, mimeEnd - (dataStart + 1) - 1)).toLowerCase();
      const fileEnd = skipNullTerminated(bytes, mimeEnd, dataEnd, isUtf16);
      const descEnd = skipNullTerminated(bytes, fileEnd, dataEnd, isUtf16);
      const desc = textDecoder.decode(bytes.subarray(fileEnd, Math.max(fileEnd, descEnd - 1))).toLowerCase();

      if (mime.includes('c2pa') || mime.includes('jumbf') || desc.includes('c2pa') || desc.includes('jumbf')) {
        return {
          container: 'mp3-id3',
          boxType: 'GEOB',
          payload: bytes.subarray(descEnd, dataEnd),
        };
      }
    } else if (frameId === 'PRIV' && dataStart + 4 < dataEnd) {
      const ownerEnd = skipNullTerminated(bytes, dataStart, dataEnd, false);
      const owner = readAscii(bytes, dataStart, Math.max(0, ownerEnd - dataStart - 1)).toLowerCase();
      if (owner.includes('c2pa') || owner.includes('jumbf')) {
        return {
          container: 'mp3-id3',
          boxType: 'PRIV',
          payload: bytes.subarray(ownerEnd, dataEnd),
        };
      }
    }

    offset = dataEnd;
  }

  return null;
}

function extractFromFlac(bytes: Uint8Array): ExtractedPayload | null {
  if (bytes.length < 8 || readAscii(bytes, 0, 4) !== 'fLaC') return null;

  let offset = 4;
  while (offset + 4 <= bytes.length) {
    const header = bytes[offset];
    const isLast = (header & 0x80) !== 0;
    const blockType = header & 0x7f;
    const blockLen =
      (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3];
    const dataStart = offset + 4;
    const dataEnd = Math.min(bytes.length, dataStart + blockLen);

    // Block type 2 = APPLICATION
    if (blockType === 2 && dataStart + 4 <= dataEnd) {
      const appId = readAscii(bytes, dataStart, 4).toUpperCase();
      if (appId === 'C2PA' || appId === 'JUMB') {
        return {
          container: 'flac',
          boxType: `APPLICATION:${appId}`,
          payload: bytes.subarray(dataStart + 4, dataEnd),
        };
      }
    }

    offset = dataEnd;
    if (isLast) break;
  }

  return null;
}

function detectContainerType(bytes: Uint8Array): JumbfContainerType {
  if (bytes.length >= 12 && readAscii(bytes, 0, 4) === 'RIFF' && readAscii(bytes, 8, 4) === 'WAVE') {
    return 'wav';
  }
  if (bytes.length >= 12 && readAscii(bytes, 4, 4) === 'ftyp') {
    return 'mp4';
  }
  if (bytes.length >= 10 && readAscii(bytes, 0, 3) === 'ID3') {
    return 'mp3-id3';
  }
  if (bytes.length >= 4 && readAscii(bytes, 0, 4) === 'fLaC') {
    return 'flac';
  }
  if (bytes.length >= 8 && readAscii(bytes, 4, 4) === 'jumb') {
    return 'raw-jumbf';
  }
  return 'unknown';
}

/**
 * Scans an audio file buffer for embedded C2PA JUMBF superboxes and extracts
 * structural claim metadata (claim generator, title, format, hard-binding digest).
 *
 * Always sets `structuralOnly: true`.
 */
export function scanJumbfC2pa(bytes: Uint8Array): JumbfScanResult {
  const detectedContainer = detectContainerType(bytes);

  const emptyResult = (container: JumbfContainerType): JumbfScanResult => ({
    detected: false,
    container,
    assertionLabels: [],
    boxCount: 0,
    jumbfByteLength: 0,
    structuralOnly: true,
  });

  if (bytes.length < 16) {
    return emptyResult(detectedContainer);
  }

  let extracted: ExtractedPayload | null = null;
  if (detectedContainer === 'wav') {
    extracted = extractFromWav(bytes);
  } else if (detectedContainer === 'mp4') {
    extracted = extractFromMp4(bytes);
  } else if (detectedContainer === 'mp3-id3') {
    extracted = extractFromId3(bytes);
  } else if (detectedContainer === 'flac') {
    extracted = extractFromFlac(bytes);
  } else if (detectedContainer === 'raw-jumbf') {
    extracted = {container: 'raw-jumbf', boxType: 'jumb', payload: bytes};
  }

  if (!extracted || extracted.payload.length < 16) {
    return emptyResult(detectedContainer);
  }

  const acc: ExtractionAccumulator = {
    detectedC2pa: false,
    assertionLabels: new Set<string>(),
    boxCount: 0,
  };

  walkJumbfRange(extracted.payload, 0, extracted.payload.length, 0, undefined, acc);

  if (!acc.detectedC2pa) {
    return emptyResult(extracted.container);
  }

  return {
    detected: true,
    container: extracted.container,
    boxType: extracted.boxType,
    c2paLabel: acc.c2paLabel ?? 'c2pa',
    claimGenerator: acc.claimGenerator,
    title: acc.title,
    format: acc.format,
    hardBindingHashAlg: acc.hardBindingHashAlg,
    hardBindingDigestHex: acc.hardBindingDigestHex,
    assertionLabels: Array.from(acc.assertionLabels),
    boxCount: acc.boxCount,
    jumbfByteLength: extracted.payload.length,
    structuralOnly: true,
  };
}
