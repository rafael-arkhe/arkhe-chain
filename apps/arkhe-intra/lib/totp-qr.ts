/**
 * Codificador QR Code (ISO/IEC 18004, modo Byte, ECC nível M) determinístico,
 * zero-dependência e 100% local para configuração 2FA (TOTP).
 *
 * Contrato fechado AACA/F0.1:
 * - Entrada permitida: URI iniciando com `otpauth://totp/`, `secret=` não vazio,
 *   sem caracteres de controle e comprimento UTF-8 ≤ 512 bytes.
 * - Qualquer entrada fora do domínio falha fechado sem renderização parcial.
 * - Estruturas planas `Uint8Array(M * M)` e tabelas pré-computadas GF(256) (`log`/`exp`).
 * - Complexidade: Tempo O(M²), Espaço O(M²).
 */

export const TOTP_QR_MAX_BYTES = 512;
export const TOTP_QR_QUIET_ZONE = 4;

export type TotpQrErrorReason = 'invalid_uri' | 'payload_too_long';

export type TotpQrMatrixResult =
  | {
      readonly ok: true;
      readonly version: number;
      readonly size: number;
      readonly quietZone: number;
      readonly viewBoxSize: number;
      readonly modules: Uint8Array;
      readonly pathData: string;
    }
  | {
      readonly ok: false;
      readonly reason: TotpQrErrorReason;
    };

type EccVersionSpec = readonly [
  dataCodewords: number,
  ecCodewordsPerBlock: number,
  numBlocks: number,
  alignmentCenters: readonly number[],
];

/**
 * Tabela ISO/IEC 18004 (ECC nível M, versões 1..18).
 * Versões 1..10 atendem URIs TOTP padrão (≤ 213 bytes, M ≤ 57);
 * versões 11..18 garantem cobertura determinística até o limite contratual de 512 bytes.
 */
const ECC_M_VERSIONS: readonly EccVersionSpec[] = [
  /* V1  */ [16, 10, 1, []],
  /* V2  */ [28, 16, 1, [6, 18]],
  /* V3  */ [44, 26, 1, [6, 22]],
  /* V4  */ [64, 18, 2, [6, 26]],
  /* V5  */ [86, 24, 2, [6, 30]],
  /* V6  */ [108, 16, 4, [6, 34]],
  /* V7  */ [124, 18, 4, [6, 22, 38]],
  /* V8  */ [154, 22, 4, [6, 24, 42]],
  /* V9  */ [182, 22, 5, [6, 26, 46]],
  /* V10 */ [216, 26, 5, [6, 28, 50]],
  /* V11 */ [254, 30, 5, [6, 30, 54]],
  /* V12 */ [290, 22, 8, [6, 32, 58]],
  /* V13 */ [334, 22, 9, [6, 34, 62]],
  /* V14 */ [365, 24, 9, [6, 26, 46, 66]],
  /* V15 */ [415, 24, 10, [6, 26, 48, 70]],
  /* V16 */ [453, 28, 10, [6, 26, 50, 74]],
  /* V17 */ [507, 28, 11, [6, 30, 54, 78]],
  /* V18 */ [563, 26, 13, [6, 30, 56, 82]],
];

// Tabelas pré-computadas GF(256) com polinômio primitivo x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
const GF_EXP = new Uint8Array(256);
const GF_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  GF_EXP[255] = GF_EXP[0];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[(GF_LOG[a] + GF_LOG[b]) % 255];
}

function reedSolomonGenerator(degree: number): Uint8Array {
  const gen = new Uint8Array(degree + 1);
  gen[0] = 1;
  for (let i = 0; i < degree; i += 1) {
    const root = GF_EXP[i];
    for (let j = i + 1; j >= 1; j -= 1) {
      gen[j] = gen[j] ^ gfMul(gen[j - 1], root);
    }
  }
  return gen;
}

function reedSolomonRemainder(data: Uint8Array, ecCount: number, generator: Uint8Array): Uint8Array {
  const remainder = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ remainder[0];
    remainder.copyWithin(0, 1);
    remainder[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j += 1) {
        remainder[j] ^= gfMul(generator[j + 1], factor);
      }
    }
  }
  return remainder;
}

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const UTF8_ENCODER = new TextEncoder();

function validateTotpUri(
  otpauthUri: string,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly reason: TotpQrErrorReason } {
  if (typeof otpauthUri !== 'string' || !otpauthUri.startsWith('otpauth://totp/')) {
    return { ok: false, reason: 'invalid_uri' };
  }
  if (CONTROL_CHAR_RE.test(otpauthUri)) {
    return { ok: false, reason: 'invalid_uri' };
  }

  let parsed: URL;
  try {
    parsed = new URL(otpauthUri);
  } catch {
    return { ok: false, reason: 'invalid_uri' };
  }
  if (parsed.protocol !== 'otpauth:' || parsed.hostname.toLowerCase() !== 'totp') {
    return { ok: false, reason: 'invalid_uri' };
  }
  const secret = parsed.searchParams.get('secret');
  if (!secret || secret.trim().length === 0) {
    return { ok: false, reason: 'invalid_uri' };
  }

  const bytes = UTF8_ENCODER.encode(otpauthUri);
  if (bytes.length > TOTP_QR_MAX_BYTES) {
    return { ok: false, reason: 'payload_too_long' };
  }

  return { ok: true, bytes };
}

function selectVersion(byteLength: number): number {
  for (let v = 1; v <= ECC_M_VERSIONS.length; v += 1) {
    const [dataCodewords] = ECC_M_VERSIONS[v - 1];
    const countBits = v <= 9 ? 8 : 16;
    const requiredBits = 4 + countBits + byteLength * 8;
    if (requiredBits <= dataCodewords * 8) {
      return v;
    }
  }
  return -1;
}

function buildDataCodewords(payload: Uint8Array, version: number, totalDataCodewords: number): Uint8Array {
  const out = new Uint8Array(totalDataCodewords);
  let bitPos = 0;

  const pushBits = (value: number, bitCount: number) => {
    for (let i = bitCount - 1; i >= 0; i -= 1) {
      if ((value >>> i) & 1) {
        out[bitPos >>> 3] |= 1 << (7 - (bitPos & 7));
      }
      bitPos += 1;
    }
  };

  // Modo Byte (0100) + contador de comprimento + bytes UTF-8
  pushBits(0b0100, 4);
  pushBits(payload.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < payload.length; i += 1) {
    pushBits(payload[i], 8);
  }

  // Terminador (até 4 bits zero) e alinhamento em byte
  const totalBits = totalDataCodewords * 8;
  const terminatorBits = Math.min(4, totalBits - bitPos);
  bitPos += terminatorBits;
  const padZeroBits = (8 - (bitPos & 7)) & 7;
  bitPos += padZeroBits;

  // Codewords de preenchimento alternados 0xEC e 0x11
  let byteIdx = bitPos >>> 3;
  let toggle = false;
  while (byteIdx < totalDataCodewords) {
    out[byteIdx] = toggle ? 0x11 : 0xec;
    toggle = !toggle;
    byteIdx += 1;
  }

  return out;
}

function interleaveBlocks(
  dataCodewords: Uint8Array,
  ecCodewordsPerBlock: number,
  numBlocks: number,
): Uint8Array {
  const totalData = dataCodewords.length;
  const shortLen = Math.floor(totalData / numBlocks);
  const longBlocks = totalData % numBlocks;
  const shortBlocks = numBlocks - longBlocks;
  const generator = reedSolomonGenerator(ecCodewordsPerBlock);

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;

  for (let b = 0; b < numBlocks; b += 1) {
    const blockLen = b < shortBlocks ? shortLen : shortLen + 1;
    const block = dataCodewords.subarray(offset, offset + blockLen);
    offset += blockLen;
    dataBlocks.push(block);
    ecBlocks.push(reedSolomonRemainder(block, ecCodewordsPerBlock, generator));
  }

  const totalOut = totalData + numBlocks * ecCodewordsPerBlock;
  const interleaved = new Uint8Array(totalOut);
  let outIdx = 0;

  const maxDataLen = shortLen + (longBlocks > 0 ? 1 : 0);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (let b = 0; b < numBlocks; b += 1) {
      if (i < dataBlocks[b].length) {
        interleaved[outIdx] = dataBlocks[b][i];
        outIdx += 1;
      }
    }
  }

  for (let i = 0; i < ecCodewordsPerBlock; i += 1) {
    for (let b = 0; b < numBlocks; b += 1) {
      interleaved[outIdx] = ecBlocks[b][i];
      outIdx += 1;
    }
  }

  return interleaved;
}

function computeFormatBits(mask: number): number {
  // Nível ECC M = 0b00, máscara = 3 bits
  const data = (0b00 << 3) | (mask & 0b111);
  let rem = data << 10;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) {
      rem ^= 0x537 << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i -= 1) {
    if ((rem >>> i) & 1) {
      rem ^= 0x1f25 << (i - 12);
    }
  }
  return (version << 12) | rem;
}

function setFunctionModule(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  row: number,
  col: number,
  dark: boolean,
) {
  if (row < 0 || row >= size || col < 0 || col >= size) return;
  const idx = row * size + col;
  modules[idx] = dark ? 1 : 0;
  isFunction[idx] = 1;
}

function drawFinderPattern(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  originRow: number,
  originCol: number,
) {
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = originRow + dr;
      const c = originCol + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      setFunctionModule(modules, isFunction, size, r, c, inFinder && (isBorder || isCenter));
    }
  }
}

function drawAlignmentPattern(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  centerRow: number,
  centerCol: number,
) {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunctionModule(modules, isFunction, size, centerRow + dr, centerCol + dc, dist !== 1);
    }
  }
}

function drawFormatBits(modules: Uint8Array, isFunction: Uint8Array, size: number, mask: number) {
  const bits = computeFormatBits(mask);

  // Cópia 1: ao redor do localizador superior esquerdo (bit 14 -> bit 0)
  const copy1Coords: readonly (readonly [number, number])[] = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i += 1) {
    const bit = ((bits >>> (14 - i)) & 1) === 1;
    const [r, c] = copy1Coords[i];
    setFunctionModule(modules, isFunction, size, r, c, bit);
  }

  // Cópia 2: inferior esquerdo (bits 14..8) e superior direito (bits 7..0)
  for (let i = 0; i < 7; i += 1) {
    const bit = ((bits >>> (14 - i)) & 1) === 1;
    setFunctionModule(modules, isFunction, size, size - 1 - i, 8, bit);
  }
  for (let i = 0; i < 8; i += 1) {
    const bit = ((bits >>> (7 - i)) & 1) === 1;
    setFunctionModule(modules, isFunction, size, 8, size - 8 + i, bit);
  }
}

function drawVersionBits(modules: Uint8Array, isFunction: Uint8Array, size: number, version: number) {
  if (version < 7) return;
  const bits = computeVersionBits(version);
  for (let i = 0; i < 18; i += 1) {
    const bit = ((bits >>> i) & 1) === 1;
    const a = Math.floor(i / 3);
    const b = size - 11 + (i % 3);
    setFunctionModule(modules, isFunction, size, a, b, bit);
    setFunctionModule(modules, isFunction, size, b, a, bit);
  }
}

function drawFunctionPatterns(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  version: number,
  alignmentCenters: readonly number[],
) {
  // Padrões de temporização (linha 6 e coluna 6)
  for (let i = 0; i < size; i += 1) {
    setFunctionModule(modules, isFunction, size, 6, i, i % 2 === 0);
    setFunctionModule(modules, isFunction, size, i, 6, i % 2 === 0);
  }

  // Três padrões localizadores 7x7 + separadores
  drawFinderPattern(modules, isFunction, size, 0, 0);
  drawFinderPattern(modules, isFunction, size, 0, size - 7);
  drawFinderPattern(modules, isFunction, size, size - 7, 0);

  // Padrões de alinhamento 5x5 (versões >= 2)
  const count = alignmentCenters.length;
  for (let i = 0; i < count; i += 1) {
    for (let j = 0; j < count; j += 1) {
      const isTopLeft = i === 0 && j === 0;
      const isTopRight = i === 0 && j === count - 1;
      const isBottomLeft = i === count - 1 && j === 0;
      if (isTopLeft || isTopRight || isBottomLeft) continue;
      drawAlignmentPattern(modules, isFunction, size, alignmentCenters[i], alignmentCenters[j]);
    }
  }

  // Módulo escuro fixo obrigatório em (4*V + 9, 8)
  setFunctionModule(modules, isFunction, size, 4 * version + 9, 8, true);

  // Reservar áreas de formato e versão antes de posicionar bits de dados
  drawFormatBits(modules, isFunction, size, 0);
  drawVersionBits(modules, isFunction, size, version);
}

function placeDataCodewords(
  modules: Uint8Array,
  isFunction: Uint8Array,
  size: number,
  codewords: Uint8Array,
) {
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol = 5;
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const col = rightCol - dx;
        const idx = row * size + col;
        if (isFunction[idx]) continue;
        let dark = 0;
        if (bitIndex < totalBits) {
          dark = (codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1;
          bitIndex += 1;
        }
        modules[idx] = dark;
      }
    }
    upward = !upward;
  }
}

function shouldInvertMask(mask: number, row: number, col: number): boolean {
  switch (mask) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function applyMask(baseModules: Uint8Array, isFunction: Uint8Array, size: number, mask: number): Uint8Array {
  const masked = new Uint8Array(baseModules);
  for (let r = 0; r < size; r += 1) {
    const rowOffset = r * size;
    for (let c = 0; c < size; c += 1) {
      const idx = rowOffset + c;
      if (!isFunction[idx] && shouldInvertMask(mask, r, c)) {
        masked[idx] ^= 1;
      }
    }
  }
  drawFormatBits(masked, isFunction, size, mask);
  return masked;
}

function computePenaltyScore(modules: Uint8Array, size: number): number {
  let penalty = 0;

  // Regra N1: sequências >= 5 módulos da mesma cor em linhas e colunas
  for (let r = 0; r < size; r += 1) {
    let runColor = modules[r * size];
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      const color = modules[r * size + c];
      if (color === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = color;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  for (let c = 0; c < size; c += 1) {
    let runColor = modules[c];
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      const color = modules[r * size + c];
      if (color === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = color;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Regra N2: blocos 2x2 da mesma cor
  for (let r = 0; r < size - 1; r += 1) {
    const rowA = r * size;
    const rowB = rowA + size;
    for (let c = 0; c < size - 1; c += 1) {
      const v = modules[rowA + c];
      if (v === modules[rowA + c + 1] && v === modules[rowB + c] && v === modules[rowB + c + 1]) {
        penalty += 3;
      }
    }
  }

  // Regra N3: padrão 1:1:3:1:1 precedido ou seguido por 4 módulos claros
  const matchesFinderLike = (get: (i: number) => number, start: number): boolean => {
    const a =
      get(start) === 1 &&
      get(start + 1) === 0 &&
      get(start + 2) === 1 &&
      get(start + 3) === 1 &&
      get(start + 4) === 1 &&
      get(start + 5) === 0 &&
      get(start + 6) === 1 &&
      get(start + 7) === 0 &&
      get(start + 8) === 0 &&
      get(start + 9) === 0 &&
      get(start + 10) === 0;
    const b =
      get(start) === 0 &&
      get(start + 1) === 0 &&
      get(start + 2) === 0 &&
      get(start + 3) === 0 &&
      get(start + 4) === 1 &&
      get(start + 5) === 0 &&
      get(start + 6) === 1 &&
      get(start + 7) === 1 &&
      get(start + 8) === 1 &&
      get(start + 9) === 0 &&
      get(start + 10) === 1;
    return a || b;
  };

  for (let r = 0; r < size; r += 1) {
    const rowOffset = r * size;
    const getRow = (i: number) => modules[rowOffset + i];
    for (let c = 0; c <= size - 11; c += 1) {
      if (matchesFinderLike(getRow, c)) penalty += 40;
    }
  }

  for (let c = 0; c < size; c += 1) {
    const getCol = (i: number) => modules[i * size + c];
    for (let r = 0; r <= size - 11; r += 1) {
      if (matchesFinderLike(getCol, r)) penalty += 40;
    }
  }

  // Regra N4: equilíbrio de módulos escuros em relação a 50%
  let darkCount = 0;
  for (let i = 0; i < modules.length; i += 1) {
    darkCount += modules[i];
  }
  const total = modules.length;
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

function buildConsolidatedSvgPath(modules: Uint8Array, size: number, quietZone: number): string {
  const parts: string[] = [];
  for (let r = 0; r < size; r += 1) {
    const rowOffset = r * size;
    let c = 0;
    while (c < size) {
      if (modules[rowOffset + c] === 0) {
        c += 1;
        continue;
      }
      const startCol = c;
      while (c < size && modules[rowOffset + c] === 1) {
        c += 1;
      }
      const runLen = c - startCol;
      parts.push(`M${startCol + quietZone} ${r + quietZone}h${runLen}v1h-${runLen}z`);
    }
  }
  return parts.join('');
}

/**
 * Codifica uma URI `otpauth://totp/` validada (≤ 512 bytes UTF-8, `secret=` não vazio)
 * em matriz QR plana `Uint8Array(M * M)` e em um único comando `<path d="..." />` SVG
 * com quiet zone de 4 módulos. Falha fechado em qualquer entrada fora do domínio.
 */
export function encodeTotpQrSvgPath(otpauthUri: string): TotpQrMatrixResult {
  const validation = validateTotpUri(otpauthUri);
  if (!validation.ok) {
    return validation;
  }

  const version = selectVersion(validation.bytes.length);
  if (version < 1) {
    return { ok: false, reason: 'payload_too_long' };
  }

  const [dataCodewordsCount, ecCodewordsPerBlock, numBlocks, alignmentCenters] =
    ECC_M_VERSIONS[version - 1];
  const size = 17 + 4 * version;

  const dataCodewords = buildDataCodewords(validation.bytes, version, dataCodewordsCount);
  const fullCodewords = interleaveBlocks(dataCodewords, ecCodewordsPerBlock, numBlocks);

  const baseModules = new Uint8Array(size * size);
  const isFunction = new Uint8Array(size * size);

  drawFunctionPatterns(baseModules, isFunction, size, version, alignmentCenters);
  placeDataCodewords(baseModules, isFunction, size, fullCodewords);

  let bestModules = applyMask(baseModules, isFunction, size, 0);
  let bestPenalty = computePenaltyScore(bestModules, size);

  for (let mask = 1; mask < 8; mask += 1) {
    const candidate = applyMask(baseModules, isFunction, size, mask);
    const penalty = computePenaltyScore(candidate, size);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = candidate;
    }
  }

  const pathData = buildConsolidatedSvgPath(bestModules, size, TOTP_QR_QUIET_ZONE);
  return {
    ok: true,
    version,
    size,
    quietZone: TOTP_QR_QUIET_ZONE,
    viewBoxSize: size + TOTP_QR_QUIET_ZONE * 2,
    modules: bestModules,
    pathData,
  };
}
