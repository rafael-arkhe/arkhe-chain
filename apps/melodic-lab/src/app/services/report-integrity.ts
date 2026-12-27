/** Primitiva JSON admitida pelo contrato canônico F0.1/F0.2 (UTF-8 -> NFC -> JCS). */
export type CanonicalJsonPrimitive = string | number | boolean | null;

/** Array denso admitido pelo contrato canônico F0.1/F0.2. */
export type CanonicalJsonArray = readonly CanonicalJsonValue[];

/** Objeto plano admitido pelo contrato canônico F0.1/F0.2 (chaves NFC sem colisão). */
export interface CanonicalJsonObject {
  readonly [key: string]: CanonicalJsonValue;
}

/** Valor JSON estrito admitido pelo contrato F0.1/F0.2 (paridade com `f01_json.py`). */
export type CanonicalJsonValue =
  | CanonicalJsonPrimitive
  | CanonicalJsonArray
  | CanonicalJsonObject;

function normalizeUtf8NfcString(value: string): string {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        throw new RangeError('String inválida para UTF-8 estrito (surrogate UTF-16 isolado).');
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new RangeError('String inválida para UTF-8 estrito (surrogate UTF-16 isolado).');
    }
  }
  return value.normalize('NFC');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function encodeCanonicalValue(value: unknown, activeAncestors: WeakSet<object>): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError(`Valor numérico não finito proibido sob F0.1/F0.2: ${String(value)}`);
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(normalizeUtf8NfcString(value));
  }
  if (typeof value !== 'object') {
    throw new TypeError(`Tipo proibido em serialização canônica F0.1/F0.2: ${typeof value}`);
  }
  if (activeAncestors.has(value)) {
    throw new TypeError('Referência cíclica proibida em serialização canônica F0.1/F0.2.');
  }

  if (Array.isArray(value)) {
    activeAncestors.add(value);
    try {
      const encodedItems: string[] = [];
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.hasOwn(value, i)) {
          throw new TypeError(`Array esparso proibido em serialização canônica F0.1/F0.2 (índice ${i}).`);
        }
        encodedItems.push(encodeCanonicalValue(value[i], activeAncestors));
      }
      return '[' + encodedItems.join(',') + ']';
    } finally {
      activeAncestors.delete(value);
    }
  }

  if (!isPlainObject(value)) {
    throw new TypeError('Objeto não plano proibido em serialização canônica F0.1/F0.2.');
  }

  activeAncestors.add(value);
  try {
    const normalizedEntries = new Map<string, unknown>();
    for (const rawKey of Object.keys(value)) {
      const normKey = normalizeUtf8NfcString(rawKey);
      if (normalizedEntries.has(normKey)) {
        throw new RangeError(`Colisão de chave após normalização Unicode NFC: ${JSON.stringify(normKey)}`);
      }
      normalizedEntries.set(normKey, value[rawKey]);
    }
    const sortedKeys = Array.from(normalizedEntries.keys()).sort(compareUtf16CodeUnits);
    const encodedPairs = sortedKeys.map(
      (key) => JSON.stringify(key) + ':' + encodeCanonicalValue(normalizedEntries.get(key), activeAncestors),
    );
    return '{' + encodedPairs.join(',') + '}';
  } finally {
    activeAncestors.delete(value);
  }
}

/**
 * Serializa `value` sob o contrato fail-closed F0.1/F0.2 (`UTF-8 -> NFC -> JCS`):
 * - Strings: rejeita surrogates UTF-16 isolados (`RangeError`) e normaliza em Unicode NFC.
 * - Números: rejeita valores não finitos (`NaN`, `±Infinity`) com `RangeError` e normaliza `-0 -> 0`.
 * - Tipos proibidos: rejeita `undefined`, `bigint`, `symbol`, `function`, arrays esparsos,
 *   objetos não planos e ciclos (`TypeError`).
 * - Objetos: normaliza chaves em NFC sem colisões (`RangeError`), ordena chaves por unidades de
 *   código UTF-16 (`O(k log k)`) e serializa sem espaços.
 */
export function canonicalJson(value: unknown): string {
  return encodeCanonicalValue(value, new WeakSet<object>());
}

/**
 * Gera a pré-imagem canônica F0.1/F0.2 de um relatório, excluindo `report_hash`.
 */
export function reportPreimage(report: object): string {
  if (!isPlainObject(report)) {
    throw new TypeError('Relatório deve ser um objeto plano para pré-imagem F0.1/F0.2.');
  }
  const body: Record<string, unknown> = { ...report };
  delete body['report_hash'];
  return canonicalJson(body);
}
