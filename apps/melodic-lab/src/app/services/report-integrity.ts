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
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const record = value as Record<string, unknown>;
  return '{' + Object.keys(record).sort().map(key => JSON.stringify(key) + ':' + canonicalJson(record[key])).join(',') + '}';
}

/**
 * Gera a pré-imagem canônica F0.1/F0.2 de um relatório, excluindo `report_hash`.
 */
export function reportPreimage(report: object): string {
  const body = { ...report } as Record<string, unknown>;
  delete body['report_hash'];
  return canonicalJson(body);
}
