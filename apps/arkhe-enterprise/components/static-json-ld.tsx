/**
 * Componente Server-only para emissão de JSON-LD estático validado (Schema.org).
 * Aceita exclusivamente objetos JSON simples validados; nunca aceita strings cruas.
 */

export type JsonLdPrimitive = string | number | boolean | null;
export type JsonLdValue = JsonLdPrimitive | readonly JsonLdValue[] | JsonLdObject;
export type JsonLdObject = { readonly [key: string]: JsonLdValue };

export interface StaticJsonLdDocument extends JsonLdObject {
  readonly '@context': 'https://schema.org';
  readonly '@type': string;
  readonly name: string;
  readonly description: string;
  readonly url: string;
  readonly inLanguage: 'pt-BR';
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateJsonLdValue(value: unknown, seen: Set<object>, depth: number): void {
  if (depth > 8) {
    throw new TypeError('StaticJsonLd: profundidade máxima de objeto excedida.');
  }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('StaticJsonLd: números devem ser finitos.');
    }
    return;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError('StaticJsonLd: referência circular detectada.');
    }
    seen.add(value);
    for (const item of value) {
      validateJsonLdValue(item, seen, depth + 1);
    }
    seen.delete(value);
    return;
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) {
      throw new TypeError('StaticJsonLd: referência circular detectada.');
    }
    seen.add(value);
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) {
        throw new TypeError(`StaticJsonLd: chave proibida "${key}".`);
      }
      validateJsonLdValue(value[key], seen, depth + 1);
    }
    seen.delete(value);
    return;
  }
  throw new TypeError(`StaticJsonLd: tipo não suportado "${typeof value}".`);
}

export function serializeStaticJsonLd(data: StaticJsonLdDocument): string {
  if (!isPlainObject(data)) {
    throw new TypeError('StaticJsonLd: data deve ser um objeto JSON estático, nunca uma string.');
  }
  if (data['@context'] !== 'https://schema.org') {
    throw new TypeError('StaticJsonLd: @context deve ser exatamente "https://schema.org".');
  }
  if (typeof data['@type'] !== 'string' || data['@type'].trim().length === 0) {
    throw new TypeError('StaticJsonLd: @type deve ser uma string não vazia.');
  }
  if (typeof data.url !== 'string' || !/^https:\/\/[^\s]+$/i.test(data.url)) {
    throw new TypeError('StaticJsonLd: url deve ser uma URL https:// válida.');
  }
  validateJsonLdValue(data, new Set<object>(), 0);
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function StaticJsonLd({ data }: Readonly<{ data: StaticJsonLdDocument }>) {
  if (typeof window !== 'undefined') {
    throw new Error('StaticJsonLd é um Server Component exclusivo e não pode executar no cliente.');
  }
  const serialized = serializeStaticJsonLd(data);
  return (
    <script
      type="application/ld+json"
      dangerouslySetInnerHTML={{ __html: serialized }}
    />
  );
}
