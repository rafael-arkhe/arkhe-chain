// Núcleo independente de framework do pacote @arkhe/i18n-pt-br.
// Compatível com ESM, TypeScript 5.8–7.0, React 18/19, Next.js 15 e Angular 21.

import { GLOSSARY, PT_PT_FORBIDDEN_RULES, findPtPtViolations } from "./glossary.js";

export { GLOSSARY, PT_PT_FORBIDDEN_RULES, findPtPtViolations };
export type { GlossaryEntry, GlossaryViolation, PtPtRule } from "./glossary.js";

export const DEFAULT_LOCALE = "pt-br" as const;
export const DEFAULT_HTML_LANG = "pt-BR" as const;

export const I18N_DOMAINS = Object.freeze([
  "aegis",
  "site",
  "solana",
  "preflight",
  "melodic",
  "e02",
  "agi-coder",
] as const);

export type I18nDomain = (typeof I18N_DOMAINS)[number];
export type TranslationParams = Readonly<Record<string, string | number>>;
export type Catalog = Readonly<Record<string, string>>;

const PLACEHOLDER_RE = /\{(\w+)\}/g;
const RTL_LANGUAGES = new Set(["ar", "fa", "he", "ur"]);

/**
 * Resolve um tag BCP-47 contra o conjunto de locales disponíveis.
 * Exemplo: "zh-Hant-TW" → "zh-hant" → "zh" → fallback ("pt-br").
 * Quando o tag está ausente ou não corresponde a nenhum pack disponível,
 * retorna `fallback` (padrão: "pt-br").
 */
export function resolveLocale(
  tag: string | undefined | null,
  available: ReadonlySet<string>,
  fallback: string = DEFAULT_LOCALE,
): string {
  const effectiveFallback = available.has(fallback)
    ? fallback
    : available.has(DEFAULT_LOCALE)
      ? DEFAULT_LOCALE
      : available.has("en")
        ? "en"
        : fallback;

  if (!tag) return effectiveFallback;
  let candidate = tag.trim().replace(/_/g, "-").toLowerCase();
  while (candidate) {
    if (available.has(candidate)) return candidate;
    const separator = candidate.lastIndexOf("-");
    if (separator < 0) break;
    candidate = candidate.slice(0, separator);
  }
  return effectiveFallback;
}

/**
 * Converte uma chave de locale em tag BCP-47 canônica para `<html lang="...">`.
 * Ex.: "pt-br" → "pt-BR", "zh-hant" → "zh-Hant", "en" → "en".
 */
export function documentLanguage(
  code: string,
  choices?: ReadonlyArray<{ code: string }>,
  locales?: Readonly<Record<string, unknown>>,
): string {
  let shown = code;
  if (choices && locales) {
    const pack = locales[code];
    shown = choices.find((choice) => locales[choice.code] === pack)?.code ?? code;
  }
  return shown
    .split("-")
    .map((part, index) =>
      index === 0
        ? part.toLowerCase()
        : part.length === 2
          ? part.toUpperCase()
          : part.length === 4
            ? part[0]!.toUpperCase() + part.slice(1).toLowerCase()
            : part.toLowerCase(),
    )
    .join("-");
}

/** Retorna "rtl" ou "ltr" a partir de um código de idioma BCP-47. */
export function textDirection(lang: string): "ltr" | "rtl" {
  const base = lang.split("-")[0]?.toLowerCase() ?? "";
  return RTL_LANGUAGES.has(base) ? "rtl" : "ltr";
}

/**
 * Interpola placeholders `{nome}` no template. Placeholders sem correspondência
 * em `params` permanecem literais para evidenciar falhas de catálogo.
 */
export function interpolate(template: string, params?: TranslationParams): string {
  if (!params) return template;
  return template.replace(PLACEHOLDER_RE, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
  );
}

/** Extrai lista ordenada de placeholders `{nome}` de uma string. */
export function extractPlaceholders(value: string): string[] {
  return [...String(value).matchAll(PLACEHOLDER_RE)].map((match) => match[1]!).sort();
}

export interface Translator<TCatalog extends Catalog = Catalog> {
  readonly locale: string;
  readonly htmlLang: string;
  readonly catalog: TCatalog;
  t<K extends keyof TCatalog & string>(key: K, params?: TranslationParams): string;
  has(key: string): key is keyof TCatalog & string;
}

/**
 * Cria um tradutor tipado para um catálogo específico de domínio.
 * Por padrão usa `pt-br` e aplica interpolação `{nome}`.
 */
export function createTranslator<TCatalog extends Catalog>(
  catalog: TCatalog,
  options?: {
    locale?: string;
    fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>>;
  },
): Translator<TCatalog> {
  const locale = options?.locale ?? DEFAULT_LOCALE;
  const htmlLang = documentLanguage(locale);
  const fallback = options?.fallbackCatalog;

  return {
    locale,
    htmlLang,
    catalog,
    t(key, params) {
      const template = catalog[key] ?? fallback?.[key] ?? String(key);
      return interpolate(template, params);
    },
    has(key): key is keyof TCatalog & string {
      return Object.prototype.hasOwnProperty.call(catalog, key);
    },
  };
}

/** Aplica `<html lang="..." dir="...">` quando `document` está disponível. */
export function applyDocumentLanguage(locale: string = DEFAULT_LOCALE): string {
  const lang = documentLanguage(locale);
  const root = typeof document === "undefined" ? undefined : document?.documentElement;
  if (root) {
    root.lang = lang;
    root.dir = textDirection(lang);
  }
  return lang;
}
