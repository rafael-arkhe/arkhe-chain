// Adaptador leve para Angular 21 compatível com standalone components e SSR.

import {
  DEFAULT_LOCALE,
  applyDocumentLanguage,
  createTranslator,
  type Catalog,
  type TranslationParams,
  type Translator,
} from "./index.js";

export interface AngularI18nAdapter<TCatalog extends Catalog> extends Translator<TCatalog> {
  /** Traduz uma chave com interpolação `{nome}` diretamente em templates Angular. */
  translate<K extends keyof TCatalog & string>(key: K, params?: TranslationParams): string;
  /** Sincroniza `<html lang="pt-BR">` no navegador (no-op em SSR). */
  syncDocumentLang(): string;
}

/**
 * Cria um adaptador de i18n para serviços/componentes Angular 21 sem acoplar
 * o pacote compartilhado ao runtime do `@angular/core`.
 */
export function createAngularI18n<TCatalog extends Catalog>(
  catalog: TCatalog,
  options?: {
    locale?: string;
    fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>>;
  },
): AngularI18nAdapter<TCatalog> {
  const translator = createTranslator(catalog, options);
  const locale = options?.locale ?? DEFAULT_LOCALE;

  return {
    ...translator,
    translate(key, params) {
      return translator.t(key, params);
    },
    syncDocumentLang() {
      return applyDocumentLanguage(locale);
    },
  };
}

export type { Catalog, TranslationParams, Translator };
