// Adaptador leve para React 18/19 e Next.js 15 sem dependência obrigatória de runtime.

import {
  DEFAULT_LOCALE,
  applyDocumentLanguage,
  createTranslator,
  type Catalog,
  type TranslationParams,
  type Translator,
} from "./index.js";

export interface ReactI18nBinding<TCatalog extends Catalog> extends Translator<TCatalog> {
  /** Alias ergonômico para uso em componentes React/Next.js (Server ou Client). */
  useTranslations(): Translator<TCatalog>;
  /** Garante `<html lang="pt-BR">` no navegador quando chamado em um efeito. */
  syncDocumentLang(): string;
}

/**
 * Cria um binding de i18n pronto para React 18/19 e Next.js 15 (RSC e Client Components).
 * Não importa `react` diretamente para funcionar em Server Components, Node e bundlers diversos.
 */
export function createReactI18n<TCatalog extends Catalog>(
  catalog: TCatalog,
  options?: {
    locale?: string;
    fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>>;
  },
): ReactI18nBinding<TCatalog> {
  const translator = createTranslator(catalog, options);
  const locale = options?.locale ?? DEFAULT_LOCALE;

  return {
    ...translator,
    useTranslations() {
      return translator;
    },
    syncDocumentLang() {
      return applyDocumentLanguage(locale);
    },
  };
}

export type { Catalog, TranslationParams, Translator };
