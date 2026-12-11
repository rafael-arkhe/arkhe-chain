// Helper leve para UIs estáticas (sem bundler), como agi-coder-cli/ui.

import {
  DEFAULT_LOCALE,
  applyDocumentLanguage,
  createTranslator,
  interpolate,
  type Catalog,
  type TranslationParams,
  type Translator,
} from "./index.js";

export interface StaticI18nBundle<TCatalog extends Catalog = Catalog> {
  readonly locale: string;
  readonly htmlLang: string;
  readonly domain: string;
  readonly messages: TCatalog;
}

/**
 * Aplica traduções a elementos marcados com `data-i18n="chave"` (textContent)
 * e `data-i18n-aria="chave"` (aria-label) no DOM.
 */
export function applyStaticDomTranslations(
  catalog: Catalog,
  root: ParentNode | undefined = typeof document === "undefined" ? undefined : document,
  locale: string = DEFAULT_LOCALE,
): void {
  applyDocumentLanguage(locale);
  if (!root) return;

  for (const el of root.querySelectorAll<HTMLElement>("[data-i18n]")) {
    const key = el.getAttribute("data-i18n");
    if (key && Object.prototype.hasOwnProperty.call(catalog, key)) {
      el.textContent = catalog[key]!;
    }
  }
  for (const el of root.querySelectorAll<HTMLElement>("[data-i18n-aria]")) {
    const key = el.getAttribute("data-i18n-aria");
    if (key && Object.prototype.hasOwnProperty.call(catalog, key)) {
      el.setAttribute("aria-label", catalog[key]!);
    }
  }
}

export function createStaticTranslator<TCatalog extends Catalog>(
  bundle: StaticI18nBundle<TCatalog>,
): Translator<TCatalog> {
  return createTranslator(bundle.messages, { locale: bundle.locale });
}

export { interpolate };
export type { Catalog, TranslationParams, Translator };
