import { createTranslator, type TranslationParams } from '@arkhe/i18n-pt-br';
import preflightCatalog from '@arkhe/i18n-pt-br/catalogs/preflight';

const preflightTranslator = createTranslator(preflightCatalog);

export function tPreflight(
  key: keyof typeof preflightCatalog,
  params?: TranslationParams,
): string {
  return preflightTranslator.t(key, params);
}
