// Minimal string catalog backed by @arkhe/i18n-pt-br. The renderer defaults
// to pt-BR and follows explicit BCP-47 overrides; untranslated keys fall back
// to English so partial packs remain usable.
import {
  DEFAULT_LOCALE,
  documentLanguage as formatDocumentLanguage,
  interpolate,
  resolveLocale as resolveSharedLocale,
  textDirection,
} from "@arkhe/i18n-pt-br";
import { en, localeChoices, locales, type LocaleKey, type LocalePack } from "@/locales";

/** "zh-Hant-TW" → exact tag, then "zh-hant", then "zh", then "pt-br". Pure, for tests. */
export function resolveLocale(tag: string | undefined, available: ReadonlySet<string>): string {
  return resolveSharedLocale(tag, available, DEFAULT_LOCALE);
}

/** Switch the active language (a future settings picker calls this too).
 * Returns the locale that actually took effect after fallback. The registry
 * is read live, so a pack registered after boot is immediately reachable. */
export function setLocale(tag: string | undefined): string {
  const resolved = resolveLocale(tag, new Set(Object.keys(locales)));
  activePack = locales[resolved] ?? locales[DEFAULT_LOCALE] ?? en;
  active = resolved;
  // Screen readers choose pronunciation from <html lang>; index.html ships
  // "pt-BR", so switching locales keeps pronunciation aligned with the active pack.
  const root = typeof document === "undefined" ? undefined : document?.documentElement;
  if (root) {
    root.lang = documentLanguage(resolved);
    root.dir = textDirection(root.lang);
  }
  return resolved;
}

/** The BCP-47 tag for a registry key, for <html lang>. An alias ("pt",
 * "zh-hk") is tagged as the picker language whose pack it shows, then cased
 * the standard way: "pt-br" → "pt-BR", "zh-hant" → "zh-Hant". */
export function documentLanguage(code: string): string {
  return formatDocumentLanguage(code, localeChoices, locales);
}

/** The locale t() is answering in. React cannot see a module variable, so a
 * memoized subtree that renders catalog strings takes this as a prop and
 * re-renders when it changes — the transcript does exactly that. */
export function activeLocale(): string {
  return active;
}

let active = DEFAULT_LOCALE;
let activePack: LocalePack = locales[DEFAULT_LOCALE] ?? en;
setLocale(globalThis.navigator?.language);

/** Translate a key the server chose rather than the renderer — the note a
 * held approval card shows. A key this build does not know (an older client
 * meeting a newer server, or a card saved before the key existed) falls back
 * to the English the server sends beside it, so the note always reads. */
export function tFromServer(key: string | undefined, fallback: string | undefined): string | undefined {
  return key && Object.hasOwn(en, key) ? t(key as LocaleKey) : fallback;
}

/** Look up a catalog string. `{name}` placeholders interpolate from params;
 * a placeholder without a matching param stays verbatim so a bad pack shows
 * its seams instead of dropping words. */
export function t(key: LocaleKey, params?: Record<string, string | number>): string {
  const template = activePack[key] ?? en[key];
  return interpolate(template, params);
}
