import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC_DIR = join(PKG_DIR, "src");
const CATALOGS_DIR = join(PKG_DIR, "catalogs");
const DIST_DIR = join(PKG_DIR, "dist");
const DIST_CATALOGS_DIR = join(DIST_DIR, "catalogs");
const DIST_STATIC_DIR = join(DIST_DIR, "static");

const DOMAINS = [
  "aegis",
  "site",
  "solana",
  "preflight",
  "melodic",
  "e02",
  "agi-coder",
];

function findTsc() {
  const candidates = [
    join(PKG_DIR, "node_modules", ".bin", "tsc"),
    join(PKG_DIR, "..", "..", "node_modules", ".bin", "tsc"),
    join(PKG_DIR, "..", "..", "site", "node_modules", ".bin", "tsc"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

rmSync(DIST_DIR, { recursive: true, force: true });
mkdirSync(DIST_CATALOGS_DIR, { recursive: true });
mkdirSync(DIST_STATIC_DIR, { recursive: true });

const tsc = findTsc();
if (tsc) {
  execFileSync(tsc, ["-p", join(PKG_DIR, "tsconfig.json")], {
    cwd: PKG_DIR,
    stdio: "inherit",
  });
} else {
  // Zero-dependency fallback using Node 22+ native TypeScript stripping.
  const { stripTypeScriptTypes } = await import("node:module");
  for (const file of readdirSync(SRC_DIR)) {
    if (!file.endsWith(".ts")) continue;
    const source = readFileSync(join(SRC_DIR, file), "utf8");
    const stripped = stripTypeScriptTypes(source, { mode: "strip" });
    writeFileSync(join(DIST_DIR, file.replace(/\.ts$/, ".js")), stripped, "utf8");
    // Emit clean TypeScript declarations directly from source (valid .d.ts fallback)
    writeFileSync(join(DIST_DIR, file.replace(/\.ts$/, ".d.ts")), buildFallbackDts(file), "utf8");
  }
}

for (const domain of DOMAINS) {
  const fileName = `${domain}.pt-br.json`;
  const srcPath = join(CATALOGS_DIR, fileName);
  if (!existsSync(srcPath)) {
    throw new Error(`Catálogo obrigatório ausente: ${srcPath}`);
  }
  const parsed = JSON.parse(readFileSync(srcPath, "utf8"));
  const formatted = `${JSON.stringify(parsed, null, 2)}\n`;
  writeFileSync(join(DIST_CATALOGS_DIR, fileName), formatted, "utf8");
  writeFileSync(
    join(DIST_CATALOGS_DIR, `${fileName}.d.ts`),
    `declare const catalog: Record<string, string>;\nexport default catalog;\n`,
    "utf8",
  );
}

// Build estático JSON para agi-coder-cli/ui
const agiCoderCatalog = JSON.parse(
  readFileSync(join(CATALOGS_DIR, "agi-coder.pt-br.json"), "utf8"),
);
const staticBundle = {
  locale: "pt-br",
  htmlLang: "pt-BR",
  domain: "agi-coder",
  messages: agiCoderCatalog,
};
writeFileSync(
  join(DIST_STATIC_DIR, "agi-coder.pt-br.json"),
  `${JSON.stringify(staticBundle, null, 2)}\n`,
  "utf8",
);

// Sincroniza o build estático JSON para agi-coder/crates/agi-coder-cli/ui/ se existir no monorepo
const agiCoderUiDir = resolve(
  PKG_DIR,
  "..",
  "..",
  "agi-coder",
  "crates",
  "agi-coder-cli",
  "ui",
);
if (existsSync(agiCoderUiDir)) {
  cpSync(
    join(DIST_STATIC_DIR, "agi-coder.pt-br.json"),
    join(agiCoderUiDir, "i18n.pt-br.json"),
  );
}

console.log(`@arkhe/i18n-pt-br build concluído (${DOMAINS.length} domínios).`);

function buildFallbackDts(file) {
  if (file === "glossary.ts") {
    return `export interface GlossaryEntry {
  readonly canonical: string;
  readonly avoid: readonly string[];
  readonly context: string;
}
export interface PtPtRule {
  readonly id: string;
  readonly pattern: RegExp;
  readonly preferred: string;
}
export interface GlossaryViolation {
  readonly key: string;
  readonly ruleId: string;
  readonly match: string;
  readonly preferred: string;
}
export declare const GLOSSARY: Readonly<Record<string, GlossaryEntry>>;
export declare const PT_PT_FORBIDDEN_RULES: readonly PtPtRule[];
export declare function findPtPtViolations(catalog: Readonly<Record<string, string>>): GlossaryViolation[];
`;
  }
  if (file === "index.ts") {
    return `export { GLOSSARY, PT_PT_FORBIDDEN_RULES, findPtPtViolations } from "./glossary.js";
export type { GlossaryEntry, GlossaryViolation, PtPtRule } from "./glossary.js";
export declare const DEFAULT_LOCALE = "pt-br";
export declare const DEFAULT_HTML_LANG = "pt-BR";
export declare const I18N_DOMAINS: readonly ["aegis", "site", "solana", "preflight", "melodic", "e02", "agi-coder"];
export type I18nDomain = (typeof I18N_DOMAINS)[number];
export type TranslationParams = Readonly<Record<string, string | number>>;
export type Catalog = Readonly<Record<string, string>>;
export declare function resolveLocale(tag: string | undefined | null, available: ReadonlySet<string>, fallback?: string): string;
export declare function documentLanguage(code: string, choices?: ReadonlyArray<{ code: string }>, locales?: Readonly<Record<string, unknown>>): string;
export declare function textDirection(lang: string): "ltr" | "rtl";
export declare function interpolate(template: string, params?: TranslationParams): string;
export declare function extractPlaceholders(value: string): string[];
export interface Translator<TCatalog extends Catalog = Catalog> {
  readonly locale: string;
  readonly htmlLang: string;
  readonly catalog: TCatalog;
  t<K extends keyof TCatalog & string>(key: K, params?: TranslationParams): string;
  has(key: string): key is keyof TCatalog & string;
}
export declare function createTranslator<TCatalog extends Catalog>(catalog: TCatalog, options?: { locale?: string; fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>> }): Translator<TCatalog>;
export declare function applyDocumentLanguage(locale?: string): string;
`;
  }
  if (file === "react.ts") {
    return `import type { Catalog, TranslationParams, Translator } from "./index.js";
export interface ReactI18nBinding<TCatalog extends Catalog> extends Translator<TCatalog> {
  useTranslations(): Translator<TCatalog>;
  syncDocumentLang(): string;
}
export declare function createReactI18n<TCatalog extends Catalog>(catalog: TCatalog, options?: { locale?: string; fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>> }): ReactI18nBinding<TCatalog>;
export type { Catalog, TranslationParams, Translator };
`;
  }
  if (file === "angular.ts") {
    return `import type { Catalog, TranslationParams, Translator } from "./index.js";
export interface AngularI18nAdapter<TCatalog extends Catalog> extends Translator<TCatalog> {
  translate<K extends keyof TCatalog & string>(key: K, params?: TranslationParams): string;
  syncDocumentLang(): string;
}
export declare function createAngularI18n<TCatalog extends Catalog>(catalog: TCatalog, options?: { locale?: string; fallbackCatalog?: Partial<Record<keyof TCatalog & string, string>> }): AngularI18nAdapter<TCatalog>;
export type { Catalog, TranslationParams, Translator };
`;
  }
  return `import type { Catalog, TranslationParams, Translator } from "./index.js";
export interface StaticI18nBundle<TCatalog extends Catalog = Catalog> {
  readonly locale: string;
  readonly htmlLang: string;
  readonly domain: string;
  readonly messages: TCatalog;
}
export declare function applyStaticDomTranslations(catalog: Catalog, root?: ParentNode, locale?: string): void;
export declare function createStaticTranslator<TCatalog extends Catalog>(bundle: StaticI18nBundle<TCatalog>): Translator<TCatalog>;
export { interpolate } from "./index.js";
export type { Catalog, TranslationParams, Translator };
`;
}
