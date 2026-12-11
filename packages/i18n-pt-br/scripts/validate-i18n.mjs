import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  I18N_DOMAINS,
  extractPlaceholders,
  findPtPtViolations,
} from "../dist/index.js";

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CATALOGS_DIR = join(PKG_DIR, "catalogs");
const REPO_ROOT = resolve(PKG_DIR, "..", "..");

const problems = [];

function sameList(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

const loaded = new Map();

for (const domain of I18N_DOMAINS) {
  const path = join(CATALOGS_DIR, `${domain}.pt-br.json`);
  if (!existsSync(path)) {
    problems.push(`[${domain}] arquivo de catálogo ausente: ${path}`);
    continue;
  }
  const catalog = readJson(path);
  loaded.set(domain, catalog);

  const entries = Object.entries(catalog);
  if (entries.length === 0) {
    problems.push(`[${domain}] catálogo vazio`);
    continue;
  }

  for (const [key, value] of entries) {
    if (!key.trim()) {
      problems.push(`[${domain}] chave vazia encontrada`);
    }
    if (typeof value !== "string" || !value.trim()) {
      problems.push(`[${domain}] ${key}: tradução deve ser uma string não vazia`);
    }
  }

  for (const violation of findPtPtViolations(catalog)) {
    problems.push(
      `[${domain}] ${violation.key}: termo pt-PT detectado ("${violation.match}") -> usar "${violation.preferred}"`,
    );
  }
}

// Validação de 100% de completude e placeholders do domínio aegis contra en.json do console
const aegisEnPath = join(
  REPO_ROOT,
  "aegis-main",
  "aegis-main",
  "apps",
  "console",
  "src",
  "locales",
  "en.json",
);
const aegisPtBrPath = join(
  REPO_ROOT,
  "aegis-main",
  "aegis-main",
  "apps",
  "console",
  "src",
  "locales",
  "pt-br.json",
);

if (existsSync(aegisEnPath) && loaded.has("aegis")) {
  const enCatalog = readJson(aegisEnPath);
  const aegisCatalog = loaded.get("aegis");

  for (const [key, enVal] of Object.entries(enCatalog)) {
    if (!Object.hasOwn(aegisCatalog, key)) {
      problems.push(`[aegis] chave ausente no catálogo pt-BR: ${key}`);
      continue;
    }
    const expected = extractPlaceholders(enVal);
    const actual = extractPlaceholders(aegisCatalog[key]);
    if (!sameList(expected, actual)) {
      problems.push(
        `[aegis] ${key}: placeholders divergentes (esperado ${JSON.stringify(expected)}, recebido ${JSON.stringify(actual)})`,
      );
    }
  }

  for (const key of Object.keys(aegisCatalog)) {
    if (!Object.hasOwn(enCatalog, key) && !key.startsWith("workspaceAccess.")) {
      problems.push(`[aegis] chave extra não presente em en.json: ${key}`);
    }
  }

  if (existsSync(aegisPtBrPath)) {
    const consolePtBr = readJson(aegisPtBrPath);
    for (const key of Object.keys(enCatalog)) {
      if (!Object.hasOwn(consolePtBr, key)) {
        problems.push(`[aegis-console] chave ausente em src/locales/pt-br.json: ${key}`);
      }
    }
    for (const violation of findPtPtViolations(consolePtBr)) {
      problems.push(
        `[aegis-console] ${violation.key}: termo pt-PT detectado ("${violation.match}") -> usar "${violation.preferred}"`,
      );
    }
  }
}

if (problems.length > 0) {
  console.error(`Falha na validação @arkhe/i18n-pt-br (${problems.length} problemas):`);
  for (const problem of problems.slice(0, 50)) {
    console.error(`  - ${problem}`);
  }
  if (problems.length > 50) {
    console.error(`  ... e mais ${problems.length - 50} problemas.`);
  }
  process.exit(1);
}

console.log(
  `Validação @arkhe/i18n-pt-br aprovada: ${I18N_DOMAINS.length} domínios, 100% pt-BR, placeholders íntegros e 0 regressões pt-PT.`,
);
