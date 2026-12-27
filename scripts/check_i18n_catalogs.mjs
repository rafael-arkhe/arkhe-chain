#!/usr/bin/env node
/**
 * CI validator for Arkhe i18n catalogs (pt-BR default + en-US).
 * Zero external dependencies (Node.js built-ins only).
 *
 * Validates:
 *   1. Both pt-BR.json and en-US.json exist and are valid flat JSON string maps.
 *   2. 100% key parity between pt-BR.json and en-US.json.
 *   3. No empty values and 100% placeholder parity ({var}) between locales.
 *   4. Zero forbidden pt-PT terms in pt-BR.json.
 *   5. Every catalog key referenced in source files exists in both catalogs.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const CATALOG_DIRS = [
  "kernel/arkhe-l10n/locales",
];

const SOURCE_DIRS = [
  "kernel/arkhe-chain/src",
  "src",
];

const FORBIDDEN_PT_PT_TERMS = {
  consola: "console",
  consolas: "consoles",
  paragem: "parada",
  paragens: "paradas",
  "ecrã": "tela",
  "ecrãs": "telas",
  registo: "registro",
  registos: "registros",
  artefacto: "artefato",
  artefactos: "artefatos",
  ficheiro: "arquivo",
  ficheiros: "arquivos",
  utilizador: "usuário",
  utilizadores: "usuários",
  "secção": "seção",
  "secções": "seções",
  "acção": "ação",
  "acções": "ações",
  "actualização": "atualização",
  "actualizações": "atualizações",
  actualizar: "atualizar",
  "canónico": "canônico",
  "canónica": "canônica",
  "monotónico": "monotônico",
  "monotónica": "monotônica",
  descodificado: "decodificado",
  descodificados: "decodificados",
  "de facto": "de fato",
  controlo: "controle",
  controlos: "controles",
  registado: "registrado",
  registada: "registrada",
};

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractPlaceholders(str) {
  const matches = str.match(/\{[a-zA-Z0-9_]+\}/g) || [];
  return [...new Set(matches)].sort();
}

function collectSourceFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(rs|ts|tsx|js|mjs|py)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractReferencedKeys(source) {
  const keys = new Set();
  const patterns = [
    /\barkhe_l10n::(?:t|t_fmt)\(\s*"([^"]+)"/g,
    /\barkhe_l10n::(?:t_for|t_fmt_for)\(\s*[^,]+,\s*"([^"]+)"/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(source)) !== null) {
      keys.add(m[1]);
    }
  }
  return keys;
}

const CANONICAL_TAU_LABELS = new Set([
  "CONFIRMADO",
  "REPORTADO",
  "DERIVADO",
  "HIPÓTESE",
  "NÃO ENCONTRADO",
]);

const INLINE_TAU_LABEL_RE =
  /τ\s*:\s*([A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*(?:\s+[A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*)*)/g;

function main() {
  const errors = [];
  const allKeys = new Set();

  for (const relDir of CATALOG_DIRS) {
    const ptPath = path.join(REPO_ROOT, relDir, "pt-BR.json");
    const enPath = path.join(REPO_ROOT, relDir, "en-US.json");

    if (!fs.existsSync(ptPath)) {
      errors.push(`Missing pt-BR catalog: ${relDir}/pt-BR.json`);
      continue;
    }
    if (!fs.existsSync(enPath)) {
      errors.push(`Missing en-US catalog: ${relDir}/en-US.json`);
      continue;
    }

    const pt = JSON.parse(fs.readFileSync(ptPath, "utf8"));
    const en = JSON.parse(fs.readFileSync(enPath, "utf8"));

    const ptKeys = Object.keys(pt).sort();
    const enKeys = Object.keys(en).sort();

    for (const k of ptKeys) {
      allKeys.add(k);
      if (!(k in en)) {
        errors.push(`[${relDir}] Key "${k}" present in pt-BR.json but missing in en-US.json`);
      }
    }
    for (const k of enKeys) {
      if (!(k in pt)) {
        errors.push(`[${relDir}] Key "${k}" present in en-US.json but missing in pt-BR.json`);
      }
    }

    for (const k of ptKeys) {
      if (!(k in en)) continue;
      if (typeof pt[k] !== "string" || pt[k].trim() === "") {
        errors.push(`[${relDir}] Empty pt-BR value for "${k}"`);
      }
      if (typeof en[k] !== "string" || en[k].trim() === "") {
        errors.push(`[${relDir}] Empty en-US value for "${k}"`);
      }

      const ptPh = extractPlaceholders(pt[k]);
      const enPh = extractPlaceholders(en[k]);
      if (JSON.stringify(ptPh) !== JSON.stringify(enPh)) {
        errors.push(
          `[${relDir}] Placeholder mismatch for "${k}": pt-BR=${JSON.stringify(ptPh)} vs en-US=${JSON.stringify(enPh)}`
        );
      }

      for (const [term, replacement] of Object.entries(FORBIDDEN_PT_PT_TERMS)) {
        const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "iu");
        const m = re.exec(pt[k]);
        if (m) {
          errors.push(
            `[${relDir}] Forbidden pt-PT term "${m[0]}" in pt-BR key "${k}"; use "${replacement}"`
          );
        }
      }
    }
  }

  for (const relDir of SOURCE_DIRS) {
    for (const filePath of collectSourceFiles(path.join(REPO_ROOT, relDir))) {
      const content = fs.readFileSync(filePath, "utf8");
      for (const key of extractReferencedKeys(content)) {
        if (!allKeys.has(key)) {
          errors.push(
            `[${path.relative(REPO_ROOT, filePath)}] Referenced i18n key "${key}" does not exist in catalogs`
          );
        }
      }
    }
  }

  const stitchCockpitPath = path.join(REPO_ROOT, "i18n", "catalogs", "stitch-cockpit.pt-BR.json");
  if (fs.existsSync(stitchCockpitPath)) {
    const raw = fs.readFileSync(stitchCockpitPath, "utf8");
    for (const forbidden of ["CONSCIÊNCIA: Fail-Closed Estrito", "[CONFIRMED]", "MMR CONFIRMED"]) {
      if (raw.includes(forbidden)) {
        errors.push(
          `[i18n/catalogs/stitch-cockpit.pt-BR.json] Forbidden string "${forbidden}" must not reappear`
        );
      }
    }
    const stitchCatalog = JSON.parse(raw);
    const stitchMessages = stitchCatalog.messages ?? {};
    for (const [key, value] of Object.entries(stitchMessages)) {
      if (typeof value !== "string") continue;
      for (const match of value.matchAll(INLINE_TAU_LABEL_RE)) {
        const candidate = match[1].trim();
        if (!CANONICAL_TAU_LABELS.has(candidate)) {
          errors.push(
            `[i18n/catalogs/stitch-cockpit.pt-BR.json] Key "${key}" contains non-canonical τ label "${candidate}"; use only canonicalTauLabels (CONFIRMADO, REPORTADO, DERIVADO, HIPÓTESE, NÃO ENCONTRADO)`
          );
        }
      }
    }
  }

  if (errors.length > 0) {
    console.error(`i18n catalog check FAILED with ${errors.length} error(s):`);
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `i18n catalog check PASSED: ${allKeys.size} key(s) verified with 100% pt-BR/en-US parity and 0 pt-PT terms.`
  );
}

main();
