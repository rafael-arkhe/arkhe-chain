/**
 * Automatic catalog migration from schema 1.0.0 -> 2.0.0.
 *
 * Uses `parse5` AST over all templates in `i18n/templates/` to identify keys
 * rendered inside <code>, <pre>, <kbd>, or <samp> tags, plus structural code/CLI
 * syntax detection (Rust/Python/C/shell commands, code comments, function
 * signatures) so existing catalogs with thousands of keys migrate
 * deterministically without manual editing.
 */

import fs from "node:fs";
import path from "node:path";
import { findTemplateCodeKeys } from "./ast.mjs";

const LOCALE = "pt-BR";

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalize(value[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Detects unmistakable source-code or CLI command snippets that were previously
 * extracted from syntax-highlighted <span>/<div> code viewers before AST
 * separation existed.
 */
export function isCodeOrCliValue(text) {
  const s = String(text).trim();
  if (!s) return false;

  // Shell / CLI prompt commands
  if (/^(?:\$|#|>>>)\s+\S+/.test(s)) return true;
  if (/^(?:arkhe-[a-z0-9-]+|cargo|rustc|python3?|pytest|mypy|nix|git|docker|kubectl|curl|openssl|cosign|rekor-cli|diffoscope|tar|zstd|sha256sum|pnpm|npm|node)\s+[-a-z0-9_./]/i.test(s)) {
    return true;
  }

  // Rust / C / Python / SQL / JSON syntax lines
  if (/^(?:pub\s+)?(?:async\s+)?(?:fn|struct|enum|impl|trait|use|mod|const|let|mut|static|type|extern|unsafe|match|where|crate)\s+[a-zA-Z_#]/.test(s)) {
    return true;
  }
  if (/^(?:#include|#define|#ifndef|#ifdef|#endif|typedef\s+struct|int32_t|uint8_t|uint32_t|uint64_t|size_t|const\s+uint|void\s*\*|extern\s+"C")/.test(s)) {
    return true;
  }
  if (/^(?:def|class|from|import|async\s+def|@dataclass|@overload|return\s+|raise\s+|assert\s+|ctypes\.)/.test(s)) {
    return true;
  }
  if (/^(?:CREATE\s+(?:TABLE|TRIGGER|INDEX|FUNCTION)|SELECT\s+|INSERT\s+INTO|BEFORE\s+(?:UPDATE|DELETE)|RAISE\s+EXCEPTION|BEGIN;|END;)/i.test(s)) {
    return true;
  }

  // Code comments and docblocks (// ..., # ..., /* ..., * @brief ..., * ...)
  if (/^(?:\/\/|\/\*|\*\/|\*\s+|"""|'''|#\s+[a-zA-Z0-9_])/.test(s)) return true;

  // Compiler, test runner, and terminal log outputs
  if (/^(?:Compiling\s+\S+|Finished\s+(?:test|dev|release)\s+|Running\s+unittests|test\s+result:\s+(?:ok|FAILED)\.|0\s+warnings,\s+0\s+errors\s+generated|rejected\s+as\s+expected\s+\[|\[(?:INFO|WARN|ERROR|ERR|DEBUG|TRACE|OK|PASS|FAIL|RESULT|PARITY\s+PASS|GATE-\d+|RUST|PYTHON|C-ABI|✖|✔|✓)\])/i.test(s)) {
    return true;
  }

  // Rust / Python / C code fragments (multiline or containing code operators/delimiters)
  if (/(?:::[a-zA-Z_]|=>\s*|\.[a-z_]+\([^)]*\)|#\[(?:derive|repr|cfg|allow|test)|Vec<|Result<|Option<|Cbor::|Gate\dError::|MetaValue::|std::|ctypes\.|pathlib\.|__[a-z]+__)/.test(s)) {
    return true;
  }
  if (/^[)}\]!_&*]+\s*[a-zA-Z0-9_(]/.test(s) && /[;{}()[\]=<>]/.test(s)) return true;
  if (/^"[_a-zA-Z0-9.:@/-]+"$/.test(s)) return true;
  if (/^_[a-zA-Z0-9_]+$/.test(s)) return true;
  if (/^(?:ARCH|TARGET|TRIPLE):\s*[a-z0-9_-]+-[a-z0-9_-]+/i.test(s)) return true;

  // Function calls / attribute assignments / JSON key-value lines with code punctuation
  if (/^[a-zA-Z_][a-zA-Z0-9_:.-]*\([^)]*\)\s*(?:->|;|\{|=>)?$/.test(s)) return true;
  if (/^"[a-zA-Z0-9_.:@/-]+"\s*:\s*/.test(s)) return true;
  if (/^(?:let|const|var|self\.|arkhe_)[a-zA-Z0-9_.\s]*=\s*.+;?$/.test(s)) return true;
  if (/^[a-zA-Z_][a-zA-Z0-9_]*\s*=\s*[^\s].*$/.test(s) && !/\s{2,}/.test(s)) return true;
  if (/^#\[[a-zA-Z0-9_(),\s=":-]+\]$/.test(s)) return true; // Rust attributes #[repr(C)]
  if (/^(?:Ok|Err|Some|None)\([^)]*\)/.test(s)) return true;

  // File paths with extensions (e.g. crates/arkhe-verify/src/lib.rs, include/arkhe_verify.h)
  if (/^[a-zA-Z0-9_./-]+\/[a-zA-Z0-9_.-]+\.(?:rs|py|pyi|h|c|cpp|ts|tsx|js|mjs|json|toml|yaml|yml|sql|sh|nix|zst|tar|sig|pem|der|arkhe|spdm|attest|gguf|wasm|cbor)$/i.test(s)) {
    return true;
  }

  return false;
}

function collectTemplateFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTemplateFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith(".tpl.html")) {
      out.push(full);
    }
  }
  return out;
}

export function migrateCatalogsToV2(repoRoot, options = {}) {
  const { write = false } = options;
  const i18nRoot = path.join(repoRoot, "i18n");
  const catalogsDir = path.join(i18nRoot, "catalogs");
  const templatesDir = path.join(i18nRoot, "templates");

  if (!fs.existsSync(catalogsDir)) {
    throw new Error(`Catalogs directory not found: ${catalogsDir}`);
  }

  // 1. Scan all templates via parse5 AST to find keys inside <code>/<pre>/<kbd>/<samp>
  const astCodeKeys = new Map();
  for (const tplFile of collectTemplateFiles(templatesDir)) {
    const html = fs.readFileSync(tplFile, "utf8");
    const found = findTemplateCodeKeys(html);
    for (const [k, tag] of found.entries()) {
      if (!astCodeKeys.has(k)) astCodeKeys.set(k, tag);
    }
  }

  const files = fs
    .readdirSync(catalogsDir)
    .filter((f) => f.endsWith(`.${LOCALE}.json`))
    .sort();

  const summary = [];

  for (const file of files) {
    const fullPath = path.join(catalogsDir, file);
    const catalog = JSON.parse(fs.readFileSync(fullPath, "utf8"));
    const existingMeta = catalog.keyMeta && typeof catalog.keyMeta === "object" ? { ...catalog.keyMeta } : {};

    let codeKeyCount = 0;
    const nextKeyMeta = {};

    for (const [key, val] of Object.entries(catalog.messages || {})) {
      // Never mark page_title as code
      if (key.endsWith(".page_title")) {
        if (existingMeta[key]?.kind === "ui") {
          nextKeyMeta[key] = existingMeta[key];
        }
        continue;
      }

      if (existingMeta[key]) {
        nextKeyMeta[key] = existingMeta[key];
        if (existingMeta[key].kind === "code") codeKeyCount++;
        continue;
      }

      if (astCodeKeys.has(key)) {
        nextKeyMeta[key] = { kind: "code", sourceTag: astCodeKeys.get(key) };
        codeKeyCount++;
      } else if (isCodeOrCliValue(val)) {
        nextKeyMeta[key] = { kind: "code", sourceTag: "code-snippet" };
        codeKeyCount++;
      }
    }

    const migrated = {
      schemaVersion: "2.0.0",
      locale: catalog.locale,
      domain: catalog.domain,
      ...(catalog.description ? { description: catalog.description } : {}),
      ...(Object.keys(nextKeyMeta).length > 0 ? { keyMeta: canonicalize(nextKeyMeta) } : {}),
      messages: canonicalize(catalog.messages),
    };

    if (write) {
      fs.writeFileSync(fullPath, `${JSON.stringify(migrated, null, 2)}\n`, "utf8");
    }

    summary.push({
      file: path.relative(repoRoot, fullPath),
      totalKeys: Object.keys(catalog.messages || {}).length,
      codeKeys: codeKeyCount,
      uiKeys: Object.keys(catalog.messages || {}).length - codeKeyCount,
    });
  }

  return summary;
}
