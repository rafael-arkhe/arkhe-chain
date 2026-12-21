/**
 * Core @arkhe/i18n-kit engine:
 * - Deterministic HTML template rendering & runtime JSON bundle generation
 * - AST-based HTML validation & Stitch ingestion (parse5)
 * - Schema v1/v2 validation & dictionary-backed NLP pt-BR linguistic validation
 * - Automatic Stitch screen discovery (fails CI with exact uncovered file path)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  escapeHtml,
  extractStitchDocumentParts,
  extractTranslatableTemplate,
  extractVisibleTextAndAttrs,
  inspectHtmlLang,
  slugify,
} from "./ast.mjs";
import { createLinguisticValidator } from "./nlp.mjs";
import { validateCatalogSchema } from "./schema.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const PACKAGE_ROOT = path.resolve(__dirname, "..");
export const CANONICAL_GLOSSARY_PATH = path.join(PACKAGE_ROOT, "glossary", "ptbr-glossary.json");
export const CANONICAL_SCHEMA_PATH = path.join(PACKAGE_ROOT, "schema", "catalog.schema.json");

const LOCALE = "pt-BR";

export function canonicalize(value) {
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

export function writeDeterministicJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const text = `${JSON.stringify(canonicalize(data), null, 2)}\n`;
  fs.writeFileSync(filePath, text, "utf8");
}

export function loadJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

export function loadCanonicalGlossary() {
  return loadJson(CANONICAL_GLOSSARY_PATH);
}

export function loadCanonicalSchema() {
  return loadJson(CANONICAL_SCHEMA_PATH);
}

function collectStitchHtmlFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "upstream") {
      continue;
    }
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectStitchHtmlFiles(full, out);
    } else if (entry.isFile() && entry.name.toLowerCase() === "code.html") {
      out.push(full);
    }
  }
  return out;
}

/**
 * Discovers all Stitch `code.html` files in `manifest.stitchDiscoveryDirs` and
 * returns any file paths not registered in `manifest.targets`.
 */
export function findUnmanagedStitchScreens(repoRoot, manifest) {
  const discoveryDirs = manifest.stitchDiscoveryDirs || [];
  if (discoveryDirs.length === 0) return [];

  const registeredOutputs = new Set(
    (manifest.targets || []).map((t) => String(t.output).split(path.sep).join("/"))
  );

  const uncovered = [];
  for (const relDir of discoveryDirs) {
    const absDir = path.join(repoRoot, relDir);
    if (!fs.existsSync(absDir)) continue;
    const files = collectStitchHtmlFiles(absDir);
    for (const absFile of files) {
      const relFile = path.relative(repoRoot, absFile).split(path.sep).join("/");
      if (!registeredOutputs.has(relFile)) {
        uncovered.push(relFile);
      }
    }
  }

  return uncovered.sort();
}

export function validateRenderedHtml(relOutput, html, validator) {
  const errors = [];

  const { hasHtmlTag, lang } = inspectHtmlLang(html);
  if (!hasHtmlTag) {
    errors.push(`${relOutput}: missing <html> root element with lang="${LOCALE}"`);
  } else if (lang !== LOCALE) {
    errors.push(
      `${relOutput}: expected <html lang="${LOCALE}">, found ${lang ? `lang="${lang}"` : "no lang"}`
    );
  }

  const unresolved = html.match(
    /\{\{\s*(?:t|t_js|t_raw|locale|title|htmlAttrs|fontHref|themeConfig|extraHead|body)\b[^}]*\}\}/g
  );
  if (unresolved) {
    errors.push(`${relOutput}: unresolved template placeholder(s): ${unresolved.slice(0, 5).join(", ")}`);
  }

  // Glossary checks on rendered visible UI text (AST skips <script>, <style>, <svg>, <code>, <pre>, icons)
  const visible = extractVisibleTextAndAttrs(html);
  errors.push(
    ...validator.validateText(visible, relOutput, {
      kind: "ui",
      isTitle: false,
      checkEnglishNlp: false, // Key-level NLP checks run with exact keyMeta kind awareness
    })
  );

  return errors;
}

export function loadAllCatalogs(repoRoot, validator) {
  const catalogsDir = path.join(repoRoot, "i18n", "catalogs");
  const catalogs = new Map();
  const errors = [];

  if (!fs.existsSync(catalogsDir)) {
    return { catalogs, errors: [`Catalogs directory not found: ${catalogsDir}`] };
  }

  const files = fs
    .readdirSync(catalogsDir)
    .filter((f) => f.endsWith(`.${LOCALE}.json`))
    .sort();

  for (const file of files) {
    const fullPath = path.join(catalogsDir, file);
    const rel = path.relative(repoRoot, fullPath).split(path.sep).join("/");
    let data;
    try {
      data = loadJson(fullPath);
    } catch (err) {
      errors.push(`${rel}: invalid JSON (${err.message})`);
      continue;
    }

    errors.push(...validateCatalogSchema(rel, data));

    if (data && data.messages && typeof data.messages === "object") {
      const keyMeta = data.keyMeta && typeof data.keyMeta === "object" ? data.keyMeta : {};
      for (const [k, v] of Object.entries(data.messages)) {
        if (typeof v !== "string") continue;
        const kind = keyMeta[k]?.kind === "code" ? "code" : "ui";
        const isTitle = k.endsWith(".page_title");
        errors.push(
          ...validator.validateText(v, `${rel}[${k}]`, {
            kind,
            isTitle,
            checkEnglishNlp: true,
          })
        );
      }
      catalogs.set(data.domain, { filePath: fullPath, data });
    }
  }

  return { catalogs, errors };
}

function interpolateTemplate(templateText, mergedMessages, usedKeys, contextLabel, errors) {
  let rendered = templateText.replace(/\{\{\s*locale\s*\}\}/g, LOCALE);

  rendered = rendered.replace(/\{\{\s*(t|t_js|t_raw)\s+"([^"]+)"\s*\}\}/g, (_match, fn, key) => {
    if (!Object.prototype.hasOwnProperty.call(mergedMessages, key)) {
      errors.push(`${contextLabel}: missing translation key "${key}"`);
      return `{{MISSING:${key}}}`;
    }
    usedKeys.add(key);
    const value = mergedMessages[key];
    if (fn === "t_js") return JSON.stringify(value);
    if (fn === "t_raw") return value;
    return escapeHtml(value);
  });

  return rendered;
}

function renderTarget(i18nRoot, target, catalogs, stitchShell, themeCache, usedKeysByDomain, errors) {
  const merged = {};
  const keyToDomain = new Map();
  const themesDir = path.join(i18nRoot, "templates", "themes");

  for (const domain of target.catalogs || ["common"]) {
    const cat = catalogs.get(domain);
    if (!cat) {
      errors.push(`${target.output}: references missing catalog domain "${domain}"`);
      continue;
    }
    for (const [k, v] of Object.entries(cat.data.messages)) {
      merged[k] = v;
      keyToDomain.set(k, domain);
    }
  }

  const templatePath = path.join(i18nRoot, target.template);
  if (!fs.existsSync(templatePath)) {
    errors.push(`${target.output}: template not found at ${target.template}`);
    return null;
  }

  const usedKeys = new Set();
  const templateRaw = fs.readFileSync(templatePath, "utf8");
  const renderedBody = interpolateTemplate(templateRaw, merged, usedKeys, target.template, errors);

  let finalHtml;
  if (target.shell === "stitch") {
    if (!stitchShell) {
      errors.push(`${target.output}: stitch-shell.html not found`);
      return null;
    }
    const themeName = target.theme;
    if (!themeCache.has(themeName)) {
      const themePath = path.join(themesDir, `${themeName}.json`);
      if (!fs.existsSync(themePath)) {
        errors.push(`${target.output}: theme preset not found at templates/themes/${themeName}.json`);
        return null;
      }
      themeCache.set(themeName, JSON.stringify(canonicalize(loadJson(themePath)), null, 2));
    }

    let titleText = "";
    if (target.titleKey) {
      if (!Object.prototype.hasOwnProperty.call(merged, target.titleKey)) {
        errors.push(`${target.output}: missing titleKey "${target.titleKey}"`);
        titleText = `{{MISSING:${target.titleKey}}}`;
      } else {
        usedKeys.add(target.titleKey);
        titleText = escapeHtml(merged[target.titleKey]);
      }
    }

    const htmlAttrs = target.htmlAttrs ? ` ${target.htmlAttrs}` : "";
    const fontHref =
      target.fontHref ||
      "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;500;600;700&amp;display=swap";
    const extraHead = target.extraHead ? `${target.extraHead}\n` : "";

    finalHtml = stitchShell
      .replace("{{htmlAttrs}}", htmlAttrs)
      .replace("{{locale}}", LOCALE)
      .replace("{{title}}", titleText)
      .replace("{{fontHref}}", fontHref)
      .replace("{{themeConfig}}", themeCache.get(themeName))
      .replace("{{extraHead}}\n", extraHead)
      .replace("{{body}}", renderedBody.trimEnd());
  } else {
    finalHtml = renderedBody;
  }

  for (const k of usedKeys) {
    const dom = keyToDomain.get(k);
    if (dom) {
      if (!usedKeysByDomain.has(dom)) usedKeysByDomain.set(dom, new Set());
      usedKeysByDomain.get(dom).add(k);
    }
  }

  return finalHtml;
}

function renderBundle(bundle, catalogs, errors) {
  const merged = {};
  for (const domain of bundle.catalogs || []) {
    const cat = catalogs.get(domain);
    if (!cat) {
      errors.push(`${bundle.output}: references missing catalog domain "${domain}"`);
      continue;
    }
    for (const [k, v] of Object.entries(cat.data.messages)) {
      if (bundle.keyPrefixes && bundle.keyPrefixes.length > 0) {
        if (!bundle.keyPrefixes.some((p) => k.startsWith(p))) continue;
      }
      merged[k] = v;
    }
  }
  const payload = {
    schemaVersion: "1.0.0",
    locale: LOCALE,
    messages: canonicalize(merged),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

export function runBuildOrCheck({ repoRoot, isCheck = false, glossary = null }) {
  const i18nRoot = path.join(repoRoot, "i18n");
  const manifestPath = path.join(i18nRoot, "manifest.json");
  const stitchShellPath = path.join(i18nRoot, "templates", "base", "stitch-shell.html");

  if (!fs.existsSync(manifestPath)) {
    return {
      ok: false,
      errors: [`Manifest not found at ${manifestPath}`],
      renderedCount: 0,
      updatedCount: 0,
      driftCount: 0,
      catalogCount: 0,
      bundleCount: 0,
    };
  }

  const activeGlossary = glossary || loadCanonicalGlossary();
  const validator = createLinguisticValidator(activeGlossary);
  const manifest = loadJson(manifestPath);
  const stitchShell = fs.existsSync(stitchShellPath)
    ? fs.readFileSync(stitchShellPath, "utf8")
    : null;

  const { catalogs, errors } = loadAllCatalogs(repoRoot, validator);
  const themeCache = new Map();
  const usedKeysByDomain = new Map();

  // Check for unmanaged Stitch screens in configured discovery directories
  const uncoveredScreens = findUnmanagedStitchScreens(repoRoot, manifest);
  for (const relPath of uncoveredScreens) {
    errors.push(
      `Unmanaged Stitch screen not registered in i18n/manifest.json: ${relPath}`
    );
  }

  let renderedCount = 0;
  let updatedCount = 0;
  let driftCount = 0;

  for (const target of manifest.targets || []) {
    const rendered = renderTarget(
      i18nRoot,
      target,
      catalogs,
      stitchShell,
      themeCache,
      usedKeysByDomain,
      errors
    );
    if (rendered === null) continue;

    errors.push(...validateRenderedHtml(target.output, rendered, validator));

    const outPath = path.join(repoRoot, target.output);
    const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;
    renderedCount++;

    if (isCheck) {
      if (existing !== rendered) {
        driftCount++;
        errors.push(
          `${target.output}: drift detected between rendered template and committed HTML (run "arkhe-i18n build")`
        );
      }
    } else if (existing !== rendered) {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, "utf8");
      updatedCount++;
    }
  }

  for (const bundle of manifest.bundles || []) {
    const rendered = renderBundle(bundle, catalogs, errors);
    const outPath = path.join(repoRoot, bundle.output);
    const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;

    if (isCheck) {
      if (existing !== rendered) {
        driftCount++;
        errors.push(
          `${bundle.output}: drift detected in runtime JSON bundle (run "arkhe-i18n build")`
        );
      }
    } else if (existing !== rendered) {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, "utf8");
      updatedCount++;
    }
  }

  for (const domain of manifest.checkUnusedKeysDomains || []) {
    const cat = catalogs.get(domain);
    if (!cat) continue;
    const used = usedKeysByDomain.get(domain) || new Set();
    for (const key of Object.keys(cat.data.messages)) {
      if (!used.has(key)) {
        errors.push(`i18n/catalogs/${domain}.${LOCALE}.json: orphan/unused key "${key}"`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    renderedCount,
    updatedCount,
    driftCount,
    catalogCount: catalogs.size,
    bundleCount: (manifest.bundles || []).length,
  };
}

const MAX_STATIC_CONFIG_DEPTH = 64;
const FORBIDDEN_STATIC_CONFIG_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function tokenizeStaticTailwindConfig(code) {
  const tokens = [];
  const len = code.length;
  let i = 0;

  while (i < len) {
    const ch = code[i];

    // Whitespace
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Single-line comment
    if (ch === "/" && code[i + 1] === "/") {
      i += 2;
      while (i < len && code[i] !== "\n" && code[i] !== "\r") {
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && code[i + 1] === "*") {
      const endIdx = code.indexOf("*/", i + 2);
      if (endIdx === -1) {
        throw new Error(`Invalid tailwind-config script: unterminated block comment at offset ${i}`);
      }
      i = endIdx + 2;
      continue;
    }

    // Punctuation allowed in static tailwind.config = { ... } literals
    if (
      ch === "{" ||
      ch === "}" ||
      ch === "[" ||
      ch === "]" ||
      ch === ":" ||
      ch === "," ||
      ch === "=" ||
      ch === ";" ||
      ch === "-"
    ) {
      tokens.push({ type: "punct", value: ch, pos: i });
      i += 1;
      continue;
    }

    // Dot: either member dot in `tailwind.config` or leading decimal `.5`
    if (ch === ".") {
      if (i + 1 < len && code[i + 1] >= "0" && code[i + 1] <= "9") {
        // Fall through to number parser below
      } else {
        tokens.push({ type: "punct", value: ".", pos: i });
        i += 1;
        continue;
      }
    }

    // Single- or double-quoted string literal (rejects template literals)
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i += 1;
      let out = "";
      let closed = false;

      while (i < len) {
        const c = code[i];
        if (c === quote) {
          i += 1;
          closed = true;
          break;
        }
        if (c === "\n" || c === "\r") {
          throw new Error(`Invalid tailwind-config script: unterminated string literal at offset ${start}`);
        }
        if (c === "\\") {
          i += 1;
          if (i >= len) {
            throw new Error(`Invalid tailwind-config script: unterminated escape sequence at offset ${start}`);
          }
          const esc = code[i];
          if (esc === "n") {
            out += "\n";
            i += 1;
          } else if (esc === "r") {
            out += "\r";
            i += 1;
          } else if (esc === "t") {
            out += "\t";
            i += 1;
          } else if (esc === "b") {
            out += "\b";
            i += 1;
          } else if (esc === "f") {
            out += "\f";
            i += 1;
          } else if (esc === "v") {
            out += "\v";
            i += 1;
          } else if (esc === "0") {
            if (i + 1 < len && code[i + 1] >= "0" && code[i + 1] <= "9") {
              throw new Error(`Invalid tailwind-config script: octal escape sequence not allowed at offset ${i}`);
            }
            out += "\0";
            i += 1;
          } else if (esc === "\\" || esc === '"' || esc === "'" || esc === "/") {
            out += esc;
            i += 1;
          } else if (esc === "\n") {
            i += 1;
          } else if (esc === "\r") {
            i += code[i + 1] === "\n" ? 2 : 1;
          } else if (esc === "x") {
            const hex = code.slice(i + 1, i + 3);
            if (!/^[0-9a-fA-F]{2}$/.test(hex)) {
              throw new Error(`Invalid tailwind-config script: invalid hex escape at offset ${i}`);
            }
            out += String.fromCharCode(parseInt(hex, 16));
            i += 3;
          } else if (esc === "u") {
            if (code[i + 1] === "{") {
              const closeBrace = code.indexOf("}", i + 2);
              if (closeBrace === -1) {
                throw new Error(`Invalid tailwind-config script: unterminated unicode escape at offset ${i}`);
              }
              const hex = code.slice(i + 2, closeBrace);
              if (!/^[0-9a-fA-F]+$/.test(hex)) {
                throw new Error(`Invalid tailwind-config script: invalid unicode escape at offset ${i}`);
              }
              const cp = parseInt(hex, 16);
              if (cp > 0x10ffff) {
                throw new Error(`Invalid tailwind-config script: unicode code point out of range at offset ${i}`);
              }
              out += String.fromCodePoint(cp);
              i = closeBrace + 1;
            } else {
              const hex = code.slice(i + 1, i + 5);
              if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
                throw new Error(`Invalid tailwind-config script: invalid unicode escape at offset ${i}`);
              }
              out += String.fromCharCode(parseInt(hex, 16));
              i += 5;
            }
          } else {
            out += esc;
            i += 1;
          }
        } else {
          out += c;
          i += 1;
        }
      }

      if (!closed) {
        throw new Error(`Invalid tailwind-config script: unterminated string literal at offset ${start}`);
      }
      tokens.push({ type: "string", value: out, pos: start });
      continue;
    }

    // Decimal numeric literal
    if ((ch >= "0" && ch <= "9") || ch === ".") {
      const slice = code.slice(i);
      const match = slice.match(/^(?:(?:0|[1-9][0-9]*)(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?/);
      if (!match) {
        throw new Error(`Invalid tailwind-config script: invalid numeric literal at offset ${i}`);
      }
      const raw = match[0];
      const nextChar = code[i + raw.length];
      if (nextChar && /[A-Za-z0-9_$]/.test(nextChar)) {
        throw new Error(`Invalid tailwind-config script: invalid numeric literal "${raw}${nextChar}" at offset ${i}`);
      }
      const num = Number(raw);
      if (!Number.isFinite(num)) {
        throw new Error(`Invalid tailwind-config script: non-finite numeric literal "${raw}" at offset ${i}`);
      }
      tokens.push({ type: "number", value: num, pos: i });
      i += raw.length;
      continue;
    }

    // Identifier (used only for `tailwind`, `config`, object property keys, and `true`/`false`/`null`)
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < len && /[A-Za-z0-9_$]/.test(code[i])) {
        i += 1;
      }
      tokens.push({ type: "ident", value: code.slice(start, i), pos: start });
      continue;
    }

    throw new Error(`Invalid tailwind-config script: disallowed token "${ch}" at offset ${i}`);
  }

  return tokens;
}

/**
 * Analisa estaticamente o conteúdo de `<script id="tailwind-config">` em modo fail-closed.
 *
 * Aceita exclusivamente uma única atribuição `tailwind.config = { ... }` (com ponto e vírgula
 * opcional e comentários) contendo apenas literais JSON/JS seguros: objetos planos, arrays,
 * strings, números finitos, booleanos e `null`.
 *
 * Rejeita com `Error` qualquer construção não-literal ou executável (`CallExpression`,
 * `NewExpression`, `FunctionExpression`, funções seta, template literals, acesso a
 * `process`/`globalThis` ou instruções adicionais).
 *
 * @param {string} code Conteúdo textual do bloco `<script id="tailwind-config">`.
 * @returns {Record<string, unknown>} Objeto plano serializável correspondente a `tailwind.config`.
 */
export function parseStaticTailwindConfig(code) {
  if (typeof code !== "string") {
    throw new Error("Invalid tailwind-config script: expected string input");
  }

  const tokens = tokenizeStaticTailwindConfig(code);
  let pos = 0;

  function peek() {
    return tokens[pos];
  }

  function consume() {
    return tokens[pos++];
  }

  function expectIdent(expected) {
    const tok = consume();
    if (!tok || tok.type !== "ident" || tok.value !== expected) {
      throw new Error(
        `Invalid tailwind-config script: expected "${expected}", got "${tok ? tok.value : "EOF"}"`
      );
    }
  }

  function expectPunct(expected) {
    const tok = consume();
    if (!tok || tok.type !== "punct" || tok.value !== expected) {
      throw new Error(
        `Invalid tailwind-config script: expected "${expected}", got "${tok ? tok.value : "EOF"}"`
      );
    }
  }

  function parseObject(depth) {
    if (depth > MAX_STATIC_CONFIG_DEPTH) {
      throw new Error("Invalid tailwind-config script: maximum nesting depth exceeded");
    }
    expectPunct("{");
    const obj = {};

    while (true) {
      const next = peek();
      if (!next) {
        throw new Error('Invalid tailwind-config script: unterminated object literal (expected "}")');
      }
      if (next.type === "punct" && next.value === "}") {
        consume();
        return obj;
      }

      const keyTok = consume();
      let key;
      if (keyTok.type === "string" || keyTok.type === "ident") {
        key = keyTok.value;
      } else if (keyTok.type === "number") {
        key = String(keyTok.value);
      } else {
        throw new Error(
          `Invalid tailwind-config script: invalid object property key "${keyTok.value}" at offset ${keyTok.pos}`
        );
      }

      if (FORBIDDEN_STATIC_CONFIG_KEYS.has(key)) {
        throw new Error(`Invalid tailwind-config script: disallowed property key "${key}"`);
      }

      expectPunct(":");
      const val = parseValue(depth + 1);
      Object.defineProperty(obj, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      const sep = peek();
      if (sep && sep.type === "punct" && sep.value === ",") {
        consume();
        continue;
      }
      if (sep && sep.type === "punct" && sep.value === "}") {
        consume();
        return obj;
      }
      throw new Error(
        `Invalid tailwind-config script: expected "," or "}" in object literal, got "${sep ? sep.value : "EOF"}"`
      );
    }
  }

  function parseArray(depth) {
    if (depth > MAX_STATIC_CONFIG_DEPTH) {
      throw new Error("Invalid tailwind-config script: maximum nesting depth exceeded");
    }
    expectPunct("[");
    const arr = [];

    while (true) {
      const next = peek();
      if (!next) {
        throw new Error('Invalid tailwind-config script: unterminated array literal (expected "]")');
      }
      if (next.type === "punct" && next.value === "]") {
        consume();
        return arr;
      }

      arr.push(parseValue(depth + 1));

      const sep = peek();
      if (sep && sep.type === "punct" && sep.value === ",") {
        consume();
        continue;
      }
      if (sep && sep.type === "punct" && sep.value === "]") {
        consume();
        return arr;
      }
      throw new Error(
        `Invalid tailwind-config script: expected "," or "]" in array literal, got "${sep ? sep.value : "EOF"}"`
      );
    }
  }

  function parseValue(depth) {
    if (depth > MAX_STATIC_CONFIG_DEPTH) {
      throw new Error("Invalid tailwind-config script: maximum nesting depth exceeded");
    }
    const tok = peek();
    if (!tok) {
      throw new Error("Invalid tailwind-config script: unexpected end of input while parsing value");
    }

    if (tok.type === "punct" && tok.value === "{") {
      return parseObject(depth);
    }
    if (tok.type === "punct" && tok.value === "[") {
      return parseArray(depth);
    }
    if (tok.type === "string" || tok.type === "number") {
      consume();
      return tok.value;
    }
    if (tok.type === "punct" && tok.value === "-") {
      consume();
      const numTok = consume();
      if (!numTok || numTok.type !== "number") {
        throw new Error(
          `Invalid tailwind-config script: expected numeric literal after "-", got "${numTok ? numTok.value : "EOF"}"`
        );
      }
      return -numTok.value;
    }
    if (tok.type === "ident") {
      consume();
      if (tok.value === "true") return true;
      if (tok.value === "false") return false;
      if (tok.value === "null") return null;
      throw new Error(
        `Invalid tailwind-config script: disallowed non-literal identifier "${tok.value}" at offset ${tok.pos}`
      );
    }

    throw new Error(
      `Invalid tailwind-config script: unexpected token "${tok.value}" at offset ${tok.pos}`
    );
  }

  expectIdent("tailwind");
  expectPunct(".");
  expectIdent("config");
  expectPunct("=");

  const rhsStart = peek();
  if (!rhsStart || rhsStart.type !== "punct" || rhsStart.value !== "{") {
    throw new Error(
      `Invalid tailwind-config script: tailwind.config must be assigned an object literal, got "${rhsStart ? rhsStart.value : "EOF"}"`
    );
  }

  const config = parseObject(0);

  if (peek() && peek().type === "punct" && peek().value === ";") {
    consume();
  }

  if (pos !== tokens.length) {
    const trailing = tokens[pos];
    throw new Error(
      `Invalid tailwind-config script: unexpected trailing token "${trailing.value}" at offset ${trailing.pos}`
    );
  }

  return config;
}

function ensureThemePreset(themesDir, domain, twConfigObj) {
  const canon = canonicalize(twConfigObj);
  const canonJson = JSON.stringify(canon);
  const hash = crypto.createHash("sha256").update(canonJson).digest("hex").slice(0, 8);

  fs.mkdirSync(themesDir, { recursive: true });
  for (const file of fs.readdirSync(themesDir).filter((f) => f.endsWith(".json")).sort()) {
    const existing = JSON.stringify(canonicalize(loadJson(path.join(themesDir, file))));
    if (existing === canonJson) {
      return file.replace(/\.json$/, "");
    }
  }

  const presetName = `${domain}-${hash}`;
  writeDeterministicJson(path.join(themesDir, `${presetName}.json`), canon);
  return presetName;
}

export function ingestStitchScreen({ repoRoot, filePath, domain, screen, outputRel = null }) {
  const i18nRoot = path.join(repoRoot, "i18n");
  const catalogsDir = path.join(i18nRoot, "catalogs");
  const themesDir = path.join(i18nRoot, "templates", "themes");
  const manifestPath = path.join(i18nRoot, "manifest.json");

  const absFile = path.resolve(repoRoot, filePath);
  const resolvedOutputRel = (
    outputRel || path.relative(repoRoot, absFile)
  )
    .split(path.sep)
    .join("/");

  const rawHtml = fs.readFileSync(absFile, "utf8");
  const { rawHtmlAttrs, titleText, fontHref, tailwindConfigCode, extraHead, bodyHtml } =
    extractStitchDocumentParts(rawHtml);

  if (!tailwindConfigCode) {
    throw new Error(`No <script id="tailwind-config"> found in ${filePath}`);
  }
  const twConfigObj = parseStaticTailwindConfig(tailwindConfigCode);
  const themeName = ensureThemePreset(themesDir, domain, twConfigObj);

  // Load common catalog for value->key deduplication
  const commonCatalogPath = path.join(catalogsDir, `common.${LOCALE}.json`);
  const commonCatalog = fs.existsSync(commonCatalogPath) ? loadJson(commonCatalogPath) : { messages: {} };
  const commonValueToKey = new Map();
  for (const [k, v] of Object.entries(commonCatalog.messages || {})) {
    if (!commonValueToKey.has(v)) commonValueToKey.set(v, k);
  }

  // Load or init domain catalog (schema v2.0.0)
  const domainCatalogPath = path.join(catalogsDir, `${domain}.${LOCALE}.json`);
  const domainCatalog = fs.existsSync(domainCatalogPath)
    ? loadJson(domainCatalogPath)
    : {
        schemaVersion: "2.0.0",
        locale: LOCALE,
        domain,
        description: `Catálogo pt-BR do domínio ${domain}.`,
        keyMeta: {},
        messages: {},
      };

  domainCatalog.schemaVersion = "2.0.0";
  if (!domainCatalog.keyMeta) domainCatalog.keyMeta = {};

  const screenSlug = slugify(screen, 48);
  const screenPrefix = `${domain.replace(/-/g, "_")}.${screenSlug}`;

  // Register title key
  let titleKey;
  if (commonValueToKey.has(titleText)) {
    titleKey = commonValueToKey.get(titleText);
  } else {
    titleKey = `${screenPrefix}.page_title`;
    domainCatalog.messages[titleKey] = titleText;
  }

  // Extract body template via parse5 AST
  const tplBody = extractTranslatableTemplate(
    bodyHtml,
    screenPrefix,
    commonValueToKey,
    domainCatalog.messages,
    domainCatalog.keyMeta
  );

  const relTplPath = path.posix.join("templates", domain, `${screenSlug}.tpl.html`);
  const absTplPath = path.join(i18nRoot, relTplPath);
  fs.mkdirSync(path.dirname(absTplPath), { recursive: true });
  fs.writeFileSync(absTplPath, `${tplBody}\n`, "utf8");

  if (Object.keys(domainCatalog.keyMeta).length === 0) {
    delete domainCatalog.keyMeta;
  }
  writeDeterministicJson(domainCatalogPath, domainCatalog);

  // Update manifest
  const manifest = fs.existsSync(manifestPath)
    ? loadJson(manifestPath)
    : {
        schemaVersion: "1.0.0",
        locale: LOCALE,
        checkUnusedKeysDomains: [],
        stitchDiscoveryDirs: [],
        targets: [],
        bundles: [],
      };

  const entry = {
    id: `${domain}:${screenSlug}`,
    shell: "stitch",
    template: relTplPath,
    output: resolvedOutputRel,
    catalogs: ["common", domain],
    theme: themeName,
    titleKey,
    htmlAttrs: rawHtmlAttrs,
    fontHref,
    ...(extraHead ? { extraHead } : {}),
  };

  const existingIdx = manifest.targets.findIndex((t) => t.output === resolvedOutputRel);
  if (existingIdx >= 0) {
    manifest.targets[existingIdx] = entry;
  } else {
    manifest.targets.push(entry);
  }
  manifest.targets.sort((a, b) => a.output.localeCompare(b.output));
  if (!manifest.checkUnusedKeysDomains.includes(domain)) {
    manifest.checkUnusedKeysDomains.push(domain);
    manifest.checkUnusedKeysDomains.sort();
  }

  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  return {
    output: resolvedOutputRel,
    template: relTplPath,
    theme: themeName,
    titleKey,
  };
}
