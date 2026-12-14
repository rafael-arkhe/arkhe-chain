#!/usr/bin/env node
/**
 * Deterministic pt-BR template renderer, catalog validator, drift checker, and Stitch ingester.
 * Zero external dependencies (Node.js built-ins only).
 *
 * Usage:
 *   node i18n/scripts/build_i18n.mjs                  # Build all HTML targets & runtime JSON bundles
 *   node i18n/scripts/build_i18n.mjs --check          # Validate schema, glossary, keys, and zero drift (CI)
 *   node i18n/scripts/build_i18n.mjs --ingest <file> --domain <domain> --screen <id> [--output <relPath>]
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const I18N_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(I18N_ROOT, "..");

const GLOSSARY_PATH = path.join(I18N_ROOT, "glossary", "ptbr-glossary.json");
const SCHEMA_PATH = path.join(I18N_ROOT, "schema", "catalog.schema.json");
const CATALOGS_DIR = path.join(I18N_ROOT, "catalogs");
const TEMPLATES_DIR = path.join(I18N_ROOT, "templates");
const THEMES_DIR = path.join(TEMPLATES_DIR, "themes");
const STITCH_SHELL_PATH = path.join(TEMPLATES_DIR, "base", "stitch-shell.html");
const MANIFEST_PATH = path.join(I18N_ROOT, "manifest.json");

const LOCALE = "pt-BR";
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const DOMAIN_RE = /^[a-z0-9][a-z0-9-]*$/;
const KEY_RE = /^[a-z0-9][a-z0-9._-]*$/;

// Unambiguous English words (excluding Portuguese cognates and common technical acronyms)
// used for deterministic multi-word English UI detection.
const STRICT_ENGLISH_WORDS = new Set([
  "the", "and", "for", "with", "from", "that", "this", "into", "over", "under",
  "without", "within", "between", "through", "after", "before", "during", "about",
  "against", "across", "below", "above", "all", "any", "each", "every", "other",
  "some", "only", "more", "most", "less", "new", "old", "full", "empty", "open",
  "close", "closed", "active", "inactive", "enabled", "disabled", "locked", "unlocked",
  "ready", "pending", "failed", "passed", "valid", "invalid", "verified", "unverified",
  "unknown", "missing", "found", "detected", "blocked", "allowed", "denied", "revoked",
  "expired", "completed", "running", "waiting", "loading", "saved", "signed", "sealed",
  "anchored", "attested", "trusted", "untrusted", "strict", "canonical", "deterministic",
  "immutable", "portable", "forensic", "autonomous", "fiduciary", "constitutional",
  "cryptographic", "cryptographically", "hardware", "software", "memory", "network",
  "storage", "system", "engine", "protocol", "layer", "gate", "gates", "policy",
  "policies", "rule", "rules", "key", "keys", "root", "leaf", "leaves", "tree",
  "chain", "graph", "audit", "trail", "proof", "proofs", "bundle", "bundles",
  "receipt", "receipts", "report", "reports", "artifact", "artifacts", "file", "files",
  "folder", "path", "paths", "source", "target", "output", "input", "payload",
  "header", "headers", "body", "footer", "sidebar", "dialog", "panel", "view",
  "screen", "page", "button", "action", "actions", "state", "health", "metrics",
  "telemetry", "latency", "throughput", "uptime", "error", "errors", "warning",
  "warnings", "alert", "alerts", "failure", "failures", "breach", "attack", "tamper",
  "tampered", "mismatch", "divergence", "quarantine", "quarantined", "purge", "purged",
  "delete", "deleted", "remove", "reset", "clear", "copy", "paste", "download",
  "upload", "export", "import", "save", "cancel", "confirm", "confirmed", "approve",
  "approved", "approval", "reject", "rejected", "revoke", "rotate", "rotated",
  "rotation", "verify", "verification", "inspect", "inspector", "inspection", "check",
  "checks", "validate", "validation", "scan", "search", "filter", "sort", "refresh",
  "reload", "connect", "disconnect", "start", "stop", "stopped", "pause", "paused",
  "resume", "run", "runs", "execute", "execution", "builds", "deployment", "install",
  "setup", "wizard", "configuration", "settings", "overview", "summary", "details",
  "history", "timeline", "calendar", "schedule", "scheduled", "scheduler", "gallery",
  "registry", "directory", "servers", "clients", "nodes", "agents", "user", "users",
  "owner", "maintainer", "observer", "public", "private", "internal", "external",
  "next", "previous", "back", "forward", "home", "help", "documentation", "reference",
  "specification", "contract", "contracts", "type", "types", "static", "typing",
  "binding", "bindings", "safety", "language", "negative", "integration", "suite",
  "harness", "vector", "vectors", "golden", "matrix", "master", "deep", "dive",
  "command", "commands", "palette", "launcher", "desktop", "lock", "unlock",
  "mandate", "passport", "transaction", "transactions", "checkpoint", "checkpoints",
  "anchor", "anchors", "trust", "enclaves", "vault", "vaults", "consensus", "boundary",
  "outer", "inner", "sibling", "invariant", "invariants", "simulation", "comparative",
  "attestation", "attestations", "zeroization", "zeroize", "inclusion", "revocation",
  "containment", "emergency", "split", "equivocation", "critical", "high", "medium",
  "low", "none", "yes", "click", "press", "enter", "select", "choose", "show", "hide",
  "expand", "collapse", "toggle", "edit", "create", "add", "update", "updated",
  "change", "manage", "management", "monitoring", "watch", "track", "trace", "traces",
  "compare", "raw", "size", "count", "rate", "score", "level", "version", "signature",
  "signatures", "certificate", "certificates", "timestamp", "identity", "authority",
  "governance", "security", "privacy", "integrity", "provenance", "evidence", "custody",
  "witness", "threshold", "epoch", "round", "block", "height", "offset", "length",
  "width", "limit", "current", "latest", "recent", "today", "yesterday", "seconds",
  "minutes", "hours", "days", "cannot", "must", "should", "will", "would", "could",
  "have", "been", "being", "using", "used", "make", "made", "read", "write", "send",
  "receive", "fetch", "load", "store", "keep", "hold", "drop", "testing", "production",
  "development", "isolated", "tainted", "severed", "credentials", "verifiable",
  "independent", "initialization", "danger", "secure", "return", "quit", "session",
  "enforcement", "operator", "window", "duplicated", "preserves", "distinct",
  "normalization", "dual", "weight", "monotonic", "authorization", "finished",
  "measured", "ignored", "not", "are", "was", "were", "has", "had", "does", "did",
  "done", "get", "set", "put", "post", "time", "last", "first", "events", "event",
  "records", "record", "fields", "field", "values", "value", "name", "title", "label",
  "description", "content", "text", "message", "messages", "usage", "capacity", "free",
  "available", "allocated", "reserved", "idle", "busy", "processing", "allow", "deny",
  "grant", "granted", "accept", "accepted", "decline", "declined", "canceled",
  "cancelled", "expire", "contained", "halted", "override", "bypass", "enforce",
  "enforced", "notify", "trigger", "job", "jobs", "task", "tasks", "worker", "workers",
  "queue", "queues", "stage", "stages", "step", "steps", "phase", "phases", "guard",
  "guards", "shield", "sandbox", "service", "services", "peer", "peers", "mesh",
  "endpoint", "endpoints", "route", "routes", "address", "domain", "zone", "region",
  "environment", "namespace", "tenant", "organization", "team", "role", "roles",
  "group", "groups", "member", "members", "viewer", "author", "signer", "issuer",
  "subject", "delegate", "model", "models", "secret", "secrets", "claim", "claims",
  "statement", "statements", "package", "packages", "asset", "assets", "document",
  "documents", "archive", "snapshot", "restore", "metadata", "option", "options",
  "flag", "flags", "parameter", "parameters", "argument", "arguments", "variable",
  "variables", "constant", "assertion", "assertions", "constraint", "constraints",
  "requirement", "requirements", "depth", "tier", "stratum", "strata", "border",
  "scope", "context", "preset", "template", "theme", "layout", "style", "color",
  "font", "icon", "image", "tooltip", "hint", "guide", "support", "contact",
  "feedback", "issue", "feature", "license", "terms", "risk", "threat", "incident",
  "alarm", "lineage", "bandwidth", "disk", "stream", "pool", "thread", "process",
  "work", "speed", "date", "clock", "timer", "timeout", "interval", "period", "range",
  "duration", "age", "expiry", "expiration", "created", "modified", "archived",
  "published", "synced", "past", "future", "tomorrow", "second", "minute", "hour",
  "day", "week", "weeks", "month", "months", "year", "years", "print", "share",
  "account", "profile", "continue", "proceed", "skip", "retry", "abort", "terminate",
  "kill", "force", "custom", "default", "standard", "advanced", "basic", "simple",
  "partial", "chart", "row", "column", "cell", "items", "entry", "entries", "ratio",
  "percent", "percentage", "sum", "average", "true", "false"
]);

const PT_MARKER_RE =
  /[áéíóúâêôãõçÁÉÍÓÚÂÊÔÃÕÇ]|\b(?:de|da|do|das|dos|em|no|na|nos|nas|para|por|com|sem|sobre|entre|ap[oó]s|antes|que|n[aã]o|sim|mais|menos|todos|todas|cada|novo|nova|ativo|ativa|inativo|falha|erro|aviso|alerta|tela|painel|chave|chaves|prova|provas|assinatura|verifica[cç][aã]o|auditoria|relat[oó]rio|registro|registros|artefato|artefatos|arquivo|arquivos|usu[aá]rio|usu[aá]rios|agente|agentes|pol[ií]tica|pol[ií]ticas|configura[cç][oõ]es|vis[aã]o|geral|detalhes|hist[oó]rico|execu[cç][aã]o|execu[cç][oõ]es|aprova[cç][aã]o|conten[cç][aã]o|emerg[eê]ncia|parada|bloqueado|verificado|v[aá]lido|inv[aá]lido|conclu[ií]do|pendente|baixar|exportar|copiar|salvar|cancelar|confirmar|fechar|abrir|buscar|filtrar|atualizar|inspecionar|inspetor|sistema|mem[oó]ria|rede|seguran[cç]a|integridade|conformidade|governan[cç]a|autoridade|evid[eê]ncia|cadeia|grafo|folha|raiz|n[oó]|n[oó]s|vers[aã]o|tempo|atual|anterior|pr[oó]ximo|voltar|in[ií]cio|ajuda)\b/i;

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function decodeHtmlEntities(str) {
  return String(str)
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ");
}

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

function writeDeterministicJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const text = `${JSON.stringify(canonicalize(data), null, 2)}\n`;
  fs.writeFileSync(filePath, text, "utf8");
}

function loadJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function validateCatalogSchema(filePath, catalog) {
  const errors = [];
  const rel = path.relative(REPO_ROOT, filePath);

  if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) {
    return [`${rel}: root must be a JSON object`];
  }

  const allowedKeys = new Set(["schemaVersion", "locale", "domain", "description", "messages"]);
  for (const key of Object.keys(catalog)) {
    if (!allowedKeys.has(key)) {
      errors.push(`${rel}: unexpected top-level property "${key}"`);
    }
  }

  if (typeof catalog.schemaVersion !== "string" || !SEMVER_RE.test(catalog.schemaVersion)) {
    errors.push(`${rel}: schemaVersion must match semver (e.g. "1.0.0")`);
  }
  if (catalog.locale !== LOCALE) {
    errors.push(`${rel}: locale must be "${LOCALE}", got "${catalog.locale}"`);
  }
  if (typeof catalog.domain !== "string" || !DOMAIN_RE.test(catalog.domain)) {
    errors.push(`${rel}: domain must match ${DOMAIN_RE}`);
  }
  if (catalog.description !== undefined && (typeof catalog.description !== "string" || catalog.description.length === 0)) {
    errors.push(`${rel}: description must be a non-empty string when present`);
  }
  if (!catalog.messages || typeof catalog.messages !== "object" || Array.isArray(catalog.messages)) {
    errors.push(`${rel}: messages must be a non-empty object`);
    return errors;
  }

  const entries = Object.entries(catalog.messages);
  if (entries.length === 0) {
    errors.push(`${rel}: messages must contain at least one key`);
  }
  for (const [k, v] of entries) {
    if (!KEY_RE.test(k)) {
      errors.push(`${rel}: invalid message key "${k}"`);
    }
    if (typeof v !== "string" || v.length === 0) {
      errors.push(`${rel}: message "${k}" must be a non-empty string`);
    }
  }

  return errors;
}

function compileGlobSegment(seg) {
  const escaped = seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*");
  return new RegExp(`^${escaped}$`);
}

function expandSimpleGlob(pattern, rootDir) {
  const segments = pattern.split("/").filter(Boolean);
  const results = [];

  function walk(currentDir, segIdx, relParts) {
    if (segIdx === segments.length) {
      if (fs.existsSync(currentDir) && fs.statSync(currentDir).isFile()) {
        results.push(relParts.join("/"));
      }
      return;
    }

    const seg = segments[segIdx];
    if (seg === "**") {
      // Match zero segments
      walk(currentDir, segIdx + 1, relParts);
      // Match one or more directory segments
      if (fs.existsSync(currentDir) && fs.statSync(currentDir).isDirectory()) {
        for (const entry of fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          if (entry.name === ".git" || entry.name === "node_modules") continue;
          if (entry.isDirectory()) {
            walk(path.join(currentDir, entry.name), segIdx, [...relParts, entry.name]);
          }
        }
      }
      return;
    }

    if (!fs.existsSync(currentDir) || !fs.statSync(currentDir).isDirectory()) return;

    if (!seg.includes("*")) {
      const nextPath = path.join(currentDir, seg);
      if (fs.existsSync(nextPath)) {
        walk(nextPath, segIdx + 1, [...relParts, seg]);
      }
      return;
    }

    const segRe = compileGlobSegment(seg);
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name === ".git" || entry.name === "node_modules") continue;
      if (segRe.test(entry.name)) {
        walk(path.join(currentDir, entry.name), segIdx + 1, [...relParts, entry.name]);
      }
    }
  }

  walk(rootDir, 0, []);
  return [...new Set(results)].sort();
}

function matchesKeyPattern(key, patterns) {
  if (!key || !patterns || patterns.length === 0) return false;
  for (const pat of patterns) {
    if (pat === key) return true;
    if (pat.includes("*")) {
      const re = new RegExp(`^${pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`);
      if (re.test(key)) return true;
    }
  }
  return false;
}

function isLikelyCodeOrCliSnippet(text) {
  const trimmed = text.trim();
  // Shell/CLI prompts, code comments, Rust/C/Python/SQL/JSON/math statements
  if (/^(?:\$|>\s+[a-z0-9_-]+|#|\/\/|\/\*|\*\/|\*\s|fn\s|pub\s|let\s|const\s|struct\s|enum\s|impl\s|use\s|import\s|from\s|def\s|class\s|return\s|if\s*\(|if\s+[a-z_]|for\s|while\s|#include|#define|typedef\s|extern\s|int\s|uint\d+|void\s|char\s|SELECT\s|INSERT\s|CREATE\s|BEGIN|COMMIT|cargo\s|git\s|npm\s|pnpm\s|node\s|python3?\s|pytest\s|curl\s|docker\s|nix\s|arkhe(?:-[a-z0-9-]+)?\s+--)/i.test(trimmed)) {
    return true;
  }
  // CLI invocations with --flags
  if (/^[a-z][a-z0-9_-]*\s+--[a-z0-9-]+/i.test(trimmed)) {
    return true;
  }
  // JSON object/array literals
  if (/^[\[{][\s\S]*[\]}]$/.test(trimmed) && /"[^"]+"\s*:/.test(trimmed)) {
    return true;
  }
  // Formal logic / math formulas
  if (/[∀∃∈∉≺⇒⇔∧∨≠≤≥]/.test(trimmed)) {
    return true;
  }
  // File paths, dotted config identifiers, or URLs alone
  if (/^(?:https?:\/\/|\/[a-z0-9._-]+(?:\/[a-z0-9._-]+)+|[a-z0-9_-]+(?:\.[a-z0-9_-]+)+)$/i.test(trimmed)) {
    return true;
  }
  // Code syntax punctuation without Portuguese accents
  if (/(?:[{}();]|::|->|=>)/.test(trimmed) && !/[áéíóúâêôãõçÁÉÍÓÚÂÊÔÃÕÇ]/.test(trimmed)) {
    if (/(?:\w+\.\w+\(|\w+::\w+|;\s*$|\{\s*$|\}\s*$|==|!=|<=|>=|\b0x[0-9a-f]+\b)/i.test(trimmed)) {
      return true;
    }
  }
  return false;
}

function stripPreservedTerms(text, glossary) {
  let cleaned = text;
  const terms = [...(glossary.preservedTechnicalTerms || [])].sort((a, b) => b.length - a.length);
  for (const term of terms) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "giu");
    cleaned = cleaned.replace(re, " ");
  }
  return cleaned;
}

function detectEnglishUiText(text, glossary, { isPageTitle = false } = {}) {
  if (!isPageTitle && isLikelyCodeOrCliSnippet(text)) {
    return null;
  }

  let cleaned = stripPreservedTerms(text, glossary)
    // Remove URLs, file paths, inline CLI commands in parens, and code-like identifiers
    .replace(/https?:\/\/\S+/gi, " ")
    .replace(/(?:^|\s)\/[A-Za-z0-9._/-]+/g, " ")
    .replace(/\((?:arkhe|cargo|git|npm|pnpm|node|python3?|nix|docker)\s+[^)]+\)/gi, " ")
    .replace(/\b[A-Za-z0-9_-]+\.(?:rs|py|pyi|h|c|mjs|js|ts|json|yaml|yml|toml|sql|sh|md|html|pdf|tar|zst|arkhe|spdm|attest|gguf|cbor|sig|pem|crt|wasm)\b/gi, " ")
    .replace(/\b[A-Za-z0-9]+_[A-Za-z0-9_]+\b/g, " ")
    .replace(/\b[a-z0-9]+(?:-[a-z0-9]+)*-[0-9a-f]{6,}(?:[.-][a-z0-9-]+)*\b/gi, " ")
    .replace(/\b[A-Za-z0-9_]+::[A-Za-z0-9_:]+\b/g, " ");

  const tokens = cleaned.match(/[A-Za-zÀ-ÖØ-öø-ÿ]+/g) || [];
  if (tokens.length < 2) return null;

  const enIndices = [];
  const enWords = [];
  for (let i = 0; i < tokens.length; i++) {
    const lower = tokens[i].toLowerCase();
    if (STRICT_ENGLISH_WORDS.has(lower)) {
      enIndices.push(i);
      enWords.push(tokens[i]);
    }
  }

  if (enWords.length < 2) return null;

  let hasConsecutiveEnglish = false;
  for (let i = 1; i < enIndices.length; i++) {
    if (enIndices[i] === enIndices[i - 1] + 1) {
      hasConsecutiveEnglish = true;
      break;
    }
  }

  const hasPortuguese = PT_MARKER_RE.test(cleaned);
  if (isPageTitle) {
    // Page titles must not contain multi-word English phrases even if mixed with Portuguese words
    if (enWords.length >= 2) {
      return [...new Set(enWords.map((w) => w.toLowerCase()))].slice(0, 6);
    }
    return null;
  }

  if (!hasPortuguese || hasConsecutiveEnglish) {
    return [...new Set(enWords.map((w) => w.toLowerCase()))].slice(0, 6);
  }

  return null;
}

function checkTextAgainstGlossary(text, glossary, contextLabel, options = {}) {
  const violations = [];

  for (const [term, replacement] of Object.entries(glossary.forbiddenPtPtTerms || {})) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "giu");
    const match = re.exec(text);
    if (match) {
      violations.push(`${contextLabel}: forbidden pt-PT term "${match[0]}" (use "${replacement}")`);
    }
  }

  for (const [literal, preferred] of Object.entries(glossary.forbiddenLiteralTranslations || {})) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(literal)}(?![\\p{L}\\p{N}_])`, "giu");
    const match = re.exec(text);
    if (match) {
      violations.push(`${contextLabel}: forbidden literal translation "${match[0]}" (use "${preferred}")`);
    }
  }

  for (const [word, accented] of Object.entries(glossary.unaccentedPtWords || {})) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_-])${escapeRegex(word)}(?![\\p{L}\\p{N}_-])`, "giu");
    const match = re.exec(text);
    if (match) {
      violations.push(`${contextLabel}: unaccented Portuguese word "${match[0]}" (use "${accented}")`);
    }
  }

  for (const label of glossary.forbiddenEnglishUiLabels || []) {
    const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(label)}(?![\\p{L}\\p{N}_])`, "gu");
    const match = re.exec(text);
    if (match) {
      violations.push(`${contextLabel}: untranslated English UI label "${match[0]}"`);
    }
  }

  if (options.checkEnglishHeuristic && !matchesKeyPattern(options.key, options.englishCheckIgnoreKeys)) {
    const isPageTitle = Boolean(options.isPageTitle || (options.key && options.key.endsWith(".page_title")));
    const englishHits = detectEnglishUiText(text, glossary, { isPageTitle });
    if (englishHits && englishHits.length > 0) {
      const preview = text.replace(/\s+/g, " ").trim().slice(0, 100);
      violations.push(
        `${contextLabel}: untranslated English UI text detected (${englishHits.join(", ")}) in "${preview}"`
      );
    }
  }

  return violations;
}

function extractVisibleTextAndAttrs(html) {
  const stripped = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ")
    .replace(/<span\b[^>]*material-symbols[^>]*>[\s\S]*?<\/span>/gi, " ");

  const attrTexts = [];
  const attrRe = /\b(?:placeholder|title|aria-label|alt)\s*=\s*"([^"]*)"/gi;
  let m;
  while ((m = attrRe.exec(stripped)) !== null) {
    if (m[1].trim()) {
      attrTexts.push(decodeHtmlEntities(m[1]));
    }
  }

  const visibleText = decodeHtmlEntities(stripped.replace(/<[^>]+>/g, " "));
  return `${visibleText}\n${attrTexts.join("\n")}`;
}

function validateRenderedHtml(relOutput, html, glossary) {
  const errors = [];

  const htmlTagMatch = html.match(/<html\b[^>]*>/i);
  if (!htmlTagMatch) {
    errors.push(`${relOutput}: missing <html> root element with lang="${LOCALE}"`);
  } else {
    const langMatch = htmlTagMatch[0].match(/\blang\s*=\s*["']([^"']+)["']/i);
    if (!langMatch || langMatch[1] !== LOCALE) {
      errors.push(`${relOutput}: expected <html lang="${LOCALE}">, found ${langMatch ? `lang="${langMatch[1]}"` : "no lang"}`);
    }
  }

  const unresolved = html.match(/\{\{\s*(?:t|t_js|t_raw|locale|title|htmlAttrs|fontHref|themeConfig|extraHead|body)\b[^}]*\}\}/g);
  if (unresolved) {
    errors.push(`${relOutput}: unresolved template placeholder(s): ${unresolved.slice(0, 5).join(", ")}`);
  }

  const visible = extractVisibleTextAndAttrs(html);
  errors.push(...checkTextAgainstGlossary(visible, glossary, relOutput));

  return errors;
}

function loadAllCatalogs(glossary, englishCheckIgnoreKeys = []) {
  const catalogs = new Map();
  const errors = [];

  if (!fs.existsSync(CATALOGS_DIR)) {
    return { catalogs, errors: [`Catalogs directory not found: ${CATALOGS_DIR}`] };
  }

  const files = fs
    .readdirSync(CATALOGS_DIR)
    .filter((f) => f.endsWith(`.${LOCALE}.json`))
    .sort();

  for (const file of files) {
    const fullPath = path.join(CATALOGS_DIR, file);
    let data;
    try {
      data = loadJson(fullPath);
    } catch (err) {
      errors.push(`${path.relative(REPO_ROOT, fullPath)}: invalid JSON (${err.message})`);
      continue;
    }

    errors.push(...validateCatalogSchema(fullPath, data));

    if (data && data.messages && typeof data.messages === "object") {
      const rel = path.relative(REPO_ROOT, fullPath);
      for (const [k, v] of Object.entries(data.messages)) {
        if (typeof v === "string") {
          errors.push(
            ...checkTextAgainstGlossary(v, glossary, `${rel}[${k}]`, {
              key: k,
              checkEnglishHeuristic: true,
              isPageTitle: k.endsWith(".page_title"),
              englishCheckIgnoreKeys,
            })
          );
        }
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

function renderTarget(target, catalogs, stitchShell, themeCache, usedKeysByDomain, errors) {
  const merged = {};
  const keyToDomain = new Map();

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

  const templatePath = path.join(I18N_ROOT, target.template);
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
      const themePath = path.join(THEMES_DIR, `${themeName}.json`);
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

function runBuildOrCheck(isCheck) {
  if (!fs.existsSync(GLOSSARY_PATH)) {
    console.error(`ERROR: Glossary not found at ${GLOSSARY_PATH}`);
    process.exit(1);
  }
  if (!fs.existsSync(SCHEMA_PATH)) {
    console.error(`ERROR: Catalog schema not found at ${SCHEMA_PATH}`);
    process.exit(1);
  }
  if (!fs.existsSync(MANIFEST_PATH)) {
    console.error(`ERROR: Manifest not found at ${MANIFEST_PATH}`);
    process.exit(1);
  }

  const glossary = loadJson(GLOSSARY_PATH);
  const manifest = loadJson(MANIFEST_PATH);
  const stitchShell = fs.existsSync(STITCH_SHELL_PATH) ? fs.readFileSync(STITCH_SHELL_PATH, "utf8") : null;

  const englishCheckIgnoreKeys = [
    ...(glossary.englishCheckIgnoreKeys || []),
    ...(manifest.englishCheckIgnoreKeys || []),
  ];

  const { catalogs, errors } = loadAllCatalogs(glossary, englishCheckIgnoreKeys);
  const themeCache = new Map();
  const usedKeysByDomain = new Map();

  let renderedCount = 0;
  let updatedCount = 0;
  let driftCount = 0;

  const targetOutputs = new Set((manifest.targets || []).map((t) => t.output));
  if (Array.isArray(manifest.managedHtmlGlobs) && manifest.managedHtmlGlobs.length > 0) {
    const discovered = new Set();
    for (const globPattern of manifest.managedHtmlGlobs) {
      for (const relPath of expandSimpleGlob(globPattern, REPO_ROOT)) {
        discovered.add(relPath);
      }
    }
    for (const relPath of [...discovered].sort()) {
      if (!targetOutputs.has(relPath)) {
        errors.push(
          `${relPath}: unmanaged HTML file matched by managedHtmlGlobs is not registered in i18n/manifest.json (run "node i18n/scripts/build_i18n.mjs --ingest ${relPath} --domain <domain> --screen <id>")`
        );
      }
    }
  }

  for (const target of manifest.targets || []) {
    const rendered = renderTarget(target, catalogs, stitchShell, themeCache, usedKeysByDomain, errors);
    if (rendered === null) continue;

    errors.push(...validateRenderedHtml(target.output, rendered, glossary));

    const outPath = path.join(REPO_ROOT, target.output);
    const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;
    renderedCount++;

    if (isCheck) {
      if (existing !== rendered) {
        driftCount++;
        errors.push(`${target.output}: drift detected between rendered template and committed HTML (run "node i18n/scripts/build_i18n.mjs")`);
      }
    } else if (existing !== rendered) {
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, "utf8");
      updatedCount++;
    }
  }

  for (const bundle of manifest.bundles || []) {
    const rendered = renderBundle(bundle, catalogs, errors);
    const outPath = path.join(REPO_ROOT, bundle.output);
    const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : null;

    if (isCheck) {
      if (existing !== rendered) {
        driftCount++;
        errors.push(`${bundle.output}: drift detected in runtime JSON bundle (run "node i18n/scripts/build_i18n.mjs")`);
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

  if (errors.length > 0) {
    console.error(`\ni18n ${isCheck ? "check" : "build"} FAILED with ${errors.length} error(s):`);
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (isCheck) {
    console.log(
      `i18n check PASSED: ${renderedCount} HTML target(s), ${(manifest.bundles || []).length} runtime bundle(s), ${catalogs.size} catalog(s) verified with 0 errors and 0 drift.`
    );
  } else {
    console.log(
      `i18n build COMPLETE: ${renderedCount} HTML target(s), ${(manifest.bundles || []).length} runtime bundle(s) processed (${updatedCount} file(s) written).`
    );
  }
}

/* =========================================================================
 * Stitch HTML Ingestion (--ingest)
 * ========================================================================= */

function slugify(str, maxLen = 40) {
  const ascii = str
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return (ascii || "text").slice(0, maxLen).replace(/_+$/g, "") || "text";
}

function shouldExtractText(rawText) {
  const decoded = decodeHtmlEntities(rawText).trim();
  if (!decoded) return false;
  if (!/\p{L}/u.test(decoded)) return false;
  // Pure hex/hash/code tokens like 0x7f9a..., sha256:..., UUIDs, or single-letter math/symbol tokens
  if (/^(?:0x[0-9a-f]+|sha(?:256|3):[0-9a-f]+|[0-9a-f]{16,})$/i.test(decoded)) return false;
  if (/^[A-Za-z0-9_./:-]+$/.test(decoded) && decoded.length <= 2) return false;
  return true;
}

function ensureThemePreset(domain, twConfigObj) {
  const canon = canonicalize(twConfigObj);
  const canonJson = JSON.stringify(canon);
  const hash = crypto.createHash("sha256").update(canonJson).digest("hex").slice(0, 8);

  fs.mkdirSync(THEMES_DIR, { recursive: true });
  for (const file of fs.readdirSync(THEMES_DIR).filter((f) => f.endsWith(".json")).sort()) {
    const existing = JSON.stringify(canonicalize(loadJson(path.join(THEMES_DIR, file))));
    if (existing === canonJson) {
      return file.replace(/\.json$/, "");
    }
  }

  const presetName = `${domain}-${hash}`;
  writeDeterministicJson(path.join(THEMES_DIR, `${presetName}.json`), canon);
  return presetName;
}

function extractTranslatableTemplate(bodyHtml, screenPrefix, commonValueToKey, domainMessages) {
  const valueToLocalKey = new Map();
  const usedLocalKeys = new Set(Object.keys(domainMessages));

  function registerText(decodedText) {
    if (commonValueToKey.has(decodedText)) {
      return commonValueToKey.get(decodedText);
    }
    if (valueToLocalKey.has(decodedText)) {
      return valueToLocalKey.get(decodedText);
    }
    const baseKey = `${screenPrefix}.${slugify(decodedText, 36)}`;
    let key = baseKey;
    let idx = 2;
    while (usedLocalKeys.has(key) && domainMessages[key] !== decodedText) {
      key = `${baseKey}_${idx++}`;
    }
    usedLocalKeys.add(key);
    domainMessages[key] = decodedText;
    valueToLocalKey.set(decodedText, key);
    return key;
  }

  let out = "";
  let i = 0;
  const len = bodyHtml.length;
  let skipTag = null;
  let iconSpanDepth = 0;

  while (i < len) {
    if (skipTag) {
      const closeRe = new RegExp(`</${skipTag}\\s*>`, "gi");
      closeRe.lastIndex = i;
      const m = closeRe.exec(bodyHtml);
      if (!m) {
        out += bodyHtml.slice(i);
        break;
      }
      out += bodyHtml.slice(i, m.index + m[0].length);
      i = m.index + m[0].length;
      skipTag = null;
      continue;
    }

    const lt = bodyHtml.indexOf("<", i);
    if (lt === -1) {
      const chunk = bodyHtml.slice(i);
      if (iconSpanDepth === 0 && shouldExtractText(chunk)) {
        const m = chunk.match(/^(\s*)([\s\S]*?)(\s*)$/);
        const key = registerText(decodeHtmlEntities(m[2]));
        out += `${m[1]}{{t "${key}"}}${m[3]}`;
      } else {
        out += chunk;
      }
      break;
    }

    if (lt > i) {
      const chunk = bodyHtml.slice(i, lt);
      if (iconSpanDepth === 0 && shouldExtractText(chunk)) {
        const m = chunk.match(/^(\s*)([\s\S]*?)(\s*)$/);
        const key = registerText(decodeHtmlEntities(m[2]));
        out += `${m[1]}{{t "${key}"}}${m[3]}`;
      } else {
        out += chunk;
      }
    }

    // Comment
    if (bodyHtml.startsWith("<!--", lt)) {
      const endComment = bodyHtml.indexOf("-->", lt + 4);
      const end = endComment === -1 ? len : endComment + 3;
      out += bodyHtml.slice(lt, end);
      i = end;
      continue;
    }

    // Find end of tag respecting quotes
    let gt = lt + 1;
    let inQuote = null;
    while (gt < len) {
      const ch = bodyHtml[gt];
      if (inQuote) {
        if (ch === inQuote) inQuote = null;
      } else if (ch === '"' || ch === "'") {
        inQuote = ch;
      } else if (ch === ">") {
        break;
      }
      gt++;
    }
    if (gt >= len) {
      out += bodyHtml.slice(lt);
      break;
    }

    let tag = bodyHtml.slice(lt, gt + 1);
    const openMatch = tag.match(/^<\s*([a-zA-Z][a-zA-Z0-9-]*)\b/);
    const closeMatch = tag.match(/^<\s*\/\s*([a-zA-Z][a-zA-Z0-9-]*)\s*>/);
    const selfClosing = /\/\s*>$/.test(tag);

    if (closeMatch) {
      const name = closeMatch[1].toLowerCase();
      if (name === "span" && iconSpanDepth > 0) iconSpanDepth--;
      out += tag;
      i = gt + 1;
      continue;
    }

    if (openMatch) {
      const name = openMatch[1].toLowerCase();
      if (!selfClosing && (name === "script" || name === "style" || name === "svg")) {
        skipTag = name;
        out += tag;
        i = gt + 1;
        continue;
      }
      if (!selfClosing && name === "span") {
        if (iconSpanDepth > 0 || /material-symbols/i.test(tag)) {
          iconSpanDepth++;
        }
      }

      // Extract translatable attributes on non-script/style tags
      tag = tag.replace(/\b(title|placeholder|aria-label|alt)\s*=\s*"([^"]*)"/gi, (full, attrName, attrVal) => {
        if (!shouldExtractText(attrVal)) return full;
        const key = registerText(decodeHtmlEntities(attrVal.trim()));
        return `${attrName}="{{t "${key}"}}"`;
      });
    }

    out += tag;
    i = gt + 1;
  }

  return out;
}

function runIngest(args) {
  const fileArg = args[args.indexOf("--ingest") + 1];
  const domain = args.includes("--domain") ? args[args.indexOf("--domain") + 1] : null;
  const screen = args.includes("--screen") ? args[args.indexOf("--screen") + 1] : null;
  const outputRel = args.includes("--output")
    ? args[args.indexOf("--output") + 1]
    : path.relative(REPO_ROOT, path.resolve(fileArg));

  if (!fileArg || !domain || !screen) {
    console.error("Usage: node i18n/scripts/build_i18n.mjs --ingest <htmlPath> --domain <domain> --screen <screenId> [--output <relPath>]");
    process.exit(1);
  }

  const rawHtml = fs.readFileSync(path.resolve(fileArg), "utf8");

  const htmlOpenMatch = rawHtml.match(/<html\b([^>]*)>/i);
  const rawHtmlAttrs = htmlOpenMatch ? htmlOpenMatch[1].replace(/\blang\s*=\s*["'][^"']*["']/gi, "").trim() : "";

  const headMatch = rawHtml.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const bodyMatch = rawHtml.match(/<body\b[\s\S]*<\/body>/i);
  if (!headMatch || !bodyMatch) {
    console.error(`ERROR: Could not locate <head> and <body> in ${fileArg}`);
    process.exit(1);
  }
  const headHtml = headMatch[1];
  const bodyHtml = bodyMatch[0];

  const titleMatch = headHtml.match(/<title>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? decodeHtmlEntities(titleMatch[1].trim()) : "";

  // Extract Google Fonts link (non-Material-Symbols)
  let fontHref =
    "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;500;600;700&amp;display=swap";
  const linkMatches = [...headHtml.matchAll(/<link\b[^>]*>/gi)].map((m) => m[0]);
  for (const linkTag of linkMatches) {
    if (/fonts\.googleapis\.com\/css2/i.test(linkTag) && !/Material\+Symbols/i.test(linkTag)) {
      const hrefM = linkTag.match(/\bhref="([^"]+)"/i);
      if (hrefM) fontHref = hrefM[1];
    }
  }

  // Extract Tailwind config
  const twMatch = headHtml.match(/<script\s+id="tailwind-config">([\s\S]*?)<\/script>/i);
  if (!twMatch) {
    console.error(`ERROR: No <script id="tailwind-config"> found in ${fileArg}`);
    process.exit(1);
  }
  const twConfigObj = new Function(`const tailwind = {}; ${twMatch[1]}; return tailwind.config;`)();
  const themeName = ensureThemePreset(domain, twConfigObj);

  // Extract extra <style> tags in <head>
  const extraStyles = [...headHtml.matchAll(/<style\b[^>]*>[\s\S]*?<\/style>/gi)].map((m) => m[0].trim());
  const extraHead = extraStyles.join("\n");

  // Load common catalog for value->key deduplication
  const commonCatalogPath = path.join(CATALOGS_DIR, `common.${LOCALE}.json`);
  const commonCatalog = fs.existsSync(commonCatalogPath) ? loadJson(commonCatalogPath) : { messages: {} };
  const commonValueToKey = new Map();
  for (const [k, v] of Object.entries(commonCatalog.messages || {})) {
    if (!commonValueToKey.has(v)) commonValueToKey.set(v, k);
  }

  // Load or init domain catalog
  const domainCatalogPath = path.join(CATALOGS_DIR, `${domain}.${LOCALE}.json`);
  const domainCatalog = fs.existsSync(domainCatalogPath)
    ? loadJson(domainCatalogPath)
    : {
        schemaVersion: "1.0.0",
        locale: LOCALE,
        domain,
        description: `Catálogo pt-BR do domínio ${domain}.`,
        messages: {},
      };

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

  // Extract body template
  const tplBody = extractTranslatableTemplate(bodyHtml, screenPrefix, commonValueToKey, domainCatalog.messages);

  const relTplPath = path.posix.join("templates", domain, `${screenSlug}.tpl.html`);
  const absTplPath = path.join(I18N_ROOT, relTplPath);
  fs.mkdirSync(path.dirname(absTplPath), { recursive: true });
  fs.writeFileSync(absTplPath, `${tplBody}\n`, "utf8");

  writeDeterministicJson(domainCatalogPath, domainCatalog);

  // Update manifest
  const manifest = fs.existsSync(MANIFEST_PATH)
    ? loadJson(MANIFEST_PATH)
    : { schemaVersion: "1.0.0", locale: LOCALE, checkUnusedKeysDomains: [], targets: [], bundles: [] };

  const normalizedOutput = outputRel.split(path.sep).join("/");
  const entry = {
    id: `${domain}:${screenSlug}`,
    shell: "stitch",
    template: relTplPath,
    output: normalizedOutput,
    catalogs: ["common", domain],
    theme: themeName,
    titleKey,
    htmlAttrs: rawHtmlAttrs,
    fontHref,
    ...(extraHead ? { extraHead } : {}),
  };

  const existingIdx = manifest.targets.findIndex((t) => t.output === normalizedOutput);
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

  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(`Ingested ${normalizedOutput} -> ${relTplPath} (theme: ${themeName})`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--ingest")) {
    runIngest(args);
    return;
  }
  const isCheck = args.includes("--check");
  runBuildOrCheck(isCheck);
}

main();
