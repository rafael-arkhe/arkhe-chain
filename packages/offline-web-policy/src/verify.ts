import { existsSync, readFileSync, readdirSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { FORBIDDEN_REMOTE_HOST_PATTERNS, parseCsp } from "./csp.js";

export type OfflineViolationSeverity = "error";

export interface OfflinePolicyViolation {
  readonly rule: string;
  readonly file: string;
  readonly message: string;
  readonly severity: OfflineViolationSeverity;
}

export interface VerifyOfflinePolicyOptions {
  /** Diretório raiz da superfície web a verificar. */
  readonly rootDir: string;
  /** Origem da CSP: caminho relativo (ex.: 'vercel.json', 'index.html') ou 'none'. */
  readonly cspSource?: string;
  /** Valor literal de CSP para validação programática (tem precedência sobre cspSource). */
  readonly cspValue?: string;
  /** Diretórios relativos adicionais a ignorar na varredura. */
  readonly ignoreDirs?: readonly string[];
}

export interface OfflinePolicyReport {
  readonly ok: boolean;
  readonly rootDir: string;
  readonly scannedFiles: number;
  readonly cspChecked: boolean;
  readonly violations: readonly OfflinePolicyViolation[];
}

export const BLOCKED_ANALYTICS_PACKAGES: readonly string[] = [
  "@vercel/analytics",
  "@vercel/speed-insights",
  "posthog-js",
  "mixpanel-browser",
  "@amplitude/analytics-browser",
  "react-ga",
  "react-ga4",
  "@segment/analytics-next",
  "plausible-tracker",
  "fathom-client",
];

const DEFAULT_IGNORE_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".git",
  ".next",
  ".angular",
  ".vite",
  "coverage",
  "target",
]);

const HTML_EXTENSIONS = new Set([".html", ".htm"]);
const CSS_EXTENSIONS = new Set([".css", ".scss"]);
const CODE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

function collectFiles(
  dir: string,
  ignoreDirs: ReadonlySet<string>,
  out: string[],
): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (ignoreDirs.has(entry.name)) continue;
      collectFiles(join(dir, entry.name), ignoreDirs, out);
    } else if (entry.isFile()) {
      out.push(join(dir, entry.name));
    }
  }
}

function scanHtml(
  relPath: string,
  content: string,
  violations: OfflinePolicyViolation[],
): void {
  for (const pattern of FORBIDDEN_REMOTE_HOST_PATTERNS) {
    if (pattern.test(content)) {
      violations.push({
        rule: "no-remote-font-or-telemetry-host",
        file: relPath,
        message: `Referência remota proibida (${pattern.source}) encontrada em HTML.`,
        severity: "error",
      });
    }
  }

  const linkTags = content.match(/<link\b[^>]*>/gi) ?? [];
  for (const tag of linkTags) {
    if (/\brel\s*=\s*["']canonical["']/i.test(tag)) continue;
    if (/\bhref\s*=\s*["']https?:\/\//i.test(tag)) {
      violations.push({
        rule: "no-external-html-link",
        file: relPath,
        message: "Tag <link> com href HTTP(S) externo encontrada em HTML.",
        severity: "error",
      });
      break;
    }
  }

  if (/<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i.test(content)) {
    violations.push({
      rule: "no-external-html-script",
      file: relPath,
      message: "Tag <script> com src HTTP(S) externo encontrada em HTML.",
      severity: "error",
    });
  }
}

function scanCss(
  relPath: string,
  content: string,
  violations: OfflinePolicyViolation[],
): void {
  for (const pattern of FORBIDDEN_REMOTE_HOST_PATTERNS) {
    if (pattern.test(content)) {
      violations.push({
        rule: "no-remote-font-or-telemetry-host",
        file: relPath,
        message: `Referência remota proibida (${pattern.source}) encontrada em CSS.`,
        severity: "error",
      });
    }
  }

  if (/@import\s+(?:url\s*\(\s*)?["']?https?:\/\//i.test(content)) {
    violations.push({
      rule: "no-external-css-import",
      file: relPath,
      message: "Diretiva @import HTTP(S) externa encontrada em CSS.",
      severity: "error",
    });
  }

  if (/url\(\s*["']?https?:\/\/[^)]*\.(?:woff2?|ttf|otf|eot)(?:[?#][^)]*)?["']?\s*\)/i.test(content)) {
    violations.push({
      rule: "no-external-font-url",
      file: relPath,
      message: "URL de fonte remota encontrada em CSS.",
      severity: "error",
    });
  }
}

function scanCode(
  relPath: string,
  content: string,
  violations: OfflinePolicyViolation[],
): void {
  for (const pkg of BLOCKED_ANALYTICS_PACKAGES) {
    const escaped = pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const importRe = new RegExp(
      `(?:from\\s+["']${escaped}(?:/[^"']*)?["']|require\\(\\s*["']${escaped}(?:/[^"']*)?["']\\s*\\)|import\\(\\s*["']${escaped}(?:/[^"']*)?["']\\s*\\))`,
    );
    if (importRe.test(content)) {
      violations.push({
        rule: "no-analytics-sdk-import",
        file: relPath,
        message: `Importação de SDK de telemetria bloqueado (${pkg}) encontrada.`,
        severity: "error",
      });
    }
  }
}

function scanPackageJson(
  rootDir: string,
  violations: OfflinePolicyViolation[],
): void {
  const pkgPath = join(rootDir, "package.json");
  if (!existsSync(pkgPath)) return;

  const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as Record<
    string,
    unknown
  >;
  const depSections = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ];

  for (const section of depSections) {
    const deps = pkg[section];
    if (!deps || typeof deps !== "object") continue;
    for (const blocked of BLOCKED_ANALYTICS_PACKAGES) {
      if (blocked in (deps as Record<string, unknown>)) {
        violations.push({
          rule: "no-analytics-sdk-dependency",
          file: "package.json",
          message: `Dependência de telemetria bloqueada "${blocked}" encontrada em ${section}.`,
          severity: "error",
        });
      }
    }
  }
}

function extractCspFromVercelJson(filePath: string): string | null {
  const parsed = JSON.parse(readFileSync(filePath, "utf8")) as {
    headers?: Array<{
      headers?: Array<{ key?: string; value?: string }>;
    }>;
  };
  if (!Array.isArray(parsed.headers)) return null;
  for (const rule of parsed.headers) {
    if (!Array.isArray(rule.headers)) continue;
    for (const header of rule.headers) {
      if (
        typeof header.key === "string" &&
        header.key.toLowerCase() === "content-security-policy" &&
        typeof header.value === "string"
      ) {
        return header.value;
      }
    }
  }
  return null;
}

function extractCspFromHtml(filePath: string): string | null {
  const html = readFileSync(filePath, "utf8");
  const metaMatch = html.match(
    /<meta\b[^>]*\bhttp-equiv\s*=\s*["']Content-Security-Policy["'][^>]*>/i,
  );
  if (!metaMatch) return null;
  const contentMatch = metaMatch[0].match(
    /\bcontent\s*=\s*(?:"([^"]+)"|'([^']+)')/i,
  );
  return contentMatch ? (contentMatch[1] ?? contentMatch[2] ?? null) : null;
}

export function validateCspHeader(
  csp: string,
  sourceLabel: string,
  violations: OfflinePolicyViolation[],
): void {
  const trimmed = csp.trim();
  if (!trimmed) {
    violations.push({
      rule: "csp-required",
      file: sourceLabel,
      message: "Cabeçalho ou meta tag Content-Security-Policy está vazio.",
      severity: "error",
    });
    return;
  }

  for (const pattern of FORBIDDEN_REMOTE_HOST_PATTERNS) {
    if (pattern.test(trimmed)) {
      violations.push({
        rule: "csp-no-forbidden-host",
        file: sourceLabel,
        message: `CSP permite host proibido (${pattern.source}).`,
        severity: "error",
      });
    }
  }

  const directives = parseCsp(trimmed);
  const defaultSrc = directives.get("default-src");
  if (!defaultSrc || defaultSrc.length !== 1 || defaultSrc[0] !== "'self'") {
    violations.push({
      rule: "csp-strict-default-src",
      file: sourceLabel,
      message: `Diretiva default-src deve ser exatamente "'self'" (atual: ${defaultSrc?.join(" ") ?? "ausente"}).`,
      severity: "error",
    });
  }

  const fontSrc = directives.get("font-src");
  if (
    !fontSrc ||
    fontSrc.length !== 1 ||
    (fontSrc[0] !== "'self'" && fontSrc[0] !== "'none'")
  ) {
    violations.push({
      rule: "csp-strict-font-src",
      file: sourceLabel,
      message: `Diretiva font-src deve ser exatamente "'self'" ou "'none'" (atual: ${fontSrc?.join(" ") ?? "ausente"}).`,
      severity: "error",
    });
  }

  const objectSrc = directives.get("object-src");
  if (!objectSrc || objectSrc.length !== 1 || objectSrc[0] !== "'none'") {
    violations.push({
      rule: "csp-strict-object-src",
      file: sourceLabel,
      message: `Diretiva object-src deve ser exatamente "'none'" (atual: ${objectSrc?.join(" ") ?? "ausente"}).`,
      severity: "error",
    });
  }

  const baseUri = directives.get("base-uri");
  if (
    !baseUri ||
    baseUri.length !== 1 ||
    (baseUri[0] !== "'none'" && baseUri[0] !== "'self'")
  ) {
    violations.push({
      rule: "csp-strict-base-uri",
      file: sourceLabel,
      message: `Diretiva base-uri deve ser exatamente "'none'" ou "'self'" (atual: ${baseUri?.join(" ") ?? "ausente"}).`,
      severity: "error",
    });
  }
}

/**
 * Executa a auditoria completa de ativos offline, ausência de SDKs de telemetria
 * e conformidade de Content-Security-Policy em uma superfície web Arkhe.
 */
export function verifyOfflinePolicy(
  options: VerifyOfflinePolicyOptions,
): OfflinePolicyReport {
  const rootDir = resolve(options.rootDir);
  const ignoreDirs = new Set([
    ...DEFAULT_IGNORE_DIRS,
    ...(options.ignoreDirs ?? []),
  ]);
  const violations: OfflinePolicyViolation[] = [];

  const files: string[] = [];
  collectFiles(rootDir, ignoreDirs, files);

  let scannedFiles = 0;
  for (const filePath of files) {
    const ext = extname(filePath).toLowerCase();
    const relPath = relative(rootDir, filePath).replace(/\\/g, "/");
    if (HTML_EXTENSIONS.has(ext)) {
      scannedFiles += 1;
      scanHtml(relPath, readFileSync(filePath, "utf8"), violations);
    } else if (CSS_EXTENSIONS.has(ext)) {
      scannedFiles += 1;
      scanCss(relPath, readFileSync(filePath, "utf8"), violations);
    } else if (CODE_EXTENSIONS.has(ext)) {
      scannedFiles += 1;
      scanCode(relPath, readFileSync(filePath, "utf8"), violations);
    }
  }

  scanPackageJson(rootDir, violations);

  let cspChecked = false;
  if (typeof options.cspValue === "string") {
    cspChecked = true;
    validateCspHeader(options.cspValue, options.cspSource ?? "<csp>", violations);
  } else if (options.cspSource && options.cspSource !== "none") {
    cspChecked = true;
    const cspPath = resolve(rootDir, options.cspSource);
    const relCsp = relative(rootDir, cspPath).replace(/\\/g, "/");
    if (!existsSync(cspPath)) {
      violations.push({
        rule: "csp-source-missing",
        file: relCsp,
        message: `Arquivo de configuração CSP não encontrado: ${relCsp}.`,
        severity: "error",
      });
    } else if (cspPath.endsWith(".json")) {
      const csp = extractCspFromVercelJson(cspPath);
      if (!csp) {
        violations.push({
          rule: "csp-required",
          file: relCsp,
          message: `Cabeçalho Content-Security-Policy não encontrado em ${relCsp}.`,
          severity: "error",
        });
      } else {
        validateCspHeader(csp, relCsp, violations);
      }
    } else if (HTML_EXTENSIONS.has(extname(cspPath).toLowerCase())) {
      const csp = extractCspFromHtml(cspPath);
      if (!csp) {
        violations.push({
          rule: "csp-required",
          file: relCsp,
          message: `Meta tag Content-Security-Policy não encontrada em ${relCsp}.`,
          severity: "error",
        });
      } else {
        validateCspHeader(csp, relCsp, violations);
      }
    } else {
      violations.push({
        rule: "csp-source-unsupported",
        file: relCsp,
        message: `Formato de cspSource não suportado: ${relCsp}. Use .json, .html ou cspValue.`,
        severity: "error",
      });
    }
  }

  return {
    ok: violations.length === 0,
    rootDir,
    scannedFiles,
    cspChecked,
    violations,
  };
}
