import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import {
  CSP_REPORT_ACCEPTED_CONTENT_TYPES,
  DEDUP_WINDOW_MS,
  DEFAULT_TRUSTED_TYPES_POLICIES,
  MAX_CSP_REPORT_BYTES,
  type CanonicalCspViolation,
  type CspReportHandlerOptions,
  type CspReportRecord,
  type CspViolationNoiseCategory,
} from "./csp.js";

const ACCEPTED_CONTENT_TYPE_SET: ReadonlySet<string> = new Set(
  CSP_REPORT_ACCEPTED_CONTENT_TYPES,
);

const DEFAULT_MAX_DEDUP_ENTRIES = 4096;
const MAX_URI_FIELD_CHARS = 2048;
const MAX_SAMPLE_FIELD_CHARS = 256;
const DAY_MS = 86_400_000;
const SQLITE_RETENTION_DAYS = 30;
const SQLITE_TELEMETRY_SOURCE = "csp_report_sqlite";

interface SqliteStatementRunResult {
  readonly changes?: number | bigint;
  readonly lastInsertRowid?: number | bigint;
}

interface SqliteStatementLike {
  run(...params: unknown[]): SqliteStatementRunResult | undefined;
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Record<string, unknown>[];
}

interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close(): void;
}

interface NodeSqliteModuleLike {
  DatabaseSync: new (location: string) => SqliteDatabaseLike;
}

const nodeRequire = createRequire(import.meta.url);

function loadNodeSqlite(): NodeSqliteModuleLike {
  return nodeRequire("node:sqlite") as NodeSqliteModuleLike;
}

const EXTENSION_URI_PATTERN =
  /^(?:chrome-extension|moz-extension|safari-extension|safari-web-extension|ms-browser-extension|edge-extension|extension|chrome):\/\/|^about:extension\b/i;

const BROWSER_QUIRK_URI_PATTERN =
  /^(?:about:(?:blank|srcdoc)|about$|webkit-masked-url:\/\/|safari-resource:\/\/|resource:\/\/|jar:|view-source:|chrome-search:\/\/|devtools:\/\/)/i;

const SCRIPT_OR_TRUSTED_TYPES_DIRECTIVE_PATTERN =
  /^(?:require-trusted-types-for|trusted-types|script-src|script-src-elem|script-src-attr)\b/i;

const HTTP_LIKE_SCHEME_PATTERN = /^(?:https?|wss?|ftp):\/\//i;
const URI_CREDENTIALS_PATTERN = /(:\/\/)[^/@\s]+@/g;

const JWT_TOKEN_PATTERN =
  /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;
const BEARER_TOKEN_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const LABELED_TOKEN_PATTERN =
  /\b(access_token|id_token|refresh_token|api_key|apikey|secret_key|token)\s*([:=])\s*["']?[A-Za-z0-9._~+/=-]{6,}["']?/gi;
const EMAIL_PATTERN =
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g;
const CNPJ_FORMATTED_PATTERN = /\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/g;
const CNPJ_LABELED_PATTERN = /\b(cnpj\s*[:=]\s*["']?)\d{14}(["']?)/gi;
const CPF_FORMATTED_PATTERN = /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g;
const CPF_LABELED_PATTERN = /\b(cpf\s*[:=]\s*["']?)\d{11}(["']?)/gi;
const PHONE_BR_HYPHEN_PATTERN =
  /(?:\+55\s?)?(?:\(\d{2}\)|\b\d{2})\s?9?\d{4}-\d{4}\b/g;
const PHONE_BR_INTL_PATTERN =
  /\+55\s?\(?\d{2}\)?\s?9?\d{4}[\s-]?\d{4}\b/g;

const PERCENT_ENCODED_CF_PATTERN =
  /(?:%e2%80%8[b-f]|%e2%80%aa|%e2%80%ab|%e2%80%ac|%e2%80%ad|%e2%80%ae|%e2%81%a0|%ef%bb%bf|%c2%ad)/gi;
const UNICODE_CF_PATTERN = /\p{Cf}/gu;
const UNICODE_DASH_PATTERN = /[\u2010-\u2015\u2212\uFE58\uFE63\uFF0D]/g;
const UNICODE_SPACE_PATTERN = /[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g;
const FULLWIDTH_DIGIT_PATTERN = /[\uFF10-\uFF19]/g;

/**
 * Normaliza texto para varredura determinística de PII em relatórios CSP (LGPD/F0.1):
 * aplica `UTF-8 -> NFC -> strip Cf` (removendo bytes NUL, caracteres Unicode `Cf` /
 * zero-width / soft-hyphen tanto literais quanto percent-encoded em paths de URI) e
 * dobra travessões Unicode, espaços Unicode e dígitos fullwidth para ASCII antes da
 * análise de URL ou da redação por regex (`redactPiiPatterns`).
 */
export function normalizeForCspPiiScan(value: string): string {
  return value
    .replace(/\0/g, "")
    .normalize("NFC")
    .replace(PERCENT_ENCODED_CF_PATTERN, "")
    .replace(UNICODE_CF_PATTERN, "")
    .replace(UNICODE_DASH_PATTERN, "-")
    .replace(UNICODE_SPACE_PATTERN, " ")
    .replace(FULLWIDTH_DIGIT_PATTERN, (digit) =>
      String.fromCharCode(digit.charCodeAt(0) - 0xfee0),
    )
    .normalize("NFC");
}

function assertPositiveFiniteNumber(value: unknown, fieldName: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new RangeError(
      `FAIL_CLOSED: ${fieldName} deve ser um número finito positivo (> 0); recebido ${String(value)}.`,
    );
  }
  return value;
}

function redactPiiPatterns(text: string): string {
  return text
    .replace(JWT_TOKEN_PATTERN, "[REDACTED_JWT]")
    .replace(BEARER_TOKEN_PATTERN, "Bearer [REDACTED_TOKEN]")
    .replace(LABELED_TOKEN_PATTERN, "$1$2[REDACTED_TOKEN]")
    .replace(EMAIL_PATTERN, "[REDACTED_EMAIL]")
    .replace(CNPJ_FORMATTED_PATTERN, "[REDACTED_CNPJ]")
    .replace(CNPJ_LABELED_PATTERN, "$1[REDACTED_CNPJ]$2")
    .replace(CPF_FORMATTED_PATTERN, "[REDACTED_CPF]")
    .replace(CPF_LABELED_PATTERN, "$1[REDACTED_CPF]$2")
    .replace(PHONE_BR_HYPHEN_PATTERN, "[REDACTED_PHONE]")
    .replace(PHONE_BR_INTL_PATTERN, "[REDACTED_PHONE]");
}

const NON_ASCII_PERCENT_ENCODED_PATTERN = /(?:%[89a-f][0-9a-f])+/gi;

function decodeNonAsciiPercentEncoded(text: string): string {
  return text.replace(NON_ASCII_PERCENT_ENCODED_PATTERN, (segment) => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment;
    }
  });
}

/**
 * Sanitiza URIs de relatórios CSP em modo LGPD determinístico (`UTF-8 -> NFC -> strip Cf`):
 * remove `?query`, `#fragment`, credenciais `user:pass@` e redige padrões de PII/tokens
 * em caminhos e esquemas não-HTTP antes de logar ou persistir.
 */
export function sanitizeCspUri(
  value: unknown,
  maxLength: number = MAX_URI_FIELD_CHARS,
): string {
  if (typeof value !== "string") {
    return "";
  }
  const normalized = normalizeForCspPiiScan(value).trim();
  if (!normalized) {
    return "";
  }

  let sanitized = normalized;
  if (HTTP_LIKE_SCHEME_PATTERN.test(normalized)) {
    try {
      const parsed = new URL(normalized);
      parsed.username = "";
      parsed.password = "";
      parsed.search = "";
      parsed.hash = "";
      parsed.pathname = normalizeForCspPiiScan(
        decodeNonAsciiPercentEncoded(parsed.pathname),
      );
      sanitized = parsed.href;
    } catch {
      const withoutHash = normalized.split("#", 1)[0] ?? "";
      const withoutQuery = withoutHash.split("?", 1)[0] ?? "";
      sanitized = normalizeForCspPiiScan(
        decodeNonAsciiPercentEncoded(
          withoutQuery.replace(URI_CREDENTIALS_PATTERN, "$1"),
        ),
      );
    }
  } else {
    const withoutHash = normalized.split("#", 1)[0] ?? "";
    const withoutQuery = withoutHash.split("?", 1)[0] ?? "";
    sanitized = normalizeForCspPiiScan(
      decodeNonAsciiPercentEncoded(
        withoutQuery.replace(URI_CREDENTIALS_PATTERN, "$1"),
      ),
    );
  }

  const redacted = redactPiiPatterns(sanitized).normalize("NFC").trim();
  if (redacted.length <= maxLength) {
    return redacted;
  }
  return redacted.slice(0, maxLength);
}

/**
 * Redige padrões de PII/tokens (e-mail, CPF, CNPJ, telefone BR, JWT/Bearer) em `script_sample`
 * em modo determinístico (`UTF-8 -> NFC -> strip Cf`) antes de truncar, logar ou persistir.
 */
export function redactCspSample(
  value: unknown,
  maxLength: number = MAX_SAMPLE_FIELD_CHARS,
): string {
  if (typeof value !== "string") {
    return "";
  }
  const normalized = normalizeForCspPiiScan(value).trim();
  if (!normalized) {
    return "";
  }
  const redacted = redactPiiPatterns(normalized).normalize("NFC").trim();
  if (redacted.length <= maxLength) {
    return redacted;
  }
  return redacted.slice(0, maxLength);
}

type NodeRequestWithOptionalBody = IncomingMessage & {
  body?: unknown;
};

export const CSP_TELEMETRY_WINDOW_DAYS = 7 as const;
export const CSP_TELEMETRY_SCHEMA_SUFFIX =
  "trusted-types-telemetry-7d/v1" as const;
export const CSP_PURGE_RECEIPT_SCHEMA_SUFFIX =
  "csp-report-purge-receipt/v1" as const;
export const TRUSTED_TYPES_E2E_SCHEMA_SUFFIX =
  "trusted-types-e2e/v1" as const;
export const TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX =
  "trusted-types-static-scan/v1" as const;
export const TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX =
  "trusted-types-promotion-decision/v1" as const;
export const TRUSTED_TYPES_PROMOTION_SOURCES: readonly TrustedTypesPromotionSource[] =
  Object.freeze(["static_scan", "e2e_playwright", "csp_report_7d"] as const);

const TRUSTED_TYPES_E2E_CLOSED_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "app_scope",
  "browser",
  "routes_checked",
  "hydration_violations",
  "isolated_worlds",
  "csp_header_enforced",
  "policies_named",
  "allow_duplicates",
  "trusted_types_eval",
  "importmap_count",
]);

const TRUSTED_TYPES_ISOLATED_WORLDS_CLOSED_KEYS: ReadonlySet<string> = new Set([
  "iframe_about_blank_probed",
  "inner_html_blocked",
  "script_text_blocked",
  "worker_plain_string_blocked",
  "without_tt",
]);

const TRUSTED_TYPES_STATIC_SCAN_CLOSED_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "app_scope",
  "passed",
  "direct_worker_violations",
  "unsafe_sink_violations",
  "forbidden_policy_tokens",
]);

const TRUSTED_TYPES_POLICY_NAME_PATTERN = /^[a-zA-Z0-9#=_/@.%-]+$/;
const FORBIDDEN_EVIDENCE_TRUSTED_TYPES_TOKENS: ReadonlySet<string> = new Set([
  "allow-duplicates",
  "'allow-duplicates'",
  "trusted-types-eval",
  "'trusted-types-eval'",
  "*",
  "'none'",
  "none",
  "default",
]);

const APP_SCOPE_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;

const CSP_TELEMETRY_7D_CLOSED_KEYS: ReadonlySet<string> = new Set([
  "schema",
  "app_scope",
  "window_days",
  "violations_legitimate",
  "sources_independent",
  "eligible_for_enforce",
]);

/**
 * Schema fechado do artefato de telemetria CSP/Trusted Types de 7 dias.
 */
export interface CspTelemetry7dArtifact {
  readonly schema: `${string}/${typeof CSP_TELEMETRY_SCHEMA_SUFFIX}`;
  readonly app_scope: string;
  readonly window_days: number;
  readonly violations_legitimate: number;
  readonly sources_independent: readonly string[];
  readonly eligible_for_enforce: boolean;
}

/**
 * Enum fechado das 3 fontes independentes obrigatórias para promoção de
 * Trusted Types de Report-Only para Enforce (XSS-Gate G15–G18).
 */
export type TrustedTypesPromotionSource =
  | "static_scan"
  | "e2e_playwright"
  | "csp_report_7d";

/**
 * Evidência fechada de isolamento cross-realm (iframe `about:blank` e `Worker` sem `TrustedScriptURL`).
 */
export interface TrustedTypesIsolatedWorldsEvidenceV1 {
  readonly iframe_about_blank_probed: boolean;
  readonly inner_html_blocked: boolean;
  readonly script_text_blocked: boolean;
  readonly worker_plain_string_blocked: boolean;
  readonly without_tt: number;
}

/**
 * Schema fechado da evidência E2E Playwright Chromium para Trusted Types (`<app>/trusted-types-e2e/v1`).
 */
export interface TrustedTypesE2eEvidenceV1 {
  readonly schema: `${string}/trusted-types-e2e/v1`;
  readonly app_scope: string;
  readonly browser: "chromium";
  readonly routes_checked: readonly string[];
  readonly hydration_violations: number;
  readonly isolated_worlds: TrustedTypesIsolatedWorldsEvidenceV1;
  readonly csp_header_enforced: boolean;
  readonly policies_named: readonly string[];
  readonly allow_duplicates: false;
  readonly trusted_types_eval: false;
  readonly importmap_count: number;
}

/**
 * Schema fechado da evidência de varredura estática (`<app>/trusted-types-static-scan/v1`).
 */
export interface TrustedTypesStaticScanEvidenceV1 {
  readonly schema: `${string}/trusted-types-static-scan/v1`;
  readonly app_scope: string;
  readonly passed: boolean;
  readonly direct_worker_violations: number;
  readonly unsafe_sink_violations: number;
  readonly forbidden_policy_tokens: number;
}

/**
 * Schema fechado da decisão determinística de promoção 3-fontes para Trusted Types Enforce.
 */
export interface TrustedTypesPromotionDecisionV1 {
  readonly schema: `${string}/trusted-types-promotion-decision/v1`;
  readonly app_scope: string;
  readonly eligible_for_enforce: boolean;
  readonly sources_independent: readonly TrustedTypesPromotionSource[];
  readonly blocking_reasons: readonly string[];
}

/**
 * Entrada para avaliação fail-closed de promoção em 3 fontes independentes.
 */
export interface EvaluateTrustedTypesPromotion3SourcesInput {
  readonly appScope: string;
  readonly staticScan?: TrustedTypesStaticScanEvidenceV1 | null;
  readonly e2ePlaywright?: TrustedTypesE2eEvidenceV1 | null;
  readonly cspReport7d?: CspTelemetry7dArtifact | null;
  readonly requiredPolicies?: readonly string[];
}

/**
 * Resultado da avaliação 3-fontes contendo o objeto fechado e sua serialização canônica JCS (`UTF-8 -> NFC -> RFC 8785`).
 */
export interface TrustedTypesPromotionEvaluationResult {
  readonly decision: TrustedTypesPromotionDecisionV1;
  readonly canonicalJson: string;
}

/**
 * Schema fechado do recibo determinístico (`UTF-8 -> NFC -> JCS`) retornado por `purgeExpired(nowMs)`.
 * Sem campos opcionais ou livres não tipados.
 */
export interface CspPurgeReceipt {
  readonly app_scope: string;
  readonly cutoff_ms: number;
  readonly deleted_dedup: number;
  readonly deleted_events: number;
  readonly purged_at_ms: number;
  readonly retention_ms: number;
  readonly schema: `${string}/${typeof CSP_PURGE_RECEIPT_SCHEMA_SUFFIX}`;
}

/**
 * Opções de criação do store SQLite de relatórios CSP.
 * Invariante fail-closed: parâmetros numéricos informados devem ser finitos positivos (`Number.isFinite(v) && v > 0`),
 * rejeitando `NaN`, `Infinity`, `-Infinity` e valores `<= 0`.
 */
export interface SqliteCspReportStoreOptions {
  readonly maxDedupEntries?: number;
  readonly retentionMs?: number;
}

export interface ExportCspTelemetry7dOptions {
  readonly appScope?: string;
  readonly storePath?: string;
  readonly store?: CspReportStore;
  readonly now?: number;
  readonly windowDays?: number;
  readonly outputPath?: string;
}

/**
 * Contrato de persistência, sanitização LGPD e deduplicação para relatórios CSP em janela de 7 dias.
 *
 * Invariantes de segurança e privacidade (fail-closed):
 * - Sanitização LGPD determinística (`UTF-8 -> NFC`) de `document_uri`, `blocked_uri` e `source_file`
 *   (remoção de `?query`, `#fragment`, credenciais `user:pass@` e redação de PII em esquemas não-HTTP)
 *   e de `script_sample` (redação de e-mail, CPF, CNPJ, telefone BR e JWT/Bearer) antes de logar ou persistir.
 * - Rejeição fail-closed de valores não finitos ou não positivos (`NaN`, `Infinity`, `-Infinity`, `<= 0`)
 *   para `maxDedupEntries`, `dedupWindowMs`, `retentionMs` e `nowMs`.
 * - `purgeExpired(nowMs?)` expurga registros vencidos escopados por `app_scope` e retorna `CspPurgeReceipt` canônico.
 */
export interface CspReportStore {
  readonly appScope: string;
  recordIfNotDuplicate(
    record: CspReportRecord,
    nowMs: number,
    dedupWindowMs: number,
  ): boolean;
  exportTelemetry7d(
    options?: Omit<ExportCspTelemetry7dOptions, "store" | "storePath">,
  ): CspTelemetry7dArtifact;
  purgeExpired(nowMs?: number): CspPurgeReceipt;
  close(): void;
}

export type CspReportRequestHandler = ((
  req: NodeRequestWithOptionalBody,
  res: ServerResponse,
) => Promise<void>) & {
  close(): void;
};

/**
 * Normaliza e valida um `appScope` em modo fail-closed (UTF-8 -> NFC -> lowercase).
 */
export function normalizeCspAppScope(appScope: unknown): string {
  const canonical = canonicalizeCspField(appScope, 128).toLowerCase();
  if (!canonical || !APP_SCOPE_PATTERN.test(canonical)) {
    throw new Error(
      `FAIL_CLOSED: appScope inválido em csp-report-handler: "${String(appScope ?? "")}".`,
    );
  }
  return canonical;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalizeJcsValue(
  value: unknown,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (value === null) return null;
  const kind = typeof value;
  if (kind === "boolean") return value;
  if (kind === "string") return (value as string).normalize("NFC");
  if (kind === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new RangeError(
        "FAIL_CLOSED: número não finito (NaN/Infinity) rejeitado na canonicalização JCS.",
      );
    }
    return Object.is(num, -0) ? 0 : num;
  }
  if (
    kind === "undefined" ||
    kind === "bigint" ||
    kind === "symbol" ||
    kind === "function"
  ) {
    throw new TypeError(
      `FAIL_CLOSED: tipo não suportado na canonicalização JCS: ${kind}.`,
    );
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError(
        "FAIL_CLOSED: referência cíclica detectada na canonicalização JCS.",
      );
    }
    seen.add(value);
    const out: unknown[] = new Array(value.length);
    try {
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.prototype.hasOwnProperty.call(value, i)) {
          throw new TypeError(
            "FAIL_CLOSED: array esparso rejeitado na canonicalização JCS.",
          );
        }
        out[i] = canonicalizeJcsValue(value[i], seen);
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }
  if (!isPlainObject(value)) {
    throw new TypeError(
      "FAIL_CLOSED: objeto não plano rejeitado na canonicalização JCS.",
    );
  }
  if (seen.has(value)) {
    throw new TypeError(
      "FAIL_CLOSED: referência cíclica detectada na canonicalização JCS.",
    );
  }
  seen.add(value);
  try {
    const normalizedEntries = new Map<string, unknown>();
    for (const rawKey of Object.keys(value)) {
      const nfcKey = rawKey.normalize("NFC");
      if (normalizedEntries.has(nfcKey)) {
        throw new Error(
          `FAIL_CLOSED: colisão de chaves pós-NFC detectada na canonicalização JCS: "${nfcKey}".`,
        );
      }
      normalizedEntries.set(nfcKey, value[rawKey]);
    }
    const sortedKeys = [...normalizedEntries.keys()].sort(
      compareUtf16CodeUnits,
    );
    const out: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      out[key] = canonicalizeJcsValue(normalizedEntries.get(key), seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Serializa um valor JSON de forma determinística seguindo UTF-8 -> NFC -> RFC 8785 JCS.
 */
export function canonicalizeJcs(value: unknown): string {
  return JSON.stringify(canonicalizeJcsValue(value));
}

/**
 * Valida em modo fail-closed o schema fechado `CspTelemetry7dArtifact`,
 * incluindo vinculação estrita de `app_scope` e `schema` contra spoofing cross-app.
 */
export function validateCspTelemetry7dArtifact(
  artifact: unknown,
  expectedAppScope?: string,
): CspTelemetry7dArtifact {
  if (!isPlainObject(artifact)) {
    throw new Error(
      "FAIL_CLOSED: artefato CspTelemetry7dArtifact deve ser um objeto JSON plano.",
    );
  }

  const keys = Object.keys(artifact);
  if (keys.length !== CSP_TELEMETRY_7D_CLOSED_KEYS.size) {
    throw new Error(
      `FAIL_CLOSED: schema fechado CspTelemetry7dArtifact violado (chaves recebidas: ${keys.join(", ")}).`,
    );
  }
  for (const key of keys) {
    if (!CSP_TELEMETRY_7D_CLOSED_KEYS.has(key)) {
      throw new Error(
        `FAIL_CLOSED: chave não permitida no schema fechado CspTelemetry7dArtifact: "${key}".`,
      );
    }
  }

  const appScope = normalizeCspAppScope(artifact["app_scope"]);
  if (expectedAppScope !== undefined) {
    const expected = normalizeCspAppScope(expectedAppScope);
    if (appScope !== expected) {
      throw new Error(
        `FAIL_CLOSED: spoofing de app_scope rejeitado (esperado "${expected}", recebido "${appScope}").`,
      );
    }
  }

  const expectedSchema = `${appScope}/${CSP_TELEMETRY_SCHEMA_SUFFIX}`;
  const rawSchema =
    typeof artifact["schema"] === "string"
      ? artifact["schema"].normalize("NFC").trim()
      : "";
  if (rawSchema !== expectedSchema) {
    throw new Error(
      `FAIL_CLOSED: schema inválido em CspTelemetry7dArtifact (esperado "${expectedSchema}", recebido "${rawSchema}").`,
    );
  }

  const windowDays = artifact["window_days"];
  if (
    typeof windowDays !== "number" ||
    !Number.isInteger(windowDays) ||
    windowDays < 0
  ) {
    throw new Error(
      "FAIL_CLOSED: window_days inválido em CspTelemetry7dArtifact.",
    );
  }

  const violationsLegitimate = artifact["violations_legitimate"];
  if (
    typeof violationsLegitimate !== "number" ||
    !Number.isInteger(violationsLegitimate) ||
    violationsLegitimate < 0
  ) {
    throw new Error(
      "FAIL_CLOSED: violations_legitimate inválido em CspTelemetry7dArtifact.",
    );
  }

  const sourcesIndependent = artifact["sources_independent"];
  if (
    !Array.isArray(sourcesIndependent) ||
    sourcesIndependent.length === 0 ||
    !sourcesIndependent.every(
      (entry) => typeof entry === "string" && entry.trim().length > 0,
    )
  ) {
    throw new Error(
      "FAIL_CLOSED: sources_independent inválido em CspTelemetry7dArtifact.",
    );
  }

  const eligibleForEnforce = artifact["eligible_for_enforce"];
  if (typeof eligibleForEnforce !== "boolean") {
    throw new Error(
      "FAIL_CLOSED: eligible_for_enforce inválido em CspTelemetry7dArtifact.",
    );
  }
  if (
    eligibleForEnforce &&
    (windowDays < CSP_TELEMETRY_WINDOW_DAYS || violationsLegitimate > 0)
  ) {
    throw new Error(
      "FAIL_CLOSED: eligible_for_enforce inconsistente com window_days ou violations_legitimate.",
    );
  }

  return {
    schema: expectedSchema as CspTelemetry7dArtifact["schema"],
    app_scope: appScope,
    window_days: windowDays,
    violations_legitimate: violationsLegitimate,
    sources_independent: sourcesIndependent.map((entry) =>
      entry.normalize("NFC").trim(),
    ),
    eligible_for_enforce: eligibleForEnforce,
  };
}

function assertClosedObjectKeys(
  obj: Record<string, unknown>,
  expectedKeys: ReadonlySet<string>,
  schemaLabel: string,
): void {
  const keys = Object.keys(obj);
  if (keys.length !== expectedKeys.size) {
    throw new Error(
      `FAIL_CLOSED: schema fechado ${schemaLabel} violado (chaves recebidas: ${keys.join(", ")}).`,
    );
  }
  for (const key of keys) {
    if (!expectedKeys.has(key)) {
      throw new Error(
        `FAIL_CLOSED: chave não permitida no schema fechado ${schemaLabel}: "${key}".`,
      );
    }
  }
}

function assertNonNegativeInteger(value: unknown, fieldLabel: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new Error(`FAIL_CLOSED: ${fieldLabel} inválido (esperado inteiro >= 0).`);
  }
  return value;
}

/**
 * Valida em modo fail-closed o schema fechado `TrustedTypesE2eEvidenceV1`,
 * incluindo vinculação estrita de `app_scope`, `schema`, `browser: "chromium"`,
 * políticas nomeadas sem tokens proibidos e `isolated_worlds`.
 */
export function validateTrustedTypesE2eEvidenceV1(
  evidence: unknown,
  expectedAppScope?: string,
): TrustedTypesE2eEvidenceV1 {
  if (!isPlainObject(evidence)) {
    throw new Error(
      "FAIL_CLOSED: artefato TrustedTypesE2eEvidenceV1 deve ser um objeto JSON plano.",
    );
  }
  assertClosedObjectKeys(
    evidence,
    TRUSTED_TYPES_E2E_CLOSED_KEYS,
    "TrustedTypesE2eEvidenceV1",
  );

  const appScope = normalizeCspAppScope(evidence["app_scope"]);
  if (expectedAppScope !== undefined) {
    const expected = normalizeCspAppScope(expectedAppScope);
    if (appScope !== expected) {
      throw new Error(
        `FAIL_CLOSED: spoofing de app_scope rejeitado em TrustedTypesE2eEvidenceV1 (esperado "${expected}", recebido "${appScope}").`,
      );
    }
  }

  const expectedSchema = `${appScope}/${TRUSTED_TYPES_E2E_SCHEMA_SUFFIX}`;
  const rawSchema =
    typeof evidence["schema"] === "string"
      ? evidence["schema"].normalize("NFC").trim()
      : "";
  if (rawSchema !== expectedSchema) {
    throw new Error(
      `FAIL_CLOSED: schema inválido em TrustedTypesE2eEvidenceV1 (esperado "${expectedSchema}", recebido "${rawSchema}").`,
    );
  }

  if (evidence["browser"] !== "chromium") {
    throw new Error(
      `FAIL_CLOSED: browser inválido em TrustedTypesE2eEvidenceV1 (esperado "chromium", recebido "${String(evidence["browser"])}").`,
    );
  }

  const routesChecked = evidence["routes_checked"];
  if (
    !Array.isArray(routesChecked) ||
    routesChecked.length === 0 ||
    !routesChecked.every(
      (route) => typeof route === "string" && route.trim().length > 0,
    )
  ) {
    throw new Error(
      "FAIL_CLOSED: routes_checked inválido em TrustedTypesE2eEvidenceV1.",
    );
  }

  const hydrationViolations = assertNonNegativeInteger(
    evidence["hydration_violations"],
    "hydration_violations",
  );
  const importmapCount = assertNonNegativeInteger(
    evidence["importmap_count"],
    "importmap_count",
  );

  if (typeof evidence["csp_header_enforced"] !== "boolean") {
    throw new Error(
      "FAIL_CLOSED: csp_header_enforced inválido em TrustedTypesE2eEvidenceV1.",
    );
  }
  if (evidence["allow_duplicates"] !== false) {
    throw new Error(
      "FAIL_CLOSED: allow_duplicates deve ser false em TrustedTypesE2eEvidenceV1.",
    );
  }
  if (evidence["trusted_types_eval"] !== false) {
    throw new Error(
      "FAIL_CLOSED: trusted_types_eval deve ser false em TrustedTypesE2eEvidenceV1.",
    );
  }

  const policiesNamed = evidence["policies_named"];
  if (
    !Array.isArray(policiesNamed) ||
    policiesNamed.length === 0 ||
    !policiesNamed.every((entry) => typeof entry === "string")
  ) {
    throw new Error(
      "FAIL_CLOSED: policies_named inválido em TrustedTypesE2eEvidenceV1.",
    );
  }
  const normalizedPolicies: string[] = [];
  for (const rawPolicy of policiesNamed) {
    const trimmed = rawPolicy.normalize("NFC").trim();
    if (
      !trimmed ||
      FORBIDDEN_EVIDENCE_TRUSTED_TYPES_TOKENS.has(trimmed.toLowerCase()) ||
      !TRUSTED_TYPES_POLICY_NAME_PATTERN.test(trimmed)
    ) {
      throw new Error(
        `FAIL_CLOSED: política Trusted Types inválida ou proibida em TrustedTypesE2eEvidenceV1: "${rawPolicy}".`,
      );
    }
    normalizedPolicies.push(trimmed);
  }

  const isolatedWorlds = evidence["isolated_worlds"];
  if (!isPlainObject(isolatedWorlds)) {
    throw new Error(
      "FAIL_CLOSED: isolated_worlds deve ser um objeto JSON plano em TrustedTypesE2eEvidenceV1.",
    );
  }
  assertClosedObjectKeys(
    isolatedWorlds,
    TRUSTED_TYPES_ISOLATED_WORLDS_CLOSED_KEYS,
    "TrustedTypesIsolatedWorldsEvidenceV1",
  );

  if (
    typeof isolatedWorlds["iframe_about_blank_probed"] !== "boolean" ||
    typeof isolatedWorlds["inner_html_blocked"] !== "boolean" ||
    typeof isolatedWorlds["script_text_blocked"] !== "boolean" ||
    typeof isolatedWorlds["worker_plain_string_blocked"] !== "boolean"
  ) {
    throw new Error(
      "FAIL_CLOSED: campos booleanos de isolated_worlds inválidos em TrustedTypesE2eEvidenceV1.",
    );
  }
  const withoutTt = assertNonNegativeInteger(
    isolatedWorlds["without_tt"],
    "isolated_worlds.without_tt",
  );

  return {
    schema: expectedSchema as TrustedTypesE2eEvidenceV1["schema"],
    app_scope: appScope,
    browser: "chromium",
    routes_checked: routesChecked.map((route) => route.normalize("NFC").trim()),
    hydration_violations: hydrationViolations,
    isolated_worlds: {
      iframe_about_blank_probed: isolatedWorlds["iframe_about_blank_probed"],
      inner_html_blocked: isolatedWorlds["inner_html_blocked"],
      script_text_blocked: isolatedWorlds["script_text_blocked"],
      worker_plain_string_blocked:
        isolatedWorlds["worker_plain_string_blocked"],
      without_tt: withoutTt,
    },
    csp_header_enforced: evidence["csp_header_enforced"],
    policies_named: normalizedPolicies,
    allow_duplicates: false,
    trusted_types_eval: false,
    importmap_count: importmapCount,
  };
}

function validateTrustedTypesStaticScanEvidenceV1(
  evidence: unknown,
  expectedAppScope: string,
): TrustedTypesStaticScanEvidenceV1 {
  if (!isPlainObject(evidence)) {
    throw new Error(
      "FAIL_CLOSED: artefato TrustedTypesStaticScanEvidenceV1 deve ser um objeto JSON plano.",
    );
  }
  assertClosedObjectKeys(
    evidence,
    TRUSTED_TYPES_STATIC_SCAN_CLOSED_KEYS,
    "TrustedTypesStaticScanEvidenceV1",
  );

  const appScope = normalizeCspAppScope(evidence["app_scope"]);
  if (appScope !== expectedAppScope) {
    throw new Error(
      `FAIL_CLOSED: spoofing de app_scope rejeitado em TrustedTypesStaticScanEvidenceV1 (esperado "${expectedAppScope}", recebido "${appScope}").`,
    );
  }

  const expectedSchema = `${appScope}/${TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX}`;
  const rawSchema =
    typeof evidence["schema"] === "string"
      ? evidence["schema"].normalize("NFC").trim()
      : "";
  if (rawSchema !== expectedSchema) {
    throw new Error(
      `FAIL_CLOSED: schema inválido em TrustedTypesStaticScanEvidenceV1 (esperado "${expectedSchema}", recebido "${rawSchema}").`,
    );
  }

  if (typeof evidence["passed"] !== "boolean") {
    throw new Error(
      "FAIL_CLOSED: passed inválido em TrustedTypesStaticScanEvidenceV1.",
    );
  }

  const directWorkerViolations = assertNonNegativeInteger(
    evidence["direct_worker_violations"],
    "direct_worker_violations",
  );
  const unsafeSinkViolations = assertNonNegativeInteger(
    evidence["unsafe_sink_violations"],
    "unsafe_sink_violations",
  );
  const forbiddenPolicyTokens = assertNonNegativeInteger(
    evidence["forbidden_policy_tokens"],
    "forbidden_policy_tokens",
  );

  return {
    schema: expectedSchema as TrustedTypesStaticScanEvidenceV1["schema"],
    app_scope: appScope,
    passed: evidence["passed"],
    direct_worker_violations: directWorkerViolations,
    unsafe_sink_violations: unsafeSinkViolations,
    forbidden_policy_tokens: forbiddenPolicyTokens,
  };
}

/**
 * Avalia em modo fail-closed a elegibilidade de promoção para Trusted Types Enforce
 * exigindo 3 fontes independentes válidas (`static_scan`, `e2e_playwright`, `csp_report_7d`)
 * e emitindo `TrustedTypesPromotionDecisionV1` em JCS canônico (`UTF-8 -> NFC -> RFC 8785`).
 */
export function evaluateTrustedTypesPromotion3Sources(
  input: EvaluateTrustedTypesPromotion3SourcesInput,
): TrustedTypesPromotionEvaluationResult {
  const appScope = normalizeCspAppScope(input.appScope);
  const requiredPolicies =
    input.requiredPolicies ?? DEFAULT_TRUSTED_TYPES_POLICIES;

  const verifiedSources: TrustedTypesPromotionSource[] = [];
  const blockingReasons: string[] = [];

  // Fonte 1: static_scan
  if (input.staticScan === undefined || input.staticScan === null) {
    blockingReasons.push("static_scan:missing");
  } else {
    try {
      const scan = validateTrustedTypesStaticScanEvidenceV1(
        input.staticScan,
        appScope,
      );
      const sourceReasons: string[] = [];
      if (!scan.passed) {
        sourceReasons.push("static_scan:failed");
      }
      if (scan.direct_worker_violations > 0) {
        sourceReasons.push("static_scan:direct_worker_violations");
      }
      if (scan.unsafe_sink_violations > 0) {
        sourceReasons.push("static_scan:unsafe_sink_violations");
      }
      if (scan.forbidden_policy_tokens > 0) {
        sourceReasons.push("static_scan:forbidden_policy_tokens");
      }
      if (sourceReasons.length === 0) {
        verifiedSources.push("static_scan");
      } else {
        blockingReasons.push(...sourceReasons);
      }
    } catch {
      blockingReasons.push("static_scan:invalid_evidence");
    }
  }

  // Fonte 2: e2e_playwright
  if (input.e2ePlaywright === undefined || input.e2ePlaywright === null) {
    blockingReasons.push("e2e_playwright:missing");
  } else {
    try {
      const e2e = validateTrustedTypesE2eEvidenceV1(
        input.e2ePlaywright,
        appScope,
      );
      const sourceReasons: string[] = [];
      if (e2e.hydration_violations > 0) {
        sourceReasons.push("e2e_playwright:hydration_violations");
      }
      if (e2e.importmap_count > 0) {
        sourceReasons.push("e2e_playwright:importmap_present");
      }
      if (!e2e.csp_header_enforced) {
        sourceReasons.push("e2e_playwright:csp_header_not_enforced");
      }
      if (
        !e2e.isolated_worlds.iframe_about_blank_probed ||
        !e2e.isolated_worlds.inner_html_blocked ||
        !e2e.isolated_worlds.script_text_blocked ||
        !e2e.isolated_worlds.worker_plain_string_blocked ||
        e2e.isolated_worlds.without_tt > 0
      ) {
        sourceReasons.push("e2e_playwright:isolated_worlds_not_enforced");
      }
      const policySet = new Set(e2e.policies_named);
      for (const reqPolicy of requiredPolicies) {
        if (!policySet.has(reqPolicy)) {
          sourceReasons.push("e2e_playwright:missing_required_policy");
          break;
        }
      }
      if (sourceReasons.length === 0) {
        verifiedSources.push("e2e_playwright");
      } else {
        blockingReasons.push(...sourceReasons);
      }
    } catch {
      blockingReasons.push("e2e_playwright:invalid_evidence");
    }
  }

  // Fonte 3: csp_report_7d
  if (input.cspReport7d === undefined || input.cspReport7d === null) {
    blockingReasons.push("csp_report_7d:missing");
  } else {
    try {
      const telemetry = validateCspTelemetry7dArtifact(
        input.cspReport7d,
        appScope,
      );
      const sourceReasons: string[] = [];
      if (telemetry.window_days < CSP_TELEMETRY_WINDOW_DAYS) {
        sourceReasons.push("csp_report_7d:window_incomplete");
      }
      if (telemetry.violations_legitimate > 0) {
        sourceReasons.push("csp_report_7d:legitimate_violations");
      }
      if (!telemetry.eligible_for_enforce) {
        sourceReasons.push("csp_report_7d:not_eligible");
      }
      if (sourceReasons.length === 0) {
        verifiedSources.push("csp_report_7d");
      } else {
        blockingReasons.push(...sourceReasons);
      }
    } catch {
      blockingReasons.push("csp_report_7d:invalid_evidence");
    }
  }

  const eligibleForEnforce =
    blockingReasons.length === 0 &&
    verifiedSources.length === TRUSTED_TYPES_PROMOTION_SOURCES.length;

  const decision: TrustedTypesPromotionDecisionV1 = {
    schema: `${appScope}/${TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX}`,
    app_scope: appScope,
    eligible_for_enforce: eligibleForEnforce,
    sources_independent: verifiedSources,
    blocking_reasons: blockingReasons,
  };

  const canonicalJson = canonicalizeJcs(decision);
  return {
    decision: JSON.parse(canonicalJson) as TrustedTypesPromotionDecisionV1,
    canonicalJson,
  };
}

/**
 * Canonicaliza um campo textual de relatório CSP em UTF-8/NFC, removendo bytes NUL
 * e limitando o comprimento para deduplicação determinística e proteção contra abuso.
 */
export function canonicalizeCspField(
  value: unknown,
  maxLength: number = MAX_URI_FIELD_CHARS,
): string {
  if (typeof value !== "string") {
    return "";
  }
  const normalized = value.replace(/\0/g, "").normalize("NFC").trim();
  if (normalized.length <= maxLength) {
    return normalized;
  }
  return normalized.slice(0, maxLength);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function buildCanonicalViolation(
  source: Record<string, unknown>,
  fallbackDocumentUri = "",
): CanonicalCspViolation | null {
  const documentUri = sanitizeCspUri(
    source["document-uri"] ?? source["documentURL"] ?? fallbackDocumentUri,
    MAX_URI_FIELD_CHARS,
  );
  const violatedDirective = canonicalizeCspField(
    source["effective-directive"] ??
      source["effectiveDirective"] ??
      source["violated-directive"] ??
      source["violatedDirective"],
    MAX_URI_FIELD_CHARS,
  ).toLowerCase();
  const blockedUri = sanitizeCspUri(
    source["blocked-uri"] ?? source["blockedURL"],
    MAX_URI_FIELD_CHARS,
  );
  const scriptSample = redactCspSample(
    source["script-sample"] ?? source["sample"],
    MAX_SAMPLE_FIELD_CHARS,
  );
  const sourceFile = sanitizeCspUri(
    source["source-file"] ?? source["sourceFile"],
    MAX_URI_FIELD_CHARS,
  );
  const disposition =
    canonicalizeCspField(source["disposition"], 64).toLowerCase() || "report";

  if (!violatedDirective && !documentUri && !blockedUri) {
    return null;
  }

  return {
    documentUri,
    violatedDirective,
    blockedUri,
    scriptSample,
    sourceFile,
    disposition,
  };
}

/**
 * Extrai e canonicaliza violações CSP dos formatos suportados:
 * - `application/csp-report` / `application/json` (`{ "csp-report": { ... } }`)
 * - `application/reports+json` (array ou objeto Reporting API v1 com `type: "csp-violation"`)
 */
export function extractCspViolations(
  payload: unknown,
): CanonicalCspViolation[] {
  const violations: CanonicalCspViolation[] = [];

  if (Array.isArray(payload)) {
    for (const entry of payload) {
      const item = asRecord(entry);
      if (!item) continue;
      if (item["type"] === "csp-violation") {
        const body = asRecord(item["body"]);
        if (!body) continue;
        const fallbackUrl =
          typeof item["url"] === "string" ? item["url"] : "";
        const violation = buildCanonicalViolation(body, fallbackUrl);
        if (violation) violations.push(violation);
      } else if (asRecord(item["csp-report"])) {
        const violation = buildCanonicalViolation(
          asRecord(item["csp-report"]) as Record<string, unknown>,
        );
        if (violation) violations.push(violation);
      }
    }
    return violations;
  }

  const root = asRecord(payload);
  if (!root) {
    return violations;
  }

  const legacyReport = asRecord(root["csp-report"]);
  if (legacyReport) {
    const violation = buildCanonicalViolation(legacyReport);
    if (violation) violations.push(violation);
    return violations;
  }

  if (root["type"] === "csp-violation") {
    const body = asRecord(root["body"]);
    if (body) {
      const fallbackUrl = typeof root["url"] === "string" ? root["url"] : "";
      const violation = buildCanonicalViolation(body, fallbackUrl);
      if (violation) violations.push(violation);
    }
    return violations;
  }

  return violations;
}

/**
 * Classifica uma violação CSP na taxonomia fechada de ruído:
 * `legitimate | extension | browser_quirk | low_volume`.
 * Por segurança (fail-closed), violações não reconhecidas como ruído são
 * classificadas como `legitimate`.
 */
export function classifyCspViolation(
  violation: CanonicalCspViolation,
): CspViolationNoiseCategory {
  const candidateUris = [
    violation.blockedUri,
    violation.sourceFile,
    violation.documentUri,
  ];

  if (candidateUris.some((uri) => EXTENSION_URI_PATTERN.test(uri))) {
    return "extension";
  }

  if (
    BROWSER_QUIRK_URI_PATTERN.test(violation.blockedUri) ||
    BROWSER_QUIRK_URI_PATTERN.test(violation.sourceFile) ||
    (violation.blockedUri === "eval" &&
      !violation.sourceFile &&
      BROWSER_QUIRK_URI_PATTERN.test(violation.documentUri))
  ) {
    return "browser_quirk";
  }

  if (
    (!violation.documentUri &&
      !violation.blockedUri &&
      !violation.scriptSample) ||
    ((violation.blockedUri === "data" || violation.blockedUri === "blob") &&
      !violation.sourceFile &&
      !SCRIPT_OR_TRUSTED_TYPES_DIRECTIVE_PATTERN.test(
        violation.violatedDirective,
      ))
  ) {
    return "low_volume";
  }

  return "legitimate";
}

/**
 * Calcula o hash SHA-256 determinístico de deduplicação em UTF-8/NFC sobre
 * `appScope`, `document-uri`, `violated-directive`, `blocked-uri` e `script-sample`.
 */
export function computeCspViolationFingerprint(
  appScope: string,
  violation: CanonicalCspViolation,
): string {
  const canonicalPayload = JSON.stringify([
    canonicalizeCspField(appScope, 128),
    violation.documentUri,
    violation.violatedDirective,
    violation.blockedUri,
    violation.scriptSample,
  ]);
  return createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
}

function normalizeContentType(headerValue: string | string[] | undefined): string {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw) return "";
  return raw.split(";")[0].trim().toLowerCase();
}

function readRawBodyWithLimit(
  req: NodeRequestWithOptionalBody,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; status: 413 | 400 }> {
  if (req.body !== undefined) {
    if (Buffer.isBuffer(req.body)) {
      if (req.body.byteLength > maxBytes) {
        return Promise.resolve({ ok: false, status: 413 });
      }
      return Promise.resolve({ ok: true, text: req.body.toString("utf8") });
    }
    if (typeof req.body === "string") {
      if (Buffer.byteLength(req.body, "utf8") > maxBytes) {
        return Promise.resolve({ ok: false, status: 413 });
      }
      return Promise.resolve({ ok: true, text: req.body });
    }
    try {
      const serialized = JSON.stringify(req.body);
      if (Buffer.byteLength(serialized, "utf8") > maxBytes) {
        return Promise.resolve({ ok: false, status: 413 });
      }
      return Promise.resolve({ ok: true, text: serialized });
    } catch {
      return Promise.resolve({ ok: false, status: 400 });
    }
  }

  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let exceeded = false;
    let settled = false;

    const finish = (
      result: { ok: true; text: string } | { ok: false; status: 413 | 400 },
    ) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    req.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        exceeded = true;
        chunks.length = 0;
        if (totalBytes > maxBytes * 4) {
          req.destroy();
          finish({ ok: false, status: 413 });
        }
        return;
      }
      if (!exceeded) {
        chunks.push(buf);
      }
    });

    req.on("end", () => {
      if (exceeded) {
        finish({ ok: false, status: 413 });
        return;
      }
      finish({ ok: true, text: Buffer.concat(chunks).toString("utf8") });
    });

    req.on("error", () => {
      finish({ ok: false, status: exceeded ? 413 : 400 });
    });
  });
}

function defaultOnReport(record: CspReportRecord): void {
  console.warn(
    JSON.stringify({
      event: "csp_violation_report",
      ...record,
    }),
  );
}

function normalizeStorePath(storePath: unknown): string {
  if (typeof storePath !== "string") {
    throw new Error("FAIL_CLOSED: storePath inválido em csp-report-handler.");
  }
  const trimmed = storePath.trim();
  if (!trimmed || trimmed.includes("\0")) {
    throw new Error("FAIL_CLOSED: storePath inválido em csp-report-handler.");
  }
  return trimmed === ":memory:" ? ":memory:" : resolve(trimmed);
}

function extractDeclaredAppScopes(payload: unknown): string[] {
  const scopes: string[] = [];
  const inspectRecord = (obj: Record<string, unknown> | null): void => {
    if (!obj) return;
    for (const key of ["app_scope", "appScope"]) {
      if (obj[key] !== undefined && obj[key] !== null) {
        scopes.push(
          typeof obj[key] === "string"
            ? canonicalizeCspField(obj[key], 128).toLowerCase()
            : "__invalid__",
        );
      }
    }
  };

  if (Array.isArray(payload)) {
    for (const entry of payload) {
      const item = asRecord(entry);
      if (!item) continue;
      inspectRecord(item);
      inspectRecord(asRecord(item["body"]));
      inspectRecord(asRecord(item["csp-report"]));
    }
    return scopes;
  }

  const root = asRecord(payload);
  if (!root) return scopes;
  inspectRecord(root);
  inspectRecord(asRecord(root["csp-report"]));
  inspectRecord(asRecord(root["body"]));
  return scopes;
}

function hasCrossAppScopeSpoofing(
  payload: unknown,
  expectedAppScope: string,
): boolean {
  const declaredScopes = extractDeclaredAppScopes(payload);
  return declaredScopes.some((scope) => scope !== expectedAppScope);
}

/**
 * Cria um store persistente em `node:sqlite` (WAL + transações `BEGIN IMMEDIATE`)
 * particionado por `appScope` para deduplicação entre reinícios e exportação 7d.
 */
export function createSqliteCspReportStore(
  appScope: string,
  storePath: string,
  options: SqliteCspReportStoreOptions = {},
): CspReportStore {
  const normalizedScope = normalizeCspAppScope(appScope);
  const resolvedPath = normalizeStorePath(storePath);
  const maxDedupEntries = assertPositiveFiniteNumber(
    options.maxDedupEntries ?? DEFAULT_MAX_DEDUP_ENTRIES,
    "maxDedupEntries",
  );
  const retentionMs = Math.trunc(
    assertPositiveFiniteNumber(
      options.retentionMs ?? SQLITE_RETENTION_DAYS * DAY_MS,
      "retentionMs",
    ),
  );

  let db: SqliteDatabaseLike | null = null;

  function ensureDb(): SqliteDatabaseLike {
    if (db) return db;
    if (resolvedPath !== ":memory:") {
      mkdirSync(dirname(resolvedPath), { recursive: true });
    }
    const { DatabaseSync } = loadNodeSqlite();
    const instance = new DatabaseSync(resolvedPath);
    instance.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS csp_report_meta (
        app_scope TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (app_scope, key)
      );
      CREATE TABLE IF NOT EXISTS csp_report_dedup (
        app_scope TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        last_seen_ms INTEGER NOT NULL,
        PRIMARY KEY (app_scope, fingerprint)
      );
      CREATE TABLE IF NOT EXISTS csp_report_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        app_scope TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        category TEXT NOT NULL,
        received_at TEXT NOT NULL,
        received_at_ms INTEGER NOT NULL,
        document_uri TEXT NOT NULL,
        violated_directive TEXT NOT NULL,
        blocked_uri TEXT NOT NULL,
        script_sample TEXT NOT NULL,
        source_file TEXT NOT NULL,
        disposition TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_csp_report_events_scope_time
        ON csp_report_events (app_scope, received_at_ms);
      CREATE INDEX IF NOT EXISTS idx_csp_report_dedup_scope_time
        ON csp_report_dedup (app_scope, last_seen_ms);
    `);
    db = instance;
    return instance;
  }

  return {
    appScope: normalizedScope,

    recordIfNotDuplicate(
      record: CspReportRecord,
      nowMs: number,
      dedupWindowMs: number,
    ): boolean {
      const recordScope = normalizeCspAppScope(record.appScope);
      if (recordScope !== normalizedScope) {
        throw new Error(
          `FAIL_CLOSED: spoofing de appScope rejeitado no store (esperado "${normalizedScope}", recebido "${recordScope}").`,
        );
      }
      const validNowMs = assertPositiveFiniteNumber(nowMs, "nowMs");
      const validDedupWindowMs = assertPositiveFiniteNumber(
        dedupWindowMs,
        "dedupWindowMs",
      );
      const ts = Math.trunc(validNowMs);
      const sanitizedDocumentUri = sanitizeCspUri(
        record.violation.documentUri,
        MAX_URI_FIELD_CHARS,
      );
      const sanitizedBlockedUri = sanitizeCspUri(
        record.violation.blockedUri,
        MAX_URI_FIELD_CHARS,
      );
      const sanitizedScriptSample = redactCspSample(
        record.violation.scriptSample,
        MAX_SAMPLE_FIELD_CHARS,
      );
      const sanitizedSourceFile = sanitizeCspUri(
        record.violation.sourceFile,
        MAX_URI_FIELD_CHARS,
      );
      const instance = ensureDb();
      instance.exec("BEGIN IMMEDIATE");
      try {
        instance
          .prepare(
            `INSERT INTO csp_report_meta (app_scope, key, value)
             VALUES (?, 'collection_started_at', ?)
             ON CONFLICT (app_scope, key) DO UPDATE SET
               value = CASE
                 WHEN CAST(excluded.value AS INTEGER) < CAST(csp_report_meta.value AS INTEGER)
                   THEN excluded.value
                 ELSE csp_report_meta.value
               END`,
          )
          .run(normalizedScope, String(ts));

        const existing = instance
          .prepare(
            `SELECT last_seen_ms FROM csp_report_dedup
             WHERE app_scope = ? AND fingerprint = ?`,
          )
          .get(normalizedScope, record.fingerprint);

        if (
          existing !== undefined &&
          ts - Number(existing["last_seen_ms"]) < validDedupWindowMs
        ) {
          instance.exec("COMMIT");
          return false;
        }

        instance
          .prepare(
            `INSERT INTO csp_report_dedup (app_scope, fingerprint, last_seen_ms)
             VALUES (?, ?, ?)
             ON CONFLICT (app_scope, fingerprint) DO UPDATE SET
               last_seen_ms = excluded.last_seen_ms`,
          )
          .run(normalizedScope, record.fingerprint, ts);

        instance
          .prepare(
            `INSERT INTO csp_report_events (
               app_scope,
               fingerprint,
               category,
               received_at,
               received_at_ms,
               document_uri,
               violated_directive,
               blocked_uri,
               script_sample,
               source_file,
               disposition
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            normalizedScope,
            record.fingerprint,
            record.category,
            record.receivedAt,
            ts,
            sanitizedDocumentUri,
            record.violation.violatedDirective,
            sanitizedBlockedUri,
            sanitizedScriptSample,
            sanitizedSourceFile,
            record.violation.disposition,
          );

        const dedupCountRow = instance
          .prepare(
            `SELECT COUNT(*) AS total FROM csp_report_dedup WHERE app_scope = ?`,
          )
          .get(normalizedScope);
        if (Number(dedupCountRow?.["total"] ?? 0) > maxDedupEntries) {
          instance
            .prepare(
              `DELETE FROM csp_report_dedup
               WHERE app_scope = ? AND last_seen_ms <= ?`,
            )
            .run(normalizedScope, ts - validDedupWindowMs);
        }

        const retentionCutoff = ts - retentionMs;
        if (retentionCutoff > 0) {
          instance
            .prepare(
              `DELETE FROM csp_report_events
               WHERE app_scope = ? AND received_at_ms < ?`,
            )
            .run(normalizedScope, retentionCutoff);
        }

        instance.exec("COMMIT");
        return true;
      } catch (error) {
        try {
          instance.exec("ROLLBACK");
        } catch {
          // Ignora falha secundária de rollback.
        }
        throw error;
      }
    },

    exportTelemetry7d(
      exportOptions: Omit<
        ExportCspTelemetry7dOptions,
        "store" | "storePath"
      > = {},
    ): CspTelemetry7dArtifact {
      if (exportOptions.appScope !== undefined) {
        const requestedScope = normalizeCspAppScope(exportOptions.appScope);
        if (requestedScope !== normalizedScope) {
          throw new Error(
            `FAIL_CLOSED: spoofing de appScope rejeitado em exportTelemetry7d (esperado "${normalizedScope}", recebido "${requestedScope}").`,
          );
        }
      }

      const targetWindowDays =
        exportOptions.windowDays ?? CSP_TELEMETRY_WINDOW_DAYS;
      if (!Number.isInteger(targetWindowDays) || targetWindowDays <= 0) {
        throw new RangeError(
          "FAIL_CLOSED: windowDays deve ser um inteiro positivo.",
        );
      }

      const nowMs = assertPositiveFiniteNumber(
        exportOptions.now ?? Date.now(),
        "now",
      );

      const instance = ensureDb();
      const windowStartMs = nowMs - targetWindowDays * DAY_MS;

      const metaRow = instance
        .prepare(
          `SELECT value FROM csp_report_meta
           WHERE app_scope = ? AND key = 'collection_started_at'`,
        )
        .get(normalizedScope);

      const startedAtMs =
        metaRow !== undefined ? Number(metaRow["value"]) : Number.NaN;
      const elapsedDays = Number.isFinite(startedAtMs)
        ? Math.floor(Math.max(0, nowMs - startedAtMs) / DAY_MS)
        : 0;

      const legitimateRow = instance
        .prepare(
          `SELECT COUNT(*) AS count FROM csp_report_events
           WHERE app_scope = ?
             AND category = 'legitimate'
             AND received_at_ms >= ?
             AND received_at_ms <= ?`,
        )
        .get(normalizedScope, windowStartMs, nowMs);

      const violationsLegitimate = Number(legitimateRow?.["count"] ?? 0);
      const eligibleForEnforce =
        elapsedDays >= targetWindowDays && violationsLegitimate === 0;

      const artifact = validateCspTelemetry7dArtifact(
        {
          schema: `${normalizedScope}/${CSP_TELEMETRY_SCHEMA_SUFFIX}`,
          app_scope: normalizedScope,
          window_days: elapsedDays,
          violations_legitimate: violationsLegitimate,
          sources_independent: [SQLITE_TELEMETRY_SOURCE],
          eligible_for_enforce: eligibleForEnforce,
        },
        normalizedScope,
      );

      if (exportOptions.outputPath !== undefined) {
        const outPath = normalizeStorePath(exportOptions.outputPath);
        if (outPath === ":memory:") {
          throw new Error(
            "FAIL_CLOSED: outputPath inválido em exportTelemetry7d.",
          );
        }
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, `${canonicalizeJcs(artifact)}\n`, "utf8");
      }

      return artifact;
    },

    purgeExpired(nowMs?: number): CspPurgeReceipt {
      const validNowMs = assertPositiveFiniteNumber(
        nowMs ?? Date.now(),
        "nowMs",
      );
      const ts = Math.trunc(validNowMs);
      const cutoffMs = Math.max(0, ts - retentionMs);
      const instance = ensureDb();
      instance.exec("BEGIN IMMEDIATE");
      try {
        const eventsResult = instance
          .prepare(
            `DELETE FROM csp_report_events
             WHERE app_scope = ? AND received_at_ms < ?`,
          )
          .run(normalizedScope, cutoffMs);
        const dedupResult = instance
          .prepare(
            `DELETE FROM csp_report_dedup
             WHERE app_scope = ? AND last_seen_ms < ?`,
          )
          .run(normalizedScope, cutoffMs);
        instance.exec("COMMIT");

        const receipt: CspPurgeReceipt = {
          app_scope: normalizedScope,
          cutoff_ms: cutoffMs,
          deleted_dedup: Number(dedupResult?.changes ?? 0),
          deleted_events: Number(eventsResult?.changes ?? 0),
          purged_at_ms: ts,
          retention_ms: retentionMs,
          schema: `${normalizedScope}/${CSP_PURGE_RECEIPT_SCHEMA_SUFFIX}`,
        };
        return JSON.parse(canonicalizeJcs(receipt)) as CspPurgeReceipt;
      } catch (error) {
        try {
          instance.exec("ROLLBACK");
        } catch {
          // Ignora falha secundária de rollback.
        }
        throw error;
      }
    },

    close(): void {
      if (db) {
        db.close();
        db = null;
      }
    },
  };
}

/**
 * Exporta o resumo fechado de 7 dias (`CspTelemetry7dArtifact`) a partir de um
 * `CspReportStore` ou caminho SQLite (`storePath`), com canonicalização JCS opcional em `outputPath`.
 */
export function exportCspTelemetry7d(
  options: ExportCspTelemetry7dOptions,
): CspTelemetry7dArtifact {
  if (options.store) {
    return options.store.exportTelemetry7d({
      appScope: options.appScope,
      now: options.now,
      windowDays: options.windowDays,
      outputPath: options.outputPath,
    });
  }
  if (!options.storePath) {
    throw new Error(
      "FAIL_CLOSED: exportCspTelemetry7d exige store ou storePath.",
    );
  }
  const appScope = normalizeCspAppScope(options.appScope);
  const store = createSqliteCspReportStore(appScope, options.storePath);
  try {
    return store.exportTelemetry7d({
      appScope,
      now: options.now,
      windowDays: options.windowDays,
      outputPath: options.outputPath,
    });
  } finally {
    store.close();
  }
}

/**
 * Cria um handler HTTP/Express para `POST /api/csp-report`:
 * - Aceita `application/csp-report`, `application/reports+json` e `application/json` até `maxBytes` (64 KiB);
 * - Retorna `413` quando excede o limite, `415` para Content-Type não suportado, `400` para JSON malformado e `403` para spoofing cross-app (fail-closed);
 * - Deduplica por fingerprint UTF-8/NFC dentro de `dedupWindowMs` (10 minutos), usando SQLite como fonte única quando `store`/`storePath` está configurado;
 * - Retorna `204 No Content` fire-and-forget.
 */
export function createCspReportHandler(
  options: CspReportHandlerOptions,
): CspReportRequestHandler {
  const appScope = normalizeCspAppScope(options.appScope);
  const maxBytes = assertPositiveFiniteNumber(
    options.maxBytes ?? MAX_CSP_REPORT_BYTES,
    "maxBytes",
  );
  const dedupWindowMs = assertPositiveFiniteNumber(
    options.dedupWindowMs ?? DEDUP_WINDOW_MS,
    "dedupWindowMs",
  );
  const maxDedupEntries = assertPositiveFiniteNumber(
    options.maxDedupEntries ?? DEFAULT_MAX_DEDUP_ENTRIES,
    "maxDedupEntries",
  );
  const now = options.now ?? (() => Date.now());

  let activeStore: CspReportStore | null = null;
  let ownsStore = false;

  if (options.store) {
    const storeScope = normalizeCspAppScope(options.store.appScope);
    if (storeScope !== appScope) {
      throw new Error(
        `FAIL_CLOSED: spoofing de appScope rejeitado em createCspReportHandler (handler "${appScope}", store "${storeScope}").`,
      );
    }
    activeStore = options.store;
  } else if (options.storePath !== undefined) {
    activeStore = createSqliteCspReportStore(appScope, options.storePath, {
      maxDedupEntries,
    });
    ownsStore = true;
  }

  const onReport = activeStore
    ? options.onReport
    : (options.onReport ?? defaultOnReport);

  const dedupCache = activeStore ? null : new Map<string, number>();

  function pruneDedupCache(nowMs: number): void {
    if (!dedupCache) return;
    for (const [key, timestamp] of dedupCache) {
      if (nowMs - timestamp >= dedupWindowMs) {
        dedupCache.delete(key);
      }
    }
    while (dedupCache.size >= maxDedupEntries) {
      const oldestKey = dedupCache.keys().next().value;
      if (oldestKey === undefined) break;
      dedupCache.delete(oldestKey);
    }
  }

  const cspReportHandler = async function cspReportHandler(
    req: NodeRequestWithOptionalBody,
    res: ServerResponse,
  ): Promise<void> {
    const contentType = normalizeContentType(req.headers["content-type"]);
    if (!ACCEPTED_CONTENT_TYPE_SET.has(contentType)) {
      res.statusCode = 415;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(
        JSON.stringify({
          error: "Content-Type não suportado para relatório CSP.",
        }),
      );
      return;
    }

    const contentLengthHeader = req.headers["content-length"];
    const declaredLength =
      typeof contentLengthHeader === "string"
        ? Number.parseInt(contentLengthHeader, 10)
        : Number.NaN;
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      res.statusCode = 413;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(
        JSON.stringify({ error: "Relatório CSP excede o limite de 64 KiB." }),
      );
      return;
    }

    const bodyResult = await readRawBodyWithLimit(req, maxBytes);
    if (!bodyResult.ok) {
      res.statusCode = bodyResult.status;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(
        JSON.stringify({
          error:
            bodyResult.status === 413
              ? "Relatório CSP excede o limite de 64 KiB."
              : "Relatório CSP inválido.",
        }),
      );
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyResult.text);
    } catch {
      res.statusCode = 400;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ error: "JSON inválido em relatório CSP." }));
      return;
    }

    if (hasCrossAppScopeSpoofing(parsed, appScope)) {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(
        JSON.stringify({
          error: "Escopo de aplicação divergente em relatório CSP.",
        }),
      );
      return;
    }

    const violations = extractCspViolations(parsed);
    const nowMs = assertPositiveFiniteNumber(now(), "nowMs");
    const receivedAt = new Date(nowMs).toISOString();

    for (const violation of violations) {
      const fingerprint = computeCspViolationFingerprint(appScope, violation);
      const record: CspReportRecord = {
        appScope,
        fingerprint,
        category: classifyCspViolation(violation),
        receivedAt,
        violation,
      };

      if (activeStore) {
        let persisted = false;
        try {
          persisted = activeStore.recordIfNotDuplicate(
            record,
            nowMs,
            dedupWindowMs,
          );
        } catch {
          // Telemetria fire-and-forget não pode interromper a resposta HTTP.
          continue;
        }
        if (!persisted) {
          continue;
        }
      } else if (dedupCache) {
        const previousSeen = dedupCache.get(fingerprint);
        if (previousSeen !== undefined && nowMs - previousSeen < dedupWindowMs) {
          continue;
        }
        if (dedupCache.size >= maxDedupEntries) {
          pruneDedupCache(nowMs);
        }
        dedupCache.set(fingerprint, nowMs);
      }

      if (onReport) {
        try {
          onReport(record);
        } catch {
          // Telemetria fire-and-forget não pode interromper a resposta HTTP.
        }
      }
    }

    res.statusCode = 204;
    res.end();
  } as CspReportRequestHandler;

  cspReportHandler.close = () => {
    if (ownsStore && activeStore) {
      activeStore.close();
    }
  };

  return cspReportHandler;
}
