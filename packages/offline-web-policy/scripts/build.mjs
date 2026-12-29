import { execFileSync } from "node:child_process";
import {
  chmodSync,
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
const STYLES_DIR = join(PKG_DIR, "styles");
const DIST_DIR = join(PKG_DIR, "dist");
const DIST_FONTS_DIR = join(DIST_DIR, "fonts");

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
mkdirSync(DIST_FONTS_DIR, { recursive: true });

const tsc = findTsc();
if (tsc) {
  execFileSync(tsc, ["-p", join(PKG_DIR, "tsconfig.json")], {
    cwd: PKG_DIR,
    stdio: "inherit",
  });
} else {
  // Fallback sem dependências externas usando Node 22+ stripTypeScriptTypes.
  const { stripTypeScriptTypes } = await import("node:module");
  for (const file of readdirSync(SRC_DIR)) {
    if (!file.endsWith(".ts")) continue;
    const source = readFileSync(join(SRC_DIR, file), "utf8");
    const stripped = stripTypeScriptTypes(source, { mode: "strip" });
    writeFileSync(join(DIST_DIR, file.replace(/\.ts$/, ".js")), stripped, "utf8");
    writeFileSync(
      join(DIST_DIR, file.replace(/\.ts$/, ".d.ts")),
      buildFallbackDts(file),
      "utf8",
    );
  }
}

for (const cssFile of readdirSync(STYLES_DIR)) {
  if (!cssFile.endsWith(".css")) continue;
  cpSync(join(STYLES_DIR, cssFile), join(DIST_FONTS_DIR, cssFile));
}

// Emite módulo ESM enxuto e browser-safe (sem dependências Node) para páginas estáticas.
{
  const { stripTypeScriptTypes } = await import("node:module");
  const tsSource = readFileSync(join(SRC_DIR, "blob-download.ts"), "utf8");
  const stripped = stripTypeScriptTypes(tsSource, { mode: "strip" });
  const browserEsm =
    stripped
      .replace(/[ \t]+$/gm, "")
      .replace(/[ \t]+([,)])/g, "$1")
      .replace(/\(\s+([a-zA-Z_$][\w$]*)\s+\)/g, "($1)")
      .replace(/const (\w+)[ \t]+=/g, "const $1 =")
      .replace(/let (\w+)[ \t]+=/g, "let $1 =")
      .replace(/let (\w+)[ \t]+;/g, "let $1;")
      .replace(/\)\s+\{/g, ") {")
      .replace(/\)[ \t]+=>/g, ") =>")
      .replace(/\n{3,}/g, "\n\n")
      .trim() + "\n";
  writeFileSync(join(DIST_DIR, "blob-download.browser.mjs"), browserEsm, "utf8");
}

const cliPath = join(DIST_DIR, "cli.js");
if (existsSync(cliPath)) {
  chmodSync(cliPath, 0o755);
}

console.log("@arkhe/offline-web-policy build concluído.");

function buildFallbackDts(file) {
  if (file === "csp.ts") {
    return `export type CspTarget = "http" | "meta";
export interface TrustedTypesEnforcementOptions {
  readonly enforceTrustedTypes?: boolean;
  readonly trustedTypesPolicies?: readonly string[];
  readonly enforce?: boolean;
  readonly policies?: readonly string[];
  readonly reportUri?: string;
  readonly reportTo?: string;
}
export interface CspOptions extends TrustedTypesEnforcementOptions {
  readonly allowWasm?: boolean;
  readonly scriptNonce?: string;
  readonly allowInlineStyle?: boolean;
  readonly allowLocalhostConnect?: boolean;
  readonly solanaRpcOrigins?: readonly string[];
  readonly connectSrc?: readonly string[];
  readonly imgSrc?: readonly string[];
  readonly mediaSrc?: readonly string[];
  readonly workerSrc?: readonly string[];
  readonly target?: CspTarget;
  readonly trustedTypes?: TrustedTypesEnforcementOptions;
}
export interface VercelHeaderItem {
  readonly key: string;
  readonly value: string;
}
export interface VercelHeaderRule {
  readonly source: string;
  readonly headers: readonly VercelHeaderItem[];
}
export interface TrustedTypesReportOnlyOptions {
  readonly policies?: readonly string[];
  readonly reportUri?: string;
  readonly reportTo?: string;
}
export declare const CSP_VIOLATION_NOISE_CATEGORIES: readonly ["legitimate", "extension", "browser_quirk", "low_volume"];
export type CspViolationNoiseCategory = (typeof CSP_VIOLATION_NOISE_CATEGORIES)[number];
export declare const CSP_REPORT_ACCEPTED_CONTENT_TYPES: readonly ["application/csp-report", "application/reports+json", "application/json"];
export type CspReportContentType = (typeof CSP_REPORT_ACCEPTED_CONTENT_TYPES)[number];
export declare const MAX_CSP_REPORT_BYTES = 65536;
export declare const DEDUP_WINDOW_MS = 600000;
export declare const REPORTING_ENDPOINT_GROUP = "csp-endpoint";
export declare const REPORT_URI = "/api/csp-report";
export interface CspReportCollectorContract {
  readonly maxReportBytes: typeof MAX_CSP_REPORT_BYTES;
  readonly dedupWindowMs: typeof DEDUP_WINDOW_MS;
  readonly reportingEndpointGroup: typeof REPORTING_ENDPOINT_GROUP;
  readonly reportUri: typeof REPORT_URI;
  readonly noiseCategories: readonly CspViolationNoiseCategory[];
  readonly acceptedContentTypes: readonly CspReportContentType[];
}
export declare const CSP_REPORT_COLLECTOR_CONTRACT: CspReportCollectorContract;
export interface CanonicalCspViolation {
  readonly documentUri: string;
  readonly violatedDirective: string;
  readonly blockedUri: string;
  readonly scriptSample: string;
  readonly sourceFile: string;
  readonly disposition: string;
}
export interface CspReportRecord {
  readonly appScope: string;
  readonly fingerprint: string;
  readonly category: CspViolationNoiseCategory;
  readonly receivedAt: string;
  readonly violation: CanonicalCspViolation;
}
export interface CspReportHandlerOptions {
  readonly appScope: string;
  readonly maxBytes?: number;
  readonly dedupWindowMs?: number;
  readonly maxDedupEntries?: number;
  readonly now?: () => number;
  readonly onReport?: (record: CspReportRecord) => void;
  readonly storePath?: string;
  readonly store?: import("./csp-report-handler.js").CspReportStore;
}
export declare const DEFAULT_TRUSTED_TYPES_POLICIES: readonly string[];
export declare const FORBIDDEN_REMOTE_HOST_PATTERNS: readonly RegExp[];
export declare const OFFLINE_CSP: string;
export declare function buildOfflineCsp(options?: CspOptions): string;
export declare function buildReportingEndpointsHeader(group?: string, uri?: string): string;
export declare function buildTrustedTypesReportOnlyCsp(options?: TrustedTypesReportOnlyOptions): string;
export declare function buildCspMetaTag(options?: CspOptions): string;
export declare function buildVercelSecurityHeaders(options?: CspOptions, source?: string): VercelHeaderRule;
export declare function parseCsp(header: string): Map<string, string[]>;
`;
  }
  if (file === "csp-report-handler.ts") {
    return `import type { IncomingMessage, ServerResponse } from "node:http";
import type { CanonicalCspViolation, CspReportHandlerOptions, CspReportRecord, CspViolationNoiseCategory } from "./csp.js";
export declare const CSP_TELEMETRY_WINDOW_DAYS = 7;
export declare const CSP_TELEMETRY_SCHEMA_SUFFIX = "trusted-types-telemetry-7d/v1";
export declare const CSP_PURGE_RECEIPT_SCHEMA_SUFFIX = "csp-report-purge-receipt/v1";
export declare const TRUSTED_TYPES_E2E_SCHEMA_SUFFIX = "trusted-types-e2e/v1";
export declare const TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX = "trusted-types-static-scan/v1";
export declare const TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX = "trusted-types-promotion-decision/v1";
export declare const TRUSTED_TYPES_PROMOTION_SOURCES: readonly TrustedTypesPromotionSource[];
export interface CspTelemetry7dArtifact {
  readonly schema: \`\${string}/\${typeof CSP_TELEMETRY_SCHEMA_SUFFIX}\`;
  readonly app_scope: string;
  readonly window_days: number;
  readonly violations_legitimate: number;
  readonly sources_independent: readonly string[];
  readonly eligible_for_enforce: boolean;
}
export type TrustedTypesPromotionSource = "static_scan" | "e2e_playwright" | "csp_report_7d";
export interface TrustedTypesIsolatedWorldsEvidenceV1 {
  readonly iframe_about_blank_probed: boolean;
  readonly inner_html_blocked: boolean;
  readonly script_text_blocked: boolean;
  readonly worker_plain_string_blocked: boolean;
  readonly without_tt: number;
}
export interface TrustedTypesE2eEvidenceV1 {
  readonly schema: \`\${string}/trusted-types-e2e/v1\`;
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
export interface TrustedTypesStaticScanEvidenceV1 {
  readonly schema: \`\${string}/trusted-types-static-scan/v1\`;
  readonly app_scope: string;
  readonly passed: boolean;
  readonly direct_worker_violations: number;
  readonly unsafe_sink_violations: number;
  readonly forbidden_policy_tokens: number;
}
export interface TrustedTypesPromotionDecisionV1 {
  readonly schema: \`\${string}/trusted-types-promotion-decision/v1\`;
  readonly app_scope: string;
  readonly eligible_for_enforce: boolean;
  readonly sources_independent: readonly TrustedTypesPromotionSource[];
  readonly blocking_reasons: readonly string[];
}
export interface EvaluateTrustedTypesPromotion3SourcesInput {
  readonly appScope: string;
  readonly staticScan?: TrustedTypesStaticScanEvidenceV1 | null;
  readonly e2ePlaywright?: TrustedTypesE2eEvidenceV1 | null;
  readonly cspReport7d?: CspTelemetry7dArtifact | null;
  readonly requiredPolicies?: readonly string[];
}
export interface TrustedTypesPromotionEvaluationResult {
  readonly decision: TrustedTypesPromotionDecisionV1;
  readonly canonicalJson: string;
}
export interface CspPurgeReceipt {
  readonly app_scope: string;
  readonly cutoff_ms: number;
  readonly deleted_dedup: number;
  readonly deleted_events: number;
  readonly purged_at_ms: number;
  readonly retention_ms: number;
  readonly schema: \`\${string}/\${typeof CSP_PURGE_RECEIPT_SCHEMA_SUFFIX}\`;
}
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
export interface CspReportStore {
  readonly appScope: string;
  recordIfNotDuplicate(record: CspReportRecord, nowMs: number, dedupWindowMs: number): boolean;
  exportTelemetry7d(options?: Omit<ExportCspTelemetry7dOptions, "store" | "storePath">): CspTelemetry7dArtifact;
  purgeExpired(nowMs?: number): CspPurgeReceipt;
  close(): void;
}
export type CspReportRequestHandler = ((req: IncomingMessage & { body?: unknown }, res: ServerResponse) => Promise<void>) & {
  close(): void;
};
export declare function normalizeCspAppScope(appScope: unknown): string;
export declare function normalizeForCspPiiScan(value: string): string;
export declare function canonicalizeJcs(value: unknown): string;
export declare function validateCspTelemetry7dArtifact(artifact: unknown, expectedAppScope?: string): CspTelemetry7dArtifact;
export declare function validateTrustedTypesE2eEvidenceV1(evidence: unknown, expectedAppScope?: string): TrustedTypesE2eEvidenceV1;
export declare function evaluateTrustedTypesPromotion3Sources(input: EvaluateTrustedTypesPromotion3SourcesInput): TrustedTypesPromotionEvaluationResult;
export declare function canonicalizeCspField(value: unknown, maxLength?: number): string;
export declare function sanitizeCspUri(value: unknown, maxLength?: number): string;
export declare function redactCspSample(value: unknown, maxLength?: number): string;
export declare function extractCspViolations(payload: unknown): CanonicalCspViolation[];
export declare function classifyCspViolation(violation: CanonicalCspViolation): CspViolationNoiseCategory;
export declare function computeCspViolationFingerprint(appScope: string, violation: CanonicalCspViolation): string;
export declare function createSqliteCspReportStore(appScope: string, storePath: string, options?: SqliteCspReportStoreOptions): CspReportStore;
export declare function exportCspTelemetry7d(options: ExportCspTelemetry7dOptions): CspTelemetry7dArtifact;
export declare function createCspReportHandler(options: CspReportHandlerOptions): CspReportRequestHandler;
`;
  }
  if (file === "trusted-types.ts") {
    return `export declare const ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME = "arkhe-worker";
export interface TrustedScriptURLLike {
  toString(): string;
}
export interface TrustedTypePolicyLike {
  readonly name: string;
  createScriptURL(input: string): TrustedScriptURLLike;
}
export interface TrustedTypePolicyFactoryLike {
  createPolicy(
    policyName: string,
    policyOptions: {
      createScriptURL?: (input: string) => string;
    },
  ): TrustedTypePolicyLike;
}
export interface TrustedWorkerScriptUrlOptions {
  readonly expectedOrigin?: string;
  readonly trustedTypesFactory?: TrustedTypePolicyFactoryLike | null;
}
export declare function createTrustedWorkerScriptUrl(
  url: URL | string,
  options?: TrustedWorkerScriptUrlOptions,
): TrustedScriptURLLike | URL;
`;
  }
  if (file === "fonts.ts") {
    return `export interface SurfaceFontStacks {
  readonly sans: readonly string[];
  readonly display: readonly string[];
  readonly mono: readonly string[];
}
export declare const FONT_STACKS: Readonly<{
  core: SurfaceFontStacks;
  site: SurfaceFontStacks;
  solana: SurfaceFontStacks;
}>;
`;
  }
  if (file === "verify.ts") {
    return `export type OfflineViolationSeverity = "error";
export interface OfflinePolicyViolation {
  readonly rule: string;
  readonly file: string;
  readonly message: string;
  readonly severity: OfflineViolationSeverity;
}
export interface VerifyOfflinePolicyOptions {
  readonly rootDir: string;
  readonly cspSource?: string;
  readonly cspValue?: string;
  readonly ignoreDirs?: readonly string[];
}
export interface OfflinePolicyReport {
  readonly ok: boolean;
  readonly rootDir: string;
  readonly scannedFiles: number;
  readonly cspChecked: boolean;
  readonly violations: readonly OfflinePolicyViolation[];
}
export declare const BLOCKED_ANALYTICS_PACKAGES: readonly string[];
export declare function validateCspHeader(csp: string, sourceLabel: string, violations: OfflinePolicyViolation[]): void;
export declare function verifyOfflinePolicy(options: VerifyOfflinePolicyOptions): OfflinePolicyReport;
`;
  }
  if (file === "blob-download.ts") {
    return `export declare const DEFAULT_BLOB_REVOKE_DELAY_MS = 1000;
export type BlobDownloadContent = Blob | string | ArrayBuffer | ArrayBufferView;
export interface BlobConstructorLike {
  new (blobParts?: readonly unknown[], options?: { type?: string }): Blob;
}
export interface BlobDownloadAnchor {
  href: string;
  download: string;
  style?: { display?: string };
  setAttribute?(name: string, value: string): void;
  click(): void;
  remove?(): void;
  parentNode?: { removeChild(node: unknown): unknown } | null;
}
export interface BlobDownloadEnv {
  readonly URL?: {
    createObjectURL(obj: Blob): string;
    revokeObjectURL(url: string): void;
  };
  readonly Blob?: BlobConstructorLike;
  readonly document?: {
    readonly body?: {
      appendChild(node: unknown): unknown;
      removeChild?(node: unknown): unknown;
    } | null;
    createElement(tagName: string): BlobDownloadAnchor;
  };
  readonly setTimeout?: (callback: () => void, delayMs?: number) => unknown;
}
export interface TriggerBlobDownloadOptions {
  readonly env?: BlobDownloadEnv;
  readonly revokeDelayMs?: number;
}
export declare function triggerBlobDownload(
  content: BlobDownloadContent,
  mimeType: string,
  filename: string,
  envOrOptions?: BlobDownloadEnv | TriggerBlobDownloadOptions,
): boolean;
`;
  }
  if (file === "cli.ts") {
    return `export {};\n`;
  }
  return `export { CSP_REPORT_ACCEPTED_CONTENT_TYPES, CSP_REPORT_COLLECTOR_CONTRACT, CSP_VIOLATION_NOISE_CATEGORIES, DEDUP_WINDOW_MS, DEFAULT_TRUSTED_TYPES_POLICIES, FORBIDDEN_REMOTE_HOST_PATTERNS, MAX_CSP_REPORT_BYTES, OFFLINE_CSP, REPORTING_ENDPOINT_GROUP, REPORT_URI, buildCspMetaTag, buildOfflineCsp, buildReportingEndpointsHeader, buildTrustedTypesReportOnlyCsp, buildVercelSecurityHeaders, parseCsp } from "./csp.js";
export type { CanonicalCspViolation, CspOptions, CspReportCollectorContract, CspReportContentType, CspReportHandlerOptions, CspReportRecord, CspTarget, CspViolationNoiseCategory, TrustedTypesEnforcementOptions, TrustedTypesReportOnlyOptions, VercelHeaderItem, VercelHeaderRule } from "./csp.js";
export { CSP_PURGE_RECEIPT_SCHEMA_SUFFIX, CSP_TELEMETRY_SCHEMA_SUFFIX, CSP_TELEMETRY_WINDOW_DAYS, TRUSTED_TYPES_E2E_SCHEMA_SUFFIX, TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX, TRUSTED_TYPES_PROMOTION_SOURCES, TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX, canonicalizeCspField, canonicalizeJcs, classifyCspViolation, computeCspViolationFingerprint, createCspReportHandler, createSqliteCspReportStore, evaluateTrustedTypesPromotion3Sources, exportCspTelemetry7d, extractCspViolations, normalizeCspAppScope, normalizeForCspPiiScan, redactCspSample, sanitizeCspUri, validateCspTelemetry7dArtifact, validateTrustedTypesE2eEvidenceV1 } from "./csp-report-handler.js";
export type { CspPurgeReceipt, CspReportRequestHandler, CspReportStore, CspTelemetry7dArtifact, EvaluateTrustedTypesPromotion3SourcesInput, ExportCspTelemetry7dOptions, SqliteCspReportStoreOptions, TrustedTypesE2eEvidenceV1, TrustedTypesIsolatedWorldsEvidenceV1, TrustedTypesPromotionDecisionV1, TrustedTypesPromotionEvaluationResult, TrustedTypesPromotionSource, TrustedTypesStaticScanEvidenceV1 } from "./csp-report-handler.js";
export { ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME, createTrustedWorkerScriptUrl } from "./trusted-types.js";
export type { TrustedScriptURLLike, TrustedTypePolicyFactoryLike, TrustedTypePolicyLike, TrustedWorkerScriptUrlOptions } from "./trusted-types.js";
export { FONT_STACKS } from "./fonts.js";
export type { SurfaceFontStacks } from "./fonts.js";
export { BLOCKED_ANALYTICS_PACKAGES, validateCspHeader, verifyOfflinePolicy } from "./verify.js";
export type { OfflinePolicyReport, OfflinePolicyViolation, OfflineViolationSeverity, VerifyOfflinePolicyOptions } from "./verify.js";
export { DEFAULT_BLOB_REVOKE_DELAY_MS, triggerBlobDownload } from "./blob-download.js";
export type { BlobConstructorLike, BlobDownloadAnchor, BlobDownloadContent, BlobDownloadEnv, TriggerBlobDownloadOptions } from "./blob-download.js";
`;
}
