import { createHash } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  CSP_REPORT_ACCEPTED_CONTENT_TYPES,
  DEDUP_WINDOW_MS,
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

const EXTENSION_URI_PATTERN =
  /^(?:chrome-extension|moz-extension|safari-extension|safari-web-extension|ms-browser-extension|edge-extension|extension|chrome):\/\/|^about:extension\b/i;

const BROWSER_QUIRK_URI_PATTERN =
  /^(?:about:(?:blank|srcdoc)|about$|webkit-masked-url:\/\/|safari-resource:\/\/|resource:\/\/|jar:|view-source:|chrome-search:\/\/|devtools:\/\/)/i;

const SCRIPT_OR_TRUSTED_TYPES_DIRECTIVE_PATTERN =
  /^(?:require-trusted-types-for|trusted-types|script-src|script-src-elem|script-src-attr)\b/i;

type NodeRequestWithOptionalBody = IncomingMessage & {
  body?: unknown;
};

export const CSP_TELEMETRY_WINDOW_DAYS = 7 as const;
export const CSP_TELEMETRY_SCHEMA_SUFFIX =
  "trusted-types-telemetry-7d/v1" as const;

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

export interface ExportCspTelemetry7dOptions {
  readonly appScope?: string;
  readonly storePath?: string;
  readonly store?: CspReportStore;
  readonly now?: number;
  readonly windowDays?: number;
  readonly outputPath?: string;
}

/**
 * Contrato de persistência e deduplicação para relatórios CSP em janela de 7 dias.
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
  const documentUri = canonicalizeCspField(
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
  const blockedUri = canonicalizeCspField(
    source["blocked-uri"] ?? source["blockedURL"],
    MAX_URI_FIELD_CHARS,
  );
  const scriptSample = canonicalizeCspField(
    source["script-sample"] ?? source["sample"],
    MAX_SAMPLE_FIELD_CHARS,
  );
  const sourceFile = canonicalizeCspField(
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

/**
 * Cria um handler HTTP/Express para `POST /api/csp-report`:
 * - Aceita `application/csp-report`, `application/reports+json` e `application/json` até `maxBytes` (64 KiB);
 * - Retorna `413` quando excede o limite, `415` para Content-Type não suportado, `400` para JSON malformado (fail-closed);
 * - Deduplica por fingerprint UTF-8/NFC dentro de `dedupWindowMs` (10 minutos);
 * - Retorna `204 No Content` fire-and-forget.
 */
export function createCspReportHandler(
  options: CspReportHandlerOptions,
): (req: NodeRequestWithOptionalBody, res: ServerResponse) => Promise<void> {
  const appScope = canonicalizeCspField(options.appScope, 128);
  if (!appScope) {
    throw new Error("appScope obrigatório em createCspReportHandler.");
  }

  const maxBytes = options.maxBytes ?? MAX_CSP_REPORT_BYTES;
  const dedupWindowMs = options.dedupWindowMs ?? DEDUP_WINDOW_MS;
  const maxDedupEntries = options.maxDedupEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
  const now = options.now ?? (() => Date.now());
  const onReport = options.onReport ?? defaultOnReport;

  const dedupCache = new Map<string, number>();

  function pruneDedupCache(nowMs: number): void {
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

  return async function cspReportHandler(
    req: NodeRequestWithOptionalBody,
    res: ServerResponse,
  ): Promise<void> {
    const contentType = normalizeContentType(req.headers["content-type"]);
    if (!ACCEPTED_CONTENT_TYPE_SET.has(contentType)) {
      res.statusCode = 415;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ error: "Content-Type não suportado para relatório CSP." }));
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
      res.end(JSON.stringify({ error: "Relatório CSP excede o limite de 64 KiB." }));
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

    const violations = extractCspViolations(parsed);
    const nowMs = now();
    const receivedAt = new Date(nowMs).toISOString();

    for (const violation of violations) {
      const fingerprint = computeCspViolationFingerprint(appScope, violation);
      const previousSeen = dedupCache.get(fingerprint);
      if (previousSeen !== undefined && nowMs - previousSeen < dedupWindowMs) {
        continue;
      }

      if (dedupCache.size >= maxDedupEntries) {
        pruneDedupCache(nowMs);
      }
      dedupCache.set(fingerprint, nowMs);

      const record: CspReportRecord = {
        appScope,
        fingerprint,
        category: classifyCspViolation(violation),
        receivedAt,
        violation,
      };

      try {
        onReport(record);
      } catch {
        // Telemetria fire-and-forget não pode interromper a resposta HTTP.
      }
    }

    res.statusCode = 204;
    res.end();
  };
}
