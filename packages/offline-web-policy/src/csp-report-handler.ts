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
