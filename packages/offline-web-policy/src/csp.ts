export type CspTarget = "http" | "meta";

export interface TrustedTypesEnforcementOptions {
  /**
   * Emite `require-trusted-types-for 'script'` e `trusted-types <políticas>` diretamente
   * no cabeçalho `Content-Security-Policy` (Enforce). Proíbe `'allow-duplicates'`,
   * `'trusted-types-eval'`, `*` e `'none'`. Padrão: false.
   */
  readonly enforceTrustedTypes?: boolean;
  /**
   * Lista explícita de políticas Trusted Types nomeadas permitidas quando
   * `enforceTrustedTypes` é `true`. Padrão: `DEFAULT_TRUSTED_TYPES_POLICIES`.
   */
  readonly trustedTypesPolicies?: readonly string[];
  /** Habilita `require-trusted-types-for 'script'` e `trusted-types <políticas>` no cabeçalho Enforce (alias estruturado). */
  readonly enforce?: boolean;
  /** Lista explícita de nomes de políticas Trusted Types permitidas (alias estruturado). */
  readonly policies?: readonly string[];
  /** URI opcional para envio de relatórios de violação (`report-uri`). */
  readonly reportUri?: string;
  /** Nome opcional do grupo de relatório (`report-to`). */
  readonly reportTo?: string;
}

export interface CspOptions extends TrustedTypesEnforcementOptions {
  /** Permite 'wasm-unsafe-eval' em script-src para execução WASM local (ex.: blake3-wasm-rs). Padrão: false. */
  readonly allowWasm?: boolean;
  /** Nonce criptográfico hexadecimal de 32 caracteres por requisição adicionado como 'nonce-<hex>' em script-src. */
  readonly scriptNonce?: string;
  /** Permite 'unsafe-inline' em style-src (necessário para estilos inline de frameworks UI). Padrão: true. */
  readonly allowInlineStyle?: boolean;
  /** Permite conexões locais em connect-src (http://127.0.0.1:* e http://localhost:*). Padrão: false. */
  readonly allowLocalhostConnect?: boolean;
  /** Origens explícitas de RPC Solana (https:// ou wss://) adicionadas a connect-src. */
  readonly solanaRpcOrigins?: readonly string[];
  /** Origens explícitas adicionais em connect-src (validadas contra CDNs de fontes e telemetria). */
  readonly connectSrc?: readonly string[];
  /** Fontes adicionais em img-src além de 'self'. Padrão: ["data:", "blob:"]. */
  readonly imgSrc?: readonly string[];
  /** Fontes adicionais em media-src além de 'self'. Padrão: ["blob:"]. */
  readonly mediaSrc?: readonly string[];
  /** Fontes adicionais em worker-src além de 'self'. Padrão: ["blob:"]. */
  readonly workerSrc?: readonly string[];
  /** Destino da política: 'http' inclui frame-ancestors 'none'; 'meta' omite frame-ancestors. Padrão: 'http'. */
  readonly target?: CspTarget;
  /** Opções de promoção determinística de Trusted Types em modo Enforce no cabeçalho Content-Security-Policy. */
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

export const FORBIDDEN_REMOTE_HOST_PATTERNS: readonly RegExp[] = [
  /fonts\.googleapis\.com/i,
  /fonts\.gstatic\.com/i,
  /use\.typekit\.net/i,
  /fonts\.bunny\.net/i,
  /cdn\.jsdelivr\.net\/npm\/@fontsource/i,
  /va\.vercel-scripts\.com/i,
  /vitals\.vercel-insights\.com/i,
  /google-analytics\.com/i,
  /googletagmanager\.com/i,
  /plausible\.io/i,
  /cdn\.segment\.com/i,
  /posthog\.com/i,
  /analytics\.umami\.is/i,
  /api\.mixpanel\.com/i,
];

function assertAllowedOrigin(origin: string, fieldName: string): string {
  const trimmed = origin.trim();
  if (!trimmed) {
    throw new Error(`Origem vazia informada em ${fieldName}.`);
  }
  if (trimmed === "*" || /\s/.test(trimmed)) {
    throw new Error(`Origem inválida em ${fieldName}: "${origin}".`);
  }
  for (const pattern of FORBIDDEN_REMOTE_HOST_PATTERNS) {
    if (pattern.test(trimmed)) {
      throw new Error(
        `Origem bloqueada pela política offline Arkhe em ${fieldName}: "${trimmed}".`,
      );
    }
  }
  if (!/^(https?|wss?):\/\/[^\s;]+$/i.test(trimmed)) {
    throw new Error(
      `Origem em ${fieldName} deve usar esquema explícito http(s):// ou ws(s)://: "${trimmed}".`,
    );
  }
  return trimmed;
}

function dedupe(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of values) {
    if (!seen.has(value)) {
      seen.add(value);
      out.push(value);
    }
  }
  return out;
}

/**
 * Gera uma política Content-Security-Policy estrita e offline-first.
 * `font-src` é sempre fixado em `'self'` para impedir qualquer carregamento de fontes remotas.
 */
export function buildOfflineCsp(options: CspOptions = {}): string {
  const {
    allowWasm = false,
    scriptNonce,
    allowInlineStyle = true,
    allowLocalhostConnect = false,
    solanaRpcOrigins = [],
    connectSrc = [],
    imgSrc = ["data:", "blob:"],
    mediaSrc = ["blob:"],
    workerSrc = ["blob:"],
    target = "http",
    trustedTypes,
    enforceTrustedTypes = false,
    trustedTypesPolicies,
    reportUri,
    reportTo,
  } = options;

  const scriptTokens = ["'self'"];
  if (scriptNonce !== undefined) {
    if (!/^[0-9a-f]{32}$/.test(scriptNonce)) {
      throw new Error(
        `Nonce CSP inválido em scriptNonce (esperado hexadecimal de 32 caracteres): "${scriptNonce}".`,
      );
    }
    scriptTokens.push(`'nonce-${scriptNonce}'`);
  }
  if (allowWasm) {
    scriptTokens.push("'wasm-unsafe-eval'");
  }

  const styleTokens = ["'self'"];
  if (allowInlineStyle) {
    styleTokens.push("'unsafe-inline'");
  }

  const connectTokens = ["'self'"];
  if (allowLocalhostConnect) {
    connectTokens.push("http://127.0.0.1:*", "http://localhost:*");
  }
  for (const rpc of solanaRpcOrigins) {
    connectTokens.push(assertAllowedOrigin(rpc, "solanaRpcOrigins"));
  }
  for (const origin of connectSrc) {
    connectTokens.push(assertAllowedOrigin(origin, "connectSrc"));
  }

  const directives = [
    "default-src 'self'",
    `script-src ${dedupe(scriptTokens).join(" ")}`,
    "script-src-attr 'none'",
    `style-src ${dedupe(styleTokens).join(" ")}`,
    "font-src 'self'",
    `img-src ${dedupe(["'self'", ...imgSrc]).join(" ")}`,
    `media-src ${dedupe(["'self'", ...mediaSrc]).join(" ")}`,
    `worker-src ${dedupe(["'self'", ...workerSrc]).join(" ")}`,
    `connect-src ${dedupe(connectTokens).join(" ")}`,
  ];

  if (target === "http") {
    directives.push("frame-ancestors 'none'");
  }

  directives.push(
    "base-uri 'none'",
    "object-src 'none'",
    "form-action 'self'",
  );

  const shouldEnforceTrustedTypes =
    enforceTrustedTypes === true ||
    trustedTypes?.enforce === true ||
    trustedTypes?.enforceTrustedTypes === true;

  if (shouldEnforceTrustedTypes) {
    if (target === "meta") {
      throw new Error(
        "FAIL_CLOSED: Trusted Types em modo Enforce exige cabeçalho HTTP Content-Security-Policy (target: 'http').",
      );
    }
    const effectivePolicies =
      trustedTypes?.policies ??
      trustedTypes?.trustedTypesPolicies ??
      trustedTypesPolicies ??
      DEFAULT_TRUSTED_TYPES_POLICIES;
    const effectiveReportUri = trustedTypes?.reportUri ?? reportUri;
    const effectiveReportTo = trustedTypes?.reportTo ?? reportTo;
    directives.push(
      ...buildTrustedTypesDirectives(
        {
          policies: effectivePolicies,
          reportUri: effectiveReportUri,
          reportTo: effectiveReportTo,
        },
        "buildOfflineCsp",
      ),
    );
  }

  return directives.join("; ");
}

/**
 * Política CSP offline padrão mais restritiva para entrega via cabeçalho HTTP.
 */
export const OFFLINE_CSP = buildOfflineCsp();

/**
 * Gera a tag `<meta http-equiv="Content-Security-Policy" ... />` para hospedagem estática (ex.: GitHub Pages).
 */
export function buildCspMetaTag(options: CspOptions = {}): string {
  const content = buildOfflineCsp({ ...options, target: "meta" });
  return `<meta http-equiv="Content-Security-Policy" content="${content}" />`;
}

/**
 * Gera a regra de cabeçalhos de segurança compatível com `vercel.json`.
 */
export function buildVercelSecurityHeaders(
  options: CspOptions = {},
  source = "/(.*)",
): VercelHeaderRule {
  const csp = buildOfflineCsp({ ...options, target: "http" });
  return {
    source,
    headers: [
      {
        key: "Content-Security-Policy",
        value: csp,
      },
      {
        key: "X-Content-Type-Options",
        value: "nosniff",
      },
      {
        key: "Referrer-Policy",
        value: "strict-origin-when-cross-origin",
      },
    ],
  };
}

export interface TrustedTypesReportOnlyOptions {
  /** Lista explícita de nomes de políticas Trusted Types permitidas. Padrão: ["angular", "angular#bundler", "arkhe-worker"]. */
  readonly policies?: readonly string[];
  /** URI opcional para envio de relatórios de violação (`report-uri`). */
  readonly reportUri?: string;
  /** Nome opcional do grupo de relatório (`report-to`). */
  readonly reportTo?: string;
}

export const DEFAULT_TRUSTED_TYPES_POLICIES: readonly string[] = [
  "angular",
  "angular#bundler",
  "arkhe-worker",
];

const TRUSTED_TYPES_POLICY_NAME_PATTERN = /^[a-zA-Z0-9#=_/@.%-]+$/;
const FORBIDDEN_TRUSTED_TYPES_TOKENS = new Set([
  "allow-duplicates",
  "'allow-duplicates'",
  "trusted-types-eval",
  "'trusted-types-eval'",
  "default",
  "'default'",
  "*",
  "'none'",
  "none",
]);

function assertAllowedTrustedTypesPolicy(policy: string): string {
  const trimmed = policy.trim();
  if (!trimmed) {
    throw new Error("Nome de política Trusted Types vazio não é permitido.");
  }
  const normalized = trimmed.toLowerCase();
  if (FORBIDDEN_TRUSTED_TYPES_TOKENS.has(normalized)) {
    throw new Error(
      `Token Trusted Types proibido na diretiva trusted-types: "${trimmed}".`,
    );
  }
  if (!TRUSTED_TYPES_POLICY_NAME_PATTERN.test(trimmed)) {
    throw new Error(
      `Nome de política Trusted Types inválido: "${trimmed}".`,
    );
  }
  return trimmed;
}

const CONTROL_CHAR_PATTERN = /[\r\n\0-\x1f\x7f]/;
const REPORTING_ENDPOINT_GROUP_PATTERN = /^[a-zA-Z0-9._-]+$/;

export const CSP_VIOLATION_NOISE_CATEGORIES = [
  "legitimate",
  "extension",
  "browser_quirk",
  "low_volume",
] as const;

export type CspViolationNoiseCategory =
  (typeof CSP_VIOLATION_NOISE_CATEGORIES)[number];

export const CSP_REPORT_ACCEPTED_CONTENT_TYPES = [
  "application/csp-report",
  "application/reports+json",
  "application/json",
] as const;

export type CspReportContentType =
  (typeof CSP_REPORT_ACCEPTED_CONTENT_TYPES)[number];

export const MAX_CSP_REPORT_BYTES = 65536 as const;
export const DEDUP_WINDOW_MS = 600_000 as const;
export const REPORTING_ENDPOINT_GROUP = "csp-endpoint" as const;
export const REPORT_URI = "/api/csp-report" as const;

export interface CspReportCollectorContract {
  readonly maxReportBytes: typeof MAX_CSP_REPORT_BYTES;
  readonly dedupWindowMs: typeof DEDUP_WINDOW_MS;
  readonly reportingEndpointGroup: typeof REPORTING_ENDPOINT_GROUP;
  readonly reportUri: typeof REPORT_URI;
  readonly noiseCategories: readonly CspViolationNoiseCategory[];
  readonly acceptedContentTypes: readonly CspReportContentType[];
}

export const CSP_REPORT_COLLECTOR_CONTRACT: CspReportCollectorContract =
  Object.freeze({
    maxReportBytes: MAX_CSP_REPORT_BYTES,
    dedupWindowMs: DEDUP_WINDOW_MS,
    reportingEndpointGroup: REPORTING_ENDPOINT_GROUP,
    reportUri: REPORT_URI,
    noiseCategories: Object.freeze([...CSP_VIOLATION_NOISE_CATEGORIES]),
    acceptedContentTypes: Object.freeze([...CSP_REPORT_ACCEPTED_CONTENT_TYPES]),
  });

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

import type { CspReportStore } from "./csp-report-handler.js";

export interface CspReportHandlerOptions {
  readonly appScope: string;
  readonly maxBytes?: number;
  readonly dedupWindowMs?: number;
  readonly maxDedupEntries?: number;
  readonly now?: () => number;
  readonly onReport?: (record: CspReportRecord) => void;
  readonly storePath?: string;
  readonly store?: CspReportStore;
}

function assertValidReportUri(uri: string, callerName: string): string {
  if (CONTROL_CHAR_PATTERN.test(uri)) {
    throw new Error(
      `reportUri inválido (caracteres de controle/CRLF proibidos) em ${callerName}: "${uri}".`,
    );
  }
  const trimmedUri = uri.trim();
  if (
    !trimmedUri ||
    /[\s;"\\]/.test(trimmedUri) ||
    trimmedUri.startsWith("//")
  ) {
    throw new Error(`reportUri inválido em ${callerName}: "${uri}".`);
  }
  if (!trimmedUri.startsWith("/")) {
    assertAllowedOrigin(trimmedUri, "reportUri");
  }
  return trimmedUri;
}

function assertValidReportToGroup(group: string, callerName: string): string {
  if (CONTROL_CHAR_PATTERN.test(group)) {
    throw new Error(
      `reportTo inválido (caracteres de controle/CRLF proibidos) em ${callerName}: "${group}".`,
    );
  }
  const trimmedGroup = group.trim();
  if (!REPORTING_ENDPOINT_GROUP_PATTERN.test(trimmedGroup)) {
    throw new Error(`reportTo inválido em ${callerName}: "${group}".`);
  }
  return trimmedGroup;
}

/**
 * Gera o valor do cabeçalho HTTP `Reporting-Endpoints` no formato estruturado
 * `group="uri"` (W3C Reporting API), com validação fail-closed contra injeção de CRLF.
 */
export function buildReportingEndpointsHeader(
  group: string = REPORTING_ENDPOINT_GROUP,
  uri: string = REPORT_URI,
): string {
  const validGroup = assertValidReportToGroup(
    group,
    "buildReportingEndpointsHeader",
  );
  const validUri = assertValidReportUri(uri, "buildReportingEndpointsHeader");
  return `${validGroup}="${validUri}"`;
}

function buildTrustedTypesDirectives(
  options: TrustedTypesReportOnlyOptions,
  callerName: string,
): string[] {
  const {
    policies = DEFAULT_TRUSTED_TYPES_POLICIES,
    reportUri,
    reportTo,
  } = options;

  if (policies.length === 0) {
    throw new Error(
      "A diretiva trusted-types exige pelo menos uma política nomeada.",
    );
  }

  const validatedPolicies = dedupe(
    policies.map((policy) => assertAllowedTrustedTypesPolicy(policy)),
  );

  const directives = [
    "require-trusted-types-for 'script'",
    `trusted-types ${validatedPolicies.join(" ")}`,
  ];

  if (reportUri !== undefined) {
    const validUri = assertValidReportUri(reportUri, callerName);
    directives.push(`report-uri ${validUri}`);
  }

  if (reportTo !== undefined) {
    const validGroup = assertValidReportToGroup(reportTo, callerName);
    directives.push(`report-to ${validGroup}`);
  }

  return directives;
}

/**
 * Gera o valor de cabeçalho `Content-Security-Policy-Report-Only` para Trusted Types.
 * Proíbe explicitamente `'allow-duplicates'`, `'trusted-types-eval'`, `'default'` e curingas (`*`).
 */
export function buildTrustedTypesReportOnlyCsp(
  options: TrustedTypesReportOnlyOptions = {},
): string {
  return buildTrustedTypesDirectives(
    options,
    "buildTrustedTypesReportOnlyCsp",
  ).join("; ");
}

/**
 * Faz o parse de uma string CSP em mapa normalizado de diretiva -> lista de tokens.
 */
export function parseCsp(header: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    if (!name) continue;
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}
