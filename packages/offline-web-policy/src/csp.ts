export type CspTarget = "http" | "meta";

export interface CspOptions {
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

/**
 * Gera o valor de cabeçalho `Content-Security-Policy-Report-Only` para Trusted Types.
 * Proíbe explicitamente `'allow-duplicates'`, `'trusted-types-eval'` e curingas (`*`).
 */
export function buildTrustedTypesReportOnlyCsp(
  options: TrustedTypesReportOnlyOptions = {},
): string {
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
    const trimmedUri = reportUri.trim();
    if (!trimmedUri || /[\s;]/.test(trimmedUri)) {
      throw new Error(`reportUri inválido em buildTrustedTypesReportOnlyCsp: "${reportUri}".`);
    }
    if (!trimmedUri.startsWith("/")) {
      assertAllowedOrigin(trimmedUri, "reportUri");
    }
    directives.push(`report-uri ${trimmedUri}`);
  }

  if (reportTo !== undefined) {
    const trimmedGroup = reportTo.trim();
    if (!/^[a-zA-Z0-9._-]+$/.test(trimmedGroup)) {
      throw new Error(`reportTo inválido em buildTrustedTypesReportOnlyCsp: "${reportTo}".`);
    }
    directives.push(`report-to ${trimmedGroup}`);
  }

  return directives.join("; ");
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
