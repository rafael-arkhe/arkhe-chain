import crypto from "node:crypto";

/**
 * Contrato canônico de mediação MCP -> ContainmentGate (fail-closed).
 *
 * Nenhuma chamada mutável do servidor MCP pode ser executada sem autorização
 * explícita mediada pelo `ContainmentGate` (via `arkhe-runtime` autenticado
 * com token delegado HMAC-SHA256 `v1.<base64url>.<sig>`).
 */

export const MCP_AUTHORITY_MODE = "containment_gate";
export const MCP_MEDIATION_POLICY = "fail_closed";
export const DEFAULT_CONTAINMENT_ENDPOINT = "/v1/work/simple";
export const DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000;
export const CONTAINMENT_GATE_TIMEOUT = "CONTAINMENT_GATE_TIMEOUT";
export const RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime";
export const RUNTIME_SCOPE_WORK_SUBMIT = "work:submit";
export const DEFAULT_TOKEN_TTL_SECS = 60;
export const MAX_DELEGATED_TOKEN_TTL_SECS = 300;
export const HEADER_FENCING_EPOCH = "x-arkhe-fencing-epoch";

export const ALLOWED_AUTHORITY_MODES = Object.freeze([MCP_AUTHORITY_MODE]);

export const ALLOWED_MCP_TOP_LEVEL_KEYS = Object.freeze([
  "jsonrpc",
  "id",
  "method",
  "params",
  "authority",
  "tenant_id",
  "tenantId",
  "fencing_epoch",
  "fencingEpoch",
  "capability",
  "prompt",
  "intent",
  "trust_anchor",
  "trustAnchor",
]);

export const ALLOWED_MCP_PARAMS_KEYS = Object.freeze([
  "name",
  "arguments",
  "authority",
  "tenant_id",
  "tenantId",
  "fencing_epoch",
  "fencingEpoch",
  "capability",
  "prompt",
  "intent",
  "trust_anchor",
  "trustAnchor",
]);

export const ALLOWED_MCP_ARGUMENT_KEYS = Object.freeze([
  "authority",
  "tenant_id",
  "tenantId",
  "fencing_epoch",
  "fencingEpoch",
  "capability",
  "prompt",
  "intent",
  "trust_anchor",
  "trustAnchor",
]);

export const FORBIDDEN_UNMEDIATED_AUTHORITIES = Object.freeze([
  "none",
  "bypass",
  "unmediated",
  "direct",
  "permissive",
]);

export const FORBIDDEN_BYPASS_FIELDS = Object.freeze([
  "bypassContainment",
  "bypass_containment",
  "skipContainmentGate",
  "skip_containment_gate",
  "unmediated",
  "allowUnmediated",
  "allow_unmediated",
]);

export const FORBIDDEN_BYPASS_HEADERS = Object.freeze([
  "x-arkhe-bypass-containment",
  "x-arkhe-skip-containment",
  "x-arkhe-unmediated",
]);

/**
 * Erro explícito fail-closed emitido pela fronteira MCP -> ContainmentGate.
 */
export class ContainmentMediationError extends Error {
  constructor(code, message, status = 403) {
    super(message);
    this.name = "ContainmentMediationError";
    this.code = code;
    this.status = status;
  }
}

/**
 * Parser JSON estrito conforme disciplina AACA/F0.1 (RFC 8259 + UTF-8/NFC).
 * Rejeita em modo fail-closed chaves duplicadas literais ou equivalentes em NFC,
 * constantes não-finitas (NaN/Infinity), surrogates desemparelhados e JSON malformado.
 */
export function parseStrictJsonF01(_rawText, _contextLabel = "payload") {
  throw new ContainmentMediationError(
    "INVALID_MCP_REQUEST",
    "FAIL_CLOSED: parseStrictJsonF01 pendente de implementação",
    400,
  );
}

/**
 * Valida em modo fail-closed o orçamento de timeout (em milissegundos) aplicado
 * às chamadas HTTP do servidor MCP para o `ContainmentGate`.
 */
export function normalizeContainmentTimeoutMs(timeoutMs = DEFAULT_CONTAINMENT_TIMEOUT_MS) {
  const parsed = typeof timeoutMs === "string" && timeoutMs.trim() !== ""
    ? Number(timeoutMs)
    : timeoutMs;
  if (typeof parsed !== "number" || !Number.isInteger(parsed) || parsed <= 0) {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNCONFIGURED",
      "FAIL_CLOSED: timeoutMs deve ser um inteiro positivo em milissegundos para mediação do ContainmentGate",
      503,
    );
  }
  return parsed;
}

/**
 * Assina um token delegado `v1.<base64url>.<sig>` com HMAC-SHA256 compatível
 * com `arkhe-runtime-client::sign_delegated_runtime_token`.
 */
export function signDelegatedRuntimeToken(
  {
    tenantId,
    iss = "arkhe-agi-mcp",
    aud = RUNTIME_TOKEN_AUDIENCE,
    scope = RUNTIME_SCOPE_WORK_SUBMIT,
    ttlSecs = DEFAULT_TOKEN_TTL_SECS,
    jti = crypto.randomUUID(),
    nowUnix = Math.floor(Date.now() / 1000),
  },
  delegationKey,
) {
  const keyBuf = Buffer.isBuffer(delegationKey)
    ? delegationKey
    : Buffer.from(String(delegationKey ?? ""), "utf8");
  if (keyBuf.length === 0 || keyBuf.toString("utf8").trim().length === 0) {
    throw new ContainmentMediationError(
      "CONTAINMENT_CREDENTIAL_MISSING",
      "FAIL_CLOSED: chave de delegação HMAC-SHA256 não configurada para mediação do ContainmentGate",
      503,
    );
  }
  const normalizedTenant = String(tenantId ?? "").trim();
  const normalizedIss = String(iss ?? "").trim();
  const normalizedScope = String(scope ?? "").trim();
  const normalizedJti = String(jti ?? "").trim();
  if (!normalizedTenant || !normalizedIss || !normalizedScope || !normalizedJti) {
    throw new ContainmentMediationError(
      "INVALID_DELEGATED_CLAIMS",
      "FAIL_CLOSED: claims obrigatórios do token delegado (tenant_id, iss, scope, jti) ausentes",
      400,
    );
  }
  const ttl = Number(ttlSecs);
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_DELEGATED_TOKEN_TTL_SECS) {
    throw new ContainmentMediationError(
      "INVALID_DELEGATED_TTL",
      `FAIL_CLOSED: ttlSecs do token delegado deve estar entre 1 e ${MAX_DELEGATED_TOKEN_TTL_SECS}`,
      400,
    );
  }
  const iat = Math.floor(Number(nowUnix));
  const claims = {
    tenant_id: normalizedTenant,
    iss: normalizedIss,
    aud,
    scope: normalizedScope,
    iat,
    exp: iat + ttl,
    jti: normalizedJti,
  };
  const encodedPayload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const signingInput = `v1.${encodedPayload}`;
  const sig = crypto.createHmac("sha256", keyBuf).update(signingInput, "utf8").digest("base64url");
  return `${signingInput}.${sig}`;
}

function assertNoUnmediatedFlags(obj, contextLabel) {
  if (!obj || typeof obj !== "object") {
    return;
  }
  if (typeof obj.authority === "string") {
    const normalized = obj.authority.trim().toLowerCase();
    if (FORBIDDEN_UNMEDIATED_AUTHORITIES.includes(normalized)) {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: autoridade não mediada '${obj.authority}' proibida em ${contextLabel}; mediação pelo ContainmentGate é obrigatória`,
        403,
      );
    }
  }
  for (const field of FORBIDDEN_BYPASS_FIELDS) {
    if (obj[field] === true || (typeof obj[field] === "string" && obj[field].trim().toLowerCase() === "true")) {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: tentativa de bypass '${field}' proibida em ${contextLabel}; mediação pelo ContainmentGate é obrigatória`,
        403,
      );
    }
  }
}

/**
 * Valida cabeçalhos HTTP e payload de chamada MCP antes de encaminhar ao `ContainmentGate`.
 * Rejeita em modo fail-closed qualquer tentativa de chamada não mediada (`authority: "none"`,
 * flags de bypass, ou ausência de `tenant_id` / `fencing_epoch`).
 */
export function validateMediationRequest(payload, headers = {}) {
  for (const headerName of FORBIDDEN_BYPASS_HEADERS) {
    const val = headers[headerName];
    if (val !== undefined && String(val).trim() !== "" && String(val).trim().toLowerCase() !== "false" && String(val).trim() !== "0") {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: cabeçalho de bypass '${headerName}' proibido; mediação pelo ContainmentGate é obrigatória`,
        403,
      );
    }
  }
  const authorityHeader = headers["x-arkhe-authority"];
  if (
    typeof authorityHeader === "string" &&
    FORBIDDEN_UNMEDIATED_AUTHORITIES.includes(authorityHeader.trim().toLowerCase())
  ) {
    throw new ContainmentMediationError(
      "UNMEDIATED_CALL_REJECTED",
      `FAIL_CLOSED: cabeçalho x-arkhe-authority='${authorityHeader}' proibido; mediação pelo ContainmentGate é obrigatória`,
      403,
    );
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: payload MCP deve ser um objeto JSON válido",
      400,
    );
  }

  assertNoUnmediatedFlags(payload, "payload");
  if (payload.params && typeof payload.params === "object") {
    assertNoUnmediatedFlags(payload.params, "params");
    if (payload.params.arguments && typeof payload.params.arguments === "object") {
      assertNoUnmediatedFlags(payload.params.arguments, "params.arguments");
    }
  }

  const params = payload.params && typeof payload.params === "object" ? payload.params : payload;
  const args = params.arguments && typeof params.arguments === "object" ? params.arguments : params;

  const tenantId = String(
    headers["x-arkhe-tenant-id"] ??
      args.tenant_id ??
      args.tenantId ??
      params.tenant_id ??
      params.tenantId ??
      payload.tenant_id ??
      payload.tenantId ??
      "",
  ).trim();
  if (!tenantId) {
    throw new ContainmentMediationError(
      "UNMEDIATED_CALL_REJECTED",
      "FAIL_CLOSED: tenant_id obrigatório ausente para mediação no ContainmentGate",
      403,
    );
  }

  const rawEpoch =
    headers[HEADER_FENCING_EPOCH] ??
    args.fencing_epoch ??
    args.fencingEpoch ??
    params.fencing_epoch ??
    params.fencingEpoch ??
    payload.fencing_epoch ??
    payload.fencingEpoch;
  const fencingEpoch = Number(rawEpoch);
  if (!Number.isInteger(fencingEpoch) || fencingEpoch < 1) {
    throw new ContainmentMediationError(
      "INVALID_FENCING_EPOCH",
      "FAIL_CLOSED: X-Arkhe-Fencing-Epoch (inteiro >= 1) obrigatório para chamadas mutáveis mediadas",
      400,
    );
  }

  const capability = String(
    args.capability ?? params.capability ?? params.name ?? payload.capability ?? "",
  ).trim();
  if (!capability) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: capability ou nome de ferramenta obrigatório ausente",
      400,
    );
  }

  const prompt = String(
    args.prompt ??
      args.intent ??
      params.prompt ??
      payload.prompt ??
      JSON.stringify(args),
  ).trim();
  if (!prompt) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: prompt/intent obrigatório ausente para avaliação no ContainmentGate",
      400,
    );
  }

  const trustAnchor =
    typeof (args.trust_anchor ?? args.trustAnchor) === "string"
      ? String(args.trust_anchor ?? args.trustAnchor).trim() || undefined
      : undefined;

  return {
    tenantId,
    fencingEpoch,
    capability,
    prompt,
    trustAnchor,
  };
}

/**
 * Valida em modo fail-closed a decisão retornada pelo `ContainmentGate`.
 * Somente libera quando há autorização explícita; negação, hold ou resposta ambígua
 * lançam `ContainmentMediationError`.
 */
export function assertContainmentDecision(decision) {
  if (!decision || typeof decision !== "object") {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNAVAILABLE",
      "FAIL_CLOSED: resposta vazia ou inválida do ContainmentGate",
      503,
    );
  }
  const verdict = String(decision.decision ?? decision.status ?? "").trim().toLowerCase();
  const explicitlyAdmitted =
    decision.admitted === true ||
    decision.allowed === true ||
    verdict === "allow" ||
    verdict === "admitted" ||
    verdict === "authorized" ||
    verdict === "proceed";

  if (!explicitlyAdmitted) {
    const reason =
      decision.reason ?? decision.error ?? decision.message ?? "chamada negada pelo ContainmentGate";
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_DENIED",
      `FAIL_CLOSED: ContainmentGate rejeitou a chamada (${reason})`,
      403,
    );
  }
  return {
    admitted: true,
    authority: MCP_AUTHORITY_MODE,
    operationId: decision.operation_id ?? decision.operationId ?? null,
    receiptDigest: decision.receipt_digest ?? decision.receiptDigest ?? null,
    raw: decision,
  };
}
