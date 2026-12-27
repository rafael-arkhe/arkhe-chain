import crypto from "node:crypto";

/**
 * Contrato canônico de mediação MCP -> ContainmentGate (fail-closed).
 *
 * Nenhuma chamada mutável do servidor MCP pode ser executada sem autorização
 * explícita mediada pelo `ContainmentGate` (via `arkhe-runtime` autenticado
 * com token delegado HMAC-SHA256 `v1.<base64url>.<sig>`).
 */

export const MCP_AUTHORITY_MODE = "containment_gate";
export const ALLOWED_AUTHORITY_MODES = Object.freeze([MCP_AUTHORITY_MODE]);
export const MCP_MEDIATION_POLICY = "fail_closed";
export const DEFAULT_CONTAINMENT_ENDPOINT = "/v1/work/simple";
export const DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000;
export const CONTAINMENT_GATE_TIMEOUT = "CONTAINMENT_GATE_TIMEOUT";
export const RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime";
export const RUNTIME_SCOPE_WORK_SUBMIT = "work:submit";
export const DEFAULT_TOKEN_TTL_SECS = 60;
export const MAX_DELEGATED_TOKEN_TTL_SECS = 300;
export const HEADER_FENCING_EPOCH = "x-arkhe-fencing-epoch";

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

const MAX_JSON_DEPTH = 64;
const JSON_NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const POSITIVE_CONTAINMENT_VERDICTS = new Set([
  "allow",
  "admitted",
  "authorized",
  "proceed",
]);
const NORMALIZED_DECISION_SYMBOL = Symbol("arkhe.normalizedContainmentDecision");

/**
 * Parser JSON estrito compatível com AACA/F0.1.
 * Valida léxico JSON (RFC 8259), profundidade máxima e unicidade de chaves após
 * normalização Unicode NFC em qualquer profundidade antes de chamar `JSON.parse`.
 */
export function parseStrictJsonF01(rawText) {
  if (typeof rawText !== "string" || rawText.trim().length === 0) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: entrada JSON vazia ou inválida",
      400,
    );
  }

  const len = rawText.length;
  let pos = 0;

  function failMalformed() {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: JSON malformado",
      400,
    );
  }

  function skipWhitespace() {
    while (pos < len) {
      const code = rawText.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  }

  function scanString() {
    if (pos >= len || rawText.charCodeAt(pos) !== 0x22) {
      failMalformed();
    }
    const start = pos;
    pos++;
    while (pos < len) {
      const code = rawText.charCodeAt(pos);
      if (code === 0x22) {
        pos++;
        try {
          return JSON.parse(rawText.slice(start, pos));
        } catch {
          failMalformed();
        }
      }
      if (code === 0x5c) {
        pos += 2;
        if (pos > len) {
          failMalformed();
        }
      } else if (code < 0x20) {
        failMalformed();
      } else {
        pos++;
      }
    }
    failMalformed();
  }

  function scanObject(depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new ContainmentMediationError(
        "INVALID_MCP_REQUEST",
        "FAIL_CLOSED: profundidade máxima de JSON excedida",
        400,
      );
    }
    pos++; // '{'
    skipWhitespace();
    if (pos < len && rawText.charCodeAt(pos) === 0x7d) {
      pos++; // '}'
      return;
    }
    const seenKeys = new Set();
    while (true) {
      skipWhitespace();
      const key = scanString();
      const normalizedKey = key.normalize("NFC");
      if (seenKeys.has(normalizedKey)) {
        throw new ContainmentMediationError(
          "INVALID_MCP_REQUEST",
          `FAIL_CLOSED: chave JSON duplicada ou colisão Unicode NFC detectada ('${normalizedKey}')`,
          400,
        );
      }
      seenKeys.add(normalizedKey);
      skipWhitespace();
      if (pos >= len || rawText.charCodeAt(pos) !== 0x3a) {
        failMalformed();
      }
      pos++; // ':'
      scanValue(depth + 1);
      skipWhitespace();
      if (pos >= len) {
        failMalformed();
      }
      const sep = rawText.charCodeAt(pos);
      if (sep === 0x2c) {
        pos++; // ','
        continue;
      }
      if (sep === 0x7d) {
        pos++; // '}'
        return;
      }
      failMalformed();
    }
  }

  function scanArray(depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new ContainmentMediationError(
        "INVALID_MCP_REQUEST",
        "FAIL_CLOSED: profundidade máxima de JSON excedida",
        400,
      );
    }
    pos++; // '['
    skipWhitespace();
    if (pos < len && rawText.charCodeAt(pos) === 0x5d) {
      pos++; // ']'
      return;
    }
    while (true) {
      scanValue(depth + 1);
      skipWhitespace();
      if (pos >= len) {
        failMalformed();
      }
      const sep = rawText.charCodeAt(pos);
      if (sep === 0x2c) {
        pos++; // ','
        continue;
      }
      if (sep === 0x5d) {
        pos++; // ']'
        return;
      }
      failMalformed();
    }
  }

  function scanValue(depth) {
    skipWhitespace();
    if (pos >= len) {
      failMalformed();
    }
    const code = rawText.charCodeAt(pos);
    if (code === 0x7b) {
      scanObject(depth);
      return;
    }
    if (code === 0x5b) {
      scanArray(depth);
      return;
    }
    if (code === 0x22) {
      scanString();
      return;
    }
    if (code === 0x74 && rawText.startsWith("true", pos)) {
      pos += 4;
      return;
    }
    if (code === 0x66 && rawText.startsWith("false", pos)) {
      pos += 5;
      return;
    }
    if (code === 0x6e && rawText.startsWith("null", pos)) {
      pos += 4;
      return;
    }
    JSON_NUMBER_RE.lastIndex = pos;
    const match = JSON_NUMBER_RE.exec(rawText);
    if (match) {
      pos = JSON_NUMBER_RE.lastIndex;
      return;
    }
    failMalformed();
  }

  scanValue(0);
  skipWhitespace();
  if (pos !== len) {
    failMalformed();
  }

  try {
    return JSON.parse(rawText);
  } catch {
    failMalformed();
  }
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
  if (Object.prototype.hasOwnProperty.call(obj, "authority") && obj.authority !== undefined) {
    const normalized =
      typeof obj.authority === "string" ? obj.authority.trim().toLowerCase() : "";
    if (!ALLOWED_AUTHORITY_MODES.includes(normalized)) {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: autoridade '${obj.authority}' fora da allowlist fechada (${ALLOWED_AUTHORITY_MODES.join(", ")}) em ${contextLabel}; mediação pelo ContainmentGate é obrigatória`,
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
  if (authorityHeader !== undefined) {
    const normalizedHeader =
      typeof authorityHeader === "string" ? authorityHeader.trim().toLowerCase() : "";
    if (!ALLOWED_AUTHORITY_MODES.includes(normalizedHeader)) {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: cabeçalho x-arkhe-authority='${authorityHeader}' fora da allowlist fechada (${ALLOWED_AUTHORITY_MODES.join(", ")}); mediação pelo ContainmentGate é obrigatória`,
        403,
      );
    }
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
  if (!decision || typeof decision !== "object" || Array.isArray(decision)) {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNAVAILABLE",
      "FAIL_CLOSED: resposta vazia ou inválida do ContainmentGate",
      503,
    );
  }
  if (decision[NORMALIZED_DECISION_SYMBOL] === true) {
    return decision;
  }

  const hasNegativeSignal =
    (decision.admitted !== undefined && decision.admitted !== true) ||
    (decision.allowed !== undefined && decision.allowed !== true) ||
    (decision.decision !== undefined &&
      decision.decision !== null &&
      !POSITIVE_CONTAINMENT_VERDICTS.has(String(decision.decision).trim().toLowerCase())) ||
    (decision.status !== undefined &&
      decision.status !== null &&
      !POSITIVE_CONTAINMENT_VERDICTS.has(String(decision.status).trim().toLowerCase()));

  const verdict = String(decision.decision ?? decision.status ?? "").trim().toLowerCase();
  const explicitlyAdmitted =
    !hasNegativeSignal &&
    (decision.admitted === true ||
      decision.allowed === true ||
      POSITIVE_CONTAINMENT_VERDICTS.has(verdict));

  if (!explicitlyAdmitted) {
    const reason =
      decision.reason ?? decision.error ?? decision.message ?? "chamada negada pelo ContainmentGate";
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_DENIED",
      `FAIL_CLOSED: ContainmentGate rejeitou a chamada (${reason})`,
      403,
    );
  }
  const normalized = {
    admitted: true,
    authority: MCP_AUTHORITY_MODE,
    operationId: decision.operation_id ?? decision.operationId ?? null,
    receiptDigest: decision.receipt_digest ?? decision.receiptDigest ?? null,
    raw: decision,
  };
  Object.defineProperty(normalized, NORMALIZED_DECISION_SYMBOL, {
    value: true,
    enumerable: false,
  });
  return normalized;
}
