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
export const DEFAULT_CONTAINMENT_ENDPOINT = "/v1/work";
export const DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000;
export const CONTAINMENT_GATE_TIMEOUT = "CONTAINMENT_GATE_TIMEOUT";
export const RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime";
export const RUNTIME_SCOPE_WORK_SUBMIT = "work:submit";
export const DEFAULT_TOKEN_TTL_SECS = 60;
export const MAX_DELEGATED_TOKEN_TTL_SECS = 300;
export const HEADER_FENCING_EPOCH = "x-arkhe-fencing-epoch";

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
  "telemetry",
  "context_refs",
  "contextRefs",
  "tau_epistemic_label",
  "tauEpistemicLabel",
  "adapter_manifest_id",
  "adapterManifestId",
  "agi_protocol_envelope",
  "agiProtocolEnvelope",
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
  "telemetry",
  "context_refs",
  "contextRefs",
  "tau_epistemic_label",
  "tauEpistemicLabel",
  "adapter_manifest_id",
  "adapterManifestId",
  "agi_protocol_envelope",
  "agiProtocolEnvelope",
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
  "telemetry",
  "context_refs",
  "contextRefs",
  "tau_epistemic_label",
  "tauEpistemicLabel",
  "adapter_manifest_id",
  "adapterManifestId",
  "agi_protocol_envelope",
  "agiProtocolEnvelope",
]);

export const ALLOWED_TELEMETRY_KEYS = Object.freeze([
  "cpu_usage",
  "network_latency",
  "active_connections",
  "memory_usage",
  "external_goal",
  "scenario_id",
  "scenario_metadata",
]);

export const REQUIRED_TELEMETRY_NUMERIC_KEYS = Object.freeze([
  "cpu_usage",
  "network_latency",
  "active_connections",
  "memory_usage",
]);

export const ALLOWED_TAU_EPISTEMIC_LABELS = Object.freeze([
  "REPORTADO",
  "DERIVADO",
  "HIPÓTESE",
  "INCONCLUSIVO",
  "NÃO ENCONTRADO",
]);

export const ALLOWED_AGI_PROTOCOL_ENVELOPE_KEYS = Object.freeze([
  "freeze_gate",
  "require_human_boundary",
  "observed_physical_ms",
  "identity_binding",
  "causality",
  "intent",
]);

export const MCP_SUBMIT_WORK_INPUT_SCHEMA = Object.freeze({
  type: "object",
  additionalProperties: false,
  required: ["tenant_id", "capability", "prompt", "telemetry"],
  properties: Object.freeze({
    authority: Object.freeze({ type: "string", enum: ALLOWED_AUTHORITY_MODES }),
    tenant_id: Object.freeze({ type: "string", minLength: 1 }),
    fencing_epoch: Object.freeze({ type: "integer", minimum: 1 }),
    capability: Object.freeze({ type: "string", minLength: 1 }),
    prompt: Object.freeze({ type: "string", minLength: 1 }),
    trust_anchor: Object.freeze({ type: "string", minLength: 1 }),
    telemetry: Object.freeze({
      type: "object",
      additionalProperties: false,
      required: REQUIRED_TELEMETRY_NUMERIC_KEYS,
      properties: Object.freeze({
        cpu_usage: Object.freeze({ type: "number", minimum: 0 }),
        network_latency: Object.freeze({ type: "number", minimum: 0 }),
        active_connections: Object.freeze({ type: "number", minimum: 0 }),
        memory_usage: Object.freeze({ type: "number", minimum: 0 }),
        external_goal: Object.freeze({ type: "string", minLength: 1 }),
        scenario_id: Object.freeze({ type: "string", minLength: 1 }),
        scenario_metadata: Object.freeze({ type: "object" }),
      }),
    }),
    context_refs: Object.freeze({
      type: "array",
      items: Object.freeze({
        oneOf: Object.freeze([
          Object.freeze({
            type: "array",
            minItems: 32,
            maxItems: 32,
            items: Object.freeze({ type: "integer", minimum: 0, maximum: 255 }),
          }),
          Object.freeze({ type: "string", pattern: "^[0-9a-fA-F]{64}$" }),
        ]),
      }),
    }),
    tau_epistemic_label: Object.freeze({
      type: "string",
      enum: ALLOWED_TAU_EPISTEMIC_LABELS,
    }),
    adapter_manifest_id: Object.freeze({
      type: "string",
      minLength: 1,
      maxLength: 128,
      pattern: "^[A-Za-z0-9._:-]+$",
    }),
    agi_protocol_envelope: Object.freeze({
      type: "object",
      additionalProperties: false,
      required: ALLOWED_AGI_PROTOCOL_ENVELOPE_KEYS,
      properties: Object.freeze({
        freeze_gate: Object.freeze({ type: "string", minLength: 1 }),
        require_human_boundary: Object.freeze({ type: "boolean" }),
        observed_physical_ms: Object.freeze({ type: "integer", minimum: 0 }),
        identity_binding: Object.freeze({ type: "object" }),
        causality: Object.freeze({ type: "object" }),
        intent: Object.freeze({ type: "object" }),
      }),
    }),
  }),
});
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

const MAX_STRICT_JSON_DEPTH = 64;

const ALLOWED_DECISION_VERDICTS = Object.freeze([
  "allow",
  "admitted",
  "authorized",
  "proceed",
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Parser JSON estrito conforme disciplina AACA/F0.1 (RFC 8259 + UTF-8/NFC).
 * Rejeita em modo fail-closed chaves duplicadas literais ou equivalentes em NFC,
 * constantes não-finitas (NaN/Infinity), surrogates desemparelhados e JSON malformado.
 */
export function parseStrictJsonF01(rawText, contextLabel = "payload") {
  if (typeof rawText !== "string") {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      `FAIL_CLOSED: entrada JSON F0.1 em ${contextLabel} deve ser string`,
      400,
    );
  }
  const len = rawText.length;
  let pos = 0;

  function fail(reason) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      `FAIL_CLOSED: JSON inválido (F0.1) em ${contextLabel}: ${reason}`,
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

  function parseHex4() {
    if (pos + 4 > len) {
      fail("escape unicode \\uXXXX incompleto");
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = rawText.charCodeAt(pos + i);
      let digit;
      if (c >= 0x30 && c <= 0x39) {
        digit = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        digit = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        digit = c - 0x61 + 10;
      } else {
        fail("dígito hexadecimal inválido em escape \\uXXXX");
      }
      val = (val << 4) | digit;
    }
    pos += 4;
    return val;
  }

  function parseString() {
    if (rawText.charCodeAt(pos) !== 0x22) {
      fail("esperada abertura de string '\"'");
    }
    pos++;
    let out = "";
    while (pos < len) {
      const code = rawText.charCodeAt(pos);
      if (code === 0x22) {
        pos++;
        return out;
      }
      if (code < 0x20) {
        fail("caractere de controle não escapado em string");
      }
      if (code === 0x5c) {
        pos++;
        if (pos >= len) {
          fail("escape incompleto no final da string");
        }
        const esc = rawText.charCodeAt(pos++);
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                pos + 2 > len ||
                rawText.charCodeAt(pos) !== 0x5c ||
                rawText.charCodeAt(pos + 1) !== 0x75
              ) {
                fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
              }
              pos += 2;
              const low = parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                fail("par surrogate inválido proibido (UTF-8 inválido)");
              }
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              fail("surrogate baixo desemparelhado proibido (UTF-8 inválido)");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            fail("sequência de escape JSON inválida");
        }
        continue;
      }
      if (code >= 0xd800 && code <= 0xdbff) {
        if (pos + 1 >= len) {
          fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
        }
        const low = rawText.charCodeAt(pos + 1);
        if (low < 0xdc00 || low > 0xdfff) {
          fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
        }
        out += rawText.slice(pos, pos + 2);
        pos += 2;
        continue;
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        fail("surrogate baixo desemparelhado proibido (UTF-8 inválido)");
      }
      out += rawText[pos++];
    }
    fail("string JSON não terminada");
  }

  function parseNumber() {
    const start = pos;
    if (rawText.charCodeAt(pos) === 0x2d) {
      pos++;
    }
    if (pos >= len) {
      fail("número JSON incompleto");
    }
    const first = rawText.charCodeAt(pos);
    if (first === 0x30) {
      pos++;
    } else if (first >= 0x31 && first <= 0x39) {
      pos++;
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    } else {
      fail("número JSON inválido ou constante não-finita");
    }

    if (pos < len && rawText.charCodeAt(pos) === 0x2e) {
      pos++;
      if (pos >= len || rawText.charCodeAt(pos) < 0x30 || rawText.charCodeAt(pos) > 0x39) {
        fail("fração decimal inválida em número JSON");
      }
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    }

    if (pos < len && (rawText.charCodeAt(pos) === 0x65 || rawText.charCodeAt(pos) === 0x45)) {
      pos++;
      if (pos < len && (rawText.charCodeAt(pos) === 0x2b || rawText.charCodeAt(pos) === 0x2d)) {
        pos++;
      }
      if (pos >= len || rawText.charCodeAt(pos) < 0x30 || rawText.charCodeAt(pos) > 0x39) {
        fail("expoente inválido em número JSON");
      }
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos++;
        } else {
          break;
        }
      }
    }

    const num = Number(rawText.slice(start, pos));
    if (!Number.isFinite(num)) {
      fail("número não-finito proibido pela disciplina F0.1");
    }
    return num;
  }

  function parseArray(depth) {
    if (depth > MAX_STRICT_JSON_DEPTH) {
      fail("profundidade máxima de aninhamento JSON excedida");
    }
    pos++; // '['
    skipWhitespace();
    const arr = [];
    if (pos < len && rawText.charCodeAt(pos) === 0x5d) {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth + 1));
      skipWhitespace();
      if (pos >= len) {
        fail("array JSON não terminado");
      }
      const ch = rawText.charCodeAt(pos);
      if (ch === 0x5d) {
        pos++;
        return arr;
      }
      if (ch !== 0x2c) {
        fail("esperado ',' ou ']' em array JSON");
      }
      pos++;
      skipWhitespace();
    }
  }

  function parseObject(depth) {
    if (depth > MAX_STRICT_JSON_DEPTH) {
      fail("profundidade máxima de aninhamento JSON excedida");
    }
    pos++; // '{'
    skipWhitespace();
    const obj = {};
    const seenNfcKeys = new Set();
    if (pos < len && rawText.charCodeAt(pos) === 0x7d) {
      pos++;
      return obj;
    }
    while (true) {
      if (pos >= len || rawText.charCodeAt(pos) !== 0x22) {
        fail("esperada chave string em objeto JSON");
      }
      const rawKey = parseString();
      const nfcKey = rawKey.normalize("NFC");
      if (seenNfcKeys.has(nfcKey)) {
        fail(`chave JSON duplicada ou colisão NFC proibida: '${nfcKey}'`);
      }
      seenNfcKeys.add(nfcKey);
      skipWhitespace();
      if (pos >= len || rawText.charCodeAt(pos) !== 0x3a) {
        fail("esperado ':' após chave de objeto JSON");
      }
      pos++;
      skipWhitespace();
      const val = parseValue(depth + 1);
      Object.defineProperty(obj, nfcKey, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      skipWhitespace();
      if (pos >= len) {
        fail("objeto JSON não terminado");
      }
      const ch = rawText.charCodeAt(pos);
      if (ch === 0x7d) {
        pos++;
        return obj;
      }
      if (ch !== 0x2c) {
        fail("esperado ',' ou '}' em objeto JSON");
      }
      pos++;
      skipWhitespace();
    }
  }

  function parseValue(depth) {
    skipWhitespace();
    if (pos >= len) {
      fail("fim inesperado da entrada JSON");
    }
    const ch = rawText.charCodeAt(pos);
    if (ch === 0x7b) {
      return parseObject(depth);
    }
    if (ch === 0x5b) {
      return parseArray(depth);
    }
    if (ch === 0x22) {
      return parseString();
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    if (rawText.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (rawText.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (rawText.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    fail(`token JSON inválido na posição ${pos}`);
  }

  const parsed = parseValue(0);
  skipWhitespace();
  if (pos !== len) {
    fail(`conteúdo excedente após valor JSON na posição ${pos}`);
  }
  return parsed;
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

function assertAllowedAuthorityValue(value, contextLabel) {
  if (value === undefined) {
    return;
  }
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (typeof value !== "string" || !ALLOWED_AUTHORITY_MODES.includes(normalized)) {
    throw new ContainmentMediationError(
      "UNMEDIATED_CALL_REJECTED",
      `FAIL_CLOSED: autoridade '${String(value)}' fora da allowlist fechada [${ALLOWED_AUTHORITY_MODES.join(", ")}] em ${contextLabel}; mediação pelo ContainmentGate é obrigatória`,
      403,
    );
  }
}

function assertClosedKeys(obj, allowedKeys, contextLabel) {
  const allowedSet = new Set(allowedKeys);
  const unknownKeys = Object.keys(obj).filter((key) => !allowedSet.has(key));
  if (unknownKeys.length > 0) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      `FAIL_CLOSED: chaves desconhecidas proibidas em ${contextLabel}: ${unknownKeys.join(", ")}`,
      400,
    );
  }
}

function assertNoUnmediatedFlags(obj, contextLabel) {
  if (!isPlainObject(obj)) {
    return;
  }
  if (Object.hasOwn(obj, "authority") && obj.authority !== undefined) {
    assertAllowedAuthorityValue(obj.authority, contextLabel);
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
 * Rejeita em modo fail-closed qualquer tentativa de chamada não mediada (autoridade fora de
 * `ALLOWED_AUTHORITY_MODES`, flags de bypass, chaves desconhecidas no envelope fechado, ou
 * ausência de `tenant_id` / `fencing_epoch`).
 */
export function validateMediationRequest(payload, headers = {}) {
  const normalizedHeaders = {};
  if (headers && typeof headers === "object") {
    for (const [key, val] of Object.entries(headers)) {
      normalizedHeaders[String(key).toLowerCase()] = val;
    }
  }

  for (const headerName of FORBIDDEN_BYPASS_HEADERS) {
    const val = normalizedHeaders[headerName];
    if (val !== undefined && String(val).trim() !== "" && String(val).trim().toLowerCase() !== "false" && String(val).trim() !== "0") {
      throw new ContainmentMediationError(
        "UNMEDIATED_CALL_REJECTED",
        `FAIL_CLOSED: cabeçalho de bypass '${headerName}' proibido; mediação pelo ContainmentGate é obrigatória`,
        403,
      );
    }
  }
  if (normalizedHeaders["x-arkhe-authority"] !== undefined) {
    assertAllowedAuthorityValue(normalizedHeaders["x-arkhe-authority"], "cabeçalho x-arkhe-authority");
  }

  if (!isPlainObject(payload)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: payload MCP deve ser um objeto JSON válido",
      400,
    );
  }

  if (payload.params !== undefined && !isPlainObject(payload.params)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: params MCP deve ser um objeto JSON válido",
      400,
    );
  }
  if (
    isPlainObject(payload.params) &&
    payload.params.arguments !== undefined &&
    !isPlainObject(payload.params.arguments)
  ) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: params.arguments MCP deve ser um objeto JSON válido",
      400,
    );
  }

  assertNoUnmediatedFlags(payload, "payload");
  if (isPlainObject(payload.params)) {
    assertNoUnmediatedFlags(payload.params, "params");
    if (isPlainObject(payload.params.arguments)) {
      assertNoUnmediatedFlags(payload.params.arguments, "params.arguments");
    }
  }

  assertClosedKeys(payload, ALLOWED_MCP_TOP_LEVEL_KEYS, "payload");
  if (isPlainObject(payload.params)) {
    assertClosedKeys(payload.params, ALLOWED_MCP_PARAMS_KEYS, "params");
    if (isPlainObject(payload.params.arguments)) {
      assertClosedKeys(payload.params.arguments, ALLOWED_MCP_ARGUMENT_KEYS, "params.arguments");
    }
  }

  const params = isPlainObject(payload.params) ? payload.params : payload;
  const args = isPlainObject(params.arguments) ? params.arguments : params;

  const tenantId = String(
    normalizedHeaders["x-arkhe-tenant-id"] ??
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
    normalizedHeaders[HEADER_FENCING_EPOCH] ??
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

  const rawTelemetry = args.telemetry ?? params.telemetry ?? payload.telemetry;
  const telemetry =
    rawTelemetry !== undefined ? validateTelemetryInput(rawTelemetry, capability) : undefined;

  const rawContextRefs =
    args.context_refs ??
    args.contextRefs ??
    params.context_refs ??
    params.contextRefs ??
    payload.context_refs ??
    payload.contextRefs;
  const contextRefs =
    rawContextRefs !== undefined ? validateContextRefs(rawContextRefs) : undefined;

  const rawTauLabel =
    args.tau_epistemic_label ??
    args.tauEpistemicLabel ??
    params.tau_epistemic_label ??
    params.tauEpistemicLabel ??
    payload.tau_epistemic_label ??
    payload.tauEpistemicLabel;
  const tauEpistemicLabel =
    rawTauLabel !== undefined ? validateTauEpistemicLabel(rawTauLabel) : undefined;

  const rawAdapterManifestId =
    args.adapter_manifest_id ??
    args.adapterManifestId ??
    params.adapter_manifest_id ??
    params.adapterManifestId ??
    payload.adapter_manifest_id ??
    payload.adapterManifestId;
  const adapterManifestId =
    rawAdapterManifestId !== undefined
      ? validateAdapterManifestId(rawAdapterManifestId)
      : undefined;

  const rawAgiProtocolEnvelope =
    args.agi_protocol_envelope ??
    args.agiProtocolEnvelope ??
    params.agi_protocol_envelope ??
    params.agiProtocolEnvelope ??
    payload.agi_protocol_envelope ??
    payload.agiProtocolEnvelope;
  const agiProtocolEnvelope =
    rawAgiProtocolEnvelope !== undefined
      ? validateAgiProtocolEnvelope(rawAgiProtocolEnvelope)
      : undefined;

  return {
    tenantId,
    fencingEpoch,
    capability,
    prompt,
    trustAnchor,
    telemetry,
    contextRefs,
    tauEpistemicLabel,
    adapterManifestId,
    agiProtocolEnvelope,
  };
}

const ADAPTER_MANIFEST_ID_RE = /^[A-Za-z0-9._:-]+$/;
const HEX_DIGEST32_RE = /^[0-9a-fA-F]{64}$/;
const SELF_ASSERTED_TAU_LABELS = Object.freeze([
  "CONFIRMADO",
  "VERIFIED",
  "COMPLETED",
  "AUTORIZADO",
  "APROVADO",
]);

/**
 * Valida em modo fail-closed o objeto `telemetry` real submetido para `POST /v1/work`.
 * Proíbe ausência de telemetria, campos desconhecidos, valores não-finitos ou negativos.
 */
export function validateTelemetryInput(telemetry, fallbackExternalGoal = undefined) {
  if (!isPlainObject(telemetry)) {
    throw new ContainmentMediationError(
      "MISSING_TELEMETRY",
      "FAIL_CLOSED: telemetry real obrigatória e deve ser um objeto JSON válido; defaults sintéticos são proibidos",
      400,
    );
  }
  assertClosedKeys(telemetry, ALLOWED_TELEMETRY_KEYS, "telemetry");

  const normalized = {};
  for (const field of REQUIRED_TELEMETRY_NUMERIC_KEYS) {
    if (!Object.hasOwn(telemetry, field) || telemetry[field] === undefined) {
      throw new ContainmentMediationError(
        "MISSING_TELEMETRY",
        `FAIL_CLOSED: campo obrigatório de telemetria '${field}' ausente; defaults sintéticos são proibidos`,
        400,
      );
    }
    const value = telemetry[field];
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
      throw new ContainmentMediationError(
        "INVALID_TELEMETRY",
        `FAIL_CLOSED: campo de telemetria '${field}' deve ser número finito >= 0`,
        400,
      );
    }
    normalized[field] = value;
  }

  if (Object.hasOwn(telemetry, "external_goal") && telemetry.external_goal !== undefined) {
    if (typeof telemetry.external_goal !== "string" || telemetry.external_goal.trim() === "") {
      throw new ContainmentMediationError(
        "INVALID_TELEMETRY",
        "FAIL_CLOSED: telemetry.external_goal deve ser uma string não vazia",
        400,
      );
    }
    normalized.external_goal = telemetry.external_goal.trim();
  } else if (typeof fallbackExternalGoal === "string" && fallbackExternalGoal.trim() !== "") {
    normalized.external_goal = fallbackExternalGoal.trim();
  }

  if (Object.hasOwn(telemetry, "scenario_id") && telemetry.scenario_id !== undefined) {
    if (typeof telemetry.scenario_id !== "string" || telemetry.scenario_id.trim() === "") {
      throw new ContainmentMediationError(
        "INVALID_TELEMETRY",
        "FAIL_CLOSED: telemetry.scenario_id deve ser uma string não vazia",
        400,
      );
    }
    normalized.scenario_id = telemetry.scenario_id.trim();
  }

  if (Object.hasOwn(telemetry, "scenario_metadata") && telemetry.scenario_metadata !== undefined) {
    if (!isPlainObject(telemetry.scenario_metadata)) {
      throw new ContainmentMediationError(
        "INVALID_TELEMETRY",
        "FAIL_CLOSED: telemetry.scenario_metadata deve ser um objeto JSON válido",
        400,
      );
    }
    normalized.scenario_metadata = telemetry.scenario_metadata;
  }

  return normalized;
}

/**
 * Valida em modo fail-closed o rótulo epistêmico `tau_epistemic_label`.
 * Rejeita auto-afirmação `CONFIRMADO` (e equivalentes auto-autorizantes) sem verificação independente.
 */
export function validateTauEpistemicLabel(label) {
  if (typeof label !== "string" || label.trim() === "") {
    throw new ContainmentMediationError(
      "INVALID_TAU_EPISTEMIC_LABEL",
      "FAIL_CLOSED: tau_epistemic_label deve ser uma string canônica não vazia",
      400,
    );
  }
  const normalized = label.normalize("NFC").trim();
  const upper = normalized.toUpperCase();
  if (SELF_ASSERTED_TAU_LABELS.includes(upper)) {
    throw new ContainmentMediationError(
      "INVALID_TAU_EPISTEMIC_LABEL",
      `FAIL_CLOSED: rótulo epistêmico auto-afirmado '${normalized}' proibido sem verificação independente; permitidos: [${ALLOWED_TAU_EPISTEMIC_LABELS.join(", ")}]`,
      400,
    );
  }
  if (!ALLOWED_TAU_EPISTEMIC_LABELS.includes(normalized)) {
    throw new ContainmentMediationError(
      "INVALID_TAU_EPISTEMIC_LABEL",
      `FAIL_CLOSED: tau_epistemic_label '${normalized}' fora da allowlist fechada [${ALLOWED_TAU_EPISTEMIC_LABELS.join(", ")}]`,
      400,
    );
  }
  return normalized;
}

/**
 * Valida em modo fail-closed o identificador lexical P9 `adapter_manifest_id`
 * com paridade estrita com `arkhe_runtime_client::validate_adapter_manifest_id`.
 */
export function validateAdapterManifestId(manifestId) {
  if (
    typeof manifestId !== "string" ||
    manifestId.length === 0 ||
    manifestId.trim() !== manifestId ||
    manifestId.length > 128 ||
    manifestId.includes("..") ||
    !ADAPTER_MANIFEST_ID_RE.test(manifestId)
  ) {
    throw new ContainmentMediationError(
      "INVALID_ADAPTER_MANIFEST_ID",
      `FAIL_CLOSED: adapter_manifest_id inválido '${String(manifestId)}'; esperado ASCII [A-Za-z0-9._:-] (1..=128 bytes) sem espaços ou travessia '..'`,
      400,
    );
  }
  return manifestId;
}

/**
 * Valida e normaliza `context_refs` para o contrato `Vec<Digest32>` do `WorkIntent`.
 */
export function validateContextRefs(contextRefs) {
  if (contextRefs === undefined) {
    return [];
  }
  if (!Array.isArray(contextRefs)) {
    throw new ContainmentMediationError(
      "INVALID_CONTEXT_REFS",
      "FAIL_CLOSED: context_refs deve ser um array de digests de 32 bytes ou strings hexadecimais de 64 caracteres",
      400,
    );
  }
  return contextRefs.map((entry, idx) => {
    if (typeof entry === "string" && HEX_DIGEST32_RE.test(entry)) {
      return Array.from(Buffer.from(entry, "hex"));
    }
    if (
      Array.isArray(entry) &&
      entry.length === 32 &&
      entry.every((b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255)
    ) {
      return [...entry];
    }
    throw new ContainmentMediationError(
      "INVALID_CONTEXT_REFS",
      `FAIL_CLOSED: context_refs[${idx}] inválido; esperado Digest32 ([u8; 32]) ou hex de 64 caracteres`,
      400,
    );
  });
}

/**
 * Valida em modo fail-closed o envelope `agi_protocol_envelope` (`AgiProtocolDispatchEnvelope`).
 */
export function validateAgiProtocolEnvelope(envelope) {
  if (!isPlainObject(envelope)) {
    throw new ContainmentMediationError(
      "INVALID_AGI_PROTOCOL_ENVELOPE",
      "FAIL_CLOSED: agi_protocol_envelope deve ser um objeto JSON válido",
      400,
    );
  }
  assertClosedKeys(envelope, ALLOWED_AGI_PROTOCOL_ENVELOPE_KEYS, "agi_protocol_envelope");

  if (typeof envelope.freeze_gate !== "string" || envelope.freeze_gate.trim() === "") {
    throw new ContainmentMediationError(
      "INVALID_AGI_PROTOCOL_ENVELOPE",
      "FAIL_CLOSED: agi_protocol_envelope.freeze_gate deve ser uma string não vazia",
      400,
    );
  }
  if (typeof envelope.require_human_boundary !== "boolean") {
    throw new ContainmentMediationError(
      "INVALID_AGI_PROTOCOL_ENVELOPE",
      "FAIL_CLOSED: agi_protocol_envelope.require_human_boundary deve ser booleano",
      400,
    );
  }
  if (
    typeof envelope.observed_physical_ms !== "number" ||
    !Number.isInteger(envelope.observed_physical_ms) ||
    envelope.observed_physical_ms < 0
  ) {
    throw new ContainmentMediationError(
      "INVALID_AGI_PROTOCOL_ENVELOPE",
      "FAIL_CLOSED: agi_protocol_envelope.observed_physical_ms deve ser inteiro >= 0",
      400,
    );
  }
  for (const nestedKey of ["identity_binding", "causality", "intent"]) {
    if (!isPlainObject(envelope[nestedKey])) {
      throw new ContainmentMediationError(
        "INVALID_AGI_PROTOCOL_ENVELOPE",
        `FAIL_CLOSED: agi_protocol_envelope.${nestedKey} deve ser um objeto JSON válido`,
        400,
      );
    }
  }

  return {
    freeze_gate: envelope.freeze_gate,
    require_human_boundary: envelope.require_human_boundary,
    observed_physical_ms: envelope.observed_physical_ms,
    identity_binding: envelope.identity_binding,
    causality: envelope.causality,
    intent: envelope.intent,
  };
}

const CAPABILITY_TO_INTENT_TYPE = Object.freeze({
  publish: "Publish",
  swap: "Publish",
  solana_swap: "Publish",
  ap2_attest: "Publish",
  payment: "Publish",
  approve_expense: "ApproveExpense",
  expense: "ApproveExpense",
  hire: "Hire",
  fire: "Fire",
  sign_contract: "SignContract",
  release_software: "ReleaseSoftware",
  release: "ReleaseSoftware",
  draft_document: "DraftDocument",
  draft: "DraftDocument",
  query: "QueryKnowledgeBase",
  query_knowledge_base: "QueryKnowledgeBase",
  triage: "TriageReport",
  triage_report: "TriageReport",
  implement: "Implement",
});

function digest32Bytes(domain, input) {
  return Array.from(
    crypto.createHash("sha256").update(domain, "utf8").update(String(input), "utf8").digest(),
  );
}

/**
 * Constrói um payload canônico `ProposedWorkRequest` aceito por `POST /v1/work`
 * no `arkhe-runtime` a partir da requisição MCP já validada.
 *
 * Opera em modo fail-closed: exige `telemetry` real (sem defaults sintéticos),
 * valida `context_refs`, rejeita `tau_epistemic_label` auto-afirmado (`CONFIRMADO`),
 * e propaga `tau_epistemic_label`, `adapter_manifest_id` e `agi_protocol_envelope`.
 */
export function buildProposedWorkPayload(mediatedRequest, nowUnix = Math.floor(Date.now() / 1000)) {
  if (!isPlainObject(mediatedRequest)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: requisição mediada obrigatória para construir ProposedWorkRequest",
      400,
    );
  }

  const capability = String(mediatedRequest.capability ?? "").trim();
  const capabilityKey = capability.toLowerCase();
  const intentType = CAPABILITY_TO_INTENT_TYPE[capabilityKey] ?? "Simulate";
  const trustAnchor = mediatedRequest.trustAnchor ?? mediatedRequest.trust_anchor ?? "default";
  const prompt = String(mediatedRequest.prompt ?? "");
  const requestedBy = String(mediatedRequest.tenantId ?? mediatedRequest.tenant_id ?? "").trim();
  const fencingEpoch = mediatedRequest.fencingEpoch ?? mediatedRequest.fencing_epoch;
  const claimedCreatedAt = Math.floor(Number(nowUnix));

  const telemetry = validateTelemetryInput(mediatedRequest.telemetry, capability);
  const rawContextRefs = mediatedRequest.contextRefs ?? mediatedRequest.context_refs;
  const contextRefs = validateContextRefs(rawContextRefs);

  const rawTauLabel =
    mediatedRequest.tauEpistemicLabel !== undefined
      ? mediatedRequest.tauEpistemicLabel
      : mediatedRequest.tau_epistemic_label;
  const tauEpistemicLabel =
    rawTauLabel !== undefined ? validateTauEpistemicLabel(rawTauLabel) : undefined;

  const rawAdapterManifestId =
    mediatedRequest.adapterManifestId !== undefined
      ? mediatedRequest.adapterManifestId
      : mediatedRequest.adapter_manifest_id;
  const adapterManifestId =
    rawAdapterManifestId !== undefined
      ? validateAdapterManifestId(rawAdapterManifestId)
      : undefined;

  const rawAgiProtocolEnvelope =
    mediatedRequest.agiProtocolEnvelope !== undefined
      ? mediatedRequest.agiProtocolEnvelope
      : mediatedRequest.agi_protocol_envelope;
  const agiProtocolEnvelope =
    rawAgiProtocolEnvelope !== undefined
      ? validateAgiProtocolEnvelope(rawAgiProtocolEnvelope)
      : undefined;

  const payload = {
    prompt,
    capability,
  };
  if (mediatedRequest.trustAnchor ?? mediatedRequest.trust_anchor) {
    payload.trust_anchor = mediatedRequest.trustAnchor ?? mediatedRequest.trust_anchor;
  }

  const workPayload = {
    intent: {
      requested_by: requestedBy,
      intent_type: intentType,
      target: digest32Bytes("AKG:CLIENT:TARGET:v1\0", `${capability}|${trustAnchor}`),
      parameters_digest: digest32Bytes("AKG:CLIENT:PARAMS:v1\0", prompt),
      context_refs: contextRefs,
      request_identity: digest32Bytes(
        "AKG:REQUEST:v1\0",
        `${requestedBy}|${capability}|${prompt}|${fencingEpoch}|${claimedCreatedAt}`,
      ),
      claimed_created_at: claimedCreatedAt,
    },
    telemetry,
    payload,
  };

  if (tauEpistemicLabel !== undefined) {
    workPayload.tau_epistemic_label = tauEpistemicLabel;
  }
  if (adapterManifestId !== undefined) {
    workPayload.adapter_manifest_id = adapterManifestId;
  }
  if (agiProtocolEnvelope !== undefined) {
    workPayload.agi_protocol_envelope = agiProtocolEnvelope;
  }

  return workPayload;
}

/**
 * Valida em modo fail-closed a decisão retornada pelo `ContainmentGate`.
 * Somente libera quando há autorização explícita e unânime em todos os campos
 * presentes; negação, hold, decisão contraditória ou resposta ambígua lançam
 * `ContainmentMediationError`. Idempotente sem produzir `decision.raw.raw`.
 */
export function assertContainmentDecision(decision) {
  if (!isPlainObject(decision)) {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNAVAILABLE",
      "FAIL_CLOSED: resposta vazia ou inválida do ContainmentGate",
      503,
    );
  }

  const deny = (reason) => {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_DENIED",
      `FAIL_CLOSED: ContainmentGate rejeitou a chamada (${reason})`,
      403,
    );
  };

  const defaultReason =
    decision.reason ?? decision.error ?? decision.message ?? "chamada negada pelo ContainmentGate";

  if (Object.hasOwn(decision, "authority") && decision.authority !== undefined) {
    const normalizedAuthority =
      typeof decision.authority === "string" ? decision.authority.trim().toLowerCase() : "";
    if (
      typeof decision.authority !== "string" ||
      !ALLOWED_AUTHORITY_MODES.includes(normalizedAuthority)
    ) {
      deny(`autoridade não permitida na decisão: ${String(decision.authority)}`);
    }
  }

  const hasAdmitted = Object.hasOwn(decision, "admitted") && decision.admitted !== undefined;
  const hasAllowed = Object.hasOwn(decision, "allowed") && decision.allowed !== undefined;
  const hasDecisionVerdict = Object.hasOwn(decision, "decision") && decision.decision !== undefined;
  const hasStatusVerdict = Object.hasOwn(decision, "status") && decision.status !== undefined;

  if (hasAdmitted && decision.admitted !== true) {
    deny(defaultReason);
  }
  if (hasAllowed && decision.allowed !== true) {
    deny(defaultReason);
  }
  if (hasDecisionVerdict) {
    const verdict =
      typeof decision.decision === "string" ? decision.decision.trim().toLowerCase() : "";
    if (typeof decision.decision !== "string" || !ALLOWED_DECISION_VERDICTS.includes(verdict)) {
      deny(defaultReason);
    }
  }
  if (hasStatusVerdict) {
    const statusVerdict =
      typeof decision.status === "string" ? decision.status.trim().toLowerCase() : "";
    if (typeof decision.status !== "string" || !ALLOWED_DECISION_VERDICTS.includes(statusVerdict)) {
      deny(defaultReason);
    }
  }

  const hasExplicitPositiveSignal =
    hasAdmitted || hasAllowed || hasDecisionVerdict || hasStatusVerdict;
  if (!hasExplicitPositiveSignal) {
    deny(defaultReason);
  }

  let normalizedRaw = decision;
  if (Object.hasOwn(decision, "raw") && decision.raw !== undefined) {
    const validatedInner = assertContainmentDecision(decision.raw);
    normalizedRaw = validatedInner.raw;
  }

  return {
    admitted: true,
    authority: MCP_AUTHORITY_MODE,
    operationId: decision.operation_id ?? decision.operationId ?? normalizedRaw.operation_id ?? normalizedRaw.operationId ?? null,
    receiptDigest: decision.receipt_digest ?? decision.receiptDigest ?? normalizedRaw.receipt_digest ?? normalizedRaw.receiptDigest ?? null,
    raw: normalizedRaw,
  };
}
