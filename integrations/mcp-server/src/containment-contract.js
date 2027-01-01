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
  "proposed_work",
]);

export const ALLOWED_MCP_PARAMS_KEYS = Object.freeze([
  "name",
  "arguments",
  "authority",
  "tenant_id",
  "tenantId",
  "fencing_epoch",
  "fencingEpoch",
  "proposed_work",
]);

export const ALLOWED_MCP_ARGUMENT_KEYS = Object.freeze([
  "authority",
  "tenant_id",
  "tenantId",
  "fencing_epoch",
  "fencingEpoch",
  "proposed_work",
]);

/**
 * Schema fechado de chaves canônicas aceitas em `POST /v1/work` (`ProposedWork` em Rust).
 * Preserva integralmente campos de governança e protocolo (`tau_epistemic_label`,
 * `adapter_manifest_id`, `agi_protocol_envelope`) sem sintetizar telemetria no proxy Node.
 */
export const ALLOWED_PROPOSED_WORK_KEYS = Object.freeze([
  "intent",
  "worker_record",
  "telemetry",
  "telemetry_attestation",
  "review_decision",
  "human_review",
  "required_channels",
  "payload",
  "closed_mandate_hex",
  "authenticated_nonce_hex",
  "tau_epistemic_label",
  "adapter_manifest_id",
  "agi_protocol_envelope",
]);

/**
 * Schema fechado de chaves canônicas aceitas em `ProposedWork.intent` (`WorkIntent` em Rust),
 * preservando `context_refs` sem sobrescrita sintética.
 */
export const ALLOWED_WORK_INTENT_KEYS = Object.freeze([
  "requested_by",
  "intent_type",
  "target",
  "parameters_digest",
  "context",
  "context_refs",
  "request_identity",
  "claimed_created_at",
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
 * Valida em modo pass-through estrito que `proposed_work` é um objeto canônico
 * conforme o contrato Rust de `POST /v1/work`, sem sintetizar campos ausentes
 * (como `telemetry` ou `context_refs`) nem remover `tau_epistemic_label`,
 * `adapter_manifest_id` ou `agi_protocol_envelope`.
 */
export function validateProposedWorkPassThrough(proposedWork) {
  if (!isPlainObject(proposedWork)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: objeto canônico proposed_work obrigatório conforme schema de POST /v1/work",
      400,
    );
  }
  assertNoUnmediatedFlags(proposedWork, "proposed_work");
  assertClosedKeys(proposedWork, ALLOWED_PROPOSED_WORK_KEYS, "proposed_work");

  if (!isPlainObject(proposedWork.intent)) {
    throw new ContainmentMediationError(
      "INVALID_MCP_REQUEST",
      "FAIL_CLOSED: proposed_work.intent obrigatório deve ser um objeto WorkIntent canônico",
      400,
    );
  }
  assertNoUnmediatedFlags(proposedWork.intent, "proposed_work.intent");
  assertClosedKeys(proposedWork.intent, ALLOWED_WORK_INTENT_KEYS, "proposed_work.intent");

  return proposedWork;
}

/**
 * Valida cabeçalhos HTTP e payload de chamada MCP antes de encaminhar ao `ContainmentGate`.
 * Rejeita em modo fail-closed qualquer tentativa de chamada não mediada (autoridade fora de
 * `ALLOWED_AUTHORITY_MODES`, flags de bypass, chaves desconhecidas no envelope fechado,
 * ausência de `tenant_id` / `fencing_epoch`, ou ausência do objeto canônico `proposed_work`).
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

  const proposedWork = validateProposedWorkPassThrough(
    args.proposed_work ?? params.proposed_work ?? payload.proposed_work,
  );

  return {
    tenantId,
    fencingEpoch,
    proposedWork,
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
 */
export function buildProposedWorkPayload(mediatedRequest, nowUnix = Math.floor(Date.now() / 1000)) {
  const capability = String(mediatedRequest.capability ?? "").trim();
  const capabilityKey = capability.toLowerCase();
  const intentType = CAPABILITY_TO_INTENT_TYPE[capabilityKey] ?? "Simulate";
  const trustAnchor = mediatedRequest.trustAnchor ?? "default";
  const prompt = String(mediatedRequest.prompt ?? "");
  const requestedBy = String(mediatedRequest.tenantId ?? "").trim();
  const claimedCreatedAt = Math.floor(Number(nowUnix));

  const payload = {
    prompt,
    capability,
  };
  if (mediatedRequest.trustAnchor) {
    payload.trust_anchor = mediatedRequest.trustAnchor;
  }

  return {
    intent: {
      requested_by: requestedBy,
      intent_type: intentType,
      target: digest32Bytes("AKG:CLIENT:TARGET:v1\0", `${capability}|${trustAnchor}`),
      parameters_digest: digest32Bytes("AKG:CLIENT:PARAMS:v1\0", prompt),
      context_refs: [],
      request_identity: digest32Bytes(
        "AKG:REQUEST:v1\0",
        `${requestedBy}|${capability}|${prompt}|${mediatedRequest.fencingEpoch}|${claimedCreatedAt}`,
      ),
      claimed_created_at: claimedCreatedAt,
    },
    telemetry: {
      cpu_usage: 25.0,
      network_latency: 15.0,
      active_connections: 10.0,
      memory_usage: 30.0,
      external_goal: capability,
    },
    payload,
  };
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
