import http from "node:http";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALLOWED_MCP_TOP_LEVEL_KEYS,
  CONTAINMENT_GATE_TIMEOUT,
  ContainmentMediationError,
  DEFAULT_CONTAINMENT_ENDPOINT,
  DEFAULT_CONTAINMENT_TIMEOUT_MS,
  HEADER_FENCING_EPOCH,
  MCP_AUTHORITY_MODE,
  MCP_MEDIATION_POLICY,
  RUNTIME_SCOPE_WORK_SUBMIT,
  assertContainmentDecision,
  normalizeContainmentTimeoutMs,
  parseStrictJsonF01,
  signDelegatedRuntimeToken,
  validateMediationRequest,
  validateProposedWorkPassThrough,
} from "./containment-contract.js";

const MAX_BODY_BYTES = 256 * 1024;

function isTimeoutOrAbortError(err) {
  const name = err?.name;
  const causeName = err?.cause?.name;
  return (
    name === "TimeoutError" ||
    name === "AbortError" ||
    causeName === "TimeoutError" ||
    causeName === "AbortError"
  );
}

/**
 * Cliente canônico autenticado (HMAC-SHA256 delegado `v1.*`) que encaminha
 * chamadas mutáveis do servidor MCP para o `ContainmentGate` no `arkhe-runtime`.
 */
export function createRuntimeContainmentClient({
  runtimeUrl,
  delegationKey,
  issuer = "arkhe-agi-mcp",
  endpoint = DEFAULT_CONTAINMENT_ENDPOINT,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_CONTAINMENT_TIMEOUT_MS,
} = {}) {
  const normalizedUrl = String(runtimeUrl ?? "").trim().replace(/\/+$/, "");
  if (!normalizedUrl) {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNCONFIGURED",
      "FAIL_CLOSED: ARKHE_RUNTIME_URL obrigatório para conectar o servidor MCP ao ContainmentGate",
      503,
    );
  }
  const keyStr = Buffer.isBuffer(delegationKey)
    ? delegationKey.toString("utf8")
    : String(delegationKey ?? "");
  if (!keyStr.trim()) {
    throw new ContainmentMediationError(
      "CONTAINMENT_CREDENTIAL_MISSING",
      "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY obrigatória para autenticação delegada no ContainmentGate",
      503,
    );
  }
  if (typeof fetchImpl !== "function") {
    throw new ContainmentMediationError(
      "CONTAINMENT_GATE_UNAVAILABLE",
      "FAIL_CLOSED: implementação HTTP fetch indisponível para mediação do ContainmentGate",
      503,
    );
  }
  const resolvedTimeoutMs = normalizeContainmentTimeoutMs(timeoutMs);

  return {
    runtimeUrl: normalizedUrl,
    endpoint,
    timeoutMs: resolvedTimeoutMs,
    async authorize(mediatedRequest) {
      const token = signDelegatedRuntimeToken(
        {
          tenantId: mediatedRequest.tenantId,
          iss: issuer,
          scope: RUNTIME_SCOPE_WORK_SUBMIT,
        },
        delegationKey,
      );
      const body = validateProposedWorkPassThrough(
        mediatedRequest?.proposedWork ?? mediatedRequest?.proposed_work,
      );

      let response;
      try {
        response = await fetchImpl(`${normalizedUrl}${endpoint}`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
            [HEADER_FENCING_EPOCH]: String(mediatedRequest.fencingEpoch),
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(resolvedTimeoutMs),
        });
      } catch (err) {
        if (isTimeoutOrAbortError(err)) {
          throw new ContainmentMediationError(
            CONTAINMENT_GATE_TIMEOUT,
            `FAIL_CLOSED: timeout ao aguardar ContainmentGate após ${resolvedTimeoutMs}ms`,
            504,
          );
        }
        throw new ContainmentMediationError(
          "CONTAINMENT_GATE_UNAVAILABLE",
          `FAIL_CLOSED: falha ao contatar ContainmentGate (${err?.message ?? err})`,
          503,
        );
      }

      let rawResponseText = "";
      let parsed = null;
      let parseError = null;
      try {
        if (typeof response.text === "function") {
          rawResponseText = await response.text();
          if (rawResponseText.trim() !== "") {
            parsed = parseStrictJsonF01(rawResponseText, "containment_gate_response");
          }
        } else if (typeof response.json === "function") {
          parsed = await response.json();
        }
      } catch (err) {
        if (isTimeoutOrAbortError(err)) {
          throw new ContainmentMediationError(
            CONTAINMENT_GATE_TIMEOUT,
            `FAIL_CLOSED: timeout ao ler resposta do ContainmentGate após ${resolvedTimeoutMs}ms`,
            504,
          );
        }
        parseError = err;
        parsed = null;
      }

      if (!response.ok) {
        const isClientRejection = response.status >= 400 && response.status < 500;
        const status = isClientRejection ? response.status : 503;
        const code =
          response.status === 401 || response.status === 403
            ? "CONTAINMENT_GATE_DENIED"
            : isClientRejection
              ? "CONTAINMENT_GATE_REJECTED"
              : "CONTAINMENT_GATE_UNAVAILABLE";
        const reason =
          (typeof parsed?.error?.message === "string" ? parsed.error.message : null) ??
          (typeof parsed?.error === "string" ? parsed.error : null) ??
          parsed?.message ??
          parsed?.reason ??
          (rawResponseText.trim() || `HTTP ${response.status}`);
        throw new ContainmentMediationError(
          code,
          `FAIL_CLOSED: ContainmentGate rejeitou a chamada (${reason})`,
          status,
        );
      }

      if (parseError) {
        throw new ContainmentMediationError(
          "CONTAINMENT_GATE_UNAVAILABLE",
          `FAIL_CLOSED: resposta JSON inválida (F0.1) do ContainmentGate (${parseError?.message ?? parseError})`,
          503,
        );
      }

      return assertContainmentDecision(parsed);
    },
  };
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        rejectBody(
          new ContainmentMediationError(
            "PAYLOAD_TOO_LARGE",
            "FAIL_CLOSED: payload MCP excede o limite máximo permitido",
            413,
          ),
        );
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        rejectBody(
          new ContainmentMediationError(
            "INVALID_MCP_REQUEST",
            "FAIL_CLOSED: corpo JSON obrigatório em POST /mcp",
            400,
          ),
        );
        return;
      }
      try {
        resolveBody(parseStrictJsonF01(raw, "POST /mcp"));
      } catch (err) {
        if (err instanceof ContainmentMediationError) {
          rejectBody(err);
          return;
        }
        rejectBody(
          new ContainmentMediationError(
            "INVALID_MCP_REQUEST",
            "FAIL_CLOSED: JSON malformado em POST /mcp",
            400,
          ),
        );
      }
    });
    req.on("error", (err) => {
      rejectBody(
        new ContainmentMediationError(
          "INVALID_MCP_REQUEST",
          `FAIL_CLOSED: erro ao ler requisição MCP (${err.message})`,
          400,
        ),
      );
    });
  });
}

function resolveContainmentClient(options = {}) {
  if (options.containmentClient) {
    return options.containmentClient;
  }
  const runtimeUrl = options.runtimeUrl ?? process.env.ARKHE_RUNTIME_URL;
  const delegationKey = options.delegationKey ?? process.env.ARKHE_RUNTIME_DELEGATION_KEY;
  if (runtimeUrl && delegationKey) {
    return createRuntimeContainmentClient({
      runtimeUrl,
      delegationKey,
      issuer: options.issuer ?? process.env.ARKHE_MCP_ISSUER ?? "arkhe-agi-mcp",
      endpoint: options.endpoint ?? DEFAULT_CONTAINMENT_ENDPOINT,
      fetchImpl: options.fetchImpl ?? globalThis.fetch,
      timeoutMs:
        options.timeoutMs ??
        process.env.ARKHE_CONTAINMENT_TIMEOUT_MS ??
        DEFAULT_CONTAINMENT_TIMEOUT_MS,
    });
  }
  return null;
}

/**
 * Cria o servidor HTTP MCP com mediação obrigatória fail-closed pelo `ContainmentGate`.
 */
export function createMcpServer(options = {}) {
  const containmentClient = resolveContainmentClient(options);
  let requests = 0;
  let containmentAllowed = 0;
  let containmentDenied = 0;

  return http.createServer(async (req, res) => {
    requests++;

    if (req.url === "/health" || req.url === "/readyz") {
      if (req.method !== "GET") {
        res.writeHead(405, { "content-type": "application/json", allow: "GET" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          service: "arkhe-agi-mcp",
          authority: MCP_AUTHORITY_MODE,
          mediation: MCP_MEDIATION_POLICY,
          containment_gate_configured: Boolean(containmentClient),
        }),
      );
      return;
    }

    if (req.url === "/metrics") {
      if (req.method !== "GET") {
        res.writeHead(405, { "content-type": "application/json", allow: "GET" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }
      res.writeHead(200, { "content-type": "text/plain; version=0.0.4" });
      res.end(
        [
          "# HELP arkhe_mcp_http_requests_total Total de requisições HTTP no servidor MCP.",
          "# TYPE arkhe_mcp_http_requests_total counter",
          `arkhe_mcp_http_requests_total ${requests}`,
          "# HELP arkhe_mcp_containment_allowed_total Total de chamadas MCP admitidas pelo ContainmentGate.",
          "# TYPE arkhe_mcp_containment_allowed_total counter",
          `arkhe_mcp_containment_allowed_total ${containmentAllowed}`,
          "# HELP arkhe_mcp_containment_denied_total Total de chamadas MCP rejeitadas em modo fail-closed.",
          "# TYPE arkhe_mcp_containment_denied_total counter",
          `arkhe_mcp_containment_denied_total ${containmentDenied}`,
          "",
        ].join("\n"),
      );
      return;
    }

    if (req.url === "/mcp") {
      if (req.method !== "POST") {
        res.writeHead(405, { "content-type": "application/json", allow: "POST" });
        res.end(JSON.stringify({ error: "method_not_allowed", authority: MCP_AUTHORITY_MODE }));
        return;
      }

      try {
        const payload = await readJsonBody(req);
        if (payload?.method === "tools/list") {
          const unknownTopKeys = Object.keys(payload).filter(
            (key) => !ALLOWED_MCP_TOP_LEVEL_KEYS.includes(key),
          );
          if (unknownTopKeys.length > 0) {
            throw new ContainmentMediationError(
              "INVALID_MCP_REQUEST",
              `FAIL_CLOSED: chaves desconhecidas proibidas em payload: ${unknownTopKeys.join(", ")}`,
              400,
            );
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: payload.id ?? null,
              result: {
                authority: MCP_AUTHORITY_MODE,
                mediation: MCP_MEDIATION_POLICY,
                tools: [
                  {
                    name: "arkhe_submit_work",
                    description:
                      "Submete intenção mutável ao arkhe-runtime obrigatoriamente mediada pelo ContainmentGate.",
                    mediation: MCP_AUTHORITY_MODE,
                  },
                ],
              },
            }),
          );
          return;
        }

        const mediatedRequest = validateMediationRequest(payload, req.headers);
        if (!containmentClient || typeof containmentClient.authorize !== "function") {
          throw new ContainmentMediationError(
            "UNMEDIATED_CALL_REJECTED",
            "FAIL_CLOSED: ContainmentGate não configurado; chamada MCP não mediada rejeitada",
            503,
          );
        }

        const decision = assertContainmentDecision(
          await containmentClient.authorize(mediatedRequest),
        );
        containmentAllowed++;

        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: payload.id ?? null,
            result: {
              ok: true,
              authority: MCP_AUTHORITY_MODE,
              mediated: true,
              decision,
            },
          }),
        );
      } catch (err) {
        containmentDenied++;
        const status = err instanceof ContainmentMediationError ? err.status : 503;
        const code = err instanceof ContainmentMediationError ? err.code : "CONTAINMENT_GATE_ERROR";
        const message =
          err instanceof Error
            ? err.message
            : "FAIL_CLOSED: erro interno na mediação do ContainmentGate";
        res.writeHead(status, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: {
              code,
              message,
              authority: MCP_AUTHORITY_MODE,
            },
          }),
        );
      }
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });
}

// Alias preservado para compatibilidade com importadores existentes (já sem `authority: "none"`).
export function createHealthServer(options = {}) {
  return createMcpServer(options);
}

export async function probeReadyz(port = Number(process.env.MCP_PORT || 8787), options = {}) {
  const host = options.host ?? "127.0.0.1";
  const timeoutMs = options.timeoutMs ?? 2000;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`porta MCP_PORT inválida para --probe-readyz: ${port}`);
  }
  const res = await fetchImpl(`http://${host}:${port}/readyz`, {
    method: "GET",
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status !== 200) {
    throw new Error(`sonda /readyz retornou status inválido: HTTP ${res.status}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.MCP_PORT || 8787);
  if (process.argv.slice(2).includes("--probe-readyz")) {
    probeReadyz(port).then(
      () => process.exit(0),
      (err) => {
        console.error(`arkhe-agi-mcp: erro: ${err?.message ?? err}`);
        process.exit(1);
      },
    );
  } else {
    createMcpServer().listen(port, "0.0.0.0", () =>
      console.log(
        `arkhe-agi-mcp (authority=${MCP_AUTHORITY_MODE}, mediation=${MCP_MEDIATION_POLICY}) listening on ${port}`,
      ),
    );
  }
}

