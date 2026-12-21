import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { once } from "node:events";
import {
  createHealthServer,
  createMcpServer,
  createRuntimeContainmentClient,
} from "../src/index.js";
import {
  CONTAINMENT_GATE_TIMEOUT,
  ContainmentMediationError,
  DEFAULT_CONTAINMENT_TIMEOUT_MS,
} from "../src/containment-contract.js";

async function startServer(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

async function stopServer(server) {
  server.closeAllConnections();
  await new Promise((resolve, reject) => server.close((e) => (e ? reject(e) : resolve())));
}

function verifyDelegatedHmacToken(authHeader, delegationKey) {
  assert.ok(typeof authHeader === "string" && authHeader.startsWith("Bearer v1."));
  const token = authHeader.slice("Bearer ".length);
  const parts = token.split(".");
  assert.equal(parts.length, 3);
  const [version, encodedPayload, encodedSig] = parts;
  assert.equal(version, "v1");
  const expectedSig = crypto
    .createHmac("sha256", Buffer.from(delegationKey, "utf8"))
    .update(`v1.${encodedPayload}`, "utf8")
    .digest("base64url");
  assert.equal(encodedSig, expectedSig);
  return JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
}

test("HTTP health declara mediação via ContainmentGate (sem authority none) e expõe métricas Prometheus", async () => {
  const server = createHealthServer();
  const url = await startServer(server);
  try {
    const health = await (await fetch(`${url}/health`)).json();
    assert.deepEqual(health, {
      ok: true,
      service: "arkhe-agi-mcp",
      authority: "containment_gate",
      mediation: "fail_closed",
      containment_gate_configured: false,
    });
    assert.notEqual(health.authority, "none");

    const metrics = await fetch(`${url}/metrics`);
    assert.equal(metrics.status, 200);
    const metricsText = await metrics.text();
    assert.match(metricsText, /^arkhe_mcp_http_requests_total 2$/m);
    assert.match(metricsText, /^arkhe_mcp_containment_denied_total 0$/m);

    assert.equal((await fetch(`${url}/mcp`)).status, 405);
    assert.equal((await fetch(`${url}/health`, { method: "POST" })).status, 405);
    assert.equal((await fetch(`${url}/desconhecido`)).status, 404);
  } finally {
    await stopServer(server);
  }
});

test("test_mcp_rejects_unmediated_call", async () => {
  // 1. Sem ContainmentGate configurado, qualquer chamada mutável em POST /mcp DEVE falhar fechado (503).
  const unconfiguredServer = createMcpServer();
  const unconfiguredUrl = await startServer(unconfiguredServer);
  try {
    const res = await fetch(`${unconfiguredUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "executar ação sem gate",
          },
        },
      }),
    });
    assert.equal(res.status, 503);
    const body = await res.json();
    assert.equal(body.error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(body.error.authority, "containment_gate");
  } finally {
    await stopServer(unconfiguredServer);
  }

  // 2. Com ContainmentGate configurado (mock HTTP real de arkhe-runtime), tentativas de bypass/unmediated
  //    ou negações do gate DEVEM ser rejeitadas fail-closed, e chamadas válidas DEVEM passar pelo gate com HMAC v1.
  const delegationKey = "arkhe-test-delegation-secret-key-32b";
  let upstreamCalls = 0;
  let forceDeny = false;

  const runtimeMock = http.createServer(async (req, res) => {
    upstreamCalls++;
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/v1/work/simple");
    const claims = verifyDelegatedHmacToken(req.headers.authorization, delegationKey);
    assert.equal(claims.aud, "arkhe-runtime");
    assert.equal(claims.scope, "work:submit");
    assert.equal(claims.tenant_id, "tenant-prod");
    assert.ok(Number(req.headers["x-arkhe-fencing-epoch"]) >= 1);

    if (forceDeny) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ decision: "Deny", reason: "policy_denied_by_containment_gate" }));
      return;
    }

    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        admitted: true,
        decision: "Allow",
        operation_id: "op-containment-001",
        receipt_digest: "a".repeat(64),
      }),
    );
  });
  const runtimeUrl = await startServer(runtimeMock);

  const mediatedServer = createMcpServer({ runtimeUrl, delegationKey });
  const mcpUrl = await startServer(mediatedServer);
  try {
    // 2a. Tentativa com `authority: "none"` no payload deve ser bloqueada sem chamar o runtime.
    const resAuthorityNone = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        authority: "none",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "tentativa de authority none",
          },
        },
      }),
    });
    assert.equal(resAuthorityNone.status, 403);
    assert.equal((await resAuthorityNone.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 2b. Tentativa com `bypassContainment: true` ou cabeçalho de bypass deve ser bloqueada.
    const resBypass = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
        "x-arkhe-bypass-containment": "true",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "tentativa de bypass",
            bypassContainment: true,
          },
        },
      }),
    });
    assert.equal(resBypass.status, 403);
    assert.equal((await resBypass.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 2c. Sem `tenant_id` deve falhar fechado.
    const resNoTenant = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: { capability: "publish", prompt: "sem tenant" },
        },
      }),
    });
    assert.equal(resNoTenant.status, 403);
    assert.equal((await resNoTenant.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 2d. Quando o ContainmentGate nega, o servidor MCP retorna 403 fail-closed.
    forceDeny = true;
    const resDeniedByGate = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "2",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "ação negada pelo gate",
          },
        },
      }),
    });
    assert.equal(resDeniedByGate.status, 403);
    assert.equal((await resDeniedByGate.json()).error.code, "CONTAINMENT_GATE_DENIED");
    assert.equal(upstreamCalls, 1);

    // 2e. Chamada válida mediada e admitida pelo ContainmentGate retorna 200 com recibo.
    forceDeny = false;
    const resAllowed = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "3",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "ação autorizada via ContainmentGate",
          },
        },
      }),
    });
    assert.equal(resAllowed.status, 200);
    const allowedBody = await resAllowed.json();
    assert.equal(allowedBody.result.ok, true);
    assert.equal(allowedBody.result.authority, "containment_gate");
    assert.equal(allowedBody.result.mediated, true);
    assert.equal(allowedBody.result.decision.operationId, "op-containment-001");
    assert.equal(upstreamCalls, 2);
  } finally {
    await stopServer(mediatedServer);
    await stopServer(runtimeMock);
  }
});

test("test_authorize_aborts_fail_closed_on_containment_gate_timeout", async () => {
  assert.equal(DEFAULT_CONTAINMENT_TIMEOUT_MS, 5000);
  assert.equal(CONTAINMENT_GATE_TIMEOUT, "CONTAINMENT_GATE_TIMEOUT");

  const delegationKey = "arkhe-test-delegation-secret-key-32b";

  // 1. Valores inválidos de timeoutMs DEVEM falhar fechado na construção do cliente.
  for (const invalidTimeout of [0, -100, Number.NaN, Number.POSITIVE_INFINITY, 1.5, "abc"]) {
    assert.throws(
      () =>
        createRuntimeContainmentClient({
          runtimeUrl: "http://127.0.0.1:1",
          delegationKey,
          timeoutMs: invalidTimeout,
        }),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "CONTAINMENT_GATE_UNCONFIGURED" &&
        err.status === 503,
    );
  }

  // 2. Toda chamada fetchImpl em authorize() DEVE receber AbortSignal.
  let observedSignal = null;
  const signalClient = createRuntimeContainmentClient({
    runtimeUrl: "http://127.0.0.1:1",
    delegationKey,
    timeoutMs: 250,
    fetchImpl: async (_url, init) => {
      observedSignal = init?.signal ?? null;
      return {
        ok: true,
        status: 200,
        async json() {
          return { admitted: true, decision: "Allow", operation_id: "op-signal-check" };
        },
      };
    },
  });
  assert.equal(signalClient.timeoutMs, 250);
  const signalDecision = await signalClient.authorize({
    tenantId: "tenant-prod",
    fencingEpoch: 1,
    capability: "publish",
    prompt: "validar sinal de abort",
  });
  assert.equal(signalDecision.admitted, true);
  assert.ok(observedSignal instanceof AbortSignal);

  // 3. Consumidor HTTP MCP contra ContainmentGate travado DEVE abortar fail-closed
  //    com HTTP 504 / CONTAINMENT_GATE_TIMEOUT dentro do orçamento configurado.
  let hungRequests = 0;
  const hungRuntime = http.createServer((_req, _res) => {
    hungRequests++;
    // Simula ContainmentGate travado: intencionalmente não responde.
  });
  const hungRuntimeUrl = await startServer(hungRuntime);

  const timeoutBudgetMs = 80;
  const mcpServer = createMcpServer({
    runtimeUrl: hungRuntimeUrl,
    delegationKey,
    timeoutMs: timeoutBudgetMs,
  });
  const mcpUrl = await startServer(mcpServer);

  try {
    const startedAt = Date.now();
    const res = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "ação contra ContainmentGate travado",
          },
        },
      }),
    });
    const elapsedMs = Date.now() - startedAt;

    assert.equal(res.status, 504);
    const body = await res.json();
    assert.equal(body.error.code, "CONTAINMENT_GATE_TIMEOUT");
    assert.equal(body.error.authority, "containment_gate");
    assert.match(body.error.message, /^FAIL_CLOSED:/);
    assert.equal(hungRequests, 1);
    assert.ok(
      elapsedMs >= timeoutBudgetMs - 15 && elapsedMs < 2000,
      `esperado abort próximo a ${timeoutBudgetMs}ms, observado ${elapsedMs}ms`,
    );

    const metricsText = await (await fetch(`${mcpUrl}/metrics`)).text();
    assert.match(metricsText, /^arkhe_mcp_containment_allowed_total 0$/m);
    assert.match(metricsText, /^arkhe_mcp_containment_denied_total 1$/m);
  } finally {
    await stopServer(mcpServer);
    await stopServer(hungRuntime);
  }
});

