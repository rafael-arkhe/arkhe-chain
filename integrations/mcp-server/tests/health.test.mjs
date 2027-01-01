import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import {
  createHealthServer,
  createMcpServer,
  createRuntimeContainmentClient,
  probeReadyz,
} from "../src/index.js";
import * as containmentContract from "../src/containment-contract.js";
import {
  ALLOWED_AUTHORITY_MODES,
  ALLOWED_MCP_ARGUMENT_KEYS,
  ALLOWED_MCP_PARAMS_KEYS,
  ALLOWED_MCP_TOP_LEVEL_KEYS,
  ALLOWED_TAU_EPISTEMIC_LABELS,
  CONTAINMENT_GATE_TIMEOUT,
  ContainmentMediationError,
  DEFAULT_CONTAINMENT_TIMEOUT_MS,
  MCP_AUTHORITY_MODE,
  assertContainmentDecision,
  buildProposedWorkPayload,
  parseStrictJsonF01,
} from "../src/containment-contract.js";

const SAMPLE_TELEMETRY = Object.freeze({
  cpu_usage: 41.5,
  network_latency: 12.25,
  active_connections: 7,
  memory_usage: 62.75,
});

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
    assert.equal(req.url, "/v1/work");
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const submitted = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    assert.equal(submitted.intent?.requested_by, "tenant-prod");
    assert.equal(submitted.intent?.intent_type, "Publish");
    assert.equal(submitted.intent?.target?.length, 32);
    assert.equal(submitted.intent?.parameters_digest?.length, 32);
    assert.equal(submitted.intent?.request_identity?.length, 32);
    assert.deepEqual(submitted.intent?.context_refs, []);
    assert.equal(typeof submitted.intent?.claimed_created_at, "number");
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
            telemetry: SAMPLE_TELEMETRY,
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
            telemetry: SAMPLE_TELEMETRY,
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
    telemetry: SAMPLE_TELEMETRY,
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
            telemetry: SAMPLE_TELEMETRY,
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

test("test_mcp_f01_strict_json_closed_schema_and_contradictory_decision", async () => {
  // 1. Contrato fechado: allowlist de authority e conjuntos de chaves fechadas congelados,
  //    sem denylist aberta FORBIDDEN_UNMEDIATED_AUTHORITIES.
  assert.ok(Object.isFrozen(ALLOWED_AUTHORITY_MODES));
  assert.deepEqual(ALLOWED_AUTHORITY_MODES, ["containment_gate"]);
  assert.equal(Object.hasOwn(containmentContract, "FORBIDDEN_UNMEDIATED_AUTHORITIES"), false);

  assert.ok(Object.isFrozen(ALLOWED_MCP_TOP_LEVEL_KEYS));
  assert.ok(Object.isFrozen(ALLOWED_MCP_PARAMS_KEYS));
  assert.ok(Object.isFrozen(ALLOWED_MCP_ARGUMENT_KEYS));
  assert.ok(ALLOWED_MCP_TOP_LEVEL_KEYS.includes("jsonrpc"));
  assert.ok(ALLOWED_MCP_TOP_LEVEL_KEYS.includes("params"));
  assert.ok(ALLOWED_MCP_PARAMS_KEYS.includes("name"));
  assert.ok(ALLOWED_MCP_PARAMS_KEYS.includes("arguments"));
  assert.ok(ALLOWED_MCP_ARGUMENT_KEYS.includes("tenant_id"));
  assert.ok(ALLOWED_MCP_ARGUMENT_KEYS.includes("capability"));
  assert.ok(ALLOWED_MCP_ARGUMENT_KEYS.includes("prompt"));

  // 2. Parser JSON estrito F0.1: rejeita duplicatas literais, colisões Unicode NFC,
  //    constantes não-finitas e surrogates desemparelhados.
  assert.deepEqual(parseStrictJsonF01('{"a": 1, "b": [true, false, null, "ok"]}'), {
    a: 1,
    b: [true, false, null, "ok"],
  });
  for (const badJson of [
    '{"a": 1, "a": 2}',
    '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
    '{"x": NaN}',
    '{"x": Infinity}',
    '{"x": -Infinity}',
    '{"x": "\\uD800"}',
    '{"x": 1e400}',
    '{"a": 1} trailing',
  ]) {
    assert.throws(
      () => parseStrictJsonF01(badJson, "unit"),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "INVALID_MCP_REQUEST" &&
        err.status === 400,
      `esperada rejeição F0.1 para: ${badJson}`,
    );
  }

  // 3. Rejeição de decisões contraditórias em assertContainmentDecision (sem disjunção permissiva).
  for (const contradictory of [
    { admitted: true, decision: "Deny" },
    { admitted: false, decision: "Allow" },
    { admitted: true, allowed: false },
    { allowed: true, decision: "Deny" },
    { decision: "Allow", status: "hold" },
    { admitted: true, status: "denied" },
    { admitted: true, authority: "none" },
    { admitted: true, authority: "admin" },
    { admitted: true, raw: { admitted: false, decision: "Deny" } },
    {},
  ]) {
    assert.throws(
      () => assertContainmentDecision(contradictory),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "CONTAINMENT_GATE_DENIED" &&
        err.status === 403,
      `esperada rejeição de decisão contraditória: ${JSON.stringify(contradictory)}`,
    );
  }

  // Idempotência sem aninhamento decision.raw.raw.
  const firstNormalized = assertContainmentDecision({
    admitted: true,
    decision: "Allow",
    operation_id: "op-idempotent-1",
    receipt_digest: "c".repeat(64),
  });
  assert.equal(firstNormalized.raw.raw, undefined);
  const secondNormalized = assertContainmentDecision(firstNormalized);
  assert.equal(secondNormalized.raw.raw, undefined);
  assert.deepEqual(secondNormalized.raw, firstNormalized.raw);

  // 4. Consumidor HTTP real (POST /mcp -> ContainmentGate mock):
  const delegationKey = "arkhe-test-delegation-secret-key-32b";
  let upstreamCalls = 0;
  let upstreamMode = "valid";

  const runtimeMock = http.createServer((req, res) => {
    upstreamCalls++;
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/v1/work");

    if (upstreamMode === "contradictory") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ admitted: true, decision: "Deny", reason: "conflicting_verdict" }));
      return;
    }
    if (upstreamMode === "duplicate_json") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"admitted": false, "admitted": true, "decision": "Allow"}');
      return;
    }

    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        admitted: true,
        decision: "Allow",
        operation_id: "op-f01-001",
        receipt_digest: "b".repeat(64),
      }),
    );
  });
  const runtimeUrl = await startServer(runtimeMock);
  const mcpServer = createMcpServer({ runtimeUrl, delegationKey });
  const mcpUrl = await startServer(mcpServer);

  try {
    // 4a. JSON com chave duplicada literal em POST /mcp -> HTTP 400 sem chamar runtime.
    const resDupLiteral = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: '{"jsonrpc":"2.0","id":10,"method":"tools/call","method":"tools/call","params":{"name":"arkhe_submit_work","arguments":{"tenant_id":"tenant-prod","capability":"publish","prompt":"dup"}}}',
    });
    assert.equal(resDupLiteral.status, 400);
    assert.equal((await resDupLiteral.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 4b. JSON com colisão de chave NFC em POST /mcp -> HTTP 400 sem chamar runtime.
    const resDupNfc = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"arkhe_submit_work","arguments":{"tenant_id":"tenant-prod","capability":"publish","prompt":"nfc","caf\\u00e9":1,"cafe\\u0301":2}}}',
    });
    assert.equal(resDupNfc.status, 400);
    assert.equal((await resDupNfc.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 4c. Chave desconhecida em payload (top-level) -> HTTP 400 sem chamar runtime.
    const resUnknownTop = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        unexpected_top_key: true,
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "chave desconhecida top-level",
          },
        },
      }),
    });
    assert.equal(resUnknownTop.status, 400);
    assert.equal((await resUnknownTop.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 4d. Chave desconhecida em params -> HTTP 400 sem chamar runtime.
    const resUnknownParams = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          unexpected_params_key: "x",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "chave desconhecida params",
          },
        },
      }),
    });
    assert.equal(resUnknownParams.status, 400);
    assert.equal((await resUnknownParams.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 4e. Chave desconhecida em params.arguments -> HTTP 400 sem chamar runtime.
    const resUnknownArg = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 14,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "chave desconhecida arguments",
            unexpected_arg_key: 42,
          },
        },
      }),
    });
    assert.equal(resUnknownArg.status, 400);
    assert.equal((await resUnknownArg.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 4f. Allowlist fechada de authority: qualquer valor fora de ["containment_gate"] é rejeitado (403).
    const resUnknownAuthorityPayload = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 15,
        method: "tools/call",
        authority: "admin_override",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "autoridade fora da allowlist",
          },
        },
      }),
    });
    assert.equal(resUnknownAuthorityPayload.status, 403);
    assert.equal((await resUnknownAuthorityPayload.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    const resUnknownAuthorityHeader = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
        "x-arkhe-authority": "custom_mode",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 16,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "cabeçalho authority fora da allowlist",
          },
        },
      }),
    });
    assert.equal(resUnknownAuthorityHeader.status, 403);
    assert.equal((await resUnknownAuthorityHeader.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 4g. Decisão contraditória vinda do ContainmentGate -> HTTP 403 CONTAINMENT_GATE_DENIED.
    upstreamMode = "contradictory";
    const resContradictory = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "2",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 17,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "decisão contraditória do gate",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resContradictory.status, 403);
    assert.equal((await resContradictory.json()).error.code, "CONTAINMENT_GATE_DENIED");
    assert.equal(upstreamCalls, 1);

    // 4h. Resposta do ContainmentGate com chave JSON duplicada -> HTTP 503 CONTAINMENT_GATE_UNAVAILABLE.
    upstreamMode = "duplicate_json";
    const resUpstreamDup = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "3",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 18,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "resposta upstream com chave duplicada",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resUpstreamDup.status, 503);
    assert.equal((await resUpstreamDup.json()).error.code, "CONTAINMENT_GATE_UNAVAILABLE");
    assert.equal(upstreamCalls, 2);

    // 4i. Chamada válida com authority="containment_gate" -> HTTP 200 e sem decision.raw.raw.
    upstreamMode = "valid";
    const resValid = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "4",
        "x-arkhe-authority": "containment_gate",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 19,
        method: "tools/call",
        authority: "containment_gate",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "chamada válida com contrato fechado F0.1",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resValid.status, 200);
    const validBody = await resValid.json();
    assert.equal(validBody.result.ok, true);
    assert.equal(validBody.result.decision.operationId, "op-f01-001");
    assert.equal(validBody.result.decision.raw.operation_id, "op-f01-001");
    assert.equal(validBody.result.decision.raw.raw, undefined);
    assert.equal(upstreamCalls, 3);
  } finally {
    await stopServer(mcpServer);
    await stopServer(runtimeMock);
  }
});

test("test_mcp_f01_strict_json_closed_authority_and_contradictory_decision", async () => {
  assert.deepEqual(ALLOWED_AUTHORITY_MODES, [MCP_AUTHORITY_MODE]);
  assert.equal(typeof parseStrictJsonF01, "function");

  const delegationKey = "arkhe-test-delegation-secret-key-32b";
  let upstreamCalls = 0;
  let nextRuntimeResponse = {
    status: 200,
    rawBody: JSON.stringify({
      admitted: true,
      decision: "Allow",
      operation_id: "op-f01-valid",
      receipt_digest: "b".repeat(64),
    }),
  };

  const runtimeMock = http.createServer(async (req, res) => {
    upstreamCalls++;
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/v1/work");
    verifyDelegatedHmacToken(req.headers.authorization, delegationKey);
    res.writeHead(nextRuntimeResponse.status, { "content-type": "application/json" });
    res.end(nextRuntimeResponse.rawBody);
  });
  const runtimeUrl = await startServer(runtimeMock);

  const mediatedServer = createMcpServer({ runtimeUrl, delegationKey });
  const mcpUrl = await startServer(mediatedServer);

  try {
    // 1a. POST /mcp com chave duplicada em `authority` ("none" seguido de "containment_gate") -> HTTP 400.
    const dupAuthorityBody =
      '{"jsonrpc":"2.0","id":10,"method":"tools/call","authority":"none","authority":"containment_gate","params":{"name":"arkhe_submit_work","arguments":{"tenant_id":"tenant-prod","capability":"publish","prompt":"dup authority"}}}';
    const resDupAuthority = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: dupAuthorityBody,
    });
    assert.equal(resDupAuthority.status, 400);
    assert.equal((await resDupAuthority.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 1b. POST /mcp com chave duplicada em `tenant_id` ("victim" seguido de "attacker") -> HTTP 400.
    const dupTenantBody =
      '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"arkhe_submit_work","arguments":{"tenant_id":"victim","tenant_id":"attacker","capability":"publish","prompt":"dup tenant"}}}';
    const resDupTenant = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: dupTenantBody,
    });
    assert.equal(resDupTenant.status, 400);
    assert.equal((await resDupTenant.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 1c. POST /mcp com colisão Unicode NFC ("e\u0301" vs "\u00e9") -> HTTP 400.
    const nfcCollisionBody =
      '{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"arkhe_submit_work","arguments":{"tenant_id":"tenant-prod","capability":"publish","prompt":"nfc collision","e\\u0301":"a","\\u00e9":"b"}}}';
    const resNfcCollision = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: nfcCollisionBody,
    });
    assert.equal(resNfcCollision.status, 400);
    assert.equal((await resNfcCollision.json()).error.code, "INVALID_MCP_REQUEST");
    assert.equal(upstreamCalls, 0);

    // 2a. POST /mcp com "authority": "admin_override" no payload -> HTTP 403 (allowlist fechada).
    const resAdminPayload = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        authority: "admin_override",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "tentativa de admin_override no payload",
          },
        },
      }),
    });
    assert.equal(resAdminPayload.status, 403);
    assert.equal((await resAdminPayload.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 2b. POST /mcp com cabeçalho x-arkhe-authority: admin_override -> HTTP 403 (allowlist fechada).
    const resAdminHeader = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "1",
        "x-arkhe-authority": "admin_override",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 14,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "tentativa de admin_override no cabeçalho",
          },
        },
      }),
    });
    assert.equal(resAdminHeader.status, 403);
    assert.equal((await resAdminHeader.json()).error.code, "UNMEDIATED_CALL_REJECTED");
    assert.equal(upstreamCalls, 0);

    // 3a. Resposta contraditória do ContainmentGate ({ admitted: true, decision: "Deny" }) -> HTTP 403.
    nextRuntimeResponse = {
      status: 200,
      rawBody: JSON.stringify({ admitted: true, decision: "Deny", reason: "contradictory_deny" }),
    };
    const resContradictory1 = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "2",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 15,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "decisão contraditória admitted+Deny",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resContradictory1.status, 403);
    assert.equal((await resContradictory1.json()).error.code, "CONTAINMENT_GATE_DENIED");
    assert.equal(upstreamCalls, 1);

    // 3b. Resposta contraditória do ContainmentGate ({ allowed: false, decision: "Allow" }) -> HTTP 403.
    nextRuntimeResponse = {
      status: 200,
      rawBody: JSON.stringify({ allowed: false, decision: "Allow", reason: "contradictory_allowed_false" }),
    };
    const resContradictory2 = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "3",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 16,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "decisão contraditória allowed_false+Allow",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resContradictory2.status, 403);
    assert.equal((await resContradictory2.json()).error.code, "CONTAINMENT_GATE_DENIED");
    assert.equal(upstreamCalls, 2);

    // 3c. Resposta do ContainmentGate com chave duplicada -> rejeição fail-closed (HTTP 503).
    nextRuntimeResponse = {
      status: 200,
      rawBody: '{"admitted":false,"admitted":true,"decision":"Allow"}',
    };
    const resUpstreamDupKey = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "4",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 17,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "resposta upstream com chave duplicada",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resUpstreamDupKey.status, 503);
    assert.equal((await resUpstreamDupKey.json()).error.code, "CONTAINMENT_GATE_UNAVAILABLE");
    assert.equal(upstreamCalls, 3);

    // 4. Resposta válida não duplica `decision.raw.raw` e aceita authority explícita na allowlist.
    nextRuntimeResponse = {
      status: 200,
      rawBody: JSON.stringify({
        admitted: true,
        decision: "Allow",
        operation_id: "op-f01-valid",
        receipt_digest: "b".repeat(64),
      }),
    };
    const resValid = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "5",
        "x-arkhe-authority": "containment_gate",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 18,
        method: "tools/call",
        authority: "containment_gate",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-prod",
            capability: "publish",
            prompt: "chamada válida F0.1",
            telemetry: SAMPLE_TELEMETRY,
          },
        },
      }),
    });
    assert.equal(resValid.status, 200);
    const validBody = await resValid.json();
    assert.equal(validBody.result.ok, true);
    assert.equal(validBody.result.decision.operationId, "op-f01-valid");
    assert.equal(validBody.result.decision.raw.raw, undefined);
    assert.equal(validBody.result.decision.raw.operation_id, "op-f01-valid");
    assert.equal(upstreamCalls, 4);
  } finally {
    await stopServer(mediatedServer);
    await stopServer(runtimeMock);
  }
});

test("GET /readyz e CLI --probe-readyz validam prontidão fail-closed", async () => {
  const server = createMcpServer();
  const url = await startServer(server);
  const port = server.address().port;
  const entryPath = fileURLToPath(new URL("../src/index.js", import.meta.url));
  try {
    const res = await fetch(`${url}/readyz`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.service, "arkhe-agi-mcp");
    assert.equal((await fetch(`${url}/readyz`, { method: "POST" })).status, 405);

    await probeReadyz(port);

    // Invocação real do CLI `node src/index.js --probe-readyz` contra instância saudável.
    await execFileAsync(process.execPath, [entryPath, "--probe-readyz"], {
      env: { ...process.env, MCP_PORT: String(port) },
    });
  } finally {
    await stopServer(server);
  }

  // Após encerrar o servidor, `--probe-readyz` deve falhar fechado (exit code != 0).
  await assert.rejects(() => probeReadyz(port));
  await assert.rejects(
    () =>
      execFileAsync(process.execPath, [entryPath, "--probe-readyz"], {
        env: { ...process.env, MCP_PORT: String(port) },
      }),
    (err) => typeof err?.code === "number" && err.code !== 0,
  );
});

test("test_mcp_server_artifacts_synced_with_release_manifest", () => {
  const repoRootUrl = new URL("../../../", import.meta.url);
  const manifestRelPath = "config/release-manifest.json";
  const manifestPath = fileURLToPath(new URL(manifestRelPath, repoRootUrl));
  const remediationHint =
    "python3 scripts/unified_release_packaging.py --generate --check";

  if (!fs.existsSync(manifestPath)) {
    assert.fail(
      `Manifesto de release ausente: ${manifestPath}. Execute \`${remediationHint}\`.`,
    );
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const interfaces = Array.isArray(manifest?.interfaces) ? manifest.interfaces : [];
  const mcpFamily = interfaces.find(
    (iface) => iface && typeof iface === "object" && iface.family === "mcp_server",
  );
  if (!mcpFamily || !Array.isArray(mcpFamily.artifacts)) {
    assert.fail(
      `Família \`mcp_server\` ausente ou inválida em \`${manifestRelPath}\`. Execute \`${remediationHint}\`.`,
    );
  }

  const trackedArtifacts = [
    {
      id: "mcp-server-entrypoint",
      relPath: "integrations/mcp-server/src/index.js",
    },
    {
      id: "mcp-server-package",
      relPath: "integrations/mcp-server/package.json",
    },
  ];

  for (const { id, relPath } of trackedArtifacts) {
    const artifactPath = fileURLToPath(new URL(relPath, repoRootUrl));
    if (!fs.existsSync(artifactPath)) {
      assert.fail(`Artefato MCP ausente no disco: ${relPath}`);
    }

    const rawBytes = fs.readFileSync(artifactPath);
    const actualSha256 = crypto.createHash("sha256").update(rawBytes).digest("hex");
    const actualSizeBytes = rawBytes.byteLength;

    const matchingArtifacts = mcpFamily.artifacts.filter(
      (artifact) =>
        artifact &&
        typeof artifact === "object" &&
        artifact.id === id &&
        artifact.path === relPath,
    );
    if (matchingArtifacts.length !== 1) {
      assert.fail(
        `Artefato \`${relPath}\` (id=${JSON.stringify(id)}) ausente ou duplicado na família \`mcp_server\` de \`${manifestRelPath}\` (encontrados=${matchingArtifacts.length}). Execute \`${remediationHint}\`.`,
      );
    }

    const artifact = matchingArtifacts[0];
    const expectedSha256 = artifact.sha256;
    const expectedSizeBytes = artifact.size_bytes;
    if (expectedSha256 !== actualSha256 || expectedSizeBytes !== actualSizeBytes) {
      assert.fail(
        `Drift detectado entre \`${relPath}\` e \`${manifestRelPath}\` (família=mcp_server, id=${JSON.stringify(id)}): esperado sha256=${expectedSha256} (${expectedSizeBytes} B), obtido sha256=${actualSha256} (${actualSizeBytes} B). Execute \`${remediationHint}\` para ressincronizar \`${manifestRelPath}\`.`,
      );
    }
  }
});

test("buildProposedWorkPayload rejects missing telemetry, forbids synthetic defaults, rejects self-asserted CONFIRMADO tau label, and propagates adapter_manifest_id and agi_protocol_envelope", async () => {
  const baseRequest = {
    tenantId: "tenant-elo1",
    fencingEpoch: 4,
    capability: "publish",
    prompt: "executar publicação auditada com telemetria real",
  };

  // 1. Telemetria ausente ou incompleta DEVE falhar fechado (sem defaults sintéticos 25/15/10/30).
  for (const badTelemetry of [
    undefined,
    null,
    {},
    { cpu_usage: 41.5, network_latency: 12.25, active_connections: 7 },
    { cpu_usage: 41.5, network_latency: 12.25, memory_usage: 62.75 },
  ]) {
    assert.throws(
      () => buildProposedWorkPayload({ ...baseRequest, telemetry: badTelemetry }, 1700000000),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "MISSING_TELEMETRY" &&
        err.status === 400,
      `esperada rejeição fail-closed MISSING_TELEMETRY para: ${JSON.stringify(badTelemetry)}`,
    );
  }

  for (const invalidTelemetry of [
    { cpu_usage: -1, network_latency: 10, active_connections: 1, memory_usage: 20 },
    { cpu_usage: Number.NaN, network_latency: 10, active_connections: 1, memory_usage: 20 },
    { cpu_usage: 10, network_latency: Number.POSITIVE_INFINITY, active_connections: 1, memory_usage: 20 },
    { cpu_usage: "10", network_latency: 10, active_connections: 1, memory_usage: 20 },
  ]) {
    assert.throws(
      () => buildProposedWorkPayload({ ...baseRequest, telemetry: invalidTelemetry }, 1700000000),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "INVALID_TELEMETRY" &&
        err.status === 400,
      `esperada rejeição fail-closed INVALID_TELEMETRY para: ${JSON.stringify(invalidTelemetry)}`,
    );
  }

  // 2. Auto-afirmação `CONFIRMADO` (e equivalentes auto-autorizantes) DEVE falhar fechado.
  assert.equal(ALLOWED_TAU_EPISTEMIC_LABELS.includes("CONFIRMADO"), false);
  for (const forbiddenTau of ["CONFIRMADO", "confirmado", "VERIFIED", "COMPLETED", "AUTORIZADO", "APROVADO", ""]) {
    assert.throws(
      () =>
        buildProposedWorkPayload(
          {
            ...baseRequest,
            telemetry: SAMPLE_TELEMETRY,
            tauEpistemicLabel: forbiddenTau,
          },
          1700000000,
        ),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "INVALID_TAU_EPISTEMIC_LABEL" &&
        err.status === 400,
      `esperada rejeição fail-closed para tau_epistemic_label=${JSON.stringify(forbiddenTau)}`,
    );
  }

  // 3. `adapter_manifest_id`, `context_refs` e `agi_protocol_envelope` inválidos DEVEM falhar fechado.
  for (const badManifestId of ["", "../escape", "bad id", "a".repeat(129)]) {
    assert.throws(
      () =>
        buildProposedWorkPayload(
          {
            ...baseRequest,
            telemetry: SAMPLE_TELEMETRY,
            adapterManifestId: badManifestId,
          },
          1700000000,
        ),
      (err) =>
        err instanceof ContainmentMediationError &&
        err.code === "INVALID_ADAPTER_MANIFEST_ID" &&
        err.status === 400,
    );
  }

  assert.throws(
    () =>
      buildProposedWorkPayload(
        {
          ...baseRequest,
          telemetry: SAMPLE_TELEMETRY,
          contextRefs: ["not-a-digest32"],
        },
        1700000000,
      ),
    (err) =>
      err instanceof ContainmentMediationError &&
      err.code === "INVALID_CONTEXT_REFS" &&
      err.status === 400,
  );

  assert.throws(
    () =>
      buildProposedWorkPayload(
        {
          ...baseRequest,
          telemetry: SAMPLE_TELEMETRY,
          agiProtocolEnvelope: { freeze_gate: "NOT_AUTHORIZED" },
        },
        1700000000,
      ),
    (err) =>
      err instanceof ContainmentMediationError &&
      err.code === "INVALID_AGI_PROTOCOL_ENVELOPE" &&
      err.status === 400,
  );

  // 4. Payload válido propaga integralmente telemetry real (sem defaults sintéticos),
  //    context_refs, tau_epistemic_label, adapter_manifest_id e agi_protocol_envelope.
  const digestRefBytes = Array.from({ length: 32 }, (_, i) => i + 1);
  const digestRefHex = "ab".repeat(32);
  const expectedHexAsBytes = Array.from(Buffer.from(digestRefHex, "hex"));
  const validEnvelope = {
    freeze_gate: "NOT_AUTHORIZED",
    require_human_boundary: true,
    observed_physical_ms: 1700000000000,
    identity_binding: { binding_id: "bind-01", canonical_agent_id: "agent-01" },
    causality: { causality_record_id: "caus-01", hlc_physical_ms: 1700000000000 },
    intent: { intent_id: "intent-01", generation_epoch: 4 },
  };
  const realTelemetry = {
    cpu_usage: 73.2,
    network_latency: 4.8,
    active_connections: 19,
    memory_usage: 58.4,
    external_goal: "publish_verified_artifact",
  };

  const built = buildProposedWorkPayload(
    {
      ...baseRequest,
      telemetry: realTelemetry,
      contextRefs: [digestRefBytes, digestRefHex],
      tauEpistemicLabel: "HIPÓTESE",
      adapterManifestId: "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01",
      agiProtocolEnvelope: validEnvelope,
    },
    1700000000,
  );

  assert.deepEqual(built.telemetry, realTelemetry);
  assert.notEqual(built.telemetry.cpu_usage, 25.0);
  assert.notEqual(built.telemetry.network_latency, 15.0);
  assert.notEqual(built.telemetry.active_connections, 10.0);
  assert.notEqual(built.telemetry.memory_usage, 30.0);
  assert.deepEqual(built.intent.context_refs, [digestRefBytes, expectedHexAsBytes]);
  assert.equal(built.tau_epistemic_label, "HIPÓTESE");
  assert.equal(built.adapter_manifest_id, "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01");
  assert.deepEqual(built.agi_protocol_envelope, validEnvelope);

  // 5. Consumidor HTTP real (POST /mcp -> POST /v1/work): rejeita ANTES do fetch
  //    quando telemetry está ausente ou tau_epistemic_label === "CONFIRMADO",
  //    e propaga todos os campos em chamada válida.
  const delegationKey = "arkhe-test-delegation-secret-key-32b";
  let upstreamCalls = 0;
  let lastUpstreamBody = null;

  const runtimeMock = http.createServer(async (req, res) => {
    upstreamCalls++;
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    lastUpstreamBody = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        admitted: true,
        decision: "Allow",
        operation_id: "op-elo1-001",
        receipt_digest: "d".repeat(64),
      }),
    );
  });
  const runtimeUrl = await startServer(runtimeMock);
  const mcpServer = createMcpServer({ runtimeUrl, delegationKey });
  const mcpUrl = await startServer(mcpServer);

  try {
    // 5a. tools/list expõe inputSchema exigindo telemetry e excluindo CONFIRMADO.
    const toolsRes = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 100, method: "tools/list" }),
    });
    assert.equal(toolsRes.status, 200);
    const toolsBody = await toolsRes.json();
    const submitTool = toolsBody.result.tools.find((t) => t.name === "arkhe_submit_work");
    assert.ok(submitTool?.inputSchema);
    assert.equal(submitTool.inputSchema.additionalProperties, false);
    assert.ok(submitTool.inputSchema.required.includes("telemetry"));
    assert.equal(
      submitTool.inputSchema.properties.tau_epistemic_label.enum.includes("CONFIRMADO"),
      false,
    );

    // 5b. POST /mcp sem telemetry -> HTTP 400 MISSING_TELEMETRY sem chamar /v1/work.
    const resNoTelemetry = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "4",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 101,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-elo1",
            capability: "publish",
            prompt: "chamada sem telemetria deve ser rejeitada antes do fetch",
          },
        },
      }),
    });
    assert.equal(resNoTelemetry.status, 400);
    assert.equal((await resNoTelemetry.json()).error.code, "MISSING_TELEMETRY");
    assert.equal(upstreamCalls, 0);

    // 5c. POST /mcp com tau_epistemic_label="CONFIRMADO" -> HTTP 400 sem chamar /v1/work.
    const resConfirmado = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "4",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 102,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-elo1",
            capability: "publish",
            prompt: "auto-afirmação CONFIRMADO proibida",
            telemetry: realTelemetry,
            tau_epistemic_label: "CONFIRMADO",
          },
        },
      }),
    });
    assert.equal(resConfirmado.status, 400);
    assert.equal((await resConfirmado.json()).error.code, "INVALID_TAU_EPISTEMIC_LABEL");
    assert.equal(upstreamCalls, 0);

    // 5d. POST /mcp completo propaga telemetry real, context_refs, tau_epistemic_label,
    //     adapter_manifest_id e agi_protocol_envelope para POST /v1/work.
    const resValid = await fetch(`${mcpUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-arkhe-fencing-epoch": "4",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 103,
        method: "tools/call",
        params: {
          name: "arkhe_submit_work",
          arguments: {
            tenant_id: "tenant-elo1",
            capability: "publish",
            prompt: "chamada válida Elo 1 completa",
            telemetry: realTelemetry,
            context_refs: [digestRefBytes, digestRefHex],
            tau_epistemic_label: "REPORTADO",
            adapter_manifest_id: "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01",
            agi_protocol_envelope: validEnvelope,
          },
        },
      }),
    });
    assert.equal(resValid.status, 200);
    assert.equal(upstreamCalls, 1);
    assert.deepEqual(lastUpstreamBody.telemetry, realTelemetry);
    assert.deepEqual(lastUpstreamBody.intent.context_refs, [digestRefBytes, expectedHexAsBytes]);
    assert.equal(lastUpstreamBody.tau_epistemic_label, "REPORTADO");
    assert.equal(lastUpstreamBody.adapter_manifest_id, "AOS.UCF.ADAPTER:ARKHE-AI-MCP-01");
    assert.deepEqual(lastUpstreamBody.agi_protocol_envelope, validEnvelope);
  } finally {
    await stopServer(mcpServer);
    await stopServer(runtimeMock);
  }
});

