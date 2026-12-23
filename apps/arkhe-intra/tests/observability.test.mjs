import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { operationRoute,observeRequest,prometheusMetrics,metricsAuthorized } from '../lib/observability.mjs';
test('observability uses bounded routes, histogram buckets and JSON without identifiers or secrets',()=>{
  const route=operationRoute(['documents','private-cnpj-token','export']);assert.equal(route,'documents');assert.equal(operationRoute(['audit','export']),'audit/export');assert.equal(operationRoute(['arbitrary-secret']),'other');
  const logs=[];observeRequest({route,method:'GET',status:503,duration:.08},line=>logs.push(JSON.parse(line)));
  assert.equal(logs[0].level,'error');assert.match(logs[0].operation_id,/^[a-f0-9-]{36}$/);assert.equal(logs[0].installation_scope,'single-org');
  assert.doesNotMatch(JSON.stringify(logs),/private-cnpj-token|authorization|tenant_id/);
  const metrics=prometheusMetrics();assert.match(metrics,/arkhe_http_duration_seconds_bucket\{route="documents",method="GET",status_class="5xx",le="0.1"\} 1/);assert.doesNotMatch(metrics,/private-cnpj-token/);
  delete process.env.ARKHE_METRICS_TOKEN;assert.equal(metricsAuthorized(new Request('http://local')),false);
  process.env.ARKHE_METRICS_TOKEN='x'.repeat(40);
  assert.equal(metricsAuthorized(new Request('http://local',{headers:{Authorization:'Bearer '+'x'.repeat(40)}})),true);
  assert.equal(metricsAuthorized(new Request('http://local',{headers:{Authorization:'Bearer wrong'}})),false);delete process.env.ARKHE_METRICS_TOKEN;
});

function isHealthProbeRoute(route) {
  const name = String(route?.name ?? '').trim().toLowerCase();
  const path = String(route?.path ?? '').trim().toLowerCase();
  const healthPattern = /(^|[/_-])(healthz?|readyz?)([/_-]|$)/i;
  return healthPattern.test(name) || healthPattern.test(path);
}

function validateSloBudgetsParity(budgets, blueprints) {
  const errors = [];
  if (!budgets || typeof budgets !== 'object') {
    return ['slo-budgets.json deve ser um objeto JSON'];
  }
  if (budgets.contract !== 'SloBudgetsContractV1') {
    errors.push(`contrato inválido: ${budgets.contract}`);
  }
  if (budgets.schema_version !== 1) {
    errors.push(`schema_version inválido: ${budgets.schema_version}`);
  }
  const bpConnectors = blueprints?.connectors ?? {};
  const sloConnectors = budgets.connectors ?? {};
  for (const [name, bp] of Object.entries(bpConnectors)) {
    const slo = sloConnectors[name];
    if (!slo || typeof slo !== 'object') {
      errors.push(`conector '${name}' ausente em slo-budgets.json`);
      continue;
    }
    for (const metric of ['p95_ms', 'p99_ms', 'timeout_ms']) {
      if (typeof slo[metric] !== 'number' || !Number.isFinite(slo[metric]) || slo[metric] <= 0) {
        errors.push(`connectors.${name}.${metric} deve ser número positivo finito`);
      } else if (slo[metric] > bp.sla[metric]) {
        errors.push(`connectors.${name}.${metric}=${slo[metric]} é mais permissivo que connectors-blueprints.json (${bp.sla[metric]})`);
      }
    }
    if (slo.p95_ms > slo.p99_ms) {
      errors.push(`connectors.${name}.p95_ms (${slo.p95_ms}) > p99_ms (${slo.p99_ms})`);
    }
    if (typeof slo.max_error_rate !== 'number' || slo.max_error_rate <= 0 || slo.max_error_rate > 0.01) {
      errors.push(`connectors.${name}.max_error_rate fora de (0, 0.01]`);
    }
  }
  const requiredServices = [
    'arkhe-ask',
    'arkhe-runtime',
    'solana-swap-gateway',
    'arkhe-intra',
    'arkhe-custody',
    'arkhe_serving_gateway',
  ];
  const services = budgets.services ?? {};
  for (const svcName of requiredServices) {
    const svc = services[svcName];
    if (!svc || typeof svc !== 'object') {
      errors.push(`serviço obrigatório '${svcName}' ausente em slo-budgets.json`);
      continue;
    }
    const ref = bpConnectors[svc.blueprint_ref];
    if (!ref) {
      errors.push(`services.${svcName}.blueprint_ref='${svc.blueprint_ref}' não existe em connectors-blueprints.json`);
      continue;
    }
    for (const metric of ['p95_ms', 'p99_ms', 'timeout_ms']) {
      if (typeof svc[metric] !== 'number' || !Number.isFinite(svc[metric]) || svc[metric] <= 0) {
        errors.push(`services.${svcName}.${metric} deve ser número positivo finito`);
      } else if (svc[metric] > ref.sla[metric]) {
        errors.push(`services.${svcName}.${metric}=${svc[metric]} é mais permissivo que blueprint '${svc.blueprint_ref}' (${ref.sla[metric]})`);
      }
    }
    if (svc.p95_ms > svc.p99_ms) {
      errors.push(`services.${svcName}.p95_ms (${svc.p95_ms}) > p99_ms (${svc.p99_ms})`);
    }
    if (typeof svc.max_error_rate !== 'number' || svc.max_error_rate <= 0 || svc.max_error_rate > 0.01) {
      errors.push(`services.${svcName}.max_error_rate fora de (0, 0.01]`);
    }
    if (!Array.isArray(svc.routes) || svc.routes.length === 0) {
      errors.push(`services.${svcName}.routes deve conter ao menos uma rota`);
    } else if (!svc.routes.some((route) => !isHealthProbeRoute(route))) {
      errors.push(`services.${svcName}.routes deve conter ao menos uma rota funcional não-health`);
    }
  }
  for (const profile of ['smoke', 'load', 'stress']) {
    const profileCfg = budgets.profiles?.[profile];
    if (!profileCfg) {
      errors.push(`perfil obrigatório '${profile}' ausente em slo-budgets.json`);
      continue;
    }
    if (typeof profileCfg.fail_on_missing_auth !== 'boolean') {
      errors.push(`profiles.${profile}.fail_on_missing_auth deve ser booleano`);
    } else if ((profile === 'load' || profile === 'stress') && profileCfg.fail_on_missing_auth !== true) {
      errors.push(`profiles.${profile}.fail_on_missing_auth deve ser true (fail-closed) para impedir filtro silencioso de rotas autenticadas`);
    }
  }
  return errors;
}

test('scripts/load/slo-budgets.json mantém paridade estrita com docs/architecture/connectors-blueprints.json', () => {
  const blueprints = JSON.parse(readFileSync(new URL('../../../docs/architecture/connectors-blueprints.json', import.meta.url), 'utf8'));
  const budgets = JSON.parse(readFileSync(new URL('../../../scripts/load/slo-budgets.json', import.meta.url), 'utf8'));
  const k6Script = readFileSync(new URL('../../../scripts/load/http-slo.k6.js', import.meta.url), 'utf8');
  const makefile = readFileSync(new URL('../../../Makefile', import.meta.url), 'utf8');
  assert.deepEqual(validateSloBudgetsParity(budgets, blueprints), []);

  // Contrato fail-closed no script k6 e acoplamento no Makefile.
  assert.match(k6Script, /REQUIRE_AUTH_ROUTES/, 'http-slo.k6.js deve suportar REQUIRE_AUTH_ROUTES');
  assert.match(k6Script, /fail_on_missing_auth/, 'http-slo.k6.js deve respeitar fail_on_missing_auth');
  assert.match(k6Script, /PROFILE\s*!==?\s*['"]smoke['"]/, 'http-slo.k6.js deve falhar fechado quando PROFILE != smoke sem AUTH_TOKEN');
  const checkContractsBlock = makefile.match(/^check-contracts:[\s\S]*?(?=^\S|\Z)/m)?.[0] ?? '';
  assert.match(checkContractsBlock, /npm run test:load:budgets/, 'Makefile check-contracts deve executar npm run test:load:budgets');

  // Teste negativo: relaxar p95_ms acima do blueprint deve falhar fechado.
  const relaxedConnector = structuredClone(budgets);
  relaxedConnector.connectors.agievm.p95_ms = blueprints.connectors.agievm.sla.p95_ms + 1;
  assert.ok(validateSloBudgetsParity(relaxedConnector, blueprints).some((e) => e.includes('connectors.agievm.p95_ms')));

  const relaxedService = structuredClone(budgets);
  relaxedService.services['arkhe-ask'].p99_ms = blueprints.connectors.mcp.sla.p99_ms + 50;
  assert.ok(validateSloBudgetsParity(relaxedService, blueprints).some((e) => e.includes('services.arkhe-ask.p99_ms')));

  // Teste negativo: remover arkhe-custody ou arkhe_serving_gateway deve falhar fechado.
  for (const criticalService of ['arkhe-custody', 'arkhe_serving_gateway']) {
    const missingSvc = structuredClone(budgets);
    delete missingSvc.services[criticalService];
    assert.ok(
      validateSloBudgetsParity(missingSvc, blueprints).some((e) => e.includes(criticalService)),
      `deveria falhar quando '${criticalService}' for removido`,
    );
  }

  // Teste negativo: serviço apenas com rotas de health deve falhar fechado.
  const healthOnlyRuntime = structuredClone(budgets);
  healthOnlyRuntime.services['arkhe-runtime'].routes = healthOnlyRuntime.services['arkhe-runtime'].routes.filter(isHealthProbeRoute);
  assert.ok(
    validateSloBudgetsParity(healthOnlyRuntime, blueprints).some((e) => e.includes('services.arkhe-runtime.routes') && e.includes('não-health')),
  );

  // Teste negativo: desabilitar ou omitir fail_on_missing_auth em load/stress deve falhar fechado.
  const silentLoad = structuredClone(budgets);
  silentLoad.profiles.load.fail_on_missing_auth = false;
  assert.ok(validateSloBudgetsParity(silentLoad, blueprints).some((e) => e.includes('profiles.load.fail_on_missing_auth')));

  const missingStressFlag = structuredClone(budgets);
  delete missingStressFlag.profiles.stress.fail_on_missing_auth;
  assert.ok(validateSloBudgetsParity(missingStressFlag, blueprints).some((e) => e.includes('profiles.stress.fail_on_missing_auth')));
});

function loadK6SloScript(env, budgetsOverride = null, runtimeOptions = {}) {
  const k6Url = new URL('../../../scripts/load/http-slo.k6.js', import.meta.url);
  const k6Source = readFileSync(k6Url, 'utf8');
  const transformed = `${k6Source
    .replace(/^\s*import\s+[^;]+;\s*$/gm, '')
    .replace(/^\s*export\s+const\s+/gm, 'const ')
    .replace(/^\s*export\s+default\s+function\s+/gm, 'function ')}\n;globalThis.__k6Exports = { options, runSloIteration };`;

  const requests = [];
  const checkResults = [];
  const statusByRoute = runtimeOptions.statusByRoute ?? {};
  const sandbox = {
    __ENV: { ...env },
    __VU: runtimeOptions.vu ?? 1,
    __ITER: runtimeOptions.iterStart ?? 0,
    open: (relPath) => {
      if (budgetsOverride !== null && relPath.endsWith('slo-budgets.json')) {
        return JSON.stringify(budgetsOverride);
      }
      return readFileSync(new URL(relPath, k6Url), 'utf8');
    },
    http: {
      request: (method, url, payload, params) => {
        requests.push({ method, url, payload, params });
        const routeName = params?.tags?.route;
        const status = routeName && statusByRoute[routeName] !== undefined ? statusByRoute[routeName] : 200;
        return { status };
      },
    },
    check: (res, checks) => {
      let allPassed = true;
      for (const [label, fn] of Object.entries(checks || {})) {
        const passed = Boolean(fn(res));
        checkResults.push({ label, passed, status: res?.status });
        if (!passed) {
          allPassed = false;
        }
      }
      return allPassed;
    },
    sleep: () => {},
  };

  vm.runInNewContext(transformed, sandbox, { filename: 'http-slo.k6.js' });
  const runSloIteration = () => {
    const result = sandbox.__k6Exports.runSloIteration();
    sandbox.__ITER += 1;
    return result;
  };
  return { options: sandbox.__k6Exports.options, runSloIteration, requests, checkResults };
}

function resolveOpenApiRef(spec, schema) {
  if (!schema || typeof schema !== 'object' || !schema.$ref) {
    return schema;
  }
  const ref = String(schema.$ref);
  if (!ref.startsWith('#/')) {
    throw new Error(`$ref externo não suportado no validador estático OpenAPI: ${ref}`);
  }
  const parts = ref.slice(2).split('/');
  let current = spec;
  for (const part of parts) {
    current = current?.[part];
  }
  if (!current || typeof current !== 'object') {
    throw new Error(`$ref não resolvido no spec OpenAPI: ${ref}`);
  }
  return current;
}

function matchesOpenApiPrimitiveType(value, expectedType) {
  switch (expectedType) {
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'string':
      return typeof value === 'string';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return value !== null && typeof value === 'object' && !Array.isArray(value);
    default:
      return false;
  }
}

function validateValueAgainstOpenApiSchema(value, rawSchema, spec, pathLabel) {
  const schema = resolveOpenApiRef(spec, rawSchema);
  const errors = [];
  if (!schema || typeof schema !== 'object') {
    return errors;
  }

  if (Array.isArray(schema.anyOf)) {
    const anyMatch = schema.anyOf.some(
      (branch) => validateValueAgainstOpenApiSchema(value, branch, spec, pathLabel).length === 0,
    );
    if (!anyMatch) {
      errors.push(`${pathLabel}: valor não satisfaz nenhum ramo de anyOf`);
    }
    return errors;
  }

  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowedTypes.some((t) => matchesOpenApiPrimitiveType(value, t))) {
      errors.push(`${pathLabel}: tipo inválido (esperado ${allowedTypes.join('|')})`);
      return errors;
    }
  }

  if (value === null) {
    return errors;
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${pathLabel}: valor "${value}" fora do enum permitido [${schema.enum.join(', ')}]`);
  }

  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errors.push(`${pathLabel}: comprimento ${value.length} < minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      errors.push(`${pathLabel}: comprimento ${value.length} > maxLength ${schema.maxLength}`);
    }
  }

  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors.push(`${pathLabel}: valor ${value} < minimum ${schema.minimum}`);
    }
    if (typeof schema.exclusiveMinimum === 'number' && value <= schema.exclusiveMinimum) {
      errors.push(`${pathLabel}: valor ${value} <= exclusiveMinimum ${schema.exclusiveMinimum}`);
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors.push(`${pathLabel}: valor ${value} > maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push(`${pathLabel}: tamanho ${value.length} < minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      errors.push(`${pathLabel}: tamanho ${value.length} > maxItems ${schema.maxItems}`);
    }
    if (schema.items) {
      value.forEach((item, idx) => {
        errors.push(...validateValueAgainstOpenApiSchema(item, schema.items, spec, `${pathLabel}[${idx}]`));
      });
    }
  }

  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const properties = schema.properties ?? {};
    const required = Array.isArray(schema.required) ? schema.required : [];
    for (const reqKey of required) {
      if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
        errors.push(`${pathLabel}: campo obrigatório ausente "${reqKey}"`);
      }
    }
    for (const [key, propVal] of Object.entries(value)) {
      if (Object.prototype.hasOwnProperty.call(properties, key)) {
        errors.push(...validateValueAgainstOpenApiSchema(propVal, properties[key], spec, `${pathLabel}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${pathLabel}: propriedade adicional proibida "${key}" (additionalProperties: false)`);
      }
    }
  }

  return errors;
}

function validateServiceRoutesAgainstOpenApi(serviceName, serviceCfg, spec) {
  const errors = [];
  const routes = Array.isArray(serviceCfg?.routes) ? serviceCfg.routes : [];
  for (const route of routes) {
    const method = String(route.method || 'GET').toLowerCase();
    const pathItem = spec.paths?.[route.path];
    const operation = pathItem?.[method];
    if (!operation) {
      if (!isHealthProbeRoute(route)) {
        errors.push(`${serviceName}.${route.name}: operação ${method.toUpperCase()} ${route.path} ausente no spec OpenAPI`);
      }
      continue;
    }

    const expectedStatus = String(route.expected_status ?? 200);
    if (!operation.responses || !Object.prototype.hasOwnProperty.call(operation.responses, expectedStatus)) {
      const documented = Object.keys(operation.responses || {}).join(', ');
      errors.push(
        `${serviceName}.${route.name}: expected_status=${expectedStatus} não documentado em ${method.toUpperCase()} ${route.path} (respostas: ${documented})`,
      );
    }

    const reqBody = operation.requestBody;
    const jsonSchema = reqBody?.content?.['application/json']?.schema;
    if (reqBody?.required === true && route.body === undefined) {
      errors.push(`${serviceName}.${route.name}: requestBody obrigatório ausente para ${method.toUpperCase()} ${route.path}`);
    } else if (route.body !== undefined && jsonSchema) {
      errors.push(
        ...validateValueAgainstOpenApiSchema(
          route.body,
          jsonSchema,
          spec,
          `${serviceName}.${route.name}.body`,
        ),
      );
    }

    if (route.headers && typeof route.headers === 'object' && Array.isArray(operation.parameters)) {
      for (const [headerName, rawHeaderVal] of Object.entries(route.headers)) {
        const param = operation.parameters.find(
          (p) => p.in === 'header' && String(p.name).toLowerCase() === headerName.toLowerCase(),
        );
        if (param?.schema) {
          const rendered = String(rawHeaderVal).replaceAll('${VU}', '1').replaceAll('${ITER}', '0');
          errors.push(
            ...validateValueAgainstOpenApiSchema(
              rendered,
              param.schema,
              spec,
              `${serviceName}.${route.name}.headers.${headerName}`,
            ),
          );
        }
      }
    }
  }
  return errors;
}

test('scripts/load/slo-budgets.json mantém aderência de requestBody e expected_status contra os specs OpenAPI 3.1', () => {
  const budgets = JSON.parse(readFileSync(new URL('../../../scripts/load/slo-budgets.json', import.meta.url), 'utf8'));
  const specs = {
    'arkhe-ask': JSON.parse(readFileSync(new URL('../../../apps/arkhe-ask/openapi.json', import.meta.url), 'utf8')),
    'arkhe-custody': JSON.parse(readFileSync(new URL('../../../apps/arkhe-custody/openapi.json', import.meta.url), 'utf8')),
    arkhe_serving_gateway: JSON.parse(
      readFileSync(new URL('../../../integrations/arkhe-python-runtime/openapi.json', import.meta.url), 'utf8'),
    ),
  };

  for (const [serviceName, spec] of Object.entries(specs)) {
    assert.equal(spec.openapi, '3.1.0', `${serviceName} deve publicar OpenAPI 3.1.0`);
    assert.deepEqual(
      validateServiceRoutesAgainstOpenApi(serviceName, budgets.services[serviceName], spec),
      [],
      `rotas de ${serviceName} em slo-budgets.json devem aderir estritamente ao spec OpenAPI 3.1`,
    );
  }

  // Validação explícita de status 201 e Idempotency-Key em /v1/custody/commit.
  const custodyCommitRoute = budgets.services['arkhe-custody'].routes.find((r) => r.path === '/v1/custody/commit');
  assert.ok(custodyCommitRoute, 'arkhe-custody deve definir rota /v1/custody/commit');
  assert.equal(custodyCommitRoute.expected_status, 201, '/v1/custody/commit deve esperar status 201');
  assert.match(
    String(custodyCommitRoute.headers?.['Idempotency-Key'] ?? ''),
    /\$\{VU\}.*\$\{ITER\}|\$\{ITER\}.*\$\{VU\}/,
    '/v1/custody/commit deve declarar Idempotency-Key interpolável por ${VU}/${ITER} para evitar 409 Conflict',
  );

  // Validação explícita de auth_mode e origin_header em arkhe-intra POST /api/assistant.
  const intraAssistantRoute = budgets.services['arkhe-intra'].routes.find((r) => r.path === '/api/assistant');
  assert.ok(intraAssistantRoute, 'arkhe-intra deve definir rota /api/assistant');
  assert.equal(intraAssistantRoute.auth_mode, 'session_cookie', 'arkhe-intra /api/assistant deve usar auth_mode session_cookie');
  assert.equal(intraAssistantRoute.origin_header, true, 'arkhe-intra /api/assistant deve exigir origin_header: true');

  // Testes negativos: regredir payload ou status deve falhar fechado na validação OpenAPI.
  const regressedCustody = structuredClone(budgets.services['arkhe-custody']);
  const regressedCommit = regressedCustody.routes.find((r) => r.path === '/v1/custody/commit');
  regressedCommit.expected_status = 200;
  regressedCommit.body = { receipt_id: 'slo-probe-receipt', tenant_id: 'slo-probe' };
  const custodyErrors = validateServiceRoutesAgainstOpenApi('arkhe-custody', regressedCustody, specs['arkhe-custody']);
  assert.ok(custodyErrors.some((e) => e.includes('expected_status=200')));
  assert.ok(custodyErrors.some((e) => e.includes('query_digest_hex')));

  const regressedServing = structuredClone(budgets.services.arkhe_serving_gateway);
  const regressedStream = regressedServing.routes.find((r) => r.path === '/v1/serving/stream');
  regressedStream.body = { query: 'campo-invalido', tenant_id: 'slo-probe', max_tokens: 64 };
  const servingErrors = validateServiceRoutesAgainstOpenApi(
    'arkhe_serving_gateway',
    regressedServing,
    specs.arkhe_serving_gateway,
  );
  assert.ok(servingErrors.some((e) => e.includes('campo obrigatório ausente "model"')));
  assert.ok(servingErrors.some((e) => e.includes('propriedade adicional proibida "query"')));

  // Execução VM de http-slo.k6.js: arkhe-intra deve enviar Origin e Cookie: arkhe_session=... quando auth_mode === "session_cookie".
  assert.throws(
    () => loadK6SloScript({ TARGET_SERVICE: 'arkhe-intra', PROFILE: 'load' }),
    /AUTH_TOKEN|SESSION_COOKIE|fail_on_missing_auth/i,
    'arkhe-intra em load sem SESSION_COOKIE/AUTH_TOKEN deve falhar fechado',
  );

  const intraSessionRun = loadK6SloScript({
    TARGET_SERVICE: 'arkhe-intra',
    PROFILE: 'load',
    SESSION_COOKIE: 'sessao-teste-intra',
    BASE_URL: 'http://127.0.0.1:3003/',
  });
  intraSessionRun.runSloIteration();
  const assistantReq = intraSessionRun.requests.find((r) => r.params.tags.route === 'assistant');
  assert.ok(assistantReq, 'arkhe-intra deve executar rota assistant no perfil load com SESSION_COOKIE');
  assert.equal(assistantReq.params.headers.Cookie, 'arkhe_session=sessao-teste-intra');
  assert.equal(assistantReq.params.headers.Origin, 'http://127.0.0.1:3003');
  assert.equal(assistantReq.params.headers.Authorization, undefined);

  // Fallback de SESSION_COOKIE para AUTH_TOKEN em auth_mode === "session_cookie".
  const intraFallbackRun = loadK6SloScript({
    TARGET_SERVICE: 'arkhe-intra',
    PROFILE: 'load',
    AUTH_TOKEN: 'token-fallback-intra',
  });
  intraFallbackRun.runSloIteration();
  const assistantFallbackReq = intraFallbackRun.requests.find((r) => r.params.tags.route === 'assistant');
  assert.equal(assistantFallbackReq.params.headers.Cookie, 'arkhe_session=token-fallback-intra');
  assert.equal(assistantFallbackReq.params.headers.Origin, 'http://127.0.0.1:3003');
  assert.equal(assistantFallbackReq.params.headers.Authorization, undefined);

  // Execução VM de http-slo.k6.js: arkhe-custody interpola ${VU}/${ITER} em Idempotency-Key e valida status 201.
  const custodyRun = loadK6SloScript(
    {
      TARGET_SERVICE: 'arkhe-custody',
      PROFILE: 'load',
      AUTH_TOKEN: 'token-custody-slo',
    },
    null,
    { vu: 3, iterStart: 0, statusByRoute: { commit: 201 } },
  );
  custodyRun.runSloIteration();
  custodyRun.runSloIteration();
  const commitReqs = custodyRun.requests.filter((r) => r.params.tags.route === 'commit');
  assert.equal(commitReqs.length, 2);
  assert.equal(commitReqs[0].params.headers['Idempotency-Key'], 'slo-custody-3-0');
  assert.equal(commitReqs[1].params.headers['Idempotency-Key'], 'slo-custody-3-1');
  assert.notEqual(
    commitReqs[0].params.headers['Idempotency-Key'],
    commitReqs[1].params.headers['Idempotency-Key'],
    'iterações distintas de arkhe-custody devem gerar Idempotency-Key únicas',
  );
  assert.equal(commitReqs[0].params.headers.Authorization, 'Bearer token-custody-slo');
  assert.ok(
    custodyRun.checkResults.some((c) => c.label === 'arkhe-custody:commit status 201' && c.passed),
    'check de arkhe-custody:commit deve validar status 201',
  );

  // Execução VM de http-slo.k6.js: arkhe_serving_gateway envia ServingStreamRequest válido.
  const servingRun = loadK6SloScript({
    TARGET_SERVICE: 'arkhe_serving_gateway',
    PROFILE: 'load',
    AUTH_TOKEN: 'token-serving-slo',
  });
  servingRun.runSloIteration();
  const servingReq = servingRun.requests.find((r) => r.params.tags.route === 'serving_stream');
  assert.ok(servingReq, 'rota serving_stream deve ser executada com AUTH_TOKEN');
  const parsedServingPayload = JSON.parse(servingReq.payload);
  assert.equal(parsedServingPayload.tenant_id, 'slo-probe');
  assert.equal(parsedServingPayload.model, 'arkhe-serving-slo-probe');
  assert.equal(typeof parsedServingPayload.prompt, 'string');
  assert.equal(parsedServingPayload.query, undefined);
});

test('scripts/load/http-slo.k6.js falha fechado sem AUTH_TOKEN nos perfis load e stress quando há rotas requires_auth', () => {
  const k6Source = readFileSync(new URL('../../../scripts/load/http-slo.k6.js', import.meta.url), 'utf8');
  assert.match(k6Source, /fail_on_missing_auth/, 'http-slo.k6.js deve consumir fail_on_missing_auth do contrato de perfis');

  for (const profile of ['load', 'stress']) {
    assert.throws(
      () => loadK6SloScript({ TARGET_SERVICE: 'arkhe-ask', PROFILE: profile }),
      /AUTH_TOKEN|fail_on_missing_auth/i,
      `perfil '${profile}' deve falhar fechado quando arkhe-ask possui rota requires_auth sem AUTH_TOKEN`,
    );
  }

  // arkhe-runtime também exige AUTH_TOKEN em load por conter rota funcional work_simple (requires_auth: true).
  assert.throws(
    () => loadK6SloScript({ TARGET_SERVICE: 'arkhe-runtime', PROFILE: 'load' }),
    /AUTH_TOKEN|fail_on_missing_auth/i,
    'perfil load deve falhar fechado quando arkhe-runtime possui rota work_simple sem AUTH_TOKEN',
  );

  // REQUIRE_AUTH_ROUTES=1 exige AUTH_TOKEN mesmo no perfil smoke.
  assert.throws(
    () => loadK6SloScript({ TARGET_SERVICE: 'arkhe-ask', PROFILE: 'smoke', REQUIRE_AUTH_ROUTES: '1' }),
    /AUTH_TOKEN|fail_on_missing_auth/i,
    'smoke com REQUIRE_AUTH_ROUTES=1 deve falhar fechado sem AUTH_TOKEN',
  );

  // Perfil smoke continua permitindo pular rotas requires_auth sem AUTH_TOKEN.
  const smokeRun = loadK6SloScript({ TARGET_SERVICE: 'arkhe-ask', PROFILE: 'smoke' });
  smokeRun.runSloIteration();
  assert.deepEqual(
    smokeRun.requests.map((req) => req.params.tags.route),
    ['healthz', 'readyz'],
  );

  // Com AUTH_TOKEN informado, o perfil load executa inclusive a rota autenticada com cabeçalho Bearer.
  const loadAuthRun = loadK6SloScript({
    TARGET_SERVICE: 'arkhe-ask',
    PROFILE: 'load',
    AUTH_TOKEN: 'token-teste-slo',
  });
  loadAuthRun.runSloIteration();
  assert.deepEqual(
    loadAuthRun.requests.map((req) => req.params.tags.route),
    ['healthz', 'readyz', 'ask'],
  );
  assert.equal(loadAuthRun.requests[2].params.headers.Authorization, 'Bearer token-teste-slo');

  // Serviços sem rotas requires_auth continuam operando no perfil load sem AUTH_TOKEN.
  const swapGatewayRun = loadK6SloScript({ TARGET_SERVICE: 'solana-swap-gateway', PROFILE: 'load' });
  swapGatewayRun.runSloIteration();
  assert.deepEqual(
    swapGatewayRun.requests.map((req) => req.params.tags.route),
    ['health', 'public_keys', 'policy'],
  );
});

function extractActiveYamlJobBlock(workflowYaml, jobName) {
  const escaped = jobName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startMatch = workflowYaml.match(new RegExp(`^  ${escaped}:\\s*$`, 'm'));
  if (!startMatch || startMatch.index === undefined) return null;
  const afterStart = workflowYaml.slice(startMatch.index + startMatch[0].length);
  const nextJobMatch = afterStart.match(/\r?\n  [A-Za-z0-9_-]+:\s*(?:\r?\n|$)/);
  const rawBlock = nextJobMatch && nextJobMatch.index !== undefined
    ? afterStart.slice(0, nextJobMatch.index)
    : afterStart;
  return rawBlock
    .split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

test('Makefile e ci.yml acoplam observability.test.mjs', () => {
  const makefileText = readFileSync(new URL('../../../Makefile', import.meta.url), 'utf8');
  const packageJson = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8'));
  const ciWorkflowText = readFileSync(new URL('../../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const match = makefileText.match(/^check-contracts:\s*\n((?:\t[^\n]*\n?)+)/m);
  assert.ok(match, 'Alvo `check-contracts:` não encontrado no Makefile.');
  assert.match(
    match[1],
    /npm run test:load:budgets/,
    'Alvo `check-contracts` no Makefile deve invocar `npm run test:load:budgets`.',
  );
  assert.match(
    String(packageJson.scripts?.['test:load:budgets'] ?? ''),
    /node --test apps\/arkhe-intra\/tests\/observability\.test\.mjs/,
    'Script `test:load:budgets` no package.json deve invocar `node --test apps/arkhe-intra/tests/observability.test.mjs`.',
  );

  const surfacesJob = extractActiveYamlJobBlock(ciWorkflowText, 'surfaces-and-wasm');
  assert.ok(surfacesJob, 'Job `surfaces-and-wasm` não encontrado em `.github/workflows/ci.yml`.');
  assert.match(
    surfacesJob,
    /\bpnpm\s+test:load:budgets\b/,
    'Job `surfaces-and-wasm` em `.github/workflows/ci.yml` deve invocar `pnpm test:load:budgets`.',
  );
  const aggregatorJob = extractActiveYamlJobBlock(ciWorkflowText, 'ci-evidence-gate');
  assert.ok(aggregatorJob, 'Job agregador `ci-evidence-gate` não encontrado em `.github/workflows/ci.yml`.');
  assert.match(
    aggregatorJob,
    /^\s*-\s*surfaces-and-wasm\s*$/m,
    'Job `ci-evidence-gate` em `.github/workflows/ci.yml` deve incluir `surfaces-and-wasm` em `needs`.',
  );
});

