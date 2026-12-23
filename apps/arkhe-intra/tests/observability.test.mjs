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

function loadK6SloScript(env, budgetsOverride = null, vmGlobals = {}) {
  const k6Url = new URL('../../../scripts/load/http-slo.k6.js', import.meta.url);
  const k6Source = readFileSync(k6Url, 'utf8');
  const transformed = `${k6Source
    .replace(/^\s*import\s+[^;]+;\s*$/gm, '')
    .replace(/^\s*export\s+const\s+/gm, 'const ')
    .replace(/^\s*export\s+default\s+function\s+/gm, 'function ')}\n;globalThis.__k6Exports = { options, runSloIteration };`;

  const requests = [];
  const checkResults = [];
  const sandbox = {
    __ENV: { ...env },
    ...vmGlobals,
    open: (relPath) => {
      if (budgetsOverride !== null && relPath.endsWith('slo-budgets.json')) {
        return JSON.stringify(budgetsOverride);
      }
      return readFileSync(new URL(relPath, k6Url), 'utf8');
    },
    http: {
      request: (method, url, payload, params) => {
        requests.push({ method, url, payload, params });
        const statusByRoute = vmGlobals.__statusByRoute;
        const status = statusByRoute?.[params?.tags?.route] ?? 200;
        return { status };
      },
    },
    check: (res, checksObj) => {
      for (const [label, fn] of Object.entries(checksObj)) {
        checkResults.push({ label, passed: Boolean(fn(res)) });
      }
      return true;
    },
    sleep: () => {},
  };

  vm.runInNewContext(transformed, sandbox, { filename: 'http-slo.k6.js' });
  return { ...sandbox.__k6Exports, requests, checkResults, sandbox };
}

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

test('Makefile acopla observability.test.mjs no alvo check-contracts', () => {
  const makefileText = readFileSync(new URL('../../../Makefile', import.meta.url), 'utf8');
  const packageJson = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8'));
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
});

function resolveOpenApiRef(spec, schemaOrRef) {
  if (!schemaOrRef || typeof schemaOrRef !== 'object') {
    return schemaOrRef;
  }
  if (typeof schemaOrRef.$ref !== 'string') {
    return schemaOrRef;
  }
  if (!schemaOrRef.$ref.startsWith('#/')) {
    throw new Error(`Referência OpenAPI externa não suportada: ${schemaOrRef.$ref}`);
  }
  const segments = schemaOrRef.$ref
    .slice(2)
    .split('/')
    .map((segment) => segment.replace(/~1/g, '/').replace(/~0/g, '~'));
  let target = spec;
  for (const segment of segments) {
    target = target?.[segment];
    if (target === undefined) {
      throw new Error(`Referência OpenAPI não encontrada: ${schemaOrRef.$ref}`);
    }
  }
  return resolveOpenApiRef(spec, target);
}

function matchesOpenApiType(value, expectedType) {
  if (expectedType === 'null') return value === null;
  if (expectedType === 'array') return Array.isArray(value);
  if (expectedType === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
  if (expectedType === 'integer') return typeof value === 'number' && Number.isInteger(value);
  if (expectedType === 'number') return typeof value === 'number' && Number.isFinite(value);
  if (expectedType === 'string') return typeof value === 'string';
  if (expectedType === 'boolean') return typeof value === 'boolean';
  return false;
}

function validateValueAgainstOpenApiSchema(spec, rawSchema, value, pathLabel = '$') {
  const schema = resolveOpenApiRef(spec, rawSchema);
  if (!schema || typeof schema !== 'object') {
    return [];
  }
  const errors = [];

  if (Array.isArray(schema.anyOf)) {
    const branchErrors = schema.anyOf.map((branch) =>
      validateValueAgainstOpenApiSchema(spec, branch, value, pathLabel),
    );
    if (!branchErrors.some((errs) => errs.length === 0)) {
      errors.push(`${pathLabel} não satisfaz nenhuma alternativa de anyOf`);
    }
    return errors;
  }

  if (schema.type !== undefined) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowedTypes.some((t) => matchesOpenApiType(value, t))) {
      errors.push(`${pathLabel} deve ser do tipo ${allowedTypes.join('|')}`);
      return errors;
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${pathLabel} fora do enum permitido (${schema.enum.join(', ')})`);
  }

  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errors.push(`${pathLabel} tem comprimento ${value.length} < minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      errors.push(`${pathLabel} tem comprimento ${value.length} > maxLength ${schema.maxLength}`);
    }
  }

  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors.push(`${pathLabel}=${value} < minimum ${schema.minimum}`);
    }
    if (typeof schema.exclusiveMinimum === 'number' && value <= schema.exclusiveMinimum) {
      errors.push(`${pathLabel}=${value} <= exclusiveMinimum ${schema.exclusiveMinimum}`);
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors.push(`${pathLabel}=${value} > maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push(`${pathLabel} tem ${value.length} itens < minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      errors.push(`${pathLabel} tem ${value.length} itens > maxItems ${schema.maxItems}`);
    }
    if (schema.items) {
      for (let idx = 0; idx < value.length; idx += 1) {
        errors.push(...validateValueAgainstOpenApiSchema(spec, schema.items, value[idx], `${pathLabel}[${idx}]`));
      }
    }
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const props = schema.properties ?? {};
    const requiredFields = Array.isArray(schema.required) ? schema.required : [];
    for (const reqKey of requiredFields) {
      if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
        errors.push(`${pathLabel}.${reqKey} é obrigatório pelo schema OpenAPI`);
      }
    }
    for (const [key, fieldValue] of Object.entries(value)) {
      if (Object.prototype.hasOwnProperty.call(props, key)) {
        errors.push(...validateValueAgainstOpenApiSchema(spec, props[key], fieldValue, `${pathLabel}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${pathLabel}.${key} não é permitido (additionalProperties: false)`);
      }
    }
  }

  return errors;
}

function validateSloBudgetsAgainstOpenApi(budgets, specsByService) {
  const errors = [];
  for (const [serviceName, spec] of Object.entries(specsByService)) {
    const svc = budgets.services?.[serviceName];
    if (!svc || !Array.isArray(svc.routes)) {
      errors.push(`serviço '${serviceName}' ausente em slo-budgets.json`);
      continue;
    }
    for (const route of svc.routes) {
      const method = String(route.method || '').toLowerCase();
      const pathItem = spec.paths?.[route.path];
      const operation = pathItem?.[method];
      if (!operation) {
        if (!isHealthProbeRoute(route)) {
          errors.push(`${serviceName}:${route.name} (${route.method} ${route.path}) ausente no spec OpenAPI`);
        }
        continue;
      }

      const expectedStatus = String(route.expected_status ?? 200);
      if (!operation.responses || !Object.prototype.hasOwnProperty.call(operation.responses, expectedStatus)) {
        const declared = Object.keys(operation.responses ?? {}).join(', ');
        errors.push(
          `${serviceName}:${route.name} declara expected_status=${expectedStatus}, mas OpenAPI declara apenas [${declared}]`,
        );
      }

      const requestBody = operation.requestBody;
      const jsonSchema = requestBody?.content?.['application/json']?.schema;
      if (requestBody?.required && route.body === undefined) {
        errors.push(`${serviceName}:${route.name} exige requestBody pelo OpenAPI, mas route.body está ausente`);
      } else if (jsonSchema && route.body !== undefined) {
        errors.push(
          ...validateValueAgainstOpenApiSchema(
            spec,
            jsonSchema,
            route.body,
            `${serviceName}:${route.name}.body`,
          ),
        );
      }

      if (route.headers && typeof route.headers === 'object' && Array.isArray(operation.parameters)) {
        for (const [headerName, headerVal] of Object.entries(route.headers)) {
          const param = operation.parameters.find(
            (p) => p.in === 'header' && String(p.name).toLowerCase() === headerName.toLowerCase(),
          );
          if (param?.schema) {
            const sampleHeader = String(headerVal).replace(/\$\{VU\}/g, '1').replace(/\$\{ITER\}/g, '0');
            errors.push(
              ...validateValueAgainstOpenApiSchema(
                spec,
                param.schema,
                sampleHeader,
                `${serviceName}:${route.name}.headers.${headerName}`,
              ),
            );
          }
        }
      }
    }
  }
  return errors;
}

test('scripts/load/slo-budgets.json mantém aderência de requestBody e expected_status contra os specs OpenAPI 3.1', () => {
  const budgets = JSON.parse(readFileSync(new URL('../../../scripts/load/slo-budgets.json', import.meta.url), 'utf8'));
  const specsByService = {
    'arkhe-ask': JSON.parse(readFileSync(new URL('../../../apps/arkhe-ask/openapi.json', import.meta.url), 'utf8')),
    'arkhe-custody': JSON.parse(readFileSync(new URL('../../../apps/arkhe-custody/openapi.json', import.meta.url), 'utf8')),
    arkhe_serving_gateway: JSON.parse(
      readFileSync(new URL('../../../integrations/arkhe-python-runtime/openapi.json', import.meta.url), 'utf8'),
    ),
  };

  assert.deepEqual(validateSloBudgetsAgainstOpenApi(budgets, specsByService), []);

  // Contrato explícito de status 201 e Idempotency-Key em arkhe-custody (/v1/custody/commit).
  const custodyCommitRoute = budgets.services['arkhe-custody'].routes.find((r) => r.path === '/v1/custody/commit');
  assert.ok(custodyCommitRoute, 'rota /v1/custody/commit deve existir em arkhe-custody');
  assert.equal(custodyCommitRoute.expected_status, 201);
  assert.match(String(custodyCommitRoute.headers?.['Idempotency-Key'] ?? ''), /\$\{VU\}.*\$\{ITER\}/);

  // Contrato explícito de sessão por cookie e cabeçalho Origin em arkhe-intra (POST /api/assistant).
  const intraAssistantRoute = budgets.services['arkhe-intra'].routes.find((r) => r.path === '/api/assistant');
  assert.ok(intraAssistantRoute, 'rota /api/assistant deve existir em arkhe-intra');
  assert.equal(intraAssistantRoute.auth_mode, 'session_cookie');
  assert.equal(intraAssistantRoute.origin_header, true);

  // Teste negativo: regredir expected_status de /v1/custody/commit para 200 deve falhar.
  const wrongCustodyStatus = structuredClone(budgets);
  wrongCustodyStatus.services['arkhe-custody'].routes.find((r) => r.path === '/v1/custody/commit').expected_status = 200;
  assert.ok(
    validateSloBudgetsAgainstOpenApi(wrongCustodyStatus, specsByService).some(
      (e) => e.includes('arkhe-custody:commit') && e.includes('expected_status=200'),
    ),
  );

  // Teste negativo: regredir payload de /v1/custody/commit para o formato inválido anterior deve falhar.
  const legacyCustodyBody = structuredClone(budgets);
  legacyCustodyBody.services['arkhe-custody'].routes.find((r) => r.path === '/v1/custody/commit').body = {
    receipt_id: 'slo-probe-receipt',
    tenant_id: 'slo-probe',
  };
  assert.ok(
    validateSloBudgetsAgainstOpenApi(legacyCustodyBody, specsByService).some(
      (e) => e.includes('query_digest_hex') && e.includes('obrigatório'),
    ),
  );

  // Teste negativo: enviar campo extra (additionalProperties: false) ou omitir model em /v1/serving/stream deve falhar.
  const invalidServingBody = structuredClone(budgets);
  invalidServingBody.services.arkhe_serving_gateway.routes.find((r) => r.path === '/v1/serving/stream').body = {
    query: 'Qual é o orçamento de latência p99 do ActionGate?',
    tenant_id: 'slo-probe',
    max_tokens: 64,
  };
  const servingErrors = validateSloBudgetsAgainstOpenApi(invalidServingBody, specsByService);
  assert.ok(servingErrors.some((e) => e.includes('.model') && e.includes('obrigatório')));
  assert.ok(servingErrors.some((e) => e.includes('.query') && e.includes('additionalProperties: false')));

  // Validação VM do http-slo.k6.js: arkhe-intra envia Origin e Cookie: arkhe_session=... quando auth_mode === "session_cookie".
  assert.throws(
    () => loadK6SloScript({ TARGET_SERVICE: 'arkhe-intra', PROFILE: 'load' }),
    /AUTH_TOKEN|SESSION_COOKIE|fail_on_missing_auth/i,
    'arkhe-intra em load deve falhar fechado sem SESSION_COOKIE ou AUTH_TOKEN',
  );

  const intraWithCookie = loadK6SloScript({
    TARGET_SERVICE: 'arkhe-intra',
    PROFILE: 'load',
    SESSION_COOKIE: 'sessao-cookie-teste',
  });
  intraWithCookie.runSloIteration();
  const assistantReqCookie = intraWithCookie.requests.find((r) => r.params.tags.route === 'assistant');
  assert.ok(assistantReqCookie, 'rota assistant deve ser executada com SESSION_COOKIE');
  assert.equal(assistantReqCookie.params.headers.Cookie, 'arkhe_session=sessao-cookie-teste');
  assert.equal(assistantReqCookie.params.headers.Origin, 'http://127.0.0.1:3003');
  assert.equal(assistantReqCookie.params.headers.Authorization, undefined);

  const intraWithFallbackToken = loadK6SloScript({
    TARGET_SERVICE: 'arkhe-intra',
    PROFILE: 'load',
    AUTH_TOKEN: 'token-fallback-sessao',
    BASE_URL: 'https://intra.arkhe.local/',
  });
  intraWithFallbackToken.runSloIteration();
  const assistantReqFallback = intraWithFallbackToken.requests.find((r) => r.params.tags.route === 'assistant');
  assert.ok(assistantReqFallback, 'rota assistant deve aceitar AUTH_TOKEN como fallback de SESSION_COOKIE');
  assert.equal(assistantReqFallback.params.headers.Cookie, 'arkhe_session=token-fallback-sessao');
  assert.equal(assistantReqFallback.params.headers.Origin, 'https://intra.arkhe.local');
  assert.equal(assistantReqFallback.params.headers.Authorization, undefined);

  // Validação VM do http-slo.k6.js: arkhe-custody interpola ${VU}/${ITER} em Idempotency-Key e verifica status 201.
  const custodyRun = loadK6SloScript(
    {
      TARGET_SERVICE: 'arkhe-custody',
      PROFILE: 'load',
      AUTH_TOKEN: 'token-custody-slo',
    },
    null,
    { __VU: 3, __ITER: 0, __statusByRoute: { healthz: 200, readyz: 200, commit: 201 } },
  );
  custodyRun.runSloIteration();
  custodyRun.sandbox.__ITER = 1;
  custodyRun.runSloIteration();
  const custodyCommitReqs = custodyRun.requests.filter((r) => r.params.tags.route === 'commit');
  assert.equal(custodyCommitReqs.length, 2);
  assert.equal(custodyCommitReqs[0].params.headers['Idempotency-Key'], 'slo-probe-custody-3-0');
  assert.equal(custodyCommitReqs[1].params.headers['Idempotency-Key'], 'slo-probe-custody-3-1');
  assert.equal(custodyCommitReqs[0].params.headers.Authorization, 'Bearer token-custody-slo');
  assert.ok(
    custodyRun.checkResults.some((c) => c.label === 'arkhe-custody:commit status 201' && c.passed === true),
    'arkhe-custody:commit deve validar status 201',
  );

  // Validação VM do http-slo.k6.js: arkhe_serving_gateway envia ServingStreamRequest válido.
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
  assert.equal(parsedServingPayload.model, 'arkhe-default');
  assert.equal(typeof parsedServingPayload.prompt, 'string');
  assert.equal(parsedServingPayload.query, undefined);
});

