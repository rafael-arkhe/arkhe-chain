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
  const requiredServices = ['arkhe-ask', 'arkhe-runtime', 'solana-swap-gateway', 'arkhe-intra'];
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
      errors.push(`profiles.${profile}.fail_on_missing_auth deve ser true para impedir filtro silencioso de rotas autenticadas`);
    }
  }
  return errors;
}

test('scripts/load/slo-budgets.json mantém paridade estrita com docs/architecture/connectors-blueprints.json', () => {
  const blueprints = JSON.parse(readFileSync(new URL('../../../docs/architecture/connectors-blueprints.json', import.meta.url), 'utf8'));
  const budgets = JSON.parse(readFileSync(new URL('../../../scripts/load/slo-budgets.json', import.meta.url), 'utf8'));
  assert.deepEqual(validateSloBudgetsParity(budgets, blueprints), []);

  // Teste negativo: relaxar p95_ms acima do blueprint deve falhar fechado.
  const relaxedConnector = structuredClone(budgets);
  relaxedConnector.connectors.agievm.p95_ms = blueprints.connectors.agievm.sla.p95_ms + 1;
  assert.ok(validateSloBudgetsParity(relaxedConnector, blueprints).some((e) => e.includes('connectors.agievm.p95_ms')));

  const relaxedService = structuredClone(budgets);
  relaxedService.services['arkhe-ask'].p99_ms = blueprints.connectors.mcp.sla.p99_ms + 50;
  assert.ok(validateSloBudgetsParity(relaxedService, blueprints).some((e) => e.includes('services.arkhe-ask.p99_ms')));

  // Teste negativo: desabilitar ou omitir fail_on_missing_auth em load/stress deve falhar fechado.
  const silentLoad = structuredClone(budgets);
  silentLoad.profiles.load.fail_on_missing_auth = false;
  assert.ok(validateSloBudgetsParity(silentLoad, blueprints).some((e) => e.includes('profiles.load.fail_on_missing_auth')));

  const missingStressFlag = structuredClone(budgets);
  delete missingStressFlag.profiles.stress.fail_on_missing_auth;
  assert.ok(validateSloBudgetsParity(missingStressFlag, blueprints).some((e) => e.includes('profiles.stress.fail_on_missing_auth')));
});

function loadK6SloScript(env, budgetsOverride = null) {
  const k6Url = new URL('../../../scripts/load/http-slo.k6.js', import.meta.url);
  const k6Source = readFileSync(k6Url, 'utf8');
  const transformed = `${k6Source
    .replace(/^\s*import\s+[^;]+;\s*$/gm, '')
    .replace(/^\s*export\s+const\s+/gm, 'const ')
    .replace(/^\s*export\s+default\s+function\s+/gm, 'function ')}\n;globalThis.__k6Exports = { options, runSloIteration };`;

  const requests = [];
  const sandbox = {
    __ENV: { ...env },
    open: (relPath) => {
      if (budgetsOverride !== null && relPath.endsWith('slo-budgets.json')) {
        return JSON.stringify(budgetsOverride);
      }
      return readFileSync(new URL(relPath, k6Url), 'utf8');
    },
    http: {
      request: (method, url, payload, params) => {
        requests.push({ method, url, payload, params });
        return { status: 200 };
      },
    },
    check: () => true,
    sleep: () => {},
  };

  vm.runInNewContext(transformed, sandbox, { filename: 'http-slo.k6.js' });
  return { ...sandbox.__k6Exports, requests };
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
  const runtimeRun = loadK6SloScript({ TARGET_SERVICE: 'arkhe-runtime', PROFILE: 'load' });
  runtimeRun.runSloIteration();
  assert.deepEqual(
    runtimeRun.requests.map((req) => req.params.tags.route),
    ['health', 'v1_health'],
  );
});

test('Makefile acopla observability.test.mjs no alvo check-contracts', () => {
  const makefileText = readFileSync(new URL('../../../Makefile', import.meta.url), 'utf8');
  const match = makefileText.match(/^check-contracts:\s*\n((?:\t[^\n]*\n?)+)/m);
  assert.ok(match, 'Alvo `check-contracts:` não encontrado no Makefile.');
  assert.match(
    match[1],
    /node --test apps\/arkhe-intra\/tests\/observability\.test\.mjs/,
    'Alvo `check-contracts` no Makefile deve invocar `node --test apps/arkhe-intra/tests/observability.test.mjs`.',
  );
});

