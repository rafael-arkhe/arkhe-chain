import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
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
    if (!budgets.profiles?.[profile]) {
      errors.push(`perfil obrigatório '${profile}' ausente em slo-budgets.json`);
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
});

