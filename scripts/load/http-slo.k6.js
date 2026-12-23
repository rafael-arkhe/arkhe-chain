import http from 'k6/http';
import { check, sleep } from 'k6';

/**
 * Suíte k6 unificada de SLO HTTP para serviços do `arkhe-chain`.
 *
 * Consome estritamente o contrato `scripts/load/slo-budgets.json` (paridade validada
 * com `docs/architecture/connectors-blueprints.json`) e falha fechado caso o arquivo
 * de budgets seja removido, corrompido ou qualquer threshold p95/p99/erro seja violado
 * (código de saída `99` no k6).
 *
 * Variáveis de ambiente suportadas:
 * - TARGET_SERVICE: arkhe-ask | arkhe-runtime | solana-swap-gateway | arkhe-intra | arkhe-custody | arkhe_serving_gateway (padrão: arkhe-ask)
 * - PROFILE: smoke | load | stress (padrão: smoke)
 * - BASE_URL: sobrescreve `default_base_url` do serviço selecionado
 * - AUTH_TOKEN: token Bearer obrigatório em perfis com `fail_on_missing_auth: true` (`load`/`stress`) ou com `REQUIRE_AUTH_ROUTES=1` para rotas `requires_auth: true` (opcional em `smoke`); também usado como fallback de `SESSION_COOKIE` em rotas `auth_mode: "session_cookie"`
 * - SESSION_COOKIE: valor do cookie `arkhe_session` para rotas com `auth_mode: "session_cookie"` (ex.: `arkhe-intra`)
 * - REQUIRE_AUTH_ROUTES: defina `1` para exigir rotas autenticadas também em `smoke`
 */

const rawBudgets = open('./slo-budgets.json');
const budgets = JSON.parse(rawBudgets);

if (!budgets || budgets.contract !== 'SloBudgetsContractV1' || budgets.schema_version !== 1) {
  throw new Error('Contrato inválido em scripts/load/slo-budgets.json (esperado SloBudgetsContractV1 v1)');
}

const TARGET_SERVICE = (__ENV.TARGET_SERVICE || 'arkhe-ask').trim();
const PROFILE = (__ENV.PROFILE || 'smoke').trim();

const serviceConfig = budgets.services && budgets.services[TARGET_SERVICE];
if (!serviceConfig) {
  const validServices = Object.keys(budgets.services || {}).join(', ');
  throw new Error(`TARGET_SERVICE desconhecido: "${TARGET_SERVICE}". Serviços válidos: ${validServices}`);
}

const profileConfig = budgets.profiles && budgets.profiles[PROFILE];
if (!profileConfig) {
  const validProfiles = Object.keys(budgets.profiles || {}).join(', ');
  throw new Error(`PROFILE desconhecido: "${PROFILE}". Perfis válidos: ${validProfiles}`);
}

const BASE_URL = (__ENV.BASE_URL || serviceConfig.default_base_url || '').trim().replace(/\/+$/, '');
if (!BASE_URL) {
  throw new Error(`BASE_URL ausente para o serviço "${TARGET_SERVICE}"`);
}

const AUTH_TOKEN = (
  __ENV.AUTH_TOKEN ||
  (TARGET_SERVICE === 'solana-swap-gateway' ? __ENV.ARKHE_SOLANA_SWAP_TOKEN || '' : '')
).trim();

const SESSION_COOKIE = (__ENV.SESSION_COOKIE || '').trim();

function resolveRouteCredential(route) {
  if (route.auth_mode === 'session_cookie') {
    return SESSION_COOKIE || AUTH_TOKEN;
  }
  return AUTH_TOKEN;
}

const REQUIRE_AUTH_ROUTES =
  String(__ENV.REQUIRE_AUTH_ROUTES || '').trim() === '1' ||
  String(__ENV.REQUIRE_AUTH_ROUTES || '').trim().toLowerCase() === 'true' ||
  PROFILE !== 'smoke' ||
  profileConfig.fail_on_missing_auth === true;

const routes = Array.isArray(serviceConfig.routes) ? serviceConfig.routes : [];
const missingAuthRoutes = routes.filter((route) => route.requires_auth && !resolveRouteCredential(route));

if (missingAuthRoutes.length > 0 && REQUIRE_AUTH_ROUTES) {
  const missingNames = missingAuthRoutes.map((route) => route.name || route.path).join(', ');
  throw new Error(
    `FAIL_CLOSED: AUTH_TOKEN/SESSION_COOKIE ausente para rotas autenticadas obrigatórias de "${TARGET_SERVICE}" ` +
      `no perfil "${PROFILE}" (${missingNames}); filtro silencioso bloqueado por fail_on_missing_auth. ` +
      'Defina AUTH_TOKEN (ou SESSION_COOKIE para auth_mode=session_cookie) ou use PROFILE=smoke sem REQUIRE_AUTH_ROUTES=1.',
  );
}

const activeRoutes = routes.filter((route) => {
  if (route.requires_auth && !resolveRouteCredential(route)) {
    return false;
  }
  return true;
});

if (activeRoutes.length === 0) {
  throw new Error(`Nenhuma rota ativa disponível para "${TARGET_SERVICE}" (verifique AUTH_TOKEN/SESSION_COOKIE)`);
}

const profileOptions = Array.isArray(profileConfig.stages)
  ? { stages: profileConfig.stages }
  : { vus: profileConfig.vus, duration: profileConfig.duration };

export const options = {
  ...profileOptions,
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  thresholds: {
    http_req_duration: [
      `p(95)<${serviceConfig.p95_ms}`,
      `p(99)<${serviceConfig.p99_ms}`,
    ],
    http_req_failed: [`rate<${serviceConfig.max_error_rate}`],
    checks: ['rate==1'],
  },
  tags: {
    service: TARGET_SERVICE,
    profile: PROFILE,
    blueprint_ref: serviceConfig.blueprint_ref,
  },
};

let fallbackIteration = 0;

function interpolateHeaderTemplate(value, vuId, iterId) {
  return String(value)
    .replace(/\$\{VU\}/g, vuId)
    .replace(/\$\{ITER\}/g, iterId);
}

export default function runSloIteration() {
  const vuId = typeof __VU !== 'undefined' ? String(__VU) : '1';
  const iterId = typeof __ITER !== 'undefined' ? String(__ITER) : String(fallbackIteration++);

  for (const route of activeRoutes) {
    const url = `${BASE_URL}${route.path}`;
    const headers = {
      Accept: 'application/json',
    };

    if (route.headers && typeof route.headers === 'object') {
      for (const [headerName, headerValue] of Object.entries(route.headers)) {
        headers[headerName] = interpolateHeaderTemplate(headerValue, vuId, iterId);
      }
    }

    const credential = resolveRouteCredential(route);
    if (route.auth_mode === 'session_cookie') {
      if (credential) {
        headers.Cookie = `arkhe_session=${credential}`;
      }
      if (route.origin_header !== false) {
        headers.Origin = BASE_URL;
      }
    } else {
      if (route.origin_header === true) {
        headers.Origin = BASE_URL;
      }
      if (AUTH_TOKEN) {
        headers.Authorization = `Bearer ${AUTH_TOKEN}`;
      }
    }

    let payload = null;
    if (route.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(route.body);
    }

    const res = http.request(route.method, url, payload, {
      headers,
      timeout: `${serviceConfig.timeout_ms}ms`,
      tags: {
        service: TARGET_SERVICE,
        profile: PROFILE,
        route: route.name,
      },
    });

    const expectedStatus = route.expected_status ?? 200;
    check(res, {
      [`${TARGET_SERVICE}:${route.name} status ${expectedStatus}`]: (r) => r.status === expectedStatus,
    });
  }

  if (typeof profileConfig.sleep_s === 'number' && profileConfig.sleep_s > 0) {
    sleep(profileConfig.sleep_s);
  }
}
