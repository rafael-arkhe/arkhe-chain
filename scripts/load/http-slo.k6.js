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
 * - TARGET_SERVICE: arkhe-ask | arkhe-runtime | solana-swap-gateway | arkhe-intra | arkhe-custody | arkhe_serving_gateway | aaca-evidence-api (padrão: arkhe-ask)
 * - PROFILE: smoke | load | stress (padrão: smoke)
 * - BASE_URL: sobrescreve `default_base_url` do serviço selecionado
 * - AUTH_TOKEN: token Bearer obrigatório em perfis com `fail_on_missing_auth: true` (`load`/`stress`) ou com `REQUIRE_AUTH_ROUTES=1` para rotas `requires_auth: true` (opcional em `smoke`); também serve como fallback em rotas `auth_mode: "session_cookie"`
 * - SESSION_COOKIE: valor do cookie `arkhe_session` para rotas `auth_mode: "session_cookie"` (ex.: `arkhe-intra`); quando ausente, faz fallback para `AUTH_TOKEN`
 * - REQUIRE_AUTH_ROUTES: defina `1` para exigir rotas autenticadas também em `smoke`
 * - <BODY_ENV> / <BODY_ENV>_JSON (ex.: `CUSTODY_COMMIT_BODY_FILE`, `EVIDENCE_SUBMIT_BODY_FILE`): caminho de arquivo JSON lido via `open()` na fase `init` ou JSON inline com fixture assinada para rotas `requires_signed_body: true` (obrigatório em `load`/`stress` ou com `REQUIRE_AUTH_ROUTES=1`)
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
  if (route && route.auth_mode === 'session_cookie') {
    return SESSION_COOKIE || AUTH_TOKEN;
  }
  return AUTH_TOKEN;
}

function interpolateHeaderTemplate(value) {
  const vu = typeof __VU !== 'undefined' ? String(__VU) : '1';
  const iter = typeof __ITER !== 'undefined' ? String(__ITER) : '0';
  return String(value).replace(/\$\{VU\}/g, vu).replace(/\$\{ITER\}/g, iter);
}

function hasAllZeroHexSignature(value) {
  if (Array.isArray(value)) {
    return value.some((item) => hasAllZeroHexSignature(item));
  }
  if (!value || typeof value !== 'object') {
    return false;
  }
  for (const [key, propVal] of Object.entries(value)) {
    if (/signature/i.test(key) && typeof propVal === 'string' && /^0+$/.test(propVal.trim())) {
      return true;
    }
    if (propVal && typeof propVal === 'object' && hasAllZeroHexSignature(propVal)) {
      return true;
    }
  }
  return false;
}

function routeKeyOf(route, index) {
  return `${index}:${route.name || route.path || 'route'}`;
}

function loadSignedRouteBody(route) {
  const bodyEnvName = String(route.body_env || '').trim();
  if (!bodyEnvName) {
    throw new Error(
      `FAIL_CLOSED: rota "${route.name || route.path}" de "${TARGET_SERVICE}" declara requires_signed_body=true sem body_env.`,
    );
  }
  const inlineEnvName = `${bodyEnvName}_JSON`;
  const filePath = String(__ENV[bodyEnvName] || '').trim();
  const inlineJson = String(__ENV[inlineEnvName] || '').trim();
  if (!filePath && !inlineJson) {
    return null;
  }

  let rawPayload = '';
  const sourceLabel = filePath ? `${bodyEnvName} ("${filePath}")` : inlineEnvName;
  if (filePath) {
    try {
      rawPayload = open(filePath);
    } catch (err) {
      throw new Error(
        `FAIL_CLOSED: falha ao abrir fixture assinada em ${sourceLabel} para "${TARGET_SERVICE}:${route.name || route.path}": ${err.message || err}`,
      );
    }
  } else {
    rawPayload = inlineJson;
  }

  let parsed;
  try {
    parsed = JSON.parse(rawPayload);
  } catch (err) {
    throw new Error(
      `FAIL_CLOSED: JSON inválido na fixture assinada de ${sourceLabel} para "${TARGET_SERVICE}:${route.name || route.path}": ${err.message || err}`,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(
      `FAIL_CLOSED: fixture assinada em ${sourceLabel} para "${TARGET_SERVICE}:${route.name || route.path}" deve ser um objeto JSON.`,
    );
  }

  if (hasAllZeroHexSignature(parsed)) {
    throw new Error(
      `FAIL_CLOSED: fixture assinada em ${sourceLabel} para "${TARGET_SERVICE}:${route.name || route.path}" contém signature_hex zerada (all-zero) proibida.`,
    );
  }

  return parsed;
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
  const expectsSessionCookie = missingAuthRoutes.some((route) => route.auth_mode === 'session_cookie');
  const credentialHint = expectsSessionCookie ? 'SESSION_COOKIE ou AUTH_TOKEN' : 'AUTH_TOKEN';
  throw new Error(
    `FAIL_CLOSED: ${credentialHint} ausente para rotas autenticadas obrigatórias de "${TARGET_SERVICE}" ` +
      `no perfil "${PROFILE}" (${missingNames}); filtro silencioso bloqueado por fail_on_missing_auth. ` +
      `Defina ${credentialHint} ou use PROFILE=smoke sem REQUIRE_AUTH_ROUTES=1.`,
  );
}

const signedRouteBodies = {};
const missingSignedBodyRoutes = [];
routes.forEach((route, index) => {
  if (route.requires_signed_body === true) {
    const loadedBody = loadSignedRouteBody(route);
    if (loadedBody === null) {
      missingSignedBodyRoutes.push(route);
    } else {
      signedRouteBodies[routeKeyOf(route, index)] = loadedBody;
    }
  }
});

if (missingSignedBodyRoutes.length > 0 && REQUIRE_AUTH_ROUTES) {
  const missingDetails = missingSignedBodyRoutes
    .map((route) => `${route.name || route.path} (${route.body_env} ou ${route.body_env}_JSON)`)
    .join(', ');
  throw new Error(
    `FAIL_CLOSED: fixture assinada ausente para rotas obrigatórias de "${TARGET_SERVICE}" ` +
      `no perfil "${PROFILE}" (${missingDetails}); carga sem assinatura válida bloqueada. ` +
      `Forneça a fixture assinada ou use PROFILE=smoke sem REQUIRE_AUTH_ROUTES=1.`,
  );
}

const activeRoutes = routes
  .map((route, index) => ({ route, key: routeKeyOf(route, index) }))
  .filter(({ route, key }) => {
    if (route.requires_auth && !resolveRouteCredential(route)) {
      return false;
    }
    if (route.requires_signed_body === true && !signedRouteBodies[key]) {
      if (typeof console !== 'undefined' && typeof console.warn === 'function') {
        console.warn(
          `[http-slo.k6] Perfil "${PROFILE}": pulando rota assinada "${TARGET_SERVICE}:${route.name || route.path}" ` +
            `porque ${route.body_env} / ${route.body_env}_JSON não foi fornecido; mantendo probes ativos.`,
        );
      }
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

export default function runSloIteration() {
  for (const { route, key } of activeRoutes) {
    const url = `${BASE_URL}${route.path}`;
    const headers = {
      Accept: 'application/json',
    };

    if (route.headers && typeof route.headers === 'object') {
      for (const [headerName, headerValue] of Object.entries(route.headers)) {
        headers[headerName] = interpolateHeaderTemplate(headerValue);
      }
    }

    const credential = resolveRouteCredential(route);
    if (route.auth_mode === 'session_cookie') {
      if (credential) {
        headers.Cookie = `arkhe_session=${credential}`;
      }
      headers.Origin = BASE_URL;
    } else if (credential) {
      headers.Authorization = `Bearer ${credential}`;
    }

    if (route.origin_header === true && !headers.Origin) {
      headers.Origin = BASE_URL;
    }

    let payload = null;
    const resolvedBody = route.requires_signed_body === true ? signedRouteBodies[key] : route.body;
    if (resolvedBody !== undefined && resolvedBody !== null) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(resolvedBody);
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
