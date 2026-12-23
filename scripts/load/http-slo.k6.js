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
 * - AUTH_TOKEN: token Bearer obrigatório em perfis com `fail_on_missing_auth: true` (`load`/`stress`) ou com `REQUIRE_AUTH_ROUTES=1` para rotas `requires_auth: true` (opcional em `smoke`); também serve como fallback em rotas `auth_mode: "session_cookie"`
 * - SESSION_COOKIE: valor do cookie `arkhe_session` para rotas `auth_mode: "session_cookie"` (ex.: `arkhe-intra`); quando ausente, faz fallback para `AUTH_TOKEN`
 * - REQUIRE_AUTH_ROUTES: defina `1` para exigir rotas autenticadas também em `smoke`
 * - <body_env> / <body_env>_JSON (ex.: `CUSTODY_COMMIT_BODY_FILE` / `CUSTODY_COMMIT_BODY_FILE_JSON`): caminho de arquivo JSON (lido na fase `init` via `open()`) ou payload JSON inline contendo fixture assinada para rotas marcadas com `requires_signed_body: true`; obrigatório em `load`/`stress` ou `REQUIRE_AUTH_ROUTES=1`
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


function hasAllZeroSignatureHex(node) {
  if (Array.isArray(node)) {
    return node.some((item) => hasAllZeroSignatureHex(item));
  }
  if (!node || typeof node !== 'object') {
    return false;
  }
  for (const [key, val] of Object.entries(node)) {
    if (typeof val === 'string' && /signature/i.test(key) && /^0+$/.test(val.trim())) {
      return true;
    }
    if (val && typeof val === 'object' && hasAllZeroSignatureHex(val)) {
      return true;
    }
  }
  return false;
}

function loadSignedBodyForRoute(route) {
  const routeLabel = route.name || route.path;
  const bodyEnv = typeof route.body_env === 'string' ? route.body_env.trim() : '';
  if (!bodyEnv) {
    throw new Error(
      `FAIL_CLOSED: rota requires_signed_body "${routeLabel}" de "${TARGET_SERVICE}" não declara body_env em scripts/load/slo-budgets.json.`,
    );
  }
  const inlineEnv = `${bodyEnv}_JSON`;
  const bodyFilePath = String(__ENV[bodyEnv] || '').trim();
  const bodyInlineJson = String(__ENV[inlineEnv] || '').trim();
  if (!bodyFilePath && !bodyInlineJson) {
    return { provided: false, bodyEnv, inlineEnv, body: null };
  }

  let rawBody;
  let sourceLabel;
  if (bodyFilePath) {
    sourceLabel = `${bodyEnv} (${bodyFilePath})`;
    try {
      rawBody = open(bodyFilePath);
    } catch (err) {
      throw new Error(
        `FAIL_CLOSED: falha ao ler fixture assinada em ${sourceLabel} para "${TARGET_SERVICE}:${routeLabel}": ${err.message || err}`,
      );
    }
  } else {
    sourceLabel = inlineEnv;
    rawBody = bodyInlineJson;
  }

  let parsedBody;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch (err) {
    throw new Error(
      `FAIL_CLOSED: JSON inválido na fixture assinada de ${sourceLabel} para "${TARGET_SERVICE}:${routeLabel}": ${err.message || err}`,
    );
  }
  if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
    throw new Error(
      `FAIL_CLOSED: fixture assinada de ${sourceLabel} para "${TARGET_SERVICE}:${routeLabel}" deve ser um objeto JSON válido.`,
    );
  }
  if (hasAllZeroSignatureHex(parsedBody)) {
    throw new Error(
      `FAIL_CLOSED: fixture assinada de ${sourceLabel} para "${TARGET_SERVICE}:${routeLabel}" contém signature_hex zerada (assinatura all-zero proibida).`,
    );
  }
  return { provided: true, bodyEnv, inlineEnv, body: parsedBody };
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

const signedBodiesByRoute = {};
const missingSignedBodyRoutes = [];
for (const route of routes) {
  if (route.requires_signed_body === true) {
    const loaded = loadSignedBodyForRoute(route);
    if (loaded.provided) {
      signedBodiesByRoute[route.name || route.path] = loaded.body;
    } else {
      missingSignedBodyRoutes.push({
        route,
        bodyEnv: loaded.bodyEnv,
        inlineEnv: loaded.inlineEnv,
      });
    }
  }
}

if (missingSignedBodyRoutes.length > 0) {
  const missingDetails = missingSignedBodyRoutes
    .map((item) => `${item.route.name || item.route.path} (${item.bodyEnv} ou ${item.inlineEnv})`)
    .join(', ');
  if (REQUIRE_AUTH_ROUTES) {
    throw new Error(
      `FAIL_CLOSED: fixture assinada ausente para rotas requires_signed_body obrigatórias de "${TARGET_SERVICE}" ` +
        `no perfil "${PROFILE}": ${missingDetails}. ` +
        `Forneça o arquivo JSON na variável de ambiente correspondente ou use PROFILE=smoke sem REQUIRE_AUTH_ROUTES=1.`,
    );
  }
  if (typeof console !== 'undefined' && typeof console.warn === 'function') {
    console.warn(
      `[WARN] Perfil "${PROFILE}" sem fixture assinada para "${TARGET_SERVICE}"; pulando apenas rota(s) assinada(s): ${missingDetails}.`,
    );
  }
}

const activeRoutes = routes.filter((route) => {
  if (route.requires_auth && !resolveRouteCredential(route)) {
    return false;
  }
  if (
    route.requires_signed_body === true &&
    !Object.prototype.hasOwnProperty.call(signedBodiesByRoute, route.name || route.path)
  ) {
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
  for (const route of activeRoutes) {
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
    const requestBody =
      route.requires_signed_body === true
        ? signedBodiesByRoute[route.name || route.path]
        : route.body;
    if (requestBody !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(requestBody);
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
