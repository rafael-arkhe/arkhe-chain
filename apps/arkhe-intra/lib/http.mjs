import { govState, govRead, govCreate, govSettings, govChallenge, govAction, govExport, govPilot, govVerifyReceipt } from './govtech.mjs';
import { pixPolicy, evaluatePixReceipt } from './pix.mjs';
import { metricsAuthorized, metricsResponse, observeRequest, operationRoute } from './observability.mjs';
import {accountOverview,accountChallenge,executeAccountAction,inspectRecovery,submitRecovery} from './account-management.mjs';
import { login, session, logout } from './auth.mjs';
import {
  beginTotpSetup,
  confirmTotpSetup,
  disableTotp,
  getTotpStatus,
  listSecurityAlerts,
} from './auth-security.mjs';
import {
  buildRateLimitHeaders,
  checkApiRateLimit,
  checkLoginAccountRateLimit,
  extractClientIp,
  verifyLoginTurnstile,
} from './auth-protection.mjs';
import { enterpriseState, savePersonas, previewEnterprise, commitEnterprise, verifyEnterpriseProfileReceipt } from './enterprise.mjs';
import { representationChallenge, recordRepresentation } from './enterprise-representation.mjs';
import { billingAction, billingAlerts, billingInvoices, billingPlans, billingState, billingUsage, saveBillingAlerts, stripeWebhook } from './billing.mjs';
import { readDocument, readAudit, createDocument, updateDocument, challenge, transition, publish, reconcile, exportDocument, requireDocument, verifyDocument, summary, demand, Fault } from './documents.mjs';
import { queryAudit, exportAudit } from './audit.mjs';
import { existsSync } from 'node:fs';
import { appendEvent, events, readiness } from './store.mjs';
import { askBitLlm, askOllama } from './ollama.mjs';
import { overview as developmentOverview, developmentCatalog, etagMatches, DEVELOPMENT_CATALOG_CACHE_CONTROL, startRun, readRun, reviewChallenge, decideRun, rejectRun, haltRun, usfRepositorySnapshot, submitUsfExecution } from './development.mjs';
import { parseStrictUsfAgiJson } from './usf-agi-contract.ts';
import {previewStatus,previewChallenge,approvePreview} from './preview.mjs';
import {nativeDraftStatus,registerNativeDraft,nativeDraftRecords} from './native-drafts.mjs';
import { evaluationOverview, readEvaluation, createStudy, createCycle, replayBaseline, evaluationChallenge, decideEvaluation } from './evaluations.mjs';
import { roleplayOverview, roleplayMetricsReport, roleplayChainStatus, roleplayEligibilityCheck, roleplayManifestChallenge, registerSignedScenarioManifest, evaluateRoleplayN1, verifyRoleplayReceipt, MAX_ROLEPLAY_BODY_BYTES } from './roleplay-n1.mjs';
import { createInvitation, revokeInvitation as revokeCredentialInvitation, inspectInvitation, requestCredential, credentialOverview, approvalChallenge, approveCredential, rejectCredential, exportTrust, keyFingerprint } from './credentials.mjs';
import { listTeamMembers, listTeamInvitations, createBatchInvitations, revokeInvitation, roleChangeChallenge, executeRoleChange } from './team.mjs';
import {
  listApiKeys,
  createApiKeyWithSecretSync,
  rotateApiKeyWithSecretSync,
  revokeApiKeyWithSecretSync,
  getApiKeySecretProviderStatus,
} from './api-keys.mjs';
import { apiTokensConfig, listCallerTokens, mintApiToken, revokeApiToken } from './api-tokens.mjs';
import { createAuditExportJob, listAuditExportJobs, getAuditExportJob, signAuditExportJob, retryAuditExportJob, readAuditExportDownload } from './audit-exports.mjs';
export const origin = () => process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';
export const allowedOrigins = () => new Set([
  origin(),
  process.env.ARKHE_ENTERPRISE_ORIGIN || 'http://127.0.0.1:3004',
  process.env.ARKHE_GOVTECH_ORIGIN || 'http://127.0.0.1:3012',
].map(value => value.replace(/\/$/, '')));
function cookieDomainAttr() {
  const domain = process.env.ARKHE_SESSION_COOKIE_DOMAIN?.trim();
  return domain ? `; Domain=${domain}` : '';
}
export function cookie(request) { return /(?:^|;\s*)arkhe_session=([a-f0-9]{64})(?:;|$)/.exec(request.headers.get('cookie') || '')?.[1]; }
export const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
});

function parseMappedIpv4FromIpv6(ip) {
  if (!ip.startsWith('::ffff:')) return null;
  const mapped = ip.slice('::ffff:'.length);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) return mapped;
  const hexParts = mapped.split(':');
  if (hexParts.length === 2) {
    const hi = parseInt(hexParts[0], 16);
    const lo = parseInt(hexParts[1], 16);
    if (Number.isFinite(hi) && Number.isFinite(lo)) {
      return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }
  }
  return null;
}

function classifyOutboundHost(rawHost) {
  const host = String(rawHost || '').trim().replace(/\.+$/, '').toLowerCase();
  if (!host) return 'blocked';
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data'
  ) {
    return 'blocked';
  }
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return 'loopback';
  }
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (ip.startsWith('::ffff:')) {
    const mappedIpv4 = parseMappedIpv4FromIpv6(ip);
    return mappedIpv4 ? classifyOutboundHost(mappedIpv4) : 'blocked';
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b, c, d] = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])];
    if (a > 255 || b > 255 || c > 255 || d > 255) return 'blocked';
    if (a === 0) return 'blocked';
    if (a === 169 && b === 254) return 'blocked';
    if (a === 127) return 'loopback';
    return 'remote';
  }
  if (ip.includes(':')) {
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return 'blocked';
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return 'loopback';
    if (ip === 'fd00:ec2::254') return 'blocked';
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (Number.isFinite(firstHextet) && (firstHextet & 0xffc0) === 0xfe80) {
      return 'blocked';
    }
  }
  return 'remote';
}

/**
 * Valida uma URL base de gateway de egress contra SSRF, credenciais embutidas,
 * metadata/link-local e HTTP em texto claro fora de loopback.
 *
 * @param {string} rawUrl
 * @param {{ allowLoopback?: boolean }} [options]
 * @returns {string | null}
 */
export function validateOutboundGatewayUrl(rawUrl, options = {}) {
  const { allowLoopback = false } = options || {};
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  if (!parsed.hostname) return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash) return null;

  const hostClass = classifyOutboundHost(parsed.hostname);
  if (hostClass === 'blocked') return null;
  if (hostClass === 'loopback') {
    if (!allowLoopback) return null;
  } else if (parsed.protocol !== 'https:') {
    return null;
  }

  return parsed.toString().replace(/\/+$/, '');
}

/**
 * Lê o corpo textual de uma resposta HTTP upstream com limite rígido de bytes.
 * Cancela o stream e lança erro com status 502 caso o teto seja excedido.
 *
 * @param {Response} response
 * @param {number} maxBytes
 * @returns {Promise<string>}
 */
export async function readBoundedResponseText(response, maxBytes) {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw Object.assign(new Error('Limite de bytes inválido para leitura upstream.'), {
      code: 'INVALID_UPSTREAM_LIMIT',
      status: 502,
    });
  }
  const declaredLength = response.headers?.get?.('content-length');
  if (declaredLength !== null && declaredLength !== undefined && declaredLength.trim() !== '') {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      await response.body?.cancel?.().catch(() => {});
      throw Object.assign(
        new Error(`Resposta upstream excede o limite de ${maxBytes} bytes.`),
        { code: 'UPSTREAM_BODY_TOO_LARGE', status: 502 },
      );
    }
  }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.byteLength;
    if (totalBytes > maxBytes) {
      await reader.cancel().catch(() => {});
      throw Object.assign(
        new Error(`Resposta upstream excede o limite de ${maxBytes} bytes.`),
        { code: 'UPSTREAM_BODY_TOO_LARGE', status: 502 },
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
function extractLoginContext(request) {
  const forwardedFor = request.headers.get('x-forwarded-for') || '';
  const firstForwarded = forwardedFor.split(',')[0]?.trim() || '';
  const ip = firstForwarded || (request.headers.get('x-real-ip') || '').trim() || null;
  const userAgent = (request.headers.get('user-agent') || '').trim() || null;
  const reqOrigin = (request.headers.get('origin') || '').trim() || null;
  return { ip, userAgent, origin: reqOrigin };
}
const USF_NORMATIVE_FIELDS = Object.freeze({
  ui_authority: 'Sem autoridade de segurança',
  authority_engine: 'USF-FND-003',
  freeze_gate: 'NOT_AUTHORIZED',
  original_rc4_source_127ed848: 'NOT_RECOVERED',
});

function buildUsfErrorPayload(status, code, message, extra = {}) {
  return {
    error: message,
    code,
    status,
    ...extra,
    ...USF_NORMATIVE_FIELDS,
  };
}

function recordUsfSubmissionRejected({ request, status, reason, user = null }) {
  const auditEvent = {
    event: 'usf_submission_rejected',
    route: 'usf',
    method: 'POST',
    status,
    code: 'TARGET_AUTH_REJECTED',
    tau: 'INVALID',
    dispatched: false,
    reason,
    actorId: user?.id ?? null,
    actorRole: user?.role ?? null,
    clientIp: extractClientIp(request),
    ...USF_NORMATIVE_FIELDS,
    timestamp: new Date().toISOString(),
  };
  try {
    appendEvent(user?.id || 'anonymous', 'usf_submission_rejected', 'usf:submission', auditEvent);
  } catch {
    // Em ambientes sem banco inicializado, mantém a trilha estruturada em stdout sem vazar segredos.
  }
  process.stdout.write(`${JSON.stringify({ level: 'warn', ...auditEvent })}\n`);
  return auditEvent;
}

function recordUsfAccessDenied({ request, status, code, reason, user = null }) {
  const auditEvent = {
    event: 'usf_snapshot_access_denied',
    route: 'usf/snapshot',
    method: 'GET',
    status,
    code,
    reason,
    actorId: user?.id ?? null,
    actorRole: user?.role ?? null,
    clientIp: extractClientIp(request),
    ...USF_NORMATIVE_FIELDS,
    timestamp: new Date().toISOString(),
  };
  try {
    appendEvent(user?.id || 'anonymous', 'usf_snapshot_access_denied', 'usf:snapshot', auditEvent);
  } catch {
    // Em ambientes sem banco inicializado, mantém a trilha estruturada em stdout sem vazar segredos.
  }
  process.stdout.write(`${JSON.stringify({ level: 'warn', ...auditEvent })}\n`);
  return auditEvent;
}

/**
 * Lê o corpo JSON de uma requisição HTTP em streaming com limite rígido de bytes,
 * checagem prévia de Content-Length e parsing estrito F0.1 (rejeitando chaves
 * duplicadas, colisões NFC/NFD, UTF-8 inválido e conteúdo excedente).
 *
 * @param {Request} request
 * @param {number} [maxBytes=262144]
 * @returns {Promise<Record<string, unknown>>}
 */
export async function readBoundedJsonBody(request, maxBytes = 262144) {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw Object.assign(new Fault(400, 'Limite de bytes inválido.'), {
      code: 'INVALID_BODY_LIMIT',
    });
  }
  const contentType = request?.headers?.get?.('content-type')?.split(';')[0]?.trim().toLowerCase();
  demand(contentType === 'application/json', 415, 'Envie JSON.');
  const maxKib = Math.max(1, Math.round(maxBytes / 1024));
  const declaredLength = request?.headers?.get?.('content-length');
  if (typeof declaredLength === 'string') {
    const trimmed = declaredLength.trim();
    if (/^\d+$/.test(trimmed) && Number(trimmed) > maxBytes) {
      await request.body?.cancel?.().catch(() => {});
      throw Object.assign(new Fault(413, `Requisição maior que ${maxKib} KiB.`), {
        code: 'PAYLOAD_TOO_LARGE',
      });
    }
  }
  const reader = request?.body?.getReader?.();
  if (!reader) {
    throw Object.assign(new Fault(400, 'Corpo ausente.'), {
      code: 'MISSING_BODY',
    });
  }
  const chunks = [];
  let totalBytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const chunk = value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw Object.assign(new Fault(413, `Requisição maior que ${maxKib} KiB.`), {
          code: 'PAYLOAD_TOO_LARGE',
        });
      }
      chunks.push(chunk);
    }
  } catch (cause) {
    if (cause instanceof Fault) throw cause;
    await reader.cancel().catch(() => {});
    throw Object.assign(new Fault(400, 'JSON inválido.'), {
      code: 'INVALID_JSON',
    });
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignora caso o reader já tenha sido liberado/cancelado
    }
  }
  let value;
  try {
    value = parseStrictUsfAgiJson(Buffer.concat(chunks));
  } catch {
    throw Object.assign(new Fault(400, 'JSON inválido.'), {
      code: 'INVALID_JSON',
    });
  }
  demand(value && typeof value === 'object' && !Array.isArray(value), 400, 'Envie um objeto JSON.');
  return value;
}

function json(value, status = 200, headers = {}) { return Response.json(value, { status, headers: { ...SECURITY_HEADERS, ...headers } }); }
async function body(request, maxBytes = 262144) {
  return readBoundedJsonBody(request, maxBytes);
}
async function dispatch(request, segments = []) {
  try {
    const path = segments.join('/'), method = request.method;
    demand(['GET', 'POST', 'PUT', 'DELETE'].includes(method), 405, 'Método não permitido.');
    if (path === 'metrics' && method === 'GET' && metricsAuthorized(request)) return metricsResponse();
    if (path === 'billing/webhook' && method === 'POST') return json(await stripeWebhook(request));
    if (method !== 'GET') {
      const rawOrigin = request.headers.get('origin') || '';
      demand(!/[\r\n\0]/.test(rawOrigin) && allowedOrigins().has(rawOrigin.replace(/\/$/, '')), 403, 'Origem inválida. Reabra o endereço local configurado.');
    }
    if (path === 'ready' && method === 'GET') {
      const ready = !(process.env.ARKHE_DRAIN_FILE && existsSync(process.env.ARKHE_DRAIN_FILE)) && readiness();
      return json({ status: ready ? 'ready' : 'not-ready' }, ready ? 200 : 503);
    }
    if (path === 'health' && method === 'GET') return json({ status: 'ok', service: 'arkhe-intra', authority: false });
    const rateDecision = checkApiRateLimit({ request, path, method });
    if (!rateDecision.allowed) {
      if (path === 'usf/snapshot' && method === 'GET') {
        const caller = session(cookie(request)) || null;
        recordUsfAccessDenied({
          request,
          status: 429,
          code: 'USF_RATE_LIMITED',
          reason: 'rate_limited',
          user: caller,
        });
        return json(
          buildUsfErrorPayload(429, 'USF_RATE_LIMITED', rateDecision.message, {
            retryAfterSeconds: rateDecision.retryAfterSeconds,
          }),
          429,
          buildRateLimitHeaders(rateDecision),
        );
      }
      return json(
        {
          error: rateDecision.message,
          code: rateDecision.code,
          retryAfterSeconds: rateDecision.retryAfterSeconds,
        },
        429,
        buildRateLimitHeaders(rateDecision),
      );
    }
    if (path === 'registration/invitation' && method === 'POST') return json(inspectInvitation(await body(request)));
    if (path === 'registration' && method === 'POST') return json(await requestCredential(await body(request)), 202);
    if (path === 'recovery/inspect' && method === 'POST') return json(inspectRecovery(await body(request)));
    if (path === 'recovery/request' && method === 'POST') return json(await submitRecovery(await body(request)), 202);
    if (path === 'login' && method === 'POST') {
      const data = await body(request);
      demand(typeof data.email === 'string' && data.email.length <= 254 && typeof data.password === 'string' && data.password.length <= 256, 400, 'Credenciais inválidas.');
      demand(data.totpCode === undefined || data.totpCode === null || (typeof data.totpCode === 'string' && data.totpCode.length <= 16), 400, 'Código 2FA (TOTP) inválido.');
      const accountLimit = checkLoginAccountRateLimit(request, data.email);
      if (!accountLimit.allowed) {
        return json(
          {
            error: accountLimit.message,
            code: accountLimit.code,
            retryAfterSeconds: accountLimit.retryAfterSeconds,
          },
          429,
          buildRateLimitHeaders(accountLimit),
        );
      }
      const turnstileToken = typeof data.turnstileToken === 'string'
        ? data.turnstileToken
        : typeof data['cf-turnstile-response'] === 'string'
          ? data['cf-turnstile-response']
          : undefined;
      const turnstile = await verifyLoginTurnstile(request, turnstileToken);
      if (!turnstile.ok) {
        return json({ error: turnstile.message, code: turnstile.code }, turnstile.status);
      }
      const result = await login(data.email, data.password, {
        totpCode: typeof data.totpCode === 'string' ? data.totpCode : undefined,
        context: extractLoginContext(request),
        policy: { trustedOrigins: [...allowedOrigins()] },
      });
      return json(result.user, 200, { 'Set-Cookie': `arkhe_session=${result.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${cookieDomainAttr()}${origin().startsWith('https:') ? '; Secure' : ''}` });
    }
    const user = session(cookie(request));
    if (!user && path === 'usf/snapshot' && method === 'GET') {
      recordUsfAccessDenied({
        request,
        status: 401,
        code: 'USF_UNAUTHENTICATED',
        reason: 'unauthenticated',
        user: null,
      });
    }
    demand(user, 401, 'Entre com sua conta para continuar.');
    if (path === 'billing' && method === 'GET') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingState());
    }
    if (path === 'billing/plans' && method === 'GET') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingPlans());
    }
    if (path === 'billing/usage' && method === 'GET') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingUsage(new URL(request.url).searchParams));
    }
    if (path === 'billing/invoices' && method === 'GET') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingInvoices(new URL(request.url).searchParams));
    }
    if (path === 'billing/alerts' && method === 'GET') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingAlerts());
    }
    if (path === 'billing/alerts' && method === 'PUT') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await saveBillingAlerts(await body(request), user));
    }
    if (segments[0] === 'billing' && segments.length === 2 && method === 'POST') {
      demand(user.role === 'owner', 403, 'Faturamento exige governança.');
      return json(await billingAction(segments[1], await body(request), user, origin()));
    }
    if (path === 'metrics' && method === 'GET') { demand(user.role === 'owner', 403, 'Métricas exigem governança.'); return metricsResponse(); }
    if (path === 'me' && method === 'GET') return json(user);
    if (path === 'security/totp' && method === 'GET') return json(getTotpStatus(user.id));
    if (path === 'security/totp/setup' && method === 'POST') {
      const payload = request.headers.get('content-type')?.startsWith('application/json') ? await body(request) : {};
      return json(beginTotpSetup(user, payload), 201);
    }
    if (path === 'security/totp/enable' && method === 'POST') {
      const data = await body(request);
      demand(typeof data.code === 'string' && data.code.length <= 16, 400, 'Código 2FA (TOTP) inválido.');
      return json(confirmTotpSetup(user, data.code));
    }
    if (path === 'security/totp/disable' && method === 'POST') {
      const data = await body(request);
      demand(typeof data.code === 'string' && data.code.length <= 16, 400, 'Código 2FA (TOTP) inválido.');
      return json(disableTotp(user, data.code));
    }
    if (path === 'security/alerts' && method === 'GET') {
      const rawLimit = new URL(request.url).searchParams.get('limit');
      let limit = 25;
      if (rawLimit !== null) {
        demand(/^\d+$/.test(rawLimit), 400, 'Parâmetro limit inválido.');
        limit = Number(rawLimit);
        demand(limit >= 1 && limit <= 100, 400, 'Parâmetro limit fora do intervalo permitido.');
      }
      return json({ alerts: listSecurityAlerts(user, { limit }) });
    }
    if (path === 'govtech' && method === 'GET') {
      const searchParams = new URL(request.url).searchParams;
      const rawCaseLimit = searchParams.get('caseLimit') ?? searchParams.get('limit');
      const rawJournalLimit = searchParams.get('journalLimit');
      const rawBeforeRowid = searchParams.get('beforeRowid');
      const options = {};
      if (rawCaseLimit !== null) options.caseLimit = rawCaseLimit;
      if (rawJournalLimit !== null) options.journalLimit = rawJournalLimit;
      if (rawBeforeRowid !== null) {
        demand(/^\d+$/.test(rawBeforeRowid), 400, 'Parâmetro beforeRowid inválido.');
        options.beforeRowid = rawBeforeRowid;
      }
      return json(govState(user, options));
    }
    if (path === 'govtech/cases' && method === 'POST') return json(govCreate(user, await body(request)), 201);
    if (path === 'govtech/settings' && method === 'POST') return json(govSettings(user, await body(request)));
    if (path === 'govtech/pilot' && method === 'POST') return json(govPilot(user, await body(request)));
    if (segments[0] === 'govtech' && segments[1] === 'cases' && /^[a-f0-9-]{36}$/.test(segments[2] || '')) {
      if (segments.length === 3 && method === 'GET') return json(govRead(user, segments[2]));
      if (segments.length === 4) {
        if (segments[3] === 'challenge' && method === 'GET') return json(govChallenge(user, segments[2]));
        if (segments[3] === 'action' && method === 'POST') return json(await govAction(user, segments[2], await body(request)));
        if (segments[3] === 'verify' && method === 'GET') return json(govVerifyReceipt(user, segments[2]));
        if (segments[3] === 'export' && method === 'GET') return json(govExport(user, segments[2]), 200, { 'Content-Disposition': `attachment; filename="arkhe-govtech-${segments[2]}.json"` });
      }
    }
    if (path === 'enterprise/receipts/policy' && method === 'GET') return json(pixPolicy(user));
    if (path === 'enterprise/receipts/verify' && method === 'POST') return json(await evaluatePixReceipt(user, await body(request)));
    if (path === 'enterprise' && method === 'GET') return json(enterpriseState(user));
    if (path === 'enterprise/verify' && method === 'GET') return json(verifyEnterpriseProfileReceipt(user));
    if (path === 'enterprise/personas' && method === 'POST') return json(savePersonas(user, await body(request)));
    if (path === 'enterprise/preview' && method === 'POST') return json(previewEnterprise(user, await body(request), request.headers.get('idempotency-key') ?? undefined));
    if (path === 'enterprise/representation/challenge' && method === 'POST') return json(representationChallenge(user, await body(request)));
    if (path === 'enterprise/representation/record' && method === 'POST') return json(await recordRepresentation(user, await body(request)), 201);
    if (path === 'enterprise/commit' && method === 'POST') return json(await commitEnterprise(user, await body(request)), 201);
    if (path === 'evaluations' && method === 'GET') return json(evaluationOverview(user));
    if (path === 'evaluations/studies' && method === 'POST') return json(await createStudy(user,await body(request)),202);
    if (path === 'evaluations/cycles' && method === 'POST') return json(await createCycle(user,await body(request)),202);
    if (path === 'evaluations/replay' && method === 'POST') return json(await replayBaseline(user,await body(request)));
    if (path === 'evaluations/challenge' && method === 'POST') return json(evaluationChallenge(user,await body(request)));
    if (path === 'evaluations/decide' && method === 'POST') return json(decideEvaluation(user,await body(request)));
    if (path === 'evaluations/roleplay' && method === 'GET') return json(roleplayOverview(user));
    if (path === 'evaluations/roleplay/metrics' && method === 'GET') return json(roleplayMetricsReport(user));
    if (path === 'evaluations/roleplay/chain' && method === 'GET') return json(roleplayChainStatus(user));
    if (path === 'evaluations/roleplay/eligibility' && method === 'GET') return json(roleplayEligibilityCheck(user, new URL(request.url).searchParams));
    if (path === 'evaluations/roleplay/manifest/challenge' && method === 'POST') return json(roleplayManifestChallenge(user, await body(request, MAX_ROLEPLAY_BODY_BYTES)));
    if (path === 'evaluations/roleplay/manifests' && method === 'POST') return json(registerSignedScenarioManifest(user, await body(request, MAX_ROLEPLAY_BODY_BYTES)), 201);
    if (path === 'evaluations/roleplay/evaluate' && method === 'POST') return json(evaluateRoleplayN1(user, await body(request, MAX_ROLEPLAY_BODY_BYTES)));
    if (path === 'evaluations/roleplay/verify' && method === 'POST') return json(verifyRoleplayReceipt(user, await body(request, MAX_ROLEPLAY_BODY_BYTES)));
    if (segments[0] === 'evaluations' && segments[1] === 'studies' && /^[a-f0-9-]{36}$/.test(segments[2] || '') && segments.length === 3 && method === 'GET') return json(readEvaluation(user,segments[2]),200,{'Content-Disposition':`attachment; filename="arkhe-evaluation-${segments[2]}.json"`});
    if (path === 'development' && method === 'GET') return json(developmentOverview(user));
    if (path === 'development/catalog' && method === 'GET') {
      const { body: payload, etag } = developmentCatalog(user);
      const headers = {
        ...SECURITY_HEADERS,
        'Cache-Control': DEVELOPMENT_CATALOG_CACHE_CONTROL,
        ETag: etag,
        Vary: 'Cookie',
      };
      if (etagMatches(request.headers.get('if-none-match'), etag)) {
        return new Response(null, { status: 304, headers });
      }
      return new Response(payload, {
        status: 200,
        headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8' },
      });
    }
    if (path === 'usf' && method === 'POST') {
      const payload = await body(request);
      try {
        return json(submitUsfExecution(user, payload), 202);
      } catch (err) {
        const status = err?.status === 422 ? 422 : 403;
        const reason =
          typeof err?.reason === 'string' && err.reason.trim()
            ? err.reason
            : 'invalid_backend_tau_signature';
        const message =
          typeof err?.message === 'string' && err.message.trim()
            ? err.message
            : 'Assinatura criptográfica backend de τ rejeitada em modo fail-closed (TARGET_AUTH_REJECTED).';
        recordUsfSubmissionRejected({
          request,
          status,
          reason,
          user,
        });
        return json(
          buildUsfErrorPayload(status, 'TARGET_AUTH_REJECTED', message, {
            schema_version: 'usf.execution-submission.v1',
            tau: 'INVALID',
            dispatched: false,
            dispatchCountDelta: 0,
            reason,
          }),
          status,
        );
      }
    }
    if (path === 'usf') {
      return json(
        buildUsfErrorPayload(405, 'USF_METHOD_NOT_ALLOWED', 'Método não permitido em /api/usf. Use POST.'),
        405,
        { Allow: 'POST' },
      );
    }
    if (path === 'usf/snapshot' && method === 'GET') {
      try {
        return json(usfRepositorySnapshot(user));
      } catch (err) {
        if (err?.status === 403) {
          const reason = err.reason === 'invalid_schema_path' ? 'invalid_schema_path' : 'non_owner';
          recordUsfAccessDenied({
            request,
            status: 403,
            code: 'USF_FORBIDDEN',
            reason,
            user,
          });
          return json(
            buildUsfErrorPayload(
              403,
              'USF_FORBIDDEN',
              err.message || 'O snapshot USF P7 exige governança (perfil owner).',
            ),
            403,
          );
        }
        const message =
          err?.status === 503 && typeof err.message === 'string' && err.message.trim()
            ? err.message
            : 'Snapshot USF P7 temporariamente indisponível em modo fail-closed.';
        return json(buildUsfErrorPayload(503, 'USF_SNAPSHOT_UNAVAILABLE', message), 503);
      }
    }
    if (path === 'development/runs' && method === 'POST') return json(await startRun(user, await body(request)), 202);
    if (segments[0] === 'development' && segments[1] === 'runs' && /^[a-f0-9-]{36}$/.test(segments[2] || '')) {
      const id = segments[2];
      if (segments.length === 4 && segments[3] === 'preview' && method === 'GET') return json(await previewStatus(user,id));
      if (segments.length === 4 && segments[3] === 'preview-challenge' && method === 'GET') return json(await previewChallenge(user,id));
      if (segments.length === 4 && segments[3] === 'preview-approve' && method === 'POST') return json(await approvePreview(user,id,await body(request)),202);
      if (segments.length === 3 && method === 'GET') return json(readRun(user, id));
      if (segments.length === 4 && segments[3] === 'challenge' && method === 'GET') return json(reviewChallenge(user, id));
      if (segments.length === 4 && segments[3] === 'approve' && method === 'POST') return json(decideRun(user, id, await body(request)));
      if (segments.length === 4 && segments[3] === 'reject' && method === 'POST') return json(rejectRun(user, id));
      if (segments.length === 4 && segments[3] === 'halt' && method === 'POST') return json(await haltRun(user, id));
    }
    if (path === 'accounts' && method === 'GET') return json(accountOverview(user));
    if (segments[0] === 'accounts' && segments.length === 3 && method === 'POST') {
      if (segments[2] === 'challenge') return json(accountChallenge(user,segments[1],await body(request)));
      if (segments[2] === 'execute') return json(executeAccountAction(user,segments[1],await body(request)));
    }
    if (path === 'credentials/me' && method === 'GET') return json({ ...user, fingerprint: keyFingerprint(user.publicKey), status: 'active' });
    if (path === 'credentials/tokens/config' && method === 'GET') return json(apiTokensConfig());
    if (path === 'credentials/tokens' && method === 'GET') {
      const result = await listCallerTokens(user);
      return json(result, result.httpStatus);
    }
    if (path === 'credentials/tokens' && method === 'POST') return json(await mintApiToken(user, await body(request)), 201);
    if (path === 'credentials/tokens/revoke' && method === 'POST') return json(await revokeApiToken(user, await body(request)));
    if (segments[0] === 'credentials' && segments[1] === 'api-keys') {
      demand(user.role === 'owner', 403, 'Chaves de API exigem governança.');
      if (segments.length === 2 && method === 'GET') {
        return json({ keys: listApiKeys(user), secretProvider: getApiKeySecretProviderStatus() });
      }
      if (segments.length === 2 && method === 'POST') {
        return json(await createApiKeyWithSecretSync(user, await body(request)), 201);
      }
      if (/^[a-f0-9-]{36}$/.test(segments[2] || '')) {
        if (segments.length === 4 && segments[3] === 'rotate' && method === 'POST') {
          return json(await rotateApiKeyWithSecretSync(user, segments[2], request.headers.get('content-type')?.startsWith('application/json') ? await body(request) : {}));
        }
        if (segments.length === 3 && method === 'DELETE') {
          return json(await revokeApiKeyWithSecretSync(user, segments[2]));
        }
      }
    }
    if (path === 'team/members' && method === 'GET') return json(listTeamMembers(user, new URL(request.url).searchParams));
    if (segments[0] === 'team' && segments[1] === 'members' && segments.length === 4 && method === 'POST') {
      if (segments[3] === 'role-challenge') return json(roleChangeChallenge(user, segments[2], await body(request)));
      if (segments[3] === 'role') return json(executeRoleChange(user, segments[2], await body(request)));
    }
    if (path === 'team/invitations' && method === 'GET') return json(listTeamInvitations(user, new URL(request.url).searchParams));
    if (path === 'team/invitations/batch' && method === 'POST') return json(createBatchInvitations(user, await body(request)), 201);
    if (segments[0] === 'team' && segments[1] === 'invitations' && /^[a-f0-9-]{36}$/.test(segments[2] || '') && segments.length === 3 && method === 'DELETE') {
      return json(revokeInvitation(user, segments[2]));
    }
    if (path === 'credentials' && method === 'GET') return json(credentialOverview(user));
    if (path === 'credentials/invitations' && method === 'POST') return json(createInvitation(user, await body(request)), 201);
    if (segments[0] === 'credentials' && segments[1] === 'invitations' && /^[a-f0-9-]{36}$/.test(segments[2] || '') && segments.length === 3 && method === 'DELETE') {
      return json(revokeCredentialInvitation(user, segments[2]));
    }
    if (path === 'credentials/trust' && method === 'GET') {
      const version = new URL(request.url).searchParams.get('version') === 'v1' ? 'v1' : 'v2';
      return json(exportTrust(user, version), 200, { 'Content-Disposition': `attachment; filename="arkhe-trust-${version}.json"` });
    }
    if (segments[0] === 'credentials' && segments[1] === 'requests' && /^[a-f0-9-]{36}$/.test(segments[2] || '') && segments.length === 4) {
      if (segments[3] === 'challenge' && method === 'GET') return json(approvalChallenge(user, segments[2]));
      if (segments[3] === 'approve' && method === 'POST') return json(approveCredential(user, segments[2], await body(request)));
      if (segments[3] === 'reject' && method === 'POST') return json(rejectCredential(user, segments[2]));
    }
    if (path === 'logout' && method === 'POST') { logout(cookie(request)); return json({ ok: true }, 200, { 'Set-Cookie': `arkhe_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${cookieDomainAttr()}` }); }
    if (path === 'dashboard' && method === 'GET') {
      const params = new URL(request.url).searchParams;
      const mode = params.get('mode');
      demand(mode === null || mode === 'status', 400, 'Parâmetro mode inválido.');
      const rawLimit = params.get('limit');
      let limit;
      if (rawLimit !== null) {
        demand(/^\d+$/.test(rawLimit), 400, 'Parâmetro limit inválido.');
        limit = Number(rawLimit);
        demand(limit >= 1 && limit <= 100, 400, 'Parâmetro limit fora do intervalo permitido.');
      }
      return json(summary(user, { ...(mode ? { mode } : {}), ...(limit !== undefined ? { limit } : {}) }));
    }
    if (path === 'audit' && method === 'GET') return json(queryAudit(user, new URL(request.url).searchParams));
    if (path === 'audit/export' && method === 'GET') return exportAudit(user, new URL(request.url).searchParams);
    if (path === 'audit/exports' && method === 'GET') {
      const limit = new URL(request.url).searchParams.get('limit');
      return json(listAuditExportJobs(user, limit ? { limit } : {}));
    }
    if (path === 'audit/exports' && method === 'POST') {
      return json(createAuditExportJob(user, await body(request)), 202);
    }
    if (segments[0] === 'audit' && segments[1] === 'exports' && /^[a-f0-9-]{36}$/.test(segments[2] || '')) {
      const id = segments[2];
      if (segments.length === 3 && method === 'GET') return json(getAuditExportJob(user, id));
      if (segments.length === 4 && segments[3] === 'sign' && method === 'POST') {
        return json(signAuditExportJob(user, id, await body(request)));
      }
      if (segments.length === 4 && segments[3] === 'retry' && method === 'POST') {
        return json(retryAuditExportJob(user, id), 202);
      }
      if (segments.length === 4 && segments[3] === 'download' && method === 'GET') {
        const artifact = readAuditExportDownload(user, id);
        return new Response(artifact.body, {
          status: 200,
          headers: {
            ...SECURITY_HEADERS,
            'Content-Type': artifact.contentType,
            'Content-Disposition': `attachment; filename="${artifact.fileName}"`,
          },
        });
      }
    }
    if (path === 'assistant' && method === 'GET') {
      const reqUrl = new URL(request.url);
      if (reqUrl.searchParams.get('health') === '1') {
        const runtime = reqUrl.searchParams.get('runtime');
        if (runtime !== 'bitllm-local-7778' && runtime !== 'ollama-local') {
          throw new Fault(400, 'Runtime inválido. Selecione bitllm-local-7778 ou ollama-local.');
        }
        const endpointUrl =
          runtime === 'bitllm-local-7778'
            ? 'http://127.0.0.1:7778/health'
            : 'http://127.0.0.1:11434/api/tags';
        const checkedAtUtc = new Date().toISOString();
        const probeController = new AbortController();
        const probeTimer = setTimeout(() => probeController.abort(), 1500);
        try {
          const probeRes = await fetch(endpointUrl, {
            method: 'GET',
            cache: 'no-store',
            signal: probeController.signal,
          });
          clearTimeout(probeTimer);
          return json({
            runtime,
            healthy: probeRes.ok,
            endpointUrl,
            checkedAtUtc,
            detailPtBr: probeRes.ok
              ? `Runtime local saudável em ${endpointUrl}.`
              : `Health check recusado (HTTP ${probeRes.status}) em ${endpointUrl}.`,
          });
        } catch {
          clearTimeout(probeTimer);
          return json({
            runtime,
            healthy: false,
            endpointUrl,
            checkedAtUtc,
            detailPtBr: `Runtime local indisponível em ${endpointUrl} (fail-closed).`,
          });
        }
      }
      throw new Fault(404, 'Rota não encontrada.');
    }
    if (path === 'assistant' && method === 'POST') {
      const payload = await body(request);
      const wantsSse =
        request.headers.get('accept')?.includes('text/event-stream') || payload.stream === true;
      if (wantsSse) {
        const runtime = payload.runtime;
        if (runtime !== 'bitllm-local-7778' && runtime !== 'ollama-local') {
          throw new Fault(400, 'Seleção explícita de runtime local obrigatória (bitllm-local-7778 ou ollama-local).');
        }
        const encoder = new TextEncoder();
        const formatSse = (event) => encoder.encode(`data: ${JSON.stringify(event)}\n\n`);
        if (runtime === 'bitllm-local-7778') {
          const upstream = await fetch('http://127.0.0.1:7778/v1/cognitive/stream', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
            body: JSON.stringify({ prompt: payload.prompt, runtime }),
            signal: request.signal,
          });
          if (!upstream.ok || !upstream.body) {
            throw new Fault(502, `BitLLM local (127.0.0.1:7778) indisponível (HTTP ${upstream.status}).`);
          }
          return new Response(upstream.body, {
            status: 200,
            headers: {
              ...SECURITY_HEADERS,
              'Content-Type': 'text/event-stream; charset=utf-8',
              'Cache-Control': 'no-store',
            },
          });
        }
        const stream = new ReadableStream({
          async start(controller) {
            try {
              const result = await askOllama(payload.prompt, { signal: request.signal });
              const nowUtc = new Date().toISOString();
              controller.enqueue(
                formatSse({
                  schema: 'arkhe.cognitive_stream.v1',
                  runtime: 'ollama-local',
                  type: 'reasoning_delta',
                  delta: 'Inferência local executada sob disciplina epistêmica ACAL (UNTRUSTED_PROPOSAL).',
                  seq: 1,
                  timestamp_utc: nowUtc,
                }),
              );
              controller.enqueue(
                formatSse({
                  schema: 'arkhe.cognitive_stream.v1',
                  runtime: 'ollama-local',
                  type: 'output_delta',
                  delta: result.answer,
                  seq: 2,
                  timestamp_utc: nowUtc,
                }),
              );
              controller.enqueue(encoder.encode('data: [DONE]\n\n'));
              controller.close();
            } catch (error) {
              if (error?.message === 'provider_aborted' || request.signal?.aborted) {
                controller.close();
                return;
              }
              controller.error(error);
            }
          },
        });
        return new Response(stream, {
          status: 200,
          headers: {
            ...SECURITY_HEADERS,
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        });
      }
      const runtime = payload.runtime ?? 'ollama';
      if (runtime !== 'ollama' && runtime !== 'bitllm') {
        throw new Fault(400, 'Runtime de inferência inválido. Selecione BitLLM ou Ollama.');
      }
      try {
        if (runtime === 'bitllm') {
          return json(await askBitLlm(payload.prompt, { signal: request.signal }));
        }
        return json(await askOllama(payload.prompt, { signal: request.signal }));
      } catch (error) {
        if (error?.message === 'provider_aborted' || request.signal?.aborted) {
          return json({ error: 'Requisição cancelada pelo cliente.', aborted: true }, 499);
        }
        throw error;
      }
    }
    if (path === 'documents' && method === 'POST') return json(createDocument(user, await body(request)), 201);
    if (segments[0] === 'documents' && /^[a-f0-9-]{36}$/.test(segments[1] || '')) {
      const id = segments[1];
      if (segments.length === 2 && method === 'GET') return json(readDocument(user, id));
      if (segments.length === 2 && method === 'PUT') return json(updateDocument(user, id, await body(request)));
      if (segments.length === 3) {
        readDocument(user, id);
        if (segments[2] === 'verify' && method === 'GET') return json(await verifyDocument(id));
        if (segments[2] === 'export' && method === 'GET') return json({...exportDocument(id), nativeDrafts: nativeDraftRecords(id)}, 200, { 'Content-Disposition': `attachment; filename="arkhe-${id}.json"` });
        if (segments[2] === 'native-draft' && method === 'GET') return json(nativeDraftStatus(user,id));
        if (segments[2] === 'native-draft' && method === 'POST') return json(await registerNativeDraft(user,id));
        if (segments[2] === 'challenge' && method === 'POST') {
          const data = await body(request);
          return json(challenge(user, id, data.action, { reason: data.reason }));
        }
        if (segments[2] === 'transition' && method === 'POST') return json(await transition(user, id, await body(request)));
        if (segments[2] === 'publish' && method === 'POST') return json(await publish(user, id));
        if (segments[2] === 'reconcile' && method === 'POST') return json(reconcile(user, id, await body(request)));
      }
    }
    throw new Fault(404, 'Rota não encontrada.');
  } catch (error) {
    if (error.status) {
      const payload = { error: error.message };
      if (typeof error.code === 'string' && error.code) payload.code = error.code;
      if (error.totpRequired === true) payload.totpRequired = true;
      const extraHeaders = error.status === 429
        ? { 'Retry-After': String(Math.max(1, Number(error.retryAfterSeconds) || 900)) }
        : {};
      return json(payload, error.status, extraHeaders);
    }
    // Do not expose command stderr, filesystem paths, credentials or server stacks.
    // The outer request observer logs a bounded route and status only.
    return json({ error: 'Serviço indisponível. Consulte a configuração e os logs locais antes de tentar novamente.' }, 503);
  }
}

export async function handle(request, segments = []) {
  const started = performance.now();
  const response = await dispatch(request, segments);
  observeRequest({route:operationRoute(segments),method:request.method,status:response.status,duration:(performance.now()-started)/1000});
  return response;
}
