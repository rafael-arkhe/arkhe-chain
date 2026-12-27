import { createHmac, timingSafeEqual, createHash } from 'node:crypto';
import { db, transaction, runSchemaInitOnce } from './store.mjs';
import {
  DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
  INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES,
  purgeExpiredBillingOperationalRecords as purgeExpiredBillingOperationalRecordsCore,
} from './lgpd-retention.mjs';

export {
  DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
  INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES,
};

function check(ok, status, message) {
  if (!ok) throw Object.assign(new Error(message), { status });
}

/**
 * Sanitiza uma URL externa exigindo esquema http(s): válido (fail-closed).
 * Rejeita caracteres de controle e esquemas perigosos (javascript:, data:, file:, etc.).
 * @param {unknown} raw
 * @returns {string | null}
 */
export function sanitizeHttpUrl(raw) {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }
  return parsed.toString();
}

export const MAX_UPSTREAM_RESPONSE_BYTES = 1_048_576;

function isBlockedMetadataOrLinkLocalHost(rawHost) {
  const host = String(rawHost || '').trim().replace(/\.+$/, '').toLowerCase();
  if (!host) return true;
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data'
  ) {
    return true;
  }
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      return isBlockedMetadataOrLinkLocalHost(mapped);
    }
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isBlockedMetadataOrLinkLocalHost(ipv4);
      }
    }
    return true;
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 169 && b === 254) return true;
    return false;
  }
  if (ip.includes(':')) {
    if (ip === 'fd00:ec2::254') return true;
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (Number.isFinite(firstHextet) && (firstHextet & 0xffc0) === 0xfe80) {
      return true;
    }
  }
  return false;
}

/**
 * Valida uma URL base de egresso upstream com proteção anti-SSRF, bloqueando
 * credenciais embutidas, query/fragment, metadados/link-local e HTTP fora de loopback.
 * @param {unknown} raw
 * @param {string} [label]
 * @returns {string}
 */
export function validateUpstreamBaseUrl(raw, label = 'ARKHE_BILLING_GATEWAY_URL') {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  check(
    Boolean(trimmed) && !/[\x00-\x1f\x7f]/.test(trimmed),
    503,
    `Configure ${label} com uma URL válida no servidor.`,
  );
  check(
    !trimmed.includes('?') && !trimmed.includes('#'),
    503,
    `${label} não pode conter query string nem fragmento.`,
  );
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    check(false, 503, `Configure ${label} com uma URL válida no servidor.`);
  }
  check(
    !parsed.username && !parsed.password,
    503,
    `${label} não permite credenciais embutidas na URL.`,
  );
  check(
    !parsed.search && !parsed.hash,
    503,
    `${label} não pode conter query string nem fragmento.`,
  );
  const host = parsed.hostname.replace(/\.+$/, '').toLowerCase();
  check(Boolean(host), 503, `Configure ${label} com um host válido no servidor.`);
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
  check(
    parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopback),
    503,
    `${label} deve usar HTTPS (HTTP permitido apenas para loopback local).`,
  );
  check(
    !isBlockedMetadataOrLinkLocalHost(host),
    503,
    `${label} rejeitada por proteção SSRF (endereço de metadados ou link-local).`,
  );
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

/**
 * Lê um corpo JSON de resposta HTTP impondo teto estrito de bytes e cancelando
 * o stream imediatamente caso o limite seja excedido.
 * @param {Response} response
 * @param {number} [maxBytes]
 * @returns {Promise<any>}
 */
export async function readBoundedJson(response, maxBytes = MAX_UPSTREAM_RESPONSE_BYTES) {
  const contentLength = response?.headers?.get?.('content-length');
  if (contentLength !== null && contentLength !== undefined) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel?.();
      throw Object.assign(
        new Error('Resposta do serviço upstream excedeu o limite máximo permitido.'),
        { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' },
      );
    }
  }
  const reader = response?.body?.getReader?.();
  if (!reader) return null;
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw Object.assign(
        new Error('Resposta do serviço upstream excedeu o limite máximo permitido.'),
        { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' },
      );
    }
    chunks.push(value);
  }
  if (total === 0) return null;
  const text = Buffer.concat(chunks, total).toString('utf8').trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function optionalTenantId() {
  const id = process.env.ARKHE_BILLING_TENANT_ID?.trim();
  return id && /^[a-zA-Z0-9_-]{1,100}$/.test(id) ? id : null;
}

const tenant = () => {
  const id = optionalTenantId();
  check(
    Boolean(id),
    503,
    'Configure ARKHE_BILLING_TENANT_ID no servidor.',
  );
  return id;
};

const PLAN_CATALOG = {
  starter: {
    planTier: 'starter',
    name: 'Starter',
    monthlyBaseMinor: 4900,
    unitPriceMinor: 25,
    includedUnits: 10000,
    currency: 'USD',
  },
  pro: {
    planTier: 'pro',
    name: 'Pro',
    monthlyBaseMinor: 29900,
    unitPriceMinor: 15,
    includedUnits: 100000,
    currency: 'USD',
  },
  enterprise: {
    planTier: 'enterprise',
    name: 'Enterprise Sovereign',
    monthlyBaseMinor: 149900,
    unitPriceMinor: 8,
    includedUnits: 1000000,
    currency: 'USD',
  },
};

const SUMMARY_CACHE_TTL_MS = 60_000;
const SUMMARY_CACHE_MAX = 128;
const summaryCache = new Map();

function cycleKeyFor(date = new Date()) {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

function parseCycleWindow(cycle) {
  const key = cycle ? String(cycle).trim() : cycleKeyFor();
  check(/^\d{4}-(0[1-9]|1[0-2])$/.test(key), 400, 'Formato de ciclo inválido; use AAAA-MM.');
  const [y, m] = key.split('-').map(Number);
  const startMs = Date.UTC(y, m - 1, 1, 0, 0, 0);
  const endMs = Date.UTC(m === 12 ? y + 1 : y, m === 12 ? 0 : m, 1, 0, 0, 0);
  return {
    cycle: key,
    periodStart: Math.floor(startMs / 1000),
    periodEnd: Math.floor(endMs / 1000),
    totalDays: Math.max(1, Math.round((endMs - startMs) / 86_400_000)),
  };
}

function defaultMonthBounds(now = new Date()) {
  const y = now.getUTCFullYear();
  const m = now.getUTCMonth();
  const fromSec = Math.floor(Date.UTC(y, m, 1) / 1000);
  const toSec = Math.floor(Date.UTC(y, m + 1, 1) / 1000);
  return { fromSec, toSec };
}

function parseDateBound(raw, isEnd) {
  const trimmed = String(raw || '').trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const [y, m, d] = trimmed.split('-').map(Number);
    const ms = Date.UTC(y, m - 1, d);
    const checkDate = new Date(ms);
    check(
      checkDate.getUTCFullYear() === y &&
        checkDate.getUTCMonth() === m - 1 &&
        checkDate.getUTCDate() === d,
      400,
      'Data inválida.',
    );
    return Math.floor(ms / 1000) + (isEnd ? 86400 : 0);
  }
  const ms = Date.parse(trimmed);
  check(Number.isFinite(ms), 400, 'Timestamp inválido.');
  return Math.floor(ms / 1000);
}

/**
 * Contrato de inicialização idempotente de schema por conexão SQLite:
 * - Executa DDL (`CREATE TABLE`/`INDEX`) e `PRAGMA table_info` apenas uma vez por
 *   instância `connection`, via `runSchemaInitOnce` (guarda condicionada a `!connection.isTransaction`).
 * - Conexões novas ou chamadas após `ROLLBACK` de transação inicializam o schema normalmente.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection]
 */
export function billingStore(connection = db()) {
  runSchemaInitOnce(connection, 'billing', sql => {
    sql.exec(`CREATE TABLE IF NOT EXISTS tenant_billing (
      tenant_id TEXT PRIMARY KEY, customer_id TEXT UNIQUE NOT NULL,
      subscription_id TEXT, subscription_status TEXT NOT NULL DEFAULT 'incomplete',
      plan_tier TEXT, enterprise_until INTEGER NOT NULL DEFAULT 0, checkout_session_id TEXT);
      CREATE TABLE IF NOT EXISTS billing_events (id TEXT PRIMARY KEY, processed_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS billing_invoices (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
        due_date INTEGER, created INTEGER NOT NULL, valid_until INTEGER NOT NULL DEFAULT 0,
        amount_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'usd',
        hosted_invoice_url TEXT, invoice_pdf_url TEXT,
        settled_at INTEGER, period_start INTEGER, period_end INTEGER);
      CREATE INDEX IF NOT EXISTS idx_billing_invoices_tenant_status_due
        ON billing_invoices (tenant_id, status, due_date, valid_until);
      CREATE INDEX IF NOT EXISTS idx_billing_invoices_tenant_created
        ON billing_invoices (tenant_id, created DESC, id DESC);
      CREATE TABLE IF NOT EXISTS billing_operations (
        id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT, created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS billing_usage_events (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, units INTEGER NOT NULL DEFAULT 0,
        recorded_at INTEGER NOT NULL, stripe_synced INTEGER NOT NULL DEFAULT 1,
        cycle TEXT NOT NULL DEFAULT '', operation_id TEXT NOT NULL DEFAULT '',
        batch_quantity INTEGER NOT NULL DEFAULT 0);
      CREATE INDEX IF NOT EXISTS idx_billing_usage_events_tenant_cycle
        ON billing_usage_events (tenant_id, cycle, recorded_at);
      CREATE INDEX IF NOT EXISTS idx_billing_usage_events_tenant_time
        ON billing_usage_events (tenant_id, recorded_at DESC);
      CREATE TABLE IF NOT EXISTS billing_quota_alerts (
        tenant_id TEXT NOT NULL, threshold_percent INTEGER NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1, channel TEXT NOT NULL DEFAULT 'email',
        destination TEXT NOT NULL DEFAULT '', last_triggered_cycle TEXT, last_triggered_at INTEGER,
        PRIMARY KEY (tenant_id, threshold_percent));
      CREATE TABLE IF NOT EXISTS billing_quota_alert_deliveries (
        idempotency_key TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, cycle TEXT NOT NULL,
        threshold_percent INTEGER NOT NULL, channel TEXT NOT NULL, destination TEXT NOT NULL,
        triggered_at INTEGER NOT NULL, UNIQUE (tenant_id, cycle, threshold_percent));`);

    const invCols = new Set(sql.prepare('PRAGMA table_info(billing_invoices)').all().map(c => c.name));
    if (!invCols.has('amount_minor')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN amount_minor INTEGER NOT NULL DEFAULT 0');
    if (!invCols.has('currency')) sql.exec("ALTER TABLE billing_invoices ADD COLUMN currency TEXT NOT NULL DEFAULT 'usd'");
    if (!invCols.has('hosted_invoice_url')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN hosted_invoice_url TEXT');
    if (!invCols.has('invoice_pdf_url')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN invoice_pdf_url TEXT');
    if (!invCols.has('settled_at')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN settled_at INTEGER');
    if (!invCols.has('period_start')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN period_start INTEGER');
    if (!invCols.has('period_end')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN period_end INTEGER');
    sql.exec(`CREATE INDEX IF NOT EXISTS idx_billing_invoices_tenant_order
        ON billing_invoices (tenant_id, COALESCE(settled_at, created) DESC, id DESC);`);

    const usageCols = new Set(sql.prepare('PRAGMA table_info(billing_usage_events)').all().map(c => c.name));
    if (!usageCols.has('units')) sql.exec('ALTER TABLE billing_usage_events ADD COLUMN units INTEGER NOT NULL DEFAULT 0');
    if (!usageCols.has('stripe_synced')) sql.exec('ALTER TABLE billing_usage_events ADD COLUMN stripe_synced INTEGER NOT NULL DEFAULT 1');
    if (!usageCols.has('cycle')) sql.exec("ALTER TABLE billing_usage_events ADD COLUMN cycle TEXT NOT NULL DEFAULT ''");
    if (!usageCols.has('operation_id')) sql.exec("ALTER TABLE billing_usage_events ADD COLUMN operation_id TEXT NOT NULL DEFAULT ''");
    if (!usageCols.has('batch_quantity')) sql.exec('ALTER TABLE billing_usage_events ADD COLUMN batch_quantity INTEGER NOT NULL DEFAULT 0');
  });

  return connection;
}

/**
 * Gancho de manutenção/purga LGPD para tabelas operacionais SQLite de faturamento
 * (`billing_quota_alert_deliveries`, `billing_events` e `billing_operations`),
 * delegando ao executor canônico com recibo JCS em `lgpd-retention.mjs` e
 * preservando integralmente `billing_invoices`, `tenant_billing` e
 * `billing_usage_events`.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection]
 * @param {import('./lgpd-retention.mjs').IntraBillingOperationalPurgeOptions} [options]
 * @returns {Readonly<import('./lgpd-retention.mjs').IntraBillingOperationalPurgeReceipt>}
 */
export function purgeExpiredBillingOperationalRecords(connection = db(), options = {}) {
  if (!connection || typeof connection.prepare !== 'function') {
    throw new TypeError(
      'FAIL_CLOSED: Conexão SQLite válida é obrigatória para purgeExpiredBillingOperationalRecords.',
    );
  }
  const sql = billingStore(connection);
  return purgeExpiredBillingOperationalRecordsCore(sql, options);
}

export function isBillingEnforced() {
  return process.env.ARKHE_BILLING_ENFORCE === 'true';
}

function rawGatewayUrl() {
  return (
    process.env.ARKHE_BILLING_GATEWAY_URL ||
    process.env.ARKHE_PROVENANCE_MCP_URL ||
    ''
  ).trim();
}

function rawBearerToken() {
  return (
    process.env.ARKHE_BILLING_BEARER_TOKEN ||
    process.env.ARKHE_PROVENANCE_MCP_TOKEN ||
    ''
  ).trim();
}

function gatewayConfig({ requireAuth = true } = {}) {
  const baseUrl = validateUpstreamBaseUrl(rawGatewayUrl(), 'ARKHE_BILLING_GATEWAY_URL');
  const token = rawBearerToken();
  if (requireAuth) {
    check(
      token.length > 0,
      503,
      'Credencial do gateway de faturamento ausente. Defina ARKHE_BILLING_BEARER_TOKEN no servidor.',
    );
  }
  return { baseUrl, token };
}

async function gatewayFetch(path, { method = 'GET', body, requireAuth = true } = {}) {
  const { baseUrl, token } = gatewayConfig({ requireAuth });
  const headers = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(`${baseUrl}${path}`, {
      method,
      redirect: 'error',
      cache: 'no-store',
      headers,
      signal: AbortSignal.timeout(15000),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    check(
      false,
      503,
      'Gateway cloud de faturamento indisponível. Verifique a conectividade com arkhe-provenance-mcp.',
    );
  }

  const data = await readBoundedJson(response);
  return { status: response.status, ok: response.ok, data };
}

function mapGatewayError(status, data, fallbackMessage) {
  if (status === 401 || status === 403) {
    check(
      false,
      503,
      'Credencial de faturamento rejeitada pelo gateway cloud. Verifique ARKHE_BILLING_BEARER_TOKEN.',
    );
  }
  if (status === 400) {
    check(false, 400, data?.error || fallbackMessage);
  }
  if (status === 404) {
    check(false, 404, data?.error || fallbackMessage);
  }
  if (status === 501) {
    check(
      false,
      501,
      'Stripe Checkout ou Portal do Cliente não está configurado no gateway cloud.',
    );
  }
  if (status === 502) {
    check(false, 502, 'Gateway cloud não conseguiu concluir a operação com o Stripe.');
  }
  check(
    false,
    503,
    'Gateway cloud de faturamento indisponível. Tente novamente em instantes.',
  );
}

export async function billingPlans() {
  if (!rawGatewayUrl() && !isBillingEnforced()) {
    return {
      schema: 'arkhe-billing-plans/v1',
      mode: 'offline-bypass',
      plans: [],
    };
  }
  const { status, ok, data } = await gatewayFetch('/v1/billing/plans', {
    method: 'GET',
    requireAuth: false,
  });
  if (!ok || !data || !Array.isArray(data.plans)) {
    mapGatewayError(status, data, 'Não foi possível consultar o catálogo comercial.');
  }
  return {
    schema: data.schema || 'arkhe-billing-plans/v1',
    mode: 'cloud-gateway',
    plans: data.plans,
  };
}

function localBillingState() {
  const sql = billingStore();
  const id = tenant();
  const row = sql.prepare('SELECT * FROM tenant_billing WHERE tenant_id=?').get(id);
  const now = Math.floor(Date.now() / 1000);
  const debt = sql
    .prepare(
      "SELECT id FROM billing_invoices WHERE tenant_id=? AND (status='uncollectible' OR (status='open' AND (due_date IS NULL OR due_date<=?))) LIMIT 1",
    )
    .get(id, now);
  const entitled =
    row &&
    (row.subscription_status === 'active' ||
      row.subscription_status === 'trialing' ||
      row.enterprise_until > now);
  return {
    mode: 'local',
    enforced: isBillingEnforced(),
    tenantId: id,
    customerId: row?.customer_id ?? null,
    subscriptionId: row?.subscription_id ?? null,
    plan: row?.plan_tier ?? null,
    status: debt ? 'past_due' : entitled ? (row.subscription_status === 'trialing' ? 'trialing' : 'active') : row?.subscription_status ?? 'unconfigured',
    anchoringAllowed: Boolean(entitled && !debt),
    updatedAt: null,
  };
}

export async function billingState() {
  const enforced = isBillingEnforced();
  if (!rawGatewayUrl()) {
    if (!enforced) {
      return {
        mode: 'offline-bypass',
        enforced: false,
        tenantId: process.env.ARKHE_BILLING_TENANT_ID || null,
        customerId: null,
        subscriptionId: null,
        plan: null,
        status: 'offline_bypass',
        anchoringAllowed: true,
        updatedAt: null,
      };
    }
    return localBillingState();
  }

  const { status, ok, data } = await gatewayFetch('/v1/billing/account', {
    method: 'GET',
    requireAuth: true,
  });

  if (status === 404) {
    return {
      mode: 'cloud-gateway',
      enforced,
      tenantId: null,
      customerId: null,
      subscriptionId: null,
      plan: null,
      status: 'unconfigured',
      anchoringAllowed: false,
      updatedAt: null,
    };
  }

  if (!ok || !data) {
    mapGatewayError(status, data, 'Não foi possível consultar a conta de faturamento.');
  }

  const accountStatus = typeof data.status === 'string' ? data.status : 'unconfigured';
  const anchoringAllowed =
    typeof data.anchoring_allowed === 'boolean'
      ? data.anchoring_allowed
      : accountStatus === 'active' || accountStatus === 'trialing';

  return {
    mode: 'cloud-gateway',
    enforced,
    tenantId: data.tenant_id ?? null,
    customerId: data.stripe_customer_id ?? null,
    subscriptionId: data.stripe_subscription_id ?? null,
    plan: data.plan_tier ?? null,
    status: accountStatus,
    anchoringAllowed: Boolean(anchoringAllowed),
    updatedAt: data.updated_at ?? null,
  };
}

export async function requireBillingAccess() {
  if (!isBillingEnforced()) return;
  const state = await billingState();
  check(
    state.anchoringAllowed,
    402,
    'Ancoragem suspensa: assinatura ativa ou em avaliação (trial) necessária para publicar documentos.',
  );
}

function stripeMode() {
  return (process.env.ARKHE_STRIPE_MODE || 'test').trim().toLowerCase() === 'live' ? 'live' : 'test';
}

export async function stripeRequest(path, params, key) {
  const secret = process.env.STRIPE_SECRET_KEY;
  const live = stripeMode() === 'live';
  check(
    secret && (live ? /^sk_live_/.test(secret) : /^sk_test_/.test(secret)),
    503,
    live
      ? 'Configure STRIPE_SECRET_KEY de produção (sk_live_) na memória do processo.'
      : 'Configure STRIPE_SECRET_KEY de teste (sk_test_) na memória do processo.',
  );
  let response;
  try {
    response = await fetch(`https://api.stripe.com/v1/${path}`, {
      method: params ? 'POST' : 'GET',
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(20000),
      headers: {
        Authorization: `Bearer ${secret}`,
        'Stripe-Version': '2025-06-30.basil',
        ...(key ? { 'Idempotency-Key': key } : {}),
      },
      ...(params
        ? { body: new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])) }
        : {}),
    });
  } catch {
    check(false, 502, 'Stripe indisponível ou redirecionamento rejeitado.');
  }
  if (!response.ok) {
    await response.body?.cancel?.();
    check(false, 502, 'Stripe recusou a operação. Verifique a configuração no Dashboard.');
  }
  const data = await readBoundedJson(response);
  check(data !== null, 502, 'Resposta JSON inválida do Stripe.');
  return data;
}

export async function billingAction(action, input = {}, user, baseUrl) {
  check(user?.role === 'owner', 403, 'Faturamento exige o responsável pela governança.');
  const originUrl = String(baseUrl || '').replace(/\/+$/, '');

  if (action === 'checkout') {
    check(/^https?:\/\/[^\s/]+$/.test(originUrl), 400, 'URL de retorno inválida.');
    const planTier = typeof input.plan === 'string' ? input.plan.trim().toLowerCase() : '';
    check(['starter', 'pro', 'enterprise'].includes(planTier), 400, 'Plano inválido.');
    const body = {
      plan_tier: planTier,
      success_url: `${originUrl}/faturamento?billing=success`,
      cancel_url: `${originUrl}/faturamento?billing=canceled`,
    };
    if (typeof input.currency === 'string' && input.currency.trim()) {
      const currency = input.currency.trim().toUpperCase();
      check(['USD', 'BRL'].includes(currency), 400, 'Moeda inválida.');
      body.currency = currency;
    }
    const { status, ok, data } = await gatewayFetch('/v1/billing/checkout-sessions', {
      method: 'POST',
      requireAuth: true,
      body,
    });
    if (!ok || !data?.url) {
      mapGatewayError(status, data, 'Não foi possível criar a sessão de Checkout.');
    }
    const checkoutUrl = sanitizeHttpUrl(data.url);
    check(
      Boolean(checkoutUrl),
      502,
      'Gateway de faturamento retornou uma URL de Checkout com esquema inválido.',
    );
    return {
      id: data.session_id,
      sessionId: data.session_id,
      url: checkoutUrl,
      stripeCustomerId: data.stripe_customer_id ?? null,
      planTier: data.plan_tier ?? planTier,
      tenantId: data.tenant_id ?? null,
    };
  }

  if (action === 'portal') {
    check(/^https?:\/\/[^\s/]+$/.test(originUrl), 400, 'URL de retorno inválida.');
    const { status, ok, data } = await gatewayFetch('/v1/billing/portal-sessions', {
      method: 'POST',
      requireAuth: true,
      body: {
        return_url: `${originUrl}/faturamento`,
      },
    });
    if (!ok || !data?.url) {
      mapGatewayError(
        status,
        data,
        'Nenhuma conta de faturamento encontrada para abrir o Portal do Cliente.',
      );
    }
    const portalUrl = sanitizeHttpUrl(data.url);
    check(
      Boolean(portalUrl),
      502,
      'Gateway de faturamento retornou uma URL do Portal com esquema inválido.',
    );
    return {
      id: data.session_id,
      sessionId: data.session_id,
      url: portalUrl,
      stripeCustomerId: data.stripe_customer_id ?? null,
      tenantId: data.tenant_id ?? null,
    };
  }

  if (action === 'usage' || action === 'invoice') {
    check(
      false,
      501,
      'Consumo medido e faturamento Enterprise Net 30 são gerenciados exclusivamente pelo endpoint administrativo corporativo.',
    );
  }

  check(false, 404, 'Operação de faturamento não encontrada.');
}

const objectId = value => (typeof value === 'string' ? value : value?.id);

export function verifyStripeEvent(raw, signature, now = Date.now()) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  check(secret, 503, 'Configure STRIPE_WEBHOOK_SECRET.');
  const parts = (signature || '').split(',').map(part => part.split('='));
  const stamp = parts.find(([name]) => name === 't')?.[1];
  check(
    /^\d+$/.test(stamp || '') && Math.abs(now / 1000 - Number(stamp)) <= 300,
    400,
    'Assinatura Stripe inválida ou expirada.',
  );
  const expected = createHmac('sha256', secret).update(`${stamp}.`).update(raw).digest();
  check(
    parts.some(
      ([name, value]) =>
        name === 'v1' &&
        /^[a-f0-9]{64}$/.test(value || '') &&
        timingSafeEqual(expected, Buffer.from(value, 'hex')),
    ),
    400,
    'Assinatura Stripe inválida.',
  );
  let event;
  try {
    event = JSON.parse(raw.toString('utf8'));
  } catch {
    check(false, 400, 'Evento inválido.');
  }
  const expectLive = stripeMode() === 'live';
  check(
    event && /^evt_/.test(event.id) && event.data?.object && event.livemode === expectLive,
    400,
    expectLive ? 'Evento de produção inválido.' : 'Evento de teste inválido.',
  );
  return event;
}

let queue = Promise.resolve();
export function processStripeEvent(event, api = stripeRequest) {
  const work = queue.then(async () => {
    const sql = billingStore();
    if (sql.prepare('SELECT id FROM billing_events WHERE id=?').get(event.id)) {
      return { received: true, duplicate: true };
    }
    const object = event.data.object;
    const supported = [
      'invoice.paid',
      'invoice.payment_failed',
      'invoice.updated',
      'invoice.voided',
      'invoice.marked_uncollectible',
      'customer.subscription.created',
      'customer.subscription.updated',
      'customer.subscription.deleted',
      'checkout.session.completed',
    ];
    if (!supported.includes(event.type)) return { received: true, ignored: true };
    const row = sql
      .prepare('SELECT * FROM tenant_billing WHERE customer_id=?')
      .get(objectId(object.customer) || '');
    check(row, 503, 'Cliente Stripe ainda não vinculado; reenvie o evento após o cadastro.');
    const subscriptions = await api(
      `subscriptions?customer=${encodeURIComponent(row.customer_id)}&status=all&limit=100`,
    );
    check(!subscriptions.has_more, 503, 'Reconciliação exige paginação de assinaturas.');
    const active =
      subscriptions.data.find(s => s.status === 'active' || s.status === 'trialing') ??
      subscriptions.data[0];
    let invoice;
    if (event.type.startsWith('invoice.')) invoice = await api(`invoices/${object.id}`);
    transaction(() => {
      if (invoice) {
        check(objectId(invoice.customer) === row.customer_id, 400, 'Cliente da fatura divergente.');
        const until = Number(invoice.metadata?.coverage_until || 0);
        const amountMinor =
          Number.isSafeInteger(invoice.amount_paid) && invoice.status === 'paid'
            ? invoice.amount_paid
            : Number.isSafeInteger(invoice.amount_due)
              ? invoice.amount_due
              : Number.isSafeInteger(invoice.total)
                ? invoice.total
                : 0;
        const currency =
          typeof invoice.currency === 'string' && invoice.currency.length === 3
            ? invoice.currency.toLowerCase()
            : 'usd';
        const settledAt = Number.isSafeInteger(invoice.status_transitions?.paid_at)
          ? invoice.status_transitions.paid_at
          : invoice.status === 'paid'
            ? invoice.created
            : null;
        const periodStart = Number.isSafeInteger(invoice.period_start) ? invoice.period_start : null;
        const periodEnd = Number.isSafeInteger(invoice.period_end) ? invoice.period_end : null;
        sql
          .prepare(
            `INSERT INTO billing_invoices (
               id, tenant_id, status, due_date, created, valid_until,
               amount_minor, currency, hosted_invoice_url, invoice_pdf_url,
               settled_at, period_start, period_end
             ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(id) DO UPDATE SET
               status=excluded.status,
               due_date=excluded.due_date,
               valid_until=excluded.valid_until,
               amount_minor=CASE WHEN excluded.amount_minor > 0 THEN excluded.amount_minor ELSE billing_invoices.amount_minor END,
               currency=excluded.currency,
               hosted_invoice_url=COALESCE(excluded.hosted_invoice_url, billing_invoices.hosted_invoice_url),
               invoice_pdf_url=COALESCE(excluded.invoice_pdf_url, billing_invoices.invoice_pdf_url),
               settled_at=COALESCE(excluded.settled_at, billing_invoices.settled_at),
               period_start=COALESCE(excluded.period_start, billing_invoices.period_start),
               period_end=COALESCE(excluded.period_end, billing_invoices.period_end)`,
          )
          .run(
            invoice.id,
            row.tenant_id,
            invoice.status || 'draft',
            invoice.due_date ?? null,
            invoice.created,
            invoice.metadata?.tenant_id === row.tenant_id &&
              invoice.metadata?.plan_tier === 'enterprise' &&
              Number.isSafeInteger(until)
              ? until
              : 0,
            amountMinor,
            currency,
            sanitizeHttpUrl(invoice.hosted_invoice_url),
            sanitizeHttpUrl(invoice.invoice_pdf),
            settledAt,
            periodStart,
            periodEnd,
          );
      }
      const until =
        sql
          .prepare("SELECT MAX(valid_until) AS value FROM billing_invoices WHERE tenant_id=? AND status='paid'")
          .get(row.tenant_id).value || 0;
      sql
        .prepare(
          'UPDATE tenant_billing SET subscription_id=?,subscription_status=?,plan_tier=?,enterprise_until=? WHERE tenant_id=?',
        )
        .run(
          active?.id ?? null,
          active?.status ?? 'canceled',
          until > Date.now() / 1000 ? 'enterprise' : active?.metadata?.plan_tier ?? null,
          until,
          row.tenant_id,
        );
      sql.prepare('INSERT INTO billing_events VALUES(?,?)').run(event.id, Date.now());
    });
    return { received: true };
  });
  queue = work.catch(() => {});
  return work;
}

export async function stripeWebhook() {
  check(
    false,
    410,
    'Webhooks do Stripe são processados pelo gateway cloud (arkhe-provenance-mcp em POST /v1/billing/webhooks/stripe).',
  );
}

function resolvePlan(planTier) {
  return PLAN_CATALOG[planTier] || PLAN_CATALOG.starter;
}

function cloudBillingBaseUrl() {
  const gatewayUrl = rawGatewayUrl();
  const raw = (gatewayUrl || process.env.ARKHE_BILLING_API_URL || '').trim();
  if (!raw) return null;
  return validateUpstreamBaseUrl(
    raw,
    gatewayUrl ? 'ARKHE_BILLING_GATEWAY_URL' : 'ARKHE_BILLING_API_URL',
  );
}

function cloudBillingBearerToken() {
  return (rawBearerToken() || process.env.ARKHE_BILLING_API_TOKEN || '').trim();
}

async function cloudBillingGet(path, searchParams, tenantId = null) {
  const base = cloudBillingBaseUrl();
  const qs = searchParams.toString();
  const url = `${base}${path}${qs ? `?${qs}` : ''}`;
  const headers = { Accept: 'application/json' };
  if (tenantId) {
    headers['X-Arkhe-Tenant'] = tenantId;
  }
  const token = cloudBillingBearerToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  let response;
  try {
    response = await fetch(url, {
      method: 'GET',
      redirect: 'error',
      cache: 'no-store',
      headers,
      signal: AbortSignal.timeout(15000),
    });
  } catch {
    check(
      false,
      503,
      'Gateway cloud de faturamento indisponível. Verifique a conectividade com arkhe-provenance-mcp.',
    );
  }
  const payload = await readBoundedJson(response);
  check(
    response.ok && payload,
    response.status >= 400 && response.status < 500 ? response.status : 502,
    payload?.error || 'Falha ao consultar API cloud de faturamento.',
  );
  return payload;
}

export function evaluateQuotaAlerts(sql, tenantId, cycle = cycleKeyFor()) {
  const account = sql.prepare('SELECT plan_tier FROM tenant_billing WHERE tenant_id=?').get(tenantId);
  const plan = resolvePlan(account?.plan_tier);
  const totalRow = sql
    .prepare(
      `SELECT COALESCE(SUM(CASE WHEN units > 0 THEN units ELSE batch_quantity END), 0) AS total
       FROM billing_usage_events
       WHERE tenant_id=? AND (cycle=? OR (cycle='' AND strftime('%Y-%m', datetime(recorded_at, 'unixepoch'))=?))`,
    )
    .get(tenantId, cycle, cycle);
  const currentUnits = Number(totalRow?.total || 0);
  const usagePercent =
    plan.includedUnits > 0 ? Math.floor((currentUnits * 100) / plan.includedUnits) : 0;
  const rules = sql
    .prepare('SELECT * FROM billing_quota_alerts WHERE tenant_id=? AND enabled=1 ORDER BY threshold_percent ASC')
    .all(tenantId);
  const triggered = [];
  const nowSec = Math.floor(Date.now() / 1000);
  for (const rule of rules) {
    if (usagePercent < rule.threshold_percent) continue;
    const key = `quota:${tenantId}:${cycle}:${rule.threshold_percent}`;
    const res = sql
      .prepare(
        `INSERT OR IGNORE INTO billing_quota_alert_deliveries(
           idempotency_key, tenant_id, cycle, threshold_percent, channel, destination, triggered_at
         ) VALUES(?,?,?,?,?,?,?)`,
      )
      .run(key, tenantId, cycle, rule.threshold_percent, rule.channel, rule.destination, nowSec);
    if (res.changes > 0) {
      sql
        .prepare(
          'UPDATE billing_quota_alerts SET last_triggered_cycle=?, last_triggered_at=? WHERE tenant_id=? AND threshold_percent=?',
        )
        .run(cycle, nowSec, tenantId, rule.threshold_percent);
      triggered.push({
        idempotencyKey: key,
        thresholdPercent: rule.threshold_percent,
        channel: rule.channel,
        destination: rule.destination,
        triggeredAt: nowSec,
      });
    }
  }
  return triggered;
}

function normalizeParams(params) {
  if (params instanceof URLSearchParams) return params;
  const sp = new URLSearchParams();
  if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null) sp.set(k, String(v));
    }
  }
  return sp;
}

export async function billingUsage(params = {}, api = stripeRequest) {
  const sp = normalizeParams(params);
  const granularity = sp.get('granularity') || 'day';
  check(
    granularity === 'day' || granularity === 'month',
    400,
    "Parâmetro granularity deve ser 'day' ou 'month'.",
  );
  const cycleParam = sp.get('cycle');
  const fromParam = sp.get('from');
  const toParam = sp.get('to');
  const refresh = sp.get('refresh') === 'true';

  let window;
  if (fromParam || toParam) {
    const defaults = defaultMonthBounds();
    const fromSec = fromParam ? parseDateBound(fromParam, false) : defaults.fromSec;
    const toSec = toParam ? parseDateBound(toParam, true) : defaults.toSec;
    check(fromSec < toSec, 400, 'Parâmetro from deve ser anterior a to.');
    window = {
      cycle: cycleKeyFor(new Date(fromSec * 1000)),
      periodStart: fromSec,
      periodEnd: toSec,
      totalDays: Math.max(1, Math.round((toSec - fromSec) / 86400)),
    };
  } else {
    window = parseCycleWindow(cycleParam);
  }

  const optionalId = optionalTenantId();
  if (cloudBillingBaseUrl()) {
    const query = new URLSearchParams({ granularity });
    if (cycleParam) query.set('cycle', cycleParam);
    if (fromParam) query.set('from', fromParam);
    if (toParam) query.set('to', toParam);
    if (refresh) query.set('refresh', 'true');
    const data = await cloudBillingGet('/v1/billing/usage', query, optionalId);
    const localUnits = Number(data.local_units ?? data.total_units ?? 0);
    const totalUnits = Number(data.total_units ?? localUnits);
    const includedUnits = Number(data.included_units ?? 0);
    const usagePercent = Number(data.usage_percent ?? data.quota_utilization_pct ?? 0);
    const quotaUtilizationPct = Number(data.quota_utilization_pct ?? usagePercent);
    const buckets = Array.isArray(data.buckets)
      ? data.buckets.map(b => ({ bucket: String(b.bucket), units: Number(b.units || 0) }))
      : [];
    const series = Array.isArray(data.series)
      ? data.series.map(pt => ({
          date: String(pt.date),
          localUnits: Number(pt.local_units ?? 0),
          stripeUnits: pt.stripe_units === null || pt.stripe_units === undefined ? null : Number(pt.stripe_units),
        }))
      : buckets.map(b => ({ date: b.bucket, localUnits: b.units, stripeUnits: null }));
    return {
      schema: data.schema || 'arkhe-billing-usage/v1',
      mode: 'cloud-gateway',
      available: true,
      source: 'cloud',
      tenantId: data.tenant_id || optionalId || null,
      cycle: data.cycle || window.cycle,
      periodStart: window.periodStart,
      periodEnd: window.periodEnd,
      plan: data.plan_tier ?? null,
      planName: data.plan_name ?? (data.plan_tier ? PLAN_CATALOG[data.plan_tier]?.name ?? data.plan_tier : null),
      status: data.status || 'unconfigured',
      anchoringAllowed: data.status === 'active' || data.status === 'trialing',
      customerId: null,
      granularity: data.granularity || granularity,
      from: data.from || new Date(window.periodStart * 1000).toISOString(),
      to: data.to || new Date(window.periodEnd * 1000).toISOString(),
      currency: data.currency || 'USD',
      totalUnits,
      localUnits,
      stripeUnits: data.stripe_units === null || data.stripe_units === undefined ? null : Number(data.stripe_units),
      divergenceUnits: Number(data.divergence_units ?? 0),
      includedUnits,
      overageUnits: Number(data.overage_units ?? Math.max(0, totalUnits - includedUnits)),
      usagePercent,
      quotaUtilizationPct,
      monthlyBaseMinor: Number(data.monthly_base_minor ?? 0),
      unitPriceMinor: Number(data.unit_price_minor ?? 0),
      overageCostMinor: Number(data.overage_cost_minor ?? 0),
      estimatedCostMinor: Number(data.estimated_cost_minor ?? 0),
      burnRatePerDay: Number(data.burn_rate_per_day ?? 0),
      projectedUnits: Number(data.projected_cycle_units ?? totalUnits),
      projectedCostMinor: Number(data.projected_cycle_cost_minor ?? data.estimated_cost_minor ?? 0),
      reconciliationStatus: data.reconciliation_status || 'reconciled',
      stale: Boolean(data.stale),
      lastReconciledAt: data.last_reconciled_at ?? null,
      syncLagSeconds: data.sync_lag_seconds ?? null,
      reconciliationError: data.reconciliation_error ?? null,
      series,
      buckets,
    };
  }

  if (!isBillingEnforced() && !optionalId) {
    return {
      schema: 'arkhe-billing-usage/v1',
      mode: 'offline-bypass',
      available: false,
      source: 'offline-bypass',
      tenantId: null,
      cycle: window.cycle,
      periodStart: window.periodStart,
      periodEnd: window.periodEnd,
      from: new Date(window.periodStart * 1000).toISOString(),
      to: new Date(window.periodEnd * 1000).toISOString(),
      granularity,
      plan: null,
      planName: null,
      status: 'offline_bypass',
      anchoringAllowed: true,
      customerId: null,
      currency: 'USD',
      includedUnits: 0,
      totalUnits: 0,
      localUnits: 0,
      overageUnits: 0,
      stripeUnits: null,
      divergenceUnits: 0,
      usagePercent: 0,
      quotaUtilizationPct: 0,
      monthlyBaseMinor: 0,
      unitPriceMinor: 0,
      overageCostMinor: 0,
      estimatedCostMinor: 0,
      burnRatePerDay: 0,
      projectedUnits: 0,
      projectedCostMinor: 0,
      reconciliationStatus: 'local_only',
      stale: false,
      lastReconciledAt: null,
      syncLagSeconds: null,
      reconciliationError: null,
      series: [],
      buckets: [],
    };
  }

  const id = tenant();
  const sql = billingStore();
  const state = localBillingState();
  const plan = resolvePlan(state.plan);
  const events = sql
    .prepare(
      `SELECT CASE WHEN units > 0 THEN units ELSE batch_quantity END AS units,
              recorded_at, stripe_synced
       FROM billing_usage_events
       WHERE tenant_id=? AND recorded_at>=? AND recorded_at<?
       ORDER BY recorded_at ASC`,
    )
    .all(id, window.periodStart, window.periodEnd);

  const dailyLocal = new Map();
  const bucketMap = new Map();
  let localUnits = 0;
  let syncedLocalUnits = 0;
  for (const ev of events) {
    const units = Number(ev.units || 0);
    localUnits += units;
    if (ev.stripe_synced) syncedLocalUnits += units;
    const iso = new Date(Number(ev.recorded_at) * 1000).toISOString();
    const day = iso.slice(0, 10);
    dailyLocal.set(day, (dailyLocal.get(day) || 0) + units);
    const bucketKey = granularity === 'month' ? iso.slice(0, 7) : day;
    bucketMap.set(bucketKey, (bucketMap.get(bucketKey) || 0) + units);
  }
  const buckets = Array.from(bucketMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([bucket, units]) => ({ bucket, units }));

  let stripeUnits = null;
  const dailyStripe = new Map();
  let stale = false;
  let lastReconciledAt = null;
  let reconciliationError = null;
  let reconciliationStatus =
    events.length > 0 && syncedLocalUnits === localUnits ? 'reconciled' : 'local_only';

  const meterId = process.env.STRIPE_METER_ID;
  const canQueryStripe = Boolean(
    state.customerId && meterId && (api !== stripeRequest || process.env.STRIPE_SECRET_KEY),
  );
  if (canQueryStripe) {
    const cacheKey = `${id}:${meterId}:${window.cycle}`;
    const cached = summaryCache.get(cacheKey);
    const nowMs = Date.now();
    if (!refresh && cached && nowMs - cached.cachedAt < SUMMARY_CACHE_TTL_MS) {
      stripeUnits = cached.totalUnits;
      lastReconciledAt = cached.fetchedAt;
      reconciliationStatus = 'reconciled';
      for (const [day, val] of cached.daily) dailyStripe.set(day, val);
    } else {
      try {
        const qs = new URLSearchParams({
          customer: state.customerId,
          start_time: String(window.periodStart),
          end_time: String(window.periodEnd),
          value_grouping_window: 'day',
        });
        const resp = await api(
          `billing/meters/${encodeURIComponent(meterId)}/event_summaries?${qs.toString()}`,
        );
        const data = Array.isArray(resp?.data) ? resp.data : [];
        let total = 0;
        const daily = new Map();
        for (const item of data) {
          const val = Math.max(0, Math.round(Number(item.aggregated_value || 0)));
          total += val;
          const day = new Date(Number(item.start_time || window.periodStart) * 1000)
            .toISOString()
            .slice(0, 10);
          daily.set(day, (daily.get(day) || 0) + val);
        }
        const fetchedAt = Math.floor(nowMs / 1000);
        if (summaryCache.size >= SUMMARY_CACHE_MAX && !summaryCache.has(cacheKey)) {
          const firstKey = summaryCache.keys().next().value;
          if (firstKey) summaryCache.delete(firstKey);
        }
        summaryCache.set(cacheKey, { totalUnits: total, daily, fetchedAt, cachedAt: nowMs });
        stripeUnits = total;
        lastReconciledAt = fetchedAt;
        reconciliationStatus = 'reconciled';
        for (const [day, val] of daily) dailyStripe.set(day, val);
      } catch (err) {
        stale = true;
        reconciliationStatus = 'stale';
        reconciliationError =
          err?.message || 'Falha temporária na reconciliação com o Stripe.';
        if (cached) {
          stripeUnits = cached.totalUnits;
          lastReconciledAt = cached.fetchedAt;
          for (const [day, val] of cached.daily) dailyStripe.set(day, val);
        }
      }
    }
  } else if (events.length > 0) {
    stripeUnits = syncedLocalUnits;
    lastReconciledAt = Math.floor(Date.now() / 1000);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const elapsedDays =
    nowSec <= window.periodStart
      ? 1
      : nowSec >= window.periodEnd
        ? window.totalDays
        : Math.max(1, (nowSec - window.periodStart) / 86400);
  const burnRatePerDay = Math.round(localUnits / elapsedDays);
  const projectedUnits =
    nowSec >= window.periodEnd
      ? localUnits
      : Math.round((localUnits / elapsedDays) * window.totalDays);
  const overageUnits = Math.max(0, localUnits - plan.includedUnits);
  const projectedOverageUnits = Math.max(0, projectedUnits - plan.includedUnits);
  const overageCostMinor = overageUnits * plan.unitPriceMinor;
  const estimatedCostMinor = plan.monthlyBaseMinor + overageCostMinor;
  const projectedCostMinor = plan.monthlyBaseMinor + projectedOverageUnits * plan.unitPriceMinor;
  const usagePercent =
    plan.includedUnits > 0 ? Math.round((localUnits / plan.includedUnits) * 1000) / 10 : 0;
  const quotaUtilizationPct =
    plan.includedUnits > 0 ? Math.round((localUnits / plan.includedUnits) * 10000) / 100 : 0;
  const divergenceUnits = stripeUnits === null ? 0 : localUnits - stripeUnits;
  const syncLagSeconds = lastReconciledAt === null ? null : Math.max(0, nowSec - lastReconciledAt);

  const aggregateByMonth = source => {
    const grouped = new Map();
    for (const [date, value] of source.entries()) {
      const month = date.slice(0, 7);
      grouped.set(month, (grouped.get(month) || 0) + value);
    }
    return grouped;
  };
  const seriesLocal = granularity === 'month' ? aggregateByMonth(dailyLocal) : dailyLocal;
  const seriesStripe = granularity === 'month' ? aggregateByMonth(dailyStripe) : dailyStripe;
  const allPeriods = Array.from(new Set([...seriesLocal.keys(), ...seriesStripe.keys()])).sort();
  let cumLocal = 0;
  let cumStripe = 0;
  const hasStripeSeries = seriesStripe.size > 0;
  const series = allPeriods.map(date => {
    cumLocal += seriesLocal.get(date) || 0;
    if (hasStripeSeries) cumStripe += seriesStripe.get(date) || 0;
    return {
      date,
      localUnits: cumLocal,
      stripeUnits: hasStripeSeries ? cumStripe : stripeUnits !== null ? cumLocal : null,
    };
  });

  return {
    schema: 'arkhe-billing-usage/v1',
    mode: 'local',
    available: true,
    source: 'local',
    tenantId: id,
    cycle: window.cycle,
    periodStart: window.periodStart,
    periodEnd: window.periodEnd,
    from: new Date(window.periodStart * 1000).toISOString(),
    to: new Date(window.periodEnd * 1000).toISOString(),
    granularity,
    plan: state.plan || plan.planTier,
    planName: plan.name,
    status: state.status,
    anchoringAllowed: state.anchoringAllowed,
    customerId: state.customerId,
    currency: plan.currency,
    includedUnits: plan.includedUnits,
    totalUnits: localUnits,
    localUnits,
    overageUnits,
    stripeUnits,
    divergenceUnits,
    usagePercent,
    quotaUtilizationPct,
    monthlyBaseMinor: plan.monthlyBaseMinor,
    unitPriceMinor: plan.unitPriceMinor,
    overageCostMinor,
    estimatedCostMinor,
    burnRatePerDay,
    projectedUnits,
    projectedCostMinor,
    reconciliationStatus,
    stale,
    lastReconciledAt,
    syncLagSeconds,
    reconciliationError,
    series,
    buckets,
  };
}

export async function billingInvoices(params = {}) {
  const sp = normalizeParams(params);
  const rawLimit = sp.get('limit');
  let limit = 20;
  if (rawLimit !== null && rawLimit !== '') {
    check(/^\d+$/.test(rawLimit), 400, 'Parâmetro limit inválido.');
    limit = Number(rawLimit);
    check(limit >= 1 && limit <= 100, 400, 'Parâmetro limit deve estar entre 1 e 100.');
  }
  const cursor = sp.get('cursor') || null;
  const optionalId = optionalTenantId();

  if (cloudBillingBaseUrl()) {
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    const data = await cloudBillingGet('/v1/billing/invoices', query, optionalId);
    const invoices = Array.isArray(data.invoices)
      ? data.invoices.map(inv => ({
          id: inv.stripe_invoice_id,
          period: (inv.settled_at || inv.updated_at || '').slice(0, 7) || cycleKeyFor(),
          status: inv.status,
          currency: String(inv.currency || 'USD').toUpperCase(),
          totalMinor: Number(inv.total_minor || 0),
          created: inv.updated_at ? Math.floor(Date.parse(inv.updated_at) / 1000) : null,
          createdAt: inv.updated_at || inv.settled_at || null,
          dueDate: null,
          settledAt: inv.settled_at || null,
          periodStart: null,
          periodEnd: null,
          hostedInvoiceUrl: sanitizeHttpUrl(inv.hosted_invoice_url),
          invoicePdfUrl: sanitizeHttpUrl(inv.invoice_pdf_url),
        }))
      : [];
    return {
      schema: data.schema || 'arkhe-billing-invoices/v1',
      mode: 'cloud-gateway',
      available: true,
      source: 'cloud',
      tenantId: data.tenant_id || optionalId || null,
      invoices,
      nextCursor: data.next_cursor ?? null,
      hasMore: Boolean(data.has_more),
    };
  }

  if (!isBillingEnforced() && !optionalId) {
    return {
      schema: 'arkhe-billing-invoices/v1',
      mode: 'offline-bypass',
      available: false,
      source: 'offline-bypass',
      tenantId: null,
      invoices: [],
      nextCursor: null,
      hasMore: false,
    };
  }

  const id = tenant();
  const sql = billingStore();
  let cursorTs = null;
  let cursorId = null;
  if (cursor) {
    const sep = cursor.indexOf('|');
    check(sep > 0 && sep < cursor.length - 1, 400, 'Cursor de paginação inválido.');
    const rawTs = cursor.slice(0, sep);
    cursorId = cursor.slice(sep + 1);
    check(/^\d+$/.test(rawTs) && cursorId.length <= 128, 400, 'Cursor de paginação inválido.');
    cursorTs = Number(rawTs);
  }

  const rows =
    cursorTs !== null
      ? sql
          .prepare(
            `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                    hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
             FROM billing_invoices
             WHERE tenant_id=?
               AND (COALESCE(settled_at, created) < ? OR (COALESCE(settled_at, created) = ? AND id < ?))
             ORDER BY COALESCE(settled_at, created) DESC, id DESC
             LIMIT ?`,
          )
          .all(id, cursorTs, cursorTs, cursorId, limit + 1)
      : sql
          .prepare(
            `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                    hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
             FROM billing_invoices
             WHERE tenant_id=?
             ORDER BY COALESCE(settled_at, created) DESC, id DESC
             LIMIT ?`,
          )
          .all(id, limit + 1);

  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  const last = page.at(-1);
  const nextCursor = hasMore && last ? `${last.settled_at ?? last.created}|${last.id}` : null;

  return {
    schema: 'arkhe-billing-invoices/v1',
    mode: 'local',
    available: true,
    source: 'local',
    tenantId: id,
    invoices: page.map(row => ({
      id: row.id,
      period: cycleKeyFor(new Date(Number(row.created) * 1000)),
      status: row.status,
      currency: String(row.currency || 'USD').toUpperCase(),
      totalMinor: Number(row.amount_minor || 0),
      created: row.created,
      createdAt: row.created ? new Date(row.created * 1000).toISOString() : null,
      dueDate: row.due_date ? new Date(row.due_date * 1000).toISOString() : null,
      validUntil: row.valid_until || 0,
      settledAt: row.settled_at ? new Date(row.settled_at * 1000).toISOString() : null,
      periodStart: row.period_start ? new Date(row.period_start * 1000).toISOString() : null,
      periodEnd: row.period_end ? new Date(row.period_end * 1000).toISOString() : null,
      hostedInvoiceUrl: sanitizeHttpUrl(row.hosted_invoice_url),
      invoicePdfUrl: sanitizeHttpUrl(row.invoice_pdf_url),
    })),
    nextCursor,
    hasMore,
  };
}

function isBlockedSsrfHost(rawHost) {
  const host = String(rawHost || '').trim().replace(/\.+$/, '').toLowerCase();
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data'
  ) {
    return true;
  }
  const ip = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  // IPv4-mapped IPv6 (ex.: ::ffff:127.0.0.1 ou ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      return isBlockedSsrfHost(mapped);
    }
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isBlockedSsrfHost(ipv4);
      }
    }
    return true;
  }
  // IPv4 literal
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  // IPv6 literal (loopback ::1, unspecified ::, link-local fe80::/10, ULA fc00::/7, AWS EC2 metadata fd00:ec2::254)
  if (ip.includes(':')) {
    if (ip === '::1' || ip === '::' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
      return true;
    }
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (Number.isFinite(firstHextet)) {
      if ((firstHextet & 0xffc0) === 0xfe80) return true;
      if ((firstHextet & 0xfe00) === 0xfc00) return true;
    }
  }
  return false;
}

export function validateSafeWebhookUrl(destination) {
  const dest = String(destination || '').trim();
  check(
    Boolean(dest) && !/[\x00-\x1f\x7f]/.test(dest),
    400,
    'Informe uma URL HTTP(S) válida para webhook de cota.',
  );
  let parsed;
  try {
    parsed = new URL(dest);
  } catch {
    check(false, 400, 'Informe uma URL HTTP(S) válida para webhook de cota.');
  }
  check(
    ['http:', 'https:'].includes(parsed.protocol) && Boolean(parsed.hostname),
    400,
    'Webhook de cota deve usar HTTP ou HTTPS.',
  );
  check(
    !parsed.username && !parsed.password,
    400,
    'Webhook de cota não permite credenciais embutidas na URL.',
  );
  check(
    !isBlockedSsrfHost(parsed.hostname),
    400,
    'Webhook de cota rejeitado por proteção SSRF (endereço interno, loopback ou metadata).',
  );
  return parsed.toString();
}

function validateAlertDestination(channel, destination) {
  const dest = String(destination || '').trim();
  if (channel === 'email') {
    check(
      /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(dest) && dest.length <= 254,
      400,
      'Informe um e-mail válido para notificações de cota.',
    );
    return dest;
  }
  if (channel === 'webhook') {
    return validateSafeWebhookUrl(dest);
  }
  check(false, 400, 'Canal de alerta inválido; use email ou webhook.');
}

export function billingAlerts() {
  const currentCycle = cycleKeyFor();
  const optionalId = optionalTenantId();
  if (!optionalId) {
    if (cloudBillingBaseUrl()) {
      return {
        mode: 'cloud-gateway',
        available: false,
        tenantId: null,
        cycle: currentCycle,
        channel: 'email',
        destination: '',
        thresholds: [],
      };
    }
    if (!isBillingEnforced()) {
      return {
        mode: 'offline-bypass',
        available: false,
        tenantId: null,
        cycle: currentCycle,
        channel: 'email',
        destination: '',
        thresholds: [],
      };
    }
  }
  const sql = billingStore();
  const id = tenant();
  const rows = sql
    .prepare(
      'SELECT threshold_percent, enabled, channel, destination, last_triggered_cycle, last_triggered_at FROM billing_quota_alerts WHERE tenant_id=? ORDER BY threshold_percent ASC',
    )
    .all(id);
  const thresholds =
    rows.length > 0
      ? rows.map(r => ({
          thresholdPercent: r.threshold_percent,
          enabled: Boolean(r.enabled),
          channel: r.channel,
          destination: r.destination,
          triggered: r.last_triggered_cycle === currentCycle,
          lastTriggeredCycle: r.last_triggered_cycle ?? null,
          lastTriggeredAt: r.last_triggered_at ?? null,
        }))
      : [75, 90, 100].map(pct => ({
          thresholdPercent: pct,
          enabled: false,
          channel: 'email',
          destination: '',
          triggered: false,
          lastTriggeredCycle: null,
          lastTriggeredAt: null,
        }));
  const primary = rows[0];
  return {
    mode: 'local',
    available: true,
    tenantId: id,
    cycle: currentCycle,
    channel: primary?.channel || 'email',
    destination: primary?.destination || '',
    thresholds,
  };
}

/**
 * @typedef {{
 *   thresholdPercent: number;
 *   enabled?: boolean;
 *   channel?: 'email' | 'webhook';
 *   destination?: string;
 * }} BillingAlertThresholdInput
 *
 * @typedef {{
 *   tenantId?: string;
 *   channel?: 'email' | 'webhook';
 *   destination?: string;
 *   thresholds: BillingAlertThresholdInput[];
 *   clearAll?: boolean;
 * }} SaveBillingAlertsInput
 */

export const BILLING_ALERTS_SAVE_CONTRACT = Object.freeze({
  maxThresholds: 20,
  requireClearAllForEmpty: true,
});

/**
 * Persiste regras de alerta de cota do tenant.
 * Requer `clearAll: true` quando `thresholds` estiver vazio.
 *
 * @param {SaveBillingAlertsInput} input
 * @param {{ role?: string }} user
 */
export function saveBillingAlerts(input, user) {
  check(user?.role === 'owner', 403, 'Alertas de cota exigem o responsável pela governança.');
  const id = tenant();
  if (input.tenantId !== undefined) {
    check(input.tenantId === id, 403, 'Não é permitido alterar alertas de outro tenant.');
  }
  check(input && typeof input === 'object', 400, 'Payload de alertas inválido.');
  check(
    Array.isArray(input.thresholds) &&
      input.thresholds.length <= BILLING_ALERTS_SAVE_CONTRACT.maxThresholds,
    400,
    'Envie uma lista válida de limites de cota (até 20 regras).',
  );
  if (input.thresholds.length === 0) {
    check(
      input.clearAll === true,
      400,
      'Envie ao menos uma regra de alerta ou informe clearAll: true para limpar todas as regras.',
    );
  }
  const defaultChannel =
    typeof input.channel === 'string' ? input.channel.trim().toLowerCase() : 'email';
  const defaultDestination = typeof input.destination === 'string' ? input.destination.trim() : '';
  const seen = new Set();
  const normalized = [];
  for (const item of input.thresholds) {
    check(item && typeof item === 'object', 400, 'Regra de alerta inválida.');
    const pct = Number(item.thresholdPercent);
    check(
      Number.isInteger(pct) && pct >= 1 && pct <= 100,
      400,
      'O percentual de cota deve ser um inteiro entre 1 e 100.',
    );
    check(!seen.has(pct), 400, `Percentual de cota duplicado: ${pct}%.`);
    seen.add(pct);
    const enabled = Boolean(item.enabled);
    const channel = String(item.channel || defaultChannel || 'email').trim().toLowerCase();
    check(['email', 'webhook'].includes(channel), 400, 'Canal de alerta inválido; use email ou webhook.');
    const rawDest =
      item.destination !== undefined ? String(item.destination).trim() : defaultDestination;
    const destination =
      enabled || rawDest.length > 0 ? validateAlertDestination(channel, rawDest) : '';
    normalized.push({ thresholdPercent: pct, enabled, channel, destination });
  }
  normalized.sort((a, b) => a.thresholdPercent - b.thresholdPercent);

  const sql = billingStore();
  const previous = new Map(
    sql
      .prepare(
        'SELECT threshold_percent, last_triggered_cycle, last_triggered_at FROM billing_quota_alerts WHERE tenant_id=?',
      )
      .all(id)
      .map(r => [r.threshold_percent, r]),
  );
  transaction(() => {
    sql.prepare('DELETE FROM billing_quota_alerts WHERE tenant_id=?').run(id);
    const insert = sql.prepare(`INSERT INTO billing_quota_alerts(
      tenant_id, threshold_percent, enabled, channel, destination, last_triggered_cycle, last_triggered_at
    ) VALUES(?,?,?,?,?,?,?)`);
    for (const rule of normalized) {
      const prev = previous.get(rule.thresholdPercent);
      insert.run(
        id,
        rule.thresholdPercent,
        rule.enabled ? 1 : 0,
        rule.channel,
        rule.destination,
        prev?.last_triggered_cycle ?? null,
        prev?.last_triggered_at ?? null,
      );
    }
  });
  evaluateQuotaAlerts(sql, id, cycleKeyFor());
  return billingAlerts();
}
