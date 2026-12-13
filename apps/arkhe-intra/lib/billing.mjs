import { createHmac, timingSafeEqual, createHash } from 'node:crypto';
import { db, transaction } from './store.mjs';

function check(ok, status, message) { if (!ok) throw Object.assign(new Error(message), { status }); }
const tenant = () => {
  const id = process.env.ARKHE_BILLING_TENANT_ID;
  check(id && /^[a-zA-Z0-9_-]{1,100}$/.test(id), 503, 'Configure ARKHE_BILLING_TENANT_ID no servidor.');
  return id;
};
const PLAN_CATALOG = {
  starter: { name: 'Starter', includedUnits: 10000, monthlyBaseMinor: 4900, unitPriceMinor: 25, currency: 'USD' },
  pro: { name: 'Pro', includedUnits: 100000, monthlyBaseMinor: 29900, unitPriceMinor: 15, currency: 'USD' },
  enterprise: { name: 'Enterprise Sovereign', includedUnits: 1000000, monthlyBaseMinor: 149900, unitPriceMinor: 8, currency: 'USD' },
};

export function billingStore() {
  const sql = db();
  sql.exec(`CREATE TABLE IF NOT EXISTS tenant_billing (
    tenant_id TEXT PRIMARY KEY, customer_id TEXT UNIQUE NOT NULL,
    subscription_id TEXT, subscription_status TEXT NOT NULL DEFAULT 'incomplete',
    plan_tier TEXT, enterprise_until INTEGER NOT NULL DEFAULT 0, checkout_session_id TEXT);
    CREATE TABLE IF NOT EXISTS billing_events (id TEXT PRIMARY KEY, processed_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS billing_invoices (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
      due_date INTEGER, created INTEGER NOT NULL, valid_until INTEGER NOT NULL DEFAULT 0,
      amount_minor INTEGER NOT NULL DEFAULT 0, currency TEXT NOT NULL DEFAULT 'usd',
      settled_at INTEGER, period_start INTEGER, period_end INTEGER);
    CREATE TABLE IF NOT EXISTS billing_usage_events (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, operation_id TEXT NOT NULL,
      batch_quantity INTEGER NOT NULL, recorded_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_billing_usage_events_tenant_time
      ON billing_usage_events (tenant_id, recorded_at DESC);
    CREATE TABLE IF NOT EXISTS billing_operations (
      id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT, created_at INTEGER NOT NULL);`);
  const cols = new Set(sql.prepare('PRAGMA table_info(billing_invoices)').all().map(c => c.name));
  if (!cols.has('amount_minor')) sql.exec("ALTER TABLE billing_invoices ADD COLUMN amount_minor INTEGER NOT NULL DEFAULT 0");
  if (!cols.has('currency')) sql.exec("ALTER TABLE billing_invoices ADD COLUMN currency TEXT NOT NULL DEFAULT 'usd'");
  if (!cols.has('settled_at')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN settled_at INTEGER');
  if (!cols.has('period_start')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN period_start INTEGER');
  if (!cols.has('period_end')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN period_end INTEGER');
  return sql;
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
  const baseUrl = rawGatewayUrl().replace(/\/+$/, '');
  check(
    /^https?:\/\/[^\s/]+(?:\/.*)?$/.test(baseUrl),
    503,
    'Gateway cloud de faturamento não configurado. Defina ARKHE_BILLING_GATEWAY_URL no servidor.',
  );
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

async function parseJsonSafe(response) {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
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

  const data = await parseJsonSafe(response);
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

export async function billingState() {
  const enforced = isBillingEnforced();
  if (!rawGatewayUrl() && !enforced) {
    return {
      mode: 'offline-bypass',
      enforced: false,
      tenantId: null,
      customerId: null,
      subscriptionId: null,
      plan: null,
      status: 'offline_bypass',
      anchoringAllowed: true,
      updatedAt: null,
    };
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
  if (action === 'usage') {
    requireBillingAccess();
    check(Number.isSafeInteger(input.batchQuantity) && input.batchQuantity > 0 && input.batchQuantity <= 1000000, 400, 'Quantidade de lotes inválida.');
    check(process.env.STRIPE_METER_EVENT_NAME, 503, 'Configure STRIPE_METER_EVENT_NAME.');
    return operation('usage', input, async key => {
      const identifier = createHash('sha256').update(key).digest('hex');
      await stripeRequest('billing/meter_events', { event_name: process.env.STRIPE_METER_EVENT_NAME,
        'payload[stripe_customer_id]': row.customer_id, 'payload[value]': input.batchQuantity, identifier }, key);
      const recordedAt = Math.floor(Date.now() / 1000);
      billingStore()
        .prepare('INSERT OR IGNORE INTO billing_usage_events(id,tenant_id,operation_id,batch_quantity,recorded_at) VALUES(?,?,?,?,?)')
        .run(identifier, tenant(), input.operationId, input.batchQuantity, recordedAt);
      return { identifier, batchQuantity: input.batchQuantity };
    });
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

// Reconcile current Stripe state rather than trusting an old delivery snapshot.
// A single installation uses one Node process and a durable SQLite event ledger.
let queue = Promise.resolve();
export function processStripeEvent(event, api = stripeRequest) {
  const work = queue.then(async () => {
    const sql = billingStore();
    if (sql.prepare('SELECT id FROM billing_events WHERE id=?').get(event.id)) return { received: true, duplicate: true };
    const object = event.data.object;
    const supported = ['invoice.paid', 'invoice.payment_failed', 'invoice.updated', 'invoice.voided', 'invoice.marked_uncollectible',
      'customer.subscription.created', 'customer.subscription.updated', 'customer.subscription.deleted', 'checkout.session.completed'];
    if (!supported.includes(event.type)) return { received: true, ignored: true };
    const row = sql.prepare('SELECT * FROM tenant_billing WHERE customer_id=?').get(objectId(object.customer) || '');
    check(row, 503, 'Cliente Stripe ainda não vinculado; reenvie o evento após o cadastro.');
    const subscriptions = await api(`subscriptions?customer=${encodeURIComponent(row.customer_id)}&status=all&limit=100`);
    check(!subscriptions.has_more, 503, 'Reconciliação exige paginação de assinaturas.');
    const active = subscriptions.data.find(s => s.status === 'active' || s.status === 'trialing') ?? subscriptions.data[0];
    let invoice;
    if (event.type.startsWith('invoice.')) invoice = await api(`invoices/${object.id}`);
    transaction(() => {
      if (invoice) {
        check(objectId(invoice.customer) === row.customer_id, 400, 'Cliente da fatura divergente.');
        const until = Number(invoice.metadata?.coverage_until || 0);
        const amountMinor = Number.isSafeInteger(invoice.amount_paid) && invoice.status === 'paid'
          ? invoice.amount_paid
          : Number.isSafeInteger(invoice.amount_due)
            ? invoice.amount_due
            : Number.isSafeInteger(invoice.total)
              ? invoice.total
              : 0;
        const currency = typeof invoice.currency === 'string' && invoice.currency.length === 3 ? invoice.currency.toLowerCase() : 'usd';
        const settledAt = Number.isSafeInteger(invoice.status_transitions?.paid_at)
          ? invoice.status_transitions.paid_at
          : invoice.status === 'paid'
            ? invoice.created
            : null;
        const periodStart = Number.isSafeInteger(invoice.period_start) ? invoice.period_start : null;
        const periodEnd = Number.isSafeInteger(invoice.period_end) ? invoice.period_end : null;
        sql.prepare(`INSERT INTO billing_invoices (id,tenant_id,status,due_date,created,valid_until,amount_minor,currency,settled_at,period_start,period_end)
          VALUES(?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET status=excluded.status,due_date=excluded.due_date,valid_until=excluded.valid_until,
          amount_minor=excluded.amount_minor,currency=excluded.currency,settled_at=COALESCE(excluded.settled_at,billing_invoices.settled_at),
          period_start=COALESCE(excluded.period_start,billing_invoices.period_start),period_end=COALESCE(excluded.period_end,billing_invoices.period_end)`)
          .run(invoice.id, row.tenant_id, invoice.status || 'draft', invoice.due_date ?? null, invoice.created,
            invoice.metadata?.tenant_id === row.tenant_id && invoice.metadata?.plan_tier === 'enterprise' && Number.isSafeInteger(until) ? until : 0,
            amountMinor, currency, settledAt, periodStart, periodEnd);
      }
      const until = sql.prepare("SELECT MAX(valid_until) AS value FROM billing_invoices WHERE tenant_id=? AND status='paid'").get(row.tenant_id).value || 0;
      sql.prepare('UPDATE tenant_billing SET subscription_id=?,subscription_status=?,plan_tier=?,enterprise_until=? WHERE tenant_id=?')
        .run(active?.id ?? null, active?.status ?? 'canceled', until > Date.now() / 1000 ? 'enterprise' : active?.metadata?.plan_tier ?? null, until, row.tenant_id);
      sql.prepare('INSERT INTO billing_events VALUES(?,?)').run(event.id, Date.now());
    });
    if (!ok || !data?.url) {
      mapGatewayError(status, data, 'Não foi possível criar a sessão de Checkout.');
    }
    return {
      id: data.session_id,
      sessionId: data.session_id,
      url: data.url,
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
    return {
      id: data.session_id,
      sessionId: data.session_id,
      url: data.url,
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

export async function stripeWebhook() {
  check(
    false,
    410,
    'Webhooks do Stripe são processados pelo gateway cloud (arkhe-provenance-mcp em POST /v1/billing/webhooks/stripe).',
  );
}

function defaultMonthBounds(now = new Date()) {
  const y = now.getUTCFullYear(), m = now.getUTCMonth();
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
    check(checkDate.getUTCFullYear() === y && checkDate.getUTCMonth() === m - 1 && checkDate.getUTCDate() === d, 400, 'Data inválida.');
    return Math.floor(ms / 1000) + (isEnd ? 86400 : 0);
  }
  const ms = Date.parse(trimmed);
  check(Number.isFinite(ms), 400, 'Timestamp inválido.');
  return Math.floor(ms / 1000);
}

function cloudBillingBaseUrl() {
  const raw = process.env.ARKHE_BILLING_API_URL?.trim();
  if (!raw) return null;
  let parsed;
  try { parsed = new URL(raw); } catch { check(false, 503, 'ARKHE_BILLING_API_URL inválida.'); }
  check(parsed.protocol === 'https:' || parsed.protocol === 'http:', 503, 'ARKHE_BILLING_API_URL deve usar HTTP ou HTTPS.');
  return raw.replace(/\/+$/, '');
}

async function cloudBillingGet(path, searchParams, tenantId) {
  const base = cloudBillingBaseUrl();
  const qs = searchParams.toString();
  const url = `${base}${path}${qs ? `?${qs}` : ''}`;
  const headers = { Accept: 'application/json', 'X-Arkhe-Tenant': tenantId };
  if (process.env.ARKHE_BILLING_API_TOKEN) headers.Authorization = `Bearer ${process.env.ARKHE_BILLING_API_TOKEN}`;
  const response = await fetch(url, { method: 'GET', headers, signal: AbortSignal.timeout(15000) });
  let payload;
  try { payload = await response.json(); } catch { payload = null; }
  check(response.ok && payload, response.status >= 400 && response.status < 500 ? response.status : 502, payload?.error || 'Falha ao consultar API cloud de faturamento.');
  return payload;
}

export async function billingUsage(params = {}) {
  const sp = params instanceof URLSearchParams ? params : new URLSearchParams(params);
  const granularity = sp.get('granularity') || 'day';
  check(granularity === 'day' || granularity === 'month', 400, "Parâmetro granularity deve ser 'day' ou 'month'.");
  const fromParam = sp.get('from');
  const toParam = sp.get('to');
  const defaults = defaultMonthBounds();
  const fromSec = fromParam ? parseDateBound(fromParam, false) : defaults.fromSec;
  const toSec = toParam ? parseDateBound(toParam, true) : defaults.toSec;
  check(fromSec < toSec, 400, 'Parâmetro from deve ser anterior a to.');

  const id = tenant();
  if (cloudBillingBaseUrl()) {
    const query = new URLSearchParams({ granularity });
    if (fromParam) query.set('from', fromParam);
    if (toParam) query.set('to', toParam);
    const data = await cloudBillingGet('/v1/billing/usage', query, id);
    const localState = (() => { try { return billingState(); } catch { return null; } })();
    return {
      schema: data.schema || 'arkhe-billing-usage/v1',
      source: 'cloud',
      tenantId: data.tenant_id || id,
      plan: data.plan_tier ?? localState?.plan ?? null,
      planName: data.plan_name ?? (data.plan_tier ? PLAN_CATALOG[data.plan_tier]?.name ?? data.plan_tier : null),
      status: data.status || localState?.status || 'unconfigured',
      anchoringAllowed: localState ? localState.anchoringAllowed : data.status === 'active',
      customerId: localState?.customerId ?? null,
      granularity: data.granularity || granularity,
      from: data.from,
      to: data.to,
      currency: data.currency || 'USD',
      totalUnits: Number(data.total_units || 0),
      includedUnits: Number(data.included_units || 0),
      overageUnits: Number(data.overage_units || 0),
      quotaUtilizationPct: Number(data.quota_utilization_pct || 0),
      monthlyBaseMinor: Number(data.monthly_base_minor || 0),
      unitPriceMinor: Number(data.unit_price_minor || 0),
      overageCostMinor: Number(data.overage_cost_minor || 0),
      estimatedCostMinor: Number(data.estimated_cost_minor || 0),
      buckets: Array.isArray(data.buckets) ? data.buckets.map(b => ({ bucket: String(b.bucket), units: Number(b.units || 0) })) : [],
    };
  }

  const sql = billingStore();
  const state = billingState();
  const fmt = granularity === 'month' ? '%Y-%m' : '%Y-%m-%d';
  const rows = sql.prepare(
    `SELECT strftime(?, datetime(recorded_at, 'unixepoch')) AS bucket, COALESCE(SUM(batch_quantity), 0) AS units
     FROM billing_usage_events
     WHERE tenant_id=? AND recorded_at>=? AND recorded_at<?
     GROUP BY bucket
     ORDER BY bucket ASC`
  ).all(fmt, id, fromSec, toSec);
  const buckets = rows.map(r => ({ bucket: r.bucket, units: Number(r.units || 0) }));
  const totalUnits = buckets.reduce((acc, row) => acc + row.units, 0);
  const plan = state.plan ? PLAN_CATALOG[state.plan] ?? null : null;
  const includedUnits = plan ? plan.includedUnits : 0;
  const overageUnits = Math.max(0, totalUnits - includedUnits);
  const quotaUtilizationPct = includedUnits > 0 ? Math.round((totalUnits / includedUnits) * 10000) / 100 : 0;
  const monthlyBaseMinor = plan ? plan.monthlyBaseMinor : 0;
  const unitPriceMinor = plan ? plan.unitPriceMinor : 25;
  const overageCostMinor = overageUnits * unitPriceMinor;
  const estimatedCostMinor = plan ? monthlyBaseMinor + overageCostMinor : totalUnits * unitPriceMinor;

  return {
    schema: 'arkhe-billing-usage/v1',
    source: 'local',
    tenantId: id,
    plan: state.plan,
    planName: plan?.name ?? null,
    status: state.status,
    anchoringAllowed: state.anchoringAllowed,
    customerId: state.customerId,
    granularity,
    from: new Date(fromSec * 1000).toISOString(),
    to: new Date(toSec * 1000).toISOString(),
    currency: plan?.currency ?? 'USD',
    totalUnits,
    includedUnits,
    overageUnits,
    quotaUtilizationPct,
    monthlyBaseMinor,
    unitPriceMinor,
    overageCostMinor,
    estimatedCostMinor,
    buckets,
  };
}

export async function billingInvoices(params = {}) {
  const sp = params instanceof URLSearchParams ? params : new URLSearchParams(params);
  const rawLimit = sp.get('limit');
  let limit = 20;
  if (rawLimit !== null && rawLimit !== '') {
    check(/^\d+$/.test(rawLimit), 400, 'Parâmetro limit inválido.');
    limit = Number(rawLimit);
    check(limit >= 1 && limit <= 100, 400, 'Parâmetro limit deve estar entre 1 e 100.');
  }
  const cursor = sp.get('cursor') || null;
  const id = tenant();

  if (cloudBillingBaseUrl()) {
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    const data = await cloudBillingGet('/v1/billing/invoices', query, id);
    const invoices = Array.isArray(data.invoices) ? data.invoices.map(inv => ({
      id: inv.stripe_invoice_id,
      status: inv.status,
      currency: String(inv.currency || 'USD').toUpperCase(),
      totalMinor: Number(inv.total_minor || 0),
      createdAt: inv.updated_at || inv.settled_at || null,
      dueDate: null,
      settledAt: inv.settled_at || null,
      periodStart: null,
      periodEnd: null,
    })) : [];
    return {
      schema: data.schema || 'arkhe-billing-invoices/v1',
      source: 'cloud',
      tenantId: data.tenant_id || id,
      invoices,
      nextCursor: data.next_cursor ?? null,
      hasMore: Boolean(data.has_more),
    };
  }

  const sql = billingStore();
  let cursorTs = null, cursorId = null;
  if (cursor) {
    const sep = cursor.indexOf('|');
    check(sep > 0 && sep < cursor.length - 1, 400, 'Cursor de paginação inválido.');
    const rawTs = cursor.slice(0, sep);
    cursorId = cursor.slice(sep + 1);
    check(/^\d+$/.test(rawTs) && cursorId.length <= 128, 400, 'Cursor de paginação inválido.');
    cursorTs = Number(rawTs);
  }

  const rows = cursorTs !== null
    ? sql.prepare(
      `SELECT id, status, due_date, created, amount_minor, currency, settled_at, period_start, period_end
       FROM billing_invoices
       WHERE tenant_id=?
         AND (COALESCE(settled_at, created) < ? OR (COALESCE(settled_at, created) = ? AND id < ?))
       ORDER BY COALESCE(settled_at, created) DESC, id DESC
       LIMIT ?`
    ).all(id, cursorTs, cursorTs, cursorId, limit + 1)
    : sql.prepare(
      `SELECT id, status, due_date, created, amount_minor, currency, settled_at, period_start, period_end
       FROM billing_invoices
       WHERE tenant_id=?
       ORDER BY COALESCE(settled_at, created) DESC, id DESC
       LIMIT ?`
    ).all(id, limit + 1);

  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  const last = page.at(-1);
  const nextCursor = hasMore && last ? `${last.settled_at ?? last.created}|${last.id}` : null;

  return {
    schema: 'arkhe-billing-invoices/v1',
    source: 'local',
    tenantId: id,
    invoices: page.map(row => ({
      id: row.id,
      status: row.status,
      currency: String(row.currency || 'USD').toUpperCase(),
      totalMinor: Number(row.amount_minor || 0),
      createdAt: row.created ? new Date(row.created * 1000).toISOString() : null,
      dueDate: row.due_date ? new Date(row.due_date * 1000).toISOString() : null,
      settledAt: row.settled_at ? new Date(row.settled_at * 1000).toISOString() : null,
      periodStart: row.period_start ? new Date(row.period_start * 1000).toISOString() : null,
      periodEnd: row.period_end ? new Date(row.period_end * 1000).toISOString() : null,
    })),
    nextCursor,
    hasMore,
  };
}
