import { createHmac, timingSafeEqual, createHash } from 'node:crypto';
import { db, transaction } from './store.mjs';

function check(ok, status, message) { if (!ok) throw Object.assign(new Error(message), { status }); }
const tenant = () => {
  const id = process.env.ARKHE_BILLING_TENANT_ID;
  check(id && /^[a-zA-Z0-9_-]{1,100}$/.test(id), 503, 'Configure ARKHE_BILLING_TENANT_ID no servidor.');
  return id;
};
const PLAN_CATALOG = {
  starter: { planTier: 'starter', name: 'Starter', monthlyBaseMinor: 4900, unitPriceMinor: 25, includedUnits: 10000, currency: 'usd' },
  pro: { planTier: 'pro', name: 'Pro', monthlyBaseMinor: 29900, unitPriceMinor: 15, includedUnits: 100000, currency: 'usd' },
  enterprise: { planTier: 'enterprise', name: 'Enterprise Sovereign', monthlyBaseMinor: 149900, unitPriceMinor: 8, includedUnits: 1000000, currency: 'usd' },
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
      hosted_invoice_url TEXT, invoice_pdf_url TEXT);
    CREATE TABLE IF NOT EXISTS billing_operations (
      id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS billing_usage_events (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, units INTEGER NOT NULL,
      recorded_at INTEGER NOT NULL, stripe_synced INTEGER NOT NULL DEFAULT 1, cycle TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_billing_usage_events_tenant_cycle
      ON billing_usage_events (tenant_id, cycle, recorded_at);
    CREATE TABLE IF NOT EXISTS billing_quota_alerts (
      tenant_id TEXT NOT NULL, threshold_percent INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1, channel TEXT NOT NULL DEFAULT 'email',
      destination TEXT NOT NULL DEFAULT '', last_triggered_cycle TEXT, last_triggered_at INTEGER,
      PRIMARY KEY (tenant_id, threshold_percent));
    CREATE TABLE IF NOT EXISTS billing_quota_alert_deliveries (
      idempotency_key TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, cycle TEXT NOT NULL,
      threshold_percent INTEGER NOT NULL, channel TEXT NOT NULL, destination TEXT NOT NULL,
      triggered_at INTEGER NOT NULL, UNIQUE (tenant_id, cycle, threshold_percent));`);
  const cols = new Set(sql.prepare('PRAGMA table_info(billing_invoices)').all().map(c => c.name));
  if (!cols.has('amount_minor')) sql.exec("ALTER TABLE billing_invoices ADD COLUMN amount_minor INTEGER NOT NULL DEFAULT 0");
  if (!cols.has('currency')) sql.exec("ALTER TABLE billing_invoices ADD COLUMN currency TEXT NOT NULL DEFAULT 'usd'");
  if (!cols.has('hosted_invoice_url')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN hosted_invoice_url TEXT');
  if (!cols.has('invoice_pdf_url')) sql.exec('ALTER TABLE billing_invoices ADD COLUMN invoice_pdf_url TEXT');
  return sql;
}
export function billingState() {
  const sql = billingStore(), id = tenant();
  const row = sql.prepare('SELECT * FROM tenant_billing WHERE tenant_id=?').get(id);
  const now = Math.floor(Date.now() / 1000);
  const debt = sql.prepare("SELECT id FROM billing_invoices WHERE tenant_id=? AND (status='uncollectible' OR (status='open' AND (due_date IS NULL OR due_date<=?))) LIMIT 1").get(id, now);
  const entitled = row && (row.subscription_status === 'active' || row.enterprise_until > now);
  return { tenantId: id, customerId: row?.customer_id ?? null, plan: row?.plan_tier ?? null,
    status: debt ? 'past_due' : entitled ? 'active' : row?.subscription_status ?? 'unconfigured',
    anchoringAllowed: Boolean(entitled && !debt) };
}
export function requireBillingAccess() {
  if (process.env.ARKHE_BILLING_ENFORCE !== 'true') return;
  check(billingState().anchoringAllowed, 402, 'Ancoragem suspensa: faturamento sem cobertura ativa ou com pendências.');
}
export async function stripeRequest(path, params, key) {
  const secret = process.env.STRIPE_SECRET_KEY;
  check(secret && /^sk_test_/.test(secret), 503, 'Configure STRIPE_SECRET_KEY de teste na memória do processo.');
  const response = await fetch(`https://api.stripe.com/v1/${path}`, {
    method: params ? 'POST' : 'GET', signal: AbortSignal.timeout(20000),
    headers: { Authorization: `Bearer ${secret}`, 'Stripe-Version': '2025-06-30.basil',
      ...(key ? { 'Idempotency-Key': key } : {}) },
    ...(params ? { body: new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])) } : {})
  });
  check(response.ok, 502, 'Stripe recusou a operação. Verifique a configuração no Dashboard de teste.');
  return response.json();
}
function operationId(input) {
  check(typeof input.operationId === 'string' && /^[a-zA-Z0-9_-]{8,80}$/.test(input.operationId), 400, 'operationId deve ser estável entre tentativas (8–80 caracteres).');
  return input.operationId;
}
let operations = Promise.resolve();
function operation(name, input, run) {
  const work = operations.then(() => executeOperation(name, input, run));
  operations = work.catch(() => {}); return work;
}
async function executeOperation(name, input, run) {
  const sql = billingStore(), id = `${tenant()}:${name}:${operationId(input)}`;
  const digest = createHash('sha256').update(JSON.stringify(input)).digest('hex');
  const saved = sql.prepare('SELECT * FROM billing_operations WHERE id=?').get(id);
  if (saved) {
    check(saved.digest === digest, 409, 'operationId já utilizado com parâmetros diferentes.');
    if (saved.result) return JSON.parse(saved.result);
    check(Date.now() - saved.created_at < 23 * 3600000, 409, 'Operação pendente antiga: reconcilie no Stripe antes de repetir.');
  } else sql.prepare('INSERT INTO billing_operations VALUES(?,?,NULL,?)').run(id, digest, Date.now());
  const result = await run(id);
  sql.prepare('UPDATE billing_operations SET result=? WHERE id=?').run(JSON.stringify(result), id);
  return result;
}
function customer() {
  const row = billingStore().prepare('SELECT * FROM tenant_billing WHERE tenant_id=?').get(tenant());
  check(row, 409, 'Cadastre primeiro o cliente de faturamento.'); return row;
}
const objectId = value => typeof value === 'string' ? value : value?.id;

export async function billingAction(action, input, user, baseUrl) {
  check(user?.role === 'owner', 403, 'Faturamento exige o responsável pela governança.');
  if (action === 'customer') {
    check(typeof input.email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email) && input.email.length <= 254, 400, 'E-mail inválido.');
    return operation('customer', input, async key => {
      const existing = billingState().customerId;
      if (existing) return { customerId: existing };
      const result = await stripeRequest('customers', { email: input.email, 'metadata[tenant_id]': tenant() }, key);
      billingStore().prepare('INSERT INTO tenant_billing(tenant_id,customer_id) VALUES(?,?)').run(tenant(), result.id);
      return { customerId: result.id };
    });
  }
  const row = customer();
  if (action === 'checkout') {
    check(['starter', 'pro'].includes(input.plan), 400, 'Plano inválido.');
    const price = process.env[`STRIPE_PRICE_${input.plan.toUpperCase()}`];
    check(price && /^price_/.test(price), 503, 'Configure o preço recorrente do plano.');
    return operation('checkout', input, async key => {
      const current = customer();
      if (current.checkout_session_id) {
        const pending = await stripeRequest(`checkout/sessions/${current.checkout_session_id}`);
        if (pending.metadata?.arkhe_operation === key) return { id: pending.id, url: pending.url };
        check(pending.status === 'expired', 409, 'Checkout existente: conclua ou aguarde expiração antes de criar outro.');
      }
      check(!['active', 'trialing', 'past_due', 'unpaid', 'incomplete', 'paused'].includes(current.subscription_status) || !current.subscription_id, 409, 'Assinatura existente: utilize o portal.');
      const result = await stripeRequest('checkout/sessions', { mode: 'subscription', customer: row.customer_id,
        'line_items[0][price]': price, 'line_items[0][quantity]': 1,
        ...(process.env.STRIPE_PRICE_ANCHORING ? { 'line_items[1][price]': process.env.STRIPE_PRICE_ANCHORING } : {}),
        'subscription_data[metadata][tenant_id]': tenant(), 'subscription_data[metadata][plan_tier]': input.plan,
        'metadata[arkhe_operation]': key,
        client_reference_id: tenant(), success_url: `${baseUrl}/?billing=success`, cancel_url: `${baseUrl}/?billing=canceled` }, key);
      billingStore().prepare('UPDATE tenant_billing SET checkout_session_id=? WHERE tenant_id=?').run(result.id, tenant());
      return { id: result.id, url: result.url };
    });
  }
  if (action === 'portal') return operation('portal', input, async key => {
    const result = await stripeRequest('billing_portal/sessions', { customer: row.customer_id, return_url: baseUrl }, key);
    return { url: result.url };
  });
  if (action === 'invoice') {
    check(Number.isSafeInteger(input.amountInCents) && input.amountInCents > 0 && input.amountInCents <= 100000000, 400, 'Valor inválido em centavos.');
    check(['usd', 'brl'].includes(input.currency), 400, 'Moeda inválida.');
    check(typeof input.description === 'string' && input.description.length > 0 && input.description.length <= 500, 400, 'Descrição inválida.');
    check(Number.isSafeInteger(input.coverageUntil) && input.coverageUntil > Date.now() / 1000 && input.coverageUntil < Date.now() / 1000 + 366 * 86400, 400, 'coverageUntil deve ser um timestamp futuro, até 366 dias.');
    return operation('invoice', input, async key => {
      // Bind each item to its own invoice; never consume unrelated pending items.
      const invoice = await stripeRequest('invoices', { customer: row.customer_id, collection_method: 'send_invoice',
        days_until_due: 30, auto_advance: false, pending_invoice_items_behavior: 'exclude',
        'metadata[tenant_id]': tenant(), 'metadata[coverage_until]': input.coverageUntil,
        'metadata[plan_tier]': 'enterprise' }, `${key}:draft`);
      await stripeRequest('invoiceitems', { customer: row.customer_id, invoice: invoice.id,
        amount: input.amountInCents, currency: input.currency, description: input.description }, `${key}:item`);
      await stripeRequest(`invoices/${invoice.id}/finalize`, { auto_advance: false }, `${key}:finalize`);
      const sent = await stripeRequest(`invoices/${invoice.id}/send`, {}, `${key}:send`);
      billingStore().prepare(`INSERT INTO billing_invoices(
        id, tenant_id, status, due_date, created, valid_until, amount_minor, currency, hosted_invoice_url, invoice_pdf_url
      ) VALUES(?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(id) DO UPDATE SET
        status=excluded.status, due_date=excluded.due_date, amount_minor=excluded.amount_minor,
        currency=excluded.currency,
        hosted_invoice_url=COALESCE(excluded.hosted_invoice_url, billing_invoices.hosted_invoice_url),
        invoice_pdf_url=COALESCE(excluded.invoice_pdf_url, billing_invoices.invoice_pdf_url)`)
        .run(
          sent.id, tenant(), sent.status || 'open',
          sent.due_date ?? (Math.floor(Date.now() / 1000) + 30 * 86400),
          sent.created ?? Math.floor(Date.now() / 1000), input.coverageUntil,
          sent.total ?? input.amountInCents, (sent.currency || input.currency).toLowerCase(),
          sent.hosted_invoice_url ?? null, sent.invoice_pdf ?? null,
        );
      return { id: sent.id, url: sent.hosted_invoice_url, pdf: sent.invoice_pdf };
    });
  }
  if (action === 'usage') {
    requireBillingAccess();
    check(Number.isSafeInteger(input.batchQuantity) && input.batchQuantity > 0 && input.batchQuantity <= 1000000, 400, 'Quantidade de lotes inválida.');
    check(process.env.STRIPE_METER_EVENT_NAME, 503, 'Configure STRIPE_METER_EVENT_NAME.');
    return operation('usage', input, async key => {
      const identifier = createHash('sha256').update(key).digest('hex');
      await stripeRequest('billing/meter_events', { event_name: process.env.STRIPE_METER_EVENT_NAME,
        'payload[stripe_customer_id]': row.customer_id, 'payload[value]': input.batchQuantity, identifier }, key);
      const nowSec = Math.floor(Date.now() / 1000);
      const cycle = cycleKeyFor(new Date(nowSec * 1000));
      const sql = billingStore();
      sql.prepare('INSERT OR IGNORE INTO billing_usage_events(id, tenant_id, units, recorded_at, stripe_synced, cycle) VALUES(?,?,?,?,1,?)')
        .run(identifier, tenant(), input.batchQuantity, nowSec, cycle);
      evaluateQuotaAlerts(sql, tenant(), cycle);
      return { identifier, batchQuantity: input.batchQuantity };
    });
  }
  check(false, 404, 'Operação de faturamento não encontrada.');
}

export function verifyStripeEvent(raw, signature, now = Date.now()) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  check(secret, 503, 'Configure STRIPE_WEBHOOK_SECRET.');
  const parts = (signature || '').split(',').map(part => part.split('='));
  const stamp = parts.find(([name]) => name === 't')?.[1];
  check(/^\d+$/.test(stamp || '') && Math.abs(now / 1000 - Number(stamp)) <= 300, 400, 'Assinatura Stripe inválida ou expirada.');
  const expected = createHmac('sha256', secret).update(`${stamp}.`).update(raw).digest();
  check(parts.some(([name, value]) => name === 'v1' && /^[a-f0-9]{64}$/.test(value || '') && timingSafeEqual(expected, Buffer.from(value, 'hex'))), 400, 'Assinatura Stripe inválida.');
  let event; try { event = JSON.parse(raw.toString('utf8')); } catch { check(false, 400, 'Evento inválido.'); }
  check(event && /^evt_/.test(event.id) && event.data?.object && event.livemode === false, 400, 'Evento de teste inválido.');
  return event;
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
    const active = subscriptions.data.find(s => s.status === 'active') ?? subscriptions.data[0];
    let invoice;
    if (event.type.startsWith('invoice.')) invoice = await api(`invoices/${object.id}`);
    transaction(() => {
      if (invoice) {
        check(objectId(invoice.customer) === row.customer_id, 400, 'Cliente da fatura divergente.');
        const until = Number(invoice.metadata?.coverage_until || 0);
        const amountMinor = Number(invoice.total ?? invoice.amount_paid ?? invoice.amount_due ?? 0);
        const currency = String(invoice.currency || 'usd').toLowerCase();
        sql.prepare(`INSERT INTO billing_invoices(
            id, tenant_id, status, due_date, created, valid_until,
            amount_minor, currency, hosted_invoice_url, invoice_pdf_url
          ) VALUES(?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET
            status=excluded.status,
            due_date=excluded.due_date,
            valid_until=excluded.valid_until,
            amount_minor=CASE WHEN excluded.amount_minor > 0 THEN excluded.amount_minor ELSE billing_invoices.amount_minor END,
            currency=excluded.currency,
            hosted_invoice_url=COALESCE(excluded.hosted_invoice_url, billing_invoices.hosted_invoice_url),
            invoice_pdf_url=COALESCE(excluded.invoice_pdf_url, billing_invoices.invoice_pdf_url)`)
          .run(
            invoice.id, row.tenant_id, invoice.status || 'draft', invoice.due_date ?? null, invoice.created,
            invoice.metadata?.tenant_id === row.tenant_id && invoice.metadata?.plan_tier === 'enterprise' && Number.isSafeInteger(until) ? until : 0,
            Number.isSafeInteger(amountMinor) && amountMinor >= 0 ? amountMinor : 0,
            currency,
            invoice.hosted_invoice_url ?? null,
            invoice.invoice_pdf ?? null,
          );
      }
      const until = sql.prepare("SELECT MAX(valid_until) AS value FROM billing_invoices WHERE tenant_id=? AND status='paid'").get(row.tenant_id).value || 0;
      sql.prepare('UPDATE tenant_billing SET subscription_id=?,subscription_status=?,plan_tier=?,enterprise_until=? WHERE tenant_id=?')
        .run(active?.id ?? null, active?.status ?? 'canceled', until > Date.now() / 1000 ? 'enterprise' : active?.metadata?.plan_tier ?? null, until, row.tenant_id);
      sql.prepare('INSERT INTO billing_events VALUES(?,?)').run(event.id, Date.now());
    });
    return { received: true };
  });
  queue = work.catch(() => {}); return work;
}

export async function stripeWebhook(request) {
  const reader = request.body?.getReader(); check(reader, 400, 'Corpo ausente.');
  let size = 0; const chunks = [];
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    size += value.length; if (size > 262144) { await reader.cancel(); check(false, 413, 'Evento excede 256 KiB.'); }
    chunks.push(value);
  }
  return processStripeEvent(verifyStripeEvent(Buffer.concat(chunks), request.headers.get('stripe-signature')));
}

function resolvePlan(planTier) {
  return PLAN_CATALOG[planTier] || PLAN_CATALOG.starter;
}

export function evaluateQuotaAlerts(sql, tenantId, cycle = cycleKeyFor()) {
  const account = sql.prepare('SELECT plan_tier FROM tenant_billing WHERE tenant_id=?').get(tenantId);
  const plan = resolvePlan(account?.plan_tier);
  const totalRow = sql.prepare('SELECT COALESCE(SUM(units), 0) AS total FROM billing_usage_events WHERE tenant_id=? AND cycle=?').get(tenantId, cycle);
  const currentUnits = Number(totalRow?.total || 0);
  const usagePercent = plan.includedUnits > 0 ? Math.floor((currentUnits * 100) / plan.includedUnits) : 0;
  const rules = sql.prepare('SELECT * FROM billing_quota_alerts WHERE tenant_id=? AND enabled=1 ORDER BY threshold_percent ASC').all(tenantId);
  const triggered = [];
  const nowSec = Math.floor(Date.now() / 1000);
  for (const rule of rules) {
    if (usagePercent < rule.threshold_percent) continue;
    const key = `quota:${tenantId}:${cycle}:${rule.threshold_percent}`;
    const res = sql.prepare(`INSERT OR IGNORE INTO billing_quota_alert_deliveries(
      idempotency_key, tenant_id, cycle, threshold_percent, channel, destination, triggered_at
    ) VALUES(?,?,?,?,?,?,?)`).run(key, tenantId, cycle, rule.threshold_percent, rule.channel, rule.destination, nowSec);
    if (res.changes > 0) {
      sql.prepare('UPDATE billing_quota_alerts SET last_triggered_cycle=?, last_triggered_at=? WHERE tenant_id=? AND threshold_percent=?')
        .run(cycle, nowSec, tenantId, rule.threshold_percent);
      triggered.push({ idempotencyKey: key, thresholdPercent: rule.threshold_percent, channel: rule.channel, destination: rule.destination, triggeredAt: nowSec });
    }
  }
  return triggered;
}

export async function billingUsage({ cycle, refresh = false } = {}, api = stripeRequest) {
  const sql = billingStore(), id = tenant();
  const state = billingState();
  const window = parseCycleWindow(cycle);
  const plan = resolvePlan(state.plan);
  const events = sql.prepare(
    'SELECT units, recorded_at, stripe_synced FROM billing_usage_events WHERE tenant_id=? AND cycle=? ORDER BY recorded_at ASC',
  ).all(id, window.cycle);

  const dailyLocal = new Map();
  let localUnits = 0;
  let syncedLocalUnits = 0;
  for (const ev of events) {
    const units = Number(ev.units || 0);
    localUnits += units;
    if (ev.stripe_synced) syncedLocalUnits += units;
    const day = new Date(Number(ev.recorded_at) * 1000).toISOString().slice(0, 10);
    dailyLocal.set(day, (dailyLocal.get(day) || 0) + units);
  }

  let stripeUnits = null;
  const dailyStripe = new Map();
  let stale = false;
  let lastReconciledAt = null;
  let reconciliationError = null;
  let reconciliationStatus = events.length > 0 && syncedLocalUnits === localUnits ? 'reconciled' : 'local_only';

  const meterId = process.env.STRIPE_METER_ID;
  const canQueryStripe = Boolean(state.customerId && meterId && (api !== stripeRequest || process.env.STRIPE_SECRET_KEY));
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
        const resp = await api(`billing/meters/${encodeURIComponent(meterId)}/event_summaries?${qs.toString()}`);
        const data = Array.isArray(resp?.data) ? resp.data : [];
        let total = 0;
        const daily = new Map();
        for (const item of data) {
          const val = Math.max(0, Math.round(Number(item.aggregated_value || 0)));
          total += val;
          const day = new Date(Number(item.start_time || window.periodStart) * 1000).toISOString().slice(0, 10);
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
        reconciliationError = err?.message || 'Falha temporária na reconciliação com o Stripe.';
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
  const elapsedDays = nowSec <= window.periodStart
    ? 1
    : nowSec >= window.periodEnd
      ? window.totalDays
      : Math.max(1, (nowSec - window.periodStart) / 86400);
  const burnRatePerDay = Math.round(localUnits / elapsedDays);
  const projectedUnits = nowSec >= window.periodEnd ? localUnits : Math.round((localUnits / elapsedDays) * window.totalDays);
  const overageUnits = Math.max(0, projectedUnits - plan.includedUnits);
  const projectedCostMinor = plan.monthlyBaseMinor + overageUnits * plan.unitPriceMinor;
  const usagePercent = plan.includedUnits > 0 ? Math.round((localUnits / plan.includedUnits) * 1000) / 10 : 0;
  const divergenceUnits = stripeUnits === null ? 0 : localUnits - stripeUnits;
  const syncLagSeconds = lastReconciledAt === null ? null : Math.max(0, nowSec - lastReconciledAt);

  const allDays = Array.from(new Set([...dailyLocal.keys(), ...dailyStripe.keys()])).sort();
  let cumLocal = 0;
  let cumStripe = 0;
  const hasStripeSeries = dailyStripe.size > 0;
  const series = allDays.map(date => {
    cumLocal += dailyLocal.get(date) || 0;
    if (hasStripeSeries) cumStripe += dailyStripe.get(date) || 0;
    return {
      date,
      localUnits: cumLocal,
      stripeUnits: hasStripeSeries ? cumStripe : (stripeUnits !== null ? cumLocal : null),
    };
  });

  return {
    tenantId: id,
    cycle: window.cycle,
    periodStart: window.periodStart,
    periodEnd: window.periodEnd,
    plan: state.plan || plan.planTier,
    planName: plan.name,
    status: state.status,
    currency: plan.currency,
    includedUnits: plan.includedUnits,
    localUnits,
    stripeUnits,
    divergenceUnits,
    usagePercent,
    burnRatePerDay,
    projectedUnits,
    projectedCostMinor,
    reconciliationStatus,
    stale,
    lastReconciledAt,
    syncLagSeconds,
    reconciliationError,
    series,
  };
}

export function billingInvoices() {
  const sql = billingStore(), id = tenant();
  const rows = sql.prepare(
    `SELECT id, status, due_date, created, valid_until, amount_minor, currency, hosted_invoice_url, invoice_pdf_url
     FROM billing_invoices WHERE tenant_id=? ORDER BY created DESC, id DESC LIMIT 50`,
  ).all(id);
  return {
    tenantId: id,
    invoices: rows.map(row => ({
      id: row.id,
      period: cycleKeyFor(new Date(Number(row.created) * 1000)),
      status: row.status,
      dueDate: row.due_date ?? null,
      created: row.created,
      validUntil: row.valid_until || 0,
      totalMinor: Number(row.amount_minor || 0),
      currency: row.currency || 'usd',
      hostedInvoiceUrl: row.hosted_invoice_url ?? null,
      invoicePdfUrl: row.invoice_pdf_url ?? null,
    })),
  };
}

function validateAlertDestination(channel, destination) {
  const dest = String(destination || '').trim();
  if (channel === 'email') {
    check(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(dest) && dest.length <= 254, 400, 'Informe um e-mail válido para notificações de cota.');
    return dest;
  }
  if (channel === 'webhook') {
    let parsed;
    try { parsed = new URL(dest); } catch { check(false, 400, 'Informe uma URL HTTP(S) válida para webhook de cota.'); }
    check(['http:', 'https:'].includes(parsed.protocol) && Boolean(parsed.hostname), 400, 'Webhook de cota deve usar HTTP ou HTTPS.');
    return parsed.toString();
  }
  check(false, 400, 'Canal de alerta inválido; use email ou webhook.');
}

export function billingAlerts() {
  const sql = billingStore(), id = tenant(), currentCycle = cycleKeyFor();
  const rows = sql.prepare(
    'SELECT threshold_percent, enabled, channel, destination, last_triggered_cycle, last_triggered_at FROM billing_quota_alerts WHERE tenant_id=? ORDER BY threshold_percent ASC',
  ).all(id);
  const thresholds = rows.length > 0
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
    tenantId: id,
    cycle: currentCycle,
    channel: primary?.channel || 'email',
    destination: primary?.destination || '',
    thresholds,
  };
}

export function saveBillingAlerts(input, user) {
  check(user?.role === 'owner', 403, 'Alertas de cota exigem o responsável pela governança.');
  const id = tenant();
  if (input.tenantId !== undefined) {
    check(input.tenantId === id, 403, 'Não é permitido alterar alertas de outro tenant.');
  }
  check(Array.isArray(input.thresholds) && input.thresholds.length <= 20, 400, 'Envie uma lista válida de limites de cota (até 20 regras).');
  const defaultChannel = typeof input.channel === 'string' ? input.channel.trim().toLowerCase() : 'email';
  const defaultDestination = typeof input.destination === 'string' ? input.destination.trim() : '';
  const seen = new Set();
  const normalized = [];
  for (const item of input.thresholds) {
    check(item && typeof item === 'object', 400, 'Regra de alerta inválida.');
    const pct = Number(item.thresholdPercent);
    check(Number.isInteger(pct) && pct >= 1 && pct <= 100, 400, 'O percentual de cota deve ser um inteiro entre 1 e 100.');
    check(!seen.has(pct), 400, `Percentual de cota duplicado: ${pct}%.`);
    seen.add(pct);
    const enabled = Boolean(item.enabled);
    const channel = String(item.channel || defaultChannel || 'email').trim().toLowerCase();
    check(['email', 'webhook'].includes(channel), 400, 'Canal de alerta inválido; use email ou webhook.');
    const rawDest = item.destination !== undefined ? String(item.destination).trim() : defaultDestination;
    const destination = (enabled || rawDest.length > 0) ? validateAlertDestination(channel, rawDest) : '';
    normalized.push({ thresholdPercent: pct, enabled, channel, destination });
  }
  normalized.sort((a, b) => a.thresholdPercent - b.thresholdPercent);

  const sql = billingStore();
  const previous = new Map(
    sql.prepare('SELECT threshold_percent, last_triggered_cycle, last_triggered_at FROM billing_quota_alerts WHERE tenant_id=?')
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
        id, rule.thresholdPercent, rule.enabled ? 1 : 0, rule.channel, rule.destination,
        prev?.last_triggered_cycle ?? null, prev?.last_triggered_at ?? null,
      );
    }
  });
  evaluateQuotaAlerts(sql, id, cycleKeyFor());
  return billingAlerts();
}
