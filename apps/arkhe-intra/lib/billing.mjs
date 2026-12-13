function check(ok, status, message) {
  if (!ok) throw Object.assign(new Error(message), { status });
}

const PLAN_CATALOG = {
  starter: {
    name: 'Starter',
    includedUnits: 10000,
    monthlyBaseMinor: 4900,
    unitPriceMinor: 25,
    currency: 'USD',
  },
  pro: {
    name: 'Pro',
    includedUnits: 100000,
    monthlyBaseMinor: 29900,
    unitPriceMinor: 15,
    currency: 'USD',
  },
  enterprise: {
    name: 'Enterprise Sovereign',
    includedUnits: 1000000,
    monthlyBaseMinor: 149900,
    unitPriceMinor: 8,
    currency: 'USD',
  },
};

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

  if (!ok || !data || typeof data !== 'object') {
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

export async function billingAction(action, input, user, baseUrl) {
  check(user?.role === 'owner', 403, 'Faturamento exige o responsável pela governança.');
  const payload = input && typeof input === 'object' ? input : {};
  const originUrl = String(baseUrl || '').replace(/\/+$/, '');

  if (action === 'checkout') {
    const planTier = payload.plan_tier ?? payload.plan;
    check(
      typeof planTier === 'string' && ['starter', 'pro', 'enterprise'].includes(planTier),
      400,
      'Plano inválido. Selecione starter, pro ou enterprise.',
    );
    let currency;
    if (payload.currency !== undefined && payload.currency !== null && payload.currency !== '') {
      check(typeof payload.currency === 'string', 400, 'Moeda inválida.');
      const normalized = payload.currency.trim().toUpperCase();
      check(['BRL', 'USD'].includes(normalized), 400, 'Moeda inválida. Utilize BRL ou USD.');
      currency = normalized;
    }
    check(/^https?:\/\/[^\s/]+$/.test(originUrl), 400, 'URL de retorno inválida.');
    const { status, ok, data } = await gatewayFetch('/v1/billing/checkout-sessions', {
      method: 'POST',
      requireAuth: true,
      body: {
        plan_tier: planTier,
        success_url: `${originUrl}/faturamento?billing=success`,
        cancel_url: `${originUrl}/faturamento?billing=canceled`,
        ...(currency ? { currency } : {}),
      },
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

function cloudBillingBaseUrl() {
  const raw = process.env.ARKHE_BILLING_API_URL?.trim();
  if (!raw) return null;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    check(false, 503, 'ARKHE_BILLING_API_URL inválida.');
  }
  check(
    parsed.protocol === 'https:' || parsed.protocol === 'http:',
    503,
    'ARKHE_BILLING_API_URL deve usar HTTP ou HTTPS.',
  );
  return raw.replace(/\/+$/, '');
}

async function cloudBillingGet(path, searchParams, tenantId) {
  const base = cloudBillingBaseUrl();
  const qs = searchParams.toString();
  const url = `${base}${path}${qs ? `?${qs}` : ''}`;
  const headers = { Accept: 'application/json' };
  if (tenantId) headers['X-Arkhe-Tenant'] = tenantId;
  const token = process.env.ARKHE_BILLING_API_TOKEN?.trim() || rawBearerToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  let response;
  try {
    response = await fetch(url, { method: 'GET', headers, signal: AbortSignal.timeout(15000) });
  } catch {
    check(false, 503, 'Falha ao conectar na API cloud de faturamento.');
  }
  const payload = await parseJsonSafe(response);
  check(
    response.ok && payload,
    response.status >= 400 && response.status < 500 ? response.status : 502,
    payload?.error || 'Falha ao consultar API cloud de faturamento.',
  );
  return payload;
}

export async function billingUsage(params = {}) {
  const sp = params instanceof URLSearchParams ? params : new URLSearchParams(params);
  const granularity = sp.get('granularity') || 'day';
  check(
    granularity === 'day' || granularity === 'month',
    400,
    "Parâmetro granularity deve ser 'day' ou 'month'.",
  );
  const fromParam = sp.get('from');
  const toParam = sp.get('to');
  const defaults = defaultMonthBounds();
  const fromSec = fromParam ? parseDateBound(fromParam, false) : defaults.fromSec;
  const toSec = toParam ? parseDateBound(toParam, true) : defaults.toSec;
  check(fromSec < toSec, 400, 'Parâmetro from deve ser anterior a to.');

  if (cloudBillingBaseUrl()) {
    const gatewayState = await billingState().catch(() => null);
    const tenantId =
      process.env.ARKHE_BILLING_TENANT_ID?.trim() || gatewayState?.tenantId || 'default';
    const query = new URLSearchParams({ granularity });
    if (fromParam) query.set('from', fromParam);
    if (toParam) query.set('to', toParam);
    const data = await cloudBillingGet('/v1/billing/usage', query, tenantId);
    const planTier = data.plan_tier ?? gatewayState?.plan ?? null;
    const status = data.status || gatewayState?.status || 'unconfigured';
    return {
      schema: data.schema || 'arkhe-billing-usage/v1',
      source: 'cloud',
      tenantId: data.tenant_id || tenantId,
      plan: planTier,
      planName: data.plan_name ?? (planTier ? PLAN_CATALOG[planTier]?.name ?? planTier : null),
      status,
      anchoringAllowed: gatewayState
        ? gatewayState.anchoringAllowed
        : status === 'active' || status === 'trialing',
      customerId: gatewayState?.customerId ?? null,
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
      buckets: Array.isArray(data.buckets)
        ? data.buckets.map(b => ({ bucket: String(b.bucket), units: Number(b.units || 0) }))
        : [],
    };
  }

  const state = await billingState();
  const plan = state.plan ? PLAN_CATALOG[state.plan] ?? null : null;
  const includedUnits = plan ? plan.includedUnits : 0;
  const monthlyBaseMinor = plan ? plan.monthlyBaseMinor : 0;
  const unitPriceMinor = plan ? plan.unitPriceMinor : 25;

  return {
    schema: 'arkhe-billing-usage/v1',
    source: state.mode === 'offline-bypass' ? 'local' : 'cloud',
    tenantId: state.tenantId ?? process.env.ARKHE_BILLING_TENANT_ID?.trim() ?? 'local',
    plan: state.plan,
    planName: plan?.name ?? state.plan ?? null,
    status: state.status,
    anchoringAllowed: state.anchoringAllowed,
    customerId: state.customerId,
    granularity,
    from: new Date(fromSec * 1000).toISOString(),
    to: new Date(toSec * 1000).toISOString(),
    currency: plan?.currency ?? 'USD',
    totalUnits: 0,
    includedUnits,
    overageUnits: 0,
    quotaUtilizationPct: 0,
    monthlyBaseMinor,
    unitPriceMinor,
    overageCostMinor: 0,
    estimatedCostMinor: monthlyBaseMinor,
    buckets: [],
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

  if (cloudBillingBaseUrl()) {
    const gatewayState = await billingState().catch(() => null);
    const tenantId =
      process.env.ARKHE_BILLING_TENANT_ID?.trim() || gatewayState?.tenantId || 'default';
    const query = new URLSearchParams({ limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    const data = await cloudBillingGet('/v1/billing/invoices', query, tenantId);
    const invoices = Array.isArray(data.invoices)
      ? data.invoices.map(inv => ({
          id: inv.stripe_invoice_id,
          status: inv.status,
          currency: String(inv.currency || 'USD').toUpperCase(),
          totalMinor: Number(inv.total_minor || 0),
          createdAt: inv.updated_at || inv.settled_at || null,
          dueDate: null,
          settledAt: inv.settled_at || null,
          periodStart: null,
          periodEnd: null,
        }))
      : [];
    return {
      schema: data.schema || 'arkhe-billing-invoices/v1',
      source: 'cloud',
      tenantId: data.tenant_id || tenantId,
      invoices,
      nextCursor: data.next_cursor ?? null,
      hasMore: Boolean(data.has_more),
    };
  }

  const state = await billingState();
  return {
    schema: 'arkhe-billing-invoices/v1',
    source: state.mode === 'offline-bypass' ? 'local' : 'cloud',
    tenantId: state.tenantId ?? process.env.ARKHE_BILLING_TENANT_ID?.trim() ?? 'local',
    invoices: [],
    nextCursor: null,
    hasMore: false,
  };
}
