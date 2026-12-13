function check(ok, status, message) {
  if (!ok) throw Object.assign(new Error(message), { status });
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
