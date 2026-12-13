import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-billing-gateway-'));
process.env.ARKHE_BILLING_GATEWAY_URL = 'https://mcp.arkhe.test';
process.env.ARKHE_BILLING_BEARER_TOKEN = 'jwt_tenant_acme_fixture';
process.env.ARKHE_BILLING_ENFORCE = 'true';

const { billingPlans, billingState, requireBillingAccess, billingAction } = await import(
  '../lib/billing.mjs'
);
const { db } = await import('../lib/store.mjs');

test('entitlement accepts both active and trialing statuses and blocks non-entitled statuses with 402', async () => {
  const originalFetch = globalThis.fetch;
  let accountResponse = {
    status: 200,
    body: {
      schema: 'arkhe-billing-account/v1',
      tenant_id: 'org-acme-br',
      stripe_customer_id: 'cus_acme_1',
      stripe_subscription_id: 'sub_acme_1',
      plan_tier: 'pro',
      status: 'trialing',
      anchoring_allowed: true,
      updated_at: '2026-12-13T10:00:00Z',
    },
  };
  globalThis.fetch = async (url, options) => {
    assert.equal(url, 'https://mcp.arkhe.test/v1/billing/account');
    assert.equal(options.headers.Authorization, 'Bearer jwt_tenant_acme_fixture');
    return Response.json(accountResponse.body, { status: accountResponse.status });
  };

  try {
    // 1. Trialing unlocks anchoring.
    const trialing = await billingState();
    assert.equal(trialing.tenantId, 'org-acme-br');
    assert.equal(trialing.status, 'trialing');
    assert.equal(trialing.anchoringAllowed, true);
    await requireBillingAccess();

    // 2. Active unlocks anchoring.
    accountResponse.body = { ...accountResponse.body, status: 'active', anchoring_allowed: true };
    const active = await billingState();
    assert.equal(active.status, 'active');
    assert.equal(active.anchoringAllowed, true);
    await requireBillingAccess();

    // 3. Canceled / past_due / missing account blocks with HTTP 402.
    accountResponse.body = { ...accountResponse.body, status: 'canceled', anchoring_allowed: false };
    await assert.rejects(requireBillingAccess(), { status: 402 });

    accountResponse = { status: 404, body: { error: 'billing account not found for tenant' } };
    const unconfigured = await billingState();
    assert.equal(unconfigured.status, 'unconfigured');
    assert.equal(unconfigured.anchoringAllowed, false);
    await assert.rejects(requireBillingAccess(), { status: 402 });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('fails closed with HTTP 503 when ARKHE_BILLING_ENFORCE=true and gateway is unreachable', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error('ECONNREFUSED');
  };
  try {
    await assert.rejects(requireBillingAccess(), { status: 503 });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('supports documented offline/air-gapped bypass when ARKHE_BILLING_ENFORCE=false', async () => {
  const savedEnforce = process.env.ARKHE_BILLING_ENFORCE;
  const savedUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  process.env.ARKHE_BILLING_ENFORCE = 'false';
  delete process.env.ARKHE_BILLING_GATEWAY_URL;
  try {
    await requireBillingAccess();
    const state = await billingState();
    assert.equal(state.mode, 'offline-bypass');
    assert.equal(state.status, 'offline_bypass');
    assert.equal(state.anchoringAllowed, true);
    const catalog = await billingPlans();
    assert.equal(catalog.mode, 'offline-bypass');
    assert.deepEqual(catalog.plans, []);
  } finally {
    process.env.ARKHE_BILLING_ENFORCE = savedEnforce;
    process.env.ARKHE_BILLING_GATEWAY_URL = savedUrl;
  }
});

test('checkout and portal actions proxy arkhe-provenance-mcp without trusting browser tenant_id or writing SQLite', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, options) => {
    const parsedUrl = new URL(url);
    const parsedBody = options.body ? JSON.parse(options.body) : null;
    calls.push({
      method: options.method,
      path: parsedUrl.pathname,
      auth: options.headers.Authorization,
      body: parsedBody,
    });
    if (parsedUrl.pathname === '/v1/billing/plans') {
      return Response.json({
        schema: 'arkhe-billing-plans/v1',
        plans: [
          {
            tier: 'starter',
            name: 'Starter',
            description: 'Starter plan',
            billing_mode: 'metered',
            currencies: ['USD', 'BRL'],
          },
          {
            tier: 'pro',
            name: 'Pro',
            description: 'Pro plan',
            billing_mode: 'subscription',
            currencies: ['USD', 'BRL'],
          },
        ],
      });
    }
    if (parsedUrl.pathname === '/v1/billing/checkout-sessions') {
      return Response.json({
        session_id: 'cs_live_123',
        url: 'https://checkout.stripe.com/c/pay/cs_live_123',
        stripe_customer_id: 'cus_acme_1',
        plan_tier: parsedBody.plan_tier,
        tenant_id: 'org-acme-br',
      });
    }
    if (parsedUrl.pathname === '/v1/billing/portal-sessions') {
      return Response.json({
        session_id: 'bps_live_456',
        url: 'https://billing.stripe.com/p/session/bps_live_456',
        stripe_customer_id: 'cus_acme_1',
        tenant_id: 'org-acme-br',
      });
    }
    return Response.json({ error: 'not found' }, { status: 404 });
  };

  try {
    // Non-owner rejected with 403.
    await assert.rejects(
      billingAction('checkout', { plan: 'pro' }, { role: 'author' }, 'http://127.0.0.1:3003'),
      { status: 403 },
    );

    // Plans fetched from gateway.
    const catalog = await billingPlans();
    assert.equal(catalog.plans.length, 2);

    // Checkout ignores any browser-supplied tenant_id and forwards only validated fields.
    const checkout = await billingAction(
      'checkout',
      { plan: 'pro', currency: 'brl', tenant_id: 'evil-tenant', tenantId: 'evil-tenant' },
      { role: 'owner' },
      'http://127.0.0.1:3003',
    );
    assert.equal(checkout.url, 'https://checkout.stripe.com/c/pay/cs_live_123');
    const checkoutCall = calls.find(c => c.path === '/v1/billing/checkout-sessions');
    assert.equal(checkoutCall.auth, 'Bearer jwt_tenant_acme_fixture');
    assert.deepEqual(checkoutCall.body, {
      plan_tier: 'pro',
      success_url: 'http://127.0.0.1:3003/faturamento?billing=success',
      cancel_url: 'http://127.0.0.1:3003/faturamento?billing=canceled',
      currency: 'BRL',
    });

    // Portal returns dynamic Stripe Customer Portal URL.
    const portal = await billingAction('portal', {}, { role: 'owner' }, 'http://127.0.0.1:3003');
    assert.equal(portal.url, 'https://billing.stripe.com/p/session/bps_live_456');

    // Deferred enterprise endpoints return 501.
    await assert.rejects(
      billingAction('usage', { batchQuantity: 1 }, { role: 'owner' }, 'http://127.0.0.1:3003'),
      { status: 501 },
    );
    await assert.rejects(
      billingAction('invoice', {}, { role: 'owner' }, 'http://127.0.0.1:3003'),
      { status: 501 },
    );

    // Confirm no local SQLite tenant_billing table was created.
    const sql = db();
    const table = sql
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tenant_billing'")
      .get();
    assert.equal(table, undefined, 'cloud gateway mode must not create local tenant_billing table');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('HTTP BFF proxy enforces session, owner role, Origin and routes /api/billing, /plans, /usage, /invoices', async () => {
  execFileSync(process.execPath, ['scripts/setup.mjs'], {
    cwd: fileURLToPath(new URL('..', import.meta.url)),
    env: process.env,
    stdio: 'pipe',
  });
  const { handle } = await import('../lib/http.mjs');
  const base = 'http://127.0.0.1:3003';

  const webhook = await handle(
    new Request(`${base}/api/billing/webhook`, { method: 'POST', body: '{}' }),
    ['billing', 'webhook'],
  );
  assert.equal(webhook.status, 410);

  const noSession = await handle(new Request(`${base}/api/billing`), ['billing']);
  assert.equal(noSession.status, 401);

  const wrongOrigin = await handle(
    new Request(`${base}/api/billing/portal`, {
      method: 'POST',
      headers: { Origin: 'https://other.invalid' },
      body: '{}',
    }),
    ['billing', 'portal'],
  );
  assert.equal(wrongOrigin.status, 403);

  const creds = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
  const ownerCred = creds.find(row => row.email.startsWith('owner@'));
  const login = await handle(
    new Request(`${base}/api/login`, {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify(ownerCred),
    }),
    ['login'],
  );
  const cookie = login.headers.get('set-cookie').split(';')[0];

  // Non-owner sessions must receive HTTP 403 on /api/billing/usage and /api/billing/invoices.
  const authorCred = creds.find(row => row.email.startsWith('author@'));
  assert.ok(authorCred, 'author fixture credential required');
  const authorLogin = await handle(
    new Request(`${base}/api/login`, {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify(authorCred),
    }),
    ['login'],
  );
  const authorCookie = authorLogin.headers.get('set-cookie').split(';')[0];
  const authorUsage = await handle(
    new Request(`${base}/api/billing/usage`, { headers: { Cookie: authorCookie } }),
    ['billing', 'usage'],
  );
  assert.equal(authorUsage.status, 403);
  const authorInvoices = await handle(
    new Request(`${base}/api/billing/invoices`, { headers: { Cookie: authorCookie } }),
    ['billing', 'invoices'],
  );
  assert.equal(authorInvoices.status, 403);

  const originalFetch = globalThis.fetch;
  const proxiedUrls = [];
  globalThis.fetch = async (url, options) => {
    const strUrl = String(url);
    if (strUrl.endsWith('/v1/billing/account')) {
      return Response.json({
        schema: 'arkhe-billing-account/v1',
        tenant_id: 'org-acme-br',
        stripe_customer_id: 'cus_acme_1',
        stripe_subscription_id: 'sub_acme_1',
        plan_tier: 'pro',
        status: 'trialing',
        anchoring_allowed: true,
        updated_at: '2026-12-13T10:00:00Z',
      });
    }
    if (strUrl.endsWith('/v1/billing/plans')) {
      return Response.json({
        schema: 'arkhe-billing-plans/v1',
        plans: [
          {
            tier: 'pro',
            name: 'Pro',
            description: 'Pro',
            billing_mode: 'subscription',
            currencies: ['USD', 'BRL'],
          },
        ],
      });
    }
    if (strUrl.includes('/v1/billing/usage')) {
      proxiedUrls.push({
        url: strUrl,
        auth: options.headers.Authorization,
        tenant: options.headers['X-Arkhe-Tenant'],
      });
      return Response.json({
        schema: 'arkhe-billing-usage/v1',
        tenant_id: 'org-acme-br',
        plan_tier: 'pro',
        plan_name: 'Pro',
        status: 'active',
        granularity: 'day',
        from: '2026-12-01T00:00:00Z',
        to: '2027-01-01T00:00:00Z',
        currency: 'USD',
        total_units: 68420,
        included_units: 100000,
        overage_units: 0,
        quota_utilization_pct: 68.42,
        monthly_base_minor: 29900,
        unit_price_minor: 15,
        overage_cost_minor: 0,
        estimated_cost_minor: 29900,
        buckets: [{ bucket: '2026-12-01', units: 68420 }],
      });
    }
    if (strUrl.includes('/v1/billing/invoices')) {
      proxiedUrls.push({
        url: strUrl,
        auth: options.headers.Authorization,
        tenant: options.headers['X-Arkhe-Tenant'],
      });
      return Response.json({
        schema: 'arkhe-billing-invoices/v1',
        tenant_id: 'org-acme-br',
        has_more: false,
        next_cursor: null,
        invoices: [
          {
            stripe_invoice_id: 'in_cloud_1',
            status: 'paid',
            currency: 'USD',
            total_minor: 29900,
            settled_at: '2026-12-05T12:00:00Z',
            updated_at: '2026-12-05T12:00:00Z',
          },
        ],
      });
    }
    return Response.json({ error: 'unexpected' }, { status: 404 });
  };

  try {
    const stateResp = await handle(
      new Request(`${base}/api/billing`, { headers: { Cookie: cookie } }),
      ['billing'],
    );
    assert.equal(stateResp.status, 200);
    const stateJson = await stateResp.json();
    assert.equal(stateJson.tenantId, 'org-acme-br');
    assert.equal(stateJson.anchoringAllowed, true);

    const plansResp = await handle(
      new Request(`${base}/api/billing/plans`, { headers: { Cookie: cookie } }),
      ['billing', 'plans'],
    );
    assert.equal(plansResp.status, 200);
    const plansJson = await plansResp.json();
    assert.equal(plansJson.plans.length, 1);
    assert.equal(plansJson.plans[0].tier, 'pro');

    // Gateway-backed usage & invoices fallback when ARKHE_BILLING_API_URL is unset.
    const defaultUsage = await (
      await handle(
        new Request(`${base}/api/billing/usage?granularity=day`, { headers: { Cookie: cookie } }),
        ['billing', 'usage'],
      )
    ).json();
    assert.equal(defaultUsage.schema, 'arkhe-billing-usage/v1');
    assert.equal(defaultUsage.tenantId, 'org-acme-br');
    assert.equal(defaultUsage.anchoringAllowed, true);

    // Cloud proxy mode forwards usage and invoice reads when ARKHE_BILLING_API_URL is configured.
    process.env.ARKHE_BILLING_API_URL = 'https://billing.arkhe.test';
    process.env.ARKHE_BILLING_API_TOKEN = 'tok_test_cloud';
    const cloudUsage = await (
      await handle(
        new Request(`${base}/api/billing/usage?from=2026-12-01&to=2026-12-31`, {
          headers: { Cookie: cookie },
        }),
        ['billing', 'usage'],
      )
    ).json();
    assert.equal(cloudUsage.source, 'cloud');
    assert.equal(cloudUsage.totalUnits, 68420);
    assert.equal(cloudUsage.quotaUtilizationPct, 68.42);

    const cloudInv = await (
      await handle(
        new Request(`${base}/api/billing/invoices?limit=10`, { headers: { Cookie: cookie } }),
        ['billing', 'invoices'],
      )
    ).json();
    assert.equal(cloudInv.source, 'cloud');
    assert.equal(cloudInv.invoices[0].id, 'in_cloud_1');
    assert.equal(proxiedUrls.length, 2);
    assert.equal(proxiedUrls[0].auth, 'Bearer tok_test_cloud');
    assert.equal(proxiedUrls[0].tenant, 'org-acme-br');
  } finally {
    globalThis.fetch = originalFetch;
    delete process.env.ARKHE_BILLING_API_URL;
    delete process.env.ARKHE_BILLING_API_TOKEN;
  }
});
