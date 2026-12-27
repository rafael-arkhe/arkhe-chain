import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-billing-gateway-'));
process.env.ARKHE_BILLING_GATEWAY_URL = 'https://mcp.arkhe.test';
process.env.ARKHE_BILLING_BEARER_TOKEN = 'jwt_tenant_acme_fixture';
process.env.ARKHE_BILLING_ENFORCE = 'true';
process.env.ARKHE_BILLING_TENANT_ID = 'test-tenant';

const {
  billingPlans,
  billingState,
  requireBillingAccess,
  billingAction,
  billingStore,
  billingUsage,
  billingInvoices,
  billingAlerts,
  saveBillingAlerts,
  evaluateQuotaAlerts,
  stripeRequest,
  DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS,
  INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES,
  purgeExpiredBillingOperationalRecords,
} = await import('../lib/billing.mjs');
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
    assert.equal(options.redirect, 'error', 'gatewayFetch deve enviar redirect: error');
    assert.equal(options.cache, 'no-store', 'gatewayFetch deve enviar cache: no-store');
    const parsedUrl = new URL(url);
    const parsedBody = options.body ? JSON.parse(options.body) : null;
    calls.push({ method: options.method, path: parsedUrl.pathname, auth: options.headers.Authorization, body: parsedBody });
    if (parsedUrl.pathname === '/v1/billing/plans') {
      return Response.json({
        schema: 'arkhe-billing-plans/v1',
        plans: [
          { tier: 'starter', name: 'Starter', description: 'Starter plan', billing_mode: 'metered', currencies: ['USD', 'BRL'] },
          { tier: 'pro', name: 'Pro', description: 'Pro plan', billing_mode: 'subscription', currencies: ['USD', 'BRL'] },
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

    // Confirm no local SQLite tenant_billing table was created by cloud gateway calls.
    const sql = db();
    const table = sql
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tenant_billing'")
      .get();
    assert.equal(table, undefined, 'cloud gateway mode must not create local tenant_billing table');
  } finally {
    globalThis.fetch = originalFetch;
  }

  // Hardening de egresso HTTP: URLs SSRF/metadados/credenciais, redirecionamento 302 e corpo > 1 MiB
  // em gatewayFetch, cloudBillingGet e stripeRequest.
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  const savedApiUrl = process.env.ARKHE_BILLING_API_URL;
  const savedApiToken = process.env.ARKHE_BILLING_API_TOKEN;
  const savedStripeKey = process.env.STRIPE_SECRET_KEY;
  const savedStripeMode = process.env.ARKHE_STRIPE_MODE;

  const blockedUrls = [
    'http://169.254.169.254',
    'https://169.254.169.254',
    'https://169.254.170.2',
    'https://metadata.google.internal',
    'https://user:pass@example.com',
    'http://example.com',
    'https://example.com?foo=bar',
    'https://example.com#frag',
  ];

  const trapRequests = [];
  const trapServer = http.createServer((req, res) => {
    trapRequests.push({ url: req.url, auth: req.headers.authorization || null });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise(resolve => trapServer.listen(0, '127.0.0.1', resolve));
  const { port: trapPort } = trapServer.address();

  const redirectServer = http.createServer((_req, res) => {
    res.writeHead(302, { Location: `http://127.0.0.1:${trapPort}/steal` });
    res.end();
  });
  await new Promise(resolve => redirectServer.listen(0, '127.0.0.1', resolve));
  const { port: redirectPort } = redirectServer.address();

  const oversizedBody = JSON.stringify({
    plans: [],
    invoices: [],
    data: [],
    pad: 'b'.repeat(1_100_000),
  });
  const oversizedServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(oversizedBody);
  });
  await new Promise(resolve => oversizedServer.listen(0, '127.0.0.1', resolve));
  const { port: oversizedPort } = oversizedServer.address();

  try {
    // 1. SSRF / metadata / credenciais embutidas / HTTP não-loopback rejeitados em gatewayFetch e cloudBillingGet.
    for (const badUrl of blockedUrls) {
      process.env.ARKHE_BILLING_GATEWAY_URL = badUrl;
      delete process.env.ARKHE_BILLING_API_URL;
      await assert.rejects(billingPlans(), { status: 503 });
      await assert.rejects(billingState(), { status: 503 });
      await assert.rejects(
        billingAction('checkout', { plan: 'pro' }, { role: 'owner' }, 'http://127.0.0.1:3003'),
        { status: 503 },
      );

      delete process.env.ARKHE_BILLING_GATEWAY_URL;
      process.env.ARKHE_BILLING_API_URL = badUrl;
      await assert.rejects(billingUsage({ granularity: 'day' }), { status: 503 });
      await assert.rejects(billingInvoices({ limit: '5' }), { status: 503 });
    }

    // 2. Redirecionamento HTTP 302 bloqueado sem enviar Authorization ao servidor armadilha.
    process.env.ARKHE_BILLING_GATEWAY_URL = `http://127.0.0.1:${redirectPort}`;
    delete process.env.ARKHE_BILLING_API_URL;
    await assert.rejects(billingPlans(), { status: 503 });
    await assert.rejects(billingState(), { status: 503 });
    await assert.rejects(
      billingAction('checkout', { plan: 'pro' }, { role: 'owner' }, 'http://127.0.0.1:3003'),
      { status: 503 },
    );

    delete process.env.ARKHE_BILLING_GATEWAY_URL;
    process.env.ARKHE_BILLING_API_URL = `http://127.0.0.1:${redirectPort}`;
    process.env.ARKHE_BILLING_API_TOKEN = 'tok_redirect_secret';
    await assert.rejects(billingUsage({ granularity: 'day' }), { status: 503 });
    await assert.rejects(billingInvoices({ limit: '5' }), { status: 503 });
    assert.equal(
      trapRequests.length,
      0,
      'Servidor alvo de redirecionamento 302 nunca deve receber requisição nem cabeçalho Authorization',
    );

    // 3. Corpo > 1 MiB rejeitado em gatewayFetch e cloudBillingGet.
    process.env.ARKHE_BILLING_GATEWAY_URL = `http://127.0.0.1:${oversizedPort}`;
    delete process.env.ARKHE_BILLING_API_URL;
    await assert.rejects(billingPlans(), { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' });
    await assert.rejects(billingState(), { status: 502, code: 'UPSTREAM_RESPONSE_TOO_LARGE' });

    delete process.env.ARKHE_BILLING_GATEWAY_URL;
    process.env.ARKHE_BILLING_API_URL = `http://127.0.0.1:${oversizedPort}`;
    await assert.rejects(billingUsage({ granularity: 'day' }), {
      status: 502,
      code: 'UPSTREAM_RESPONSE_TOO_LARGE',
    });
    await assert.rejects(billingInvoices({ limit: '5' }), {
      status: 502,
      code: 'UPSTREAM_RESPONSE_TOO_LARGE',
    });

    // 4. stripeRequest exige redirect:'error', cache:'no-store', falha fechada em 302 e rejeita corpo > 1 MiB.
    process.env.ARKHE_STRIPE_MODE = 'test';
    process.env.STRIPE_SECRET_KEY = 'sk_test_egress_hardening_fixture';
    globalThis.fetch = async (url, options) => {
      assert.equal(url, 'https://api.stripe.com/v1/customers');
      assert.equal(options.redirect, 'error', 'stripeRequest deve enviar redirect: error');
      assert.equal(options.cache, 'no-store', 'stripeRequest deve enviar cache: no-store');
      throw new TypeError('unexpected redirect');
    };
    await assert.rejects(stripeRequest('customers'), { status: 502 });

    globalThis.fetch = async (_url, options) => {
      assert.equal(options.redirect, 'error');
      assert.equal(options.cache, 'no-store');
      return new Response(oversizedBody, {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };
    await assert.rejects(stripeRequest('customers'), {
      status: 502,
      code: 'UPSTREAM_RESPONSE_TOO_LARGE',
    });
  } finally {
    globalThis.fetch = originalFetch;
    if (savedGatewayUrl === undefined) delete process.env.ARKHE_BILLING_GATEWAY_URL;
    else process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
    if (savedApiUrl === undefined) delete process.env.ARKHE_BILLING_API_URL;
    else process.env.ARKHE_BILLING_API_URL = savedApiUrl;
    if (savedApiToken === undefined) delete process.env.ARKHE_BILLING_API_TOKEN;
    else process.env.ARKHE_BILLING_API_TOKEN = savedApiToken;
    if (savedStripeKey === undefined) delete process.env.STRIPE_SECRET_KEY;
    else process.env.STRIPE_SECRET_KEY = savedStripeKey;
    if (savedStripeMode === undefined) delete process.env.ARKHE_STRIPE_MODE;
    else process.env.ARKHE_STRIPE_MODE = savedStripeMode;
    await new Promise(resolve => oversizedServer.close(resolve));
    await new Promise(resolve => redirectServer.close(resolve));
    await new Promise(resolve => trapServer.close(resolve));
  }
});

test('HTTP BFF proxy enforces session, owner role, Origin and routes /api/billing, /usage, /invoices, /alerts', async () => {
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

  // Seed local usage events & invoices for local rollup/pagination tests.
  const sql = billingStore();
  const stamp = Math.floor(Date.now() / 1000);
  const cycle = new Date().toISOString().slice(0, 7);
  sql.prepare(
    'INSERT OR IGNORE INTO tenant_billing(tenant_id, customer_id, subscription_status, plan_tier) VALUES(?,?,?,?)',
  ).run('test-tenant', 'cus_fixture', 'active', 'enterprise');
  sql.prepare(
    'INSERT OR IGNORE INTO billing_usage_events(id, tenant_id, units, recorded_at, stripe_synced, cycle) VALUES(?,?,?,?,1,?)',
  ).run('ev-rest-1', 'test-tenant', 2, stamp, cycle);
  sql.prepare(
    `INSERT OR IGNORE INTO billing_invoices(
       id, tenant_id, status, created, amount_minor, currency, hosted_invoice_url, invoice_pdf_url, settled_at
     ) VALUES(?,?,?,?,?,?,?,?,?)`,
  ).run('in_rest_2', 'test-tenant', 'paid', stamp, 29900, 'usd', 'https://invoice.stripe.com/fixture', 'https://invoice.stripe.com/fixture.pdf', stamp);
  sql.prepare(
    `INSERT OR IGNORE INTO billing_invoices(
       id, tenant_id, status, created, amount_minor, currency, hosted_invoice_url, invoice_pdf_url, settled_at
     ) VALUES(?,?,?,?,?,?,?,?,?)`,
  ).run('in_rest_1', 'test-tenant', 'paid', stamp - 86400, 4900, 'usd', 'https://invoice.stripe.com/prev', 'https://invoice.stripe.com/prev.pdf', stamp - 86400);

  // Non-owner sessions must receive HTTP 403 on /api/billing/usage, /invoices, and /alerts.
  const authorCred = creds.find(row => !row.email.startsWith('owner@'));
  assert.ok(authorCred, 'non-owner fixture credential required');
  const authorLogin = await handle(
    new Request(`${base}/api/login`, {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify(authorCred),
    }),
    ['login'],
  );
  const authorCookie = authorLogin.headers.get('set-cookie').split(';')[0];
  assert.equal((await handle(new Request(`${base}/api/billing/usage`, { headers: { Cookie: authorCookie } }), ['billing', 'usage'])).status, 403);
  assert.equal((await handle(new Request(`${base}/api/billing/invoices`, { headers: { Cookie: authorCookie } }), ['billing', 'invoices'])).status, 403);
  assert.equal(
    (
      await handle(
        new Request(`${base}/api/billing/alerts`, {
          method: 'PUT',
          headers: { Cookie: authorCookie, Origin: base, 'Content-Type': 'application/json' },
          body: JSON.stringify({ channel: 'email', destination: 'a@b.com', thresholds: [{ thresholdPercent: 50, enabled: true }] }),
        }),
        ['billing', 'alerts'],
      )
    ).status,
    403,
  );

  // Owner reads local usage rollups and paginated invoices with PDF/hosted URLs (without cloud gateway configured).
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  const savedBearerToken = process.env.ARKHE_BILLING_BEARER_TOKEN;
  delete process.env.ARKHE_BILLING_GATEWAY_URL;
  delete process.env.ARKHE_BILLING_BEARER_TOKEN;
  try {
  const usageRes = await handle(new Request(`${base}/api/billing/usage?granularity=day`, { headers: { Cookie: cookie } }), ['billing', 'usage']);
  assert.equal(usageRes.status, 200);
  const usageBody = await usageRes.json();
  assert.equal(usageBody.schema, 'arkhe-billing-usage/v1');
  assert.equal(usageBody.source, 'local');
  assert.equal(usageBody.tenantId, 'test-tenant');
  assert.equal(usageBody.totalUnits, 2);
  assert.equal(usageBody.localUnits, 2);
  assert.equal(usageBody.buckets.length, 1);

  const invRes = await handle(new Request(`${base}/api/billing/invoices?limit=1`, { headers: { Cookie: cookie } }), ['billing', 'invoices']);
  assert.equal(invRes.status, 200);
  const invBody = await invRes.json();
  assert.equal(invBody.schema, 'arkhe-billing-invoices/v1');
  assert.equal(invBody.source, 'local');
  assert.equal(invBody.invoices.length, 1);
  assert.equal(invBody.invoices[0].hostedInvoiceUrl, 'https://invoice.stripe.com/fixture');
  assert.equal(invBody.invoices[0].invoicePdfUrl, 'https://invoice.stripe.com/fixture.pdf');
  assert.equal(invBody.hasMore, true);
  assert.ok(invBody.nextCursor);

  const invPage2 = await handle(
    new Request(`${base}/api/billing/invoices?limit=1&cursor=${encodeURIComponent(invBody.nextCursor)}`, { headers: { Cookie: cookie } }),
    ['billing', 'invoices'],
  );
  assert.equal(invPage2.status, 200);
  const invBody2 = await invPage2.json();
  assert.equal(invBody2.invoices.length, 1);
  assert.notEqual(invBody2.invoices[0].id, invBody.invoices[0].id);

  // PUT /api/billing/alerts enforces Origin and persists rules.
  const badOriginAlerts = await handle(
    new Request(`${base}/api/billing/alerts`, {
      method: 'PUT',
      headers: { Cookie: cookie, Origin: 'https://evil.invalid', 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: 'email', destination: 'fin@arkhe.test', thresholds: [{ thresholdPercent: 80, enabled: true }] }),
    }),
    ['billing', 'alerts'],
  );
  assert.equal(badOriginAlerts.status, 403);

  const putAlerts = await handle(
    new Request(`${base}/api/billing/alerts`, {
      method: 'PUT',
      headers: { Cookie: cookie, Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        channel: 'email',
        destination: 'financeiro@empresa.com.br',
        thresholds: [
          { thresholdPercent: 75, enabled: true },
          { thresholdPercent: 90, enabled: true },
          { thresholdPercent: 100, enabled: true },
        ],
      }),
    }),
    ['billing', 'alerts'],
  );
  assert.equal(putAlerts.status, 200);
  const savedAlerts = await putAlerts.json();
  assert.equal(savedAlerts.thresholds.length, 3);
  assert.equal(savedAlerts.destination, 'financeiro@empresa.com.br');

  // Cloud proxy fallback mode forwards usage and invoice reads when legacy ARKHE_BILLING_API_URL is configured.
  const originalFetch = globalThis.fetch;
  process.env.ARKHE_BILLING_API_URL = 'https://billing.arkhe.test';
  process.env.ARKHE_BILLING_API_TOKEN = 'tok_test_cloud';
  const proxiedUrls = [];
  globalThis.fetch = async (url, options) => {
    proxiedUrls.push({ url: String(url), auth: options.headers.Authorization, tenant: options.headers['X-Arkhe-Tenant'] });
    if (String(url).includes('/v1/billing/usage')) {
      return Response.json({
        schema: 'arkhe-billing-usage/v1', tenant_id: 'test-tenant', plan_tier: 'pro', plan_name: 'Pro', status: 'active',
        granularity: 'day', from: '2026-12-01T00:00:00Z', to: '2027-01-01T00:00:00Z', currency: 'USD',
        total_units: 68420, local_units: 68420, included_units: 100000, overage_units: 0, quota_utilization_pct: 68.42,
        monthly_base_minor: 29900, unit_price_minor: 15, overage_cost_minor: 0, estimated_cost_minor: 29900,
        buckets: [{ bucket: '2026-12-01', units: 68420 }],
      });
    }
    return Response.json({
      schema: 'arkhe-billing-invoices/v1', tenant_id: 'test-tenant', has_more: false, next_cursor: null,
      invoices: [{
        stripe_invoice_id: 'in_cloud_1', status: 'paid', currency: 'USD', total_minor: 29900,
        settled_at: '2026-12-05T12:00:00Z', updated_at: '2026-12-05T12:00:00Z',
        hosted_invoice_url: 'https://invoice.stripe.com/cloud1', invoice_pdf_url: 'https://invoice.stripe.com/cloud1.pdf',
      }],
    });
  };
  try {
    const cloudUsage = await (await handle(new Request(`${base}/api/billing/usage?from=2026-12-01&to=2026-12-31`, { headers: { Cookie: cookie } }), ['billing', 'usage'])).json();
    assert.equal(cloudUsage.source, 'cloud');
    assert.equal(cloudUsage.totalUnits, 68420);
    assert.equal(cloudUsage.quotaUtilizationPct, 68.42);
    const cloudInv = await (await handle(new Request(`${base}/api/billing/invoices?limit=10`, { headers: { Cookie: cookie } }), ['billing', 'invoices'])).json();
    assert.equal(cloudInv.source, 'cloud');
    assert.equal(cloudInv.invoices[0].id, 'in_cloud_1');
    assert.equal(cloudInv.invoices[0].invoicePdfUrl, 'https://invoice.stripe.com/cloud1.pdf');
    assert.equal(proxiedUrls.length, 2);
    assert.equal(proxiedUrls[0].auth, 'Bearer tok_test_cloud');
    assert.equal(proxiedUrls[0].tenant, 'test-tenant');
  } finally {
    globalThis.fetch = originalFetch;
    delete process.env.ARKHE_BILLING_API_URL;
    delete process.env.ARKHE_BILLING_API_TOKEN;
  }
  } finally {
    if (savedGatewayUrl !== undefined) process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
    if (savedBearerToken !== undefined) process.env.ARKHE_BILLING_BEARER_TOKEN = savedBearerToken;
  }
});

test('billingUsage proxies Stripe meter summaries with TTL cache and falls back to stale on 429/5xx', async () => {
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  delete process.env.ARKHE_BILLING_GATEWAY_URL;
  process.env.STRIPE_METER_ID = 'mtr_fixture_001';
  const stamp = Math.floor(Date.now() / 1000);
  let calls = 0;
  const okStripeApi = async path => {
    calls += 1;
    assert.match(path, /^billing\/meters\/mtr_fixture_001\/event_summaries\?/);
    return {
      data: [{ start_time: stamp - 3600, end_time: stamp, aggregated_value: 2 }],
    };
  };
  try {
    const first = await billingUsage({ refresh: true }, okStripeApi);
    assert.equal(first.reconciliationStatus, 'reconciled');
    assert.equal(first.stale, false);
    assert.equal(first.stripeUnits, 2);
    assert.equal(calls, 1);

    // Subsequent call within TTL uses cache without calling Stripe
    const cached = await billingUsage({}, okStripeApi);
    assert.equal(cached.stripeUnits, 2);
    assert.equal(calls, 1);

    // Forced refresh when Stripe returns 429 falls back to stale-while-revalidate without throwing
    const degraded = await billingUsage({ refresh: true }, async () => {
      throw Object.assign(new Error('Stripe rate limit 429'), { status: 429 });
    });
    assert.equal(degraded.stale, true);
    assert.equal(degraded.reconciliationStatus, 'stale');
    assert.equal(degraded.stripeUnits, 2);
    assert.ok(degraded.localUnits >= 2);
  } finally {
    delete process.env.STRIPE_METER_ID;
    if (savedGatewayUrl !== undefined) process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
  }
});

test('quota alerts reject invalid percentages, cross-tenant payloads, and fire idempotently once per cycle', async () => {
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  delete process.env.ARKHE_BILLING_GATEWAY_URL;
  try {
  assert.throws(
    () => saveBillingAlerts({ channel: 'email', destination: 'fin@arkhe.test', thresholds: [{ thresholdPercent: 0, enabled: true }] }, { role: 'owner' }),
    { status: 400 },
  );
  assert.throws(
    () => saveBillingAlerts({ channel: 'email', destination: 'fin@arkhe.test', thresholds: [{ thresholdPercent: 101, enabled: true }] }, { role: 'owner' }),
    { status: 400 },
  );
  assert.throws(
    () => saveBillingAlerts({ tenantId: 'other-tenant', channel: 'email', destination: 'fin@arkhe.test', thresholds: [{ thresholdPercent: 80, enabled: true }] }, { role: 'owner' }),
    { status: 403 },
  );
  assert.throws(
    () => saveBillingAlerts({ channel: 'email', destination: 'fin@arkhe.test', thresholds: [{ thresholdPercent: 80, enabled: true }] }, { role: 'reviewer' }),
    { status: 403 },
  );

  // Set threshold to 1% and seed enough usage to exceed 1% of enterprise plan (1,000,000 * 1% = 10,000)
  const sql = billingStore();
  const stamp = Math.floor(Date.now() / 1000);
  const cycle = new Date().toISOString().slice(0, 7);
  sql.prepare(
    'INSERT OR IGNORE INTO billing_usage_events(id, tenant_id, cycle, units, recorded_at, stripe_synced) VALUES(?,?,?,?,?,?)',
  ).run('test-tenant:usage:quota-burst', 'test-tenant', cycle, 15000, stamp, 1);

  const saved = saveBillingAlerts(
    {
      channel: 'email',
      destination: 'fin@arkhe.test',
      thresholds: [{ thresholdPercent: 1, enabled: true }],
    },
    { role: 'owner' },
  );
  assert.equal(saved.thresholds[0].triggered, true);

  // Re-evaluating the same cycle must be idempotent (0 new triggers)
  const secondEval = evaluateQuotaAlerts(sql, 'test-tenant', cycle);
  assert.equal(secondEval.length, 0);

  const invoices = await billingInvoices();
  assert.ok(Array.isArray(invoices.invoices));
  const alerts = billingAlerts();
  assert.equal(alerts.thresholds[0].thresholdPercent, 1);
  } finally {
    if (savedGatewayUrl !== undefined) process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
  }
});

test('Faturamento /faturamento: catálogo self-serve de planos, Stripe Checkout e proteção do portal', async () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const billingPage = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  // Contrato da página /faturamento: consultas owner-gated, catálogo BRL/USD, checkout e proteção 404 do portal.
  assert.ok(billingPage.includes("api<BillingState>('billing')"), '/faturamento deve consultar GET /api/billing');
  assert.ok(
    billingPage.includes("api<BillingPlansResponse>('billing/plans')"),
    '/faturamento deve consultar GET /api/billing/plans',
  );
  assert.ok(
    billingPage.includes("api<BillingCheckoutResponse>('billing/checkout'"),
    '/faturamento deve acionar POST /api/billing/checkout',
  );
  assert.ok(
    billingPage.includes("api<BillingPortalResponse>('billing/portal'"),
    '/faturamento deve acionar POST /api/billing/portal',
  );
  assert.ok(billingPage.includes('err instanceof ApiError && err.status === 404'), '/faturamento deve tratar HTTP 404 ao abrir portal Stripe');
  assert.ok(billingPage.includes("statusParam === 'success'"), '/faturamento deve tratar retorno ?billing=success');
  assert.ok(billingPage.includes("statusParam === 'canceled'"), '/faturamento deve tratar retorno ?billing=canceled');
  assert.ok(billingPage.includes("mode === 'offline-bypass'"), '/faturamento deve tratar modo offline-bypass com aviso informativo');
  assert.ok(billingPage.includes('Escolher plano'), '/faturamento deve oferecer ação Escolher plano quando sem assinatura');
  assert.ok(billingPage.includes('Ativar assinatura para ancoragem'), '/faturamento deve exibir título do catálogo para contas sem assinatura');

  // Integração HTTP BFF: dono sem conta recebe estado unconfigured, lê catálogo, cria checkout e recebe 404 no portal.
  const { handle } = await import('../lib/http.mjs');
  const base = 'http://127.0.0.1:3003';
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

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    const parsedUrl = new URL(url);
    const parsedBody = options?.body ? JSON.parse(options.body) : null;
    if (parsedUrl.pathname === '/v1/billing/account') {
      return Response.json({ error: 'billing account not found for tenant' }, { status: 404 });
    }
    if (parsedUrl.pathname === '/v1/billing/plans') {
      return Response.json({
        schema: 'arkhe-billing-plans/v1',
        plans: [
          { tier: 'starter', name: 'Verifiable API', description: 'Starter', billing_mode: 'metered', currencies: ['USD', 'BRL'] },
          { tier: 'pro', name: 'Attested Node', description: 'Pro', billing_mode: 'subscription', currencies: ['USD', 'BRL'] },
          { tier: 'enterprise', name: 'Sovereign Attestation', description: 'Enterprise', billing_mode: 'subscription', currencies: ['USD', 'BRL'] },
        ],
      });
    }
    if (parsedUrl.pathname === '/v1/billing/checkout-sessions') {
      return Response.json({
        session_id: 'cs_test_selfserve',
        url: 'https://checkout.stripe.com/c/pay/cs_test_selfserve',
        plan_tier: parsedBody.plan_tier,
        tenant_id: 'test-tenant',
      });
    }
    if (parsedUrl.pathname === '/v1/billing/portal-sessions') {
      return Response.json({ error: 'billing account not found' }, { status: 404 });
    }
    return Response.json({ error: 'not found' }, { status: 404 });
  };

  try {
    const stateRes = await handle(new Request(`${base}/api/billing`, { headers: { Cookie: cookie } }), ['billing']);
    assert.equal(stateRes.status, 200);
    const stateBody = await stateRes.json();
    assert.equal(stateBody.customerId, null);
    assert.equal(stateBody.anchoringAllowed, false);

    const plansRes = await handle(new Request(`${base}/api/billing/plans`, { headers: { Cookie: cookie } }), ['billing', 'plans']);
    assert.equal(plansRes.status, 200);
    const plansBody = await plansRes.json();
    assert.equal(plansBody.plans.length, 3);

    const checkoutRes = await handle(
      new Request(`${base}/api/billing/checkout`, {
        method: 'POST',
        headers: { Cookie: cookie, Origin: base, 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'pro', currency: 'BRL' }),
      }),
      ['billing', 'checkout'],
    );
    assert.equal(checkoutRes.status, 200);
    const checkoutBody = await checkoutRes.json();
    assert.equal(checkoutBody.url, 'https://checkout.stripe.com/c/pay/cs_test_selfserve');

    const portalRes = await handle(
      new Request(`${base}/api/billing/portal`, {
        method: 'POST',
        headers: { Cookie: cookie, Origin: base, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      ['billing', 'portal'],
    );
    assert.equal(portalRes.status, 404);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('billingUsage agrega série local e Stripe por YYYY-MM quando granularity=month', async () => {
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  delete process.env.ARKHE_BILLING_GATEWAY_URL;
  const sql = billingStore();
  const prevMeterId = process.env.STRIPE_METER_ID;
  process.env.STRIPE_METER_ID = 'mtr_fixture_monthly';

  // Seed multi-day, multi-month events in 2025-10 and 2025-11 (isolated historical range).
  const oct05 = Math.floor(Date.parse('2025-10-05T12:00:00Z') / 1000);
  const oct20 = Math.floor(Date.parse('2025-10-20T12:00:00Z') / 1000);
  const nov03 = Math.floor(Date.parse('2025-11-03T12:00:00Z') / 1000);
  const nov18 = Math.floor(Date.parse('2025-11-18T12:00:00Z') / 1000);

  sql.prepare(
    'INSERT OR REPLACE INTO billing_usage_events(id, tenant_id, cycle, units, recorded_at, stripe_synced) VALUES(?,?,?,?,?,1)',
  ).run('ev-month-oct-1', 'test-tenant', '2025-10', 100, oct05);
  sql.prepare(
    'INSERT OR REPLACE INTO billing_usage_events(id, tenant_id, cycle, units, recorded_at, stripe_synced) VALUES(?,?,?,?,?,1)',
  ).run('ev-month-oct-2', 'test-tenant', '2025-10', 150, oct20);
  sql.prepare(
    'INSERT OR REPLACE INTO billing_usage_events(id, tenant_id, cycle, units, recorded_at, stripe_synced) VALUES(?,?,?,?,?,1)',
  ).run('ev-month-nov-1', 'test-tenant', '2025-11', 200, nov03);
  sql.prepare(
    'INSERT OR REPLACE INTO billing_usage_events(id, tenant_id, cycle, units, recorded_at, stripe_synced) VALUES(?,?,?,?,?,1)',
  ).run('ev-month-nov-2', 'test-tenant', '2025-11', 50, nov18);

  const mockStripeApi = async () => ({
    data: [
      { start_time: oct05, end_time: oct05 + 3600, aggregated_value: 90 },
      { start_time: oct20, end_time: oct20 + 3600, aggregated_value: 140 },
      { start_time: nov03, end_time: nov03 + 3600, aggregated_value: 195 },
      { start_time: nov18, end_time: nov18 + 3600, aggregated_value: 55 },
    ],
  });

  try {
    const monthly = await billingUsage(
      { from: '2025-10-01', to: '2025-11-30', granularity: 'month', refresh: 'true' },
      mockStripeApi,
    );
    assert.equal(monthly.granularity, 'month');
    assert.deepEqual(monthly.series, [
      { date: '2025-10', localUnits: 250, stripeUnits: 230 },
      { date: '2025-11', localUnits: 500, stripeUnits: 480 },
    ]);
    assert.deepEqual(monthly.buckets, [
      { bucket: '2025-10', units: 250 },
      { bucket: '2025-11', units: 250 },
    ]);

    const daily = await billingUsage(
      { from: '2025-10-01', to: '2025-11-30', granularity: 'day' },
      mockStripeApi,
    );
    assert.equal(daily.granularity, 'day');
    assert.equal(daily.series.length, 4);
    assert.equal(daily.series[0].date, '2025-10-05');
    assert.equal(daily.series[3].date, '2025-11-18');
  } finally {
    if (prevMeterId === undefined) delete process.env.STRIPE_METER_ID;
    else process.env.STRIPE_METER_ID = prevMeterId;
    if (savedGatewayUrl !== undefined) process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
  }
});

test('saveBillingAlerts e PUT /api/billing/alerts rejeitam thresholds vazio sem clearAll: true', async () => {
  const saved = saveBillingAlerts(
    {
      channel: 'email',
      destination: 'guarda@arkhe.test',
      thresholds: [
        { thresholdPercent: 75, enabled: true },
        { thresholdPercent: 90, enabled: true },
      ],
    },
    { role: 'owner' },
  );
  assert.equal(saved.thresholds.length, 2);

  // Sem clearAll -> HTTP 400 e regras existentes preservadas.
  assert.throws(
    () =>
      saveBillingAlerts(
        { channel: 'email', destination: 'guarda@arkhe.test', thresholds: [] },
        { role: 'owner' },
      ),
    err => err?.status === 400 && /clearAll: true/.test(err.message),
  );

  // clearAll: false -> HTTP 400 e regras existentes preservadas.
  assert.throws(
    () =>
      saveBillingAlerts(
        { channel: 'email', destination: 'guarda@arkhe.test', thresholds: [], clearAll: false },
        { role: 'owner' },
      ),
    { status: 400 },
  );

  const preserved = billingAlerts();
  assert.equal(preserved.thresholds.length, 2);
  assert.equal(preserved.destination, 'guarda@arkhe.test');

  // Via HTTP BFF PUT /api/billing/alerts: vazio sem clearAll retorna 400; com clearAll: true retorna 200 e limpa.
  const { handle } = await import('../lib/http.mjs');
  const base = 'http://127.0.0.1:3003';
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

  const rejectedRes = await handle(
    new Request(`${base}/api/billing/alerts`, {
      method: 'PUT',
      headers: { Cookie: cookie, Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: 'email', destination: 'guarda@arkhe.test', thresholds: [] }),
    }),
    ['billing', 'alerts'],
  );
  assert.equal(rejectedRes.status, 400);

  const clearedRes = await handle(
    new Request(`${base}/api/billing/alerts`, {
      method: 'PUT',
      headers: { Cookie: cookie, Origin: base, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        channel: 'email',
        destination: 'guarda@arkhe.test',
        thresholds: [],
        clearAll: true,
      }),
    }),
    ['billing', 'alerts'],
  );
  assert.equal(clearedRes.status, 200);
  const clearedBody = await clearedRes.json();
  // Após limpar as linhas do banco, billingAlerts() retorna os 3 limiares padrão desativados sem destino salvo.
  assert.equal(clearedBody.destination, '');
  assert.deepEqual(
    clearedBody.thresholds.map(t => ({ pct: t.thresholdPercent, enabled: t.enabled })),
    [
      { pct: 75, enabled: false },
      { pct: 90, enabled: false },
      { pct: 100, enabled: false },
    ],
  );
});

test('billing_usage_invoices_alerts_respect_offline_bypass_and_cloud_gateway', async () => {
  const { handle } = await import('../lib/http.mjs');
  const base = 'http://127.0.0.1:3003';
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

  const savedEnv = {
    ARKHE_BILLING_ENFORCE: process.env.ARKHE_BILLING_ENFORCE,
    ARKHE_BILLING_GATEWAY_URL: process.env.ARKHE_BILLING_GATEWAY_URL,
    ARKHE_BILLING_BEARER_TOKEN: process.env.ARKHE_BILLING_BEARER_TOKEN,
    ARKHE_BILLING_TENANT_ID: process.env.ARKHE_BILLING_TENANT_ID,
    ARKHE_BILLING_API_URL: process.env.ARKHE_BILLING_API_URL,
    ARKHE_BILLING_API_TOKEN: process.env.ARKHE_BILLING_API_TOKEN,
  };
  const originalFetch = globalThis.fetch;

  try {
    // 1. Modo offline-bypass documentado em BILLING.md: ARKHE_BILLING_ENFORCE=false sem gateway nem ARKHE_BILLING_TENANT_ID.
    process.env.ARKHE_BILLING_ENFORCE = 'false';
    delete process.env.ARKHE_BILLING_GATEWAY_URL;
    delete process.env.ARKHE_BILLING_BEARER_TOKEN;
    delete process.env.ARKHE_BILLING_TENANT_ID;
    delete process.env.ARKHE_BILLING_API_URL;
    delete process.env.ARKHE_BILLING_API_TOKEN;

    const offlineStateRes = await handle(new Request(`${base}/api/billing`, { headers: { Cookie: cookie } }), ['billing']);
    assert.equal(offlineStateRes.status, 200);
    assert.equal((await offlineStateRes.json()).mode, 'offline-bypass');

    const offlineUsageRes = await handle(new Request(`${base}/api/billing/usage?granularity=day`, { headers: { Cookie: cookie } }), ['billing', 'usage']);
    assert.equal(offlineUsageRes.status, 200);
    const offlineUsage = await offlineUsageRes.json();
    assert.equal(offlineUsage.mode, 'offline-bypass');
    assert.equal(offlineUsage.available, false);
    assert.deepEqual(offlineUsage.series, []);

    const offlineInvoicesRes = await handle(new Request(`${base}/api/billing/invoices`, { headers: { Cookie: cookie } }), ['billing', 'invoices']);
    assert.equal(offlineInvoicesRes.status, 200);
    const offlineInvoices = await offlineInvoicesRes.json();
    assert.equal(offlineInvoices.mode, 'offline-bypass');
    assert.equal(offlineInvoices.available, false);
    assert.deepEqual(offlineInvoices.invoices, []);

    const offlineAlertsRes = await handle(new Request(`${base}/api/billing/alerts`, { headers: { Cookie: cookie } }), ['billing', 'alerts']);
    assert.equal(offlineAlertsRes.status, 200);
    const offlineAlerts = await offlineAlertsRes.json();
    assert.equal(offlineAlerts.mode, 'offline-bypass');
    assert.equal(offlineAlerts.available, false);
    assert.deepEqual(offlineAlerts.thresholds, []);

    // 2. Modo cloud-gateway documentado em BILLING.md: ARKHE_BILLING_GATEWAY_URL + ARKHE_BILLING_BEARER_TOKEN sem ARKHE_BILLING_TENANT_ID nem ARKHE_BILLING_API_URL.
    process.env.ARKHE_BILLING_ENFORCE = 'true';
    process.env.ARKHE_BILLING_GATEWAY_URL = 'https://mcp.arkhe.cloud';
    process.env.ARKHE_BILLING_BEARER_TOKEN = 'jwt_cloud_gateway_only';
    delete process.env.ARKHE_BILLING_TENANT_ID;
    delete process.env.ARKHE_BILLING_API_URL;
    delete process.env.ARKHE_BILLING_API_TOKEN;

    const gatewayCalls = [];
    globalThis.fetch = async (url, options) => {
      gatewayCalls.push({
        url: String(url),
        auth: options.headers.Authorization,
        tenantHeader: options.headers['X-Arkhe-Tenant'],
      });
      if (String(url).includes('/v1/billing/usage')) {
        return Response.json({
          schema: 'arkhe-billing-usage/v1',
          tenant_id: 'org-derived-from-jwt',
          plan_tier: 'pro',
          plan_name: 'Pro',
          status: 'active',
          granularity: 'day',
          from: '2026-12-01T00:00:00Z',
          to: '2027-01-01T00:00:00Z',
          currency: 'BRL',
          total_units: 12345,
          local_units: 12345,
          included_units: 100000,
          overage_units: 0,
          quota_utilization_pct: 12.35,
          buckets: [{ bucket: '2026-12-10', units: 12345 }],
        });
      }
      if (String(url).includes('/v1/billing/invoices')) {
        return Response.json({
          schema: 'arkhe-billing-invoices/v1',
          tenant_id: 'org-derived-from-jwt',
          has_more: false,
          next_cursor: null,
          invoices: [
            {
              stripe_invoice_id: 'in_gw_01',
              status: 'paid',
              currency: 'BRL',
              total_minor: 149000,
              settled_at: '2026-12-02T10:00:00Z',
              updated_at: '2026-12-02T10:00:00Z',
              hosted_invoice_url: 'https://invoice.stripe.com/gw01',
              invoice_pdf_url: 'https://invoice.stripe.com/gw01.pdf',
            },
          ],
        });
      }
      return Response.json({ error: 'not found' }, { status: 404 });
    };

    const gwUsageRes = await handle(new Request(`${base}/api/billing/usage?granularity=day`, { headers: { Cookie: cookie } }), ['billing', 'usage']);
    assert.equal(gwUsageRes.status, 200);
    const gwUsage = await gwUsageRes.json();
    assert.equal(gwUsage.mode, 'cloud-gateway');
    assert.equal(gwUsage.available, true);
    assert.equal(gwUsage.source, 'cloud');
    assert.equal(gwUsage.tenantId, 'org-derived-from-jwt');
    assert.equal(gwUsage.totalUnits, 12345);

    const gwInvoicesRes = await handle(new Request(`${base}/api/billing/invoices?limit=5`, { headers: { Cookie: cookie } }), ['billing', 'invoices']);
    assert.equal(gwInvoicesRes.status, 200);
    const gwInvoices = await gwInvoicesRes.json();
    assert.equal(gwInvoices.mode, 'cloud-gateway');
    assert.equal(gwInvoices.available, true);
    assert.equal(gwInvoices.source, 'cloud');
    assert.equal(gwInvoices.tenantId, 'org-derived-from-jwt');
    assert.equal(gwInvoices.invoices[0].id, 'in_gw_01');

    const gwAlertsRes = await handle(new Request(`${base}/api/billing/alerts`, { headers: { Cookie: cookie } }), ['billing', 'alerts']);
    assert.equal(gwAlertsRes.status, 200);
    const gwAlerts = await gwAlertsRes.json();
    assert.equal(gwAlerts.mode, 'cloud-gateway');
    assert.equal(gwAlerts.available, false);

    assert.equal(gatewayCalls.length, 2);
    assert.ok(gatewayCalls[0].url.startsWith('https://mcp.arkhe.cloud/v1/billing/usage?'));
    assert.equal(gatewayCalls[0].auth, 'Bearer jwt_cloud_gateway_only');
    assert.equal(gatewayCalls[0].tenantHeader, undefined);
    assert.ok(gatewayCalls[1].url.startsWith('https://mcp.arkhe.cloud/v1/billing/invoices?'));
    assert.equal(gatewayCalls[1].auth, 'Bearer jwt_cloud_gateway_only');
    assert.equal(gatewayCalls[1].tenantHeader, undefined);
  } finally {
    globalThis.fetch = originalFetch;
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
  }
});

test('billingStore caches schema DDL and PRAGMA table_info per connection and handles rollback', () => {
  const instrument = (conn) => {
    const counts = { ddl: 0, pragmaTableInfo: 0 };
    const origExec = conn.exec.bind(conn);
    const origPrepare = conn.prepare.bind(conn);
    conn.exec = (sql, ...args) => {
      if (/\b(?:CREATE\s+(?:TABLE|TRIGGER|INDEX)|ALTER\s+TABLE)\b/i.test(sql)) counts.ddl += 1;
      return origExec(sql, ...args);
    };
    conn.prepare = (sql, ...args) => {
      if (/PRAGMA\s+table_info/i.test(sql)) counts.pragmaTableInfo += 1;
      return origPrepare(sql, ...args);
    };
    return { counts, reset: () => { counts.ddl = 0; counts.pragmaTableInfo = 0; } };
  };

  const conn = new DatabaseSync(':memory:');
  const conn2 = new DatabaseSync(':memory:');
  const txConn = new DatabaseSync(':memory:');
  try {
    // 1. Primeira inicialização executa DDL e PRAGMA; chamadas repetidas na mesma conexão são no-op
    const spy = instrument(conn);
    assert.equal(billingStore(conn), conn);
    assert.ok(spy.counts.ddl > 0, 'primeira inicialização deve executar DDL');
    assert.equal(spy.counts.pragmaTableInfo, 2, 'billingStore deve consultar PRAGMA table_info para invoices e usage_events');

    spy.reset();
    assert.equal(billingStore(conn), conn);
    assert.equal(billingStore(conn), conn);
    assert.equal(spy.counts.ddl, 0, 'chamadas repetidas na mesma conexão não devem reexecutar DDL');
    assert.equal(spy.counts.pragmaTableInfo, 0, 'chamadas repetidas na mesma conexão não devem reexecutar PRAGMA table_info');

    // 2. Conexão singleton db() já inicializada não reexecuta DDL/PRAGMA
    billingStore();
    const singleton = db();
    const origSingletonExec = singleton.exec;
    const origSingletonPrepare = singleton.prepare;
    const singletonSpy = instrument(singleton);
    try {
      billingStore();
      billingStore();
      assert.equal(singletonSpy.counts.ddl, 0, 'billingStore() em db() já inicializado não deve reexecutar DDL');
      assert.equal(singletonSpy.counts.pragmaTableInfo, 0, 'billingStore() em db() já inicializado não deve reexecutar PRAGMA table_info');
    } finally {
      singleton.exec = origSingletonExec;
      singleton.prepare = origSingletonPrepare;
    }

    // 3. Nova conexão independente ainda inicializa o schema normalmente
    const spy2 = instrument(conn2);
    assert.equal(billingStore(conn2), conn2);
    assert.ok(spy2.counts.ddl > 0, 'nova conexão independente deve inicializar o schema');
    const billingTables = conn2
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('tenant_billing','billing_invoices','billing_usage_events','billing_quota_alerts') ORDER BY name")
      .all()
      .map((r) => r.name);
    assert.deepEqual(billingTables, [
      'billing_invoices',
      'billing_quota_alerts',
      'billing_usage_events',
      'tenant_billing',
    ]);

    // 4. Transação revertida (ROLLBACK) não envenena o cache de runSchemaInitOnce
    txConn.exec('BEGIN IMMEDIATE');
    assert.equal(txConn.isTransaction, true);
    billingStore(txConn);
    txConn.exec('ROLLBACK');
    assert.equal(txConn.isTransaction, false);
    const afterRollback = txConn
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tenant_billing'")
      .all();
    assert.equal(afterRollback.length, 0, 'ROLLBACK deve desfazer DDL criada dentro da transação');

    const txSpy = instrument(txConn);
    billingStore(txConn);
    assert.ok(txSpy.counts.ddl > 0, 'após ROLLBACK, próxima chamada fora da transação deve reinicializar o schema');
    assert.equal(
      txConn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tenant_billing'").all().length,
      1,
    );
    txSpy.reset();
    billingStore(txConn);
    assert.equal(txSpy.counts.ddl, 0);
    assert.equal(txSpy.counts.pragmaTableInfo, 0);
  } finally {
    conn.close();
    conn2.close();
    txConn.close();
  }
});

test('purgeExpiredBillingOperationalRecords removes expired alert deliveries PII, webhook events and operations while preserving invoices', async () => {
  const { DAY_MS, buildPurgeReceipt } = await import('../lib/lgpd-retention.mjs');
  const conn = new DatabaseSync(':memory:');
  try {
    billingStore(conn);

    assert.equal(DEFAULT_INTRA_BILLING_OPERATIONAL_RETENTION_DAYS, 90);
    assert.ok(Array.isArray(INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES));
    assert.deepEqual(
      INTRA_BILLING_OPERATIONAL_RETENTION_POLICIES.map((p) => p.table),
      ['billing_quota_alert_deliveries', 'billing_events', 'billing_operations'],
    );

    const nowMs = Date.UTC(2026, 11, 25, 12, 0, 0);
    const expiredMs = Date.parse('2020-01-01T00:00:00Z');
    const expiredSec = Math.floor(expiredMs / 1000);
    const boundaryMs = nowMs - 90 * DAY_MS;
    const boundarySec = Math.floor(boundaryMs / 1000);
    const recentMs = nowMs - 10 * DAY_MS;
    const recentSec = Math.floor(recentMs / 1000);

    // 1. Semeia billing_quota_alert_deliveries (PII destination + triggered_at em segundos Unix)
    const insertDelivery = conn.prepare(
      `INSERT INTO billing_quota_alert_deliveries(
        idempotency_key, tenant_id, cycle, threshold_percent, channel, destination, triggered_at
      ) VALUES(?,?,?,?,?,?,?)`,
    );
    insertDelivery.run(
      'quota:test-tenant:2020-01:75',
      'test-tenant',
      '2020-01',
      75,
      'email',
      'expired-pii@empresa.test',
      expiredSec,
    );
    insertDelivery.run(
      'quota:test-tenant:2026-09:80',
      'test-tenant',
      '2026-09',
      80,
      'email',
      'boundary-pii@empresa.test',
      boundarySec,
    );
    insertDelivery.run(
      'quota:test-tenant:2026-12:90',
      'test-tenant',
      '2026-12',
      90,
      'webhook',
      'https://hooks.empresa.test/quota',
      recentSec,
    );

    // 2. Semeia billing_events (processed_at em milissegundos Unix)
    const insertEvent = conn.prepare(
      'INSERT INTO billing_events(id, processed_at) VALUES(?,?)',
    );
    insertEvent.run('evt_expired_2020', expiredMs);
    insertEvent.run('evt_boundary_90d', boundaryMs);
    insertEvent.run('evt_recent_10d', recentMs);

    // 3. Semeia billing_operations (result JSON + created_at em milissegundos Unix)
    const insertOp = conn.prepare(
      'INSERT INTO billing_operations(id, digest, result, created_at) VALUES(?,?,?,?)',
    );
    insertOp.run(
      'op_expired_2020',
      'digest-expired',
      JSON.stringify({ customerEmail: 'expired-op@empresa.test', sessionId: 'cs_old' }),
      expiredMs,
    );
    insertOp.run(
      'op_boundary_90d',
      'digest-boundary',
      JSON.stringify({ sessionId: 'cs_boundary' }),
      boundaryMs,
    );
    insertOp.run(
      'op_recent_10d',
      'digest-recent',
      JSON.stringify({ sessionId: 'cs_recent' }),
      recentMs,
    );

    // 4. Semeia tabelas fiscais/contratuais com registros antigos (2020-01-01) que NUNCA podem ser purgados
    conn.prepare(
      'INSERT INTO tenant_billing(tenant_id, customer_id, subscription_status, plan_tier, enterprise_until) VALUES(?,?,?,?,?)',
    ).run('test-tenant', 'cus_fiscal_2020', 'active', 'enterprise', expiredSec);
    conn.prepare(
      `INSERT INTO billing_invoices(
        id, tenant_id, status, created, amount_minor, currency, settled_at
      ) VALUES(?,?,?,?,?,?,?)`,
    ).run('in_fiscal_2020', 'test-tenant', 'paid', expiredSec, 149900, 'usd', expiredSec);
    conn.prepare(
      `INSERT INTO billing_usage_events(
        id, tenant_id, units, recorded_at, stripe_synced, cycle
      ) VALUES(?,?,?,?,1,?)`,
    ).run('usage_fiscal_2020', 'test-tenant', 500, expiredSec, '2020-01');

    // Executa purga operacional com timestamp explícito
    const receipt = purgeExpiredBillingOperationalRecords(conn, { nowMs });
    assert.equal(receipt.scope, 'intra-billing-operational');
    assert.equal(receipt.policyStatus, 'enforced');
    assert.equal(receipt.executedAtMs, nowMs);
    assert.equal(receipt.totalDeleted, 3);
    assert.equal(receipt.deletedByTable.billing_quota_alert_deliveries, 1);
    assert.equal(receipt.deletedByTable.billing_events, 1);
    assert.equal(receipt.deletedByTable.billing_operations, 1);
    assert.match(receipt.digest, /^[0-9a-f]{64}$/);

    // Recibo determinístico UTF-8 -> NFC -> JCS corresponde exatamente a buildPurgeReceipt()
    const recomputed = buildPurgeReceipt({
      scope: receipt.scope,
      policyStatus: receipt.policyStatus,
      policyVersion: receipt.policyVersion,
      nowMs: receipt.executedAtMs,
      cutoffMs: receipt.cutoffMs,
      cutoffDay: receipt.cutoffDay,
      tables: receipt.tables,
    });
    assert.equal(receipt.digest, recomputed.digest);

    // Linhas expiradas (2020-01-01) removidas; limite exato (90d) e recentes (10d) preservados
    assert.deepEqual(
      conn.prepare('SELECT idempotency_key FROM billing_quota_alert_deliveries ORDER BY triggered_at ASC').all().map((r) => r.idempotency_key),
      ['quota:test-tenant:2026-09:80', 'quota:test-tenant:2026-12:90'],
    );
    assert.deepEqual(
      conn.prepare('SELECT id FROM billing_events ORDER BY processed_at ASC').all().map((r) => r.id),
      ['evt_boundary_90d', 'evt_recent_10d'],
    );
    assert.deepEqual(
      conn.prepare('SELECT id FROM billing_operations ORDER BY created_at ASC').all().map((r) => r.id),
      ['op_boundary_90d', 'op_recent_10d'],
    );

    // Preservação fiscal obrigatória: faturas, cadastro do tenant e eventos de uso permanecem intactos
    assert.equal(conn.prepare('SELECT id FROM billing_invoices WHERE id=?').get('in_fiscal_2020')?.id, 'in_fiscal_2020');
    assert.equal(conn.prepare('SELECT customer_id FROM tenant_billing WHERE tenant_id=?').get('test-tenant')?.customer_id, 'cus_fiscal_2020');
    assert.equal(conn.prepare('SELECT id FROM billing_usage_events WHERE id=?').get('usage_fiscal_2020')?.id, 'usage_fiscal_2020');

    // Override por tabela expurga registros de 90d preservando os de 10d
    const perTableReceipt = purgeExpiredBillingOperationalRecords(conn, {
      nowMs,
      retentionDays: {
        billing_quota_alert_deliveries: 30,
        billing_events: 30,
        billing_operations: 30,
      },
    });
    assert.equal(perTableReceipt.totalDeleted, 3);
    assert.deepEqual(
      conn.prepare('SELECT idempotency_key FROM billing_quota_alert_deliveries').all().map((r) => r.idempotency_key),
      ['quota:test-tenant:2026-12:90'],
    );
    assert.deepEqual(
      conn.prepare('SELECT id FROM billing_events').all().map((r) => r.id),
      ['evt_recent_10d'],
    );
    assert.deepEqual(
      conn.prepare('SELECT id FROM billing_operations').all().map((r) => r.id),
      ['op_recent_10d'],
    );

    // Override escalar expurga registros de 10d quando retentionDays=5 mantendo tabelas fiscais intactas
    const scalarReceipt = purgeExpiredBillingOperationalRecords(conn, { nowMs, retentionDays: 5 });
    assert.equal(scalarReceipt.totalDeleted, 3);
    assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM billing_invoices').get().n, 1);
    assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM tenant_billing').get().n, 1);
    assert.equal(conn.prepare('SELECT COUNT(*) AS n FROM billing_usage_events').get().n, 1);

    // Fail-closed: rejeita conexão inválida, timestamp inválido, chaves desconhecidas e tentativa de purga fiscal
    assert.throws(() => purgeExpiredBillingOperationalRecords(null, { nowMs }), /FAIL_CLOSED/);
    for (const badNow of [NaN, Infinity, -Infinity, -1, null, 'not-a-date']) {
      assert.throws(() => purgeExpiredBillingOperationalRecords(conn, { nowMs: badNow }), RangeError);
    }
    for (const badDays of [NaN, Infinity, -Infinity, 0, -30, '90']) {
      assert.throws(
        () => purgeExpiredBillingOperationalRecords(conn, { nowMs, retentionDays: badDays }),
        /FAIL_CLOSED/,
      );
      assert.throws(
        () => purgeExpiredBillingOperationalRecords(conn, { nowMs, retentionDays: { billing_events: badDays } }),
        /FAIL_CLOSED/,
      );
    }
    assert.throws(
      () => purgeExpiredBillingOperationalRecords(conn, { nowMs, unknownOption: true }),
      /FAIL_CLOSED/,
    );
    assert.throws(
      () => purgeExpiredBillingOperationalRecords(conn, null),
      /FAIL_CLOSED/,
    );
    for (const fiscalTable of ['billing_invoices', 'tenant_billing', 'billing_usage_events']) {
      assert.throws(
        () => purgeExpiredBillingOperationalRecords(conn, { nowMs, retentionDays: { [fiscalTable]: 30 } }),
        /FAIL_CLOSED/,
      );
    }
  } finally {
    conn.close();
  }
});

test('billingAction(checkout|portal) and billingInvoices fail closed on non-http(s) URLs from gateway/storage', async () => {
  const originalFetch = globalThis.fetch;
  const savedGatewayUrl = process.env.ARKHE_BILLING_GATEWAY_URL;
  process.env.ARKHE_BILLING_GATEWAY_URL = 'https://mcp.arkhe.test';

  try {
    // 1. billingAction('checkout') fails closed with 502 on javascript:/data: URLs from gateway
    for (const badUrl of ['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'file:///etc/passwd']) {
      globalThis.fetch = async () =>
        Response.json({
          session_id: 'cs_bad_scheme',
          url: badUrl,
          plan_tier: 'pro',
          tenant_id: 'test-tenant',
        });
      await assert.rejects(
        billingAction('checkout', { plan: 'pro', currency: 'USD' }, { role: 'owner' }, 'https://intra.arkhe.test'),
        { status: 502 },
        `checkout must reject non-http(s) gateway url=${badUrl} with 502`,
      );
    }

    // 2. billingAction('portal') fails closed with 502 on javascript:/data:/file: URLs from gateway
    for (const badUrl of ['javascript:alert(1)', 'JAVASCRIPT:alert(1)', 'file:///etc/passwd']) {
      globalThis.fetch = async () =>
        Response.json({
          session_id: 'bps_bad_scheme',
          url: badUrl,
          tenant_id: 'test-tenant',
        });
      await assert.rejects(
        billingAction('portal', {}, { role: 'owner' }, 'https://intra.arkhe.test'),
        { status: 502 },
        `portal must reject non-http(s) gateway url=${badUrl} with 502`,
      );
    }

    // 3. billingInvoices in cloud-gateway mode strips non-http(s) URLs to null while preserving https: URLs
    globalThis.fetch = async () =>
      Response.json({
        schema: 'arkhe-billing-invoices/v1',
        tenant_id: 'test-tenant',
        invoices: [
          {
            stripe_invoice_id: 'in_cloud_unsafe',
            status: 'paid',
            currency: 'USD',
            total_minor: 5000,
            updated_at: '2026-12-20T10:00:00Z',
            hosted_invoice_url: 'javascript:alert(1)',
            invoice_pdf_url: 'data:text/html,<script>alert(1)</script>',
          },
          {
            stripe_invoice_id: 'in_cloud_safe',
            status: 'paid',
            currency: 'USD',
            total_minor: 7500,
            updated_at: '2026-12-21T10:00:00Z',
            hosted_invoice_url: 'https://invoice.stripe.com/i/acct_1/in_cloud_safe',
            invoice_pdf_url: 'https://pay.stripe.com/invoice/acct_1/in_cloud_safe/pdf',
          },
        ],
        next_cursor: null,
        has_more: false,
      });

    const cloudResult = await billingInvoices();
    const cloudUnsafe = cloudResult.invoices.find(inv => inv.id === 'in_cloud_unsafe');
    const cloudSafe = cloudResult.invoices.find(inv => inv.id === 'in_cloud_safe');
    assert.ok(cloudUnsafe, 'expected unsafe cloud invoice row');
    assert.equal(cloudUnsafe.hostedInvoiceUrl, null, 'cloud hostedInvoiceUrl must fail closed to null');
    assert.equal(cloudUnsafe.invoicePdfUrl, null, 'cloud invoicePdfUrl must fail closed to null');
    assert.equal(cloudSafe?.hostedInvoiceUrl, 'https://invoice.stripe.com/i/acct_1/in_cloud_safe');
    assert.equal(cloudSafe?.invoicePdfUrl, 'https://pay.stripe.com/invoice/acct_1/in_cloud_safe/pdf');

    // 4. billingInvoices in local SQLite mode strips poisoned non-http(s) URLs from storage to null
    delete process.env.ARKHE_BILLING_GATEWAY_URL;
    const sql = billingStore();
    const nowSec = Math.floor(Date.now() / 1000) + 60;
    sql.prepare(
      `INSERT OR REPLACE INTO billing_invoices(
        id, tenant_id, status, created, amount_minor, currency, hosted_invoice_url, invoice_pdf_url, settled_at
      ) VALUES(?,?,?,?,?,?,?,?,?)`,
    ).run(
      'in_local_unsafe',
      'test-tenant',
      'paid',
      nowSec,
      4200,
      'usd',
      'javascript:alert(1)',
      'file:///etc/passwd',
      nowSec,
    );
    sql.prepare(
      `INSERT OR REPLACE INTO billing_invoices(
        id, tenant_id, status, created, amount_minor, currency, hosted_invoice_url, invoice_pdf_url, settled_at
      ) VALUES(?,?,?,?,?,?,?,?,?)`,
    ).run(
      'in_local_safe',
      'test-tenant',
      'paid',
      nowSec - 1,
      4200,
      'usd',
      'https://invoice.stripe.com/i/acct_1/in_local_safe',
      'https://pay.stripe.com/invoice/acct_1/in_local_safe/pdf',
      nowSec - 1,
    );

    const localResult = await billingInvoices({ limit: '50' });
    const localUnsafe = localResult.invoices.find(inv => inv.id === 'in_local_unsafe');
    const localSafe = localResult.invoices.find(inv => inv.id === 'in_local_safe');
    assert.ok(localUnsafe, 'expected unsafe local invoice row');
    assert.equal(localUnsafe.hostedInvoiceUrl, null, 'local hostedInvoiceUrl must fail closed to null');
    assert.equal(localUnsafe.invoicePdfUrl, null, 'local invoicePdfUrl must fail closed to null');
    assert.equal(localSafe?.hostedInvoiceUrl, 'https://invoice.stripe.com/i/acct_1/in_local_safe');
    assert.equal(localSafe?.invoicePdfUrl, 'https://pay.stripe.com/invoice/acct_1/in_local_safe/pdf');
  } finally {
    globalThis.fetch = originalFetch;
    if (savedGatewayUrl !== undefined) {
      process.env.ARKHE_BILLING_GATEWAY_URL = savedGatewayUrl;
    } else {
      delete process.env.ARKHE_BILLING_GATEWAY_URL;
    }
  }
});

test('billing_invoices usa índices compostos (SEARCH billing_invoices USING, sem SCAN) nos 3 queries de faturamento', () => {
  const conn = new DatabaseSync(':memory:');
  try {
    billingStore(conn);

    // Popula faturas em múltiplos tenants para exercício realista do otimizador SQLite
    const insertInvoice = conn.prepare(
      `INSERT INTO billing_invoices(
         id, tenant_id, status, due_date, created, valid_until, amount_minor, currency, settled_at
       ) VALUES(?,?,?,?,?,?,?,?,?)`,
    );
    const baseTs = 1_760_000_000;
    for (let t = 0; t < 4; t += 1) {
      const tenantId = `tenant-${t}`;
      for (let i = 0; i < 20; i += 1) {
        const status = i % 5 === 0 ? 'open' : i % 7 === 0 ? 'uncollectible' : 'paid';
        const created = baseTs + i * 3600;
        const dueDate = status === 'open' ? created + 86400 : null;
        const settledAt = status === 'paid' ? created + 60 : null;
        const validUntil = status === 'paid' ? created + 2_592_000 : 0;
        insertInvoice.run(
          `in_${t}_${String(i).padStart(3, '0')}`,
          tenantId,
          status,
          dueDate,
          created,
          validUntil,
          29900,
          'usd',
          settledAt,
        );
      }
    }

    const indexNames = conn
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='billing_invoices' AND name NOT LIKE 'sqlite_autoindex_%' ORDER BY name",
      )
      .all()
      .map(r => r.name);
    assert.ok(
      indexNames.includes('idx_billing_invoices_tenant_status_due'),
      `índice idx_billing_invoices_tenant_status_due deve existir em billing_invoices; encontrados: ${indexNames.join(', ')}`,
    );
    assert.ok(
      indexNames.includes('idx_billing_invoices_tenant_created'),
      `índice idx_billing_invoices_tenant_created deve existir em billing_invoices; encontrados: ${indexNames.join(', ')}`,
    );

    const queries = [
      {
        name: 'localBillingState (verificação de débito por tenant/status/due_date)',
        sql: "SELECT id FROM billing_invoices WHERE tenant_id=? AND (status='uncollectible' OR (status='open' AND (due_date IS NULL OR due_date<=?))) LIMIT 1",
      },
      {
        name: 'processStripeEvent (MAX(valid_until) por tenant e status=paid)',
        sql: "SELECT MAX(valid_until) AS value FROM billing_invoices WHERE tenant_id=? AND status='paid'",
      },
      {
        name: 'billingInvoices (primeira página sem cursor)',
        sql: `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                     hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
              FROM billing_invoices
              WHERE tenant_id=?
              ORDER BY COALESCE(settled_at, created) DESC, id DESC
              LIMIT ?`,
      },
      {
        name: 'billingInvoices (página seguinte com cursor)',
        sql: `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                     hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
              FROM billing_invoices
              WHERE tenant_id=?
                AND (COALESCE(settled_at, created) < ? OR (COALESCE(settled_at, created) = ? AND id < ?))
              ORDER BY COALESCE(settled_at, created) DESC, id DESC
              LIMIT ?`,
      },
    ];

    for (const { name, sql } of queries) {
      const details = conn
        .prepare(`EXPLAIN QUERY PLAN ${sql}`)
        .all()
        .map(row => String(row.detail || ''));
      assert.ok(
        details.some(d => d.includes('SEARCH billing_invoices USING')),
        `${name} deve usar índice (SEARCH billing_invoices USING), obtido: ${JSON.stringify(details)}`,
      );
      assert.equal(
        details.some(d => d.includes('SCAN billing_invoices')),
        false,
        `${name} não pode fazer varredura completa (SCAN billing_invoices), obtido: ${JSON.stringify(details)}`,
      );
    }
  } finally {
    conn.close();
  }
});

test('billingStore cria índices compostos em billing_invoices eliminando SCAN e TEMP B-TREE nas consultas quentes', () => {
  const conn = new DatabaseSync(':memory:');
  const legacyConn = new DatabaseSync(':memory:');
  try {
    billingStore(conn);

    const explain = (sql, query) =>
      sql
        .prepare(`EXPLAIN QUERY PLAN ${query}`)
        .all()
        .map(row => String(row.detail || ''));

    const hotQueries = [
      {
        name: 'localBillingState (qDebt)',
        sql: "SELECT id FROM billing_invoices WHERE tenant_id=? AND (status='uncollectible' OR (status='open' AND (due_date IS NULL OR due_date<=?))) LIMIT 1",
      },
      {
        name: 'billingInvoices sem cursor (qPage)',
        sql: `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                     hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
              FROM billing_invoices
              WHERE tenant_id=?
              ORDER BY COALESCE(settled_at, created) DESC, id DESC
              LIMIT ?`,
        expectedIndex: 'idx_billing_invoices_tenant_order',
      },
      {
        name: 'billingInvoices com cursor (qPage)',
        sql: `SELECT id, status, due_date, created, valid_until, amount_minor, currency,
                     hosted_invoice_url, invoice_pdf_url, settled_at, period_start, period_end
              FROM billing_invoices
              WHERE tenant_id=?
                AND (COALESCE(settled_at, created) < ? OR (COALESCE(settled_at, created) = ? AND id < ?))
              ORDER BY COALESCE(settled_at, created) DESC, id DESC
              LIMIT ?`,
        expectedIndex: 'idx_billing_invoices_tenant_order',
      },
      {
        name: 'processStripeEvent MAX(valid_until) (qMax)',
        sql: "SELECT MAX(valid_until) AS value FROM billing_invoices WHERE tenant_id=? AND status='paid'",
        expectedIndex: 'idx_billing_invoices_tenant_status_due',
        requireCovering: true,
      },
    ];

    for (const q of hotQueries) {
      const plan = explain(conn, q.sql);
      const joined = plan.join(' | ');
      assert.ok(
        !plan.some(line => line.includes('SCAN billing_invoices')),
        `${q.name} não deve executar full table scan (SCAN billing_invoices); plano obtido: ${joined}`,
      );
      assert.ok(
        !plan.some(line => line.includes('USE TEMP B-TREE FOR ORDER BY')),
        `${q.name} não deve ordenar em B-tree temporária (USE TEMP B-TREE FOR ORDER BY); plano obtido: ${joined}`,
      );
      assert.ok(
        plan.some(line => /USING (?:COVERING )?INDEX idx_billing_invoices_/.test(line)),
        `${q.name} deve utilizar índice composto em billing_invoices; plano obtido: ${joined}`,
      );
      if (q.expectedIndex) {
        assert.ok(
          plan.some(line => line.includes(q.expectedIndex)),
          `${q.name} deve utilizar o índice ${q.expectedIndex}; plano obtido: ${joined}`,
        );
      }
      if (q.requireCovering) {
        assert.ok(
          plan.some(line => line.includes('USING COVERING INDEX')),
          `${q.name} deve utilizar covering index; plano obtido: ${joined}`,
        );
      }
    }

    const indexNames = new Set(
      conn.prepare('PRAGMA index_list(billing_invoices)').all().map(row => row.name),
    );
    assert.ok(
      indexNames.has('idx_billing_invoices_tenant_status_due'),
      'índice idx_billing_invoices_tenant_status_due deve existir em billing_invoices',
    );
    assert.ok(
      indexNames.has('idx_billing_invoices_tenant_order'),
      'índice idx_billing_invoices_tenant_order deve existir em billing_invoices',
    );

    // Migração idempotente: tabela legada sem settled_at recebe ALTER TABLE antes do índice de expressão.
    legacyConn.exec(`CREATE TABLE billing_invoices (
      id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL,
      due_date INTEGER, created INTEGER NOT NULL, valid_until INTEGER NOT NULL DEFAULT 0
    );`);
    billingStore(legacyConn);
    const legacyIndexes = new Set(
      legacyConn.prepare('PRAGMA index_list(billing_invoices)').all().map(row => row.name),
    );
    assert.ok(legacyIndexes.has('idx_billing_invoices_tenant_status_due'));
    assert.ok(legacyIndexes.has('idx_billing_invoices_tenant_order'));
  } finally {
    conn.close();
    legacyConn.close();
  }
});


