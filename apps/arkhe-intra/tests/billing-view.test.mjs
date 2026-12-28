import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MAX_BILLING_ALERT_THRESHOLDS,
  aggregateMonthlySeries,
  buildAlertValidationLookup,
  buildBillingViewQuery,
  buildStripePath,
  computeQuotaBarSegments,
  createAlertRowDraft,
  filterInvoices,
  formatInvoicesCsv,
  hasActiveInvoiceFilters,
  navigateToCheckoutUrl,
  openExternalPortalUrl,
  parseBillingViewQuery,
  pickNextAlertThreshold,
  resolvePanelState,
  sanitizeExternalHttpUrl,
  toAlertRowDrafts,
  validateAlertRowDrafts,
} from '../lib/billing-view.ts';
import { formatUiError } from '../lib/client.ts';
import {
  ORGANIC_FUNNEL_ROUTES,
  PUBLIC_LANDING_ROUTE,
  resolveSearchVerificationMetadata,
} from '../lib/public-landing.ts';

const root = fileURLToPath(new URL('..', import.meta.url));

test('resolvePanelState prioritizes loading, then error, then empty, then ready', () => {
  assert.equal(resolvePanelState({ isPending: true, isError: false, isEmpty: true }), 'loading');
  assert.equal(resolvePanelState({ isPending: true, isError: true, isEmpty: true }), 'loading');
  assert.equal(resolvePanelState({ isPending: false, isError: true, isEmpty: true }), 'error');
  assert.equal(resolvePanelState({ isPending: false, isError: true, isEmpty: false }), 'error');
  assert.equal(resolvePanelState({ isPending: false, isError: false, isEmpty: true }), 'empty');
  assert.equal(resolvePanelState({ isPending: false, isError: false, isEmpty: false }), 'ready');
});

test('aggregateMonthlySeries groups daily points by calendar month and keeps final cumulative totals', () => {
  assert.deepEqual(aggregateMonthlySeries([]), []);

  const multiMonth = [
    { date: '2026-01-01', localUnits: 100, stripeUnits: 80 },
    { date: '2026-01-15', localUnits: 420, stripeUnits: 400 },
    { date: '2026-01-31', localUnits: 900, stripeUnits: null },
    { date: '2026-02-01', localUnits: 1000, stripeUnits: null },
    { date: '2026-02-28', localUnits: 1850, stripeUnits: 1800 },
    { date: '2026-03-05', localUnits: 2100, stripeUnits: null },
  ];

  const aggregated = aggregateMonthlySeries(multiMonth);
  assert.deepEqual(aggregated, [
    { date: '2026-01-31', localUnits: 900, stripeUnits: 400 },
    { date: '2026-02-28', localUnits: 1850, stripeUnits: 1800 },
    { date: '2026-03-05', localUnits: 2100, stripeUnits: null },
  ]);

  // Single-month cycle produces one monthly bucket with the final cumulative value rather than 3 arbitrary slices
  const singleMonth = [
    { date: '2026-04-03', localUnits: 300, stripeUnits: 290 },
    { date: '2026-04-01', localUnits: 100, stripeUnits: 100 },
    { date: '2026-04-02', localUnits: 200, stripeUnits: 195 },
    { date: '2026-04-04', localUnits: 450, stripeUnits: 440 },
  ];
  assert.deepEqual(aggregateMonthlySeries(singleMonth), [
    { date: '2026-04-04', localUnits: 450, stripeUnits: 440 },
  ]);
});

test('buildStripePath emits leading M for each contiguous non-null segment', () => {
  const xFor = (idx) => idx * 10;
  const yFor = (val) => 100 - val;

  assert.equal(buildStripePath([], xFor, yFor), '');
  assert.equal(
    buildStripePath(
      [
        { date: '2026-04-01', localUnits: 10, stripeUnits: null },
        { date: '2026-04-02', localUnits: 20, stripeUnits: null },
      ],
      xFor,
      yFor,
    ),
    '',
  );

  // Leading null followed by non-null points must start with M, never L
  const leadingNull = buildStripePath(
    [
      { date: '2026-04-01', localUnits: 10, stripeUnits: null },
      { date: '2026-04-02', localUnits: 20, stripeUnits: 15 },
      { date: '2026-04-03', localUnits: 30, stripeUnits: 25 },
    ],
    xFor,
    yFor,
  );
  assert.equal(leadingNull, 'M 10.0 85.0 L 20.0 75.0');
  assert.ok(leadingNull.startsWith('M '), 'stripePath must start with M when series[0].stripeUnits is null');

  // Disjoint segments separated by null must each begin with M
  const disjoint = buildStripePath(
    [
      { date: '2026-04-01', localUnits: 10, stripeUnits: 10 },
      { date: '2026-04-02', localUnits: 20, stripeUnits: 20 },
      { date: '2026-04-03', localUnits: 30, stripeUnits: null },
      { date: '2026-04-04', localUnits: 40, stripeUnits: 40 },
      { date: '2026-04-05', localUnits: 50, stripeUnits: 50 },
    ],
    xFor,
    yFor,
  );
  assert.equal(disjoint, 'M 0.0 90.0 L 10.0 80.0 M 30.0 60.0 L 40.0 50.0');
});

test('computeQuotaBarSegments normalizes over-quota bars so total width never exceeds 100%', () => {
  assert.deepEqual(computeQuotaBarSegments(0), { basePct: 0, warnPct: 0, overPct: 0 });
  assert.deepEqual(computeQuotaBarSegments(-25), { basePct: 0, warnPct: 0, overPct: 0 });
  assert.deepEqual(computeQuotaBarSegments(Number.NaN), { basePct: 0, warnPct: 0, overPct: 0 });
  assert.deepEqual(computeQuotaBarSegments(50), { basePct: 50, warnPct: 0, overPct: 0 });
  assert.deepEqual(computeQuotaBarSegments(90), { basePct: 75, warnPct: 15, overPct: 0 });
  assert.deepEqual(computeQuotaBarSegments(100), { basePct: 75, warnPct: 25, overPct: 0 });

  for (const pct of [105, 125, 150, 200, 350, 1000]) {
    const seg = computeQuotaBarSegments(pct);
    const total = seg.basePct + seg.warnPct + seg.overPct;
    assert.ok(Math.abs(total - 100) < 1e-9, `expected sum=100 for rawPct=${pct}, got ${total}`);
    assert.ok(seg.basePct > 0 && seg.warnPct > 0 && seg.overPct > 0);
  }

  const at200 = computeQuotaBarSegments(200);
  assert.deepEqual(at200, { basePct: 37.5, warnPct: 12.5, overPct: 50 });
});

test('billing UI surface contracts: CSS cleanup, refresh=true, error recovery, and alert hydration guard', () => {
  assert.equal(
    existsSync(join(root, 'app/faturamento/faturamento.css')),
    false,
    'orphaned apps/arkhe-intra/app/faturamento/faturamento.css must be deleted',
  );

  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.equal(
    (layout.match(/import '\.\/auditoria\.css';/g) || []).length,
    1,
    'apps/arkhe-intra/app/layout.tsx must import ./auditoria.css exactly once',
  );

  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');
  assert.ok(page.includes('&refresh=true'), 'handleReconcileNow must send refresh=true');
  assert.equal(page.includes('&refresh=1'), false, 'handleReconcileNow must not send refresh=1');
  assert.ok(page.includes('setReconcileError('), 'handleReconcileNow must catch and display reconciliation errors');
  assert.ok(page.includes('resolvePanelState('), 'page must use resolvePanelState for panel gating');
  assert.ok(page.includes('aggregateMonthlySeries('), 'UsageChart must aggregate monthly series via aggregateMonthlySeries');
  assert.ok(page.includes('buildStripePath('), 'UsageChart must build Stripe path via buildStripePath');
  assert.ok(page.includes('computeQuotaBarSegments('), 'quota bar must normalize segments via computeQuotaBarSegments');
  assert.ok(page.includes('alertsQuery.isSuccess'), 'alert form hydration must be gated on alertsQuery.isSuccess');
  assert.ok(page.includes('alertsDisabled'), 'alert form controls must be disabled during loading/error/unhydrated states');
  assert.ok(page.includes('confirmClearAlerts'), 'empty alert submission must require explicit user confirmation');
  assert.ok(page.includes('Tentar novamente'), 'error panels must offer a pt-BR retry button');
});

test('pickNextAlertThreshold and createAlertRowDraft pick free integers and enforce max 20 thresholds', () => {
  assert.equal(MAX_BILLING_ALERT_THRESHOLDS, 20);
  assert.equal(pickNextAlertThreshold([]), 80);
  assert.equal(pickNextAlertThreshold([{ thresholdPercent: 80 }]), 50);
  assert.equal(pickNextAlertThreshold([{ thresholdPercent: 80 }, { thresholdPercent: 50 }]), 95);
  assert.equal(
    pickNextAlertThreshold([
      { thresholdPercent: 80 },
      { thresholdPercent: 50 },
      { thresholdPercent: 95 },
    ]),
    1,
  );
  assert.equal(
    pickNextAlertThreshold([
      { thresholdPercent: 80 },
      { thresholdPercent: 50 },
      { thresholdPercent: 95 },
      { thresholdPercent: 1 },
    ]),
    2,
  );

  const allUsed = Array.from({ length: 100 }, (_, i) => ({ thresholdPercent: i + 1 }));
  assert.equal(pickNextAlertThreshold(allUsed), null);

  const hydrated = toAlertRowDrafts(
    [
      {
        thresholdPercent: 80,
        enabled: true,
        channel: 'email',
        destination: 'ops@arkhe.dev',
        triggered: false,
        lastTriggeredCycle: null,
        lastTriggeredAt: null,
      },
    ],
    idx => `row-${idx + 1}`,
  );
  assert.equal(hydrated.length, 1);
  assert.equal(hydrated[0].clientId, 'row-1');
  assert.equal(hydrated[0].thresholdPercent, 80);

  // Empty-state recovery: adding a threshold from [] produces a valid enabled row at 80%
  const recovered = createAlertRowDraft([], {
    clientId: 'alert-row-1',
    channel: 'email',
    destination: 'financeiro@arkhe.dev',
  });
  assert.ok(recovered);
  assert.equal(recovered.clientId, 'alert-row-1');
  assert.equal(recovered.thresholdPercent, 80);
  assert.equal(recovered.enabled, true);

  // Enforces the 20-threshold cap matching BILLING_ALERTS_SAVE_CONTRACT
  const twentyRows = Array.from({ length: MAX_BILLING_ALERT_THRESHOLDS }, (_, i) => ({
    thresholdPercent: i + 1,
  }));
  assert.equal(
    createAlertRowDraft(twentyRows, {
      clientId: 'alert-row-21',
      channel: 'email',
      destination: 'financeiro@arkhe.dev',
    }),
    null,
  );
});

test('validateAlertRowDrafts rejects non-integers, out-of-range values, duplicates, and >20 rules in pt-BR', () => {
  assert.deepEqual(validateAlertRowDrafts([]), {
    valid: true,
    error: null,
    duplicatePercents: [],
    invalidIndices: [],
  });
  assert.deepEqual(
    validateAlertRowDrafts([{ thresholdPercent: 50 }, { thresholdPercent: 80 }, { thresholdPercent: 100 }]),
    {
      valid: true,
      error: null,
      duplicatePercents: [],
      invalidIndices: [],
    },
  );

  for (const invalidPct of [0, -10, 101, 50.5, Number.NaN]) {
    const res = validateAlertRowDrafts([{ thresholdPercent: 80 }, { thresholdPercent: invalidPct }]);
    assert.equal(res.valid, false, `expected invalid for thresholdPercent=${invalidPct}`);
    assert.deepEqual(res.invalidIndices, [1]);
    assert.match(res.error ?? '', /inteiro entre 1 e 100/i);
  }

  const singleDup = validateAlertRowDrafts([
    { thresholdPercent: 80 },
    { thresholdPercent: 50 },
    { thresholdPercent: 80 },
  ]);
  assert.equal(singleDup.valid, false);
  assert.deepEqual(singleDup.duplicatePercents, [80]);
  assert.match(singleDup.error ?? '', /Percentual de cota duplicado: 80%/);

  const multiDup = validateAlertRowDrafts([
    { thresholdPercent: 90 },
    { thresholdPercent: 50 },
    { thresholdPercent: 90 },
    { thresholdPercent: 50 },
  ]);
  assert.equal(multiDup.valid, false);
  assert.deepEqual(multiDup.duplicatePercents, [50, 90]);
  assert.match(multiDup.error ?? '', /Percentuais de cota duplicados: 50%, 90%/);

  const tooMany = Array.from({ length: MAX_BILLING_ALERT_THRESHOLDS + 1 }, (_, i) => ({
    thresholdPercent: i + 1,
  }));
  const capRes = validateAlertRowDrafts(tooMany);
  assert.equal(capRes.valid, false);
  assert.match(capRes.error ?? '', /máximo 20/);
});

test('billing UI surface contracts: quota alerts add, remove, empty-state recovery, and duplicate validation', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  // Requirement 1: Add button with max-20 & alertsDisabled guard, stable clientId keys (no key={index})
  assert.ok(page.includes('Adicionar limite'), 'quota alerts form must render an "Adicionar limite" button');
  assert.ok(
    page.includes('disabled={alertsDisabled || alertRows.length >= MAX_BILLING_ALERT_THRESHOLDS}'),
    '"Adicionar limite" button must be disabled when alertRows.length >= 20 or alertsDisabled',
  );
  assert.ok(
    page.includes('createAlertRowDraft('),
    'adding a quota alert row must use createAlertRowDraft',
  );
  assert.ok(
    page.includes('className="billing-alert-row" key={row.clientId}'),
    'alert rows must use stable row.clientId as React key',
  );
  assert.equal(
    page.includes('className="billing-alert-row" key={index}'),
    false,
    'alert rows must not use array index as React key',
  );

  // Requirement 2: Accessible Remove button per row and confirmClearAlerts preservation on empty state
  assert.ok(
    page.includes('aria-label={`Remover limite de ${row.thresholdPercent}%`}'),
    'each alert row must have an accessible Remover button with aria-label="Remover limite de <pct>%"',
  );
  assert.ok(
    page.includes('handleRemoveAlertRow(row.clientId)'),
    'Remover button must remove the targeted alert row by clientId',
  );
  assert.ok(
    page.includes('alertsHydrated && alertRows.length === 0') &&
      page.includes('clearAll: alertRows.length === 0 && confirmClearAlerts'),
    'empty alert state must preserve explicit confirmClearAlerts flow',
  );

  // Empty-state recovery: toolbar with Adicionar limite must appear outside the alertRows.length === 0 ternary
  const addBtnIdx = page.indexOf('Adicionar limite');
  const emptyBranchIdx = page.indexOf('alertRows.length === 0 ?');
  assert.ok(
    addBtnIdx > 0 && emptyBranchIdx > addBtnIdx,
    '"Adicionar limite" must remain accessible when alertRows.length === 0',
  );

  // Requirement 3: Client-side integer (1..100) and duplicate validation before PUT /api/billing/alerts
  assert.ok(
    page.includes('validateAlertRowDrafts(alertRows)'),
    'quota alerts form must validate alertRows via validateAlertRowDrafts',
  );
  assert.ok(
    page.includes('!alertValidation.valid && alertValidation.error'),
    'quota alerts form must render inline pt-BR validation error',
  );
  const saveFnStart = page.indexOf('async function handleSaveAlerts');
  const validateInSaveIdx = page.indexOf('validateAlertRowDrafts(alertRows)', saveFnStart);
  const putCallIdx = page.indexOf("api<BillingAlertsResponse>('billing/alerts', payload, 'PUT')", saveFnStart);
  assert.ok(
    saveFnStart > 0 && validateInSaveIdx > saveFnStart && putCallIdx > validateInSaveIdx,
    'handleSaveAlerts must validate integer range and duplicates before sending PUT billing/alerts',
  );
});

test('filterInvoices filters by status, ID/period search, combined criteria, and handles empty state', () => {
  const sample = [
    {
      id: 'in_2026_03_paid',
      period: '2026-03',
      status: 'paid',
      totalMinor: 149000,
      currency: 'brl',
    },
    {
      id: 'in_2026_04_open',
      period: '2026-04',
      status: 'open',
      totalMinor: 29000,
      currency: 'usd',
    },
    {
      id: 'in_2026_02_uncollectible',
      period: '2026-02',
      status: 'uncollectible',
      totalMinor: 749000,
      currency: 'brl',
    },
    {
      id: 'in_2026_01_void',
      period: '2026-01',
      status: 'void',
      totalMinor: 0,
      currency: 'brl',
    },
  ];

  // Empty input returns empty array
  assert.deepEqual(filterInvoices([], { status: 'all', query: '' }), []);

  // All + empty query returns shallow copy with all items
  const all = filterInvoices(sample, { status: 'all', query: '   ' });
  assert.equal(all.length, 4);
  assert.notEqual(all, sample);

  // Individual status filters
  assert.deepEqual(
    filterInvoices(sample, { status: 'paid', query: '' }).map(i => i.id),
    ['in_2026_03_paid'],
  );
  assert.deepEqual(
    filterInvoices(sample, { status: 'open', query: '' }).map(i => i.id),
    ['in_2026_04_open'],
  );
  assert.deepEqual(
    filterInvoices(sample, { status: 'uncollectible', query: '' }).map(i => i.id),
    ['in_2026_02_uncollectible'],
  );
  assert.deepEqual(
    filterInvoices(sample, { status: 'void', query: '' }).map(i => i.id),
    ['in_2026_01_void'],
  );

  // Search by ID (case-insensitive, trimmed), raw period, and formatted pt-BR period
  assert.deepEqual(
    filterInvoices(sample, { status: 'all', query: '  IN_2026_04 ' }).map(i => i.id),
    ['in_2026_04_open'],
  );
  assert.deepEqual(
    filterInvoices(sample, { status: 'all', query: '2026-02' }).map(i => i.id),
    ['in_2026_02_uncollectible'],
  );
  assert.deepEqual(
    filterInvoices(sample, { status: 'all', query: 'mar 2026' }).map(i => i.id),
    ['in_2026_03_paid'],
  );

  // Combined status + query filter
  assert.deepEqual(
    filterInvoices(sample, { status: 'paid', query: '2026-03' }).map(i => i.id),
    ['in_2026_03_paid'],
  );

  // Combined filter with no matches returns empty state
  assert.deepEqual(
    filterInvoices(sample, { status: 'paid', query: '2026-04' }),
    [],
  );
});

test('hasActiveInvoiceFilters detects active status or query filters', () => {
  assert.equal(hasActiveInvoiceFilters({ status: 'all', query: '' }), false);
  assert.equal(hasActiveInvoiceFilters({ status: 'all', query: '   \t\n  ' }), false);

  for (const status of ['paid', 'open', 'uncollectible', 'void']) {
    assert.equal(
      hasActiveInvoiceFilters({ status, query: '' }),
      true,
      `expected active filter for status=${status}`,
    );
  }

  assert.equal(hasActiveInvoiceFilters({ status: 'all', query: 'in_2026_03' }), true);
  assert.equal(hasActiveInvoiceFilters({ status: 'all', query: '  2026-03  ' }), true);
  assert.equal(hasActiveInvoiceFilters({ status: 'paid', query: '2026-03' }), true);
});

test('formatInvoicesCsv formats header/rows and neutralizes CSV formula injection (=, +, -, @)', () => {
  const header = 'Fatura,Período,Status,Total,Moeda,Comprovante PDF,Fatura hospedada';
  assert.equal(formatInvoicesCsv([]), header);

  const csv = formatInvoicesCsv([
    {
      id: 'in_normal_01',
      period: '2026-03',
      status: 'paid',
      totalMinor: 149000,
      currency: 'brl',
      invoicePdfUrl: 'https://pay.stripe.com/in_normal_01.pdf',
      hostedInvoiceUrl: 'https://invoice.stripe.com/i/in_normal_01',
    },
    {
      id: '=CMD|\' /C calc\'!A0',
      period: '+2026-04',
      status: '-open',
      totalMinor: -500,
      currency: '@BRL',
      invoicePdfUrl: '  =HYPERLINK("https://evil.example","x")',
      hostedInvoiceUrl: 'https://invoice.stripe.com/i/with,comma"quote',
    },
  ]);

  const lines = csv.split('\r\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[0], header);
  assert.equal(
    lines[1],
    'in_normal_01,2026-03,Paga,1490.00,BRL,https://pay.stripe.com/in_normal_01.pdf,https://invoice.stripe.com/i/in_normal_01',
  );

  // Formula-prefixed cells (=, +, -, @, and leading whitespace + =) must be neutralized with leading single quote
  assert.ok(lines[2].startsWith("'=CMD|' /C calc'!A0,"), `expected = cell neutralized, got: ${lines[2]}`);
  assert.ok(lines[2].includes(",'+2026-04,"), `expected + cell neutralized, got: ${lines[2]}`);
  assert.ok(lines[2].includes(",'-open,"), `expected - cell neutralized, got: ${lines[2]}`);
  assert.ok(lines[2].includes(",'-5.00,"), `expected negative total neutralized, got: ${lines[2]}`);
  assert.ok(lines[2].includes(",'@BRL,"), `expected @ cell neutralized, got: ${lines[2]}`);
  assert.ok(
    lines[2].includes(`,"'  =HYPERLINK(""https://evil.example"",""x"")",`),
    `expected whitespace-prefixed = cell neutralized and RFC4180-quoted, got: ${lines[2]}`,
  );
  assert.ok(
    lines[2].endsWith(`,"https://invoice.stripe.com/i/with,comma""quote"`),
    `expected comma/quote cell RFC4180-quoted, got: ${lines[2]}`,
  );
});

test('billing UI surface contracts: invoice status filter, ID/period search, CSV export, and empty recovery', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.ok(page.includes('filterInvoices('), 'faturamento page must filter invoices via filterInvoices');
  assert.ok(page.includes('formatInvoicesCsv('), 'faturamento page must serialize CSV via formatInvoicesCsv');
  assert.ok(page.includes('filteredInvoices.map('), 'invoices table must render derived filteredInvoices');
  assert.equal(
    page.includes('invoices.map('),
    false,
    'invoices table must not render raw invoices.map directly',
  );
  assert.ok(
    page.includes('aria-label="Filtrar faturas por status"'),
    'status filter select must expose explicit pt-BR aria-label',
  );
  assert.ok(
    page.includes('ariaLabel="Buscar fatura por ID ou período"'),
    'search input must expose explicit pt-BR ariaLabel via SearchFilterField',
  );
  assert.ok(
    page.includes('Mostrando {filteredInvoices.length} de {invoices.length} faturas'),
    'filter toolbar must show filtered/total invoice counter',
  );
  assert.ok(
    page.includes('Exportar CSV') && page.includes('disabled={filteredInvoices.length === 0}'),
    'Exportar CSV button must be disabled when filteredInvoices is empty',
  );
  assert.ok(
    page.includes('Nenhuma fatura filtrada para exportar'),
    'disabled Exportar CSV button must expose clear pt-BR reason',
  );
  assert.ok(
    page.includes('Limpar filtros') && page.includes('handleClearInvoiceFilters'),
    'contextual empty state must provide Limpar filtros recovery button',
  );
});

test('parseBillingViewQuery normalizes cycle, granularity, status, q, billing and falls back to defaults on invalid values', () => {
  assert.deepEqual(parseBillingViewQuery(''), {
    cycle: '',
    granularity: 'daily',
    status: 'all',
    q: '',
    billing: null,
  });

  assert.deepEqual(
    parseBillingViewQuery(
      new URLSearchParams('cycle=2026-03&granularity=MONTHLY&status=PAID&q=%20in_2026_03%20&billing=SUCCESS'),
    ),
    {
      cycle: '2026-03',
      granularity: 'monthly',
      status: 'paid',
      q: 'in_2026_03',
      billing: 'success',
    },
  );

  // Invalid values must fall back safely to defaults
  assert.deepEqual(
    parseBillingViewQuery(
      '?cycle=2026-13&granularity=yearly&status=unknown&q=%20%20%20&billing=pending',
      { defaultCycle: '2026-12' },
    ),
    {
      cycle: '2026-12',
      granularity: 'daily',
      status: 'all',
      q: '',
      billing: null,
    },
  );

  // Out-of-window cycle falls back to defaultCycle when allowedCycles is supplied
  assert.deepEqual(
    parseBillingViewQuery(new URLSearchParams('cycle=2025-01&billing=canceled'), {
      defaultCycle: '2026-12',
      allowedCycles: ['2026-12', '2026-11', '2026-10', '2026-09'],
    }),
    {
      cycle: '2026-12',
      granularity: 'daily',
      status: 'all',
      q: '',
      billing: 'canceled',
    },
  );

  // Allowed cycle is preserved when present in allowedCycles
  assert.deepEqual(
    parseBillingViewQuery(new URLSearchParams('cycle=2026-10&status=uncollectible'), {
      defaultCycle: '2026-12',
      allowedCycles: ['2026-12', '2026-11', '2026-10', '2026-09'],
    }),
    {
      cycle: '2026-10',
      granularity: 'daily',
      status: 'uncollectible',
      q: '',
      billing: null,
    },
  );
});

test('buildBillingViewQuery omits defaults and preserves billing=success|canceled until explicit dismissal', () => {
  // All defaults produce empty query string
  assert.equal(
    buildBillingViewQuery(
      { cycle: '2026-12', granularity: 'daily', status: 'all', q: '   ' },
      undefined,
      { defaultCycle: '2026-12' },
    ),
    '',
  );

  // Non-default filters are serialized cleanly and trimmed
  assert.equal(
    buildBillingViewQuery(
      { cycle: '2026-10', granularity: 'monthly', status: 'open', q: '  in_123  ' },
      undefined,
      { defaultCycle: '2026-12' },
    ),
    'cycle=2026-10&granularity=monthly&status=open&q=in_123',
  );

  // Preserves billing=success|canceled from existingParams while updating filters
  assert.equal(
    buildBillingViewQuery(
      { cycle: '2026-11', granularity: 'daily', status: 'paid', q: '' },
      new URLSearchParams('billing=success&status=open&q=old'),
      { defaultCycle: '2026-12' },
    ),
    'billing=success&cycle=2026-11&status=paid',
  );

  assert.equal(
    buildBillingViewQuery(
      { cycle: '2026-12', granularity: 'daily', status: 'all', q: '' },
      new URLSearchParams('billing=canceled&utm_source=stripe'),
      { defaultCycle: '2026-12' },
    ),
    'billing=canceled&utm_source=stripe',
  );

  // Explicit billing: null clears ?billing= while preserving active filters
  assert.equal(
    buildBillingViewQuery(
      { cycle: '2026-11', granularity: 'monthly', status: 'void', q: '2026', billing: null },
      new URLSearchParams('billing=success'),
      { defaultCycle: '2026-12' },
    ),
    'cycle=2026-11&granularity=monthly&status=void&q=2026',
  );
});

test('billing UI surface contracts: URL query sync via parseBillingViewQuery, buildBillingViewQuery, useSearchParams, router.replace, and Suspense', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.ok(
    page.includes('parseBillingViewQuery('),
    '/faturamento must hydrate filters and checkout return banner via parseBillingViewQuery',
  );
  assert.ok(
    page.includes('buildBillingViewQuery('),
    '/faturamento must serialize filter updates via buildBillingViewQuery',
  );
  assert.ok(
    page.includes('useSearchParams'),
    '/faturamento must read URL search params via useSearchParams',
  );
  assert.ok(
    page.includes('useRouter') && page.includes('router.replace(') && page.includes('{ scroll: false }'),
    '/faturamento must update URL via router.replace(..., { scroll: false })',
  );
  assert.match(
    page,
    /<Suspense\b[^>]*>[\s\S]*?<\/Suspense>/,
    '/faturamento must wrap useSearchParams consumer in <Suspense>',
  );
  assert.equal(
    page.includes('window.location.search'),
    false,
    '/faturamento must not use ad-hoc window.location.search reading',
  );
  assert.ok(
    page.includes('billing: null') && page.includes('Dispensar aviso'),
    '/faturamento must clear ?billing= only after explicit banner dismissal',
  );
});

test('openExternalPortalUrl validates http(s) protocol and distinguishes opened vs blocked pop-ups', () => {
  const calls = [];
  const fakeWindow = { closed: false };

  const openedHttps = openExternalPortalUrl(
    'https://billing.stripe.com/p/session/test_123',
    (url, target, features) => {
      calls.push({ url, target, features });
      return fakeWindow;
    },
  );
  assert.equal(openedHttps, 'opened');
  assert.deepEqual(calls, [
    {
      url: 'https://billing.stripe.com/p/session/test_123',
      target: '_blank',
      features: 'noopener,noreferrer',
    },
  ]);

  const openedHttp = openExternalPortalUrl('http://127.0.0.1:4242/portal', () => fakeWindow);
  assert.equal(openedHttp, 'opened');

  // Pop-up blocked: window.open returns null or undefined or throws
  assert.equal(
    openExternalPortalUrl('https://billing.stripe.com/p/session/blocked', () => null),
    'blocked',
  );
  assert.equal(
    openExternalPortalUrl('https://billing.stripe.com/p/session/blocked', () => undefined),
    'blocked',
  );
  assert.equal(
    openExternalPortalUrl('https://billing.stripe.com/p/session/blocked', () => {
      throw new Error('popup blocked');
    }),
    'blocked',
  );

  // Invalid or unsafe protocols must return invalid and never call openFn
  let unsafeCalls = 0;
  const spy = () => {
    unsafeCalls += 1;
    return fakeWindow;
  };
  for (const badUrl of [
    '',
    '   ',
    'not-a-url',
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'file:///etc/passwd',
    'ftp://billing.stripe.com/portal',
  ]) {
    assert.equal(
      openExternalPortalUrl(badUrl, spy),
      'invalid',
      `expected invalid for url=${JSON.stringify(badUrl)}`,
    );
  }
  assert.equal(unsafeCalls, 0, 'openFn must never be called for invalid or non-http(s) URLs');
});

test('sanitizeExternalHttpUrl rejects non-http(s) schemes and navigateToCheckoutUrl blocks javascript:/data: redirects', () => {
  assert.equal(
    sanitizeExternalHttpUrl('  https://checkout.stripe.com/c/pay/cs_test_123  '),
    'https://checkout.stripe.com/c/pay/cs_test_123',
  );
  assert.equal(
    sanitizeExternalHttpUrl('http://127.0.0.1:4242/checkout'),
    'http://127.0.0.1:4242/checkout',
  );
  assert.equal(
    sanitizeExternalHttpUrl('  HTTP://127.0.0.1:4242/checkout?session=1  '),
    'http://127.0.0.1:4242/checkout?session=1',
  );

  for (const badUrl of [
    null,
    undefined,
    '',
    '   ',
    'not-a-url',
    '/faturamento',
    '//evil.example/checkout',
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'java\tscript:alert(1)',
    '  javascript:alert(document.domain)  ',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'file:///etc/passwd',
    'ftp://billing.stripe.com/invoice.pdf',
    'blob:https://billing.stripe.com/123',
    'https://checkout.stripe.com/c/pay/cs_test\r\nSet-Cookie:x=1',
  ]) {
    assert.equal(
      sanitizeExternalHttpUrl(badUrl),
      null,
      `expected null for unsafe or invalid url=${JSON.stringify(badUrl)}`,
    );
  }

  const assigned = [];
  assert.equal(
    navigateToCheckoutUrl('  https://checkout.stripe.com/c/pay/cs_live_1  ', url => {
      assigned.push(url);
    }),
    'navigated',
  );
  assert.deepEqual(assigned, ['https://checkout.stripe.com/c/pay/cs_live_1']);

  assert.equal(
    navigateToCheckoutUrl('http://127.0.0.1:4242/checkout', url => {
      assigned.push(url);
    }),
    'navigated',
  );
  assert.deepEqual(assigned, [
    'https://checkout.stripe.com/c/pay/cs_live_1',
    'http://127.0.0.1:4242/checkout',
  ]);

  let blockedCalls = 0;
  const blockedSpy = () => {
    blockedCalls += 1;
  };
  for (const badUrl of [
    null,
    undefined,
    '',
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'file:///etc/passwd',
    'ftp://checkout.stripe.com/c/pay/cs_1',
  ]) {
    assert.equal(
      navigateToCheckoutUrl(badUrl, blockedSpy),
      'invalid',
      `expected invalid for checkout url=${JSON.stringify(badUrl)}`,
    );
  }
  assert.equal(
    blockedCalls,
    0,
    'assignFn must never be called for invalid or non-http(s) checkout URLs',
  );

  // Unavailable when no assignFn is provided in non-browser environment or when assignFn throws
  assert.equal(
    navigateToCheckoutUrl('https://checkout.stripe.com/c/pay/cs_no_window'),
    'unavailable',
  );
  assert.equal(
    navigateToCheckoutUrl('https://checkout.stripe.com/c/pay/cs_throws', () => {
      throw new Error('navigation blocked');
    }),
    'unavailable',
  );
});

test('billing UI surface contracts: portal pop-up fallback via openExternalPortalUrl without blind window.open', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.ok(
    page.includes('openExternalPortalUrl('),
    'handleOpenPortal must delegate opening the portal URL to openExternalPortalUrl',
  );
  assert.equal(
    page.includes('window.open('),
    false,
    'app/faturamento/page.tsx must not call window.open(...) directly without checking its return value',
  );
  assert.ok(
    page.includes("outcome === 'blocked'") && page.includes('setPortalFallbackUrl(result.url)'),
    'handleOpenPortal must store portalFallbackUrl when the browser blocks the pop-up',
  );
  assert.ok(
    page.includes('setPortalFallbackUrl(null)'),
    'handleOpenPortal must clear any previous portalFallbackUrl before a new attempt',
  );
  assert.ok(
    page.includes('<a href={portalFallbackUrl} target="_blank" rel="noopener noreferrer">'),
    'blocked portal pop-up notice must render a direct fallback link with noopener noreferrer',
  );
});

test('billing UI surface contracts: handleStartCheckout and invoice links enforce sanitizeExternalHttpUrl', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.ok(
    page.includes('navigateToCheckoutUrl('),
    'handleStartCheckout must delegate checkout redirects to navigateToCheckoutUrl',
  );
  assert.equal(
    page.includes('window.location.assign('),
    false,
    'app/faturamento/page.tsx must not call window.location.assign(...) directly without http(s) sanitization',
  );
  assert.ok(
    page.includes('sanitizeExternalHttpUrl(inv.invoicePdfUrl)'),
    'invoice PDF link must sanitize inv.invoicePdfUrl via sanitizeExternalHttpUrl',
  );
  assert.ok(
    page.includes('sanitizeExternalHttpUrl(inv.hostedInvoiceUrl)'),
    'hosted invoice link must sanitize inv.hostedInvoiceUrl via sanitizeExternalHttpUrl',
  );
  assert.equal(
    page.includes('href={inv.invoicePdfUrl}'),
    false,
    'app/faturamento/page.tsx must not bind raw inv.invoicePdfUrl directly to <a href>',
  );
  assert.equal(
    page.includes('href={inv.hostedInvoiceUrl}'),
    false,
    'app/faturamento/page.tsx must not bind raw inv.hostedInvoiceUrl directly to <a href>',
  );
});

test('billing UI surface contracts: billingStateQuery inline retry and no duplicate usage error notice', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  // 1. billingStateQuery.isError must provide inline retry via billingStateQuery.refetch()
  //    and disable retry during billingStateQuery.isFetching (no dead-end <Notice error>)
  assert.equal(
    /billingStateQuery\.isError\s*\?\s*\(\s*<Notice error>/.test(page),
    false,
    'app/faturamento/page.tsx must not render a dead-end <Notice error> for billingStateQuery.isError',
  );
  assert.ok(
    page.includes('billingStateQuery.refetch()'),
    'app/faturamento/page.tsx must provide inline retry via billingStateQuery.refetch()',
  );
  assert.ok(
    page.includes('retryDisabled={billingStateQuery.isFetching}') ||
      page.includes('disabled={billingStateQuery.isFetching}'),
    'billingStateQuery inline retry control must be disabled while billingStateQuery.isFetching is true',
  );
  assert.match(
    page,
    /<QueryPanelState[\s\S]*?isError=\{billingStateQuery\.isError\}[\s\S]*?error=\{billingStateQuery\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+billingStateQuery\.refetch\(\)\}[\s\S]*?retryDisabled=\{billingStateQuery\.isFetching\}/,
    'billingStateQuery.isError must render a recoverable QueryPanelState wired to billingStateQuery.refetch() and billingStateQuery.isFetching',
  );

  // 2. Duplicate top-level usageQuery.isError <Notice error> outside QueryPanelState must be removed
  assert.equal(
    /!isOfflineBypass\s*&&\s*usageQuery\.isError/.test(page),
    false,
    'app/faturamento/page.tsx must not render a duplicate !isOfflineBypass && usageQuery.isError <Notice error> banner outside QueryPanelState',
  );
  assert.equal(
    /usageQuery\.isError\s*\?\s*\(\s*<Notice error>/.test(page),
    false,
    'app/faturamento/page.tsx must not render a standalone <Notice error> for usageQuery.isError',
  );

  // 3. QueryPanelState panels must propagate retryDisabled={*.isFetching}
  const usageRetryMatches = page.match(
    /<QueryPanelState(?:(?!<QueryPanelState\b)[\s\S])*?onRetry=\{\(\)\s*=>\s*void\s+usageQuery\.refetch\(\)\}(?:(?!<QueryPanelState\b)[\s\S])*?retryDisabled=\{usageQuery\.isFetching\}/g,
  );
  assert.equal(
    usageRetryMatches?.length ?? 0,
    2,
    'both usageQuery QueryPanelState panels (quota and chart) must pass retryDisabled={usageQuery.isFetching}',
  );
  assert.match(
    page,
    /<QueryPanelState(?:(?!<QueryPanelState\b)[\s\S])*?onRetry=\{\(\)\s*=>\s*void\s+invoicesQuery\.refetch\(\)\}(?:(?!<QueryPanelState\b)[\s\S])*?retryDisabled=\{invoicesQuery\.isFetching\}/,
    'invoices QueryPanelState panel must pass retryDisabled={invoicesQuery.isFetching}',
  );
  assert.match(
    page,
    /<QueryPanelState(?:(?!<QueryPanelState\b)[\s\S])*?onRetry=\{\(\)\s*=>\s*void\s+alertsQuery\.refetch\(\)\}(?:(?!<QueryPanelState\b)[\s\S])*?retryDisabled=\{alertsQuery\.isFetching\}/,
    'alerts QueryPanelState panel must pass retryDisabled={alertsQuery.isFetching}',
  );
});

test('buildAlertValidationLookup pré-indexa índices inválidos e percentuais duplicados em Set<number> O(1)', () => {
  const emptyLookup = buildAlertValidationLookup(
    validateAlertRowDrafts([{ thresholdPercent: 50 }, { thresholdPercent: 80 }]),
  );
  assert.ok(emptyLookup.invalidRowIndexSet instanceof Set);
  assert.ok(emptyLookup.duplicateThresholdSet instanceof Set);
  assert.equal(emptyLookup.invalidRowIndexSet.size, 0);
  assert.equal(emptyLookup.duplicateThresholdSet.size, 0);

  const mixedValidation = validateAlertRowDrafts([
    { thresholdPercent: 80 },
    { thresholdPercent: 0 },
    { thresholdPercent: 80 },
    { thresholdPercent: 105 },
    { thresholdPercent: 50 },
    { thresholdPercent: 50 },
  ]);
  const lookup = buildAlertValidationLookup(mixedValidation);
  assert.equal(lookup.invalidRowIndexSet.has(1), true);
  assert.equal(lookup.invalidRowIndexSet.has(3), true);
  assert.equal(lookup.invalidRowIndexSet.has(0), false);
  assert.equal(lookup.duplicateThresholdSet.has(80), true);
  assert.equal(lookup.duplicateThresholdSet.has(50), true);
  assert.equal(lookup.duplicateThresholdSet.has(95), false);
});

test('billing UI surface contracts: formatUiError nos fluxos de cobrança e lookup O(1) de alertas via Set', () => {
  // Garantia executável de fail-closed em Error("   ")
  assert.equal(
    formatUiError(new Error('   '), 'Não foi possível salvar os alertas.'),
    'Não foi possível salvar os alertas.',
  );

  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.match(
    page,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/faturamento/page.tsx deve importar formatUiError de @/lib/client',
  );
  assert.match(
    page,
    /import\s*\{[^}]*\bbuildAlertValidationLookup\b[^}]*\}\s*from\s*['"]@\/lib\/billing-view['"]/,
    'app/faturamento/page.tsx deve importar buildAlertValidationLookup de @/lib/billing-view',
  );

  // Nenhum ternário cru err instanceof Error ? err.message deve permanecer em /faturamento
  assert.equal(
    /err\s+instanceof\s+Error\s*\?\s*err\.message/.test(page),
    false,
    'app/faturamento/page.tsx não deve usar ternário cru err instanceof Error ? err.message',
  );

  // Os 4 fluxos críticos devem normalizar erros via formatUiError
  assert.match(
    page,
    /setReconcileError\(\s*formatUiError\(\s*err\s*,\s*'Não foi possível reconciliar o consumo com o Stripe\. Tente novamente\.'\s*,?\s*\)\s*,?\s*\)/,
    'handleReconcileNow deve normalizar erro via formatUiError',
  );
  assert.match(
    page,
    /setCheckoutError\(\s*formatUiError\(\s*err\s*,\s*'Não foi possível iniciar o Stripe Checkout\.'\s*,?\s*\)\s*,?\s*\)/,
    'handleStartCheckout deve normalizar erro via formatUiError',
  );
  assert.match(
    page,
    /setPortalError\(\s*formatUiError\(\s*err\s*,\s*'Não foi possível abrir o portal Stripe\.'\s*,?\s*\)\s*,?\s*\)/,
    'handleOpenPortal deve normalizar erro via formatUiError',
  );
  assert.match(
    page,
    /text:\s*formatUiError\(\s*err\s*,\s*'Não foi possível salvar os alertas\.'\s*,?\s*\)/,
    'handleSaveAlerts deve normalizar erro via formatUiError',
  );

  // Lookup O(1) via AlertValidationLookup / Set<number> sem .includes() quadrático em alertRows.map
  assert.ok(
    page.includes('buildAlertValidationLookup(alertValidation)'),
    'app/faturamento/page.tsx deve construir alertValidationLookup via buildAlertValidationLookup(alertValidation)',
  );
  assert.ok(
    page.includes('invalidRowIndexSet.has(index)'),
    'alertRows.map deve consultar invalidRowIndexSet.has(index) em O(1)',
  );
  assert.ok(
    page.includes('duplicateThresholdSet.has(Number(row.thresholdPercent))'),
    'alertRows.map deve consultar duplicateThresholdSet.has(Number(row.thresholdPercent)) em O(1)',
  );
  assert.equal(
    page.includes('alertValidation.invalidIndices.includes('),
    false,
    'alertRows.map não deve chamar alertValidation.invalidIndices.includes(...) em O(A²)',
  );
  assert.equal(
    page.includes('alertValidation.duplicatePercents.includes('),
    false,
    'alertRows.map não deve chamar alertValidation.duplicatePercents.includes(...) em O(A²)',
  );
});

test('billing UI surface contracts: invoice SearchFilterField, inline clear button, and CopyButton per invoice ID', () => {
  const page = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  assert.match(
    page,
    /import\s*\{[^}]*\bSearchFilterField\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/faturamento/page.tsx deve importar SearchFilterField de @/components/ui',
  );
  assert.match(
    page,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/faturamento/page.tsx deve importar CopyButton de @/components/ui',
  );
  assert.match(
    page,
    /import\s*\{[^}]*\bhasActiveInvoiceFilters\b[^}]*\}\s*from\s*['"]@\/lib\/billing-view['"]/,
    'app/faturamento/page.tsx deve importar hasActiveInvoiceFilters de @/lib/billing-view',
  );

  // 1. Delete-first: o <input id="billing-invoice-search" type="search"> cru deve ter sido removido
  assert.equal(
    /<input\b[^>]*id="billing-invoice-search"/.test(page),
    false,
    'app/faturamento/page.tsx não deve manter <input id="billing-invoice-search"> cru',
  );
  assert.match(
    page,
    /<SearchFilterField[\s\S]*?id="billing-invoice-search"[\s\S]*?ariaLabel="Buscar fatura por ID ou período"[\s\S]*?value=\{invoiceSearchQuery\}[\s\S]*?onChange=\{setInvoiceSearchQuery\}/,
    'toolbar de faturas deve renderizar SearchFilterField canônico vinculado a invoiceSearchQuery',
  );

  // 2. Botão inline Limpar filtros na toolbar condicionado por hasActiveInvoiceFilters
  assert.match(
    page,
    /hasActiveInvoiceFilters\(\{\s*status:\s*invoiceStatusFilter,\s*query:\s*invoiceSearchQuery,?\s*\}\)/,
    'app/faturamento/page.tsx deve derivar estado ativo dos filtros via hasActiveInvoiceFilters',
  );
  assert.match(
    page,
    /\{invoiceFiltersActive\s*\?\s*\(\s*<button[\s\S]*?onClick=\{handleClearInvoiceFilters\}[\s\S]*?>\s*Limpar filtros\s*<\/button>\s*\)\s*:\s*null\}/,
    'toolbar de faturas deve renderizar botão inline Limpar filtros quando invoiceFiltersActive for verdadeiro',
  );
  const clearBtnMatches = page.match(/onClick=\{handleClearInvoiceFilters\}[\s\S]*?>\s*Limpar filtros\s*<\/button>/g);
  assert.ok(
    (clearBtnMatches?.length ?? 0) >= 2,
    'devem existir botões Limpar filtros tanto inline na toolbar quanto no estado vazio filtrado',
  );

  // 3. CopyButton fail-closed em cada célula de ID da fatura (inv.id)
  assert.match(
    page,
    /<td className="billing-mono">[\s\S]*?<span>\{inv\.id\}<\/span>[\s\S]*?<CopyButton[\s\S]*?value=\{inv\.id\}[\s\S]*?ariaLabel=\{`Copiar ID da fatura \$\{inv\.id\}`\}[\s\S]*?copiedAnnouncement=\{`ID da fatura \$\{inv\.id\} copiado para a área de transferência\.`\}[\s\S]*?failedAnnouncement=\{`Não foi possível copiar o ID da fatura \$\{inv\.id\}\.`\}/,
    'cada linha da tabela de faturas deve renderizar CopyButton fail-closed com anúncios pt-BR para inv.id',
  );
});

test('organic SEO funnel contracts: /, /arkhe-chain, /faturamento e /registro com metadados/canonicals/OG/X Cards sem noindex, GSC/Bing via env e site/ aposentado', () => {
  const repoRoot = join(root, '..', '..');

  // 1. Delete-first: o build legado Vite CSR em site/ deve ter sido removido
  assert.equal(
    existsSync(join(repoRoot, 'site')),
    false,
    'o pacote legado Vite CSR site/ deve estar removido após consolidação SSR',
  );
  assert.deepEqual([...ORGANIC_FUNNEL_ROUTES], ['/', '/arkhe-chain', '/faturamento', '/registro']);
  assert.equal(PUBLIC_LANDING_ROUTE, '/arkhe-chain');

  // 2. Verificação GSC/Bing via env em resolveSearchVerificationMetadata
  assert.equal(resolveSearchVerificationMetadata({}), undefined);
  assert.equal(
    resolveSearchVerificationMetadata({
      ARKHE_GOOGLE_SITE_VERIFICATION: '   ',
      NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION: '   ',
      NEXT_PUBLIC_BING_SITE_VERIFICATION: '',
    }),
    undefined,
  );
  assert.deepEqual(
    resolveSearchVerificationMetadata({
      GOOGLE_SITE_VERIFICATION: 'gsc-token-123',
      BING_SITE_VERIFICATION: 'bing-token-456',
    }),
    {
      google: 'gsc-token-123',
      other: { 'msvalidate.01': 'bing-token-456' },
    },
  );
  assert.deepEqual(
    resolveSearchVerificationMetadata({
      ARKHE_GOOGLE_SITE_VERIFICATION: 'gsc-arkhe-001',
      NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION: 'gsc-public-789',
      ARKHE_BING_SITE_VERIFICATION: 'bing-arkhe-002',
    }),
    {
      google: 'gsc-arkhe-001',
      other: { 'msvalidate.01': 'bing-arkhe-002' },
    },
  );
  assert.deepEqual(
    resolveSearchVerificationMetadata({
      NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION: 'gsc-public-789',
      GOOGLE_SITE_VERIFICATION: 'gsc-fallback',
    }),
    { google: 'gsc-public-789' },
  );

  // 3. Metadados e canonicals sem noindex em /, /arkhe-chain, /faturamento e /registro
  const rootLayout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.match(rootLayout, /alternates:\s*\{\s*canonical:\s*['"]\/['"]\s*\}/);
  assert.match(rootLayout, /robots:\s*\{\s*index:\s*true,\s*follow:\s*true\s*\}/);
  assert.match(rootLayout, /resolveSearchVerificationMetadata\(\)/);
  assert.match(rootLayout, /verification:\s*SEARCH_VERIFICATION/);
  assert.match(rootLayout, /await\s+headers\(\)/, 'app/layout.tsx deve preservar await headers() para Gate G4/G5');
  assert.equal(/\bnoindex\b/i.test(rootLayout), false, 'app/layout.tsx não deve declarar noindex');
  assert.equal(/index:\s*false/.test(rootLayout), false, 'app/layout.tsx não deve desativar indexação');

  const landingPage = readFileSync(join(root, 'app/arkhe-chain/page.tsx'), 'utf8');
  assert.equal(
    /['"]use client['"]/.test(landingPage),
    false,
    'app/arkhe-chain/page.tsx deve ser Server Component SSR nativo',
  );
  assert.match(landingPage, /alternates:\s*\{\s*canonical:\s*['"]\/arkhe-chain['"]\s*\}/);
  assert.match(landingPage, /robots:\s*\{\s*index:\s*true,\s*follow:\s*true\s*\}/);
  assert.match(landingPage, /openGraph\s*:\s*\{/);
  assert.match(landingPage, /twitter\s*:\s*\{/);
  assert.equal(/\bnoindex\b/i.test(landingPage), false, '/arkhe-chain não deve declarar noindex');

  for (const route of [
    { path: '/faturamento', file: join(root, 'app/faturamento/layout.tsx') },
    { path: '/registro', file: join(root, 'app/registro/layout.tsx') },
  ]) {
    assert.equal(existsSync(route.file), true, `layout de segmento obrigatório ausente: ${route.file}`);
    const src = readFileSync(route.file, 'utf8');
    assert.match(src, /export\s+const\s+metadata:\s*Metadata/);
    assert.match(src, new RegExp(`alternates:\\s*\\{\\s*canonical:\\s*['"]${route.path}['"]\\s*\\}`));
    assert.match(src, /robots:\s*\{\s*index:\s*true,\s*follow:\s*true\s*\}/);
    assert.match(src, /openGraph\s*:\s*\{/);
    assert.match(src, new RegExp(`url:\\s*['"]${route.path}['"]`));
    assert.match(src, /twitter\s*:\s*\{/);
    assert.doesNotMatch(src, /noindex|index\s*:\s*false/i, `${route.path}/layout.tsx não pode introduzir noindex`);
  }

  // 4. Sitemap cobre /, /arkhe-chain, /faturamento e /registro e Shell permite acesso público a /arkhe-chain
  const sitemapSrc = readFileSync(join(root, 'app/sitemap.ts'), 'utf8');
  for (const suffix of ['/', '/arkhe-chain', '/faturamento', '/registro']) {
    assert.ok(
      sitemapSrc.includes(`\${BASE_URL}${suffix}`),
      `app/sitemap.ts deve listar \${BASE_URL}${suffix}`,
    );
  }

  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(
    shellSrc.includes("pathname === '/arkhe-chain'"),
    'components/shell.tsx deve permitir acesso público em /arkhe-chain',
  );
});
