import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MAX_BILLING_ALERT_THRESHOLDS,
  aggregateMonthlySeries,
  buildStripePath,
  computeQuotaBarSegments,
  createAlertRowDraft,
  pickNextAlertThreshold,
  resolvePanelState,
  toAlertRowDrafts,
  validateAlertRowDrafts,
} from '../lib/billing-view.ts';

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
