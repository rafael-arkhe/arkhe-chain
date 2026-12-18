import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  aggregateMonthlySeries,
  buildStripePath,
  computeQuotaBarSegments,
  resolvePanelState,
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
