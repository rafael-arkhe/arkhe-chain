export type PanelState = 'loading' | 'error' | 'empty' | 'ready';

export interface PanelStateInput {
  isPending: boolean;
  isError: boolean;
  isEmpty: boolean;
}

export interface BillingUsagePoint {
  date: string;
  localUnits: number;
  stripeUnits: number | null;
}

export interface QuotaBarSegments {
  basePct: number;
  warnPct: number;
  overPct: number;
}

export function resolvePanelState(input: PanelStateInput): PanelState {
  if (input.isPending) return 'loading';
  if (input.isError) return 'error';
  if (input.isEmpty) return 'empty';
  return 'ready';
}

export function aggregateMonthlySeries(
  series: readonly BillingUsagePoint[],
): BillingUsagePoint[] {
  if (series.length === 0) return [];

  const sorted = [...series].sort((a, b) => a.date.localeCompare(b.date));
  const buckets = new Map<string, BillingUsagePoint>();

  for (const point of sorted) {
    const monthKey = point.date.slice(0, 7);
    const existing = buckets.get(monthKey);
    const nextStripeUnits =
      point.stripeUnits !== null
        ? point.stripeUnits
        : (existing?.stripeUnits ?? null);

    buckets.set(monthKey, {
      date: point.date,
      localUnits: point.localUnits,
      stripeUnits: nextStripeUnits,
    });
  }

  return Array.from(buckets.values());
}

export function buildStripePath(
  points: readonly BillingUsagePoint[],
  xFor: (index: number) => number,
  yFor: (value: number) => number,
): string {
  const commands: string[] = [];
  let inSegment = false;

  for (let idx = 0; idx < points.length; idx += 1) {
    const value = points[idx].stripeUnits;
    if (value === null || !Number.isFinite(value)) {
      inSegment = false;
      continue;
    }
    const cmd = inSegment ? 'L' : 'M';
    commands.push(`${cmd} ${xFor(idx).toFixed(1)} ${yFor(value).toFixed(1)}`);
    inSegment = true;
  }

  return commands.join(' ');
}

export function computeQuotaBarSegments(rawPct: number): QuotaBarSegments {
  const safePct = Number.isFinite(rawPct) && rawPct > 0 ? rawPct : 0;
  const rawBase = Math.min(safePct, 75);
  const rawWarn = safePct > 75 ? Math.min(safePct, 100) - 75 : 0;
  const rawOver = safePct > 100 ? safePct - 100 : 0;
  const scale = Math.max(100, safePct);

  return {
    basePct: (rawBase / scale) * 100,
    warnPct: (rawWarn / scale) * 100,
    overPct: (rawOver / scale) * 100,
  };
}
