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

export function resolvePanelState(_input: PanelStateInput): PanelState {
  throw new Error('Not implemented');
}

export function aggregateMonthlySeries(
  _series: readonly BillingUsagePoint[],
): BillingUsagePoint[] {
  throw new Error('Not implemented');
}

export function buildStripePath(
  _points: readonly BillingUsagePoint[],
  _xFor: (index: number) => number,
  _yFor: (value: number) => number,
): string {
  throw new Error('Not implemented');
}

export function computeQuotaBarSegments(_rawPct: number): QuotaBarSegments {
  throw new Error('Not implemented');
}
