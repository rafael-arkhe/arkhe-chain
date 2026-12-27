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

export const MAX_BILLING_ALERT_THRESHOLDS = 20;

const PREFERRED_ALERT_THRESHOLDS = [80, 50, 95] as const;

export interface AlertThresholdRow {
  thresholdPercent: number;
  enabled: boolean;
  channel: string;
  destination: string;
  triggered: boolean;
  lastTriggeredCycle: string | null;
  lastTriggeredAt: number | null;
}

export interface AlertRowDraft extends AlertThresholdRow {
  clientId: string;
}

export interface AlertDraftValidationResult {
  valid: boolean;
  error: string | null;
  duplicatePercents: number[];
  invalidIndices: number[];
}

export interface AlertValidationLookup {
  invalidRowIndexSet: ReadonlySet<number>;
  duplicateThresholdSet: ReadonlySet<number>;
}

export function buildAlertValidationLookup(
  validation: Pick<AlertDraftValidationResult, 'invalidIndices' | 'duplicatePercents'>,
): AlertValidationLookup {
  return {
    invalidRowIndexSet: new Set(validation.invalidIndices),
    duplicateThresholdSet: new Set(validation.duplicatePercents),
  };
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

export function toAlertRowDrafts(
  rows: readonly AlertThresholdRow[],
  createId: (index: number) => string,
): AlertRowDraft[] {
  return rows.map((row, index) => ({
    ...row,
    clientId: createId(index),
  }));
}

export function pickNextAlertThreshold(
  rows: readonly Pick<AlertRowDraft, 'thresholdPercent'>[],
): number | null {
  const used = new Set<number>();
  for (const row of rows) {
    const pct = Number(row.thresholdPercent);
    if (Number.isInteger(pct) && pct >= 1 && pct <= 100) {
      used.add(pct);
    }
  }

  for (const candidate of PREFERRED_ALERT_THRESHOLDS) {
    if (!used.has(candidate)) return candidate;
  }

  for (let pct = 1; pct <= 100; pct += 1) {
    if (!used.has(pct)) return pct;
  }

  return null;
}

export function createAlertRowDraft(
  existingRows: readonly Pick<AlertRowDraft, 'thresholdPercent'>[],
  options: {
    clientId: string;
    channel: 'email' | 'webhook';
    destination: string;
  },
): AlertRowDraft | null {
  if (existingRows.length >= MAX_BILLING_ALERT_THRESHOLDS) return null;
  const thresholdPercent = pickNextAlertThreshold(existingRows);
  if (thresholdPercent === null) return null;

  return {
    clientId: options.clientId,
    thresholdPercent,
    enabled: true,
    channel: options.channel,
    destination: options.destination,
    triggered: false,
    lastTriggeredCycle: null,
    lastTriggeredAt: null,
  };
}

export function validateAlertRowDrafts(
  rows: readonly Pick<AlertRowDraft, 'thresholdPercent'>[],
): AlertDraftValidationResult {
  if (rows.length > MAX_BILLING_ALERT_THRESHOLDS) {
    return {
      valid: false,
      error: `É permitido configurar no máximo ${MAX_BILLING_ALERT_THRESHOLDS} limites de cota.`,
      duplicatePercents: [],
      invalidIndices: [],
    };
  }

  const invalidIndices: number[] = [];
  const seen = new Set<number>();
  const duplicateSet = new Set<number>();

  for (let index = 0; index < rows.length; index += 1) {
    const pct = Number(rows[index].thresholdPercent);
    if (!Number.isInteger(pct) || pct < 1 || pct > 100) {
      invalidIndices.push(index);
      continue;
    }
    if (seen.has(pct)) {
      duplicateSet.add(pct);
    } else {
      seen.add(pct);
    }
  }

  const duplicatePercents = Array.from(duplicateSet).sort((a, b) => a - b);

  if (invalidIndices.length > 0) {
    return {
      valid: false,
      error: 'O percentual de cota deve ser um número inteiro entre 1 e 100.',
      duplicatePercents,
      invalidIndices,
    };
  }

  if (duplicatePercents.length > 0) {
    const formatted = duplicatePercents.map(pct => `${pct}%`).join(', ');
    return {
      valid: false,
      error:
        duplicatePercents.length === 1
          ? `Percentual de cota duplicado: ${formatted}. Remova ou ajuste o limite repetido antes de salvar.`
          : `Percentuais de cota duplicados: ${formatted}. Remova ou ajuste os limites repetidos antes de salvar.`,
      duplicatePercents,
      invalidIndices,
    };
  }

  return {
    valid: true,
    error: null,
    duplicatePercents: [],
    invalidIndices: [],
  };
}

export type InvoiceFilterStatus = 'all' | 'paid' | 'open' | 'uncollectible' | 'void';

export interface InvoiceFilterCriteria {
  status: InvoiceFilterStatus;
  query: string;
}

export interface BillingInvoiceRecord {
  id: string;
  period: string;
  status: string;
  dueDate?: number | null;
  created?: number;
  validUntil?: number;
  totalMinor: number;
  currency: string;
  hostedInvoiceUrl?: string | null;
  invoicePdfUrl?: string | null;
}

const INVOICE_MONTH_SHORT = [
  'Jan',
  'Fev',
  'Mar',
  'Abr',
  'Mai',
  'Jun',
  'Jul',
  'Ago',
  'Set',
  'Out',
  'Nov',
  'Dez',
] as const;

const INVOICE_STATUS_CSV_LABELS: Record<string, string> = {
  paid: 'Paga',
  open: 'Aberta',
  uncollectible: 'Inadimplente',
  void: 'Anulada',
  draft: 'Rascunho',
};

const CSV_FORMULA_PREFIX_RE = /^[\t\r ]*[=+\-@]|^[\t\r]/;

function formatInvoicePeriodForSearch(period: string): string {
  const parts = period.split('-');
  if (parts.length !== 2) return period;
  const monthIdx = Number(parts[1]) - 1;
  const monthName = INVOICE_MONTH_SHORT[monthIdx];
  return monthName ? `${monthName} ${parts[0]}` : period;
}

function sanitizeCsvCell(value: string | number | null | undefined): string {
  const raw = value === null || value === undefined ? '' : String(value);
  const neutralized = CSV_FORMULA_PREFIX_RE.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replaceAll('"', '""')}"`;
  }
  return neutralized;
}

export function hasActiveInvoiceFilters(criteria: InvoiceFilterCriteria): boolean {
  return criteria.status !== 'all' || criteria.query.trim().length > 0;
}

export function filterInvoices<
  T extends Pick<BillingInvoiceRecord, 'id' | 'period' | 'status'>,
>(invoices: readonly T[], criteria: InvoiceFilterCriteria): T[] {
  const normalizedQuery = criteria.query.trim().toLowerCase();
  const targetStatus = criteria.status;

  return invoices.filter(invoice => {
    if (targetStatus !== 'all') {
      const invoiceStatus = (invoice.status || '').trim().toLowerCase();
      if (invoiceStatus !== targetStatus) return false;
    }

    if (normalizedQuery.length > 0) {
      const idText = (invoice.id || '').toLowerCase();
      const rawPeriod = (invoice.period || '').toLowerCase();
      const formattedPeriod = formatInvoicePeriodForSearch(invoice.period || '').toLowerCase();
      if (
        !idText.includes(normalizedQuery) &&
        !rawPeriod.includes(normalizedQuery) &&
        !formattedPeriod.includes(normalizedQuery)
      ) {
        return false;
      }
    }

    return true;
  });
}

export function formatInvoicesCsv(invoices: readonly BillingInvoiceRecord[]): string {
  const headers = [
    'Fatura',
    'Período',
    'Status',
    'Total',
    'Moeda',
    'Comprovante PDF',
    'Fatura hospedada',
  ];

  const rows = [headers.map(sanitizeCsvCell).join(',')];

  for (const inv of invoices) {
    const normalizedStatus = (inv.status || '').trim().toLowerCase();
    const statusLabel = INVOICE_STATUS_CSV_LABELS[normalizedStatus] ?? inv.status ?? '';
    const totalFormatted = (Number(inv.totalMinor || 0) / 100).toFixed(2);
    const currencyCode = (inv.currency || '').toUpperCase();

    rows.push(
      [
        inv.id,
        inv.period,
        statusLabel,
        totalFormatted,
        currencyCode,
        inv.invoicePdfUrl ?? '',
        inv.hostedInvoiceUrl ?? '',
      ]
        .map(sanitizeCsvCell)
        .join(','),
    );
  }

  return rows.join('\r\n');
}

export type BillingGranularity = 'daily' | 'monthly';

export type BillingCheckoutReturnStatus = 'success' | 'canceled';

export interface BillingViewQuery {
  cycle: string;
  granularity: BillingGranularity;
  status: InvoiceFilterStatus;
  q: string;
  billing: BillingCheckoutReturnStatus | null;
}

export type BillingSearchParamsInput =
  | { get(name: string): string | null; toString(): string }
  | string
  | null
  | undefined;

export interface ParseBillingViewQueryOptions {
  defaultCycle?: string;
  allowedCycles?: readonly string[];
}

export interface BuildBillingViewQueryOptions {
  defaultCycle?: string;
}

const BILLING_CYCLE_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

const VALID_INVOICE_FILTER_STATUSES = new Set<InvoiceFilterStatus>([
  'all',
  'paid',
  'open',
  'uncollectible',
  'void',
]);

function toUrlSearchParams(input: BillingSearchParamsInput): URLSearchParams {
  if (!input) return new URLSearchParams();
  if (typeof input === 'string') {
    return new URLSearchParams(input.startsWith('?') ? input.slice(1) : input);
  }
  return new URLSearchParams(input.toString());
}

function normalizeBillingCheckoutReturnStatus(
  raw: string | null | undefined,
): BillingCheckoutReturnStatus | null {
  const normalized = (raw ?? '').trim().toLowerCase();
  if (normalized === 'success' || normalized === 'canceled') {
    return normalized;
  }
  return null;
}

function normalizeBillingCycle(
  raw: string | null | undefined,
  allowedCycles?: readonly string[],
): string | null {
  const normalized = (raw ?? '').trim();
  if (!BILLING_CYCLE_RE.test(normalized)) return null;
  if (allowedCycles && allowedCycles.length > 0 && !allowedCycles.includes(normalized)) {
    return null;
  }
  return normalized;
}

export function parseBillingViewQuery(
  searchParams: BillingSearchParamsInput,
  options?: ParseBillingViewQueryOptions,
): BillingViewQuery {
  const params = toUrlSearchParams(searchParams);
  const fallbackCycle =
    normalizeBillingCycle(options?.defaultCycle) ??
    normalizeBillingCycle(options?.allowedCycles?.[0]) ??
    '';

  const cycle = normalizeBillingCycle(params.get('cycle'), options?.allowedCycles) ?? fallbackCycle;

  const rawGranularity = (params.get('granularity') ?? '').trim().toLowerCase();
  const granularity: BillingGranularity = rawGranularity === 'monthly' ? 'monthly' : 'daily';

  const rawStatus = (params.get('status') ?? '').trim().toLowerCase() as InvoiceFilterStatus;
  const status: InvoiceFilterStatus = VALID_INVOICE_FILTER_STATUSES.has(rawStatus)
    ? rawStatus
    : 'all';

  const q = (params.get('q') ?? '').trim();
  const billing = normalizeBillingCheckoutReturnStatus(params.get('billing'));

  return {
    cycle,
    granularity,
    status,
    q,
    billing,
  };
}

export function buildBillingViewQuery(
  state: Partial<Omit<BillingViewQuery, 'billing'>> & {
    billing?: BillingCheckoutReturnStatus | null;
  },
  existingParams?: BillingSearchParamsInput,
  options?: BuildBillingViewQueryOptions,
): string {
  const params = toUrlSearchParams(existingParams);

  params.delete('cycle');
  params.delete('granularity');
  params.delete('status');
  params.delete('q');

  const defaultCycle = normalizeBillingCycle(options?.defaultCycle) ?? '';
  const normalizedCycle = normalizeBillingCycle(state.cycle);
  if (normalizedCycle && normalizedCycle !== defaultCycle) {
    params.set('cycle', normalizedCycle);
  }

  const rawGranularity = (state.granularity ?? '').trim().toLowerCase();
  if (rawGranularity === 'monthly') {
    params.set('granularity', 'monthly');
  }

  const rawStatus = (state.status ?? '').trim().toLowerCase() as InvoiceFilterStatus;
  if (rawStatus !== 'all' && VALID_INVOICE_FILTER_STATUSES.has(rawStatus)) {
    params.set('status', rawStatus);
  }

  const normalizedQuery = (state.q ?? '').trim();
  if (normalizedQuery.length > 0) {
    params.set('q', normalizedQuery);
  }

  if (state.billing === null) {
    params.delete('billing');
  } else if (state.billing === 'success' || state.billing === 'canceled') {
    params.set('billing', state.billing);
  } else {
    const existingBilling = normalizeBillingCheckoutReturnStatus(params.get('billing'));
    if (existingBilling) {
      params.set('billing', existingBilling);
    } else {
      params.delete('billing');
    }
  }

  return params.toString();
}

export function sanitizeExternalHttpUrl(url: string | null | undefined): string | null {
  const trimmed = typeof url === 'string' ? url.trim() : '';
  if (!trimmed || /[\x00-\x1f\x7f]/.test(trimmed)) return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }

  return parsed.toString();
}

export type PortalOpenResult = 'opened' | 'blocked' | 'invalid';

export type ExternalPortalOpener = (
  url: string,
  target: string,
  features: string,
) => unknown;

export function openExternalPortalUrl(
  url: string,
  openFn?: ExternalPortalOpener,
): PortalOpenResult {
  const safeUrl = sanitizeExternalHttpUrl(url);
  if (!safeUrl) return 'invalid';

  const opener: ExternalPortalOpener | undefined =
    openFn ??
    (typeof window !== 'undefined' && typeof window.open === 'function'
      ? (targetUrl, target, features) => window.open(targetUrl, target, features)
      : undefined);

  if (!opener) return 'blocked';

  try {
    const handle = opener(safeUrl, '_blank', 'noopener,noreferrer');
    return handle ? 'opened' : 'blocked';
  } catch {
    return 'blocked';
  }
}

export type CheckoutNavigationResult = 'navigated' | 'invalid' | 'unavailable';

export type CheckoutNavigator = (url: string) => void;

export function navigateToCheckoutUrl(
  url: string | null | undefined,
  assignFn?: CheckoutNavigator,
): CheckoutNavigationResult {
  const safeUrl = sanitizeExternalHttpUrl(url);
  if (!safeUrl) return 'invalid';

  const assign: CheckoutNavigator | undefined =
    assignFn ??
    (typeof window !== 'undefined' &&
    window.location &&
    typeof window.location.assign === 'function'
      ? targetUrl => window.location.assign(targetUrl)
      : undefined);

  if (!assign) return 'unavailable';

  try {
    assign(safeUrl);
    return 'navigated';
  } catch {
    return 'unavailable';
  }
}

