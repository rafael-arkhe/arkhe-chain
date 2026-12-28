'use client';

import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { api, ApiError, formatUiError, resolveGovernanceAccessState } from '@/lib/client';
import {
  canAccessRoute,
  type BillingCheckoutResponse,
  type BillingCurrency,
  type BillingPlansResponse,
  type BillingPortalResponse,
  type BillingState,
  type User,
} from '@/lib/types';
import {
  CopyButton,
  LoadingCards,
  Notice,
  QueryPanelState,
  SearchFilterField,
} from '@/components/ui';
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
  resolvePanelState,
  sanitizeExternalHttpUrl,
  toAlertRowDrafts,
  validateAlertRowDrafts,
  type AlertRowDraft,
  type AlertThresholdRow,
  type AlertValidationLookup,
  type BillingGranularity,
  type BillingUsagePoint,
  type BillingViewQuery,
  type InvoiceFilterStatus,
} from '@/lib/billing-view';

type UsagePoint = BillingUsagePoint;

type BillingUsageResponse = {
  mode?: string;
  available?: boolean;
  tenantId: string | null;
  cycle: string;
  periodStart: number;
  periodEnd: number;
  plan: string | null;
  planName: string | null;
  status: string;
  currency: string;
  includedUnits: number;
  localUnits: number;
  stripeUnits: number | null;
  divergenceUnits: number;
  usagePercent: number;
  burnRatePerDay: number;
  projectedUnits: number;
  projectedCostMinor: number;
  reconciliationStatus: 'reconciled' | 'stale' | 'local_only';
  stale: boolean;
  lastReconciledAt: number | null;
  syncLagSeconds: number | null;
  reconciliationError: string | null;
  series: UsagePoint[];
};

type InvoiceRow = {
  id: string;
  period: string;
  status: string;
  dueDate: number | null;
  created: number;
  validUntil: number;
  totalMinor: number;
  currency: string;
  hostedInvoiceUrl: string | null;
  invoicePdfUrl: string | null;
};

type BillingInvoicesResponse = {
  mode?: string;
  available?: boolean;
  tenantId: string | null;
  invoices: InvoiceRow[];
};

type BillingAlertsResponse = {
  mode?: string;
  available?: boolean;
  tenantId: string | null;
  cycle: string;
  channel: string;
  destination: string;
  thresholds: AlertThresholdRow[];
};

const PLAN_PRESENTATION: Record<
  string,
  {
    tierLabel: string;
    description: string;
    prices: Record<BillingCurrency, string>;
    recommended?: boolean;
  }
> = {
  starter: {
    tierLabel: 'Starter',
    description: 'Endpoint REST verificável com recibos ML-DSA-65 e cobrança por uso.',
    prices: { BRL: 'R$ 249 / mês', USD: 'US$ 49 / mês' },
  },
  pro: {
    tierLabel: 'Pro',
    description: 'Verificador dedicado com assinatura recorrente e 100.000 unidades incluídas.',
    prices: { BRL: 'R$ 1.490 / mês', USD: 'US$ 290 / mês' },
    recommended: true,
  },
  enterprise: {
    tierLabel: 'Enterprise',
    description: 'Atestação jurisdicional com pacotes de conformidade e 1.000.000 unidades.',
    prices: { BRL: 'R$ 7.490 / mês', USD: 'US$ 1.490 / mês' },
  },
};

const MONTH_NAMES_FULL = [
  'Janeiro',
  'Fevereiro',
  'Março',
  'Abril',
  'Maio',
  'Junho',
  'Julho',
  'Agosto',
  'Setembro',
  'Outubro',
  'Novembro',
  'Dezembro',
];

const MONTH_NAMES_SHORT = [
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
];

function recentCycleOptions(): Array<{ value: string; label: string }> {
  const now = new Date();
  const options: Array<{ value: string; label: string }> = [];
  for (let offset = 0; offset < 4; offset += 1) {
    const dt = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - offset, 1));
    const year = dt.getUTCFullYear();
    const monthIndex = dt.getUTCMonth();
    const value = `${year}-${String(monthIndex + 1).padStart(2, '0')}`;
    const label = `${MONTH_NAMES_FULL[monthIndex]} ${year}`;
    options.push({ value, label });
  }
  return options;
}

function formatUnits(value: number): string {
  return new Intl.NumberFormat('pt-BR').format(Math.round(value));
}

function formatCompactUnits(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (value >= 1_000) return `${Math.round(value / 1_000)}k`;
  return String(Math.round(value));
}

function formatMoney(minor: number, currency = 'usd'): string {
  const code = (currency || 'usd').toUpperCase();
  const major = Number(minor || 0) / 100;
  if (code === 'USD') {
    return `$${new Intl.NumberFormat('pt-BR', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).format(major)}`;
  }
  try {
    return new Intl.NumberFormat('pt-BR', {
      style: 'currency',
      currency: code,
    }).format(major);
  } catch {
    return `${code} ${major.toFixed(2)}`;
  }
}

function formatCycleRange(periodStart: number, periodEnd: number): string {
  const start = new Date(periodStart * 1000);
  const end = new Date((periodEnd - 1) * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(start.getUTCDate())}/${pad(start.getUTCMonth() + 1)} – ${pad(end.getUTCDate())}/${pad(end.getUTCMonth() + 1)}/${end.getUTCFullYear()}`;
}

function formatShortDate(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length === 2) return formatPeriodLabel(isoDate);
  if (parts.length !== 3) return isoDate;
  const monthIdx = Number(parts[1]) - 1;
  return `${parts[2]} ${MONTH_NAMES_SHORT[monthIdx] || parts[1]}`;
}

function formatPeriodLabel(period: string): string {
  const parts = period.split('-');
  if (parts.length !== 2) return period;
  const monthIdx = Number(parts[1]) - 1;
  return `${MONTH_NAMES_SHORT[monthIdx] || parts[1]} ${parts[0]}`;
}

function formatLag(seconds: number | null): string {
  if (seconds === null) return 'Sem reconciliação recente';
  if (seconds < 60) return 'Reconciliado agora';
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `Reconciliado há ${mins} min`;
  const hours = Math.floor(mins / 60);
  return `Reconciliado há ${hours} h`;
}

function statusMeta(status: string): { label: string; tone: string } {
  switch (status) {
    case 'active':
    case 'trialing':
      return { label: 'Ativo', tone: 'billing-pill--ok' };
    case 'past_due':
    case 'unpaid':
      return { label: 'Pendente', tone: 'billing-pill--warn' };
    case 'canceled':
    case 'suspended':
      return { label: 'Suspenso', tone: 'billing-pill--danger' };
    default:
      return { label: 'Inativo', tone: 'billing-pill--muted' };
  }
}

const INVOICE_STATUS_FILTER_OPTIONS: ReadonlyArray<{
  value: InvoiceFilterStatus;
  label: string;
}> = [
  { value: 'all', label: 'Todos os status' },
  { value: 'paid', label: 'Paga' },
  { value: 'open', label: 'Aberta' },
  { value: 'uncollectible', label: 'Inadimplente' },
  { value: 'void', label: 'Anulada' },
];

function invoiceStatusMeta(status: string): { label: string; tone: string } {
  switch (status) {
    case 'paid':
      return { label: 'Paga', tone: 'billing-pill--ok' };
    case 'open':
      return { label: 'Aberta', tone: 'billing-pill--warn' };
    case 'uncollectible':
      return { label: 'Inadimplente', tone: 'billing-pill--danger' };
    case 'void':
      return { label: 'Anulada', tone: 'billing-pill--muted' };
    default:
      return { label: 'Rascunho', tone: 'billing-pill--muted' };
  }
}

function UsageChart({
  series,
  includedUnits,
  granularity,
}: {
  series: UsagePoint[];
  includedUnits: number;
  granularity: 'daily' | 'monthly';
}) {
  if (!series.length) {
    return (
      <div className="billing-chart-empty">
        Nenhum evento de consumo registrado neste ciclo até o momento.
      </div>
    );
  }

  const plotted: UsagePoint[] =
    granularity === 'monthly' ? aggregateMonthlySeries(series) : series;

  const width = 620;
  const height = 220;
  const padLeft = 52;
  const padRight = 18;
  const padTop = 18;
  const padBottom = 34;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const maxObserved = Math.max(
    includedUnits,
    ...plotted.map(p => Math.max(p.localUnits, p.stripeUnits ?? 0)),
    100,
  );
  const yMax = Math.ceil(maxObserved / 100) * 100;
  const yTicks = [0.25, 0.5, 0.75, 1].map(ratio => Math.round(yMax * ratio));

  const xFor = (idx: number) =>
    plotted.length === 1
      ? padLeft + innerW / 2
      : padLeft + (idx / (plotted.length - 1)) * innerW;
  const yFor = (val: number) => padTop + innerH - (val / yMax) * innerH;

  const localPath = plotted
    .map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${xFor(idx).toFixed(1)} ${yFor(p.localUnits).toFixed(1)}`)
    .join(' ');
  const areaPath = `${localPath} L ${xFor(plotted.length - 1).toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${xFor(0).toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`;

  const stripePath = buildStripePath(plotted, xFor, yFor);

  const labelStep = Math.max(1, Math.ceil(plotted.length / 6));
  const lastPoint = plotted[plotted.length - 1];

  return (
    <div className="billing-chart-wrap">
      <svg
        className="billing-chart-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Gráfico de consumo acumulado local comparado à reconciliação Stripe"
      >
        <defs>
          <linearGradient id="billingAreaGradient" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--surface-accent)" stopOpacity="0.22" />
            <stop offset="100%" stopColor="var(--surface-accent)" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        {yTicks.map(tick => {
          const y = yFor(tick);
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="var(--arkhe-border)"
                strokeWidth="1"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                fontSize="10"
                fill="var(--arkhe-text-muted)"
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
              >
                {formatCompactUnits(tick)}
              </text>
            </g>
          );
        })}
        <path d={areaPath} fill="url(#billingAreaGradient)" />
        <path
          d={localPath}
          fill="none"
          stroke="var(--surface-accent)"
          strokeWidth="2.5"
          strokeLinejoin="round"
          strokeLinecap="round"
        />
        {stripePath ? (
          <path
            d={stripePath}
            fill="none"
            stroke="var(--arkhe-pass)"
            strokeWidth="2"
            strokeDasharray="4 3"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        ) : null}
        <circle
          cx={xFor(plotted.length - 1)}
          cy={yFor(lastPoint.localUnits)}
          r="4"
          fill="var(--surface-accent)"
          stroke="var(--arkhe-surface-lowest)"
          strokeWidth="2"
        />
        {plotted.map((p, idx) => {
          if (idx % labelStep !== 0 && idx !== plotted.length - 1) return null;
          return (
            <text
              key={p.date}
              x={xFor(idx)}
              y={height - 10}
              textAnchor="middle"
              fontSize="10"
              fill="var(--arkhe-text-muted)"
              fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
            >
              {granularity === 'monthly'
                ? formatPeriodLabel(p.date.slice(0, 7))
                : formatShortDate(p.date)}
            </text>
          );
        })}
      </svg>
    </div>
  );
}

function FaturamentoPageContent() {
  const queryClient = useQueryClient();
  const router = useRouter();
  const pathname = usePathname() || '/faturamento';
  const searchParams = useSearchParams();
  const catalogRef = useRef<HTMLElement | null>(null);
  const searchDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const handledBillingReturnRef = useRef<string | null>(null);

  const cycleOptions = useMemo(() => recentCycleOptions(), []);
  const defaultCycle = cycleOptions[0].value;
  const allowedCycles = useMemo(() => cycleOptions.map(opt => opt.value), [cycleOptions]);
  const currentSearchString = searchParams.toString();
  const urlViewQuery = useMemo(
    () =>
      parseBillingViewQuery(searchParams, {
        defaultCycle,
        allowedCycles,
      }),
    [searchParams, defaultCycle, allowedCycles],
  );

  const [selectedCycle, setSelectedCycle] = useState<string>(() => urlViewQuery.cycle);
  const [granularity, setGranularity] = useState<BillingGranularity>(
    () => urlViewQuery.granularity,
  );
  const [currency, setCurrency] = useState<BillingCurrency>('BRL');
  const [reconciling, setReconciling] = useState(false);
  const [reconcileError, setReconcileError] = useState('');
  const [portalLoading, setPortalLoading] = useState(false);
  const [portalError, setPortalError] = useState('');
  const [portalFallbackUrl, setPortalFallbackUrl] = useState<string | null>(null);
  const [checkoutPlan, setCheckoutPlan] = useState<string | null>(null);
  const [checkoutError, setCheckoutError] = useState('');
  const [checkoutNotice, setCheckoutNotice] = useState<string>('');
  const [invoiceExportError, setInvoiceExportError] = useState('');
  const [invoiceStatusFilter, setInvoiceStatusFilter] = useState<InvoiceFilterStatus>(
    () => urlViewQuery.status,
  );
  const [invoiceSearchQuery, setInvoiceSearchQuery] = useState<string>(() => urlViewQuery.q);

  const alertClientIdSeq = useRef(0);
  const nextAlertClientId = () => {
    alertClientIdSeq.current += 1;
    return `alert-row-${alertClientIdSeq.current}`;
  };

  const [alertRows, setAlertRows] = useState<AlertRowDraft[]>([]);
  const [alertChannel, setAlertChannel] = useState<'email' | 'webhook'>('email');
  const [alertDestination, setAlertDestination] = useState('');
  const [alertsHydrated, setAlertsHydrated] = useState(false);
  const [confirmClearAlerts, setConfirmClearAlerts] = useState(false);
  const [savingAlerts, setSavingAlerts] = useState(false);
  const [alertFeedback, setAlertFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null,
  );

  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });

  const accessState = resolveGovernanceAccessState(user);
  const isOwner = accessState === 'ready' && canAccessRoute('/faturamento', user.data?.role);

  const billingStateQuery = useQuery({
    queryKey: ['billing', 'state'],
    queryFn: () => api<BillingState>('billing'),
    enabled: isOwner,
  });

  const isOfflineBypass = billingStateQuery.data?.mode === 'offline-bypass';
  const tenantQueriesEnabled =
    isOwner && billingStateQuery.isSuccess && billingStateQuery.data?.mode !== 'offline-bypass';

  const plansQuery = useQuery({
    queryKey: ['billing', 'plans'],
    queryFn: () => api<BillingPlansResponse>('billing/plans'),
    enabled: isOwner,
  });

  const apiGranularity = granularity === 'monthly' ? 'month' : 'day';

  const usageQuery = useQuery({
    queryKey: ['billing', 'usage', selectedCycle, apiGranularity],
    queryFn: () =>
      api<BillingUsageResponse>(
        `billing/usage?cycle=${encodeURIComponent(selectedCycle)}&granularity=${apiGranularity}`,
      ),
    enabled: tenantQueriesEnabled,
  });

  const invoicesQuery = useQuery({
    queryKey: ['billing', 'invoices'],
    queryFn: () => api<BillingInvoicesResponse>('billing/invoices'),
    enabled: tenantQueriesEnabled,
  });

  const alertsQuery = useQuery({
    queryKey: ['billing', 'alerts'],
    queryFn: () => api<BillingAlertsResponse>('billing/alerts'),
    enabled: tenantQueriesEnabled,
  });

  const invoices = useMemo(
    () => invoicesQuery.data?.invoices ?? [],
    [invoicesQuery.data?.invoices],
  );

  const filteredInvoices = useMemo(
    () =>
      filterInvoices(invoices, {
        status: invoiceStatusFilter,
        query: invoiceSearchQuery,
      }),
    [invoices, invoiceStatusFilter, invoiceSearchQuery],
  );

  const invoiceFiltersActive = hasActiveInvoiceFilters({
    status: invoiceStatusFilter,
    query: invoiceSearchQuery,
  });

  const replaceBillingUrl = useCallback(
    (nextState: {
      cycle: string;
      granularity: BillingGranularity;
      status: InvoiceFilterStatus;
      q: string;
      billing?: BillingViewQuery['billing'];
    }) => {
      const nextQuery = buildBillingViewQuery(nextState, searchParams, { defaultCycle });
      if (nextQuery === currentSearchString) return;
      const nextUrl = nextQuery ? `${pathname}?${nextQuery}` : pathname;
      router.replace(nextUrl, { scroll: false });
    },
    [currentSearchString, defaultCycle, pathname, router, searchParams],
  );

  useEffect(() => {
    setSelectedCycle(prev => (prev === urlViewQuery.cycle ? prev : urlViewQuery.cycle));
    setGranularity(prev => (prev === urlViewQuery.granularity ? prev : urlViewQuery.granularity));
    setInvoiceStatusFilter(prev => (prev === urlViewQuery.status ? prev : urlViewQuery.status));
    setInvoiceSearchQuery(prev => (prev.trim() === urlViewQuery.q ? prev : urlViewQuery.q));
  }, [urlViewQuery.cycle, urlViewQuery.granularity, urlViewQuery.status, urlViewQuery.q]);

  useEffect(() => {
    if (invoiceSearchQuery.trim() === urlViewQuery.q) return;
    const timer = setTimeout(() => {
      replaceBillingUrl({
        cycle: selectedCycle,
        granularity,
        status: invoiceStatusFilter,
        q: invoiceSearchQuery,
      });
    }, 250);
    searchDebounceRef.current = timer;
    return () => {
      clearTimeout(timer);
      if (searchDebounceRef.current === timer) {
        searchDebounceRef.current = null;
      }
    };
  }, [
    granularity,
    invoiceSearchQuery,
    invoiceStatusFilter,
    replaceBillingUrl,
    selectedCycle,
    urlViewQuery.q,
  ]);

  useEffect(() => {
    const statusParam = urlViewQuery.billing;
    if (statusParam === 'success') {
      setCheckoutNotice(
        'Assinatura confirmada no Stripe Checkout. Atualizando os dados de faturamento do ambiente.',
      );
      if (handledBillingReturnRef.current !== 'success') {
        handledBillingReturnRef.current = 'success';
        void queryClient.invalidateQueries({ queryKey: ['billing'] });
      }
    } else if (statusParam === 'canceled') {
      handledBillingReturnRef.current = 'canceled';
      setCheckoutNotice(
        'Checkout cancelado. Nenhuma cobrança foi realizada · escolha um plano quando desejar ativar a assinatura.',
      );
    } else {
      handledBillingReturnRef.current = null;
      setCheckoutNotice('');
    }
  }, [queryClient, urlViewQuery.billing]);

  useEffect(() => {
    if (!alertsQuery.isSuccess || !alertsQuery.data) return;
    if (alertsQuery.data.available === false) {
      setAlertRows([]);
      setAlertsHydrated(false);
      setConfirmClearAlerts(false);
      return;
    }
    setAlertRows(toAlertRowDrafts(alertsQuery.data.thresholds, () => nextAlertClientId()));
    setAlertChannel(alertsQuery.data.channel === 'webhook' ? 'webhook' : 'email');
    setAlertDestination(alertsQuery.data.destination || '');
    setAlertsHydrated(true);
    setConfirmClearAlerts(false);
  }, [alertsQuery.isSuccess, alertsQuery.data]);

  async function handleReconcileNow() {
    if (isOfflineBypass) return;
    setReconcileError('');
    setReconciling(true);
    try {
      const fresh = await api<BillingUsageResponse>(
        `billing/usage?cycle=${encodeURIComponent(selectedCycle)}&granularity=${apiGranularity}&refresh=true`,
      );
      queryClient.setQueryData(['billing', 'usage', selectedCycle, apiGranularity], fresh);
    } catch (err) {
      setReconcileError(
        formatUiError(
          err,
          'Não foi possível reconciliar o consumo com o Stripe. Tente novamente.',
        ),
      );
    } finally {
      setReconciling(false);
    }
  }

  function handleFocusCatalog() {
    catalogRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    catalogRef.current?.focus();
  }

  function handleCycleChange(nextCycle: string) {
    setReconcileError('');
    setSelectedCycle(nextCycle);
    replaceBillingUrl({
      cycle: nextCycle,
      granularity,
      status: invoiceStatusFilter,
      q: invoiceSearchQuery,
    });
  }

  function handleGranularityChange(nextGranularity: BillingGranularity) {
    setGranularity(nextGranularity);
    replaceBillingUrl({
      cycle: selectedCycle,
      granularity: nextGranularity,
      status: invoiceStatusFilter,
      q: invoiceSearchQuery,
    });
  }

  function handleInvoiceStatusChange(nextStatus: InvoiceFilterStatus) {
    setInvoiceStatusFilter(nextStatus);
    replaceBillingUrl({
      cycle: selectedCycle,
      granularity,
      status: nextStatus,
      q: invoiceSearchQuery,
    });
  }

  function handleDismissCheckoutNotice() {
    setCheckoutNotice('');
    replaceBillingUrl({
      cycle: selectedCycle,
      granularity,
      status: invoiceStatusFilter,
      q: invoiceSearchQuery,
      billing: null,
    });
  }

  function handleClearInvoiceFilters() {
    if (searchDebounceRef.current) {
      clearTimeout(searchDebounceRef.current);
      searchDebounceRef.current = null;
    }
    setInvoiceStatusFilter('all');
    setInvoiceSearchQuery('');
    replaceBillingUrl({
      cycle: selectedCycle,
      granularity,
      status: 'all',
      q: '',
    });
  }

  function handleExportInvoicesCsv() {
    if (filteredInvoices.length === 0) return;
    const csv = formatInvoicesCsv(filteredInvoices);
    const downloaded = triggerBlobDownload(
      `\uFEFF${csv}`,
      'text/csv;charset=utf-8;',
      `faturas-${selectedCycle}.csv`,
    );
    if (!downloaded) {
      setInvoiceExportError('Não foi possível exportar o CSV de faturas neste ambiente.');
      return;
    }
    setInvoiceExportError('');
  }

  async function handleStartCheckout(planTier: string) {
    setCheckoutError('');
    setCheckoutPlan(planTier);
    try {
      const result = await api<BillingCheckoutResponse>('billing/checkout', {
        plan: planTier,
        currency,
      });
      if (result.url) {
        const outcome = navigateToCheckoutUrl(result.url);
        if (outcome === 'navigated') {
          return;
        }
        setCheckoutError(
          outcome === 'invalid'
            ? 'O gateway retornou uma URL inválida para o Stripe Checkout.'
            : 'Não foi possível redirecionar para o Stripe Checkout neste navegador.',
        );
        return;
      }
      setCheckoutError('O gateway não retornou uma URL válida do Stripe Checkout.');
    } catch (err) {
      setCheckoutError(formatUiError(err, 'Não foi possível iniciar o Stripe Checkout.'));
    } finally {
      setCheckoutPlan(null);
    }
  }

  async function handleOpenPortal() {
    setPortalError('');
    setPortalFallbackUrl(null);
    setPortalLoading(true);
    try {
      const result = await api<BillingPortalResponse>('billing/portal', {});
      if (result.url) {
        const outcome = openExternalPortalUrl(result.url);
        if (outcome === 'blocked') {
          setPortalFallbackUrl(result.url);
          setPortalError(
            'O navegador bloqueou a abertura automática do portal Stripe. Utilize o link direto abaixo para acessar em uma nova aba.',
          );
        } else if (outcome === 'invalid') {
          setPortalError('O gateway retornou uma URL inválida para o portal Stripe.');
        }
      } else {
        setPortalError('O portal Stripe ainda não está configurado para este tenant.');
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setPortalError(
          'Nenhuma assinatura ativa foi encontrada para este ambiente. Escolha um plano abaixo para iniciar sua assinatura antes de abrir o portal Stripe.',
        );
      } else {
        setPortalError(formatUiError(err, 'Não foi possível abrir o portal Stripe.'));
      }
    } finally {
      setPortalLoading(false);
    }
  }

  function handleAddAlertRow() {
    if (
      !alertsHydrated ||
      !alertsQuery.isSuccess ||
      alertsQuery.isPending ||
      alertsQuery.isError ||
      savingAlerts ||
      alertRows.length >= MAX_BILLING_ALERT_THRESHOLDS
    ) {
      return;
    }
    const draft = createAlertRowDraft(alertRows, {
      clientId: nextAlertClientId(),
      channel: alertChannel,
      destination: alertDestination.trim(),
    });
    if (!draft) return;
    setAlertRows(prev => [...prev, draft]);
    setConfirmClearAlerts(false);
    setAlertFeedback(null);
  }

  function handleRemoveAlertRow(clientId: string) {
    if (
      !alertsHydrated ||
      !alertsQuery.isSuccess ||
      alertsQuery.isPending ||
      alertsQuery.isError ||
      savingAlerts
    ) {
      return;
    }
    setAlertRows(prev => {
      const next = prev.filter(item => item.clientId !== clientId);
      if (next.length > 0) {
        setConfirmClearAlerts(false);
      }
      return next;
    });
    setAlertFeedback(null);
  }

  async function handleSaveAlerts(event: React.FormEvent) {
    event.preventDefault();
    if (!alertsHydrated || !alertsQuery.isSuccess || alertsQuery.isPending || alertsQuery.isError) {
      setAlertFeedback({
        kind: 'error',
        text: 'Aguarde o carregamento dos alertas salvos antes de enviar alterações.',
      });
      return;
    }
    const validation = validateAlertRowDrafts(alertRows);
    if (!validation.valid) {
      setAlertFeedback({
        kind: 'error',
        text: validation.error || 'Corrija os limites de cota antes de salvar.',
      });
      return;
    }
    if (alertRows.length === 0 && !confirmClearAlerts) {
      setAlertFeedback({
        kind: 'error',
        text: 'Nenhum limite de alerta configurado. Marque a confirmação para remover todos os alertas salvos.',
      });
      return;
    }
    setAlertFeedback(null);
    setSavingAlerts(true);
    try {
      const payload = {
        channel: alertChannel,
        destination: alertDestination.trim(),
        clearAll: alertRows.length === 0 && confirmClearAlerts,
        thresholds: alertRows.map(row => ({
          thresholdPercent: Number(row.thresholdPercent),
          enabled: row.enabled,
          channel: alertChannel,
          destination: alertDestination.trim(),
        })),
      };
      const updated = await api<BillingAlertsResponse>('billing/alerts', payload, 'PUT');
      queryClient.setQueryData(['billing', 'alerts'], updated);
      setConfirmClearAlerts(false);
      setAlertFeedback({ kind: 'ok', text: 'Alertas de cota salvos com sucesso.' });
    } catch (err) {
      setAlertFeedback({
        kind: 'error',
        text: formatUiError(err, 'Não foi possível salvar os alertas.'),
      });
    } finally {
      setSavingAlerts(false);
    }
  }

  if (accessState === 'loading') {
    return <LoadingCards />;
  }

  if (accessState === 'session_error') {
    return (
      <QueryPanelState
        isPending={false}
        isError
        error={user.error}
        errorMessage="Não foi possível validar sua sessão de governança."
        onRetry={() => void user.refetch()}
        retryDisabled={user.isFetching}
      />
    );
  }

  if (accessState === 'forbidden') {
    return (
      <section className="panel billing-restricted">
        <ShieldAlert size={28} aria-hidden="true" />
        <h1>Acesso restrito à governança</h1>
        <p>
          O painel de faturamento, consumo criptográfico e alertas de cota é acessível apenas ao
          responsável pela governança do ambiente.
        </p>
      </section>
    );
  }

  const billingState = billingStateQuery.data;
  const plansData = plansQuery.data;
  const plans = plansData?.plans ?? [];
  const hasBillingAccount = Boolean(billingState?.customerId);
  const prioritizeCatalog = !billingState?.customerId || !billingState?.anchoringAllowed;
  const usage = usageQuery.data;
  const planBadge = statusMeta(usage?.status ?? billingState?.status ?? 'inactive');

  const rawPct = usage ? Math.max(0, usage.usagePercent) : 0;
  const {
    basePct: baseBarPct,
    warnPct: warnBarPct,
    overPct: overBarPct,
  } = computeQuotaBarSegments(rawPct);
  const usageBadgeTone =
    rawPct >= 100
      ? 'billing-pill--danger'
      : rawPct >= 75
        ? 'billing-pill--warn'
        : 'billing-pill--ok';

  const quotaState = resolvePanelState({
    isPending: usageQuery.isPending,
    isError: usageQuery.isError,
    isEmpty: !usage,
  });
  const chartState = resolvePanelState({
    isPending: usageQuery.isPending,
    isError: usageQuery.isError,
    isEmpty: !usage?.series?.length,
  });
  const invoicesState = resolvePanelState({
    isPending: invoicesQuery.isPending,
    isError: invoicesQuery.isError,
    isEmpty: invoices.length === 0,
  });
  const alertsState = resolvePanelState({
    isPending: alertsQuery.isPending,
    isError: alertsQuery.isError,
    isEmpty: false,
  });
  const alertsUnavailable = alertsQuery.isSuccess && alertsQuery.data?.available === false;
  const alertsDisabled =
    isOfflineBypass ||
    alertsUnavailable ||
    !alertsHydrated ||
    !alertsQuery.isSuccess ||
    alertsQuery.isPending ||
    alertsQuery.isError ||
    savingAlerts;
  const alertValidation = validateAlertRowDrafts(alertRows);
  const alertValidationLookup: AlertValidationLookup =
    buildAlertValidationLookup(alertValidation);

  const catalogSection = (
    <section
      ref={catalogRef}
      id="catalogo-planos"
      tabIndex={-1}
      className="panel billing-panel billing-catalog-panel"
      aria-label="Catálogo de planos comerciais"
    >
      <div className="billing-section-head billing-catalog-head">
        <div>
          <h2>
            {prioritizeCatalog
              ? 'Ativar assinatura para ancoragem'
              : 'Planos comerciais e assinatura'}
          </h2>
          <p>
            Selecione um plano para liberar a publicação de documentos via Stripe Checkout.
          </p>
        </div>
        <div
          className="billing-segmented billing-currency-toggle"
          role="group"
          aria-label="Moeda do catálogo de planos"
        >
          {(['BRL', 'USD'] as BillingCurrency[]).map(code => (
            <button
              key={code}
              type="button"
              aria-pressed={currency === code}
              onClick={() => setCurrency(code)}
            >
              {code}
            </button>
          ))}
        </div>
      </div>

      {checkoutError ? <Notice error>{checkoutError}</Notice> : null}

      <QueryPanelState
        isPending={plansQuery.isPending}
        isError={plansQuery.isError}
        error={plansQuery.error}
        errorMessage="Não foi possível carregar o catálogo de planos comerciais."
        onRetry={() => void plansQuery.refetch()}
        retryDisabled={plansQuery.isFetching}
      >
        {plansData?.mode === 'offline-bypass' && plans.length === 0 ? (
          <Notice>
            Modo local sem gateway de faturamento configurado (offline-bypass). A ancoragem local
            permanece liberada neste ambiente.
          </Notice>
        ) : plans.length === 0 ? (
          <Notice>Nenhum plano comercial disponível no momento.</Notice>
        ) : (
          <div className="billing-plan-grid">
          {plans.map(plan => {
            const tierKey = plan.tier.toLowerCase();
            const meta = PLAN_PRESENTATION[tierKey];
            const isRecommended = Boolean(meta?.recommended);
            const isCurrentPlan =
              Boolean(billingState?.anchoringAllowed) &&
              billingState?.plan?.toLowerCase() === tierKey;
            const isBusy = checkoutPlan === plan.tier;
            const priceLabel =
              meta?.prices[currency] ??
              (plan.billing_mode === 'metered' ? 'Cobrança por uso' : 'Assinatura recorrente');
            const titleLabel = meta ? `${meta.tierLabel} · ${plan.name}` : plan.name;
            const actionLabel = isBusy
              ? 'Redirecionando…'
              : isCurrentPlan
                ? 'Plano atual'
                : `Assinar ${meta?.tierLabel ?? plan.name}`;

            return (
              <article
                key={plan.tier}
                className={`billing-plan-card${isRecommended ? ' billing-plan-card--featured' : ''}`}
              >
                <div className="billing-plan-card-body">
                  {isRecommended || isCurrentPlan ? (
                    <div className="billing-plan-badges">
                      {isRecommended ? (
                        <span className="billing-plan-badge">Recomendado</span>
                      ) : null}
                      {isCurrentPlan ? (
                        <span className="billing-pill billing-pill--ok">Ativo</span>
                      ) : null}
                    </div>
                  ) : null}
                  <h3>{titleLabel}</h3>
                  <p>{meta?.description ?? plan.description}</p>
                </div>
                <div className="billing-plan-card-footer">
                  <div className="billing-plan-price billing-mono">{priceLabel}</div>
                  <button
                    type="button"
                    className={`billing-plan-btn${isRecommended ? ' billing-plan-btn--primary' : ''}`}
                    onClick={() => void handleStartCheckout(plan.tier)}
                    disabled={checkoutPlan !== null || isCurrentPlan}
                  >
                    {actionLabel}
                  </button>
                </div>
              </article>
            );
          })}
          </div>
        )}
      </QueryPanelState>
    </section>
  );

  return (
    <div className="billing-page">
      <header className="billing-header">
        <div>
          <h1>Faturamento e governança de consumo</h1>
          <p>Monitoramento de cota criptográfica, reconciliação Stripe e histórico de faturas</p>
        </div>
        <div className="billing-header-actions">
          <select
            aria-label="Selecionar ciclo de faturamento"
            className="billing-cycle-select"
            value={selectedCycle}
            disabled={isOfflineBypass}
            onChange={e => handleCycleChange(e.target.value)}
          >
            {cycleOptions.map(opt => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          {!hasBillingAccount && !isOfflineBypass ? (
            <button
              type="button"
              className="billing-choose-plan-btn"
              onClick={handleFocusCatalog}
            >
              Escolher plano
            </button>
          ) : null}
          <button
            type="button"
            className="billing-portal-btn"
            onClick={handleOpenPortal}
            disabled={portalLoading || !hasBillingAccount || isOfflineBypass}
            title={
              isOfflineBypass
                ? 'Indisponível em modo offline-bypass'
                : !hasBillingAccount
                  ? 'Assinatura ativa necessária para abrir o portal Stripe'
                  : undefined
            }
          >
            <span>{portalLoading ? 'Abrindo…' : 'Abrir portal Stripe'}</span>
            <ExternalLink size={15} aria-hidden="true" />
          </button>
        </div>
      </header>

      {isOfflineBypass ? (
        <Notice>
          Modo offline-bypass ativo (<code>ARKHE_BILLING_ENFORCE=false</code>). A ancoragem local
          permanece liberada sem gateway cloud; métricas de cota, faturas e alertas de tenant ficam
          desativados neste ambiente.
        </Notice>
      ) : null}
      {checkoutNotice ? (
        <Notice>
          <span
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <span>{checkoutNotice}</span>
            <button
              type="button"
              className="billing-retry-btn"
              onClick={handleDismissCheckoutNotice}
            >
              Dispensar aviso
            </button>
          </span>
        </Notice>
      ) : null}
      {portalError ? (
        <Notice error>
          <span>{portalError}</span>
          {portalFallbackUrl ? (
            <>
              {' '}
              <a href={portalFallbackUrl} target="_blank" rel="noopener noreferrer">
                Abrir portal Stripe em nova aba
              </a>
            </>
          ) : null}
        </Notice>
      ) : null}
      {billingStateQuery.isError ? (
        <QueryPanelState
          isPending={false}
          isError={billingStateQuery.isError}
          error={billingStateQuery.error}
          errorMessage="Não foi possível consultar o status da assinatura."
          onRetry={() => void billingStateQuery.refetch()}
          retryLabel="Tentar novamente"
          retryDisabled={billingStateQuery.isFetching}
        />
      ) : null}

      <div className="billing-grid">
        <div className="billing-main-col">
          {prioritizeCatalog ? catalogSection : null}

          <section className="panel billing-panel" aria-label="Cota e projeção do ciclo">
            {isOfflineBypass ? (
              <Notice>
                Cota e projeção de consumo desativadas em modo offline-bypass. Configure{' '}
                <code>ARKHE_BILLING_GATEWAY_URL</code> e <code>ARKHE_BILLING_BEARER_TOKEN</code>{' '}
                para conectar ao gateway cloud.
              </Notice>
            ) : (
            <QueryPanelState
              isPending={quotaState === 'loading'}
              isError={quotaState === 'error'}
              error={usageQuery.error}
              errorMessage="Não foi possível carregar o consumo do ciclo."
              onRetry={() => void usageQuery.refetch()}
              retryLabel="Tentar novamente"
              retryDisabled={usageQuery.isFetching}
              isEmpty={quotaState === 'empty' || !usage}
              emptyMessage="Nenhum dado de cota disponível para este ciclo."
            >
              {usage ? (
                <>
                  <div className="billing-quota-top">
                    <div className="billing-plan-title">
                      <h2>Plano {usage.planName}</h2>
                      <span className={`billing-pill ${planBadge.tone}`}>● {planBadge.label}</span>
                    </div>
                    <span className="billing-cycle-range">
                      Ciclo: {formatCycleRange(usage.periodStart, usage.periodEnd)}
                    </span>
                  </div>

                  <div className="billing-quota-metrics">
                    <div className="billing-quota-count">
                      {formatUnits(usage.localUnits)}{' '}
                      <span>/ {formatUnits(usage.includedUnits)} unidades</span>
                    </div>
                    <span className={`billing-pill ${usageBadgeTone}`}>
                      {rawPct >= 75 ? <AlertTriangle size={12} aria-hidden="true" /> : null}
                      {Math.round(rawPct)}% utilizado
                    </span>
                  </div>

                  <div
                    className="billing-progress-track"
                    role="progressbar"
                    aria-label="Percentual da cota utilizada"
                    aria-valuenow={Math.min(100, Math.round(rawPct))}
                    aria-valuemin={0}
                    aria-valuemax={100}
                  >
                    <div className="billing-progress-base" style={{ width: `${baseBarPct}%` }} />
                    {warnBarPct > 0 ? (
                      <div className="billing-progress-warn" style={{ width: `${warnBarPct}%` }} />
                    ) : null}
                    {overBarPct > 0 ? (
                      <div className="billing-progress-over" style={{ width: `${overBarPct}%` }} />
                    ) : null}
                  </div>

                  <div className="billing-forecast-strip">
                    <div className="billing-forecast-cell">
                      <span className="billing-forecast-label">Ritmo atual</span>
                      <strong className="billing-forecast-value">
                        {formatUnits(usage.burnRatePerDay)} un/dia
                      </strong>
                    </div>
                    <div className="billing-forecast-cell">
                      <span className="billing-forecast-label">Projeção do ciclo</span>
                      <strong className="billing-forecast-value">
                        {formatUnits(usage.projectedUnits)} un ·{' '}
                        {formatMoney(usage.projectedCostMinor, usage.currency)}
                      </strong>
                    </div>
                  </div>
                </>
              ) : null}
            </QueryPanelState>
            )}
          </section>

          <section className="panel billing-panel" aria-label="Consumo acumulado versus Stripe">
            <div className="billing-section-head">
              <div>
                <h2>Consumo acumulado vs. reconciliação Stripe</h2>
                <p>Comparativo entre rollup criptográfico local e medidores faturados</p>
              </div>
            </div>
            <div className="billing-chart-toolbar">
              <div className="billing-chart-legend">
                <span className="billing-legend-item">
                  <span className="billing-swatch-local" aria-hidden="true" />
                  Consumo local
                </span>
                <span className="billing-legend-item">
                  <span className="billing-swatch-stripe" aria-hidden="true" />
                  Reconciliação Stripe
                </span>
              </div>
              <div className="billing-segmented" role="group" aria-label="Granularidade do gráfico">
                <button
                  type="button"
                  aria-pressed={granularity === 'daily'}
                  onClick={() => handleGranularityChange('daily')}
                >
                  Diário
                </button>
                <button
                  type="button"
                  aria-pressed={granularity === 'monthly'}
                  onClick={() => handleGranularityChange('monthly')}
                >
                  Mensal
                </button>
              </div>
            </div>
            {isOfflineBypass ? (
              <Notice>
                Série histórica de consumo indisponível em modo offline-bypass.
              </Notice>
            ) : (
            <QueryPanelState
              isPending={chartState === 'loading'}
              isError={chartState === 'error'}
              error={usageQuery.error}
              errorMessage="Não foi possível carregar a série de consumo do ciclo."
              onRetry={() => void usageQuery.refetch()}
              retryLabel="Tentar novamente"
              retryDisabled={usageQuery.isFetching}
              isEmpty={chartState === 'empty' || !usage}
              emptyMessage="Nenhum evento de consumo registrado neste ciclo até o momento."
            >
              <UsageChart
                series={usage?.series ?? []}
                includedUnits={usage?.includedUnits ?? 1000}
                granularity={granularity}
              />
            </QueryPanelState>
            )}
          </section>

          <section className="panel billing-panel" aria-label="Faturas e comprovantes">
            <div className="billing-section-head">
              <div>
                <h2>Faturas e comprovantes</h2>
              </div>
              {!isOfflineBypass && invoicesQuery.isSuccess ? (
                <span className="billing-cycle-range">
                  {invoices.length === 1
                    ? 'Último ciclo'
                    : `Últimos ${Math.max(invoices.length, 0)} ciclos`}
                </span>
              ) : null}
            </div>
            {isOfflineBypass ? (
              <Notice>
                Histórico de faturas desativado em modo offline-bypass. Nenhuma cobrança externa é
                realizada neste ambiente.
              </Notice>
            ) : (
            <QueryPanelState
              isPending={invoicesState === 'loading'}
              isError={invoicesState === 'error'}
              error={invoicesQuery.error}
              errorMessage="Não foi possível carregar o histórico de faturas."
              onRetry={() => void invoicesQuery.refetch()}
              retryLabel="Tentar novamente"
              retryDisabled={invoicesQuery.isFetching}
              isEmpty={invoicesState === 'empty'}
              emptyMessage="Nenhuma fatura sincronizada para este tenant até o momento."
            >
              <div
                className="billing-chart-toolbar"
                role="region"
                aria-label="Filtros e exportação de faturas"
              >
                <div className="billing-header-actions">
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <label
                      htmlFor="billing-invoice-status-filter"
                      className="billing-cycle-range"
                    >
                      Status
                    </label>
                    <select
                      id="billing-invoice-status-filter"
                      aria-label="Filtrar faturas por status"
                      className="billing-cycle-select"
                      style={{ minWidth: 150, minHeight: 34 }}
                      value={invoiceStatusFilter}
                      onChange={e =>
                        handleInvoiceStatusChange(e.target.value as InvoiceFilterStatus)
                      }
                    >
                      {INVOICE_STATUS_FILTER_OPTIONS.map(opt => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <SearchFilterField
                    id="billing-invoice-search"
                    name="billingInvoiceSearch"
                    className="api-tokens-search"
                    ariaLabel="Buscar fatura por ID ou período"
                    placeholder="ID ou período (ex.: 2026-03)"
                    clearLabel="Limpar busca"
                    value={invoiceSearchQuery}
                    onChange={setInvoiceSearchQuery}
                    searchIconSize={16}
                    clearIconSize={15}
                  />
                  {invoiceFiltersActive ? (
                    <button
                      type="button"
                      className="billing-retry-btn"
                      onClick={handleClearInvoiceFilters}
                    >
                      Limpar filtros
                    </button>
                  ) : null}
                </div>
                <div className="billing-header-actions">
                  <span
                    className="billing-cycle-range"
                    role="status"
                    aria-live="polite"
                  >
                    Mostrando {filteredInvoices.length} de {invoices.length} faturas
                  </span>
                  <button
                    type="button"
                    className="billing-alert-add-btn"
                    onClick={handleExportInvoicesCsv}
                    disabled={filteredInvoices.length === 0}
                    title={
                      filteredInvoices.length === 0
                        ? 'Nenhuma fatura filtrada para exportar'
                        : 'Exportar faturas filtradas em CSV'
                    }
                    aria-label={
                      filteredInvoices.length === 0
                        ? 'Exportar CSV indisponível: nenhuma fatura filtrada'
                        : 'Exportar faturas filtradas em CSV'
                    }
                  >
                    <Download size={14} aria-hidden="true" />
                    <span>Exportar CSV</span>
                  </button>
                </div>
              </div>

              {invoiceExportError ? <Notice error>{invoiceExportError}</Notice> : null}

              {filteredInvoices.length === 0 ? (
                <div className="billing-chart-empty" role="status">
                  <p style={{ margin: '0 0 12px' }}>
                    Nenhuma fatura encontrada para os filtros selecionados.
                  </p>
                  <button
                    type="button"
                    className="billing-retry-btn"
                    onClick={handleClearInvoiceFilters}
                  >
                    Limpar filtros
                  </button>
                </div>
              ) : (
                <div className="billing-table-wrap">
                  <table className="billing-table">
                    <thead>
                      <tr>
                        <th scope="col">Fatura</th>
                        <th scope="col">Período</th>
                        <th scope="col">Status</th>
                        <th scope="col">Total</th>
                        <th scope="col">Comprovante</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredInvoices.map(inv => {
                        const badge = invoiceStatusMeta(inv.status);
                        const safeInvoicePdfUrl = sanitizeExternalHttpUrl(inv.invoicePdfUrl);
                        const safeHostedInvoiceUrl = sanitizeExternalHttpUrl(inv.hostedInvoiceUrl);
                        return (
                          <tr key={inv.id}>
                            <td className="billing-mono">
                              <div className="nonce-id-cell">
                                <span>{inv.id}</span>
                                <CopyButton
                                  value={inv.id}
                                  ariaLabel={`Copiar ID da fatura ${inv.id}`}
                                  title={`Copiar ID da fatura ${inv.id}`}
                                  copiedAnnouncement={`ID da fatura ${inv.id} copiado para a área de transferência.`}
                                  failedAnnouncement={`Não foi possível copiar o ID da fatura ${inv.id}.`}
                                  className="nonce-copy-btn"
                                  iconSize={14}
                                />
                              </div>
                            </td>
                            <td>{formatPeriodLabel(inv.period)}</td>
                            <td>
                              <span className={`billing-pill ${badge.tone}`}>{badge.label}</span>
                            </td>
                            <td className="billing-mono">
                              {formatMoney(inv.totalMinor, inv.currency)}
                            </td>
                            <td>
                              <span className="billing-invoice-actions">
                                {safeInvoicePdfUrl ? (
                                  <a
                                    href={safeInvoicePdfUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                  >
                                    Baixar PDF
                                  </a>
                                ) : (
                                  <span className="billing-cycle-range">PDF indisponível</span>
                                )}
                                {safeHostedInvoiceUrl ? (
                                  <a
                                    href={safeHostedInvoiceUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    aria-label={`Abrir fatura hospedada ${inv.id}`}
                                    title="Abrir fatura hospedada no Stripe"
                                  >
                                    <ExternalLink size={14} aria-hidden="true" />
                                  </a>
                                ) : null}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </QueryPanelState>
            )}
          </section>

          {!prioritizeCatalog ? catalogSection : null}
        </div>

        <aside className="billing-rail-col" aria-label="Sincronização e alertas de cota">
          <section className="panel billing-panel">
            <div className="billing-section-head">
              <h2>Sincronização Stripe</h2>
              <RefreshCw size={16} aria-hidden="true" />
            </div>

            {isOfflineBypass ? (
              <div className="billing-sync-banner billing-sync-banner--local" role="status">
                <CheckCircle2 size={18} aria-hidden="true" />
                <div>
                  Modo offline-bypass ativo
                  <small>Reconciliação com Stripe desativada neste ambiente local.</small>
                </div>
              </div>
            ) : usage?.stale ? (
              <div className="billing-sync-banner billing-sync-banner--stale" role="status">
                <AlertTriangle size={18} aria-hidden="true" />
                <div>
                  Reconciliação em modo degradado
                  <small>
                    {usage.reconciliationError ||
                      'Exibindo rollup local enquanto o Stripe responde com erro temporário.'}
                  </small>
                </div>
              </div>
            ) : usage?.reconciliationStatus === 'reconciled' ? (
              <div className="billing-sync-banner billing-sync-banner--ok" role="status">
                <CheckCircle2 size={18} aria-hidden="true" />
                <div>{formatLag(usage.syncLagSeconds)}</div>
              </div>
            ) : (
              <div className="billing-sync-banner billing-sync-banner--local" role="status">
                <CheckCircle2 size={18} aria-hidden="true" />
                <div>
                  Rollup criptográfico local ativo
                  <small>
                    {hasBillingAccount
                      ? 'Medidor Stripe ainda não vinculado neste ambiente.'
                      : 'Assinatura Stripe ainda não vinculada.'}
                  </small>
                </div>
              </div>
            )}

            <div className="billing-sync-row">
              <span>Divergência</span>
              <strong className="billing-mono">
                {formatUnits(Math.abs(usage?.divergenceUnits ?? 0))} unidades
              </strong>
            </div>

            {reconcileError ? <Notice error>{reconcileError}</Notice> : null}

            <button
              type="button"
              className="billing-sync-btn"
              onClick={handleReconcileNow}
              disabled={reconciling || isOfflineBypass}
            >
              <RefreshCw size={15} aria-hidden="true" />
              <span>{reconciling ? 'Reconciliando…' : 'Reconciliar agora'}</span>
            </button>
          </section>

          <section className="panel billing-panel">
            <div className="billing-section-head">
              <div>
                <h2>Alertas de cota</h2>
                <p>Gatilhos automáticos de consumo</p>
              </div>
            </div>

            {isOfflineBypass ? (
              <Notice>
                Alertas de cota desativados em modo offline-bypass.
              </Notice>
            ) : alertsUnavailable ? (
              <Notice>
                Alertas locais de cota indisponíveis sem tenant local configurado.
              </Notice>
            ) : (
            <QueryPanelState
              isPending={alertsState === 'loading'}
              isError={alertsState === 'error'}
              error={alertsQuery.error}
              errorMessage="Não foi possível carregar os alertas de cota."
              onRetry={() => void alertsQuery.refetch()}
              retryLabel="Tentar novamente"
              retryDisabled={alertsQuery.isFetching}
            >
              <form onSubmit={handleSaveAlerts}>
                <div className="billing-alerts-toolbar">
                  <span className="billing-alerts-count">
                    {alertRows.length} de {MAX_BILLING_ALERT_THRESHOLDS} limites
                  </span>
                  <button
                    type="button"
                    className="billing-alert-add-btn"
                    onClick={handleAddAlertRow}
                    disabled={alertsDisabled || alertRows.length >= MAX_BILLING_ALERT_THRESHOLDS}
                  >
                    <Plus size={14} aria-hidden="true" />
                    <span>Adicionar limite</span>
                  </button>
                </div>

                <div className="billing-alerts-list">
                  {alertRows.length === 0 ? (
                    <div className="billing-chart-empty">
                      Nenhum limite de alerta configurado para este tenant. Use &ldquo;Adicionar
                      limite&rdquo; para criar um gatilho de consumo.
                    </div>
                  ) : (
                    alertRows.map((row, index) => {
                      const statusLabel = row.triggered
                        ? 'Disparado'
                        : row.enabled
                          ? 'Ativo'
                          : 'Inativo';
                      const statusTone = row.triggered
                        ? 'billing-pill--warn'
                        : row.enabled
                          ? 'billing-pill--ok'
                          : 'billing-pill--muted';
                      const isRowInvalid =
                        alertValidationLookup.invalidRowIndexSet.has(index) ||
                        alertValidationLookup.duplicateThresholdSet.has(Number(row.thresholdPercent));
                      return (
                        <div className="billing-alert-row" key={row.clientId}>
                          <div className="billing-alert-left">
                            <span
                              className={`billing-pct-input-wrap${isRowInvalid ? ' billing-pct-input-wrap--invalid' : ''}`}
                            >
                              <input
                                type="number"
                                min={1}
                                max={100}
                                step={1}
                                aria-label={`Percentual do alerta ${index + 1}`}
                                aria-invalid={isRowInvalid || undefined}
                                className="billing-pct-input"
                                value={Number.isFinite(row.thresholdPercent) ? row.thresholdPercent : ''}
                                disabled={alertsDisabled}
                                onChange={e => {
                                  const raw = e.target.value;
                                  const nextPct = raw === '' ? Number.NaN : Number(raw);
                                  setAlertRows(prev =>
                                    prev.map(item =>
                                      item.clientId === row.clientId
                                        ? { ...item, thresholdPercent: nextPct }
                                        : item,
                                    ),
                                  );
                                  setAlertFeedback(null);
                                }}
                              />
                              <span className="billing-pct-suffix">%</span>
                            </span>
                            <span className={`billing-pill ${statusTone}`}>{statusLabel}</span>
                          </div>
                          <div className="billing-alert-actions">
                            <label className="billing-toggle">
                              <input
                                type="checkbox"
                                aria-label={`Ativar alerta de ${row.thresholdPercent}%`}
                                checked={row.enabled}
                                disabled={alertsDisabled}
                                onChange={e => {
                                  const checked = e.target.checked;
                                  setAlertRows(prev =>
                                    prev.map(item =>
                                      item.clientId === row.clientId
                                        ? { ...item, enabled: checked }
                                        : item,
                                    ),
                                  );
                                  setAlertFeedback(null);
                                }}
                              />
                            </label>
                            <button
                              type="button"
                              className="arkhe-control-btn arkhe-control-btn--danger"
                              aria-label={`Remover limite de ${row.thresholdPercent}%`}
                              disabled={alertsDisabled}
                              onClick={() => handleRemoveAlertRow(row.clientId)}
                            >
                              <Trash2 size={14} aria-hidden="true" />
                              <span>Remover</span>
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>

                {!alertValidation.valid && alertValidation.error ? (
                  <Notice error>{alertValidation.error}</Notice>
                ) : null}

                <div className="billing-alert-field">
                  <label htmlFor="billing-alert-channel">Canal de notificação</label>
                  <select
                    id="billing-alert-channel"
                    value={alertChannel}
                    disabled={alertsDisabled}
                    onChange={e =>
                      setAlertChannel(e.target.value === 'webhook' ? 'webhook' : 'email')
                    }
                  >
                    <option value="email">E-mail</option>
                    <option value="webhook">Webhook HTTP(S)</option>
                  </select>
                </div>

                <div className="billing-alert-field">
                  <label htmlFor="billing-alert-destination">Destino das notificações</label>
                  <input
                    id="billing-alert-destination"
                    type={alertChannel === 'email' ? 'email' : 'url'}
                    placeholder={
                      alertChannel === 'email'
                        ? 'financeiro@empresa.com.br'
                        : 'https://alertas.empresa.com.br/webhook'
                    }
                    value={alertDestination}
                    disabled={alertsDisabled}
                    onChange={e => setAlertDestination(e.target.value)}
                  />
                </div>

                {alertsHydrated && alertRows.length === 0 ? (
                  <label className="billing-confirm-clear">
                    <input
                      type="checkbox"
                      checked={confirmClearAlerts}
                      disabled={alertsDisabled}
                      onChange={e => setConfirmClearAlerts(e.target.checked)}
                    />
                    <span>Confirmar remoção de todos os alertas salvos</span>
                  </label>
                ) : null}

                {alertFeedback ? (
                  <Notice error={alertFeedback.kind === 'error'}>{alertFeedback.text}</Notice>
                ) : null}

                <button
                  type="submit"
                  className="billing-save-btn"
                  disabled={
                    alertsDisabled ||
                    !alertValidation.valid ||
                    (alertRows.length === 0 && !confirmClearAlerts)
                  }
                >
                  {savingAlerts ? 'Salvando…' : 'Salvar alertas'}
                </button>
              </form>
            </QueryPanelState>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}

export default function FaturamentoPage() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <FaturamentoPageContent />
    </Suspense>
  );
}
