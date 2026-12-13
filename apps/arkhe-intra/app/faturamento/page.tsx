'use client';

import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, ChevronDown, ExternalLink } from 'lucide-react';
import { api } from '@/lib/client';
import type {
  BillingAccountState,
  BillingInvoiceRow,
  BillingInvoicesResponse,
  BillingPlan,
  BillingPlansResponse,
  BillingSessionResponse,
  BillingUsageResponse,
  User,
} from '@/lib/types';
import { Empty, LoadingCards, Notice, PageTitle } from '@/components/ui';
import './faturamento.css';

type Currency = 'BRL' | 'USD';

type TierPresentation = {
  title: string;
  tag: string;
  featured?: boolean;
  description: string;
  prices?: Record<Currency, string>;
  customPriceLabel?: string;
  features: string[];
  cta: string;
};

type CycleOption = {
  key: string;
  label: string;
  monthLower: string;
  year: number;
  monthIndex: number;
  daysInMonth: number;
  from: string;
  to: string;
};

const MONTH_NAMES = [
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

const TIER_PRESENTATION: Record<string, TierPresentation> = {
  starter: {
    title: 'Starter',
    tag: 'Básico',
    description: 'Para comitês executivos e núcleos jurídicos iniciais.',
    prices: { BRL: 'R$ 1.490', USD: '$ 290' },
    features: [
      'Até 15 membros com credenciais fiduciárias',
      'Trilha de auditoria imutável (retenção 2 anos)',
      'Verificação offline de pacotes assinados',
      'Exportação de atas em PDF/A',
    ],
    cta: 'Selecionar Starter',
  },
  pro: {
    title: 'Pro',
    tag: 'Recomendado',
    featured: true,
    description: 'Governança contínua com ancoragem criptográfica em nuvem.',
    prices: { BRL: 'R$ 3.890', USD: '$ 760' },
    features: [
      'Fluxos de aprovação multi-revisores e quórum',
      'Ancoragem Rekor medida (metered anchoring)',
      'Ledger cloud PostgreSQL com replicação síncrona',
      'Retenção regulatória de 7 anos e API de auditoria',
    ],
    cta: 'Assinar Pro via Stripe',
  },
  enterprise: {
    title: 'Enterprise',
    tag: 'Institucional',
    description: 'Isolamento dedicado para instituições financeiras e holdings.',
    customPriceLabel: 'Faturamento Net 30',
    features: [
      'Isolamento dedicado com PostgreSQL RLS',
      'SLA contratual customizado (99,99% uptime)',
      'Chaves KMS gerenciadas pelo cliente (BYOK)',
      'Suporte fiduciário dedicado e onboarding assistido',
    ],
    cta: 'Solicitar proposta Enterprise',
  },
};

const FALLBACK_TIERS: BillingPlan[] = [
  {
    tier: 'starter',
    name: 'Starter',
    description: TIER_PRESENTATION.starter.description,
    billing_mode: 'metered',
    currencies: ['USD', 'BRL'],
  },
  {
    tier: 'pro',
    name: 'Pro',
    description: TIER_PRESENTATION.pro.description,
    billing_mode: 'subscription',
    currencies: ['USD', 'BRL'],
  },
  {
    tier: 'enterprise',
    name: 'Enterprise',
    description: TIER_PRESENTATION.enterprise.description,
    billing_mode: 'subscription',
    currencies: ['USD', 'BRL'],
  },
];

function buildCycleOptions(count = 12): CycleOption[] {
  const now = new Date();
  const baseYear = now.getUTCFullYear();
  const baseMonth = now.getUTCMonth();
  const options: CycleOption[] = [];
  for (let offset = 0; offset < count; offset += 1) {
    const d = new Date(Date.UTC(baseYear, baseMonth - offset, 1));
    const year = d.getUTCFullYear();
    const monthIndex = d.getUTCMonth();
    const daysInMonth = new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
    const mm = String(monthIndex + 1).padStart(2, '0');
    const dd = String(daysInMonth).padStart(2, '0');
    options.push({
      key: `${year}-${mm}`,
      label: `${MONTH_NAMES[monthIndex]} ${year}`,
      monthLower: MONTH_NAMES[monthIndex].toLocaleLowerCase('pt-BR'),
      year,
      monthIndex,
      daysInMonth,
      from: `${year}-${mm}-01`,
      to: `${year}-${mm}-${dd}`,
    });
  }
  return options;
}

function statusLabel(status: string): string {
  switch (status) {
    case 'active':
      return 'Ativo';
    case 'trialing':
      return 'Em avaliação (Trial)';
    case 'offline_bypass':
      return 'Modo local (Offline)';
    case 'past_due':
      return 'Pagamento pendente';
    case 'canceled':
      return 'Cancelado';
    case 'incomplete':
      return 'Checkout pendente';
    case 'unpaid':
      return 'Inadimplente';
    case 'paused':
      return 'Pausado';
    default:
      return 'Sem assinatura';
  }
}

function statusTone(account: BillingAccountState | undefined): 'entitled' | 'offline' | 'blocked' {
  if (!account) return 'blocked';
  if (account.status === 'offline_bypass') return 'offline';
  return account.anchoringAllowed ? 'entitled' : 'blocked';
}

function formatUtcTimestamp(iso: string | null): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso;
  return parsed.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

function formatMoney(minorUnits: number, currency: string): string {
  const amount = minorUnits / 100;
  const code = (currency || 'USD').toUpperCase();
  const formatted = amount.toLocaleString('pt-BR', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
  if (code === 'BRL') return `R$ ${formatted}`;
  if (code === 'USD') return `$${formatted}`;
  return `${code} ${formatted}`;
}

function formatDateBr(iso: string | null): string {
  if (!iso) return '—';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return '—';
  const dd = String(parsed.getUTCDate()).padStart(2, '0');
  const mm = String(parsed.getUTCMonth() + 1).padStart(2, '0');
  const yyyy = parsed.getUTCFullYear();
  return `${dd}/${mm}/${yyyy}`;
}

function formatInvoicePeriod(inv: BillingInvoiceRow): string {
  if (inv.periodStart && inv.periodEnd) {
    return `${formatDateBr(inv.periodStart)} – ${formatDateBr(inv.periodEnd)}`;
  }
  const ref = inv.createdAt || inv.settledAt;
  if (!ref) return '—';
  const d = new Date(ref);
  if (Number.isNaN(d.getTime())) return '—';
  const y = d.getUTCFullYear();
  const m = d.getUTCMonth();
  const lastDay = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  const mm = String(m + 1).padStart(2, '0');
  return `01/${mm}/${y} – ${String(lastDay).padStart(2, '0')}/${mm}/${y}`;
}

function invoiceStatusMeta(status: string): { label: string; tone: string } {
  switch (status) {
    case 'paid':
      return { label: 'Paga', tone: 'tone-active' };
    case 'open':
      return { label: 'Aberta', tone: 'tone-warning' };
    case 'past_due':
      return { label: 'Em atraso', tone: 'tone-error' };
    case 'uncollectible':
      return { label: 'Incobrável', tone: 'tone-error' };
    case 'void':
      return { label: 'Anulada', tone: 'tone-neutral' };
    default:
      return { label: status || 'Pendente', tone: 'tone-neutral' };
  }
}

export default function FaturamentoPage() {
  const cycles = useMemo(() => buildCycleOptions(12), []);
  const [selectedCycleKey, setSelectedCycleKey] = useState(cycles[0].key);
  const [currency, setCurrency] = useState<Currency>('BRL');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');
  const [actionInfo, setActionInfo] = useState('');
  const [extraInvoices, setExtraInvoices] = useState<BillingInvoiceRow[]>([]);
  const [extraCursor, setExtraCursor] = useState<string | null>(null);
  const [extraHasMore, setExtraHasMore] = useState<boolean | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const selectedCycle = cycles.find(c => c.key === selectedCycleKey) ?? cycles[0];

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const billingReturn = params.get('billing');
    if (billingReturn === 'success') {
      setActionInfo(
        'Checkout concluído no Stripe. A reconciliação será refletida no ledger PostgreSQL assim que o webhook for processado.',
      );
    } else if (billingReturn === 'canceled') {
      setActionInfo('Checkout cancelado. Nenhuma cobrança foi realizada.');
    }
  }, []);

  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });

  const isOwner = user.data?.role === 'owner';

  const account = useQuery({
    queryKey: ['billing', 'account'],
    queryFn: () => api<BillingAccountState>('billing'),
    enabled: isOwner,
    retry: false,
  });

  const catalog = useQuery({
    queryKey: ['billing', 'plans'],
    queryFn: () => api<BillingPlansResponse>('billing/plans'),
    enabled: isOwner,
    retry: false,
  });

  const usageQuery = useQuery({
    queryKey: ['billing-usage', selectedCycle.from, selectedCycle.to],
    queryFn: () =>
      api<BillingUsageResponse>(
        `billing/usage?from=${encodeURIComponent(selectedCycle.from)}&to=${encodeURIComponent(selectedCycle.to)}&granularity=day`,
      ),
    enabled: isOwner,
    retry: false,
  });

  const invoicesQuery = useQuery({
    queryKey: ['billing-invoices'],
    queryFn: () => api<BillingInvoicesResponse>('billing/invoices?limit=20'),
    enabled: isOwner,
    retry: false,
  });

  const dailyBars = useMemo(() => {
    const map = new Map<string, number>();
    for (const row of usageQuery.data?.buckets ?? []) {
      map.set(row.bucket, row.units);
    }
    const mm = String(selectedCycle.monthIndex + 1).padStart(2, '0');
    const items = [];
    for (let day = 1; day <= selectedCycle.daysInMonth; day += 1) {
      const dd = String(day).padStart(2, '0');
      const key = `${selectedCycle.year}-${mm}-${dd}`;
      items.push({
        key,
        shortLabel: `${dd}/${mm}`,
        units: map.get(key) ?? 0,
      });
    }
    return items;
  }, [usageQuery.data?.buckets, selectedCycle]);

  const maxDailyUnits = useMemo(
    () => dailyBars.reduce((max, item) => (item.units > max ? item.units : max), 0),
    [dailyBars],
  );

  const avgDailyUnits = useMemo(() => {
    if (!dailyBars.length) return 0;
    const sum = dailyBars.reduce((acc, item) => acc + item.units, 0);
    return sum / dailyBars.length;
  }, [dailyBars]);

  if (user.isPending) return <LoadingCards />;
  if (user.data && !isOwner) {
    return (
      <>
        <PageTitle eyebrow="CLOUD GATEWAY / FATURAMENTO" title="Planos e conta corporativa" />
        <Notice error>
          Faturamento exige o papel de Governança (owner). Solicite ao responsável pela governança
          para gerenciar o plano da organização.
        </Notice>
      </>
    );
  }

  const plans = catalog.data?.plans?.length ? catalog.data.plans : FALLBACK_TIERS;
  const currentAccount = account.data;
  const offlineBypass = currentAccount?.mode === 'offline-bypass';
  const usage = usageQuery.data;
  const quotaPct = usage?.quotaUtilizationPct ?? 0;
  const clampedPct = Math.min(100, Math.max(0, quotaPct));
  const progressTone = quotaPct >= 100 ? 'tone-error' : quotaPct >= 85 ? 'tone-warning' : '';
  const allInvoices = [...(invoicesQuery.data?.invoices ?? []), ...extraInvoices];
  const hasMoreInvoices = extraHasMore ?? Boolean(invoicesQuery.data?.hasMore);
  const mmLabel = String(selectedCycle.monthIndex + 1).padStart(2, '0');
  const lastDayLabel = String(selectedCycle.daysInMonth).padStart(2, '0');

  async function startCheckout(tier: string) {
    setBusyAction(tier);
    setActionError('');
    setActionInfo('');
    try {
      const session = await api<BillingSessionResponse>('billing/checkout', {
        plan: tier,
        currency,
      });
      window.location.assign(session.url);
    } catch (err) {
      setActionError((err as Error).message);
      setBusyAction(null);
    }
  }

  async function openCustomerPortal() {
    setBusyAction('portal');
    setActionError('');
    setActionInfo('');
    try {
      const session = await api<BillingSessionResponse>('billing/portal', {});
      window.location.assign(session.url);
    } catch (err) {
      setActionError((err as Error).message);
      setBusyAction(null);
    }
  }

  async function loadMoreInvoices() {
    const cursor = extraCursor ?? invoicesQuery.data?.nextCursor;
    if (!cursor) return;
    setLoadingMore(true);
    setActionError('');
    try {
      const next = await api<BillingInvoicesResponse>(
        `billing/invoices?limit=20&cursor=${encodeURIComponent(cursor)}`,
      );
      setExtraInvoices(prev => [...prev, ...next.invoices]);
      setExtraCursor(next.nextCursor);
      setExtraHasMore(next.hasMore);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Não foi possível carregar mais faturas.');
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <div className="billing-page">
      <PageTitle eyebrow="CLOUD GATEWAY / FATURAMENTO" title="Planos e conta corporativa">
        <div className="billing-header-actions">
          <div className="billing-cycle-select-wrap">
            <select
              aria-label="Selecionar ciclo de faturamento"
              className="billing-cycle-select"
              value={selectedCycleKey}
              onChange={event => setSelectedCycleKey(event.target.value)}
            >
              {cycles.map(cycle => (
                <option key={cycle.key} value={cycle.key}>
                  {cycle.label}
                </option>
              ))}
            </select>
            <ChevronDown size={16} className="billing-cycle-chevron" aria-hidden="true" />
          </div>
          <div className="billing-currency-toggle" role="group" aria-label="Seletor de moeda">
            <button
              type="button"
              aria-pressed={currency === 'BRL'}
              onClick={() => setCurrency('BRL')}
            >
              BRL
            </button>
            <button
              type="button"
              aria-pressed={currency === 'USD'}
              onClick={() => setCurrency('USD')}
            >
              USD
            </button>
          </div>
          <button
            type="button"
            className="button secondary"
            disabled={busyAction !== null || offlineBypass}
            onClick={() => void openCustomerPortal()}
          >
            <ExternalLink size={16} aria-hidden="true" />
            {busyAction === 'portal' ? 'Abrindo portal…' : 'Portal do Cliente Stripe'}
          </button>
        </div>
      </PageTitle>

      {actionError ? <Notice error>{actionError}</Notice> : null}
      {actionInfo ? <Notice>{actionInfo}</Notice> : null}
      {account.error ? <Notice error>{account.error.message}</Notice> : null}
      {catalog.error ? <Notice error>{catalog.error.message}</Notice> : null}
      {offlineBypass ? (
        <Notice>
          Instalação em modo local/air-gapped (ARKHE_BILLING_ENFORCE=false). Configure
          ARKHE_BILLING_GATEWAY_URL e ARKHE_BILLING_BEARER_TOKEN para sincronizar com o gateway
          cloud PostgreSQL.
        </Notice>
      ) : null}

      {account.isPending ? (
        <LoadingCards />
      ) : (
        <section className="panel billing-entitlement-strip" aria-label="Status de faturamento">
          <div className="billing-entitlement-main">
            <span className="billing-status-pill" data-tone={statusTone(currentAccount)}>
              <span className="billing-status-dot" aria-hidden="true" />
              {statusLabel(currentAccount?.status ?? 'unconfigured')}
            </span>
            <span className="billing-entitlement-copy">
              {offlineBypass
                ? 'Ancoragem liberada em modo local sem bloqueio de faturamento'
                : currentAccount?.anchoringAllowed
                  ? 'Ancoragem liberada via ledger cloud PostgreSQL'
                  : 'Ancoragem bloqueada: assine um plano ativo ou em avaliação (trial) para publicar'}
            </span>
          </div>
          <div className="billing-entitlement-meta">
            <div className="billing-meta-item">
              <span className="billing-meta-label">tenant:</span>
              <span className="billing-tenant-chip">{currentAccount?.tenantId ?? '—'}</span>
            </div>
            <div className="billing-meta-item">
              <span className="billing-meta-label">última sincronização:</span>
              <span>{currentAccount?.updatedAt ?? '—'}</span>
            </div>
          </div>
        </section>
      )}

      <section className="billing-plans-grid" aria-label="Comparação de planos comerciais">
        {plans.map(plan => {
          const meta = TIER_PRESENTATION[plan.tier] ?? {
            title: plan.name || plan.tier,
            tag: plan.billing_mode === 'metered' ? 'Sob demanda' : 'Assinatura',
            description: plan.description,
            customPriceLabel: 'Sob consulta',
            features: [plan.description],
            cta: `Selecionar ${plan.name || plan.tier}`,
          };
          const isCurrent =
            Boolean(currentAccount?.anchoringAllowed) && currentAccount?.plan === plan.tier;
          const isEnterprise = plan.tier === 'enterprise';
          const isBusy = busyAction === plan.tier;

          return (
            <article
              key={plan.tier}
              className={`panel billing-tier-panel${meta.featured ? ' billing-tier-featured' : ''}`}
            >
              <div>
                <div className="billing-tier-header">
                  <h2>{meta.title}</h2>
                  {isCurrent ? (
                    <span className="billing-recommended-badge">Plano atual</span>
                  ) : meta.featured ? (
                    <span className="billing-recommended-badge">{meta.tag}</span>
                  ) : (
                    <span className="billing-tier-tag">{meta.tag}</span>
                  )}
                </div>
                <p className="billing-tier-desc">{meta.description}</p>

                <div className="billing-tier-price">
                  {meta.prices ? (
                    <>
                      <span className="billing-price-amount">{meta.prices[currency]}</span>
                      <span className="billing-price-period">/ mês</span>
                    </>
                  ) : (
                    <span className="billing-price-net30">{meta.customPriceLabel}</span>
                  )}
                </div>

                <ul className="billing-tier-features">
                  {meta.features.map(feature => (
                    <li key={feature}>
                      <CheckCircle2 size={17} aria-hidden="true" />
                      <span>{feature}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="billing-tier-footer">
                {isEnterprise && !plan.stripe_price_id ? (
                  <button
                    type="button"
                    className="button secondary"
                    disabled={busyAction !== null}
                    onClick={() =>
                      setActionInfo(
                        'Faturamento Enterprise Net 30 é provisionado pelo endpoint administrativo corporativo com isolamento dedicado PostgreSQL RLS.',
                      )
                    }
                  >
                    {meta.cta}
                  </button>
                ) : (
                  <button
                    type="button"
                    className={meta.featured ? 'button' : 'button secondary'}
                    disabled={busyAction !== null || offlineBypass}
                    onClick={() => void startCheckout(plan.tier)}
                  >
                    {isBusy ? 'Redirecionando ao Stripe…' : meta.cta}
                  </button>
                )}
              </div>
            </article>
          );
        })}
      </section>

      <section className="panel billing-account-panel" aria-label="Conta sincronizada">
        <div className="billing-account-header">
          <h2>Conta sincronizada (PostgreSQL RLS)</h2>
          <span className="mono billing-rls-tag">rls_policy: tenant_isolation_active</span>
        </div>
        <div className="table-wrap">
          <table aria-label="Estado sincronizado da conta de faturamento no PostgreSQL RLS">
            <thead>
              <tr>
                <th>Tenant</th>
                <th>Cliente Stripe</th>
                <th>Assinatura</th>
                <th>Status</th>
                <th>Última reconciliação</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="mono">{currentAccount?.tenantId ?? '—'}</td>
                <td className="mono">{currentAccount?.customerId ?? '—'}</td>
                <td className="mono">{currentAccount?.subscriptionId ?? '—'}</td>
                <td>
                  <span className="billing-status-pill" data-tone={statusTone(currentAccount)}>
                    <span className="billing-status-dot" aria-hidden="true" />
                    {currentAccount?.status ?? 'unconfigured'}
                  </span>
                </td>
                <td className="mono">{formatUtcTimestamp(currentAccount?.updatedAt ?? null)}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {usageQuery.error ? <Notice error>{usageQuery.error.message}</Notice> : null}

      {!usageQuery.isPending && usage ? (
        <>
          <section className="panel billing-summary-panel" aria-label="Resumo do plano e cota">
            <div className="billing-summary-top">
              <div className="billing-plan-row">
                <h2>
                  {usage.planName ? `Consumo e cota · ${usage.planName}` : 'Consumo e cota do ciclo'}
                </h2>
              </div>
              <div className="billing-cost-stack">
                <div className="billing-cost-line">
                  <span>Base mensal:</span>
                  <span className="billing-mono">
                    {formatMoney(usage.monthlyBaseMinor ?? 0, usage.currency ?? 'USD')}
                  </span>
                </div>
                <div className="billing-cost-line">
                  <span>Custo estimado do ciclo:</span>
                  <strong>
                    {formatMoney(usage.estimatedCostMinor ?? 0, usage.currency ?? 'USD')}
                  </strong>
                </div>
              </div>
            </div>

            <div className="billing-quota-block">
              <div className="billing-quota-labels">
                <span className="billing-quota-ratio">
                  {usage.includedUnits > 0
                    ? `${usage.totalUnits.toLocaleString('pt-BR')} / ${usage.includedUnits.toLocaleString('pt-BR')} unidades incluídas`
                    : `${usage.totalUnits.toLocaleString('pt-BR')} unidades medidas neste ciclo`}
                </span>
                <span className="billing-quota-pct">{Math.round(quotaPct)}%</span>
              </div>
              <div
                className="billing-progress-track"
                role="progressbar"
                aria-label="Utilização da cota do plano no ciclo"
                aria-valuenow={Math.round(quotaPct)}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <div
                  className={`billing-progress-fill ${progressTone}`}
                  style={{ width: `${clampedPct}%` }}
                />
              </div>
            </div>
          </section>

          <section className="panel billing-chart-panel" aria-label="Consumo diário no ciclo">
            <div className="billing-chart-header">
              <div>
                <h2>Consumo diário no ciclo</h2>
                <p>
                  Lotes de verificação medidos por dia (01 a {lastDayLabel} de{' '}
                  {selectedCycle.monthLower})
                </p>
              </div>
              <div className="billing-chart-legend" aria-hidden="true">
                <span className="billing-legend-item">
                  <span className="billing-legend-swatch" />
                  Volume diário
                </span>
                <span className="billing-legend-item">
                  <span className="billing-legend-dash" />
                  Média diária
                </span>
              </div>
            </div>

            <div className="billing-chart-body">
              <div
                className="billing-chart-plot"
                style={{ gridTemplateColumns: `repeat(${selectedCycle.daysInMonth}, minmax(0, 1fr))` }}
                role="img"
                aria-label={`Gráfico de consumo diário de ${selectedCycle.label}: total de ${usage.totalUnits.toLocaleString('pt-BR')} unidades`}
              >
                {maxDailyUnits > 0 ? (
                  <div
                    className="billing-chart-avg-line"
                    style={{
                      bottom: `${Math.min(96, Math.max(4, (avgDailyUnits / maxDailyUnits) * 100))}%`,
                    }}
                    title={`Média diária: ${Math.round(avgDailyUnits).toLocaleString('pt-BR')} unidades`}
                  />
                ) : null}
                {dailyBars.map(day => {
                  const pct =
                    maxDailyUnits > 0 && day.units > 0
                      ? Math.max(4, Math.round((day.units / maxDailyUnits) * 100))
                      : 0;
                  return (
                    <div
                      key={day.key}
                      className={`billing-chart-bar${day.units === 0 ? ' is-zero' : ''}`}
                      style={{ height: `${pct}%` }}
                      title={`Dia ${day.shortLabel}: ${day.units.toLocaleString('pt-BR')} unidades`}
                    />
                  );
                })}
              </div>
              {maxDailyUnits === 0 ? (
                <p className="billing-chart-empty-note">
                  Nenhum lote medido registrado neste ciclo.
                </p>
              ) : null}
              <div className="billing-chart-axis">
                <span>01/{mmLabel}</span>
                <span>08/{mmLabel}</span>
                <span>15/{mmLabel}</span>
                <span>22/{mmLabel}</span>
                <span>
                  {lastDayLabel}/{mmLabel}
                </span>
              </div>
            </div>
          </section>
        </>
      ) : null}

      <section className="panel billing-invoices-panel" aria-label="Histórico de faturas">
        <div className="billing-invoices-header">
          <h2>Histórico de faturas</h2>
        </div>

        {invoicesQuery.error ? (
          <div className="billing-invoices-empty">
            <Notice error>{invoicesQuery.error.message}</Notice>
          </div>
        ) : invoicesQuery.isPending ? (
          <div className="billing-invoices-empty">
            <LoadingCards />
          </div>
        ) : allInvoices.length === 0 ? (
          <div className="billing-invoices-empty">
            <Empty title="Nenhuma fatura registrada">
              <p>
                As faturas emitidas e liquidadas no Stripe aparecerão automaticamente nesta tabela.
              </p>
            </Empty>
          </div>
        ) : (
          <>
            <div className="billing-invoices-table-wrap">
              <table className="billing-invoices-table" aria-label="Histórico de faturas do tenant">
                <thead>
                  <tr>
                    <th>Fatura</th>
                    <th>Período</th>
                    <th>Status</th>
                    <th className="col-right">Valor</th>
                    <th className="col-right">Liquidação</th>
                  </tr>
                </thead>
                <tbody>
                  {allInvoices.map(inv => {
                    const badge = invoiceStatusMeta(inv.status);
                    return (
                      <tr key={inv.id}>
                        <td className="billing-mono">{inv.id}</td>
                        <td className="billing-mono billing-muted">{formatInvoicePeriod(inv)}</td>
                        <td>
                          <span className={`billing-status-pill ${badge.tone}`}>
                            {badge.label}
                          </span>
                        </td>
                        <td className="billing-mono col-right">
                          {formatMoney(inv.totalMinor, inv.currency)}
                        </td>
                        <td className="billing-mono billing-muted col-right">
                          {inv.settledAt ? formatDateBr(inv.settledAt) : 'Em aberto'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {hasMoreInvoices ? (
              <div className="billing-invoices-footer">
                <button
                  type="button"
                  className="button secondary"
                  disabled={loadingMore}
                  onClick={loadMoreInvoices}
                >
                  {loadingMore ? 'Carregando…' : 'Carregar mais faturas'}
                </button>
              </div>
            ) : null}
          </>
        )}
      </section>
    </div>
  );
}
