'use client';

import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, ExternalLink, ShieldAlert } from 'lucide-react';
import { api } from '@/lib/client';
import type {
  BillingInvoiceRow,
  BillingInvoicesResponse,
  BillingUsageResponse,
  User,
} from '@/lib/types';
import { Empty, LoadingCards, Notice } from '@/components/ui';
import './faturamento.css';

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

function planStatusMeta(status: string, anchoringAllowed: boolean): { label: string; tone: string } {
  if (status === 'active' && anchoringAllowed) {
    return { label: 'Ativo · Ancoragem liberada', tone: 'tone-active' };
  }
  if (status === 'past_due' || status === 'unpaid') {
    return { label: 'Pendência · Ancoragem suspensa', tone: 'tone-error' };
  }
  if (status === 'unconfigured') {
    return { label: 'Não configurado · Sem assinatura ativa', tone: 'tone-neutral' };
  }
  return {
    label: anchoringAllowed ? `${status} · Ancoragem liberada` : `${status} · Ancoragem suspensa`,
    tone: anchoringAllowed ? 'tone-active' : 'tone-warning',
  };
}

export default function FaturamentoPage() {
  const cycles = useMemo(() => buildCycleOptions(12), []);
  const [selectedCycleKey, setSelectedCycleKey] = useState(cycles[0].key);
  const [portalBusy, setPortalBusy] = useState(false);
  const [checkoutBusy, setCheckoutBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');
  const [extraInvoices, setExtraInvoices] = useState<BillingInvoiceRow[]>([]);
  const [extraCursor, setExtraCursor] = useState<string | null>(null);
  const [extraHasMore, setExtraHasMore] = useState<boolean | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const selectedCycle = cycles.find(c => c.key === selectedCycleKey) ?? cycles[0];

  const me = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });
  const isOwner = me.data?.role === 'owner';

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

  async function openStripePortal() {
    setActionError('');
    setPortalBusy(true);
    try {
      const result = await api<{ url: string }>('billing/portal', {
        operationId: `portal-${Date.now()}`,
      });
      if (result.url) {
        window.open(result.url, '_blank', 'noopener,noreferrer');
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Não foi possível abrir o portal Stripe.');
    } finally {
      setPortalBusy(false);
    }
  }

  async function startCheckout(plan: 'starter' | 'pro') {
    setActionError('');
    setCheckoutBusy(plan);
    try {
      const result = await api<{ url: string }>('billing/checkout', {
        operationId: `checkout-${plan}-${Date.now()}`,
        plan,
      });
      if (result.url) {
        window.open(result.url, '_blank', 'noopener,noreferrer');
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Não foi possível iniciar o checkout.');
    } finally {
      setCheckoutBusy(null);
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

  if (me.isPending) {
    return <LoadingCards />;
  }

  if (!isOwner) {
    return (
      <section className="billing-page">
        <div className="panel billing-summary-panel">
          <div className="billing-plan-row">
            <ShieldAlert size={22} aria-hidden="true" />
            <h2>Acesso restrito à governança</h2>
          </div>
          <p>
            Apenas o responsável pela governança (<code>owner</code>) pode consultar o consumo
            medido, as cotas do plano e o histórico de faturas.
          </p>
        </div>
      </section>
    );
  }

  const usage = usageQuery.data;
  const planTitle = usage?.planName ? `Plano ${usage.planName}` : 'Plano não configurado';
  const statusInfo = planStatusMeta(usage?.status ?? 'unconfigured', Boolean(usage?.anchoringAllowed));
  const quotaPct = usage?.quotaUtilizationPct ?? 0;
  const clampedPct = Math.min(100, Math.max(0, quotaPct));
  const progressTone = quotaPct >= 100 ? 'tone-error' : quotaPct >= 85 ? 'tone-warning' : '';
  const allInvoices = [...(invoicesQuery.data?.invoices ?? []), ...extraInvoices];
  const hasMoreInvoices = extraHasMore ?? Boolean(invoicesQuery.data?.hasMore);
  const unconfigured = !usage || usage.status === 'unconfigured' || !usage.plan;
  const mmLabel = String(selectedCycle.monthIndex + 1).padStart(2, '0');
  const lastDayLabel = String(selectedCycle.daysInMonth).padStart(2, '0');

  return (
    <div className="billing-page">
      <div className="billing-header">
        <div className="billing-header-copy">
          <h1>Faturamento e consumo medido</h1>
          <p>Consumo do ciclo atual, cota do plano e histórico de faturas</p>
        </div>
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
          <button
            type="button"
            className="billing-portal-btn"
            disabled={portalBusy}
            onClick={openStripePortal}
          >
            <span>{portalBusy ? 'Abrindo portal…' : 'Abrir portal Stripe'}</span>
            <ExternalLink size={16} aria-hidden="true" />
          </button>
        </div>
      </div>

      {actionError ? <Notice error>{actionError}</Notice> : null}
      {usageQuery.error ? <Notice error>{usageQuery.error.message}</Notice> : null}

      {usageQuery.isPending ? (
        <LoadingCards />
      ) : (
        <>
          <section className="panel billing-summary-panel" aria-label="Resumo do plano e cota">
            <div className="billing-summary-top">
              <div className="billing-plan-row">
                <h2>{planTitle}</h2>
                <span className={`billing-status-pill ${statusInfo.tone}`}>
                  <span className="billing-status-dot" aria-hidden="true" />
                  {statusInfo.label}
                </span>
              </div>
              <div className="billing-cost-stack">
                <div className="billing-cost-line">
                  <span>Base mensal:</span>
                  <span className="billing-mono">
                    {formatMoney(usage?.monthlyBaseMinor ?? 0, usage?.currency ?? 'USD')}
                  </span>
                </div>
                <div className="billing-cost-line">
                  <span>Custo estimado do ciclo:</span>
                  <strong>
                    {formatMoney(usage?.estimatedCostMinor ?? 0, usage?.currency ?? 'USD')}
                  </strong>
                </div>
              </div>
            </div>

            <div className="billing-quota-block">
              <div className="billing-quota-labels">
                <span className="billing-quota-ratio">
                  {usage && usage.includedUnits > 0
                    ? `${usage.totalUnits.toLocaleString('pt-BR')} / ${usage.includedUnits.toLocaleString('pt-BR')} unidades incluídas`
                    : `${(usage?.totalUnits ?? 0).toLocaleString('pt-BR')} unidades medidas neste ciclo`}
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

            {unconfigured ? (
              <div className="billing-setup-callout">
                <p>
                  Nenhuma assinatura ativa configurada para este tenant. Inicie o checkout para
                  ativar sua cota mensal e acompanhar o consumo medido.
                </p>
                <div className="billing-setup-actions">
                  <button
                    type="button"
                    className="button secondary"
                    disabled={checkoutBusy !== null}
                    onClick={() => startCheckout('starter')}
                  >
                    {checkoutBusy === 'starter' ? 'Abrindo…' : 'Iniciar plano Starter'}
                  </button>
                  <button
                    type="button"
                    className="button"
                    disabled={checkoutBusy !== null}
                    onClick={() => startCheckout('pro')}
                  >
                    {checkoutBusy === 'pro' ? 'Abrindo…' : 'Iniciar plano Pro'}
                  </button>
                </div>
              </div>
            ) : null}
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
                aria-label={`Gráfico de consumo diário de ${selectedCycle.label}: total de ${(usage?.totalUnits ?? 0).toLocaleString('pt-BR')} unidades`}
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
                    As faturas emitidas e liquidadas no Stripe aparecerão automaticamente nesta
                    tabela.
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
                            <td className="billing-mono billing-muted">
                              {formatInvoicePeriod(inv)}
                            </td>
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
        </>
      )}
    </div>
  );
}
