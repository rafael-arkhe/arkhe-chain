'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, ExternalLink } from 'lucide-react';
import { api } from '@/lib/client';
import type {
  BillingAccountState,
  BillingPlan,
  BillingPlansResponse,
  BillingSessionResponse,
  User,
} from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';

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

export default function FaturamentoPage() {
  const [currency, setCurrency] = useState<Currency>('BRL');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState('');
  const [actionInfo, setActionInfo] = useState('');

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

  return (
    <>
      <PageTitle eyebrow="CLOUD GATEWAY / FATURAMENTO" title="Planos e conta corporativa">
        <div className="billing-header-actions">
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
    </>
  );
}
