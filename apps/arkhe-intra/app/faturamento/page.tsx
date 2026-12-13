'use client';

import { Suspense, useRef, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Info,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { api } from '@/lib/client';
import type { BillingState, User } from '@/lib/types';
import { LoadingCards, Notice, PageTitle } from '@/components/ui';

function nextOperationId(prefix: string): string {
  const random =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().replace(/-/g, '').slice(0, 20)
      : `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 12)}`;
  return `${prefix}-${random}`;
}

function formatPlan(plan: string | null): string {
  if (!plan) return 'Não configurado';
  if (plan === 'starter') return 'Starter';
  if (plan === 'pro') return 'Pro';
  if (plan === 'enterprise') return 'Enterprise';
  return plan;
}

function coverageBadge(state: BillingState): { label: string; tone: 'active' | 'trialing' | 'past-due' | 'inactive' } {
  if (state.status === 'past_due') {
    return { label: 'Fatura pendente', tone: 'past-due' };
  }
  if (state.anchoringAllowed && state.status === 'trialing') {
    return { label: 'Período de avaliação', tone: 'trialing' };
  }
  if (state.anchoringAllowed) {
    return { label: 'Cobertura ativa', tone: 'active' };
  }
  return { label: 'Sem cobertura ativa', tone: 'inactive' };
}

function BillingContent() {
  const searchParams = useSearchParams();
  const billingReturn = searchParams.get('billing');
  const queryClient = useQueryClient();

  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });
  const owner = user.data?.role === 'owner';

  const billing = useQuery({
    queryKey: ['billing'],
    queryFn: () => api<BillingState>('billing'),
    enabled: owner,
    retry: false,
  });

  const [email, setEmail] = useState('');
  const [busyAction, setBusyAction] = useState<'customer' | 'starter' | 'pro' | 'portal' | null>(null);
  const [error, setError] = useState('');
  const [customerFeedback, setCustomerFeedback] = useState('');
  const operationIds = useRef<Map<string, string>>(new Map());

  function stableOperationId(key: string, prefix: string): string {
    const existing = operationIds.current.get(key);
    if (existing) return existing;
    const generated = nextOperationId(prefix);
    operationIds.current.set(key, generated);
    return generated;
  }

  async function refreshBilling() {
    await queryClient.invalidateQueries({ queryKey: ['billing'] });
  }

  async function handleCustomerSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = email.trim();
    if (!trimmed) return;
    setBusyAction('customer');
    setError('');
    setCustomerFeedback('');
    try {
      const hadCustomer = Boolean(billing.data?.customerId);
      const operationId = stableOperationId(`customer:${trimmed}`, 'customer');
      await api<{ customerId: string }>('billing/customer', { operationId, email: trimmed });
      await refreshBilling();
      setCustomerFeedback(hadCustomer ? 'Cliente atualizado.' : 'Cliente cadastrado.');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCheckout(plan: 'starter' | 'pro') {
    setBusyAction(plan);
    setError('');
    try {
      const operationId = stableOperationId(`checkout:${plan}`, `checkout-${plan}`);
      const session = await api<{ id: string; url: string }>('billing/checkout', {
        operationId,
        plan,
      });
      if (!session.url) {
        throw new Error('Stripe não retornou uma URL de Checkout válida.');
      }
      window.location.assign(session.url);
    } catch (err) {
      setError((err as Error).message);
      setBusyAction(null);
    }
  }

  async function handlePortal() {
    setBusyAction('portal');
    setError('');
    try {
      const operationId = stableOperationId('portal:session', 'portal');
      const session = await api<{ url: string }>('billing/portal', { operationId });
      if (!session.url) {
        throw new Error('Stripe não retornou uma URL do Portal do Cliente.');
      }
      window.location.assign(session.url);
    } catch (err) {
      setError((err as Error).message);
      setBusyAction(null);
    }
  }

  if (user.isPending) {
    return <LoadingCards />;
  }

  if (!owner) {
    return (
      <>
        <PageTitle
          eyebrow="GOVERNANÇA / FATURAMENTO"
          title="Faturamento e cobertura de ancoragem"
        />
        <section className="panel billing-restricted">
          <ShieldCheck size={28} aria-hidden="true" />
          <h2>Acesso restrito à governança</h2>
          <p>
            A gestão de planos, cadastro financeiro e Portal do Cliente é exclusiva do papel de
            governança (owner). Solicite ao responsável pela governança a regularização da
            assinatura caso a publicação esteja bloqueada.
          </p>
        </section>
      </>
    );
  }

  const state = billing.data;
  const badge = state ? coverageBadge(state) : null;
  const hasCustomer = Boolean(state?.customerId);
  const busy = busyAction !== null;

  return (
    <>
      <PageTitle
        eyebrow="GOVERNANÇA / FATURAMENTO"
        title="Faturamento e cobertura de ancoragem"
      >
        <button
          type="button"
          className="button secondary"
          disabled={busy || !hasCustomer}
          onClick={() => void handlePortal()}
        >
          <ExternalLink size={16} aria-hidden="true" />
          <span>{busyAction === 'portal' ? 'Abrindo portal…' : 'Abrir Portal do Cliente'}</span>
        </button>
      </PageTitle>

      {billingReturn === 'success' ? (
        <Notice>
          <div className="billing-return-notice">
            <p>
              Checkout concluído no Stripe. A liberação de ancoragem ocorre automaticamente após a
              confirmação do webhook do Stripe; clique em atualizar se o status ainda não mudou.
            </p>
            <button
              type="button"
              className="button secondary"
              onClick={() => void refreshBilling()}
            >
              <RefreshCw size={15} aria-hidden="true" />
              <span>Atualizar status</span>
            </button>
          </div>
        </Notice>
      ) : null}

      {billingReturn === 'canceled' ? (
        <Notice>
          Checkout cancelado antes da confirmação. Nenhuma cobrança foi concluída; selecione um
          plano abaixo quando quiser retomar.
        </Notice>
      ) : null}

      {error ? <Notice error>{error}</Notice> : null}

      {billing.isPending ? (
        <LoadingCards />
      ) : billing.error ? (
        <Notice error>{billing.error.message}</Notice>
      ) : state ? (
        <>
          {!state.anchoringAllowed ? (
            <div className="billing-alert-banner" role="alert">
              <AlertCircle size={18} aria-hidden="true" />
              <p>
                Ancoragem suspensa: faturamento sem cobertura ativa ou com pendências. Selecione um
                plano abaixo para liberar a publicação de documentos.
              </p>
            </div>
          ) : null}

          <div className="billing-grid">
            <div className="billing-left-col">
              <section className="panel" aria-labelledby="billing-status-heading">
                <div className="billing-panel-head">
                  <h2 id="billing-status-heading">Status da cobertura</h2>
                  {badge ? (
                    <span className={`billing-status-pill ${badge.tone}`}>{badge.label}</span>
                  ) : null}
                </div>
                <dl className="billing-status-dl">
                  <div>
                    <dt>Tenant</dt>
                    <dd className="mono">{state.tenantId}</dd>
                  </div>
                  <div>
                    <dt>Cliente Stripe</dt>
                    <dd className="mono">{state.customerId ?? 'Não cadastrado'}</dd>
                  </div>
                  <div>
                    <dt>Plano atual</dt>
                    <dd>{formatPlan(state.plan)}</dd>
                  </div>
                  <div>
                    <dt>Ancoragem Rekor</dt>
                    <dd className={state.anchoringAllowed ? 'billing-rekor-ok' : 'billing-rekor-blocked'}>
                      {state.anchoringAllowed ? 'Liberada' : 'Bloqueada'}
                    </dd>
                  </div>
                </dl>
              </section>

              <section className="panel" aria-labelledby="billing-customer-heading">
                <h2 id="billing-customer-heading">Cadastro financeiro</h2>
                <form className="billing-customer-form" onSubmit={handleCustomerSubmit}>
                  <label htmlFor="financial-email">
                    E-mail financeiro
                    <input
                      id="financial-email"
                      name="email"
                      type="email"
                      required
                      maxLength={254}
                      placeholder="financeiro@organizacao.com.br"
                      value={email}
                      onChange={event => setEmail(event.target.value)}
                      disabled={busy}
                    />
                  </label>
                  <div className="billing-customer-actions">
                    <button
                      type="submit"
                      className="button secondary"
                      disabled={busy || !email.trim()}
                    >
                      {busyAction === 'customer'
                        ? 'Salvando…'
                        : hasCustomer
                          ? 'Atualizar cliente'
                          : 'Cadastrar cliente'}
                    </button>
                    {customerFeedback ? (
                      <span className="billing-inline-feedback" role="status">
                        {customerFeedback}
                      </span>
                    ) : null}
                  </div>
                </form>
              </section>
            </div>

            <div className="billing-right-col">
              <section className="panel" aria-labelledby="plan-starter-heading">
                <div className="billing-panel-head">
                  <div>
                    <h2 id="plan-starter-heading">Plano Starter</h2>
                    <p>Assinatura mensal recorrente com lotes de ancoragem medidos por uso.</p>
                  </div>
                  <span className="billing-plan-badge metered">Uso medido</span>
                </div>
                <ul className="billing-feature-list">
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Até 5.000 ancoragens Rekor incluídas por ciclo mensal</span>
                  </li>
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Lotes excedentes faturados automaticamente por demanda</span>
                  </li>
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Verificação offline e trilha de auditoria local completas</span>
                  </li>
                </ul>
                <button
                  type="button"
                  className="button"
                  disabled={busy || !hasCustomer}
                  onClick={() => void handleCheckout('starter')}
                >
                  <span>
                    {busyAction === 'starter'
                      ? 'Abrindo Checkout…'
                      : 'Assinar Starter via Stripe'}
                  </span>
                  <ArrowRight size={16} aria-hidden="true" />
                </button>
                {!hasCustomer ? (
                  <p className="billing-plan-hint">
                    Cadastre o e-mail financeiro ao lado antes de iniciar o Checkout.
                  </p>
                ) : null}
              </section>

              <section className="panel" aria-labelledby="plan-pro-heading">
                <div className="billing-panel-head">
                  <div>
                    <h2 id="plan-pro-heading">Plano Pro</h2>
                    <p>Maior capacidade de governança institucional e suporte prioritário.</p>
                  </div>
                  <span className="billing-plan-badge recommended">Recomendado</span>
                </div>
                <ul className="billing-feature-list">
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Até 50.000 ancoragens Rekor mensais com alta disponibilidade</span>
                  </li>
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Múltiplos comitês fiduciários e políticas de aprovação avançadas</span>
                  </li>
                  <li>
                    <CheckCircle2 size={16} aria-hidden="true" />
                    <span>Suporte prioritário com SLA dedicado para compliance</span>
                  </li>
                </ul>
                <button
                  type="button"
                  className="button"
                  disabled={busy || !hasCustomer}
                  onClick={() => void handleCheckout('pro')}
                >
                  <span>
                    {busyAction === 'pro' ? 'Abrindo Checkout…' : 'Assinar Pro via Stripe'}
                  </span>
                  <ArrowRight size={16} aria-hidden="true" />
                </button>
                {!hasCustomer ? (
                  <p className="billing-plan-hint">
                    Cadastre o e-mail financeiro ao lado antes de iniciar o Checkout.
                  </p>
                ) : null}
              </section>

              <div className="billing-webhook-note">
                <Info size={18} aria-hidden="true" />
                <p>
                  A liberação de acesso ocorre automaticamente após a confirmação do webhook do
                  Stripe.
                </p>
              </div>
            </div>
          </div>
        </>
      ) : null}
    </>
  );
}

export default function FaturamentoPage() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <BillingContent />
    </Suspense>
  );
}
