'use client';
import { useState } from 'react';
import Link from 'next/link';
import { FailClosedGate, LayerStack, ProofStepTree, TauBadge, TriadGauge } from '@/components/cockpit';
import { PageTitle } from '@/components/ui';
import '../cockpit.css';

const COCKPIT_DEV_ENABLED =
  process.env.NODE_ENV !== 'production' ||
  process.env.NEXT_PUBLIC_ARKHE_DEV_COCKPIT === '1';

// Component catalogue for the cockpit design system (phase A). Every value below
// is an illustrative fixture, not system state; real screens bind to verifiers.
export default function CockpitCatalogue() {
  const [ran, setRan] = useState(0);
  if (!COCKPIT_DEV_ENABLED) {
    return (
      <div className="e02-page">
        <PageTitle eyebrow="DESIGN SYSTEM · AMBIENTE DE DESENVOLVIMENTO" title="Catálogo restrito ao desenvolvimento" />
        <section className="panel">
          <p>
            O catálogo de componentes do cockpit é exclusivo para desenvolvimento local e fica
            desabilitado em produção.
          </p>
          <Link className="button secondary" href="/">
            Voltar para Governança
          </Link>
        </section>
      </div>
    );
  }
  return (
    <div className="e02-page">
      <PageTitle eyebrow="DESIGN SYSTEM · FASE A" title="Componentes do cockpit" />
      <div className="cockpit flex flex-col gap-8 p-6">
        <p role="note" className="m-0 rounded border border-ck-conjecture/40 bg-ck-conjecture/10 px-3 py-2 font-ck-mono text-ck-label text-ck-conjecture">
          Exemplos ilustrativos com dados fictícios. Nada nesta página reflete o estado do sistema.
        </p>
import { notFound } from 'next/navigation';
import { CockpitCatalogue } from './cockpit-catalogue';

export const dynamic = 'force-dynamic';

export default function CockpitPage() {
  if (process.env.NODE_ENV === 'production') {
    notFound();
  }
  return <CockpitCatalogue />;
}
