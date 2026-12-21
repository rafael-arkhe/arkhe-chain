import type { Metadata } from 'next';
import Link from 'next/link';
import { EnterpriseDashboard } from '@/components/enterprise-dashboard';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Painel corporativo',
  description: 'Resumo executivo de evidências, trilhas verificáveis e conformidade corporativa.',
  alternates: { canonical: '/' },
};

export default function EnterprisePage() {
  return (
    <>
      {process.env.ARKHE_PIX_RECEIPTS === '1' ? (
        <p>
          <Link href="/recibos">Recibos Pix · avaliação sintética opcional →</Link>
        </p>
      ) : null}
      <EnterpriseDashboard />
    </>
  );
}
