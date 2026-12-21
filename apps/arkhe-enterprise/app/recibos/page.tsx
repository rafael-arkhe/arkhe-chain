import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { PageTitle } from '@arkhe/ui';
import { PixVerifier } from '@intra/components/pix-verifier';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Verificação de recibos',
  description: 'Verificação criptográfica de assinaturas de recibos no Arkhe Enterprise.',
  alternates: { canonical: '/recibos' },
};

export default function Page() {
  if (process.env.ARKHE_PIX_RECEIPTS !== '1') notFound();
  return (
    <>
      <PageTitle eyebrow="RECIBOS / EXPERIMENTAL" title="Verifique a assinatura do recibo" />
      <p>
        Uma organização por instalação. Sem arquivo de recibos ou isolamento multi-tenant.
        Avaliação não ativa onboarding; se a política exigir liquidação, o recibo sintético será
        rejeitado.
      </p>
      <PixVerifier enterprise />
    </>
  );
}
