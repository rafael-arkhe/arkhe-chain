import { notFound } from 'next/navigation';
import { PageTitle } from '@arkhe/design-system';
import { PixVerifier } from '@intra/components/pix-verifier';

export const dynamic = 'force-dynamic';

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
