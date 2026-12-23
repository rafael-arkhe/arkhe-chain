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
        Isolamento multi-tenant aplicado pelo CNPJ do perfil empresarial, sem armazenamento do
        recibo bruto. A avaliação pela política do operador verifica a liquidação Pix via gateway
        ao vivo e rejeita recibos não liquidados, devolvidos ou de outro tenant.
      </p>
      <PixVerifier enterprise />
    </>
  );
}
