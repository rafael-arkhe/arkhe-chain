import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { PixVerifier } from '@/components/pix-verifier';
import { PageTitle } from '@/components/ui';
export const dynamic='force-dynamic';
export const metadata: Metadata = {
  title: 'Verificador de recibos Pix',
  description: 'Verificação criptográfica de assinaturas de recibos Pix no Arkhe-Intra.',
  alternates: { canonical: '/verificar/pix' },
};
export default function Page(){
 if(process.env.ARKHE_PIX_RECEIPTS!=='1')notFound();
 return (
  <>
   <a className="skip" href="#conteudo">Pular para o conteúdo</a>
   <main id="conteudo" tabIndex={-1} className="e02-page">
    <PageTitle eyebrow="RECIBOS / EXPERIMENTAL" title="Verifique a assinatura do recibo" />
    <PixVerifier />
   </main>
  </>
 );
}
