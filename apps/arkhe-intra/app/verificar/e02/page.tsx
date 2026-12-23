import type { Metadata } from 'next';
import { PageTitle } from '@/components/ui';
import { E02Verifier } from '@/components/e02-verifier';

export const metadata: Metadata = {
  title: 'Verificador E02',
  description: 'Verificação independente de inclusão MMR ancorada por transação Memo (Compromisso E02).',
  alternates: { canonical: '/verificar/e02' },
};

export default function Page() {
  return (
    <>
      <a className="skip" href="#conteudo">
        Pular para o conteúdo
      </a>
      <main id="conteudo" tabIndex={-1} className="e02-page">
        <PageTitle eyebrow="EVIDÊNCIA / COMPROMISSO E02" title="Verifique o compromisso, não a promessa" />
        <E02Verifier />
      </main>
    </>
  );
}
