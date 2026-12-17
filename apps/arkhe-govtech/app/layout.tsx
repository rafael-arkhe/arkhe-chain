import type { Metadata } from 'next';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import '@arkhe/ui/styles/govtech.css';
import './govtech-a11y.css';
import { Providers } from '@/components/providers';
import { GovtechShell } from '@/components/govtech-shell';

export const metadata: Metadata = {
  title: 'Arkhe GovTech | Operações públicas verificáveis',
  description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="pt-BR" data-theme="light" data-surface="govtech">
      <body>
        <a className="skip" href="#conteudo">Ir para o conteúdo principal</a>
        <Providers>
          <GovtechShell>{children}</GovtechShell>
        </Providers>
      </body>
    </html>
  );
}
