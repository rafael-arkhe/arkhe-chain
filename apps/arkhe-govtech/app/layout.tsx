import type { Metadata } from 'next';
import '@arkhe/design-system/styles/tokens.css';
import '@arkhe/design-system/styles/base.css';
import '@arkhe/design-system/styles/govtech.css';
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
