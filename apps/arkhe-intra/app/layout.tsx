import type { Metadata } from 'next';
import '@arkhe/design-system/styles/tokens.css';
import '@arkhe/design-system/styles/base.css';
import './credentials.css';
import './equipe.css';
import './development.css';
import './billing.css';
import { Providers } from '@/components/providers';
import { Shell } from '@/components/shell';

export const metadata: Metadata = {
  title: { default: 'Arkhe-Intra | Governança verificável', template: '%s | Arkhe-Intra' },
  description: 'Documentos, assinaturas e evidências em um workplace verificável.',
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="pt-BR" data-theme="light" data-surface="core">
      <body>
        <Providers>
          <Shell>{children}</Shell>
        </Providers>
      </body>
    </html>
  );
}
