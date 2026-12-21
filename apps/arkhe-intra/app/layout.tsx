import type { Metadata } from 'next';
import { headers } from 'next/headers';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import './credentials.css';
import './equipe.css';
import './auditoria.css';
import './development.css';
import './billing.css';
import './editor-drafts.css';
import { Providers } from '@/components/providers';
import { Shell } from '@/components/shell';

export const metadata: Metadata = {
  title: { default: 'Arkhe-Intra | Governança verificável', template: '%s | Arkhe-Intra' },
  description: 'Documentos, assinaturas e evidências em um workplace verificável.',
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await headers();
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
