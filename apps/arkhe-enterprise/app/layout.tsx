import type { Metadata } from 'next';
import '@arkhe/design-system/styles/tokens.css';
import '@arkhe/design-system/styles/base.css';
import '@arkhe/design-system/styles/enterprise.css';
import { Providers } from '@/components/providers';
import { EnterpriseProvider } from '@/components/enterprise-context';

export const metadata: Metadata = {
  title: {
    default: 'Arkhe Enterprise | Governança e conformidade verificável',
    template: '%s | Arkhe Enterprise',
  },
  description: 'Workspace corporativo de evidências, personas e conformidade verificável.',
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="pt-BR" data-theme="light" data-surface="enterprise">
      <body>
        <Providers>
          <EnterpriseProvider>{children}</EnterpriseProvider>
        </Providers>
      </body>
    </html>
  );
}
