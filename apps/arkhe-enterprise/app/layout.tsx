import type { Metadata } from 'next';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import '@arkhe/ui/styles/enterprise.css';
import './enterprise-a11y.css';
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
