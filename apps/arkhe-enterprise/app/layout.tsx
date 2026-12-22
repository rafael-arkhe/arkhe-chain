import type { Metadata } from 'next';
import { headers } from 'next/headers';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import '@arkhe/ui/styles/enterprise.css';
import './enterprise-a11y.css';
import { Providers } from '@/components/providers';
import { EnterpriseProvider } from '@/components/enterprise-context';

const ENTERPRISE_BASE_URL =
  process.env.ARKHE_ENTERPRISE_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
  'https://enterprise.arkhe.chain';

export const metadata: Metadata = {
  metadataBase: new URL(ENTERPRISE_BASE_URL),
  title: {
    default: 'Arkhe Enterprise | Governança e conformidade verificável',
    template: '%s | Arkhe Enterprise',
  },
  description: 'Workspace corporativo de evidências, personas e conformidade verificável.',
  alternates: { canonical: '/' },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe Enterprise',
    title: 'Arkhe Enterprise | Governança e conformidade verificável',
    description: 'Workspace corporativo de evidências, personas e conformidade verificável.',
    url: '/',
  },
  twitter: {
    card: 'summary',
    title: 'Arkhe Enterprise | Governança e conformidade verificável',
    description: 'Workspace corporativo de evidências, personas e conformidade verificável.',
  },
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await headers();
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
