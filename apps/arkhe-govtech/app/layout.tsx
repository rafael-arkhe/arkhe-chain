import type { Metadata } from 'next';
import { headers } from 'next/headers';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import '@arkhe/ui/styles/govtech.css';
import './govtech-a11y.css';
import { Providers } from '@/components/providers';
import { GovtechShell } from '@/components/govtech-shell';
import { StaticJsonLd, type StaticJsonLdDocument } from '@/components/static-json-ld';

const GOVTECH_BASE_URL =
  process.env.ARKHE_GOVTECH_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL ||
  'https://govtech.arkhe.chain';

const GOVTECH_JSON_LD: StaticJsonLdDocument = Object.freeze({
  '@context': 'https://schema.org',
  '@type': 'WebApplication',
  name: 'Arkhe GovTech',
  description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
  url: 'https://govtech.arkhe.chain/',
  applicationCategory: 'GovernmentService',
  inLanguage: 'pt-BR',
});

export const metadata: Metadata = {
  metadataBase: new URL(GOVTECH_BASE_URL),
  title: {
    default: 'Arkhe GovTech | Operações públicas verificáveis',
    template: '%s | Arkhe GovTech',
  },
  description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
  alternates: { canonical: '/' },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe GovTech',
    title: 'Arkhe GovTech | Operações públicas verificáveis',
    description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
    url: '/',
  },
  twitter: {
    card: 'summary',
    title: 'Arkhe GovTech | Operações públicas verificáveis',
    description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
  },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  await headers();
  return (
    <html lang="pt-BR" data-theme="light" data-surface="govtech">
      <body>
        <StaticJsonLd data={GOVTECH_JSON_LD} />
        <a className="skip" href="#conteudo">Ir para o conteúdo principal</a>
        <Providers>
          <GovtechShell>{children}</GovtechShell>
        </Providers>
      </body>
    </html>
  );
}
