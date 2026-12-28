import type { Metadata } from 'next';
import { headers } from 'next/headers';
import '@arkhe/ui/tokens.css';
import '@arkhe/ui/styles/base.css';
import './base.css';
import './credentials.css';
import './equipe.css';
import './auditoria.css';
import './development.css';
import './billing.css';
import './editor-drafts.css';
import { Providers } from '@/components/providers';
import { Shell } from '@/components/shell';
import { StaticJsonLd, type StaticJsonLdDocument } from '@/components/static-json-ld';

const INTRA_BASE_URL =
  process.env.ARKHE_INTRA_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_CORE_URL ||
  'https://intra.arkhe.chain';

const INTRA_JSON_LD: StaticJsonLdDocument = Object.freeze({
  '@context': 'https://schema.org',
  '@type': 'WebApplication',
  name: 'Arkhe-Intra',
  description: 'Documentos, assinaturas e evidências em um workplace verificável.',
  url: 'https://intra.arkhe.chain/',
  applicationCategory: 'BusinessApplication',
  inLanguage: 'pt-BR',
});

const GOOGLE_SITE_VERIFICATION =
  process.env.ARKHE_GOOGLE_SITE_VERIFICATION?.trim() ||
  process.env.NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION?.trim() ||
  process.env.GOOGLE_SITE_VERIFICATION?.trim() ||
  undefined;

const BING_SITE_VERIFICATION =
  process.env.ARKHE_BING_SITE_VERIFICATION?.trim() ||
  process.env.NEXT_PUBLIC_BING_SITE_VERIFICATION?.trim() ||
  process.env.BING_SITE_VERIFICATION?.trim() ||
  undefined;

const SITE_VERIFICATION: Metadata['verification'] =
  GOOGLE_SITE_VERIFICATION || BING_SITE_VERIFICATION
    ? {
        ...(GOOGLE_SITE_VERIFICATION ? { google: GOOGLE_SITE_VERIFICATION } : {}),
        ...(BING_SITE_VERIFICATION ? { other: { 'msvalidate.01': BING_SITE_VERIFICATION } } : {}),
      }
    : undefined;

export const metadata: Metadata = {
  metadataBase: new URL(INTRA_BASE_URL),
  title: { default: 'Arkhe-Intra | Governança verificável', template: '%s | Arkhe-Intra' },
  description: 'Documentos, assinaturas e evidências em um workplace verificável.',
  alternates: { canonical: '/' },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: 'Arkhe-Intra | Governança verificável',
    description: 'Documentos, assinaturas e evidências em um workplace verificável.',
    url: '/',
  },
  twitter: {
    card: 'summary',
    title: 'Arkhe-Intra | Governança verificável',
    description: 'Documentos, assinaturas e evidências em um workplace verificável.',
  },
  ...(SITE_VERIFICATION ? { verification: SITE_VERIFICATION } : {}),
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await headers();
  return (
    <html lang="pt-BR" data-theme="light" data-surface="core">
      <body>
        <StaticJsonLd data={INTRA_JSON_LD} />
        <Providers>
          <Shell>{children}</Shell>
        </Providers>
      </body>
    </html>
  );
}
