import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Registro de Credencial',
  description:
    'Valide seu convite de governança e registre sua chave Ed25519 para acesso verificável ao Arkhe-Intra.',
  alternates: { canonical: '/registro' },
  robots: { index: true, follow: true },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: 'Registro de Credencial | Arkhe-Intra',
    description:
      'Valide seu convite de governança e registre sua chave Ed25519 para acesso verificável ao Arkhe-Intra.',
    url: '/registro',
  },
  twitter: {
    card: 'summary',
    title: 'Registro de Credencial | Arkhe-Intra',
    description:
      'Valide seu convite de governança e registre sua chave Ed25519 para acesso verificável ao Arkhe-Intra.',
  },
};

export default function RegistroLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
