import type { Metadata } from 'next';

const TITLE = 'Registro de Credencial';
const DESCRIPTION =
  'Registre sua identidade verificável e chave Ed25519 para acesso governado ao Arkhe-Intra.';

export const metadata: Metadata = {
  title: TITLE,
  description: DESCRIPTION,
  alternates: { canonical: '/registro' },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: `${TITLE} | Arkhe-Intra`,
    description: DESCRIPTION,
    url: '/registro',
  },
  twitter: {
    card: 'summary',
    title: `${TITLE} | Arkhe-Intra`,
    description: DESCRIPTION,
  },
};

export default function RegistroLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
