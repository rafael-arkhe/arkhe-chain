import type { Metadata } from 'next';

const TITLE = 'Faturamento e Planos';
const DESCRIPTION =
  'Planos, consumo medido, faturas e alertas de cota do Arkhe-Intra com governança verificável.';

export const metadata: Metadata = {
  title: TITLE,
  description: DESCRIPTION,
  alternates: { canonical: '/faturamento' },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: `${TITLE} | Arkhe-Intra`,
    description: DESCRIPTION,
    url: '/faturamento',
  },
  twitter: {
    card: 'summary',
    title: `${TITLE} | Arkhe-Intra`,
    description: DESCRIPTION,
  },
};

export default function FaturamentoLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
