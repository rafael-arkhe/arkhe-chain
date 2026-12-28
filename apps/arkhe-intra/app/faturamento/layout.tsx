import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Faturamento e Planos',
  description:
    'Consulte planos, consumo verificável, faturas e alertas de cota do workspace Arkhe-Intra.',
  alternates: { canonical: '/faturamento' },
  robots: { index: true, follow: true },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: 'Faturamento e Planos | Arkhe-Intra',
    description:
      'Consulte planos, consumo verificável, faturas e alertas de cota do workspace Arkhe-Intra.',
    url: '/faturamento',
  },
  twitter: {
    card: 'summary',
    title: 'Faturamento e Planos | Arkhe-Intra',
    description:
      'Consulte planos, consumo verificável, faturas e alertas de cota do workspace Arkhe-Intra.',
  },
};

export default function FaturamentoLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return children;
}
