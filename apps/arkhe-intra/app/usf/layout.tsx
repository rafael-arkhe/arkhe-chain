import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'USF P7 Studio',
  description:
    'Estúdio interativo de conformidade, confinamento, projeções e evidências verificáveis do protocolo USF P7 no Arkhe-Intra.',
  alternates: { canonical: '/usf' },
  openGraph: {
    title: 'USF P7 Studio | Arkhe-Intra',
    description:
      'Estúdio interativo de conformidade, confinamento, projeções e evidências verificáveis do protocolo USF P7 no Arkhe-Intra.',
    url: '/usf',
  },
  twitter: {
    card: 'summary',
    title: 'USF P7 Studio | Arkhe-Intra',
    description:
      'Estúdio interativo de conformidade, confinamento, projeções e evidências verificáveis do protocolo USF P7 no Arkhe-Intra.',
  },
};

export default function UsfLayout({ children }: Readonly<{ children: ReactNode }>) {
  return children;
}
