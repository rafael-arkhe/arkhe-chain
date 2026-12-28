import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'USF P7 · Unified Studio',
  description:
    'Estúdio normativo USF P7 com 9 visões, laboratórios de conformidade, matriz de isolamento e telemetria verificável no Arkhe-Intra.',
  alternates: { canonical: '/usf' },
};

export default function UsfLayout({ children }: Readonly<{ children: ReactNode }>) {
  return children;
}
