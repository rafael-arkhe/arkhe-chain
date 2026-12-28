import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Perfis e setores',
  description:
    'Seleção de perfis, personas e departamentos para governança e conformidade verificável no Arkhe Enterprise.',
  alternates: { canonical: '/perfis' },
  openGraph: {
    title: 'Perfis e setores | Arkhe Enterprise',
    description:
      'Seleção de perfis, personas e departamentos para governança e conformidade verificável no Arkhe Enterprise.',
    url: '/perfis',
  },
  twitter: {
    card: 'summary',
    title: 'Perfis e setores | Arkhe Enterprise',
    description:
      'Seleção de perfis, personas e departamentos para governança e conformidade verificável no Arkhe Enterprise.',
  },
};

export default function PerfisLayout({ children }: Readonly<{ children: ReactNode }>) {
  return children;
}
