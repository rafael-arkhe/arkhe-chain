import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Perfis de Governança',
  description:
    'Configuração de perfis setoriais, personas e preferências de governança verificável no Arkhe Enterprise.',
  alternates: { canonical: '/perfis' },
};

export default function PerfisLayout({ children }: Readonly<{ children: ReactNode }>) {
  return children;
}
