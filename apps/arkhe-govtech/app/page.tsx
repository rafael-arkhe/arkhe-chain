import type { Metadata } from 'next';
import { Suspense } from 'react';
import { GovtechApp } from '@/components/govtech-app';
import { parseGovTechTab } from '@/lib/govtech-tabs';

export const metadata: Metadata = {
  title: 'Arkhe GovTech | Operações públicas verificáveis',
  description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
  alternates: { canonical: '/' },
  openGraph: {
    title: 'Arkhe GovTech | Operações públicas verificáveis',
    description: 'Operações públicas verificáveis com governança, revisão independente e evidência exportável.',
    url: '/',
  },
};

type GovtechPageProps = {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
};

export default async function GovtechPage({ searchParams }: GovtechPageProps) {
  const initialTab = parseGovTechTab(await searchParams);
  return (
    <Suspense fallback={<div className="gov-loading" role="status">Preparando o ambiente GovTech…</div>}>
      <GovtechApp initialTab={initialTab} />
    </Suspense>
  );
}
