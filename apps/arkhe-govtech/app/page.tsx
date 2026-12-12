import type { Metadata } from 'next';
import { GovtechApp } from '@/components/govtech-app';

export const metadata: Metadata = {
  title: 'Arkhe GovTech | Operações públicas verificáveis',
};

export default function GovtechPage() {
  return <GovtechApp />;
}
