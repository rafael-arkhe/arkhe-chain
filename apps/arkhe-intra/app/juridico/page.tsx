import type { Metadata } from 'next';
import { DocumentList } from '@/components/document-list';

export const metadata: Metadata = {
  title: 'Jurídico',
  description: 'Contratos, pareceres e documentos jurídicos com trilha verificável no Arkhe-Intra.',
  alternates: { canonical: '/juridico' },
};

export default function Page() { return <DocumentList legal />; }
