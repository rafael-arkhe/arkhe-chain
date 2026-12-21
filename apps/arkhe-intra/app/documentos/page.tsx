import type { Metadata } from 'next';
import { DocumentList } from '@/components/document-list';

export const metadata: Metadata = {
  title: 'Documentos',
  description: 'Repositório de documentos assinados, versões e evidências verificáveis no Arkhe-Intra.',
  alternates: { canonical: '/documentos' },
};

export default function Page() { return <DocumentList />; }
