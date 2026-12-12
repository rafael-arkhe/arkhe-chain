import { notFound } from 'next/navigation';
import { CockpitCatalogue } from './cockpit-catalogue';

export const dynamic = 'force-dynamic';

export default function CockpitPage() {
  if (process.env.NODE_ENV === 'production') {
    notFound();
  }
  return <CockpitCatalogue />;
}
