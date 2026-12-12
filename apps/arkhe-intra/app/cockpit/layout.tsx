import { notFound } from 'next/navigation';
import '../cockpit.css';

export const dynamic = 'force-dynamic';

export default function CockpitLayout({ children }: { children: React.ReactNode }) {
  if (process.env.NODE_ENV === 'production') {
    notFound();
  }
  return <>{children}</>;
}
