import type { Metadata } from 'next';
import { LoginForm } from './login-form';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Entrar',
  description: 'Autenticação no workplace verificável Arkhe-Intra.',
  alternates: { canonical: '/login' },
};

export default function LoginPage() {
  const surfaceOverrides = {
    core: process.env.ARKHE_INTRA_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_CORE_URL || undefined,
    enterprise: process.env.ARKHE_ENTERPRISE_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL || undefined,
    govtech: process.env.ARKHE_GOVTECH_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL || undefined,
  };
  return <LoginForm surfaceOverrides={surfaceOverrides} />;
}
