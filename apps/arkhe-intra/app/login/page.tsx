import { LoginForm } from './login-form';

export const dynamic = 'force-dynamic';

export default function LoginPage() {
  const surfaceOverrides = {
    core: process.env.ARKHE_INTRA_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_CORE_URL || undefined,
    enterprise: process.env.ARKHE_ENTERPRISE_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL || undefined,
    govtech: process.env.ARKHE_GOVTECH_ORIGIN || process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL || undefined,
  };
  return <LoginForm surfaceOverrides={surfaceOverrides} />;
}
