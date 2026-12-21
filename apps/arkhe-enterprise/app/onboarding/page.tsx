import type { Metadata } from 'next';
import { EnterpriseOnboarding } from '@/components/enterprise-onboarding';

export const metadata: Metadata = {
  title: 'Onboarding corporativo',
  description: 'Configuração inicial da organização, papéis e raízes de confiança no Arkhe Enterprise.',
  alternates: { canonical: '/onboarding' },
};

export default function OnboardingPage() {
  return <EnterpriseOnboarding />;
}
