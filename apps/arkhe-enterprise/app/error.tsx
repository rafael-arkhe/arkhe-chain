'use client';
import { ArkheErrorView, type ArkheRecoveryShortcut } from '@arkhe/design-system';

const ENTERPRISE_SHORTCUTS: readonly ArkheRecoveryShortcut[] = [
  {
    href: '/',
    title: 'Evidências',
    description: 'Consultar documentos e trilhas verificáveis',
  },
  {
    href: '/perfis',
    title: 'Setor & personas',
    description: 'Ajustar vocabulário e perfil de conformidade',
  },
  {
    href: '/onboarding',
    title: 'Configuração',
    description: 'Revisar ativação e parâmetros do workspace',
  },
];

export default function EnterpriseError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <ArkheErrorView
      eyebrow="FALHA TEMPORÁRIA · ENTERPRISE"
      title="Não foi possível carregar esta página"
      description="Ocorreu uma interrupção inesperada ao exibir este conteúdo no portal corporativo. Tente novamente agora; os registros salvos, trilhas de auditoria e evidências permanecem íntegros."
      retryLabel="Tentar novamente"
      onRetry={reset}
      homeHref="/"
      homeLabel="Voltar para Evidências"
      shortcutsTitle="ACESSOS RÁPIDOS DO PORTAL"
      shortcuts={ENTERPRISE_SHORTCUTS}
    />
  );
}
