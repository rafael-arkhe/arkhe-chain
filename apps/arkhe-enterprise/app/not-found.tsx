import { ArkheNotFoundView, type ArkheRecoveryShortcut } from '@arkhe/design-system';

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

export default function EnterpriseNotFound() {
  return (
    <ArkheNotFoundView
      eyebrow="RECURSO INDISPONÍVEL · ENTERPRISE"
      title="Este endereço não está ativo neste portal"
      description="A rota solicitada pode pertencer a um módulo experimental, descontinuado ou não habilitado nesta instalação local. Todos os registros salvos, trilhas de auditoria e evidências permanecem íntegros e disponíveis."
      homeHref="/"
      homeLabel="Voltar para Evidências"
      shortcutsTitle="ACESSOS RÁPIDOS DO PORTAL"
      shortcuts={ENTERPRISE_SHORTCUTS}
    />
  );
}
