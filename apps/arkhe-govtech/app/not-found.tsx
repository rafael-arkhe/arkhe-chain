import { ArkheNotFoundView, type ArkheRecoveryShortcut } from '@arkhe/design-system';

const GOVTECH_SHORTCUTS: readonly ArkheRecoveryShortcut[] = [
  {
    href: '/',
    title: 'Operações públicas',
    description: 'Retornar ao painel de processos e trilhas verificáveis',
  },
  {
    href: '/govtech/offline.html',
    title: 'Verificador offline',
    description: 'Validar pacotes de evidência localmente sem rede',
    external: true,
  },
];

export default function GovtechNotFound() {
  return (
    <div className="gov-content">
      <ArkheNotFoundView
        eyebrow="ENDEREÇO INDISPONÍVEL · GOVTECH"
        title="Este endereço não está disponível neste portal"
        description="A rota solicitada não corresponde a uma operação pública ativa nesta instalação local. Todos os processos registrados, aprovações e trilhas de auditoria permanecem íntegros e verificáveis."
        homeHref="/"
        homeLabel="Voltar para Operações públicas"
        secondaryAction={{
          href: '/govtech/offline.html',
          label: 'Abrir verificador offline',
          external: true,
        }}
        shortcutsTitle="ACESSOS RÁPIDOS DE AUDITORIA"
        shortcuts={GOVTECH_SHORTCUTS}
      />
    </div>
  );
}
