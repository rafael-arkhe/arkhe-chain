'use client';
import { ArkheErrorView, type ArkheRecoveryShortcut } from '@arkhe/design-system';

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

export default function GovtechError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="gov-content">
      <ArkheErrorView
        eyebrow="FALHA TEMPORÁRIA · GOVTECH"
        title="Não foi possível carregar esta operação"
        description="Ocorreu uma falha temporária ao exibir os dados deste painel. Você pode tentar novamente agora ou validar evidências diretamente no verificador offline; todos os registros salvos permanecem íntegros."
        retryLabel="Tentar novamente"
        onRetry={reset}
        homeHref="/"
        homeLabel="Voltar para Operações públicas"
        shortcutsTitle="ACESSOS RÁPIDOS DE AUDITORIA"
        shortcuts={GOVTECH_SHORTCUTS}
      />
    </div>
  );
}
