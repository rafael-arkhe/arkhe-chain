import { ArkheNotFoundView } from '@arkhe/ui';
import { INTRA_RECOVERY_SHORTCUTS } from '@/lib/client';

export default function NotFound() {
  return (
    <ArkheNotFoundView
      eyebrow="PÁGINA NÃO ENCONTRADA · ARKHE-INTRA"
      title="Este endereço não está disponível"
      description="A rota solicitada não corresponde a um recurso ativo neste ambiente. Use os atalhos abaixo para retomar seu fluxo; os documentos e registros salvos permanecem íntegros."
      homeHref="/"
      homeLabel="Voltar para o início"
      shortcutsTitle="ACESSOS RÁPIDOS"
      shortcuts={INTRA_RECOVERY_SHORTCUTS}
    />
  );
}
