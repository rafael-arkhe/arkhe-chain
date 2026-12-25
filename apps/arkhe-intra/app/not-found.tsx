import { ArkheNotFoundView } from '@arkhe/ui';
import { INTRA_RECOVERY_SHORTCUTS } from '@/lib/client';

export default function NotFound() {
  return (
    <ArkheNotFoundView
      eyebrow="PÁGINA NÃO ENCONTRADA · ARKHE-INTRA"
      title="Este endereço não está disponível"
      description="A rota solicitada não foi localizada ou não está ativa neste ambiente. Os documentos e registros já salvos permanecem íntegros e acessíveis pelos atalhos abaixo."
      homeHref="/"
      homeLabel="Voltar para o início"
      shortcutsTitle="ACESSOS RÁPIDOS"
      shortcuts={INTRA_RECOVERY_SHORTCUTS}
    />
  );
}
