'use client';
import { ArkheErrorView } from '@arkhe/ui';
import { INTRA_RECOVERY_SHORTCUTS } from '@/lib/client';

export default function ErrorPage({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <ArkheErrorView
      eyebrow="FALHA TEMPORÁRIA · ARKHE-INTRA"
      title="Não foi possível carregar esta página"
      description="Ocorreu uma falha inesperada ao exibir este conteúdo. Tente novamente agora ou acesse um dos fluxos principais; os documentos e registros já salvos permanecem íntegros."
      retryLabel="Tentar novamente"
      onRetry={reset}
      homeHref="/"
      homeLabel="Voltar para o início"
      shortcutsTitle="ACESSOS RÁPIDOS"
      shortcuts={INTRA_RECOVERY_SHORTCUTS}
    />
  );
}
