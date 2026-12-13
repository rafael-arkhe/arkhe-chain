'use client';
import { ArkheErrorView } from '@arkhe/design-system';

export default function EnterpriseError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <ArkheErrorView
      eyebrow="FALHA TEMPORÁRIA"
      title="Não foi possível abrir esta página"
      description="Ocorreu uma falha inesperada ao carregar esta tela do Arkhe Enterprise. Os registros já salvos permanecem protegidos."
      retryLabel="Tentar novamente"
      onRetry={reset}
      homeHref="/"
      homeLabel="Voltar para Evidências"
    />
  );
}
