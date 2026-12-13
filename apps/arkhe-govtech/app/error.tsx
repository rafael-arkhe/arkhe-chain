'use client';
import { ArkheErrorView } from '@arkhe/design-system';

export default function GovtechError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <ArkheErrorView
      eyebrow="FALHA TEMPORÁRIA"
      title="Não foi possível abrir esta página"
      description="Ocorreu uma falha inesperada ao carregar esta tela do Arkhe GovTech. Os registros já salvos permanecem protegidos."
      retryLabel="Tentar novamente"
      onRetry={reset}
      homeHref="/"
      homeLabel="Voltar para o início"
    />
  );
}
