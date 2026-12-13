import { ArkheNotFoundView } from '@arkhe/design-system';

export default function EnterpriseNotFound() {
  return (
    <ArkheNotFoundView
      eyebrow="PÁGINA NÃO ENCONTRADA"
      title="Este endereço não está disponível"
      description="O endereço solicitado não existe ou não está ativo nesta instalação. Os registros já salvos permanecem protegidos."
      homeHref="/"
      homeLabel="Voltar para Evidências"
    />
  );
}
