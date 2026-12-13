import { ArkheNotFoundView } from '@arkhe/design-system';

export default function GovtechNotFound() {
  return (
    <ArkheNotFoundView
      eyebrow="PÁGINA NÃO ENCONTRADA"
      title="Este endereço não está disponível"
      description="O endereço solicitado não existe ou não está ativo nesta instalação do Arkhe GovTech. Os registros já salvos permanecem protegidos."
      homeHref="/"
      homeLabel="Voltar para o início"
    />
  );
}
