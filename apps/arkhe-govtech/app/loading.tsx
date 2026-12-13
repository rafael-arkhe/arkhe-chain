import { ArkheLoadingSkeleton } from '@arkhe/design-system';

export default function GovtechLoading() {
  return (
    <div className="gov-content">
      <ArkheLoadingSkeleton
        eyebrow="ARKHE GOVTECH"
        title="Preparando operações públicas"
        description="Estamos consultando os processos verificáveis e as trilhas de auditoria do ambiente local."
      />
    </div>
  );
}
