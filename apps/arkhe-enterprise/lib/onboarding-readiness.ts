import type {
  EnterpriseState,
  OnboardingReadiness as ServerOnboardingReadiness,
  Sector,
} from '../../arkhe-intra/lib/enterprise-types';

export type OnboardingReadinessInput = Pick<
  EnterpriseState,
  'registryConfigured' | 'representationPolicy'
>;

export type OnboardingServiceId = 'serpro' | 'gateway' | 'custody';

export type OnboardingServiceBlocker = {
  id: OnboardingServiceId;
  service: string;
  message: string;
};

export type OnboardingReadiness = {
  ready: boolean;
  previewOnly: boolean;
  registryConfigured: boolean;
  representationReady: boolean;
  gatewayConfigured: boolean;
  custodyConfigured: boolean;
  powersVerified: boolean;
  missingServices: OnboardingServiceBlocker[];
  summary: string;
};

export type Step5CommitReadinessSource = OnboardingReadiness | ServerOnboardingReadiness;

export type Step5CommitInput = {
  readiness: Step5CommitReadinessSource;
  representationId: string;
  confirmed: boolean;
  previewExpired: boolean;
};

export type Step5CommitReadiness = {
  canCommit: boolean;
  pending: string[];
  blockers: string[];
};

export type OnboardingSearchableSector = Pick<Sector, 'id' | 'name' | 'retention'>;

function normalizeSectorSearchText(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}

export function filterOnboardingSectors<T extends OnboardingSearchableSector>(
  sectors: readonly T[],
  query: string,
): T[] {
  const normalizedQuery = normalizeSectorSearchText(query);
  if (!normalizedQuery) return [...sectors];

  return sectors.filter(sector =>
    [sector.name, sector.retention, sector.id].some(
      field =>
        typeof field === 'string' &&
        normalizeSectorSearchText(field).includes(normalizedQuery),
    ),
  );
}

function isServerOnboardingReadiness(
  readiness: Step5CommitReadinessSource,
): readiness is ServerOnboardingReadiness {
  return 'canCommit' in readiness;
}

export function evaluateOnboardingReadiness(
  input: OnboardingReadinessInput,
): OnboardingReadiness {
  const registryConfigured = Boolean(input.registryConfigured);
  const gatewayConfigured = Boolean(input.representationPolicy.gatewayConfigured);
  const custodyConfigured = Boolean(input.representationPolicy.custodyConfigured);
  const powersVerified = Boolean(input.representationPolicy.powersVerified);
  const representationReady = gatewayConfigured && custodyConfigured && powersVerified;

  const missingServices: OnboardingServiceBlocker[] = [];

  if (!registryConfigured) {
    missingServices.push({
      id: 'serpro',
      service: 'Consulta cadastral na Receita Federal (Serpro)',
      message: 'Consulta cadastral na Receita Federal (Serpro) não configurada no servidor.',
    });
  }

  if (!gatewayConfigured) {
    missingServices.push({
      id: 'gateway',
      service: 'Verificador ICP-Brasil (arkhe-pix-gateway)',
      message: 'Verificador ICP-Brasil (arkhe-pix-gateway) não configurado no servidor.',
    });
  }

  if (!custodyConfigured) {
    missingServices.push({
      id: 'custody',
      service: 'Serviço de carimbo de tempo RFC 3161 (arkhe-custody)',
      message: 'Serviço de carimbo de tempo RFC 3161 (arkhe-custody) não configurado no servidor.',
    });
  }

  const ready = registryConfigured && representationReady;
  const previewOnly = !ready;
  const summary = ready
    ? 'Todos os pré-requisitos do servidor estão ativos. Você pode revisar a pré-visualização e confirmar o perfil da organização.'
    : 'Modo somente pré-visualização: serviços obrigatórios ainda não estão configurados no servidor. Você pode explorar setores e gerar pré-visualizações, mas a confirmação do perfil permanece desabilitada.';

  return {
    ready,
    previewOnly,
    registryConfigured,
    representationReady,
    gatewayConfigured,
    custodyConfigured,
    powersVerified,
    missingServices,
    summary,
  };
}

export function evaluateStep5CommitReadiness(
  input: Step5CommitInput,
): Step5CommitReadiness {
  const serverReady = isServerOnboardingReadiness(input.readiness)
    ? Boolean(input.readiness.canCommit)
    : Boolean(input.readiness.ready);

  const pending: string[] = isServerOnboardingReadiness(input.readiness)
    ? input.readiness.blockers.map(item => item.detail || item.title)
    : input.readiness.missingServices.map(item => item.message);

  if (isServerOnboardingReadiness(input.readiness)) {
    if (!serverReady && pending.length === 0) {
      pending.push('Pré-requisitos obrigatórios do servidor ainda não estão configurados.');
    }
  } else if (input.readiness.missingServices.length === 0 && !input.readiness.powersVerified) {
    pending.push('Verificação de poderes ICP-Brasil indisponível no servidor.');
  }

  if (!input.representationId.trim()) {
    pending.push('Registre a representação ICP-Brasil (e-CNPJ ou procuração) nesta etapa.');
  }

  if (input.previewExpired) {
    pending.push('A pré-visualização expirou. Clique em "Atualizar preview" para renovar.');
  }

  if (!input.confirmed) {
    pending.push('Marque a caixa de revisão da pré-visualização e autorização da consulta cadastral.');
  }

  const canCommit =
    serverReady &&
    Boolean(input.representationId.trim()) &&
    input.confirmed &&
    !input.previewExpired;

  return { canCommit, pending, blockers: pending };
}
