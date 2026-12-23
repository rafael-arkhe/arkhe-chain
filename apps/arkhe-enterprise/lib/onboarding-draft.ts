import type { Preview } from '../../arkhe-intra/lib/enterprise-types';

export const ONBOARDING_DRAFT_STORAGE_KEY = 'arkhe.enterprise.onboarding.draft.v1';

export type OnboardingDraft = {
  step: number;
  company: string;
  cnpj: string;
  cnae: string;
  sectorId: string;
  departments: string[];
  integrations: string[];
};

export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export type AttachmentLike = {
  name: string;
  size: number;
};

export type AttachmentSummary = {
  name: string;
  sizeBytes: number;
  formattedSize: string;
  label: string;
};

const PEM_BLOCK_PATTERN = /-----BEGIN\s+[A-Z0-9 ]+-----/i;
const FORBIDDEN_SECRET_KEYS = new Set([
  'key',
  'files',
  'attachments',
  'attachmentSummaries',
  'representationId',
  'confirmed',
  'certificatePem',
  'intermediatePems',
]);

function resolveStorage(storage?: StorageLike | null): StorageLike | null {
  if (storage !== undefined) return storage;
  try {
    return typeof globalThis.sessionStorage !== 'undefined' ? globalThis.sessionStorage : null;
  } catch {
    return null;
  }
}

function containsPemMaterial(value: string): boolean {
  return PEM_BLOCK_PATTERN.test(value);
}

function clampStepNumber(step: unknown): number {
  if (typeof step !== 'number' || !Number.isInteger(step)) return 0;
  return Math.min(5, Math.max(0, step));
}

function sanitizeStringArray(value: unknown, fallback: string[]): string[] | null {
  if (!Array.isArray(value)) return fallback;
  const result: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') return null;
    if (containsPemMaterial(item)) return null;
    result.push(item);
  }
  return result;
}

function sanitizeDraft(raw: unknown): OnboardingDraft | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const record = raw as Record<string, unknown>;

  const company = typeof record.company === 'string' ? record.company : '';
  const cnpj = typeof record.cnpj === 'string' ? record.cnpj : '';
  const cnae = typeof record.cnae === 'string' ? record.cnae : '';
  const sectorId = typeof record.sectorId === 'string' ? record.sectorId : '';

  if (
    containsPemMaterial(company) ||
    containsPemMaterial(cnpj) ||
    containsPemMaterial(cnae) ||
    containsPemMaterial(sectorId)
  ) {
    return null;
  }

  const departments = sanitizeStringArray(record.departments, ['legal']);
  const integrations = sanitizeStringArray(record.integrations, []);
  if (!departments || !integrations) return null;

  return {
    step: clampStepNumber(record.step),
    company,
    cnpj,
    cnae,
    sectorId,
    departments,
    integrations,
  };
}

export function isPreviewExpired(
  preview: Pick<Preview, 'expiresAt'> | null | undefined,
  now: number = Date.now(),
): boolean {
  if (!preview || typeof preview.expiresAt !== 'number' || !Number.isFinite(preview.expiresAt)) {
    return true;
  }
  return preview.expiresAt <= now;
}

export function resolveRestoredStep(
  draft: OnboardingDraft | null,
  pendingPreview: Pick<Preview, 'expiresAt'> | null | undefined,
  now: number = Date.now(),
): number {
  if (!draft) return 0;
  const step = clampStepNumber(draft.step);
  if ((step === 2 || step === 5) && isPreviewExpired(pendingPreview, now)) {
    return draft.sectorId.trim() ? 4 : 1;
  }
  return step;
}

export function canJumpToOnboardingStep(currentStep: number, targetStep: number): boolean {
  if (!Number.isInteger(currentStep) || !Number.isInteger(targetStep)) return false;
  if (currentStep < 0 || currentStep > 5) return false;
  if (targetStep < 0 || targetStep > 5) return false;
  return targetStep < currentStep;
}

export function formatAttachmentSize(sizeBytes: number): string {
  if (typeof sizeBytes !== 'number' || !Number.isFinite(sizeBytes) || sizeBytes < 0) {
    return '0 B';
  }
  const safeBytes = Math.trunc(sizeBytes);
  if (safeBytes < 1024) {
    return `${safeBytes} B`;
  }
  if (safeBytes < 1024 * 1024) {
    return `${(safeBytes / 1024).toFixed(1).replace('.', ',')} KiB`;
  }
  return `${(safeBytes / (1024 * 1024)).toFixed(1).replace('.', ',')} MiB`;
}

export function formatAttachmentSummary(file: AttachmentLike): AttachmentSummary {
  const rawName = typeof file?.name === 'string' ? file.name.trim() : '';
  const name = rawName && !containsPemMaterial(rawName) ? rawName : 'arquivo-sem-nome';
  const sizeBytes =
    typeof file?.size === 'number' && Number.isFinite(file.size) && file.size >= 0
      ? Math.trunc(file.size)
      : 0;
  const formattedSize = formatAttachmentSize(sizeBytes);
  return {
    name,
    sizeBytes,
    formattedSize,
    label: `${name} (${formattedSize})`,
  };
}

export function loadOnboardingDraft(storage?: StorageLike | null): OnboardingDraft | null {
  const target = resolveStorage(storage);
  if (!target) return null;
  try {
    const raw = target.getItem(ONBOARDING_DRAFT_STORAGE_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      target.removeItem(ONBOARDING_DRAFT_STORAGE_KEY);
      return null;
    }
    const record = parsed as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_SECRET_KEYS) {
      if (forbidden in record && record[forbidden] !== undefined) {
        delete record[forbidden];
      }
    }
    const sanitized = sanitizeDraft(record);
    if (!sanitized) {
      target.removeItem(ONBOARDING_DRAFT_STORAGE_KEY);
      return null;
    }
    return sanitized;
  } catch {
    try {
      target.removeItem(ONBOARDING_DRAFT_STORAGE_KEY);
    } catch {
      // Ignore storage cleanup errors in restricted browsing modes.
    }
    return null;
  }
}

export function saveOnboardingDraft(
  draft: OnboardingDraft,
  storage?: StorageLike | null,
): boolean {
  const target = resolveStorage(storage);
  if (!target) return false;
  const sanitized = sanitizeDraft(draft);
  if (!sanitized) return false;
  try {
    target.setItem(ONBOARDING_DRAFT_STORAGE_KEY, JSON.stringify(sanitized));
    return true;
  } catch {
    return false;
  }
}

export function clearOnboardingDraft(storage?: StorageLike | null): void {
  const target = resolveStorage(storage);
  if (!target) return;
  try {
    target.removeItem(ONBOARDING_DRAFT_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors in restricted browsing modes.
  }
}

export const PROFILE_PREFERENCE_STORAGE_KEY = 'arkhe.enterprise.profile.preference.v1';

export type ProfileSaveResult = {
  persisted: boolean;
  error?: string;
  appliedInSession?: boolean;
};

export type SearchableEnterpriseProfile = {
  id?: string;
  slug?: string;
  name: string;
  description?: string;
  retention?: string;
  keys?: string;
  anchors?: string;
};

function normalizeProfileSearchText(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}

export function filterEnterpriseProfiles<T extends SearchableEnterpriseProfile>(
  profiles: readonly T[],
  query: string,
): T[] {
  const normalizedQuery = normalizeProfileSearchText(query);
  if (!normalizedQuery) return [...profiles];
  return profiles.filter(profile => {
    const searchableFields = [
      profile.name,
      profile.slug,
      profile.id,
      profile.description,
      profile.retention,
      profile.keys,
      profile.anchors,
    ];
    return searchableFields.some(
      field =>
        typeof field === 'string' &&
        normalizeProfileSearchText(field).includes(normalizedQuery),
    );
  });
}

export function persistProfilePreference(
  preferences: { available: readonly string[]; active: string },
  storage?: StorageLike | null,
): ProfileSaveResult {
  try {
    const target =
      storage !== undefined
        ? storage
        : typeof globalThis.localStorage !== 'undefined'
          ? globalThis.localStorage
          : null;
    if (!target) {
      return {
        persisted: false,
        appliedInSession: true,
        error: 'Armazenamento local indisponível no navegador.',
      };
    }
    target.setItem(PROFILE_PREFERENCE_STORAGE_KEY, JSON.stringify(preferences));
    return { persisted: true, appliedInSession: true };
  } catch (err) {
    const message =
      err instanceof Error && err.message.trim()
        ? err.message.trim()
        : 'Não foi possível gravar as preferências no armazenamento local.';
    return {
      persisted: false,
      appliedInSession: true,
      error: message,
    };
  }
}

export type RepresentationBasisLike = {
  kind?: string | null;
  powers_verified?: boolean | null;
};

export function formatProfileStatusNote(
  representationBasis?: RepresentationBasisLike | null,
): string {
  const kind =
    typeof representationBasis?.kind === 'string' ? representationBasis.kind.trim() : '';
  const representationStatus =
    representationBasis?.powers_verified === true
      ? kind
        ? `Representação legal verificada (${kind}).`
        : 'Representação legal verificada.'
      : 'Representação legal não verificada.';
  return `Perfil local registrado. ${representationStatus} Políticas e âncoras do preset ainda não são executadas pelo runtime.`;
}

export type EvidenceVerdictTone = 'positive' | 'error' | 'neutral';

export type EvidenceVerdictPresentation = {
  title: string;
  description: string;
  tone: EvidenceVerdictTone;
  className?: 'ent-positive' | 'ent-alert';
  role?: 'alert' | 'status';
};

export function describeEvidenceVerdict(verdict?: string | null): EvidenceVerdictPresentation {
  const normalized = typeof verdict === 'string' ? verdict.trim().toUpperCase() : '';
  if (normalized === 'PASS') {
    return {
      title: 'Verificações concluídas',
      description:
        'Os critérios de conteúdo, estado, assinaturas e recibo foram atendidos no escopo local.',
      tone: 'positive',
      className: 'ent-positive',
    };
  }
  if (normalized === 'FAIL') {
    return {
      title: 'Falha na verificação',
      description:
        'Um ou mais critérios criptográficos ou estruturais falharam na conferência local. Consulte os critérios abaixo antes de confiar nesta evidência.',
      tone: 'error',
      className: 'ent-alert',
      role: 'alert',
    };
  }
  return {
    title: 'Verificação inconclusiva',
    description:
      'Consulte os critérios abaixo. Um resultado inconclusivo não comprova a validade da evidência.',
    tone: 'neutral',
    role: 'status',
  };
}

export const MAX_ICP_PEM_BYTES = 65536;

export type PemChainFileDraft = {
  name: string;
  sizeBytes: number;
  pem: string;
};

export type PemChainDraft = {
  leaf: PemChainFileDraft | null;
  intermediates: readonly PemChainFileDraft[];
};

export type PemChainEntryRole = 'leaf' | 'intermediate';

export type PemChainEntrySummary = {
  role: PemChainEntryRole;
  orderIndex: number;
  name: string;
  sizeBytes: number;
  formattedSize: string;
  blockCount: number;
  valid: boolean;
  error?: string;
};

export type PemChainReadinessStatus = 'empty' | 'invalid' | 'ready';

export type PemChainValidationResult = {
  ready: boolean;
  status: PemChainReadinessStatus;
  statusLabel: string;
  blockCount: number;
  leafBlockCount: number;
  intermediateBlockCount: number;
  chainOrder: PemChainEntrySummary[];
  orderSummary: string;
  errors: string[];
  certificatePem: string | null;
  intermediatePems: string[];
};

const PEM_PRIVATE_KEY_PATTERN = /-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----/i;
const PEM_ANY_BEGIN_PATTERN = /-----BEGIN\s+([A-Z0-9 ]+)-----/g;
const PEM_CERT_BEGIN_PATTERN = /-----BEGIN CERTIFICATE-----/g;
const PEM_CERT_END_PATTERN = /-----END CERTIFICATE-----/g;
const PEM_CERT_BLOCK_PATTERN =
  /-----BEGIN CERTIFICATE-----\r?\n?([\s\S]*?)\r?\n?-----END CERTIFICATE-----/g;
const BASE64_BODY_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function parseCertificatePemBlocks(rawPem: string): {
  blocks: string[];
  error?: string;
} {
  const trimmed = typeof rawPem === 'string' ? rawPem.trim() : '';
  if (!trimmed) {
    return { blocks: [], error: 'Conteúdo PEM vazio.' };
  }
  if (PEM_PRIVATE_KEY_PATTERN.test(trimmed)) {
    return {
      blocks: [],
      error: 'Não envie chaves privadas no campo de certificado ICP-Brasil.',
    };
  }

  const allHeaders = Array.from(trimmed.matchAll(PEM_ANY_BEGIN_PATTERN), match =>
    match[1].trim().toUpperCase(),
  );
  if (allHeaders.some(header => header !== 'CERTIFICATE')) {
    return {
      blocks: [],
      error: 'O arquivo contém blocos PEM diferentes de CERTIFICATE.',
    };
  }

  const beginCount = (trimmed.match(PEM_CERT_BEGIN_PATTERN) || []).length;
  const endCount = (trimmed.match(PEM_CERT_END_PATTERN) || []).length;
  if (beginCount === 0 || beginCount !== endCount) {
    return {
      blocks: [],
      error: 'Blocos PEM CERTIFICATE incompletos ou malformados.',
    };
  }

  const blocks: string[] = [];
  for (const match of trimmed.matchAll(PEM_CERT_BLOCK_PATTERN)) {
    const body = match[1].replace(/\s+/g, '');
    if (body.length < 8 || !BASE64_BODY_PATTERN.test(body)) {
      return {
        blocks: [],
        error: 'Bloco PEM CERTIFICATE com conteúdo base64 inválido ou vazio.',
      };
    }
    blocks.push(match[0].trim());
  }

  if (blocks.length !== beginCount) {
    return {
      blocks: [],
      error: 'Blocos PEM CERTIFICATE incompletos ou malformados.',
    };
  }

  return { blocks };
}

function validatePemEntry(
  file: PemChainFileDraft,
  role: PemChainEntryRole,
  orderIndex: number,
): { entry: PemChainEntrySummary; normalizedPem: string | null; blocks: string[] } {
  const summary = formatAttachmentSummary({ name: file.name, size: file.sizeBytes });
  const sizeError =
    role === 'leaf'
      ? 'O certificado ICP-Brasil PEM deve ter entre 1 byte e 64 KiB.'
      : 'Cada certificado intermediário PEM deve ter entre 1 byte e 64 KiB.';

  if (
    typeof file.sizeBytes !== 'number' ||
    !Number.isFinite(file.sizeBytes) ||
    file.sizeBytes <= 0 ||
    file.sizeBytes > MAX_ICP_PEM_BYTES
  ) {
    return {
      entry: {
        role,
        orderIndex,
        name: summary.name,
        sizeBytes: summary.sizeBytes,
        formattedSize: summary.formattedSize,
        blockCount: 0,
        valid: false,
        error: sizeError,
      },
      normalizedPem: null,
      blocks: [],
    };
  }

  const parsed = parseCertificatePemBlocks(file.pem);
  if (parsed.error) {
    const fallbackError =
      parsed.error === 'Não envie chaves privadas no campo de certificado ICP-Brasil.'
        ? parsed.error
        : role === 'leaf'
          ? `Certificado ICP-Brasil inválido: ${parsed.error}`
          : `Certificado intermediário (${summary.name}) inválido: ${parsed.error}`;
    return {
      entry: {
        role,
        orderIndex,
        name: summary.name,
        sizeBytes: summary.sizeBytes,
        formattedSize: summary.formattedSize,
        blockCount: 0,
        valid: false,
        error: fallbackError,
      },
      normalizedPem: null,
      blocks: [],
    };
  }

  if (role === 'leaf' && parsed.blocks.length !== 1) {
    return {
      entry: {
        role,
        orderIndex,
        name: summary.name,
        sizeBytes: summary.sizeBytes,
        formattedSize: summary.formattedSize,
        blockCount: parsed.blocks.length,
        valid: false,
        error:
          'O certificado titular (leaf) deve conter exatamente 1 bloco PEM CERTIFICATE; anexe os intermediários no campo de intermediários.',
      },
      normalizedPem: null,
      blocks: parsed.blocks,
    };
  }

  return {
    entry: {
      role,
      orderIndex,
      name: summary.name,
      sizeBytes: summary.sizeBytes,
      formattedSize: summary.formattedSize,
      blockCount: parsed.blocks.length,
      valid: true,
    },
    normalizedPem: file.pem.trim(),
    blocks: parsed.blocks,
  };
}

export function validatePemChainDraft(draft: PemChainDraft): PemChainValidationResult {
  const errors: string[] = [];
  const chainOrder: PemChainEntrySummary[] = [];
  const intermediatePems: string[] = [];
  let certificatePem: string | null = null;
  let leafBlockCount = 0;
  let intermediateBlockCount = 0;
  let leafCanonicalBlock: string | null = null;

  const intermediates = Array.isArray(draft?.intermediates) ? draft.intermediates : [];
  const leaf = draft?.leaf ?? null;

  if (!leaf) {
    errors.push('Selecione o certificado ICP-Brasil titular (leaf) em formato PEM (.pem).');
  } else {
    const leafResult = validatePemEntry(leaf, 'leaf', 0);
    chainOrder.push(leafResult.entry);
    leafBlockCount = leafResult.entry.blockCount;
    if (leafResult.entry.valid && leafResult.normalizedPem) {
      certificatePem = leafResult.normalizedPem;
      leafCanonicalBlock = leafResult.blocks[0] ?? null;
    } else if (leafResult.entry.error) {
      errors.push(leafResult.entry.error);
    }
  }

  intermediates.forEach((item, index) => {
    const orderIndex = index + 1;
    const result = validatePemEntry(item, 'intermediate', orderIndex);
    intermediateBlockCount += result.entry.blockCount;

    if (
      result.entry.valid &&
      leafCanonicalBlock &&
      result.blocks.some(block => block === leafCanonicalBlock)
    ) {
      const duplicateError = `O certificado intermediário (${result.entry.name}) repete o certificado titular (leaf).`;
      chainOrder.push({
        ...result.entry,
        valid: false,
        error: duplicateError,
      });
      errors.push(duplicateError);
      return;
    }

    chainOrder.push(result.entry);
    if (result.entry.valid && result.normalizedPem) {
      intermediatePems.push(result.normalizedPem);
    } else if (result.entry.error) {
      errors.push(result.entry.error);
    }
  });

  const blockCount = leafBlockCount + intermediateBlockCount;
  const isEmpty = !leaf && intermediates.length === 0;
  const ready = !isEmpty && errors.length === 0 && certificatePem !== null;
  const status: PemChainReadinessStatus = isEmpty ? 'empty' : ready ? 'ready' : 'invalid';
  const statusLabel =
    status === 'empty'
      ? 'Aguardando certificado ICP-Brasil (leaf)'
      : status === 'ready'
        ? 'Cadeia PEM pronta para assinatura do challenge'
        : 'Cadeia PEM inválida — corrija antes de assinar o challenge';

  const orderParts: string[] = [];
  if (leaf) {
    orderParts.push(`Titular (leaf): ${chainOrder[0]?.name ?? leaf.name}`);
  } else if (intermediates.length > 0) {
    orderParts.push('Titular (leaf): ausente');
  }
  for (const entry of chainOrder) {
    if (entry.role === 'intermediate') {
      orderParts.push(`Intermediário ${entry.orderIndex}: ${entry.name}`);
    }
  }
  const orderSummary =
    orderParts.length > 0 ? orderParts.join(' → ') : 'Nenhum certificado PEM anexado.';

  return {
    ready,
    status,
    statusLabel,
    blockCount,
    leafBlockCount,
    intermediateBlockCount,
    chainOrder,
    orderSummary,
    errors,
    certificatePem: ready ? certificatePem : null,
    intermediatePems: ready ? intermediatePems : [],
  };
}

export type IntermediateFileLike = {
  name: string;
  size: number;
  lastModified?: number;
};

export function mergeIntermediateFiles<T extends IntermediateFileLike>(
  existing: readonly T[],
  incoming: readonly T[],
): T[] {
  const result = [...existing];
  const seen = new Set(
    existing.map(file => `${file.name}::${file.size}::${file.lastModified ?? ''}`),
  );
  for (const file of incoming) {
    const key = `${file.name}::${file.size}::${file.lastModified ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(file);
  }
  return result;
}
