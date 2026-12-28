import type { Preview } from '../../arkhe-intra/lib/enterprise-types';
import type { Document } from '../../arkhe-intra/lib/types';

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

export const PREVIEW_HASH_COPY_ERROR_FALLBACK =
  'Não foi possível copiar o SHA-256 para a área de transferência.';

export function resolvePreviewHashCopyValue(hash?: string | null): string {
  if (typeof hash !== 'string') return '';
  const trimmed = hash.trim();
  return trimmed.length > 0 ? trimmed : '';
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

export const MAX_PROFILES_SEARCH_QUERY_LENGTH = 120;

function normalizeProfilesSearchParam(value: string | null | undefined): string {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, MAX_PROFILES_SEARCH_QUERY_LENGTH).trim();
}

export function parseProfilesSearchQuery(
  searchParams: Pick<URLSearchParams, 'get'>,
): string {
  return normalizeProfilesSearchParam(searchParams.get('q'));
}

export function buildProfilesSearchHref(
  pathname: string,
  currentSearchParams: URLSearchParams,
  nextQuery: string,
): string {
  const basePath = typeof pathname === 'string' && pathname.trim() ? pathname.trim() : '/perfis';
  const params = new URLSearchParams(currentSearchParams.toString());
  const normalized = normalizeProfilesSearchParam(nextQuery);
  if (normalized) {
    params.set('q', normalized);
  } else {
    params.delete('q');
  }
  const serialized = params.toString();
  return serialized ? `${basePath}?${serialized}` : basePath;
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

export type EvidenceDialogViewState = 'loading' | 'error' | 'ready';

export type EvidenceDialogQueryState = {
  isPending: boolean;
  isFetching: boolean;
  isError: boolean;
};

export function resolveEvidenceDialogViewState({
  isPending,
  isFetching,
  isError,
}: EvidenceDialogQueryState): EvidenceDialogViewState {
  if (isPending || isFetching) {
    return 'loading';
  }
  if (isError && !isFetching) {
    return 'error';
  }
  return 'ready';
}

function normalizeEvidenceJsonValue(value: unknown, ancestors: WeakSet<object>): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (ancestors.has(value)) {
    throw new TypeError('Circular reference in evidence payload');
  }
  ancestors.add(value);
  try {
    if (typeof (value as { toJSON?: unknown }).toJSON === 'function') {
      return normalizeEvidenceJsonValue(
        (value as { toJSON: () => unknown }).toJSON(),
        ancestors,
      );
    }
    if (Array.isArray(value)) {
      return value.map(item => normalizeEvidenceJsonValue(item, ancestors));
    }
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = normalizeEvidenceJsonValue(record[key], ancestors);
    }
    return sorted;
  } finally {
    ancestors.delete(value);
  }
}

export function formatEvidenceJson(data: unknown): string | null {
  if (data === null || data === undefined) {
    return null;
  }
  try {
    const normalized = normalizeEvidenceJsonValue(data, new WeakSet<object>());
    const serialized = JSON.stringify(normalized, null, 2);
    return typeof serialized === 'string' ? serialized : null;
  } catch {
    return null;
  }
}

export const ENTERPRISE_DASHBOARD_ERROR_FALLBACK =
  'Não foi possível carregar o painel corporativo.';

export type EnterpriseDashboardViewState = 'loading' | 'error' | 'empty' | 'ready';

export type EnterpriseDashboardQueryState = {
  isPending: boolean;
  isError: boolean;
  isFetching?: boolean;
  data?: { documents?: readonly unknown[] | null } | null;
};

export function resolveEnterpriseDashboardViewState({
  isPending,
  isError,
  data,
}: EnterpriseDashboardQueryState): EnterpriseDashboardViewState {
  if (isPending && !data) {
    return 'loading';
  }
  if (isError && !data) {
    return 'error';
  }
  if (!data) {
    return 'loading';
  }
  const documents = Array.isArray(data.documents) ? data.documents : [];
  return documents.length === 0 ? 'empty' : 'ready';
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
        : 'Cadeia PEM inválida: corrija antes de assinar o challenge';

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
  return mergeIntermediatePems(existing, incoming);
}

export const MAX_REPRESENTATION_CERT_PEM_BYTES = 65536;
export const MAX_REPRESENTATION_KEY_PEM_BYTES = 2048;
export const MAX_REPRESENTATION_DOCUMENT_BYTES = 20 * 1024 * 1024;
export const REPRESENTATION_ERROR_FALLBACK =
  'Não foi possível concluir a verificação de representação ICP-Brasil.';
export const REPRESENTATION_UNKNOWN_ERROR = REPRESENTATION_ERROR_FALLBACK;

export async function readPemFileDraft(
  file: PemFileLike,
  maxBytes: number = MAX_REPRESENTATION_CERT_PEM_BYTES,
): Promise<PemChainFileDraft> {
  const name = typeof file?.name === 'string' ? file.name : '';
  const sizeBytes = typeof file?.size === 'number' ? file.size : Number.NaN;
  if (
    !file ||
    !Number.isFinite(sizeBytes) ||
    sizeBytes <= 0 ||
    !Number.isFinite(maxBytes) ||
    maxBytes <= 0 ||
    sizeBytes > maxBytes
  ) {
    return { name, sizeBytes, pem: '' };
  }
  try {
    const pem = await file.text();
    return { name, sizeBytes, pem };
  } catch {
    return { name, sizeBytes, pem: '' };
  }
}

export const ENTERPRISE_ERROR_FALLBACK = 'Não foi possível concluir a operação.';

export function formatEnterpriseError(
  cause: unknown,
  fallback: string = ENTERPRISE_ERROR_FALLBACK,
): string {
  const safeFallback =
    typeof fallback === 'string' && fallback.trim()
      ? fallback.trim()
      : ENTERPRISE_ERROR_FALLBACK;
  if (cause instanceof Error && cause.message.trim()) {
    return cause.message.trim();
  }
  if (typeof cause === 'string' && cause.trim()) {
    return cause.trim();
  }
  return safeFallback;
}

export function formatRepresentationError(failure: unknown): string {
  return formatEnterpriseError(failure, REPRESENTATION_ERROR_FALLBACK);
}

export const DEFAULT_ENTERPRISE_CORE_URL = 'http://127.0.0.1:3003';

export type EnterpriseSurfaceUrlsLike = {
  core?: string | null;
};

export function resolveEnterpriseCoreUrl(
  urls?: EnterpriseSurfaceUrlsLike | null,
): string {
  const raw = typeof urls?.core === 'string' ? urls.core.trim().replace(/\/+$/, '') : '';
  return raw.length > 0 ? raw : DEFAULT_ENTERPRISE_CORE_URL;
}

export function indexById<T extends { id: string }>(
  items: readonly T[] | null | undefined,
): Map<string, T> {
  const index = new Map<string, T>();
  if (!items) return index;
  for (const item of items) {
    if (!index.has(item.id)) {
      index.set(item.id, item);
    }
  }
  return index;
}

export const REPRESENTATION_KEY_EMPTY_ERROR =
  'O arquivo de chave PEM está vazio. Selecione uma chave válida de até 2 KiB.';
export const REPRESENTATION_KEY_MAX_BYTES_ERROR = 'Selecione uma chave PEM de até 2 KiB.';
export const REPRESENTATION_KEY_TYPE_ERROR =
  'A chave Ed25519 deve ser um arquivo .pem válido.';
export const REPRESENTATION_KEY_MARKER_ERROR =
  'A chave Ed25519 deve estar em formato PEM PKCS#8 válido (-----BEGIN PRIVATE KEY-----).';

const CERT_ALLOWED_EXTENSIONS = ['.pem', '.crt', '.cer'] as const;
const KEY_ALLOWED_EXTENSIONS = ['.pem'] as const;

const CERT_ALLOWED_MIME_TYPES = new Set([
  '',
  'application/x-pem-file',
  'application/x-x509-ca-cert',
  'application/x-x509-user-cert',
  'application/pkix-cert',
  'text/plain',
  'application/octet-stream',
]);

const KEY_ALLOWED_MIME_TYPES = new Set([
  '',
  'application/x-pem-file',
  'application/pkcs8',
  'text/plain',
  'application/octet-stream',
]);

export type PemFileLike = {
  name?: string;
  type?: string;
  size: number;
  lastModified?: number;
  text: () => Promise<string>;
};

export type IntermediatePemFileLike = Pick<PemFileLike, 'name' | 'size' | 'lastModified'>;

export type ReadPemFileFn = (
  file: PemFileLike | null | undefined,
  maxBytes?: number,
) => Promise<string>;

export type RepresentationDocumentFileLike = {
  size: number;
  arrayBuffer: () => Promise<ArrayBuffer>;
};

export type RepresentationPreFlightInput = {
  certificateFile: PemFileLike | null | undefined;
  intermediateFiles: readonly PemFileLike[];
  keyFile: PemFileLike | null | undefined;
  readPem?: ReadPemFileFn;
};

export type RepresentationPreFlightResult = {
  certificatePem: string;
  intermediatePems: string[];
  keyPem: string;
};

export type RepresentationDocumentDigest = {
  kind: string;
  sha256: string;
};

export type RepresentationChallengePayload = {
  previewHash: string;
  kind: 'ECnpj' | 'PowerOfAttorney';
  capacity: 'administrator' | 'director' | 'attorney';
  documents: RepresentationDocumentDigest[];
};

export type RepresentationRecordPayload = {
  challengeId: string;
  signature: string;
  certificatePem: string;
  intermediatePems: string[];
};

export type RepresentationFlowInput = {
  supported: boolean;
  previewHash: string;
  kind: 'ECnpj' | 'PowerOfAttorney';
  capacity: 'administrator' | 'director' | 'attorney';
  accepted: boolean;
  required: readonly string[];
  files: Readonly<Record<string, RepresentationDocumentFileLike | undefined>>;
  certificateFile: PemFileLike | null | undefined;
  intermediateFiles: readonly PemFileLike[];
  keyFile: PemFileLike | null | undefined;
  readPem?: ReadPemFileFn;
  requestChallenge: (
    payload: RepresentationChallengePayload,
  ) => Promise<{ id: string; statement: string }>;
  signStatement: (keyPem: string, statement: string) => Promise<string>;
  recordRepresentation: (payload: RepresentationRecordPayload) => Promise<{ id: string }>;
  digestDocument?: (file: RepresentationDocumentFileLike) => Promise<string>;
};

function normalizeMediaType(rawType?: string): string {
  if (typeof rawType !== 'string') return '';
  return rawType.split(';')[0].trim().toLowerCase();
}

function hasAllowedExtension(name: string | undefined, allowed: readonly string[]): boolean {
  if (typeof name !== 'string') return true;
  const normalized = name.trim().toLowerCase();
  if (!normalized) return true;
  return allowed.some(ext => normalized.endsWith(ext));
}

function hasValidPemBlock(pem: string, beginMarker: string, endMarker: string): boolean {
  const beginIdx = pem.indexOf(beginMarker);
  if (beginIdx === -1) return false;
  const endIdx = pem.indexOf(endMarker, beginIdx + beginMarker.length);
  if (endIdx === -1) return false;
  const body = pem.slice(beginIdx + beginMarker.length, endIdx).replace(/\s+/g, '');
  return body.length > 0;
}

async function defaultReadValidatedPemFile(
  file: PemFileLike | null | undefined,
  maxBytes = MAX_REPRESENTATION_KEY_PEM_BYTES,
): Promise<string> {
  if (!file || !Number.isFinite(file.size) || file.size < 0 || file.size > maxBytes) {
    throw new Error(REPRESENTATION_KEY_MAX_BYTES_ERROR);
  }
  if (file.size === 0) {
    throw new Error(REPRESENTATION_KEY_EMPTY_ERROR);
  }
  try {
    return await file.text();
  } catch {
    throw new Error(REPRESENTATION_KEY_MAX_BYTES_ERROR);
  }
}

function intermediateFileKey(file: IntermediatePemFileLike): string {
  const name = typeof file.name === 'string' ? file.name.trim() : '';
  const size = typeof file.size === 'number' && Number.isFinite(file.size) ? file.size : 0;
  const modified =
    typeof file.lastModified === 'number' && Number.isFinite(file.lastModified)
      ? file.lastModified
      : '';
  return `${name}\0${size}\0${modified}`;
}

export function mergeIntermediatePems<T extends IntermediatePemFileLike>(
  existing: readonly T[],
  incoming: readonly T[],
): T[] {
  const seen = new Set<string>();
  const merged: T[] = [];
  for (const file of existing) {
    const key = intermediateFileKey(file);
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(file);
  }
  for (const file of incoming) {
    const key = intermediateFileKey(file);
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(file);
  }
  return merged;
}

export async function validateCertificatePemFile(
  file: PemFileLike | null | undefined,
  options: {
    label?: string;
    maxBytes?: number;
    readPem?: ReadPemFileFn;
  } = {},
): Promise<string> {
  const label = options.label ?? 'O certificado ICP-Brasil';
  const maxBytes = options.maxBytes ?? MAX_REPRESENTATION_CERT_PEM_BYTES;
  const readPem = options.readPem ?? defaultReadValidatedPemFile;

  if (!file) {
    throw new Error(`${label} deve estar em formato PEM válido.`);
  }
  if (
    !hasAllowedExtension(file.name, CERT_ALLOWED_EXTENSIONS) ||
    !CERT_ALLOWED_MIME_TYPES.has(normalizeMediaType(file.type))
  ) {
    throw new Error(`${label} deve ser um arquivo PEM (.pem, .crt ou .cer) válido.`);
  }
  if (!Number.isFinite(file.size) || file.size <= 0 || file.size > maxBytes) {
    throw new Error(`${label} PEM deve ter entre 1 byte e 64 KiB.`);
  }
  const pem = (await readPem(file, maxBytes)).trim();
  if (!hasValidPemBlock(pem, '-----BEGIN CERTIFICATE-----', '-----END CERTIFICATE-----')) {
    throw new Error(`${label} deve estar em formato PEM válido.`);
  }
  return pem;
}

export async function validatePrivateKeyPemFile(
  file: PemFileLike | null | undefined,
  options: {
    maxBytes?: number;
    readPem?: ReadPemFileFn;
  } = {},
): Promise<string> {
  const maxBytes = options.maxBytes ?? MAX_REPRESENTATION_KEY_PEM_BYTES;
  const readPem = options.readPem ?? defaultReadValidatedPemFile;

  if (file) {
    if (
      !hasAllowedExtension(file.name, KEY_ALLOWED_EXTENSIONS) ||
      !KEY_ALLOWED_MIME_TYPES.has(normalizeMediaType(file.type))
    ) {
      throw new Error(REPRESENTATION_KEY_TYPE_ERROR);
    }
  }
  const pem = (await readPem(file, maxBytes)).trim();
  if (!hasValidPemBlock(pem, '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----')) {
    throw new Error(REPRESENTATION_KEY_MARKER_ERROR);
  }
  return pem;
}

export async function validateRepresentationPemInputs(
  input: RepresentationPreFlightInput,
): Promise<RepresentationPreFlightResult> {
  const readPem = input.readPem ?? defaultReadValidatedPemFile;
  const certificatePem = await validateCertificatePemFile(input.certificateFile, {
    label: 'O certificado ICP-Brasil',
    readPem,
  });
  const intermediatePems = await Promise.all(
    input.intermediateFiles.map(file =>
      validateCertificatePemFile(file, {
        label: 'Cada certificado intermediário',
        readPem,
      }),
    ),
  );
  const keyPem = await validatePrivateKeyPemFile(input.keyFile, { readPem });
  return { certificatePem, intermediatePems, keyPem };
}

async function defaultDigestDocument(file: RepresentationDocumentFileLike): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export async function executeRepresentationFlow(
  input: RepresentationFlowInput,
): Promise<{ id: string }> {
  if (!input.supported) {
    throw new Error(
      'Os serviços de verificação ICP-Brasil e carimbo de tempo RFC 3161 não estão configurados no servidor.',
    );
  }
  if (
    !input.keyFile ||
    !input.certificateFile ||
    !input.accepted ||
    input.required.some(docKind => !input.files[docKind])
  ) {
    throw new Error(
      'Selecione todos os documentos obrigatórios, o certificado ICP-Brasil (.pem), sua chave Ed25519 e confirme a declaração.',
    );
  }

  // Pré-validação obrigatória de certificado, intermediários e chave PEM antes de chamar /challenge.
  const { certificatePem, intermediatePems, keyPem } = await validateRepresentationPemInputs({
    certificateFile: input.certificateFile,
    intermediateFiles: input.intermediateFiles,
    keyFile: input.keyFile,
    readPem: input.readPem,
  });

  const digestDocument = input.digestDocument ?? defaultDigestDocument;
  const documents = await Promise.all(
    input.required.map(async docKind => {
      const docFile = input.files[docKind]!;
      if (
        !Number.isFinite(docFile.size) ||
        docFile.size <= 0 ||
        docFile.size > MAX_REPRESENTATION_DOCUMENT_BYTES
      ) {
        throw new Error('Cada documento deve ter entre 1 byte e 20 MiB.');
      }
      return {
        kind: docKind,
        sha256: await digestDocument(docFile),
      };
    }),
  );

  const challenge = await input.requestChallenge({
    previewHash: input.previewHash,
    kind: input.kind,
    capacity: input.capacity,
    documents,
  });
  const signature = await input.signStatement(keyPem, challenge.statement);
  return input.recordRepresentation({
    challengeId: challenge.id,
    signature,
    certificatePem,
    intermediatePems,
  });
}

export type PersonaFocusRow = {
  readonly label: string;
  readonly detail: string;
  readonly href: string;
};

export type DocumentsDeepLinkFilter = {
  readonly state?: Document['state'];
  readonly dept?: string;
};

const PERSONA_FOCUS_STATE_ENTRIES: ReadonlyArray<readonly [string, string]> = [
  ['draft', 'Rascunho'],
  ['review', 'Em revisão'],
  ['reviewed', 'Revisado'],
  ['changes_requested', 'Ajustes solicitados'],
  ['approved', 'Aprovado'],
  ['anchoring', 'Reconciliação pendente'],
  ['published', 'Publicado'],
];

const VALID_PERSONA_FOCUS_STATES: ReadonlySet<string> = new Set(
  PERSONA_FOCUS_STATE_ENTRIES.map(([state]) => state),
);

const VALID_DEEP_LINK_STATES: ReadonlySet<string> = new Set([
  ...VALID_PERSONA_FOCUS_STATES,
  'submitted',
]);

const MAX_EXECUTIVE_FOCUS_DEPARTMENTS = 6;

function normalizeCoreUrl(coreUrl: string): string {
  if (typeof coreUrl !== 'string') return '';
  return coreUrl.trim().replace(/\/+$/, '');
}

export function buildDocumentsDeepLink(
  coreUrl: string,
  filter?: DocumentsDeepLinkFilter | null,
): string {
  const basePath = `${normalizeCoreUrl(coreUrl)}/documentos`;
  if (!filter || typeof filter !== 'object') {
    return basePath;
  }

  const params = new URLSearchParams();
  const normalizedState = typeof filter.state === 'string' ? filter.state.trim() : '';
  if (normalizedState && VALID_DEEP_LINK_STATES.has(normalizedState)) {
    params.set('state', normalizedState);
  }

  const normalizedDept = typeof filter.dept === 'string' ? filter.dept.trim() : '';
  if (normalizedDept) {
    params.set('dept', normalizedDept);
  }

  const query = params.toString();
  return query ? `${basePath}?${query}` : basePath;
}

export type EnterpriseMetricKey = 'pending' | 'published' | 'documents';

export type EnterpriseMetricCountsLike = {
  readonly pending?: number | null;
  readonly published?: number | null;
  readonly documents?: number | null;
};

export type EnterpriseMetricCard = {
  readonly key: EnterpriseMetricKey;
  readonly label: string;
  readonly value: number | null;
  readonly displayValue: string;
  readonly href: string;
  readonly ariaLabel: string;
};

const ENTERPRISE_METRIC_SLOTS: ReadonlyArray<{
  readonly key: EnterpriseMetricKey;
  readonly fallbackLabel: string;
  readonly filter?: DocumentsDeepLinkFilter;
  readonly ariaAction: string;
}> = [
  {
    key: 'pending',
    fallbackLabel: 'Pendências de revisão',
    filter: { state: 'submitted' },
    ariaAction: 'Abrir documentos pendentes de revisão',
  },
  {
    key: 'published',
    fallbackLabel: 'Documentos publicados',
    filter: { state: 'published' },
    ariaAction: 'Abrir documentos publicados',
  },
  {
    key: 'documents',
    fallbackLabel: 'Total de documentos',
    ariaAction: 'Abrir biblioteca completa de documentos',
  },
];

const METRIC_UNAVAILABLE_DISPLAY = '-';

function resolveSafeMetricCoreUrl(coreUrl?: string | null): string {
  const resolved = resolveEnterpriseCoreUrl({ core: coreUrl });
  return /^https?:\/\/.+/i.test(resolved) ? resolved : DEFAULT_ENTERPRISE_CORE_URL;
}

export function buildEnterpriseMetricCards(
  widgets: readonly string[] | null | undefined,
  counts: EnterpriseMetricCountsLike | null | undefined,
  coreUrl?: string | null,
): EnterpriseMetricCard[] {
  if (!Array.isArray(widgets) || widgets.length === 0) {
    return [];
  }

  const safeCoreUrl = resolveSafeMetricCoreUrl(coreUrl);
  const count = Math.min(widgets.length, ENTERPRISE_METRIC_SLOTS.length);
  const cards: EnterpriseMetricCard[] = [];

  for (let index = 0; index < count; index += 1) {
    const slot = ENTERPRISE_METRIC_SLOTS[index];
    const rawLabel = widgets[index];
    const label =
      typeof rawLabel === 'string' && rawLabel.trim().length > 0
        ? rawLabel.trim()
        : slot.fallbackLabel;
    const rawValue = counts?.[slot.key];
    const value =
      typeof rawValue === 'number' && Number.isFinite(rawValue) && rawValue >= 0
        ? rawValue
        : null;
    const displayValue = value !== null ? String(value) : METRIC_UNAVAILABLE_DISPLAY;
    const href = buildDocumentsDeepLink(safeCoreUrl, slot.filter);
    const ariaLabel =
      value !== null
        ? `${label}: ${displayValue}. ${slot.ariaAction}`
        : `${label}: indisponível. ${slot.ariaAction}`;

    cards.push({
      key: slot.key,
      label,
      value,
      displayValue,
      href,
      ariaLabel,
    });
  }

  return cards;
}

export function buildFinanceFocusRows(
  docs: readonly Pick<Document, 'state'>[],
  coreUrl: string,
): PersonaFocusRow[] {
  const countsByState = new Map<Document['state'], number>();
  for (const doc of docs) {
    if (typeof doc?.state !== 'string' || !VALID_PERSONA_FOCUS_STATES.has(doc.state)) {
      continue;
    }
    countsByState.set(doc.state, (countsByState.get(doc.state) ?? 0) + 1);
  }

  return PERSONA_FOCUS_STATE_ENTRIES.map(([state, label]) => ({
    label,
    detail: `${countsByState.get(state) ?? 0} documento(s)`,
    href: buildDocumentsDeepLink(coreUrl, { state }),
  }));
}

export function buildExecutiveFocusRows(
  docs: readonly Pick<Document, 'department' | 'state'>[],
  coreUrl: string,
): PersonaFocusRow[] {
  const statsByDepartment = new Map<string, { total: number; published: number }>();
  for (const doc of docs) {
    const department = typeof doc?.department === 'string' ? doc.department.trim() : '';
    if (!department) continue;
    const isPublished = doc.state === 'published';
    const current = statsByDepartment.get(department);
    if (current) {
      current.total += 1;
      if (isPublished) current.published += 1;
    } else {
      statsByDepartment.set(department, {
        total: 1,
        published: isPublished ? 1 : 0,
      });
    }
  }

  const rows: PersonaFocusRow[] = [];
  for (const [department, stats] of statsByDepartment) {
    if (rows.length >= MAX_EXECUTIVE_FOCUS_DEPARTMENTS) break;
    rows.push({
      label: department,
      detail: `${stats.published} publicado(s) / ${stats.total} documento(s)`,
      href: buildDocumentsDeepLink(coreUrl, { dept: department }),
    });
  }
  return rows;
}

export const DEFAULT_SHORT_DIGEST_LENGTH = 20;

export function formatShortDigest(
  digest?: string | null,
  maxLength: number = DEFAULT_SHORT_DIGEST_LENGTH,
): string {
  if (typeof digest !== 'string') return '';
  const normalized = digest.trim();
  if (normalized.length === 0) return '';
  const limit = Number.isInteger(maxLength) && maxLength > 0 ? maxLength : DEFAULT_SHORT_DIGEST_LENGTH;
  if (normalized.length <= limit) return normalized;
  return `${normalized.slice(0, limit)}…`;
}