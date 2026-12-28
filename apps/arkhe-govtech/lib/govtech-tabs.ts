import {
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  triggerBlobDownload,
  type BlobDownloadContent,
  type TriggerBlobDownloadOptions,
} from '@arkhe/offline-web-policy/blob-download';

export const GOVTECH_TABS = [
  'overview',
  'cases',
  'queue',
  'execution',
  'policies',
  'evidence',
  'connectors',
  'pilot',
  'verify',
] as const;

export type GovTechTab = (typeof GOVTECH_TABS)[number];

export const DEFAULT_GOVTECH_TAB: GovTechTab = 'overview';

export const DEFAULT_GOVTECH_FILTER_ALL = 'all';

export const GOVTECH_CASE_STATUSES = [
  'draft',
  'review',
  'revalidation_required',
  'authorized',
  'executed',
  'rejected',
] as const;

export type GovTechCaseStatus = (typeof GOVTECH_CASE_STATUSES)[number];
export type GovTechStatusFilter = typeof DEFAULT_GOVTECH_FILTER_ALL | GovTechCaseStatus;

export const GOV_QUEUE_STAGES = [
  'review',
  'revalidation_required',
  'authorized',
  'rejected',
] as const;

export type GovQueueStage = (typeof GOV_QUEUE_STAGES)[number];

export function groupGovCasesByStage<TCase extends { status: string }>(
  cases: readonly TCase[],
): Record<GovQueueStage, TCase[]> {
  const grouped: Record<GovQueueStage, TCase[]> = {
    review: [],
    revalidation_required: [],
    authorized: [],
    rejected: [],
  };

  for (const item of cases) {
    switch (item.status) {
      case 'review':
        grouped.review.push(item);
        break;
      case 'revalidation_required':
        grouped.revalidation_required.push(item);
        break;
      case 'authorized':
        grouped.authorized.push(item);
        break;
      case 'rejected':
        grouped.rejected.push(item);
        break;
      default:
        break;
    }
  }

  return grouped;
}

export type GovQueueCaseLike = {
  id: string;
  title: string;
  reference: string;
  agency: string;
  status: string;
};

export type GovQueueAgencyLike = {
  id: string;
  name?: string;
  short: string;
};

export type GovQueueFilterInput = {
  query?: string | null;
  agency?: string | null;
};

export type GovQueueGroupedResult<
  TCase extends GovQueueCaseLike,
  TAgency extends GovQueueAgencyLike = GovQueueAgencyLike,
> = {
  agenciesById: Map<string, TAgency>;
  casesByStage: Map<GovQueueStage, TCase[]>;
  filteredCount: number;
  matchedCount: number;
  queueTotalCount: number;
  normalizedAgency: string;
  normalizedQuery: string;
  hasActiveFilters: boolean;
};

export function groupGovQueueCases<
  TCase extends GovQueueCaseLike,
  TAgency extends GovQueueAgencyLike = GovQueueAgencyLike,
>(
  cases: readonly TCase[],
  agencies: readonly TAgency[],
  filter?: GovQueueFilterInput,
): GovQueueGroupedResult<TCase, TAgency> {
  const agenciesById = new Map<string, TAgency>();
  for (const agencyItem of agencies) {
    if (agencyItem && typeof agencyItem.id === 'string' && agencyItem.id.trim().length > 0) {
      agenciesById.set(agencyItem.id, agencyItem);
    }
  }

  const casesByStage = new Map<GovQueueStage, TCase[]>(
    GOV_QUEUE_STAGES.map(stage => [stage, []]),
  );

  const normalizedQuery =
    typeof filter?.query === 'string' ? filter.query.trim().toLowerCase() : '';
  const rawAgency =
    typeof filter?.agency === 'string' ? filter.agency.trim() : DEFAULT_GOVTECH_FILTER_ALL;
  const normalizedAgency =
    rawAgency.length > 0 ? rawAgency : DEFAULT_GOVTECH_FILTER_ALL;
  const isAllAgencies = normalizedAgency === DEFAULT_GOVTECH_FILTER_ALL;
  // Fail-closed: an unknown agency never widens to 'all' and matches zero cases.
  const isUnknownAgency = !isAllAgencies && !agenciesById.has(normalizedAgency);
  const hasActiveFilters = normalizedQuery.length > 0 || !isAllAgencies;

  let queueTotalCount = 0;
  let matchedCount = 0;

  for (const item of cases) {
    const bucket = casesByStage.get(item.status as GovQueueStage);
    if (!bucket) continue;

    queueTotalCount += 1;

    if (isUnknownAgency) continue;
    if (!isAllAgencies && item.agency !== normalizedAgency) continue;

    if (normalizedQuery.length > 0) {
      const agencyRecord = agenciesById.get(item.agency);
      const haystack = [
        item.title,
        item.reference,
        agencyRecord?.short ?? '',
        agencyRecord?.name ?? '',
        item.agency,
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(normalizedQuery)) continue;
    }

    bucket.push(item);
    matchedCount += 1;
  }

  return {
    agenciesById,
    casesByStage,
    filteredCount: matchedCount,
    matchedCount,
    queueTotalCount,
    normalizedAgency,
    normalizedQuery,
    hasActiveFilters,
  };
}

export type GovTechQueryState = {
  tab: GovTechTab;
  caseId: string | null;
  q: string;
  agency: string;
  status: GovTechStatusFilter;
  evQ: string;
  evAction: string;
  execQ: string;
  queueQ: string;
  queueAgency: string;
};

const VALID_TABS: ReadonlySet<string> = new Set(GOVTECH_TABS);
const VALID_CASE_STATUSES: ReadonlySet<string> = new Set(GOVTECH_CASE_STATUSES);

export type GovTechSearchParamsInput =
  | URLSearchParams
  | Pick<URLSearchParams, 'get'>
  | Record<string, string | string[] | undefined>
  | string
  | null
  | undefined;

export type GovTechCurrentParamsInput =
  | URLSearchParams
  | Pick<URLSearchParams, 'toString'>
  | Record<string, string | string[] | undefined>
  | string
  | null
  | undefined;

export function isGovTechTab(value: unknown): value is GovTechTab {
  return typeof value === 'string' && VALID_TABS.has(value);
}

export function isGovTechCaseStatus(value: unknown): value is GovTechCaseStatus {
  return typeof value === 'string' && VALID_CASE_STATUSES.has(value);
}

export function isGovEvidenceAction(value: unknown): boolean {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(GOV_EVIDENCE_ACTION_LABELS, value);
}

function normalizeQueryString(raw: string): string {
  const queryIndex = raw.indexOf('?');
  if (queryIndex >= 0) return raw.slice(queryIndex + 1);
  if (raw.startsWith('/')) return '';
  return raw;
}

function readSearchParam(
  searchParams: GovTechSearchParamsInput,
  key: string,
): string | null | undefined {
  if (searchParams == null) return undefined;
  if (typeof searchParams === 'string') {
    return new URLSearchParams(normalizeQueryString(searchParams)).get(key);
  }
  if (typeof (searchParams as Pick<URLSearchParams, 'get'>).get === 'function') {
    return (searchParams as Pick<URLSearchParams, 'get'>).get(key);
  }
  const entry = (searchParams as Record<string, string | string[] | undefined>)[key];
  return Array.isArray(entry) ? entry[0] : entry;
}

export function parseGovTechTab(searchParams?: GovTechSearchParamsInput): GovTechTab {
  const raw = readSearchParam(searchParams, 'tab');
  if (typeof raw !== 'string') return DEFAULT_GOVTECH_TAB;
  const candidate = raw.trim();
  return isGovTechTab(candidate) ? candidate : DEFAULT_GOVTECH_TAB;
}

export function parseGovTechQueryState(searchParams?: GovTechSearchParamsInput): GovTechQueryState {
  const tab = parseGovTechTab(searchParams);

  const rawCase = readSearchParam(searchParams, 'case');
  const trimmedCase = typeof rawCase === 'string' ? rawCase.trim() : '';
  const caseId = tab === 'cases' && trimmedCase.length > 0 ? trimmedCase : null;

  const rawQ = readSearchParam(searchParams, 'q');
  const q = typeof rawQ === 'string' && rawQ.trim().length > 0 ? rawQ : '';

  const rawAgency = readSearchParam(searchParams, 'agency');
  const trimmedAgency = typeof rawAgency === 'string' ? rawAgency.trim() : '';
  const agency =
    trimmedAgency.length > 0 && trimmedAgency !== DEFAULT_GOVTECH_FILTER_ALL
      ? trimmedAgency
      : DEFAULT_GOVTECH_FILTER_ALL;

  const rawStatus = readSearchParam(searchParams, 'status');
  const trimmedStatus = typeof rawStatus === 'string' ? rawStatus.trim() : '';
  const status: GovTechStatusFilter = isGovTechCaseStatus(trimmedStatus)
    ? trimmedStatus
    : DEFAULT_GOVTECH_FILTER_ALL;

  const rawEvQ = readSearchParam(searchParams, 'evQ');
  const evQ = typeof rawEvQ === 'string' && rawEvQ.trim().length > 0 ? rawEvQ : '';

  const rawEvAction = readSearchParam(searchParams, 'evAction');
  const trimmedEvAction = typeof rawEvAction === 'string' ? rawEvAction.trim() : '';
  const evAction = isGovEvidenceAction(trimmedEvAction)
    ? trimmedEvAction
    : DEFAULT_GOVTECH_FILTER_ALL;

  const rawExecQ = readSearchParam(searchParams, 'execQ');
  const execQ = typeof rawExecQ === 'string' && rawExecQ.trim().length > 0 ? rawExecQ : '';

  const rawQueueQ = readSearchParam(searchParams, 'queueQ');
  const queueQ = typeof rawQueueQ === 'string' && rawQueueQ.trim().length > 0 ? rawQueueQ : '';

  const rawQueueAgency = readSearchParam(searchParams, 'queueAgency');
  const trimmedQueueAgency = typeof rawQueueAgency === 'string' ? rawQueueAgency.trim() : '';
  const queueAgency =
    trimmedQueueAgency.length > 0 && trimmedQueueAgency !== DEFAULT_GOVTECH_FILTER_ALL
      ? trimmedQueueAgency
      : DEFAULT_GOVTECH_FILTER_ALL;

  return { tab, caseId, q, agency, status, evQ, evAction, execQ, queueQ, queueAgency };
}

function toMutableSearchParams(currentParams?: GovTechCurrentParamsInput): URLSearchParams {
  if (currentParams == null) return new URLSearchParams();
  if (currentParams instanceof URLSearchParams) return new URLSearchParams(currentParams.toString());
  if (typeof currentParams === 'string') return new URLSearchParams(normalizeQueryString(currentParams));
  if (typeof (currentParams as Pick<URLSearchParams, 'toString'>).toString === 'function' && Object.prototype.toString.call(currentParams) !== '[object Object]') {
    return new URLSearchParams((currentParams as Pick<URLSearchParams, 'toString'>).toString());
  }

  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(currentParams as Record<string, string | string[] | undefined>)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') params.append(key, item);
      }
    } else if (typeof value === 'string') {
      params.set(key, value);
    }
  }
  return params;
}

export function buildGovTechUrl(
  tab: GovTechTab | string,
  currentParams?: GovTechCurrentParamsInput,
): string {
  const normalizedTab = isGovTechTab(tab) ? tab : DEFAULT_GOVTECH_TAB;
  const params = toMutableSearchParams(currentParams);

  if (normalizedTab === DEFAULT_GOVTECH_TAB) {
    params.delete('tab');
  } else {
    params.set('tab', normalizedTab);
  }

  const query = params.toString();
  return query ? `/?${query}` : '/';
}

export function buildGovTechQueryUrl(
  state: Partial<GovTechQueryState>,
  currentParams?: GovTechCurrentParamsInput,
): string {
  const params = toMutableSearchParams(currentParams);

  const normalizedTab: GovTechTab =
    state.tab !== undefined
      ? isGovTechTab(state.tab)
        ? state.tab
        : DEFAULT_GOVTECH_TAB
      : parseGovTechTab(params);

  if (normalizedTab === DEFAULT_GOVTECH_TAB) {
    params.delete('tab');
  } else {
    params.set('tab', normalizedTab);
  }

  if (normalizedTab !== 'cases') {
    params.delete('case');
  } else if (state.caseId !== undefined) {
    const trimmedCase = typeof state.caseId === 'string' ? state.caseId.trim() : '';
    if (trimmedCase.length > 0) {
      params.set('case', trimmedCase);
    } else {
      params.delete('case');
    }
  }

  if (state.q !== undefined) {
    if (state.q.trim().length > 0) {
      params.set('q', state.q);
    } else {
      params.delete('q');
    }
  }

  if (state.agency !== undefined) {
    const trimmedAgency = state.agency.trim();
    if (trimmedAgency.length > 0 && trimmedAgency !== DEFAULT_GOVTECH_FILTER_ALL) {
      params.set('agency', trimmedAgency);
    } else {
      params.delete('agency');
    }
  }

  if (state.status !== undefined) {
    const trimmedStatus = state.status.trim();
    if (isGovTechCaseStatus(trimmedStatus)) {
      params.set('status', trimmedStatus);
    } else {
      params.delete('status');
    }
  }

  if (state.evQ !== undefined) {
    if (state.evQ.trim().length > 0) {
      params.set('evQ', state.evQ);
    } else {
      params.delete('evQ');
    }
  }

  if (state.evAction !== undefined) {
    const trimmedEvAction = state.evAction.trim();
    if (isGovEvidenceAction(trimmedEvAction)) {
      params.set('evAction', trimmedEvAction);
    } else {
      params.delete('evAction');
    }
  }

  if (state.execQ !== undefined) {
    if (state.execQ.trim().length > 0) {
      params.set('execQ', state.execQ);
    } else {
      params.delete('execQ');
    }
  }

  if (state.queueQ !== undefined) {
    if (typeof state.queueQ === 'string' && state.queueQ.trim().length > 0) {
      params.set('queueQ', state.queueQ);
    } else {
      params.delete('queueQ');
    }
  }

  if (state.queueAgency !== undefined) {
    const trimmedQueueAgency = typeof state.queueAgency === 'string' ? state.queueAgency.trim() : '';
    if (trimmedQueueAgency.length > 0 && trimmedQueueAgency !== DEFAULT_GOVTECH_FILTER_ALL) {
      params.set('queueAgency', trimmedQueueAgency);
    } else {
      params.delete('queueAgency');
    }
  }

  const query = params.toString();
  return query ? `/?${query}` : '/';
}

export const GOV_MAX_SOURCE_BYTES = 16777216;
export const GOV_MAX_PEM_BYTES = 16384;
export const GOV_MAX_BUNDLE_BYTES = 8 * 1024 * 1024;

export const GOV_EMPTY_SOURCE_ERROR =
  'O arquivo-fonte está vazio. Selecione um documento válido de até 16 MiB.';
export const GOV_EMPTY_PEM_ERROR =
  'O arquivo de chave PEM está vazio. Selecione uma chave válida de até 16 KiB.';
export const GOV_EMPTY_BUNDLE_ERROR =
  'Arquivo JSON vazio. Selecione um pacote de evidências válido.';

/**
 * Contrato de estados, limites e acessibilidade do verificador offline
 * (`public/govtech/offline.html`).
 */
export const OFFLINE_VERIFIER_STATES = [
  'idle',
  'verifying',
  'verified',
  'invalid_input',
  'parse_error',
] as const;

export type OfflineVerifierState = (typeof OFFLINE_VERIFIER_STATES)[number];

export const OFFLINE_VERIFIER_CONTRACT = {
  states: OFFLINE_VERIFIER_STATES,
  minFileBytes: 1,
  maxFileBytes: GOV_MAX_BUNDLE_BYTES,
  statusRole: 'status',
  errorRole: 'alert',
  statusLive: 'polite',
  errorLive: 'assertive',
  busyAttribute: 'aria-busy',
} as const;

export type GovSourceFileInput = {
  size: number;
  arrayBuffer: () => Promise<ArrayBuffer>;
};

export type GovPemFileInput = {
  size: number;
  text: () => Promise<string>;
};

export type GovVerifyBundleFileInput = Pick<File, 'size' | 'text'>;

async function defaultSha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function readGovSourceDigest(
  file: GovSourceFileInput,
  hashBytes: (bytes: ArrayBuffer) => Promise<string> = defaultSha256Hex,
): Promise<string> {
  if (!Number.isFinite(file.size) || file.size <= 0) {
    throw new Error(GOV_EMPTY_SOURCE_ERROR);
  }
  if (file.size > GOV_MAX_SOURCE_BYTES) {
    throw new Error('Fonte maior que 16 MiB.');
  }
  return hashBytes(await file.arrayBuffer());
}

export async function readGovSigningPem(file: GovPemFileInput): Promise<string> {
  if (!Number.isFinite(file.size) || file.size <= 0) {
    throw new Error(GOV_EMPTY_PEM_ERROR);
  }
  if (file.size > GOV_MAX_PEM_BYTES) {
    throw new Error('Arquivo de chave muito grande.');
  }
  return file.text();
}

export async function readGovVerifyBundle(
  file: GovVerifyBundleFileInput,
): Promise<Record<string, unknown>> {
  if (!Number.isFinite(file.size) || file.size <= 0) {
    throw new Error(GOV_EMPTY_BUNDLE_ERROR);
  }
  if (file.size > GOV_MAX_BUNDLE_BYTES) {
    throw new Error('Arquivo maior que 8 MiB.');
  }
  const raw = await file.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Pacote JSON inválido.');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Pacote de evidências inválido: o arquivo JSON deve conter um objeto na raiz.');
  }
  return parsed as Record<string, unknown>;
}

export type GovVerifyState = {
  bundle: unknown;
  checkpoint: string;
  verification: string;
};

export function createEmptyGovVerifyState(): GovVerifyState {
  return {
    bundle: null,
    checkpoint: '',
    verification: '',
  };
}

export function hasGovVerifyStateContent(state?: Partial<GovVerifyState> | null): boolean {
  if (!state) return false;
  if (state.bundle != null) return true;
  if (typeof state.checkpoint === 'string' && state.checkpoint.trim().length > 0) return true;
  if (typeof state.verification === 'string' && state.verification.trim().length > 0) return true;
  return false;
}

export function canClearGovVerifyState(
  state: Partial<GovVerifyState> | null | undefined,
  busy: boolean,
): boolean {
  if (busy) return false;
  return hasGovVerifyStateContent(state);
}

export function formatGovVerifySummary(
  verification: string,
  checkpoint?: string | null,
): string {
  const summary = typeof verification === 'string' ? verification.trim() : '';
  if (!summary) return '';
  const normalizedCheckpoint = typeof checkpoint === 'string' ? checkpoint.trim() : '';
  return normalizedCheckpoint
    ? `${summary}\nCheckpoint SHA-256: ${normalizedCheckpoint}`
    : summary;
}

export type GovEvidenceEventLike = {
  seq: number;
  hash: string;
  event: {
    at: string;
    action: string;
    actor: string;
    caseId?: string | null;
    status?: string;
  };
};

export type GovEvidenceFilterState = {
  q: string;
  action: string;
};

export const GOV_EVIDENCE_ACTION_LABELS: Readonly<Record<string, string>> = {
  created: 'Proposta registrada',
  submit: 'Enviada para revisão',
  approve: 'Autorização assinada',
  execute: 'Execução local concluída',
  reject: 'Proposta rejeitada',
  'policy-updated': 'Política atualizada',
  'emergency-stop': 'Parada atualizada',
  'authorization-invalidated': 'Autorização invalidada por política',
  resubmit: 'Nova revisão solicitada',
  'pilot-updated': 'Plano de piloto atualizado',
};

export function filterGovEvidenceEvents<T extends GovEvidenceEventLike>(
  events: readonly T[],
  filter?: Partial<GovEvidenceFilterState>,
): T[] {
  const query = typeof filter?.q === 'string' ? filter.q.trim().toLowerCase() : '';
  const rawAction = typeof filter?.action === 'string' ? filter.action.trim() : DEFAULT_GOVTECH_FILTER_ALL;
  const action = rawAction.length > 0 ? rawAction : DEFAULT_GOVTECH_FILTER_ALL;

  return events.filter(item => {
    if (action !== DEFAULT_GOVTECH_FILTER_ALL && item.event.action !== action) {
      return false;
    }
    if (!query) return true;
    const haystack = [
      item.event.actor,
      item.event.action,
      item.hash,
      item.event.caseId ?? '',
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(query);
  });
}

const CSV_FORMULA_PREFIX_RE = /^(?:[\t\r]|[\s\t\r]*[=+\-@])/;

function sanitizeGovCsvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const safe = CSV_FORMULA_PREFIX_RE.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

export function formatGovEvidenceCsv(events: readonly GovEvidenceEventLike[]): string {
  const header = ['seq', 'at', 'action', 'actor', 'caseId', 'status', 'hash'].join(',');
  const rows = events.map(item =>
    [
      item.seq,
      item.event.at,
      item.event.action,
      item.event.actor,
      item.event.caseId ?? '',
      item.event.status ?? '',
      item.hash,
    ]
      .map(sanitizeGovCsvCell)
      .join(','),
  );
  return [header, ...rows].join('\n');
}

export type GovExecutionReceiptLike = {
  operationId: string;
  caseId: string;
  target: string;
  total: number;
  at: string;
  externalEffect: boolean;
};

export type GovExecutionCaseTitleLike = {
  id: string;
  title: string;
};

export function filterGovExecutionReceipts<
  TReceipt extends GovExecutionReceiptLike,
  TCase extends GovExecutionCaseTitleLike = GovExecutionCaseTitleLike,
>(
  receipts: readonly TReceipt[],
  query?: string | null,
  casesById?: ReadonlyMap<string, TCase> | null,
): TReceipt[] {
  const normalizedQuery = typeof query === 'string' ? query.trim().toLowerCase() : '';
  if (!normalizedQuery) return receipts.slice();

  return receipts.filter(item => {
    const caseTitle = casesById?.get(item.caseId)?.title ?? '';
    const haystack = [item.operationId, item.caseId, caseTitle, item.target, item.at]
      .join(' ')
      .toLowerCase();
    return haystack.includes(normalizedQuery);
  });
}

export function formatGovExecutionCsv<
  TCase extends GovExecutionCaseTitleLike = GovExecutionCaseTitleLike,
>(
  receipts: readonly GovExecutionReceiptLike[],
  casesById?: ReadonlyMap<string, TCase> | null,
): string {
  const header = ['operationId', 'caseId', 'caseTitle', 'target', 'total', 'at', 'externalEffect'].join(',');
  const rows = receipts.map(item => {
    const caseTitle =
      casesById?.get(item.caseId)?.title ||
      (item.caseId ? `Processo ${item.caseId.slice(0, 8)}` : '');
    return [
      item.operationId,
      item.caseId,
      caseTitle,
      item.target,
      item.total,
      item.at,
      item.externalEffect,
    ]
      .map(sanitizeGovCsvCell)
      .join(',');
  });
  return [header, ...rows].join('\n');
}

export type GovCaseCsvItemLike = {
  amount: number;
};

export type GovCaseCsvLike = {
  id: string;
  reference: string;
  title: string;
  agency: string;
  kind: string;
  status: string;
  revision?: number;
  createdAt?: string;
  items?: readonly GovCaseCsvItemLike[];
};

export type GovCaseAgencyLookupValue = string | { short?: string; name?: string };
export type GovCaseKindLookupValue = string | { name?: string; target?: string };

function resolveAgencyLabel(
  agencyId: string,
  agenciesById?: ReadonlyMap<string, GovCaseAgencyLookupValue> | null,
): string {
  const entry = agenciesById?.get(agencyId);
  if (typeof entry === 'string') return entry || agencyId;
  if (entry && typeof entry === 'object') {
    return entry.short || entry.name || agencyId;
  }
  return agencyId;
}

function resolveKindLabel(
  kindId: string,
  kindsById?: ReadonlyMap<string, GovCaseKindLookupValue> | null,
): string {
  const entry = kindsById?.get(kindId);
  if (typeof entry === 'string') return entry || kindId;
  if (entry && typeof entry === 'object') {
    return entry.name || kindId;
  }
  return kindId;
}

export function formatGovCasesCsv(
  cases: readonly GovCaseCsvLike[],
  agenciesById?: ReadonlyMap<string, GovCaseAgencyLookupValue> | null,
  kindsById?: ReadonlyMap<string, GovCaseKindLookupValue> | null,
): string {
  const header = ['id', 'reference', 'title', 'agency', 'kind', 'status', 'total', 'revision', 'createdAt'].join(',');
  const rows: string[] = new Array(cases.length);
  for (let idx = 0; idx < cases.length; idx += 1) {
    const item = cases[idx];
    let total = 0;
    if (Array.isArray(item.items)) {
      for (const line of item.items) {
        if (typeof line?.amount === 'number' && Number.isFinite(line.amount)) {
          total += line.amount;
        }
      }
    }
    rows[idx] = [
      item.id,
      item.reference,
      item.title,
      resolveAgencyLabel(item.agency, agenciesById),
      resolveKindLabel(item.kind, kindsById),
      item.status,
      total,
      item.revision ?? '',
      item.createdAt ?? '',
    ]
      .map(sanitizeGovCsvCell)
      .join(',');
  }
  return [header, ...rows].join('\n');
}

export type GovMetricsCaseLike = {
  status: string;
};

export type GovMetricsReceiptLike = {
  total?: number;
  externalEffect?: boolean;
};

export type GovMetricsSummary = {
  totalCases: number;
  draft: number;
  review: number;
  revalidationRequired: number;
  authorized: number;
  executed: number;
  rejected: number;
  receiptCount: number;
  receiptTotal: number;
  externalEffect: number;
};

export function summarizeGovMetrics(
  cases: readonly GovMetricsCaseLike[],
  receipts: readonly GovMetricsReceiptLike[] = [],
): GovMetricsSummary {
  let draft = 0;
  let review = 0;
  let revalidationRequired = 0;
  let authorized = 0;
  let executed = 0;
  let rejected = 0;

  for (const item of cases) {
    switch (item.status) {
      case 'draft':
        draft += 1;
        break;
      case 'review':
        review += 1;
        break;
      case 'revalidation_required':
        revalidationRequired += 1;
        break;
      case 'authorized':
        authorized += 1;
        break;
      case 'executed':
        executed += 1;
        break;
      case 'rejected':
        rejected += 1;
        break;
      default:
        break;
    }
  }

  let receiptTotal = 0;
  let externalEffect = 0;
  for (const receipt of receipts) {
    if (typeof receipt.total === 'number' && Number.isFinite(receipt.total)) {
      receiptTotal += receipt.total;
    }
    if (receipt.externalEffect === true) {
      externalEffect += 1;
    }
  }

  return {
    totalCases: cases.length,
    draft,
    review,
    revalidationRequired,
    authorized,
    executed,
    rejected,
    receiptCount: receipts.length,
    receiptTotal,
    externalEffect,
  };
}

export const DEFAULT_GOV_BLOB_REVOKE_DELAY_MS = DEFAULT_BLOB_REVOKE_DELAY_MS;

export const GOV_BLOB_EXPORT_UNAVAILABLE_ERROR =
  'Não foi possível exportar o arquivo neste navegador.';

export type GovBlobDownloadOptions = TriggerBlobDownloadOptions;

export type GovBlobExportResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: string };

export type GovBlobExportOptions = GovBlobDownloadOptions & {
  readonly successMessage?: string;
  readonly errorMessage?: string;
  readonly onSuccess?: (message: string) => void;
  readonly onError?: (error: string) => void;
};

export function triggerGovBlobDownload(
  blob: Blob,
  filename: string,
  options?: GovBlobDownloadOptions,
): boolean {
  const hasOptions = options && ('env' in options || 'revokeDelayMs' in options);
  return triggerBlobDownload(blob, blob.type, filename, hasOptions ? options : undefined);
}

export function exportGovBlobWithFeedback(
  content: BlobDownloadContent,
  mimeType: string,
  filename: string,
  options?: GovBlobExportOptions,
): GovBlobExportResult {
  const hasDownloadOptions =
    options !== undefined &&
    (options.env !== undefined || options.revokeDelayMs !== undefined);
  const downloadOptions: GovBlobDownloadOptions | undefined = hasDownloadOptions
    ? {
        ...(options.env !== undefined ? { env: options.env } : {}),
        ...(options.revokeDelayMs !== undefined
          ? { revokeDelayMs: options.revokeDelayMs }
          : {}),
      }
    : undefined;

  const fallbackError =
    typeof options?.errorMessage === 'string' && options.errorMessage.trim().length > 0
      ? options.errorMessage.trim()
      : GOV_BLOB_EXPORT_UNAVAILABLE_ERROR;

  let triggered = false;
  try {
    triggered = triggerBlobDownload(content, mimeType, filename, downloadOptions);
  } catch {
    options?.onError?.(fallbackError);
    return { ok: false, error: fallbackError };
  }

  if (!triggered) {
    options?.onError?.(fallbackError);
    return { ok: false, error: fallbackError };
  }

  if (typeof options?.successMessage === 'string' && options.successMessage.trim().length > 0) {
    options.onSuccess?.(options.successMessage);
  }
  return { ok: true };
}

export const GOV_CASE_DRAFT_STORAGE_KEY = 'arkhe-govtech:draft:new-case:v1';
export const GOV_CASE_DRAFT_DEBOUNCE_MS = 500;
export const GOV_CASE_MAX_ITEMS = 256;

export type GovCaseDraftItem = {
  label: string;
  amount: string;
};

export type GovCaseDraftItemInput = {
  label?: string | null;
  amount?: string | null;
};

export type GovCaseDraft = {
  title: string;
  reference: string;
  agency: string;
  kind: string;
  body: string;
  source: string;
  items: GovCaseDraftItem[];
  updatedAt: string;
};

export type GovCaseDraftInput = {
  title?: string | null;
  reference?: string | null;
  body?: string | null;
  source?: string | null;
  sourceDigest?: string | null;
  items?: readonly GovCaseDraftItemInput[] | null;
  agency?: string | null;
  initialAgency?: string | null;
  kind?: string | null;
  initialKind?: string | null;
};

export interface GovCaseDraftStorageLike {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
  removeItem: (key: string) => void;
}

export type GovCaseDraftReadOptions = {
  validAgencies?: readonly string[];
  validKinds?: readonly string[];
  defaultAgency?: string;
  defaultKind?: string;
};

export interface GovSaveShortcutEventLike {
  readonly key: string;
  readonly ctrlKey?: boolean;
  readonly metaKey?: boolean;
  readonly shiftKey?: boolean;
  readonly altKey?: boolean;
}

function hasNonEmptyText(value: unknown): boolean {
  return typeof value === 'string' && value.trim().length > 0;
}

function resolveGovCaseDraftStorage(
  storage?: GovCaseDraftStorageLike | null,
): GovCaseDraftStorageLike | null {
  if (storage !== undefined) return storage;
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function createEmptyGovCaseDraftItem(): GovCaseDraftItem {
  return { label: '', amount: '' };
}

function normalizeGovCaseDraftItemsForWrite(
  items: readonly GovCaseDraftItemInput[] | null | undefined,
): GovCaseDraftItem[] {
  if (!Array.isArray(items) || items.length === 0) {
    return [createEmptyGovCaseDraftItem()];
  }
  const normalized = items.slice(0, GOV_CASE_MAX_ITEMS).map(item => {
    const record = item && typeof item === 'object' ? (item as Partial<GovCaseDraftItemInput>) : {};
    return {
      label: typeof record.label === 'string' ? record.label : String(record.label ?? ''),
      amount: typeof record.amount === 'string' ? record.amount : String(record.amount ?? ''),
    };
  });
  return normalized.length > 0 ? normalized : [createEmptyGovCaseDraftItem()];
}

export function clearGovCaseDraft(storage?: GovCaseDraftStorageLike | null): void {
  const target = resolveGovCaseDraftStorage(storage);
  if (!target) return;
  try {
    target.removeItem(GOV_CASE_DRAFT_STORAGE_KEY);
  } catch {
    // Ignore storage removal errors in restricted browsing contexts.
  }
}

export function readGovCaseDraft(
  storage?: GovCaseDraftStorageLike | null,
  options?: GovCaseDraftReadOptions,
): GovCaseDraft | null {
  const target = resolveGovCaseDraftStorage(storage);
  if (!target) return null;

  let raw: string | null = null;
  try {
    raw = target.getItem(GOV_CASE_DRAFT_STORAGE_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    clearGovCaseDraft(target);
    return null;
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    clearGovCaseDraft(target);
    return null;
  }

  const record = parsed as Record<string, unknown>;
  if (!Array.isArray(record.items)) {
    clearGovCaseDraft(target);
    return null;
  }

  const hasRecognizedField =
    typeof record.title === 'string' ||
    typeof record.reference === 'string' ||
    typeof record.agency === 'string' ||
    typeof record.kind === 'string' ||
    typeof record.body === 'string' ||
    typeof record.source === 'string';
  if (!hasRecognizedField) {
    clearGovCaseDraft(target);
    return null;
  }

  if (record.updatedAt !== undefined && typeof record.updatedAt !== 'string') {
    clearGovCaseDraft(target);
    return null;
  }

  const rawItems = record.items.slice(0, GOV_CASE_MAX_ITEMS);
  const parsedItems: GovCaseDraftItem[] = [];
  for (const entry of rawItems) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      continue;
    }
    const itemRecord = entry as Record<string, unknown>;
    parsedItems.push({
      label: typeof itemRecord.label === 'string' ? itemRecord.label : '',
      amount: typeof itemRecord.amount === 'string' ? itemRecord.amount : '',
    });
  }

  if (rawItems.length > 0 && parsedItems.length === 0) {
    clearGovCaseDraft(target);
    return null;
  }

  const items = parsedItems.length > 0 ? parsedItems : [createEmptyGovCaseDraftItem()];

  const rawAgency = typeof record.agency === 'string' ? record.agency : '';
  const agency =
    options?.validAgencies && options.validAgencies.length > 0
      ? options.validAgencies.includes(rawAgency)
        ? rawAgency
        : (options.defaultAgency ?? options.validAgencies[0])
      : rawAgency;

  const rawKind = typeof record.kind === 'string' ? record.kind : '';
  const kind =
    options?.validKinds && options.validKinds.length > 0
      ? options.validKinds.includes(rawKind)
        ? rawKind
        : (options.defaultKind ?? options.validKinds[0])
      : rawKind;

  return {
    title: typeof record.title === 'string' ? record.title : '',
    reference: typeof record.reference === 'string' ? record.reference : '',
    agency,
    kind,
    body: typeof record.body === 'string' ? record.body : '',
    source: typeof record.source === 'string' ? record.source : '',
    items,
    updatedAt: typeof record.updatedAt === 'string' ? record.updatedAt : '',
  };
}

export function writeGovCaseDraft(
  draft: GovCaseDraftInput,
  storage?: GovCaseDraftStorageLike | null,
  now: () => Date = () => new Date(),
): GovCaseDraft | null {
  const target = resolveGovCaseDraftStorage(storage);
  if (!target) return null;

  const payload: GovCaseDraft = {
    title: typeof draft.title === 'string' ? draft.title : String(draft.title ?? ''),
    reference: typeof draft.reference === 'string' ? draft.reference : String(draft.reference ?? ''),
    agency: typeof draft.agency === 'string' ? draft.agency : String(draft.agency ?? ''),
    kind: typeof draft.kind === 'string' ? draft.kind : String(draft.kind ?? ''),
    body: typeof draft.body === 'string' ? draft.body : String(draft.body ?? ''),
    source: typeof draft.source === 'string' ? draft.source : String(draft.source ?? ''),
    items: normalizeGovCaseDraftItemsForWrite(draft.items),
    updatedAt: now().toISOString(),
  };

  try {
    target.setItem(GOV_CASE_DRAFT_STORAGE_KEY, JSON.stringify(payload));
    return payload;
  } catch {
    return null;
  }
}

export function hasGovCaseDraftContent(draft?: GovCaseDraftInput | null): boolean {
  if (!draft) return false;
  if (
    hasNonEmptyText(draft.title) ||
    hasNonEmptyText(draft.reference) ||
    hasNonEmptyText(draft.body) ||
    hasNonEmptyText(draft.source) ||
    hasNonEmptyText(draft.sourceDigest)
  ) {
    return true;
  }
  if (Array.isArray(draft.items)) {
    if (draft.items.length > 1) return true;
    if (draft.items.some(item => hasNonEmptyText(item?.label) || hasNonEmptyText(item?.amount))) {
      return true;
    }
  }
  if (
    draft.initialAgency !== undefined &&
    draft.agency !== undefined &&
    (draft.agency ?? '') !== (draft.initialAgency ?? '')
  ) {
    return true;
  }
  if (
    draft.initialKind !== undefined &&
    draft.kind !== undefined &&
    (draft.kind ?? '') !== (draft.initialKind ?? '')
  ) {
    return true;
  }
  return false;
}

export function isGovSaveShortcut(event: GovSaveShortcutEventLike): boolean {
  return Boolean(
    (event.ctrlKey || event.metaKey) &&
      !event.altKey &&
      !event.shiftKey &&
      typeof event.key === 'string' &&
      event.key.toLowerCase() === 's',
  );
}

export type GovVerifyStateInput = {
  bundle?: unknown;
  checkpoint?: string | null;
  verification?: string | null;
  error?: string | null;
  success?: string | null;
};

export function hasGovVerifyState(state?: GovVerifyStateInput | null): boolean {
  if (!state) return false;
  return Boolean(
    state.bundle != null ||
      hasNonEmptyText(state.checkpoint) ||
      hasNonEmptyText(state.verification) ||
      hasNonEmptyText(state.error) ||
      hasNonEmptyText(state.success),
  );
}

export function formatGovDraftSavedTime(updatedAt: string): string {
  const parsed = new Date(updatedAt);
  if (Number.isNaN(parsed.getTime())) return '';
  return parsed.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

export const GOV_CASE_CURSOR_MAX_PAGES = 20;

export type GovCaseCursorPage<TCase extends { id: string }> = {
  cases: readonly TCase[];
  nextCursor: string | null;
};

export type ResolveCaseByCursorOptions<TCase extends { id: string }> = {
  caseId: string;
  loadedCases: readonly TCase[];
  nextCursor: string | null;
  fetchPage: (cursor: string) => Promise<GovCaseCursorPage<TCase>>;
  maxPages?: number;
};

export type ResolveCaseByCursorResult<TCase extends { id: string }> =
  | {
      status: 'found';
      item: TCase;
      loadedCases: TCase[];
      nextCursor: string | null;
      pagesFetched: number;
    }
  | {
      status: 'not_found';
      item: null;
      loadedCases: TCase[];
      nextCursor: string | null;
      pagesFetched: number;
    }
  | {
      status: 'page_limit_reached';
      item: null;
      loadedCases: TCase[];
      nextCursor: string | null;
      pagesFetched: number;
    };

export async function resolveCaseByCursor<TCase extends { id: string }>({
  caseId,
  loadedCases,
  nextCursor,
  fetchPage,
  maxPages = GOV_CASE_CURSOR_MAX_PAGES,
}: ResolveCaseByCursorOptions<TCase>): Promise<ResolveCaseByCursorResult<TCase>> {
  const mergedCases = [...loadedCases];
  const targetId = typeof caseId === 'string' ? caseId.trim() : '';
  if (!targetId) {
    return {
      status: 'not_found',
      item: null,
      loadedCases: mergedCases,
      nextCursor,
      pagesFetched: 0,
    };
  }

  const existing = mergedCases.find(item => item.id === targetId);
  if (existing) {
    return {
      status: 'found',
      item: existing,
      loadedCases: mergedCases,
      nextCursor,
      pagesFetched: 0,
    };
  }

  const effectiveMaxPages =
    Number.isSafeInteger(maxPages) && maxPages >= 1 ? maxPages : 0;
  const seenIds = new Set(mergedCases.map(item => item.id));
  const visitedCursors = new Set<string>();
  let cursor = nextCursor;
  let pagesFetched = 0;

  while (cursor !== null) {
    if (pagesFetched >= effectiveMaxPages || visitedCursors.has(cursor)) {
      return {
        status: 'page_limit_reached',
        item: null,
        loadedCases: mergedCases,
        nextCursor: cursor,
        pagesFetched,
      };
    }

    visitedCursors.add(cursor);
    const page = await fetchPage(cursor);
    pagesFetched += 1;

    let found: TCase | undefined;
    for (const item of page.cases) {
      if (!seenIds.has(item.id)) {
        seenIds.add(item.id);
        mergedCases.push(item);
      }
      if (item.id === targetId) {
        found = item;
      }
    }

    cursor = page.nextCursor ?? null;

    if (found) {
      return {
        status: 'found',
        item: found,
        loadedCases: mergedCases,
        nextCursor: cursor,
        pagesFetched,
      };
    }
  }

  return {
    status: 'not_found',
    item: null,
    loadedCases: mergedCases,
    nextCursor: null,
    pagesFetched,
  };
}

export const GOV_SELECTED_CASE_ERROR_FALLBACK = 'Não foi possível carregar o processo.';

export type GovTechSelectedCaseViewState<T = unknown> =
  | { kind: 'idle' }
  | { kind: 'found'; item: T }
  | { kind: 'loading' }
  | { kind: 'not_found' }
  | { kind: 'error'; message: string };

export type ResolveGovTechSelectedCaseStateInput<T> = {
  hasData: boolean;
  tab: GovTechTab | string;
  selected: string | null | undefined;
  cachedCase: T | null | undefined;
  fetchedCase: T | null | undefined;
  isPending: boolean;
  isError: boolean;
  error?: unknown;
  formatError?: (cause: unknown, fallback: string) => string;
  fallbackMessage?: string;
};

export function isGovTechNotFoundError(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  return (error as { status?: unknown }).status === 404;
}

function defaultFormatSelectedCaseError(cause: unknown, fallback: string): string {
  if (cause instanceof Error && cause.message.trim()) {
    return cause.message.trim();
  }
  if (typeof cause === 'string' && cause.trim()) {
    return cause.trim();
  }
  return fallback;
}

export function resolveGovTechSelectedCaseState<T>({
  hasData,
  tab,
  selected,
  cachedCase,
  fetchedCase,
  isPending,
  isError,
  error,
  formatError,
  fallbackMessage = GOV_SELECTED_CASE_ERROR_FALLBACK,
}: ResolveGovTechSelectedCaseStateInput<T>): GovTechSelectedCaseViewState<T> {
  if (!hasData || tab !== 'cases' || typeof selected !== 'string' || !selected.trim()) {
    return { kind: 'idle' };
  }

  const resolvedItem = cachedCase ?? fetchedCase ?? null;
  if (resolvedItem != null) {
    return { kind: 'found', item: resolvedItem };
  }

  if (isError) {
    if (isGovTechNotFoundError(error)) {
      return { kind: 'not_found' };
    }
    const safeFallback =
      typeof fallbackMessage === 'string' && fallbackMessage.trim()
        ? fallbackMessage.trim()
        : GOV_SELECTED_CASE_ERROR_FALLBACK;
    const message = formatError
      ? formatError(error, safeFallback)
      : defaultFormatSelectedCaseError(error, safeFallback);
    return { kind: 'error', message };
  }

  if (isPending) {
    return { kind: 'loading' };
  }

  return { kind: 'idle' };
}

