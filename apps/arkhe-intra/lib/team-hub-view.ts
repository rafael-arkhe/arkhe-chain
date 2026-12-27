export type TeamHubTab = 'members' | 'invitations' | 'activations';
export type TeamMemberRoleFilter = 'all' | 'owner' | 'author' | 'reviewer';
export type TeamMemberStatusFilter = 'all' | 'active' | 'revoked';
export type TeamInvitationRoleFilter = 'all' | 'author' | 'reviewer';
export type TeamInvitationStatusFilter = 'all' | 'pending' | 'consumed' | 'revoked' | 'expired';

export interface TeamHubQueryState {
  tab: TeamHubTab;
  q: string;
  role: TeamMemberRoleFilter;
  status: TeamMemberStatusFilter;
  page: number;
  iq: string;
  irole: TeamInvitationRoleFilter;
  istatus: TeamInvitationStatusFilter;
  ipage: number;
}

export interface TeamMemberCsvRow {
  name: string;
  email: string;
  role: string;
  status: string;
  fingerprint: string;
}

export interface SearchParamsLike {
  get(name: string): string | null;
}

export const TEAM_HUB_TABS: readonly TeamHubTab[] = Object.freeze([
  'members',
  'invitations',
  'activations',
]);

const VALID_TABS = new Set<string>(TEAM_HUB_TABS);
const VALID_ROLES = new Set<string>(['all', 'owner', 'author', 'reviewer']);
const VALID_STATUSES = new Set<string>(['all', 'active', 'revoked']);
const VALID_INVITATION_ROLES = new Set<string>(['all', 'author', 'reviewer']);
const VALID_INVITATION_STATUSES = new Set<string>([
  'all',
  'pending',
  'consumed',
  'revoked',
  'expired',
]);
const MAX_TEAM_HUB_PAGE = 10000;

export const DEFAULT_TEAM_HUB_QUERY: Readonly<TeamHubQueryState> = Object.freeze({
  tab: 'members',
  q: '',
  role: 'all',
  status: 'all',
  page: 1,
  iq: '',
  irole: 'all',
  istatus: 'all',
  ipage: 1,
});

function sanitizeTab(raw: unknown): TeamHubTab {
  if (typeof raw !== 'string') return DEFAULT_TEAM_HUB_QUERY.tab;
  const normalized = raw.trim().toLowerCase();
  return VALID_TABS.has(normalized)
    ? (normalized as TeamHubTab)
    : DEFAULT_TEAM_HUB_QUERY.tab;
}

function sanitizeRole(raw: unknown): TeamMemberRoleFilter {
  if (typeof raw !== 'string') return DEFAULT_TEAM_HUB_QUERY.role;
  const normalized = raw.trim().toLowerCase();
  return VALID_ROLES.has(normalized)
    ? (normalized as TeamMemberRoleFilter)
    : DEFAULT_TEAM_HUB_QUERY.role;
}

function sanitizeStatus(raw: unknown): TeamMemberStatusFilter {
  if (typeof raw !== 'string') return DEFAULT_TEAM_HUB_QUERY.status;
  const normalized = raw.trim().toLowerCase();
  return VALID_STATUSES.has(normalized)
    ? (normalized as TeamMemberStatusFilter)
    : DEFAULT_TEAM_HUB_QUERY.status;
}

function sanitizeInviteRole(raw: unknown): TeamInvitationRoleFilter {
  if (typeof raw !== 'string') return DEFAULT_TEAM_HUB_QUERY.irole;
  const normalized = raw.trim().toLowerCase();
  return VALID_INVITATION_ROLES.has(normalized)
    ? (normalized as TeamInvitationRoleFilter)
    : DEFAULT_TEAM_HUB_QUERY.irole;
}

function sanitizeInviteStatus(raw: unknown): TeamInvitationStatusFilter {
  if (typeof raw !== 'string') return DEFAULT_TEAM_HUB_QUERY.istatus;
  const normalized = raw.trim().toLowerCase();
  return VALID_INVITATION_STATUSES.has(normalized)
    ? (normalized as TeamInvitationStatusFilter)
    : DEFAULT_TEAM_HUB_QUERY.istatus;
}

function sanitizeQueryText(raw: unknown): string {
  return typeof raw === 'string' ? raw.trim() : '';
}

function sanitizePage(raw: unknown): number {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw >= 1 && raw <= MAX_TEAM_HUB_PAGE ? raw : 1;
  }
  if (typeof raw !== 'string') return 1;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return 1;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= MAX_TEAM_HUB_PAGE
    ? parsed
    : 1;
}

function normalizeQueryState(input?: Partial<TeamHubQueryState> | null): TeamHubQueryState {
  if (!input || typeof input !== 'object') {
    return { ...DEFAULT_TEAM_HUB_QUERY };
  }
  return {
    tab: sanitizeTab(input.tab),
    q: sanitizeQueryText(input.q),
    role: sanitizeRole(input.role),
    status: sanitizeStatus(input.status),
    page: sanitizePage(input.page),
    iq: sanitizeQueryText(input.iq),
    irole: sanitizeInviteRole(input.irole),
    istatus: sanitizeInviteStatus(input.istatus),
    ipage: sanitizePage(input.ipage),
  };
}

export function hasActiveMemberFilters(
  state?: Partial<TeamHubQueryState> | null,
): boolean {
  const normalized = normalizeQueryState(state);
  return (
    normalized.q.length > 0 ||
    normalized.role !== DEFAULT_TEAM_HUB_QUERY.role ||
    normalized.status !== DEFAULT_TEAM_HUB_QUERY.status
  );
}

export function hasActiveInviteFilters(
  state?: Partial<TeamHubQueryState> | null,
): boolean {
  const normalized = normalizeQueryState(state);
  return (
    normalized.iq.length > 0 ||
    normalized.irole !== DEFAULT_TEAM_HUB_QUERY.irole ||
    normalized.istatus !== DEFAULT_TEAM_HUB_QUERY.istatus
  );
}

export function partitionActivationRequests<T extends { status: string }>(
  requests?: readonly T[] | null,
): { pending: T[]; decided: T[] } {
  const pending: T[] = [];
  const decided: T[] = [];
  if (!Array.isArray(requests)) {
    return { pending, decided };
  }
  for (const request of requests) {
    if (request.status === 'pending') {
      pending.push(request);
    } else {
      decided.push(request);
    }
  }
  return { pending, decided };
}

export function parseTeamHubQuery(
  input?: SearchParamsLike | string | null,
): TeamHubQueryState {
  if (!input) {
    return { ...DEFAULT_TEAM_HUB_QUERY };
  }
  let params: SearchParamsLike;
  if (typeof input === 'string') {
    params = new URLSearchParams(input);
  } else if (typeof input.get === 'function') {
    params = input;
  } else {
    return { ...DEFAULT_TEAM_HUB_QUERY };
  }

  return {
    tab: sanitizeTab(params.get('tab')),
    q: sanitizeQueryText(params.get('q')),
    role: sanitizeRole(params.get('role')),
    status: sanitizeStatus(params.get('status')),
    page: sanitizePage(params.get('page')),
    iq: sanitizeQueryText(params.get('iq')),
    irole: sanitizeInviteRole(params.get('irole')),
    istatus: sanitizeInviteStatus(params.get('istatus')),
    ipage: sanitizePage(params.get('ipage')),
  };
}

export function applyTeamHubFilterChange(
  current: Partial<TeamHubQueryState> | null | undefined,
  patch: Partial<TeamHubQueryState>,
): TeamHubQueryState {
  const prev = normalizeQueryState(current);
  const next = normalizeQueryState({ ...prev, ...patch });
  const memberFilterChanged =
    next.q !== prev.q || next.role !== prev.role || next.status !== prev.status;
  const inviteFilterChanged =
    next.iq !== prev.iq || next.irole !== prev.irole || next.istatus !== prev.istatus;

  if (memberFilterChanged) {
    next.page = 1;
  }
  if (inviteFilterChanged) {
    next.ipage = 1;
  }

  return next;
}

export function serializeTeamHubQuery(
  state?: Partial<TeamHubQueryState> | null,
  previous?: Partial<TeamHubQueryState> | null,
): string {
  const normalized = normalizeQueryState(state);
  if (previous) {
    const prev = normalizeQueryState(previous);
    const memberFilterChanged =
      normalized.q !== prev.q ||
      normalized.role !== prev.role ||
      normalized.status !== prev.status;
    const inviteFilterChanged =
      normalized.iq !== prev.iq ||
      normalized.irole !== prev.irole ||
      normalized.istatus !== prev.istatus;
    if (memberFilterChanged) {
      normalized.page = 1;
    }
    if (inviteFilterChanged) {
      normalized.ipage = 1;
    }
  }

  const params = new URLSearchParams();
  if (normalized.tab !== DEFAULT_TEAM_HUB_QUERY.tab) {
    params.set('tab', normalized.tab);
  }
  if (normalized.q) {
    params.set('q', normalized.q);
  }
  if (normalized.role !== DEFAULT_TEAM_HUB_QUERY.role) {
    params.set('role', normalized.role);
  }
  if (normalized.status !== DEFAULT_TEAM_HUB_QUERY.status) {
    params.set('status', normalized.status);
  }
  if (normalized.page > 1) {
    params.set('page', String(normalized.page));
  }
  if (normalized.iq) {
    params.set('iq', normalized.iq);
  }
  if (normalized.irole !== DEFAULT_TEAM_HUB_QUERY.irole) {
    params.set('irole', normalized.irole);
  }
  if (normalized.istatus !== DEFAULT_TEAM_HUB_QUERY.istatus) {
    params.set('istatus', normalized.istatus);
  }
  if (normalized.ipage > 1) {
    params.set('ipage', String(normalized.ipage));
  }

  return params.toString();
}

const FORMULA_TRIGGER_RE = /^[\t\r ]*[=+\-@]|^[\t\r]/;

function escapeCsvCell(value: unknown): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (FORMULA_TRIGGER_RE.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text) || text.startsWith(' ') || text.endsWith(' ')) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function formatRoleLabel(role: string): string {
  if (role === 'owner') return 'Governança';
  if (role === 'reviewer') return 'Revisão';
  if (role === 'author') return 'Autoria';
  return role;
}

function formatStatusLabel(status: string): string {
  if (status === 'active') return 'Ativa';
  if (status === 'revoked') return 'Revogada';
  return status;
}

export const TEAM_MEMBERS_CSV_HEADERS = Object.freeze([
  'Nome',
  'E-mail',
  'Papel',
  'Status',
  'Impressão digital BLAKE3',
]);

export function formatTeamMembersCsv(
  members: readonly TeamMemberCsvRow[] = [],
): string {
  const lines = [TEAM_MEMBERS_CSV_HEADERS.map(escapeCsvCell).join(',')];

  for (const member of members) {
    const row = [
      member.name ?? '',
      member.email ?? '',
      formatRoleLabel(member.role ?? ''),
      formatStatusLabel(member.status ?? ''),
      member.fingerprint ?? '',
    ];
    lines.push(row.map(escapeCsvCell).join(','));
  }

  return lines.join('\r\n');
}

export const MAX_BULK_CSV_BYTES = 512 * 1024;
const BULK_CSV_READ_ERROR = 'Não foi possível ler o arquivo CSV selecionado.';
const BULK_CSV_EMPTY_ERROR = 'O arquivo CSV selecionado está vazio.';

export interface BulkCsvFileLike {
  size: number;
  text(): Promise<string>;
}

export async function readValidatedBulkCsvFile(
  file: BulkCsvFileLike | null | undefined,
  maxBytes: number = MAX_BULK_CSV_BYTES,
): Promise<string> {
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : MAX_BULK_CSV_BYTES;
  if (!file || !Number.isFinite(file.size) || file.size < 0) {
    throw new Error(BULK_CSV_READ_ERROR);
  }
  if (file.size === 0) {
    throw new Error(BULK_CSV_EMPTY_ERROR);
  }
  if (file.size > effectiveMaxBytes) {
    const limitKiB = Math.max(1, Math.floor(effectiveMaxBytes / 1024));
    throw new Error(
      `O arquivo CSV selecionado excede o limite máximo de ${limitKiB} KiB.`,
    );
  }
  try {
    return await file.text();
  } catch {
    throw new Error(BULK_CSV_READ_ERROR);
  }
}

