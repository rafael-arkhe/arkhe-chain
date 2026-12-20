import type { AuditEvent } from './types';

export type AuditActionTone = 'warn' | 'success' | 'info' | 'neutral';

export type AuditOrder = 'asc' | 'desc';

export type AuditDatePreset = '24h' | '7d' | '30d';

export type AuditQueryState = {
  q: string;
  actor: string;
  action: string;
  from: string;
  to: string;
  order: AuditOrder;
  page: number;
};

export type AuditDateRange = {
  from: string;
  to: string;
};

export type AuditFilters = {
  search?: string;
  actor?: string;
  action?: string;
  dateStart?: string;
  dateEnd?: string;
};

export type AuditFilterOptions = {
  actors: string[];
  actions: Array<{ value: string; label: string }>;
};

export type AuditResourceLink = {
  href: string | null;
  label: string;
  title: string;
};

export type PaginatedResult<T> = {
  items: T[];
  page: number;
  pageSize: number;
  totalPages: number;
  totalItems: number;
  startIndex: number;
  endIndex: number;
};

export const AUDIT_ACTION_NAMES: Readonly<Record<string, string>>;
export const AUDIT_PAGE_SIZE_OPTIONS: readonly number[];
export const DEFAULT_AUDIT_QUERY_STATE: Readonly<AuditQueryState>;
export const AUDIT_DATE_PRESETS: ReadonlyArray<Readonly<{ id: AuditDatePreset; label: string }>>;

export function parseAuditQueryParams(
  searchParams?: URLSearchParams | string | { get(name: string): string | null } | null,
): AuditQueryState;
export function buildAuditQueryParams(state?: Partial<AuditQueryState> | null): URLSearchParams;
export function resolveAuditDatePreset(preset: AuditDatePreset, now?: Date | string | number): AuditDateRange;

export function getAuditActionLabel(action: string | null | undefined): string;
export function getAuditActionTone(action: string | null | undefined): AuditActionTone;
export function isDocumentResourceId(documentId: string | null | undefined): documentId is string;
export function formatAuditResource(documentId: string | null | undefined): AuditResourceLink;
export function deriveAuditFilterOptions(rows?: AuditEvent[]): AuditFilterOptions;
export function filterAuditRows(rows?: AuditEvent[], filters?: AuditFilters, newestFirst?: boolean): AuditEvent[];
export function paginateRows<T>(rows?: T[], requestedPage?: number, pageSize?: number): PaginatedResult<T>;
export function escapeCsvCell(value: unknown): string;
export function buildAuditCsv(rows?: AuditEvent[]): string;
export function buildAuditJson(rows?: AuditEvent[], exportedAt?: string): string;
export function triggerBlobDownload(content: string, mimeType: string, filename: string, env?: typeof globalThis): boolean;
