import type { AuditEvent } from './types';

export type AuditActionTone = 'warn' | 'success' | 'info' | 'neutral';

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
