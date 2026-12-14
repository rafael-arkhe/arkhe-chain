'use client';
import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  ArrowDownUp,
  Braces,
  ChevronDown,
  Download,
  ExternalLink,
  Fingerprint,
  Search,
  Table,
  Terminal,
  X,
} from 'lucide-react';
import { api } from '@/lib/client';
import { AUDIT_ACTION_LABELS, auditActionLabel } from '@/lib/audit-labels.mjs';
import type { AuditEvent, AuditResponse } from '@/lib/types';
import { Badge, Digest, Empty, LoadingCards, Notice, PageTitle } from '@/components/ui';

const actionNames: Record<string, string> = AUDIT_ACTION_LABELS;

type ExportFormat = 'csv' | 'json' | 'jsonl';

function actionTone(action: string): 'warning' | 'success' | 'danger' | 'info' {
  if (action === 'request_changes' || action === 'anchor-intent' || action === 'native-draft-pending') {
    return 'warning';
  }
  if (
    action === 'approve' ||
    action === 'published' ||
    action === 'credential-approved' ||
    action === 'development_approved' ||
    action === 'account-recovered' ||
    action === 'evaluation_promote' ||
    action === 'native-draft-recorded' ||
    action === 'enterprise-profile-confirmed'
  ) {
    return 'success';
  }
  if (
    action === 'credential-rejected' ||
    action === 'credential-invitation-revoked' ||
    action === 'account-revoked' ||
    action === 'api-key-revoked' ||
    action === 'development_rejected' ||
    action === 'evaluation_rollback'
  ) {
    return 'danger';
  }
  return 'info';
}

function resolveResource(documentId: string | null | undefined): { href: string | null; label: string; title: string } {
  if (!documentId) {
    return { href: null, label: 'Sistema', title: 'Evento sem documento associado' };
  }
  if (documentId.startsWith('evaluation:')) {
    return { href: '/avaliacoes', label: `Avaliação ${documentId.slice(11, 19)}…`, title: documentId };
  }
  if (documentId.startsWith('development:')) {
    return { href: '/desenvolvimento', label: `Execução ${documentId.slice(12, 20)}…`, title: documentId };
  }
  if (documentId.startsWith('credential:')) {
    return { href: '/credenciais', label: `Credencial ${documentId.slice(11, 19)}…`, title: documentId };
  }
  if (documentId.startsWith('account:')) {
    return { href: '/equipe', label: `Conta ${documentId.slice(8, 16)}…`, title: documentId };
  }
  if (documentId.startsWith('api-key:')) {
    return { href: '/credenciais', label: `Chave ${documentId.slice(8, 16)}…`, title: documentId };
  }
  return {
    href: '/documentos/' + documentId,
    label: `Abrir ${documentId.slice(0, 8)}…`,
    title: documentId,
  };
}

function parseDownloadFilename(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="([^"]+)"/.exec(header);
  return match?.[1] || fallback;
}

export default function Audit() {
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [actor, setActor] = useState('all');
  const [action, setAction] = useState('all');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [order, setOrder] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);

  const [exportOpen, setExportOpen] = useState(false);
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [exportError, setExportError] = useState('');
  const exportWrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 220);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    if (!exportOpen) return;
    function handleOutside(event: MouseEvent) {
      if (exportWrapRef.current && !exportWrapRef.current.contains(event.target as Node)) {
        setExportOpen(false);
      }
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setExportOpen(false);
      }
    }
    window.addEventListener('mousedown', handleOutside);
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [exportOpen]);

  const filterParams = useMemo(() => {
    const params = new URLSearchParams();
    if (debouncedSearch) params.set('q', debouncedSearch);
    if (actor !== 'all') params.set('actor', actor);
    if (action !== 'all') params.set('action', action);
    if (fromDate) params.set('from', fromDate);
    if (toDate) params.set('to', toDate);
    params.set('order', order);
    return params;
  }, [debouncedSearch, actor, action, fromDate, toDate, order]);

  const queryParams = useMemo(() => {
    const params = new URLSearchParams(filterParams);
    params.set('page', String(page));
    params.set('pageSize', String(pageSize));
    return params.toString();
  }, [filterParams, page, pageSize]);

  const auditQuery = useQuery({
    queryKey: ['audit', queryParams],
    queryFn: () => api<AuditResponse>(`audit?${queryParams}`),
    placeholderData: keepPreviousData,
  });

  const data = auditQuery.data;
  const rows: AuditEvent[] = data?.events ?? [];
  const total = data?.total ?? 0;
  const currentPage = data?.page ?? page;
  const totalPages = data?.totalPages ?? 1;
  const startRow = total === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const endRow = total === 0 ? 0 : Math.min(total, startRow + rows.length - 1);

  const hasFilters = Boolean(debouncedSearch || actor !== 'all' || action !== 'all' || fromDate || toDate);

  const actorOptions = data?.facets.actors ?? [];
  const actionOptions = useMemo(() => {
    const seen = new Set<string>(data?.facets.actions ?? []);
    if (action !== 'all') seen.add(action);
    return [...seen].sort((a, b) => auditActionLabel(a).localeCompare(auditActionLabel(b), 'pt-BR'));
  }, [data?.facets.actions, action]);

  const verdict = data ? (data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE';

  function resetFilters() {
    setSearchInput('');
    setDebouncedSearch('');
    setActor('all');
    setAction('all');
    setFromDate('');
    setToDate('');
    setPage(1);
    setExportError('');
  }

  async function handleExport(format: ExportFormat) {
    setExportOpen(false);
    setExportError('');
    setExporting(format);
    try {
      const params = new URLSearchParams(filterParams);
      params.set('format', format);
      const response = await fetch(`/api/audit/export?${params.toString()}`, {
        cache: 'no-store',
        credentials: 'same-origin',
      });
      if (!response.ok) {
        let message = 'Não foi possível exportar a trilha de auditoria.';
        try {
          const err = await response.json();
          if (err?.error) message = err.error;
        } catch {
          // keep default Portuguese error message
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const filename = parseDownloadFilename(
        response.headers.get('content-disposition'),
        `arkhe-audit.${format}`,
      );
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Não foi possível exportar a trilha de auditoria.');
    } finally {
      setExporting(null);
    }
  }

  return (
    <>
      <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria">
        <Badge verdict={verdict}>Cadeia local</Badge>
      </PageTitle>

      <div className="summary-grid">
        <div>
          <small>EVENTOS REGISTRADOS</small>
          <strong>{data ? data.summary.totalEvents : '—'}</strong>
        </div>
        <div>
          <small>DOCUMENTOS NA TRILHA</small>
          <strong>{data ? data.summary.distinctDocuments : '—'}</strong>
        </div>
        <div>
          <small>ÚLTIMO REGISTRO</small>
          <strong className="summary-text">
            {data?.summary.latestAt
              ? new Date(data.summary.latestAt).toLocaleString('pt-BR')
              : 'Nenhum evento'}
          </strong>
        </div>
      </div>

      <details className="panel audit-scope">
        <summary>
          <Fingerprint size={17} />
          O que esta trilha comprova?
        </summary>
        <p>
          Os eventos da aplicação são encadeados por BLAKE3 e não podem ser editados por ela. A
          conferência avalia a integridade da cadeia local.
        </p>
        <p>
          Esta trilha não representa admissão no WormGraph. Sem raiz externa confiável, a
          verificação não detecta a remoção do final da cadeia.
        </p>
      </details>

      <section aria-label="Filtros e exportação da trilha" className="panel audit-toolbar">
        <div className="audit-toolbar-row">
          <div className="audit-search-wrap">
            <Search size={16} className="audit-search-icon" aria-hidden="true" />
            <input
              type="text"
              aria-label="Filtrar eventos"
              placeholder="Buscar responsável, ação, documento ou número…"
              value={searchInput}
              onChange={event => setSearchInput(event.target.value)}
            />
            {searchInput ? (
              <button
                type="button"
                className="audit-search-clear"
                aria-label="Limpar busca"
                onClick={() => {
                  setSearchInput('');
                  setDebouncedSearch('');
                  setPage(1);
                }}
              >
                <X size={14} />
              </button>
            ) : null}
          </div>

          <select
            aria-label="Filtrar por responsável"
            className="audit-select"
            value={actor}
            onChange={event => {
              setActor(event.target.value);
              setPage(1);
            }}
          >
            <option value="all">Responsável: Todos</option>
            {actorOptions.map(item => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>

          <select
            aria-label="Filtrar por ação"
            className="audit-select"
            value={action}
            onChange={event => {
              setAction(event.target.value);
              setPage(1);
            }}
          >
            <option value="all">Ação: Todas</option>
            {actionOptions.map(item => (
              <option key={item} value={item}>
                {actionNames[item] || item}
              </option>
            ))}
          </select>

          <div className="audit-date-group">
            <label className="audit-date-field">
              <span>De</span>
              <input
                type="date"
                aria-label="Data inicial"
                value={fromDate}
                onChange={event => {
                  setFromDate(event.target.value);
                  setPage(1);
                }}
              />
            </label>
            <label className="audit-date-field">
              <span>Até</span>
              <input
                type="date"
                aria-label="Data final"
                value={toDate}
                onChange={event => {
                  setToDate(event.target.value);
                  setPage(1);
                }}
              />
            </label>
          </div>

          <button
            type="button"
            className="audit-sort-btn"
            onClick={() => {
              setOrder(current => (current === 'desc' ? 'asc' : 'desc'));
              setPage(1);
            }}
          >
            <ArrowDownUp size={15} aria-hidden="true" />
            {order === 'desc' ? 'Mais recentes primeiro' : 'Mais antigos primeiro'}
          </button>

          {hasFilters ? (
            <button type="button" className="audit-clear-btn" onClick={resetFilters}>
              <X size={14} aria-hidden="true" />
              Limpar filtros
            </button>
          ) : null}

          <div className="audit-export-wrap" ref={exportWrapRef}>
            <button
              type="button"
              className="audit-export-btn"
              aria-haspopup="menu"
              aria-expanded={exportOpen}
              disabled={exporting !== null || Boolean(auditQuery.error)}
              onClick={() => setExportOpen(open => !open)}
            >
              <Download size={15} aria-hidden="true" />
              <span>{exporting ? `Exportando ${exporting.toUpperCase()}…` : 'Exportar'}</span>
              <ChevronDown size={15} aria-hidden="true" />
            </button>

            {exportOpen ? (
              <div className="audit-export-menu" role="menu" aria-label="Formatos de exportação">
                <button
                  type="button"
                  role="menuitem"
                  className="audit-export-item"
                  onClick={() => void handleExport('csv')}
                >
                  <Table size={16} aria-hidden="true" />
                  <span>CSV (planilha)</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="audit-export-item"
                  onClick={() => void handleExport('json')}
                >
                  <Braces size={16} aria-hidden="true" />
                  <span>JSON (estruturado)</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="audit-export-item"
                  onClick={() => void handleExport('jsonl')}
                >
                  <Terminal size={16} aria-hidden="true" />
                  <span>JSONL (SIEM)</span>
                </button>
              </div>
            ) : null}
          </div>
        </div>
      </section>

      {exportError ? <Notice error>{exportError}</Notice> : null}

      {auditQuery.error ? (
        <Notice error>{auditQuery.error.message}</Notice>
      ) : auditQuery.isPending ? (
        <LoadingCards />
      ) : rows.length > 0 ? (
        <section className="panel audit-table-panel" aria-label="Tabela de eventos de auditoria">
          <div className="table-wrap">
            <table>
              <caption className="sr-only">
                Eventos da aplicação,{' '}
                {order === 'desc' ? 'mais recentes primeiro' : 'mais antigos primeiro'}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Evento</th>
                  <th scope="col">Data e hora</th>
                  <th scope="col">Responsável</th>
                  <th scope="col">Ação</th>
                  <th scope="col">Recurso</th>
                  <th scope="col">Digest do evento</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(row => {
                  const resource = resolveResource(row.event.documentId);
                  const label = actionNames[row.event.action] || row.event.action;
                  return (
                    <tr key={row.seq}>
                      <td className="mono">#{row.seq}</td>
                      <td className="audit-time">
                        {new Date(row.event.at).toLocaleString('pt-BR')}
                      </td>
                      <td>{row.event.actor}</td>
                      <td>
                        <span className={`audit-action-pill tone-${actionTone(row.event.action)}`}>
                          {label}
                        </span>
                      </td>
                      <td>
                        {resource.href ? (
                          <Link
                            href={resource.href}
                            title={resource.title}
                            className="audit-resource-link"
                          >
                            <span>{resource.label}</span>
                            <ExternalLink size={13} aria-hidden="true" />
                          </Link>
                        ) : (
                          <span className="audit-resource-system" title={resource.title}>
                            {resource.label}
                          </span>
                        )}
                      </td>
                      <td>
                        <Digest value={row.hash} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="audit-pagination">
            <span aria-live="polite">
              Mostrando {startRow}–{endRow} de {total} {total === 1 ? 'evento' : 'eventos'}
            </span>
            <div className="audit-pagination-controls">
              <select
                aria-label="Eventos por página"
                className="audit-page-size"
                value={pageSize}
                onChange={event => {
                  setPageSize(Number(event.target.value));
                  setPage(1);
                }}
              >
                <option value={25}>25 por página</option>
                <option value={50}>50 por página</option>
                <option value={100}>100 por página</option>
              </select>
              <div className="audit-page-nav">
                <button
                  type="button"
                  className="audit-page-btn"
                  disabled={currentPage <= 1}
                  onClick={() => setPage(p => Math.max(1, p - 1))}
                >
                  Anterior
                </button>
                <span className="audit-page-indicator">
                  Página {currentPage} de {totalPages}
                </span>
                <button
                  type="button"
                  className="audit-page-btn"
                  disabled={currentPage >= totalPages}
                  onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                >
                  Próxima
                </button>
              </div>
            </div>
          </div>
        </section>
      ) : (
        <Empty
          title={
            hasFilters
              ? 'Nenhum evento encontrado'
              : 'Sua trilha começa com o primeiro documento'
          }
        >
          <p>
            {hasFilters
              ? 'Tente ajustar o responsável, ação, período ou termo de busca.'
              : 'As ações de criação, revisão e aprovação aparecerão aqui automaticamente.'}
          </p>
          {hasFilters ? (
            <button type="button" className="button secondary" onClick={resetFilters}>
              Limpar filtros
            </button>
          ) : (
            <Link className="button secondary" href="/documentos">
              Abrir biblioteca
            </Link>
          )}
        </Empty>
      )}
    </>
  );
}
