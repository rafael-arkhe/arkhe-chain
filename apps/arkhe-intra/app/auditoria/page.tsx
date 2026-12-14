'use client';
import Link from 'next/link';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Search, ArrowDownUp, Fingerprint, Download, Braces } from 'lucide-react';
import { api } from '@/lib/client';
import type { AuditEvent, Dashboard } from '@/lib/types';
import {
  AUDIT_PAGE_SIZE_OPTIONS,
  buildAuditCsv,
  buildAuditJson,
  deriveAuditFilterOptions,
  filterAuditRows,
  formatAuditResource,
  getAuditActionLabel,
  getAuditActionTone,
  isDocumentResourceId,
  paginateRows,
  triggerBlobDownload,
} from '@/lib/audit-client.mjs';
import { PageTitle, Badge, Digest, Empty, Notice, LoadingCards } from '@/components/ui';

export default function Audit() {
  const [search, setSearch] = useState('');
  const [actor, setActor] = useState('');
  const [action, setAction] = useState('');
  const [dateStart, setDateStart] = useState('');
  const [dateEnd, setDateEnd] = useState('');
  const [newestFirst, setNewestFirst] = useState(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);

  const rows = useQuery({ queryKey: ['audit'], queryFn: () => api<AuditEvent[]>('audit') });
  const dashboard = useQuery({ queryKey: ['dashboard', 'status'], queryFn: () => api<Dashboard>('dashboard?mode=status') });

  const allRows = rows.data || [];
  const { actors, actions } = useMemo(() => deriveAuditFilterOptions(allRows), [allRows]);

  const displayed = useMemo(
    () => filterAuditRows(allRows, { search, actor, action, dateStart, dateEnd }, newestFirst),
    [allRows, search, actor, action, dateStart, dateEnd, newestFirst],
  );

  const pagination = useMemo(
    () => paginateRows(displayed, page, pageSize),
    [displayed, page, pageSize],
  );

  const hasActiveFilters = Boolean(search.trim() || actor || action || dateStart || dateEnd);
  const latest = allRows.at(-1);
  const documentCount = useMemo(
    () => (rows.data ? new Set(rows.data.filter(row => isDocumentResourceId(row.event.documentId)).map(row => row.event.documentId)).size : null),
    [rows.data],
  );
  const verdict = dashboard.data ? (dashboard.data.auditIntegrity ? 'PASS' : 'FAIL') : 'INCONCLUSIVE';

  function clearFilters() {
    setSearch('');
    setActor('');
    setAction('');
    setDateStart('');
    setDateEnd('');
    setPage(1);
  }

  function handleExportCsv() {
    const stamp = new Date().toISOString().slice(0, 10);
    triggerBlobDownload(buildAuditCsv(displayed), 'text/csv;charset=utf-8', `arkhe-auditoria-${stamp}.csv`);
  }

  function handleExportJson() {
    const stamp = new Date().toISOString().slice(0, 10);
    triggerBlobDownload(buildAuditJson(displayed), 'application/json;charset=utf-8', `arkhe-auditoria-${stamp}.json`);
  }

  return (
    <>
      <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria">
        <Badge verdict={verdict}>Cadeia local</Badge>
      </PageTitle>

      <div className="summary-grid">
        <div>
          <small>EVENTOS REGISTRADOS</small>
          <strong>{rows.data?.length ?? '—'}</strong>
        </div>
        <div>
          <small>DOCUMENTOS NA TRILHA</small>
          <strong>{documentCount ?? '—'}</strong>
        </div>
        <div>
          <small>ÚLTIMO REGISTRO</small>
          <strong className="summary-text">{latest ? new Date(latest.event.at).toLocaleString('pt-BR') : 'Nenhum evento'}</strong>
        </div>
      </div>

      <details className="panel audit-scope">
        <summary>
          <Fingerprint size={17} />
          O que esta trilha comprova?
        </summary>
        <p>Os eventos da aplicação são encadeados por BLAKE3 e não podem ser editados por ela. A conferência avalia a integridade da cadeia local.</p>
        <p>Esta trilha não representa admissão no WormGraph. Sem raiz externa confiável, a verificação não detecta a remoção do final da cadeia.</p>
      </details>

      <div className="audit-toolbar" role="region" aria-label="Filtros e exportação da auditoria">
        <div className="audit-toolbar-filters">
          <label className="filter">
            <Search size={18} />
            <input
              aria-label="Filtrar eventos"
              placeholder="Buscar evento, recurso ou digest…"
              value={search}
              onChange={event => {
                setSearch(event.target.value);
                setPage(1);
              }}
            />
          </label>

          <select
            aria-label="Responsável"
            className="audit-select"
            value={actor}
            onChange={event => {
              setActor(event.target.value);
              setPage(1);
            }}
          >
            <option value="">Responsável: Todos</option>
            {actors.map(item => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </select>

          <select
            aria-label="Ação"
            className="audit-select"
            value={action}
            onChange={event => {
              setAction(event.target.value);
              setPage(1);
            }}
          >
            <option value="">Todas as ações</option>
            {actions.map(item => (
              <option key={item.value} value={item.value}>
                {item.label}
              </option>
            ))}
          </select>

          <div className="audit-date-range">
            <input
              type="date"
              aria-label="Data inicial"
              className="audit-date-input"
              value={dateStart}
              onChange={event => {
                setDateStart(event.target.value);
                setPage(1);
              }}
            />
            <span className="audit-date-sep">até</span>
            <input
              type="date"
              aria-label="Data final"
              className="audit-date-input"
              value={dateEnd}
              onChange={event => {
                setDateEnd(event.target.value);
                setPage(1);
              }}
            />
          </div>

          <button
            type="button"
            className="audit-clear-btn"
            onClick={clearFilters}
            disabled={!hasActiveFilters}
          >
            Limpar filtros
          </button>
        </div>

        <div className="audit-toolbar-actions">
          <button
            type="button"
            className="button secondary"
            onClick={() => {
              setNewestFirst(value => !value);
              setPage(1);
            }}
          >
            <ArrowDownUp size={15} />
            {newestFirst ? 'Mais recentes primeiro' : 'Mais antigos primeiro'}
          </button>
          <button
            type="button"
            className="button secondary"
            onClick={handleExportCsv}
            disabled={displayed.length === 0}
          >
            <Download size={15} />
            Exportar CSV
          </button>
          <button
            type="button"
            className="button secondary"
            onClick={handleExportJson}
            disabled={displayed.length === 0}
          >
            <Braces size={15} />
            Exportar JSON
          </button>
        </div>
      </div>

      {rows.error ? (
        <Notice error>{rows.error.message}</Notice>
      ) : rows.isPending ? (
        <LoadingCards />
      ) : displayed.length ? (
        <div className="table-wrap panel">
          <table>
            <caption className="sr-only">
              Eventos da aplicação, {newestFirst ? 'mais recentes primeiro' : 'mais antigos primeiro'}
            </caption>
            <thead>
              <tr>
                <th>Evento</th>
                <th>Data e hora</th>
                <th>Responsável</th>
                <th>Ação</th>
                <th>Recurso</th>
                <th>Digest do evento</th>
              </tr>
            </thead>
            <tbody>
              {pagination.items.map(row => {
                const resource = formatAuditResource(row.event.documentId);
                return (
                  <tr key={row.seq}>
                    <td className="mono">#{row.seq}</td>
                    <td className="audit-time">{new Date(row.event.at).toLocaleString('pt-BR')}</td>
                    <td>{row.event.actor}</td>
                    <td className="audit-action">
                      <span className="audit-action-badge" data-tone={getAuditActionTone(row.event.action)}>
                        {getAuditActionLabel(row.event.action)}
                      </span>
                    </td>
                    <td>
                      {resource.href ? (
                        <Link href={resource.href} title={resource.title}>
                          {resource.label}
                        </Link>
                      ) : (
                        <span className="audit-resource-empty" title={resource.title}>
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

          <div className="audit-pagination" aria-live="polite">
            <div>
              Mostrando{' '}
              <strong>
                {pagination.startIndex}–{pagination.endIndex}
              </strong>{' '}
              de <strong>{pagination.totalItems}</strong> {pagination.totalItems === 1 ? 'evento' : 'eventos'}
            </div>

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
                {AUDIT_PAGE_SIZE_OPTIONS.map(size => (
                  <option key={size} value={size}>
                    {size} / página
                  </option>
                ))}
              </select>

              <button
                type="button"
                className="button secondary"
                onClick={() => setPage(current => Math.max(1, current - 1))}
                disabled={pagination.page <= 1}
              >
                Anterior
              </button>

              <span className="audit-page-indicator">
                Página <strong>{pagination.page}</strong> de <strong>{pagination.totalPages}</strong>
              </span>

              <button
                type="button"
                className="button secondary"
                onClick={() => setPage(current => Math.min(pagination.totalPages, current + 1))}
                disabled={pagination.page >= pagination.totalPages}
              >
                Próxima
              </button>
            </div>
          </div>
        </div>
      ) : (
        <Empty title={hasActiveFilters ? 'Nenhum evento encontrado' : 'Sua trilha começa com o primeiro documento'}>
          <p>
            {hasActiveFilters
              ? 'Tente ajustar o responsável, a ação, o período ou o termo buscado.'
              : 'As ações de criação, revisão e aprovação aparecerão aqui automaticamente.'}
          </p>
          {hasActiveFilters ? (
            <button type="button" className="button secondary" onClick={clearFilters}>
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
