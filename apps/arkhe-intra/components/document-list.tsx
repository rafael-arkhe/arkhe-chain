'use client';

import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ArrowUpRight, FileText, Plus, RotateCcw } from 'lucide-react';
import { api } from '@/lib/client';
import {
  DEFAULT_DOCUMENT_LIST_QUERY,
  DOCUMENT_DEPARTMENTS,
  filterDocuments,
  hasActiveDocumentListFilters,
  parseDocumentListQuery,
  serializeDocumentListQuery,
  type DocumentListQueryState,
} from '@/lib/document-drafts';
import type { Dashboard, Document, User } from '@/lib/types';
import { stateNames } from '@/lib/types';
import {
  Badge,
  CopyButton,
  Empty,
  LoadingCards,
  Notice,
  PageTitle,
  SearchFilterField,
} from './ui';

export function DocumentCard({ document }: { document: Document }) {
  return (
    <Link href={'/documentos/' + document.id} className="document-card">
      <div className="card-meta">
        <span className="tag">{document.department}</span>
        <span className="state" data-state={document.state}>
          {stateNames[document.state]}
        </span>
      </div>
      <h3>{document.title}</h3>
      <p>
        {document.body.slice(0, 155)}
        {document.body.length > 155 ? '…' : ''}
      </p>
      <div className="card-bottom">
        <span className="mono">
          {document.digest.slice(0, 8)}… · v{document.revision}
        </span>
        <ArrowUpRight size={16} aria-hidden="true" />
      </div>
    </Link>
  );
}

function DocumentListContent({ legal = false }: { legal?: boolean }) {
  const router = useRouter();
  const pathname = usePathname() || (legal ? '/juridico' : '/documentos');
  const searchParams = useSearchParams();

  const dashboard = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => api<Dashboard>('dashboard'),
  });
  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });

  const currentSearchString = searchParams.toString();
  const queryState = useMemo(
    () => parseDocumentListQuery(searchParams),
    [searchParams],
  );
  const [searchInput, setSearchInput] = useState(queryState.q);
  const latestQueryRef = useRef<DocumentListQueryState>(queryState);
  const lastSearchStringRef = useRef<string>(currentSearchString);

  if (lastSearchStringRef.current !== currentSearchString) {
    lastSearchStringRef.current = currentSearchString;
    latestQueryRef.current = queryState;
  }

  useEffect(() => {
    setSearchInput(current =>
      current.trim() === queryState.q ? current : queryState.q,
    );
  }, [queryState.q]);

  const replaceQuery = useCallback(
    (nextState: Partial<DocumentListQueryState>) => {
      const merged: DocumentListQueryState = {
        ...latestQueryRef.current,
        ...nextState,
      };
      latestQueryRef.current = merged;
      const serialized = serializeDocumentListQuery(merged);
      if (serialized === currentSearchString) return;
      const nextUrl = serialized ? `${pathname}?${serialized}` : pathname;
      router.replace(nextUrl, { scroll: false });
    },
    [currentSearchString, pathname, router],
  );

  const handleSearchChange = useCallback(
    (nextValue: string) => {
      setSearchInput(nextValue);
      replaceQuery({ q: nextValue });
    },
    [replaceQuery],
  );

  const handleClearFilters = useCallback(() => {
    setSearchInput('');
    replaceQuery(DEFAULT_DOCUMENT_LIST_QUERY);
  }, [replaceQuery]);

  const effectiveQuery = useMemo<DocumentListQueryState>(
    () => ({
      ...queryState,
      q: searchInput,
    }),
    [queryState, searchInput],
  );

  const hasActiveFilters = useMemo(
    () => hasActiveDocumentListFilters(effectiveQuery),
    [effectiveQuery],
  );

  const docs = useMemo(
    () =>
      filterDocuments(dashboard.data?.documents ?? [], effectiveQuery, {
        legal,
      }),
    [dashboard.data?.documents, effectiveQuery, legal],
  );

  const shareableQueryUrl = useMemo(() => {
    const serialized = serializeDocumentListQuery(effectiveQuery);
    const relativePath = serialized ? `${pathname}?${serialized}` : pathname;
    if (typeof window !== 'undefined' && window.location?.origin) {
      return `${window.location.origin}${relativePath}`;
    }
    return relativePath;
  }, [effectiveQuery, pathname]);

  return (
    <>
      <PageTitle
        eyebrow={legal ? 'HUB DE SERVIÇOS' : 'BIBLIOTECA CORPORATIVA'}
        title={legal ? 'Jurídico & Compliance' : 'Documentos & minutas'}
      >
        {user.data?.role === 'author' ? (
          <Link className="button" href="/documentos/novo">
            <Plus size={17} aria-hidden="true" />
            Criar documento
          </Link>
        ) : null}
      </PageTitle>
      {legal ? (
        <div className="hero legal">
          <ScaleMark />
          <div>
            <p className="eyebrow">GOVERNANÇA COM EVIDÊNCIA</p>
            <h2>Clareza em cada compromisso.</h2>
            <p>
              Políticas, contratos e aprovações com assinaturas verificáveis e
              histórico acessível.
            </p>
          </div>
          <Badge verdict="INCONCLUSIVE">
            Atestação institucional não configurada
          </Badge>
        </div>
      ) : null}
      <div className="section-heading">
        <h2>
          <FileText size={22} aria-hidden="true" />
          {legal ? 'Repositório jurídico' : 'Todos os documentos'}
        </h2>
        <span className="results-count" aria-live="polite">
          {docs.length} {docs.length === 1 ? 'documento' : 'documentos'}
        </span>
      </div>
      <div className="library-tools library-tools--documents">
        <SearchFilterField
          value={searchInput}
          onChange={handleSearchChange}
          placeholder="Buscar título, conteúdo ou departamento"
          ariaLabel="Filtrar documentos"
          clearLabel="Limpar busca"
        />
        <label className="compact-label">
          <span className="sr-only">Filtrar por estado</span>
          <select
            aria-label="Filtrar por estado"
            value={queryState.state}
            onChange={event =>
              replaceQuery({
                state: event.target.value as DocumentListQueryState['state'],
              })
            }
          >
            <option value="all">Todos os estados</option>
            {Object.entries(stateNames).map(([value, label]) => (
              <option value={value} key={value}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className="compact-label">
          <span className="sr-only">Filtrar por departamento</span>
          <select
            aria-label="Filtrar por departamento"
            value={queryState.dept}
            onChange={event =>
              replaceQuery({
                dept: event.target.value as DocumentListQueryState['dept'],
              })
            }
          >
            <option value="all">Todos os departamentos</option>
            {DOCUMENT_DEPARTMENTS.map(department => (
              <option value={department} key={department}>
                {department}
              </option>
            ))}
          </select>
        </label>
        <label className="compact-label">
          <span className="sr-only">Ordenar documentos</span>
          <select
            aria-label="Ordenar documentos"
            value={queryState.sort}
            onChange={event =>
              replaceQuery({
                sort: event.target.value as DocumentListQueryState['sort'],
              })
            }
          >
            <option value="recent">Mais recentes</option>
            <option value="title">Título de A a Z</option>
          </select>
        </label>
      </div>
      <div className="library-tools-actions">
        <CopyButton
          value={shareableQueryUrl}
          label="Copiar link da consulta"
          copiedLabel="Link copiado"
          failedLabel="Falha ao copiar"
          copiedAnnouncement="Link da consulta copiado para a área de transferência."
          failedAnnouncement="Não foi possível copiar o link da consulta."
          className="button secondary document-list-copy-btn"
        />
        {hasActiveFilters ? (
          <button
            type="button"
            className="button secondary document-list-clear-btn"
            onClick={handleClearFilters}
          >
            <RotateCcw size={14} aria-hidden="true" />
            Limpar filtros
          </button>
        ) : null}
      </div>
      {dashboard.isPending ? (
        <LoadingCards />
      ) : dashboard.error ? (
        <Notice error>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
            }}
          >
            <span>{dashboard.error.message}</span>
            <button
              type="button"
              className="button secondary"
              disabled={dashboard.isFetching}
              onClick={() => void dashboard.refetch()}
            >
              <RotateCcw size={16} aria-hidden="true" />
              Tentar novamente
            </button>
          </div>
        </Notice>
      ) : docs.length ? (
        <div className="document-grid">
          {docs.map(document => (
            <DocumentCard key={document.id} document={document} />
          ))}
        </div>
      ) : (
        <Empty
          title={
            hasActiveFilters
              ? 'Nenhum documento com estes filtros'
              : 'Seu repositório está pronto para começar'
          }
        >
          <p>
            {hasActiveFilters
              ? 'Ajuste a busca ou selecione outro estado ou departamento para continuar.'
              : 'Crie uma minuta para iniciar o fluxo de revisão e assinaturas.'}
          </p>
          {hasActiveFilters ? (
            <button
              type="button"
              className="button secondary"
              onClick={handleClearFilters}
            >
              Limpar filtros
            </button>
          ) : user.data?.role === 'author' ? (
            <Link className="button" href="/documentos/novo">
              <Plus size={16} aria-hidden="true" />
              Criar primeira minuta
            </Link>
          ) : null}
        </Empty>
      )}
    </>
  );
}

export function DocumentList({ legal = false }: { legal?: boolean }) {
  return (
    <Suspense fallback={<LoadingCards />}>
      <DocumentListContent legal={legal} />
    </Suspense>
  );
}

function ScaleMark() {
  return (
    <div className="hero-mark" aria-hidden="true">
      §
    </div>
  );
}
