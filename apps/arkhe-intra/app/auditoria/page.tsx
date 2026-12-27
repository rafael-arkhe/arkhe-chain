'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Search,
  ArrowDownUp,
  Fingerprint,
  Download,
  Package,
  Filter,
  X,
  ChevronLeft,
  ChevronRight,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Check,
  Link2,
} from 'lucide-react';
import {
  AUDIT_DATE_PRESETS,
  buildAuditQueryParams,
  parseAuditQueryParams,
  resolveAuditDatePreset,
  validateAuditGovernancePemFile,
  type AuditDatePreset,
  type AuditOrder,
} from '@/lib/audit-client';
import { api, resolveGovernanceAccessState, signLocally } from '@/lib/client';
import { useClipboardCopy } from '@/lib/use-clipboard-copy';
import {
  canAccessRoute,
  type AuditEvent,
  type AuditExportFormat,
  type AuditExportJob,
  type AuditQueryResponse,
  type Dashboard,
  type User,
} from '@/lib/types';
import {
  ArkheDrawer,
  Badge,
  CopyButton,
  Digest,
  Empty,
  LiveStatus,
  LoadingCards,
  Notice,
  PageTitle,
  QueryPanelState,
} from '@/components/ui';
import { useAnnounce } from '@/components/providers';

const actionNames: Record<string, string> = {
  created: 'Minuta criada',
  edited: 'Rascunho editado',
  submit: 'Enviado à revisão',
  review: 'Revisão assinada',
  request_changes: 'Ajustes solicitados',
  approve: 'Aprovação assinada',
  'anchor-intent': 'Ancoragem iniciada',
  published: 'Documento publicado',
  'audit-exported': 'Auditoria exportada',
  'native-draft-pending': 'Rascunho nativo pendente',
  'native-draft-recorded': 'Rascunho nativo registrado',
  'credential-invited': 'Convite de credencial',
  'credential-invitation-revoked': 'Convite revogado',
  'credential-requested': 'Credencial solicitada',
  'credential-approved': 'Credencial ativada',
  'credential-rejected': 'Credencial rejeitada',
  'account-revoked': 'Conta revogada',
  'account-recovered': 'Conta recuperada',
  'account-role-changed': 'Papel alterado',
  'account-recovery-issued': 'Recuperação emitida',
  'account-recovery-requested': 'Recuperação solicitada',
  'api-key-created': 'Chave de API criada',
  'api-key-rotated': 'Chave de API rotacionada',
  'api-key-revoked': 'Chave de API revogada',
  development_started: 'Desenvolvimento iniciado',
  development_finished: 'Testes concluídos',
  development_approved: 'Exportação aprovada',
  development_rejected: 'Proposta rejeitada',
  preview_admitted: 'Prévia admitida',
  evaluation_baseline_frozen: 'Baseline congelado',
  evaluation_baseline_measured: 'Baseline medido',
  evaluation_baseline_replayed: 'Baseline reproduzido',
  evaluation_cycle_measured: 'Capacidades comparadas',
  evaluation_promote: 'Candidato promovido no estudo',
  evaluation_rollback: 'Rollback do estudo',
  'enterprise-profile-confirmed': 'Perfil empresarial confirmado',
  'enterprise-representation-declared': 'Representação declarada',
  'pix-receipt-evaluated': 'Recibo Pix avaliado',
};

const PAGE_SIZE = 25;

function actionTone(action: string): string {
  if (action === 'approve' || action === 'credential-approved' || action === 'development_approved') {
    return 'auditoria-pill auditoria-pill-success';
  }
  if (
    action === 'request_changes' ||
    action === 'account-revoked' ||
    action === 'credential-rejected' ||
    action === 'api-key-revoked' ||
    action === 'development_rejected'
  ) {
    return 'auditoria-pill auditoria-pill-warning';
  }
  if (action === 'published' || action === 'submit' || action === 'review' || action === 'audit-exported') {
    return 'auditoria-pill auditoria-pill-primary';
  }
  return 'auditoria-pill auditoria-pill-neutral';
}

function resourceLink(documentId: string | null): { href: string | null; label: string } {
  if (!documentId) return { href: null, label: 'Sistema' };
  if (documentId.startsWith('evaluation:')) return { href: '/avaliacoes', label: 'Avaliação ' + documentId.slice(11, 19) };
  if (documentId.startsWith('development:')) return { href: '/desenvolvimento', label: 'Execução ' + documentId.slice(12, 20) };
  if (documentId.startsWith('credential:')) return { href: '/credenciais', label: 'Credencial ' + documentId.slice(11, 19) };
  if (documentId.startsWith('account:')) return { href: '/equipe', label: 'Conta ' + documentId.slice(8, 16) };
  if (documentId.startsWith('api-key:')) return { href: '/credenciais', label: 'Chave API ' + documentId.slice(8, 16) };
  if (documentId.startsWith('audit-export:')) return { href: null, label: 'Exportação ' + documentId.slice(13, 21) };
  return { href: '/documentos/' + documentId, label: 'Doc ' + documentId.slice(0, 8) + '…' };
}

function formatDateBr(isoOrDate: string): string {
  if (!isoOrDate) return '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(isoOrDate)) {
    const [y, m, d] = isoOrDate.split('-');
    return `${d}/${m}/${y}`;
  }
  const date = new Date(isoOrDate);
  if (Number.isNaN(date.getTime())) return isoOrDate;
  return date.toLocaleDateString('pt-BR');
}

function formatEventSeq(seq: number): string {
  return `EVT-${String(seq).padStart(5, '0')}`;
}

function AuditTrail() {
  const queryClient = useQueryClient();
  const router = useRouter();
  const searchParams = useSearchParams();
  const announce = useAnnounce();
  const exportTriggerRef = useRef<HTMLButtonElement>(null);
  const {
    status: linkCopyStatus,
    announcement: linkCopyAnnouncement,
    copy: copyQueryLink,
  } = useClipboardCopy({
    resetDelayMs: 2000,
    copiedAnnouncement: 'Link da consulta copiado para a área de transferência.',
    errorAnnouncement: 'Não foi possível copiar o link da consulta.',
    onAnnounce: announce,
  });
  const linkCopyError = linkCopyStatus === 'error' ? linkCopyAnnouncement : '';

  const [initialQuery] = useState(() => parseAuditQueryParams(searchParams));
  const [searchInput, setSearchInput] = useState(initialQuery.q);
  const [debouncedSearch, setDebouncedSearch] = useState(initialQuery.q);
  const [actorFilter, setActorFilter] = useState(initialQuery.actor);
  const [actionFilter, setActionFilter] = useState(initialQuery.action);
  const [fromDate, setFromDate] = useState(initialQuery.from);
  const [toDate, setToDate] = useState(initialQuery.to);
  const [order, setOrder] = useState<AuditOrder>(initialQuery.order);
  const [page, setPage] = useState(initialQuery.page);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [exportFormat, setExportFormat] = useState<AuditExportFormat>('bundle-json');
  const [signWithEd25519, setSignWithEd25519] = useState(false);
  const [governancePemFile, setGovernancePemFile] = useState<File | null>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState('');
  const [exportNotice, setExportNotice] = useState('');
  const [manualSignJobId, setManualSignJobId] = useState<string | null>(null);
  const [manualPemFile, setManualPemFile] = useState<File | null>(null);
  const [signingJobId, setSigningJobId] = useState<string | null>(null);
  const [retryingJobId, setRetryingJobId] = useState<string | null>(null);
  const pendingSignRef = useRef<Map<string, string>>(new Map());
  const signingIdsRef = useRef<Set<string>>(new Set());

  const user = useQuery({
    queryKey: ['me'],
    queryFn: () => api<User>('me'),
  });
  const accessState = resolveGovernanceAccessState(user);
  const isOwner = accessState === 'ready' && canAccessRoute('/auditoria', user.data?.role);

  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === debouncedSearch) return;
    const timer = setTimeout(() => {
      setDebouncedSearch(trimmed);
      setPage(1);
    }, 200);
    return () => clearTimeout(timer);
  }, [searchInput, debouncedSearch]);

  const urlQueryString = useMemo(
    () =>
      buildAuditQueryParams({
        q: debouncedSearch,
        actor: actorFilter,
        action: actionFilter,
        from: fromDate,
        to: toDate,
        order,
        page,
      }).toString(),
    [debouncedSearch, actorFilter, actionFilter, fromDate, toDate, order, page],
  );

  const currentSearchString = searchParams.toString();

  useEffect(() => {
    if (urlQueryString === currentSearchString) return;
    const nextUrl = urlQueryString ? `/auditoria?${urlQueryString}` : '/auditoria';
    router.replace(nextUrl, { scroll: false });
  }, [urlQueryString, currentSearchString, router]);

  const queryParams = useMemo(() => {
    const params = buildAuditQueryParams({
      q: debouncedSearch,
      actor: actorFilter,
      action: actionFilter,
      from: fromDate,
      to: toDate,
      order,
      page,
    });
    params.set('page', String(page));
    params.set('pageSize', String(PAGE_SIZE));
    params.set('order', order);
    return params.toString();
  }, [page, order, debouncedSearch, actorFilter, actionFilter, fromDate, toDate]);

  const auditQuery = useQuery({
    queryKey: ['audit', queryParams],
    queryFn: () => api<AuditQueryResponse>(`audit?${queryParams}`),
    enabled: isOwner,
  });

  const dashboard = useQuery({
    queryKey: ['dashboard', 'status'],
    queryFn: () => api<Dashboard>('dashboard?mode=status'),
    enabled: isOwner,
  });

  const exportsQuery = useQuery({
    queryKey: ['audit-exports'],
    queryFn: () => api<{ jobs: AuditExportJob[] }>('audit/exports'),
    enabled: isOwner && drawerOpen,
    refetchInterval: query => {
      const jobs = query.state.data?.jobs ?? [];
      return jobs.some(job => job.status === 'queued' || job.status === 'running') ? 1500 : false;
    },
  });

  // Automatically sign completed bundle-json jobs when the owner selected a local Ed25519 key.
  useEffect(() => {
    const jobs = exportsQuery.data?.jobs ?? [];
    for (const job of jobs) {
      if (
        job.status === 'ready' &&
        !job.signed &&
        job.signStatement &&
        pendingSignRef.current.has(job.id) &&
        !signingIdsRef.current.has(job.id)
      ) {
        const pemText = pendingSignRef.current.get(job.id)!;
        signingIdsRef.current.add(job.id);
        void (async () => {
          try {
            const signature = await signLocally(pemText, job.signStatement!);
            await api<AuditExportJob>(`audit/exports/${job.id}/sign`, { signature });
            pendingSignRef.current.delete(job.id);
            setExportNotice('Pacote gerado e manifesto assinado localmente com Ed25519.');
            announce('Pacote de auditoria pronto e assinado com Ed25519.');
            await queryClient.invalidateQueries({ queryKey: ['audit-exports'] });
          } catch (error) {
            pendingSignRef.current.delete(job.id);
            setExportError(
              error instanceof Error
                ? `Pacote gerado, mas a assinatura Ed25519 falhou: ${error.message}`
                : 'Pacote gerado, mas não foi possível assinar o manifesto.',
            );
          } finally {
            signingIdsRef.current.delete(job.id);
          }
        })();
      }
    }
  }, [exportsQuery.data, queryClient, announce]);

  const data = auditQuery.data;
  const events: AuditEvent[] = data?.events ?? [];
  const integrity = data?.auditIntegrity ?? dashboard.data?.auditIntegrity;
  const verdict = integrity === undefined ? 'INCONCLUSIVE' : integrity ? 'PASS' : 'FAIL';
  const hasFilters = Boolean(debouncedSearch || actorFilter || actionFilter || fromDate || toDate);

  const actorOptions = useMemo(() => {
    const set = new Set<string>(data?.facets.actors ?? []);
    if (actorFilter) set.add(actorFilter);
    return [...set].sort((a, b) => a.localeCompare(b, 'pt-BR'));
  }, [data?.facets.actors, actorFilter]);

  const actionOptions = useMemo(() => {
    const set = new Set<string>(Object.keys(actionNames));
    for (const action of data?.facets.actions ?? []) set.add(action);
    if (actionFilter) set.add(actionFilter);
    return [...set].sort((a, b) => (actionNames[a] || a).localeCompare(actionNames[b] || b, 'pt-BR'));
  }, [data?.facets.actions, actionFilter]);

  const activePreset = useMemo<AuditDatePreset | null>(() => {
    if (!fromDate || !toDate) return null;
    const now = new Date();
    for (const preset of AUDIT_DATE_PRESETS) {
      const range = resolveAuditDatePreset(preset.id, now);
      if (range.from === fromDate && range.to === toDate) {
        return preset.id;
      }
    }
    return null;
  }, [fromDate, toDate]);

  function applyDatePreset(preset: AuditDatePreset) {
    const range = resolveAuditDatePreset(preset);
    setFromDate(range.from);
    setToDate(range.to);
    setPage(1);
  }

  async function handleCopyQueryLink() {
    const liveQuery = buildAuditQueryParams({
      q: searchInput.trim(),
      actor: actorFilter,
      action: actionFilter,
      from: fromDate,
      to: toDate,
      order,
      page,
    }).toString();
    const path = liveQuery ? `/auditoria?${liveQuery}` : '/auditoria';
    const fullUrl =
      typeof window !== 'undefined' && window.location?.origin
        ? `${window.location.origin}${path}`
        : path;
    await copyQueryLink(fullUrl);
  }

  const filterSummaryText = useMemo(() => {
    const count = data?.total ?? 0;
    const countLabel = `${count} ${count === 1 ? 'evento selecionado' : 'eventos selecionados'}`;
    if (fromDate && toDate) {
      return `${countLabel} · ${formatDateBr(fromDate)} a ${formatDateBr(toDate)}`;
    }
    if (fromDate) return `${countLabel} · a partir de ${formatDateBr(fromDate)}`;
    if (toDate) return `${countLabel} · até ${formatDateBr(toDate)}`;
    if (actionFilter) return `${countLabel} · ${actionNames[actionFilter] || actionFilter}`;
    if (actorFilter) return `${countLabel} · ${actorFilter}`;
    return `${countLabel} · todo o período`;
  }, [data?.total, fromDate, toDate, actionFilter, actorFilter]);

  function clearFilters() {
    setSearchInput('');
    setDebouncedSearch('');
    setActorFilter('');
    setActionFilter('');
    setFromDate('');
    setToDate('');
    setPage(1);
  }

  function handlePemFileSelection(
    event: ChangeEvent<HTMLInputElement>,
    setFile: (file: File | null) => void,
  ) {
    const file = event.target.files?.[0] ?? null;
    event.target.value = '';
    setExportError('');
    if (!file) {
      setFile(null);
      return;
    }
    const validation = validateAuditGovernancePemFile(file);
    if (!validation.ok) {
      setFile(null);
      setExportError(validation.error);
      return;
    }
    setFile(validation.file);
  }

  async function handleCreateExport() {
    setExportError('');
    setExportNotice('');
    if (exportFormat === 'bundle-json' && signWithEd25519) {
      const validation = validateAuditGovernancePemFile(governancePemFile);
      if (!validation.ok) {
        setExportError(validation.error);
        return;
      }
    }

    setExportBusy(true);
    try {
      let pemText: string | null = null;
      if (exportFormat === 'bundle-json' && signWithEd25519 && governancePemFile) {
        pemText = await governancePemFile.text();
      }
      const job = await api<AuditExportJob>('audit/exports', {
        format: exportFormat,
        filters: {
          q: debouncedSearch,
          actor: actorFilter,
          action: actionFilter,
          from: fromDate,
          to: toDate,
          order,
        },
      });
      if (pemText) {
        pendingSignRef.current.set(job.id, pemText);
      }
      setExportNotice('Exportação enfileirada em segundo plano. O evento foi registrado na trilha.');
      announce('Exportação de auditoria enfileirada em segundo plano.');
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['audit-exports'] }),
        queryClient.invalidateQueries({ queryKey: ['audit'] }),
        queryClient.invalidateQueries({ queryKey: ['dashboard'] }),
      ]);
    } catch (error) {
      setExportError(error instanceof Error ? error.message : 'Não foi possível criar a exportação.');
    } finally {
      setExportBusy(false);
    }
  }

  async function handleRetryJob(jobId: string) {
    setExportError('');
    setExportNotice('');
    setRetryingJobId(jobId);
    try {
      await api<AuditExportJob>(`audit/exports/${jobId}/retry`, {});
      setExportNotice('Nova tentativa enfileirada com segurança.');
      announce('Nova tentativa de exportação enfileirada.');
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['audit-exports'] }),
        queryClient.invalidateQueries({ queryKey: ['audit'] }),
      ]);
    } catch (error) {
      setExportError(error instanceof Error ? error.message : 'Não foi possível reexecutar a exportação.');
    } finally {
      setRetryingJobId(null);
    }
  }

  async function handleSignJob(job: AuditExportJob) {
    setExportError('');
    setExportNotice('');
    if (!job.signStatement) {
      setExportError('Declaração de assinatura indisponível para este pacote.');
      return;
    }
    const pemFile = manualPemFile ?? governancePemFile;
    const pemValidation = validateAuditGovernancePemFile(pemFile);
    if (!pemValidation.ok) {
      setManualSignJobId(job.id);
      setExportError(pemValidation.error);
      return;
    }
    setSigningJobId(job.id);
    try {
      const pemText = await pemValidation.file.text();
      const signature = await signLocally(pemText, job.signStatement);
      await api<AuditExportJob>(`audit/exports/${job.id}/sign`, { signature });
      setManualSignJobId(null);
      setManualPemFile(null);
      setExportNotice('Manifesto assinado localmente com Ed25519.');
      announce('Manifesto do pacote de auditoria assinado com Ed25519.');
      await queryClient.invalidateQueries({ queryKey: ['audit-exports'] });
    } catch (error) {
      setExportError(
        error instanceof Error
          ? `Não foi possível assinar o manifesto: ${error.message}`
          : 'Não foi possível assinar o manifesto.',
      );
    } finally {
      setSigningJobId(null);
    }
  }

  const jobs = exportsQuery.data?.jobs ?? [];
  const activeJobCount = jobs.filter(job => job.status === 'queued' || job.status === 'running').length;
  const drawerBusy = exportBusy || signingJobId !== null || retryingJobId !== null;

  if (accessState === 'loading') {
    return (
      <>
        <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria" />
        <LoadingCards />
      </>
    );
  }

  if (accessState === 'session_error') {
    return (
      <>
        <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria" />
        <QueryPanelState
          isPending={false}
          isError
          error={user.error}
          errorMessage="Não foi possível validar sua sessão de governança."
          onRetry={() => void user.refetch()}
          retryDisabled={user.isFetching}
        />
      </>
    );
  }

  if (accessState === 'forbidden') {
    return (
      <>
        <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria" />
        <Notice error>
          A trilha de auditoria global é restrita à governança. Consulte seus documentos em{' '}
          <Link href="/documentos">Documentos</Link> ou verifique provas em{' '}
          <Link href="/verificar">Verificação offline</Link>.
        </Notice>
      </>
    );
  }

  return (
    <>
      <PageTitle eyebrow="TRANSPARÊNCIA / EVIDÊNCIAS" title="Trilha de auditoria">
        <div className="auditoria-header-actions">
          <Badge verdict={verdict}>Cadeia local</Badge>
          <button
            ref={exportTriggerRef}
            type="button"
            className="button"
            aria-expanded={drawerOpen}
            aria-controls={drawerOpen ? 'auditoria-export-drawer' : undefined}
            onClick={() => setDrawerOpen(open => !open)}
          >
            <Package size={16} aria-hidden="true" />
            Exportar pacote
          </button>
        </div>
      </PageTitle>

      <div className="summary-grid">
        <div>
          <small>EVENTOS REGISTRADOS</small>
          <strong>{data?.summary.totalEvents ?? '–'}</strong>
        </div>
        <div>
          <small>DOCUMENTOS NA TRILHA</small>
          <strong>{data?.summary.distinctDocuments ?? '–'}</strong>
        </div>
        <div>
          <small>ÚLTIMO REGISTRO</small>
          <strong className="summary-text">
            {data?.summary.latestAt ? new Date(data.summary.latestAt).toLocaleString('pt-BR') : 'Nenhum evento'}
          </strong>
        </div>
      </div>

      <details className="panel audit-scope">
        <summary>
          <Fingerprint size={17} />O que esta trilha comprova?
        </summary>
        <p>
          Os eventos da aplicação são encadeados por BLAKE3 e não podem ser editados por ela. A conferência avalia a
          integridade da cadeia local.
        </p>
        <p>
          Esta trilha não representa admissão no WormGraph. Sem raiz externa confiável, a verificação não detecta a
          remoção do final da cadeia.
        </p>
      </details>

      <div className={drawerOpen ? 'auditoria-split has-drawer' : 'auditoria-split'}>
        <div className="auditoria-primary">
          <section aria-label="Filtros da trilha de auditoria" className="panel auditoria-filter-bar">
            <div className="auditoria-search">
              <Search size={16} className="auditoria-search-icon" aria-hidden="true" />
              <input
                aria-label="Buscar evento, recurso ou digest"
                placeholder="Buscar evento, recurso ou digest..."
                value={searchInput}
                onChange={event => setSearchInput(event.target.value)}
              />
            </div>

            <label className="auditoria-filter-field">
              <span>Responsável:</span>
              <select
                aria-label="Filtrar por responsável"
                value={actorFilter}
                onChange={event => {
                  setActorFilter(event.target.value);
                  setPage(1);
                }}
              >
                <option value="">Todos</option>
                {actorOptions.map(actor => (
                  <option key={actor} value={actor}>
                    {actor}
                  </option>
                ))}
              </select>
            </label>

            <label className="auditoria-filter-field">
              <span>Ação:</span>
              <select
                aria-label="Filtrar por ação"
                value={actionFilter}
                onChange={event => {
                  setActionFilter(event.target.value);
                  setPage(1);
                }}
              >
                <option value="">Todas</option>
                {actionOptions.map(action => (
                  <option key={action} value={action}>
                    {actionNames[action] || action}
                  </option>
                ))}
              </select>
            </label>

            <div className="auditoria-date-group">
              <label className="auditoria-filter-field">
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
              <label className="auditoria-filter-field">
                <span>até</span>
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

            <div className="auditoria-date-presets" role="group" aria-label="Atalhos rápidos de período">
              {AUDIT_DATE_PRESETS.map(preset => (
                <button
                  key={preset.id}
                  type="button"
                  className={
                    activePreset === preset.id
                      ? 'button secondary auditoria-preset-btn active'
                      : 'button secondary auditoria-preset-btn'
                  }
                  aria-pressed={activePreset === preset.id}
                  onClick={() => applyDatePreset(preset.id)}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              className="button secondary"
              onClick={() => {
                setOrder(current => (current === 'desc' ? 'asc' : 'desc'));
                setPage(1);
              }}
            >
              <ArrowDownUp size={15} aria-hidden="true" />
              {order === 'desc' ? 'Mais recentes' : 'Mais antigos'}
            </button>

            <button
              type="button"
              className="button secondary"
              onClick={() => void handleCopyQueryLink()}
            >
              {linkCopyStatus === 'copied' ? (
                <Check size={15} aria-hidden="true" />
              ) : (
                <Link2 size={15} aria-hidden="true" />
              )}
              {linkCopyStatus === 'copied'
                ? 'Link copiado'
                : linkCopyStatus === 'error'
                  ? 'Falha ao copiar link'
                  : 'Copiar link da consulta'}
            </button>

            {hasFilters ? (
              <button type="button" className="button secondary" onClick={clearFilters}>
                Limpar filtros
              </button>
            ) : null}
          </section>

          {linkCopyError ? <Notice error>{linkCopyError}</Notice> : null}

          <QueryPanelState
            isPending={auditQuery.isPending}
            isError={Boolean(auditQuery.error)}
            error={auditQuery.error}
            errorMessage="Não foi possível carregar os eventos de auditoria."
            onRetry={() => void auditQuery.refetch()}
            retryDisabled={auditQuery.isFetching}
          >
            {events.length ? (
            <section className="panel auditoria-table-panel">
              <div className="auditoria-table-wrap">
                <table className="auditoria-table">
                  <caption className="sr-only">
                    Eventos da aplicação, {order === 'desc' ? 'mais recentes primeiro' : 'mais antigos primeiro'}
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
                    {events.map(row => {
                      const resource = resourceLink(row.event.documentId);
                      return (
                        <tr key={row.seq}>
                          <td className="auditoria-event-id">{formatEventSeq(row.seq)}</td>
                          <td className="auditoria-time">{new Date(row.event.at).toLocaleString('pt-BR')}</td>
                          <td>{row.event.actor}</td>
                          <td>
                            <span className={actionTone(row.event.action)}>
                              {actionNames[row.event.action] || row.event.action}
                            </span>
                          </td>
                          <td>
                            {resource.href ? (
                              <Link href={resource.href} title={row.event.documentId ?? ''}>
                                {resource.label}
                              </Link>
                            ) : (
                              <span title={row.event.documentId ?? ''}>{resource.label}</span>
                            )}
                          </td>
                          <td>
                            <div className="auditoria-digest-cell">
                              <Digest value={row.hash} />
                              <CopyButton
                                value={row.hash}
                                label="Copiar"
                                copiedLabel="Copiado"
                                ariaLabel={`Copiar digest do evento ${formatEventSeq(row.seq)}`}
                              />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="auditoria-pagination">
                <span>
                  Página {data?.page ?? 1} de {data?.totalPages ?? 1} · {data?.total ?? 0}{' '}
                  {(data?.total ?? 0) === 1 ? 'evento' : 'eventos'}
                </span>
                <div className="auditoria-pagination-actions">
                  <button
                    type="button"
                    className="button secondary"
                    disabled={(data?.page ?? 1) <= 1}
                    onClick={() => setPage(current => Math.max(1, current - 1))}
                  >
                    <ChevronLeft size={15} aria-hidden="true" />
                    Anterior
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    disabled={(data?.page ?? 1) >= (data?.totalPages ?? 1)}
                    onClick={() => setPage(current => Math.min(data?.totalPages ?? 1, current + 1))}
                  >
                    Próxima
                    <ChevronRight size={15} aria-hidden="true" />
                  </button>
                </div>
              </div>
            </section>
          ) : (
            <Empty title={hasFilters ? 'Nenhum evento encontrado' : 'Sua trilha começa com o primeiro documento'}>
              <p>
                {hasFilters
                  ? 'Tente ajustar o responsável, ação, período ou termo de busca.'
                  : 'As ações de criação, revisão e aprovação aparecerão aqui automaticamente.'}
              </p>
              {hasFilters ? (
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
          </QueryPanelState>
        </div>

        <ArkheDrawer
          id="auditoria-export-drawer"
          open={drawerOpen}
          busy={drawerBusy}
          onClose={() => {
            if (!drawerBusy) setDrawerOpen(false);
          }}
          mode="non-modal"
          aria-labelledby="auditoria-export-title"
          returnFocusRef={exportTriggerRef}
          className="auditoria-drawer"
        >
          <div className="auditoria-drawer-header">
            <h2 id="auditoria-export-title">Exportar pacote de auditoria</h2>
            <button
              type="button"
              className="icon-button"
              aria-label="Fechar painel"
              disabled={drawerBusy}
              onClick={() => {
                if (!drawerBusy) setDrawerOpen(false);
              }}
            >
              <X size={18} aria-hidden="true" />
            </button>
          </div>

          <div className="auditoria-filter-summary">
            <Filter size={18} className="text-primary" aria-hidden="true" />
            <div className="auditoria-filter-summary-body">
              <span className="auditoria-filter-summary-label">Resumo do filtro ativo</span>
              <span className="auditoria-filter-summary-value">{filterSummaryText}</span>
            </div>
          </div>

          <fieldset className="auditoria-format-group">
            <legend>Formato do pacote</legend>

            <label
              className={
                exportFormat === 'bundle-json' ? 'auditoria-format-option selected' : 'auditoria-format-option'
              }
            >
              <input
                type="radio"
                name="export-format"
                value="bundle-json"
                checked={exportFormat === 'bundle-json'}
                onChange={() => setExportFormat('bundle-json')}
              />
              <span className="auditoria-format-option-copy">
                <span className="auditoria-format-option-title">Pacote verificável (JSON)</span>
                <span className="auditoria-format-option-desc">
                  Inclui provas de cadeia BLAKE3 e manifesto assinado.
                </span>
              </span>
            </label>

            <label className={exportFormat === 'csv' ? 'auditoria-format-option selected' : 'auditoria-format-option'}>
              <input
                type="radio"
                name="export-format"
                value="csv"
                checked={exportFormat === 'csv'}
                onChange={() => setExportFormat('csv')}
              />
              <span className="auditoria-format-option-copy">
                <span className="auditoria-format-option-title">CSV (planilha)</span>
                <span className="auditoria-format-option-desc">
                  Tabela tabular compatível com Excel e BI (com proteção contra fórmulas).
                </span>
              </span>
            </label>

            <label
              className={exportFormat === 'jsonl' ? 'auditoria-format-option selected' : 'auditoria-format-option'}
            >
              <input
                type="radio"
                name="export-format"
                value="jsonl"
                checked={exportFormat === 'jsonl'}
                onChange={() => setExportFormat('jsonl')}
              />
              <span className="auditoria-format-option-copy">
                <span className="auditoria-format-option-title">JSONL (SIEM)</span>
                <span className="auditoria-format-option-desc">
                  Eventos delimitados por linha para ingestão contínua.
                </span>
              </span>
            </label>
          </fieldset>

          {exportFormat === 'bundle-json' ? (
            <div className="auditoria-sign-box">
              <label className="auditoria-sign-check">
                <input
                  type="checkbox"
                  checked={signWithEd25519}
                  onChange={event => setSignWithEd25519(event.target.checked)}
                />
                <span>Assinar manifesto com chave Ed25519 de governança</span>
              </label>
              {signWithEd25519 ? (
                <label className="auditoria-pem-field">
                  <span>Chave privada Ed25519 (.pem) · assinada localmente no navegador</span>
                  <input
                    type="file"
                    accept=".pem"
                    disabled={exportBusy}
                    onChange={event => handlePemFileSelection(event, setGovernancePemFile)}
                  />
                </label>
              ) : null}
            </div>
          ) : null}

          {exportError ? <Notice error>{exportError}</Notice> : null}
          {exportNotice ? <Notice>{exportNotice}</Notice> : null}

          <button
            type="button"
            className="button full"
            disabled={exportBusy}
            onClick={() => void handleCreateExport()}
          >
            <Package size={16} aria-hidden="true" />
            {exportBusy ? 'Enfileirando…' : 'Gerar pacote de auditoria'}
          </button>

          <div className="auditoria-jobs-section">
            <h3>Exportações recentes</h3>
            <LiveStatus
              message={
                activeJobCount > 0
                  ? `${activeJobCount} ${activeJobCount === 1 ? 'exportação em andamento' : 'exportações em andamento'}.`
                  : `${jobs.length} ${jobs.length === 1 ? 'exportação recente' : 'exportações recentes'}.`
              }
            >
              <span className="sr-only">
                {activeJobCount > 0 ? 'Processando exportações de auditoria.' : 'Lista de exportações atualizada.'}
              </span>
            </LiveStatus>

            <QueryPanelState
              isPending={exportsQuery.isPending}
              isError={Boolean(exportsQuery.error)}
              error={exportsQuery.error}
              errorMessage="Não foi possível carregar as exportações de auditoria."
              onRetry={() => void exportsQuery.refetch()}
              retryDisabled={exportsQuery.isFetching}
            >
              {jobs.length === 0 ? (
              <p className="auditoria-format-option-desc">
                Nenhuma exportação gerada ainda. Os arquivos ficam disponíveis por 24 horas.
              </p>
            ) : (
              jobs.map(job => {
                const isProcessing = job.status === 'queued' || job.status === 'running';
                const statusLabel =
                  job.status === 'ready'
                    ? job.expired
                      ? 'Expirado'
                      : 'Pronto'
                    : job.status === 'running'
                      ? `Processando (${job.processedRows}/${job.totalRows})…`
                      : job.status === 'queued'
                        ? 'Na fila…'
                        : 'Falhou';
                return (
                  <div
                    key={job.id}
                    className={
                      job.status === 'failed'
                        ? 'auditoria-job-item failed'
                        : isProcessing
                          ? 'auditoria-job-item in-progress'
                          : 'auditoria-job-item'
                    }
                  >
                    <div className="auditoria-job-meta">
                      {isProcessing ? <Loader2 size={14} className="auditoria-spin" aria-hidden="true" /> : null}
                      <span>
                        {job.fileName || job.id.slice(0, 8)} · {statusLabel}
                        {job.status === 'ready' ? ` · ${job.rowCount} eventos` : ''}
                      </span>
                    </div>

                    {job.signed ? (
                      <span className="auditoria-pill auditoria-pill-success">
                        <ShieldCheck size={13} aria-hidden="true" />
                        &nbsp;Assinado Ed25519
                      </span>
                    ) : null}

                    {job.error ? <p className="auditoria-job-error">{job.error}</p> : null}

                    <div className="auditoria-job-actions">
                      {job.downloadable ? (
                        <a
                          className="button secondary"
                          href={`/api/audit/exports/${job.id}/download`}
                          download={job.fileName || undefined}
                        >
                          <Download size={14} aria-hidden="true" />
                          Baixar
                        </a>
                      ) : null}
                      {job.format === 'bundle-json' &&
                      job.status === 'ready' &&
                      !job.signed &&
                      !job.expired &&
                      job.downloadable &&
                      job.signStatement ? (
                        <button
                          type="button"
                          className="button secondary"
                          aria-expanded={manualSignJobId === job.id}
                          aria-controls={manualSignJobId === job.id ? `auditoria-sign-box-${job.id}` : undefined}
                          onClick={() => {
                            setExportError('');
                            setExportNotice('');
                            setManualPemFile(null);
                            setManualSignJobId(current => (current === job.id ? null : job.id));
                          }}
                        >
                          <ShieldCheck size={14} aria-hidden="true" />
                          Assinar Ed25519
                        </button>
                      ) : null}
                      {job.format === 'bundle-json' && job.downloadable ? (
                        <a className="auditoria-job-verify-link" href="/offline/index.html">
                          Verificar offline
                        </a>
                      ) : null}
                      {job.status === 'failed' ? (
                        <button
                          type="button"
                          className="button secondary"
                          disabled={retryingJobId === job.id}
                          onClick={() => void handleRetryJob(job.id)}
                        >
                          <RotateCcw size={14} aria-hidden="true" />
                          {retryingJobId === job.id ? 'Reenfileirando…' : 'Tentar novamente'}
                        </button>
                      ) : null}
                    </div>

                    {manualSignJobId === job.id &&
                    job.status === 'ready' &&
                    !job.signed &&
                    !job.expired &&
                    job.downloadable &&
                    job.signStatement ? (
                      <div id={`auditoria-sign-box-${job.id}`} className="auditoria-sign-box">
                        <label className="auditoria-pem-field">
                          <span>Chave privada Ed25519 (.pem) · assinada localmente no navegador</span>
                          <input
                            type="file"
                            accept=".pem"
                            disabled={signingJobId === job.id}
                            aria-label={`Selecionar chave Ed25519 para assinar ${job.fileName || job.id.slice(0, 8)}`}
                            onChange={event => handlePemFileSelection(event, setManualPemFile)}
                          />
                        </label>
                        <div className="auditoria-job-actions">
                          <button
                            type="button"
                            className="button"
                            disabled={signingJobId === job.id}
                            onClick={() => void handleSignJob(job)}
                          >
                            <ShieldCheck size={14} aria-hidden="true" />
                            {signingJobId === job.id ? 'Assinando…' : 'Assinar manifesto'}
                          </button>
                          <button
                            type="button"
                            className="button secondary"
                            disabled={signingJobId === job.id}
                            onClick={() => {
                              setManualSignJobId(null);
                              setManualPemFile(null);
                            }}
                          >
                            Cancelar
                          </button>
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })
              )}
            </QueryPanelState>
          </div>
        </ArkheDrawer>
      </div>
    </>
  );
}

export default function Audit() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <AuditTrail />
    </Suspense>
  );
}
