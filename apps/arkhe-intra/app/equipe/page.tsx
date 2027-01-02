'use client';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock3,
  Copy,
  Download,
  Eye,
  EyeOff,
  PenTool,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  Upload,
  UserPlus,
  XCircle,
} from 'lucide-react';
import {
  api,
  buildInviteRegistrationLink,
  formatIssuedInvitesBulkCopy,
  formatUiError,
  parseBulkInviteInput,
  resolveGovernanceAccessState,
  signLocally,
  type BulkInviteRow,
} from '@/lib/client';
import { canAccessRoute, type User } from '@/lib/types';
import {
  CopyButton,
  Digest,
  Empty,
  LoadingCards,
  Notice,
  PageTitle,
  QueryPanelState,
  SearchFilterField,
} from '@/components/ui';
import { SlideOverDialog } from '@/components/slide-over-dialog';
import { ConfirmDialog } from '@/components/confirm-dialog';
import {
  PemKeyFileInput,
  withValidatedPemKey,
  type PemKeyFileInputHandle,
} from '@/components/pem-key-file-input';
import { resolveDefaultAccountAction } from '@/lib/governance-action';
import { useAnnounce } from '@/components/providers';
import { triggerBlobDownload } from '@/lib/audit-client.mjs';
import {
  TEAM_HUB_TABS,
  applyTeamHubFilterChange,
  formatTeamMembersCsv,
  hasActiveInviteFilters,
  hasActiveMemberFilters,
  parseTeamHubQuery,
  partitionActivationRequests,
  readValidatedBulkCsvFile,
  serializeTeamHubQuery,
  type TeamHubQueryState,
  type TeamHubTab,
  type TeamInvitationRoleFilter,
  type TeamInvitationStatusFilter,
  type TeamMemberRoleFilter,
  type TeamMemberStatusFilter,
} from '@/lib/team-hub-view';

type RoleHistoryEntry = {
  role: 'owner' | 'author' | 'reviewer';
  previousRole: 'owner' | 'author' | 'reviewer' | null;
  validFrom: string | null;
  validUntil: string | null;
  actorId: string | null;
  actorName: string | null;
  revision: number;
};

type KeyHistoryEntry = {
  publicKey: string;
  fingerprint: string;
  status: string;
};

type TeamMember = {
  id: string;
  name: string;
  email: string;
  role: 'owner' | 'author' | 'reviewer';
  status: 'active' | 'revoked';
  revision: number;
  publicKey: string;
  fingerprint: string;
  keyHistory: KeyHistoryEntry[];
  roleHistory: RoleHistoryEntry[];
};

type RecoveryRequest = {
  id: string;
  targetId: string;
  revision: number;
  publicKey: string;
  fingerprint: string;
  status: string;
};

type MembersResponse = {
  members: TeamMember[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  counts: {
    total: number;
    active: number;
    revoked: number;
    nonOwner: number;
    pendingInvitations: number;
    pendingActivations: number;
    pendingRecoveries: number;
  };
  recoveryRequests: RecoveryRequest[];
};

type InvitationRow = {
  id: string;
  email: string;
  role: 'author' | 'reviewer';
  status: 'pending' | 'consumed' | 'revoked' | 'expired';
  createdBy: string;
  createdByName: string;
  createdAt: string;
  expiresAt: number;
  expiresAtIso: string | null;
  consumedAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  revokedByName: string | null;
};

type InvitationsResponse = {
  invitations: InvitationRow[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
};

type IssuedInvitation = {
  id: string;
  token: string;
  email: string;
  role: 'author' | 'reviewer';
  status: string;
  expiresAt: string;
};

type BatchInviteResponse = {
  issued: IssuedInvitation[];
  errors: { email: string; role: string; error: string }[];
};

type RequestRow = {
  id: string;
  name: string;
  email: string;
  role: 'author' | 'reviewer';
  publicKey: string;
  fingerprint: string;
  createdAt: string;
  status: 'pending' | 'approved' | 'rejected';
  reviewedAt: string | null;
};

type CredentialsOverview = {
  requests: RequestRow[];
};

type EquipeConfirmAction =
  | { kind: 'revoke-invitation'; id: string; email: string; role: 'author' | 'reviewer' }
  | {
      kind: 'reject-activation';
      id: string;
      name: string;
      email: string;
      role: 'author' | 'reviewer';
    };

/**
 * Contrato do callback `onOpenChange` dos SlideOverDialogs de equipe:
 * fechamentos (`open === false`) devem ser ignorados enquanto `busy === true`.
 */
type BusyGuardedDrawerOpenChange = (open: boolean) => void;

function roleLabel(role: string): string {
  if (role === 'owner') return 'Governança';
  if (role === 'reviewer') return 'Revisão';
  return 'Autoria';
}

function inviteStatusLabel(status: InvitationRow['status']): string {
  if (status === 'pending') return 'Pendente';
  if (status === 'consumed') return 'Utilizado';
  if (status === 'revoked') return 'Revogado';
  return 'Expirado';
}

function shortFingerprint(fp: string): string {
  if (!fp) return '–';
  if (fp.length <= 20) return `b3:${fp}`;
  return `b3:${fp.slice(0, 12)}…${fp.slice(-4)}`;
}

function formatDateShort(iso: string | null): string {
  if (!iso) return 'Início do ambiente';
  return new Date(iso).toLocaleDateString('pt-BR', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
}

function EquipeContent() {
  const queryClient = useQueryClient();
  const router = useRouter();
  const searchParams = useSearchParams();
  const announce = useAnnounce();
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const accessState = resolveGovernanceAccessState(user);
  const isOwner = accessState === 'ready' && canAccessRoute('/equipe', user.data?.role);

  const [initialQuery] = useState<TeamHubQueryState>(() => parseTeamHubQuery(searchParams));
  const [activeTab, setActiveTab] = useState<TeamHubTab>(initialQuery.tab);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const lastMemberTriggerRef = useRef<HTMLButtonElement | null>(null);
  const lastBatchTriggerRef = useRef<HTMLButtonElement | null>(null);

  // Members filters & pagination (URL-synchronized)
  const [memberSearchInput, setMemberSearchInput] = useState(initialQuery.q);
  const [debouncedMemberSearch, setDebouncedMemberSearch] = useState(initialQuery.q);
  const [memberRole, setMemberRole] = useState<TeamMemberRoleFilter>(initialQuery.role);
  const [memberStatus, setMemberStatus] = useState<TeamMemberStatusFilter>(initialQuery.status);
  const [memberPage, setMemberPage] = useState(initialQuery.page);
  const [selectedMemberId, setSelectedMemberId] = useState<string | null>(null);
  const [exportingCsv, setExportingCsv] = useState(false);

  // Invitations filters & pagination (URL-synchronized)
  const [inviteSearchInput, setInviteSearchInput] = useState(initialQuery.iq);
  const [debouncedInviteSearch, setDebouncedInviteSearch] = useState(initialQuery.iq);
  const [inviteRole, setInviteRole] = useState<TeamInvitationRoleFilter>(initialQuery.irole);
  const [inviteStatus, setInviteStatus] = useState<TeamInvitationStatusFilter>(
    initialQuery.istatus,
  );
  const [invitePage, setInvitePage] = useState(initialQuery.ipage);

  // Batch invite composer state
  const [showBatchForm, setShowBatchForm] = useState(
    () => searchParams.get('action') === 'batch',
  );
  const batchToggleRef = useRef<HTMLButtonElement>(null);
  const [batchRows, setBatchRows] = useState<BulkInviteRow[]>([
    { email: '', role: 'author' },
    { email: '', role: 'reviewer' },
  ]);
  const [showBulkImport, setShowBulkImport] = useState(false);
  const [bulkInputText, setBulkInputText] = useState('');
  const [bulkDefaultRole, setBulkDefaultRole] = useState<'author' | 'reviewer'>('author');
  const [bulkImportStatus, setBulkImportStatus] = useState('');
  const [issuedInvites, setIssuedInvites] = useState<IssuedInvitation[]>([]);
  const [batchErrors, setBatchErrors] = useState<Array<{ email: string; role: string; error: string }>>([]);
  const [revealedTokens, setRevealedTokens] = useState<Record<string, boolean>>({});

  // Drawer role change & account action state
  const [targetRole, setTargetRole] = useState<'author' | 'reviewer'>('reviewer');
  const [accountAction, setAccountAction] = useState<'revoke' | 'issue-recovery' | 'approve-recovery'>('revoke');
  const [recoveryRequestId, setRecoveryRequestId] = useState('');
  const [recoveryToken, setRecoveryToken] = useState('');

  // Activations tab state
  const [selectedActivationId, setSelectedActivationId] = useState('');

  // Shared operation feedback
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [memberDrawerError, setMemberDrawerError] = useState('');
  const [memberDrawerSuccess, setMemberDrawerSuccess] = useState('');
  const [batchDrawerError, setBatchDrawerError] = useState('');
  const [batchDrawerSuccess, setBatchDrawerSuccess] = useState('');
  const [confirmAction, setConfirmAction] = useState<EquipeConfirmAction | null>(null);
  const [confirmError, setConfirmError] = useState('');
  const confirmTriggerRef = useRef<HTMLButtonElement | null>(null);
  const confirmFallbackRef = useRef<HTMLElement | null>(null);
  const inviteSearchRef = useRef<HTMLInputElement | null>(null);
  const activationsHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const roleKeyInputRef = useRef<PemKeyFileInputHandle | null>(null);
  const accountKeyInputRef = useRef<PemKeyFileInputHandle | null>(null);
  const activationKeyInputRef = useRef<PemKeyFileInputHandle | null>(null);
  const [copiedId, setCopiedId] = useState('');

  useEffect(() => {
    const trimmed = memberSearchInput.trim();
    if (trimmed === debouncedMemberSearch) return;
    const timer = setTimeout(() => {
      setDebouncedMemberSearch(trimmed);
      setMemberPage(1);
    }, 200);
    return () => clearTimeout(timer);
  }, [memberSearchInput, debouncedMemberSearch]);

  useEffect(() => {
    const trimmed = inviteSearchInput.trim();
    if (trimmed === debouncedInviteSearch) return;
    const timer = setTimeout(() => {
      setDebouncedInviteSearch(trimmed);
      setInvitePage(1);
    }, 200);
    return () => clearTimeout(timer);
  }, [inviteSearchInput, debouncedInviteSearch]);

  const currentQueryState = useMemo<TeamHubQueryState>(
    () => ({
      tab: activeTab,
      q: debouncedMemberSearch,
      role: memberRole,
      status: memberStatus,
      page: memberPage,
      iq: debouncedInviteSearch,
      irole: inviteRole,
      istatus: inviteStatus,
      ipage: invitePage,
    }),
    [
      activeTab,
      debouncedMemberSearch,
      memberRole,
      memberStatus,
      memberPage,
      debouncedInviteSearch,
      inviteRole,
      inviteStatus,
      invitePage,
    ],
  );

  const urlQueryString = useMemo(
    () => serializeTeamHubQuery(currentQueryState),
    [currentQueryState],
  );

  const memberFiltersActive = hasActiveMemberFilters({
    q: memberSearchInput.trim() || debouncedMemberSearch,
    role: memberRole,
    status: memberStatus,
  });

  function clearMemberFilters() {
    setMemberSearchInput('');
    setDebouncedMemberSearch('');
    setMemberRole('all');
    setMemberStatus('all');
    setMemberPage(1);
  }

  const inviteFiltersActive = hasActiveInviteFilters({
    iq: inviteSearchInput.trim() || debouncedInviteSearch,
    irole: inviteRole,
    istatus: inviteStatus,
  });

  function clearInviteFilters() {
    setInviteSearchInput('');
    setDebouncedInviteSearch('');
    setInviteRole('all');
    setInviteStatus('all');
    setInvitePage(1);
  }

  const currentSearchString = searchParams.toString();
  const prevSearchParamsRef = useRef<string>(currentSearchString);
  const inFlightQueriesRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (currentSearchString !== prevSearchParamsRef.current) {
      prevSearchParamsRef.current = currentSearchString;
      if (inFlightQueriesRef.current.has(currentSearchString)) {
        inFlightQueriesRef.current.delete(currentSearchString);
      } else if (currentSearchString !== urlQueryString) {
        const parsed = parseTeamHubQuery(searchParams);
        setActiveTab(parsed.tab);
        setMemberSearchInput(parsed.q);
        setDebouncedMemberSearch(parsed.q);
        setMemberRole(parsed.role);
        setMemberStatus(parsed.status);
        setMemberPage(parsed.page);
        setInviteSearchInput(parsed.iq);
        setDebouncedInviteSearch(parsed.iq);
        setInviteRole(parsed.irole);
        setInviteStatus(parsed.istatus);
        setInvitePage(parsed.ipage);
        if (searchParams.get('action') === 'batch') {
          setShowBatchForm(true);
        }
        return;
      }
    }

    if (urlQueryString !== currentSearchString && !inFlightQueriesRef.current.has(urlQueryString)) {
      inFlightQueriesRef.current.add(urlQueryString);
      const nextUrl = urlQueryString ? `/equipe?${urlQueryString}` : '/equipe';
      router.replace(nextUrl, { scroll: false });
    }
  }, [currentSearchString, searchParams, urlQueryString, router]);

  const memberParams = useMemo(
    () =>
      new URLSearchParams({
        page: String(memberPage),
        pageSize: '20',
        role: memberRole,
        status: memberStatus,
        ...(debouncedMemberSearch ? { q: debouncedMemberSearch } : {}),
      }).toString(),
    [memberPage, memberRole, memberStatus, debouncedMemberSearch],
  );

  const membersQuery = useQuery({
    queryKey: ['team', 'members', debouncedMemberSearch, memberRole, memberStatus, memberPage],
    queryFn: () => api<MembersResponse>(`team/members?${memberParams}`),
    enabled: isOwner,
  });

  const inviteParams = useMemo(
    () =>
      new URLSearchParams({
        page: String(invitePage),
        pageSize: '20',
        status: inviteStatus,
        role: inviteRole,
        ...(debouncedInviteSearch ? { q: debouncedInviteSearch } : {}),
      }).toString(),
    [invitePage, inviteStatus, inviteRole, debouncedInviteSearch],
  );

  const invitationsQuery = useQuery({
    queryKey: [
      'team',
      'invitations',
      debouncedInviteSearch,
      inviteStatus,
      inviteRole,
      invitePage,
    ],
    queryFn: () => api<InvitationsResponse>(`team/invitations?${inviteParams}`),
    enabled: isOwner && activeTab === 'invitations',
  });

  const credentialsQuery = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api<CredentialsOverview>('credentials'),
    enabled: isOwner && activeTab === 'activations',
  });

  const membersList = membersQuery.data?.members || [];

  const selectedMember = membersList.find(m => m.id === selectedMemberId) || null;
  const memberRecoveries =
    membersQuery.data?.recoveryRequests.filter(
      req => req.targetId === selectedMember?.id && req.revision === selectedMember?.revision,
    ) || [];
  const selectedRecovery = memberRecoveries.find(req => req.id === recoveryRequestId);

  const { pending: pendingActivations, decided: decidedActivations } = useMemo(
    () => partitionActivationRequests(credentialsQuery.data?.requests),
    [credentialsQuery.data?.requests],
  );
  const reviewingActivation = pendingActivations.find(row => row.id === selectedActivationId);

  useEffect(() => {
    if (!selectedMember) return;
    if (selectedMember.status === 'revoked' && accountAction === 'revoke') {
      setAccountAction(
        resolveDefaultAccountAction(selectedMember.status, memberRecoveries.length),
      );
    }
  }, [selectedMember?.id, selectedMember?.status, memberRecoveries.length, accountAction]);

  async function refreshAll() {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['team'] }),
      queryClient.invalidateQueries({ queryKey: ['credentials'] }),
      queryClient.invalidateQueries({ queryKey: ['accounts'] }),
      queryClient.invalidateQueries({ queryKey: ['audit'] }),
      queryClient.invalidateQueries({ queryKey: ['dashboard'] }),
    ]);
  }

  async function runOperation(
    task: () => Promise<void>,
    scope: 'page' | 'member' | 'batch' = 'page',
  ) {
    setBusy(true);
    if (scope === 'member') {
      setMemberDrawerError('');
      setMemberDrawerSuccess('');
    } else if (scope === 'batch') {
      setBatchDrawerError('');
      setBatchDrawerSuccess('');
    } else {
      setError('');
      setSuccess('');
    }
    try {
      await task();
      await refreshAll();
    } catch (cause) {
      const message = formatUiError(cause, 'Não foi possível concluir a operação de equipe.');
      if (scope === 'member') {
        setMemberDrawerError(message);
      } else if (scope === 'batch') {
        setBatchDrawerError(message);
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function executeConfirmAction() {
    if (!confirmAction) return;
    setBusy(true);
    setConfirmError('');
    try {
      if (confirmAction.kind === 'revoke-invitation') {
        await api(`team/invitations/${confirmAction.id}`, undefined, 'DELETE');
        setSuccess(`Convite para ${confirmAction.email} revogado.`);
      } else {
        await api(`credentials/requests/${confirmAction.id}/reject`, {});
        setSelectedActivationId('');
        setSuccess('Solicitação rejeitada. Nenhum acesso foi concedido.');
      }
      setConfirmAction(null);
      await refreshAll();
    } catch (cause) {
      setConfirmError(formatUiError(cause, 'Não foi possível concluir a ação selecionada.'));
    } finally {
      setBusy(false);
    }
  }

  function applyBulkImport(rawText: string, defaultRole: 'author' | 'reviewer') {
    const existingRows = batchRows
      .map(row => ({ email: row.email.trim(), role: row.role }))
      .filter(row => row.email.length > 0);
    const existingEmails = new Set(existingRows.map(row => row.email.toLowerCase()));
    const parsed = parseBulkInviteInput(rawText, defaultRole, 50);

    const mergedRows: BulkInviteRow[] = [...existingRows];
    let duplicateCount = parsed.duplicates;
    let truncatedCount = parsed.truncated;
    let addedCount = 0;

    for (const row of parsed.rows) {
      if (existingEmails.has(row.email)) {
        duplicateCount += 1;
        continue;
      }
      if (mergedRows.length >= 50) {
        truncatedCount += 1;
        continue;
      }
      existingEmails.add(row.email);
      mergedRows.push(row);
      addedCount += 1;
    }

    if (mergedRows.length > 0) {
      setBatchRows(mergedRows);
    }

    const parts: string[] = [];
    if (addedCount > 0) {
      parts.push(
        `${addedCount} ${addedCount === 1 ? 'e-mail adicionado' : 'e-mails adicionados'} à lista.`,
      );
    } else {
      parts.push('Nenhum novo e-mail válido encontrado.');
    }
    if (duplicateCount > 0) {
      parts.push(
        `${duplicateCount} ${duplicateCount === 1 ? 'duplicado ignorado' : 'duplicados ignorados'}.`,
      );
    }
    if (parsed.invalid.length > 0) {
      parts.push(
        `${parsed.invalid.length} ${parsed.invalid.length === 1 ? 'linha inválida ignorada' : 'linhas inválidas ignoradas'}.`,
      );
    }
    if (truncatedCount > 0) {
      parts.push(
        `${truncatedCount} ${truncatedCount === 1 ? 'excedente ignorado' : 'excedentes ignorados'} (limite de 50 convites por lote).`,
      );
    }
    setBulkImportStatus(parts.join(' '));
    setBatchDrawerError('');
  }

  async function handleBulkCsvFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    try {
      const content = await readValidatedBulkCsvFile(file);
      setBulkInputText(content);
      applyBulkImport(content, bulkDefaultRole);
    } catch (cause) {
      setBatchDrawerError(
        cause instanceof Error && cause.message
          ? cause.message
          : 'Não foi possível ler o arquivo CSV selecionado.',
      );
    }
  }

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % TEAM_HUB_TABS.length;
    else if (event.key === 'ArrowLeft')
      nextIndex = (currentIndex - 1 + TEAM_HUB_TABS.length) % TEAM_HUB_TABS.length;
    else if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = TEAM_HUB_TABS.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    setActiveTab(TEAM_HUB_TABS[nextIndex]);
    tabRefs.current[nextIndex]?.focus();
  }

  async function handleExportMembersCsv() {
    if (exportingCsv) return;
    setExportingCsv(true);
    setError('');
    setSuccess('');
    try {
      const currentData = membersQuery.data;
      let rows: TeamMember[] = [];

      if (
        currentData &&
        currentData.totalPages <= 1 &&
        currentData.members.length === currentData.total
      ) {
        rows = currentData.members;
      } else {
        const collected: TeamMember[] = [];
        let page = 1;
        let totalPages = 1;
        do {
          const params = new URLSearchParams({
            page: String(page),
            pageSize: '100',
            role: memberRole,
            status: memberStatus,
            ...(debouncedMemberSearch ? { q: debouncedMemberSearch } : {}),
          });
          const res = await api<MembersResponse>(`team/members?${params.toString()}`);
          collected.push(...res.members);
          totalPages = res.totalPages;
          page += 1;
        } while (page <= totalPages && page <= 100);
        rows = collected;
      }

      if (rows.length === 0) {
        const emptyMsg = 'Nenhum membro encontrado para exportar com os filtros atuais.';
        setError(emptyMsg);
        announce(emptyMsg);
        return;
      }

      const csv = formatTeamMembersCsv(rows);
      const dateStamp = new Date().toISOString().slice(0, 10);
      const filename = `arkhe-equipe-membros-${dateStamp}.csv`;
      const downloaded = triggerBlobDownload(csv, 'text/csv;charset=utf-8;', filename);
      if (!downloaded) {
        throw new Error('Não foi possível iniciar o download do arquivo CSV neste navegador.');
      }

      const message =
        rows.length === 1
          ? 'Diretório filtrado exportado em CSV (1 membro).'
          : `Diretório filtrado exportado em CSV (${rows.length} membros).`;
      setSuccess(message);
      announce(message);
    } catch (cause) {
      const message = formatUiError(
        cause,
        'Não foi possível exportar o diretório de membros em CSV.',
      );
      setError(message);
      announce(message);
    } finally {
      setExportingCsv(false);
    }
  }

  if (accessState === 'loading') return <LoadingCards />;
  if (accessState === 'session_error') {
    return (
      <>
        <PageTitle eyebrow="GOVERNANÇA / DIRETÓRIO" title="Equipe & acesso" />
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
        <PageTitle eyebrow="GOVERNANÇA / DIRETÓRIO" title="Equipe & acesso" />
        <Notice error>
          Esta área é restrita à governança. Consulte sua identidade pessoal em{' '}
          <Link href="/credenciais">Identidade &amp; credenciais</Link>.
        </Notice>
      </>
    );
  }

  const counts = membersQuery.data?.counts;

  const handleBatchDrawerOpenChange: BusyGuardedDrawerOpenChange = open => {
    if (open) {
      setShowBatchForm(true);
      return;
    }
    if (!open && !busy) {
      setShowBatchForm(false);
      setBatchDrawerError('');
      setBatchDrawerSuccess('');
      setBulkImportStatus('');
    }
  };

  const handleMemberDrawerOpenChange: BusyGuardedDrawerOpenChange = open => {
    if (!open && !busy) {
      setSelectedMemberId(null);
      setMemberDrawerError('');
      setMemberDrawerSuccess('');
    }
  };

  return (
    <>
      <PageTitle eyebrow="GOVERNANÇA / DIRETÓRIO / ACESSO" title="Equipe & acesso">
        <div className="equipe-header-actions">
          <a className="button secondary" href="/api/credentials/trust">
            <Download size={16} />
            Exportar confiança v2
          </a>
          <button
            ref={lastBatchTriggerRef}
            type="button"
            className="button"
            aria-expanded={showBatchForm}
            aria-controls={showBatchForm ? 'equipe-batch-dialog' : undefined}
            aria-haspopup="dialog"
            onClick={event => {
              lastBatchTriggerRef.current = event.currentTarget;
              setShowBatchForm(open => !open);
              setBatchDrawerError('');
              setBatchDrawerSuccess('');
            }}
          >
            <UserPlus size={16} aria-hidden="true" />
            Convidar em lote
          </button>
        </div>
      </PageTitle>
      <p className="equipe-subtitle">
        Gestão de membros, papéis fiduciários e chaves criptográficas locais.
      </p>

      {error ? <Notice error>{error}</Notice> : null}
      {success ? <Notice>{success}</Notice> : null}

      {/* Batch Invitation Slide-over Dialog */}
      <SlideOverDialog
        id="equipe-batch-dialog"
        open={showBatchForm}
        onOpenChange={handleBatchDrawerOpenChange}
        busy={busy}
        title="Convidar em lote"
        description="Emita códigos de uso único para autores e revisores de uma só vez. Nenhum convite concede governança."
        closeLabel="Fechar convite em lote"
        className="equipe-batch-dialog"
        error={batchDrawerError}
        success={batchDrawerSuccess}
        returnFocusTo={lastBatchTriggerRef}
      >
        <div className="equipe-batch-import-wrap">
          <button
            type="button"
            className="button secondary equipe-batch-import-toggle"
            aria-expanded={showBulkImport}
            aria-controls="equipe-batch-import-panel"
            disabled={busy}
            onClick={() => setShowBulkImport(open => !open)}
          >
            <Upload size={15} aria-hidden="true" />
            <span>Colar lista ou importar CSV</span>
            {showBulkImport ? (
              <ChevronUp size={15} aria-hidden="true" />
            ) : (
              <ChevronDown size={15} aria-hidden="true" />
            )}
          </button>

          {showBulkImport ? (
            <div id="equipe-batch-import-panel" className="equipe-batch-import">
              <div className="equipe-batch-field">
                <label htmlFor="batch-bulk-input">
                  Lista de e-mails ou CSV (separados por vírgula, ponto e vírgula ou quebra de
                  linha)
                </label>
                <textarea
                  id="batch-bulk-input"
                  rows={4}
                  placeholder={'ana@empresa.com, bruno@empresa.com\ncarla@empresa.com;reviewer'}
                  value={bulkInputText}
                  disabled={busy}
                  onChange={event => setBulkInputText(event.target.value)}
                />
              </div>

              <div className="equipe-batch-import-controls">
                <div className="equipe-batch-field">
                  <label htmlFor="batch-bulk-default-role">Papel padrão</label>
                  <select
                    id="batch-bulk-default-role"
                    value={bulkDefaultRole}
                    disabled={busy}
                    onChange={event =>
                      setBulkDefaultRole(event.target.value as 'author' | 'reviewer')
                    }
                  >
                    <option value="author">Autoria</option>
                    <option value="reviewer">Revisão</option>
                  </select>
                </div>

                <div className="equipe-batch-field">
                  <label htmlFor="batch-bulk-csv">Importar arquivo .csv</label>
                  <input
                    id="batch-bulk-csv"
                    type="file"
                    accept=".csv,text/csv,.txt,text/plain"
                    disabled={busy}
                    onChange={event => void handleBulkCsvFileChange(event)}
                  />
                </div>
              </div>

              <div className="equipe-batch-import-actions">
                <button
                  type="button"
                  className="button secondary"
                  disabled={busy || !bulkInputText.trim()}
                  onClick={() => applyBulkImport(bulkInputText, bulkDefaultRole)}
                >
                  Aplicar à lista
                </button>
              </div>
            </div>
          ) : null}

          <p
            className={
              bulkImportStatus ? 'equipe-batch-import-status' : 'sr-only'
            }
            role="status"
            aria-live="polite"
            aria-atomic="true"
          >
            {bulkImportStatus}
          </p>
        </div>

        <form
          onSubmit={event => {
            event.preventDefault();
            const items = batchRows
              .map(row => ({ email: row.email.trim(), role: row.role }))
              .filter(row => row.email.length > 0);
            if (items.length === 0) {
              setBatchDrawerError('Informe ao menos um e-mail corporativo.');
              return;
            }
            void runOperation(async () => {
              const result = await api<BatchInviteResponse>('team/invitations/batch', { items });
              setIssuedInvites(result.issued);
              setBatchErrors(result.errors || []);
              setRevealedTokens({});
              setShowBulkImport(false);
              setBulkInputText('');
              setBulkImportStatus('');
              setBatchRows([
                { email: '', role: 'author' },
                { email: '', role: 'reviewer' },
              ]);
              setBatchDrawerSuccess(
                `${result.issued.length} convite(s) emitido(s). Copie e entregue cada código por canal confiável.`,
              );
            }, 'batch');
          }}
        >
          <div className="equipe-batch-rows">
            {batchRows.map((row, idx) => {
              const emailId = `batch-invite-email-${idx}`;
              const roleId = `batch-invite-role-${idx}`;
              return (
                <div className="equipe-batch-row" key={idx}>
                  <div className="equipe-batch-field">
                    <label htmlFor={emailId}>E-mail do convite {idx + 1}</label>
                    <input
                      id={emailId}
                      type="email"
                      placeholder="pessoa@empresa.com"
                      maxLength={254}
                      value={row.email}
                      disabled={busy}
                      onChange={event => {
                        const next = [...batchRows];
                        next[idx] = { ...next[idx], email: event.target.value };
                        setBatchRows(next);
                      }}
                    />
                  </div>
                  <div className="equipe-batch-field">
                    <label htmlFor={roleId}>Papel do convite {idx + 1}</label>
                    <select
                      id={roleId}
                      value={row.role}
                      disabled={busy}
                      onChange={event => {
                        const next = [...batchRows];
                        next[idx] = {
                          ...next[idx],
                          role: event.target.value as 'author' | 'reviewer',
                        };
                        setBatchRows(next);
                      }}
                    >
                      <option value="author">Autoria</option>
                      <option value="reviewer">Revisão</option>
                    </select>
                  </div>
                  <button
                    type="button"
                    className="equipe-icon-btn equipe-batch-remove-btn"
                    aria-label={`Remover linha ${idx + 1}`}
                    disabled={busy || batchRows.length <= 1}
                    onClick={() => setBatchRows(rows => rows.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={16} aria-hidden="true" />
                  </button>
                </div>
              );
            })}
          </div>
          <div className="equipe-batch-footer">
            <button
              type="button"
              className="button secondary"
              disabled={busy || batchRows.length >= 50}
              onClick={() => setBatchRows(rows => [...rows, { email: '', role: 'author' }])}
            >
              <Plus size={15} />
              Adicionar linha
            </button>
            <button type="submit" className="button" disabled={busy}>
              <UserPlus size={15} />
              {busy ? 'Emitindo convites…' : 'Gerar convites em lote'}
            </button>
          </div>
        </form>

        {batchErrors.length > 0 ? (
          <div style={{ marginTop: 16 }}>
            <Notice error>
              {batchErrors.map((item, i) => (
                <div key={i}>
                  <strong>{item.email || 'Linha inválida'}</strong>: {item.error}
                </div>
              ))}
            </Notice>
          </div>
        ) : null}

        {issuedInvites.length > 0 ? (
          <div className="equipe-issued-section">
            {issuedInvites.length >= 2 ? (
              <div className="equipe-issued-header">
                <span className="equipe-issued-count">
                  {issuedInvites.length} convites emitidos
                </span>
                <CopyButton
                  value={formatIssuedInvitesBulkCopy(
                    typeof window !== 'undefined' ? window.location.origin : '',
                    issuedInvites,
                  )}
                  label="Copiar todos os links"
                  copiedLabel="Todos os links copiados"
                  copiedAnnouncement={`${issuedInvites.length} links de convite copiados para a área de transferência.`}
                  failedAnnouncement="Não foi possível copiar todos os links de convite."
                  className="button secondary"
                  onCopyError={() =>
                    setBatchDrawerError('Não foi possível copiar para a área de transferência.')
                  }
                />
              </div>
            ) : null}
            <ul className="equipe-issued-list" aria-label="Códigos de convite emitidos">
              {issuedInvites.map(item => {
                const visible = Boolean(revealedTokens[item.id]);
                const inviteLink = buildInviteRegistrationLink(
                  typeof window !== 'undefined' ? window.location.origin : '',
                  item.token,
                );
                return (
                  <li className="equipe-issued-item" key={item.id}>
                    <div>
                      <strong>{item.email}</strong>{' '}
                      <span className={`equipe-role-badge role-${item.role}`}>
                        {roleLabel(item.role)}
                      </span>
                      <div className="equipe-member-email">
                        Válido até {new Date(item.expiresAt).toLocaleString('pt-BR')} · compartilhe o
                        link de convite ou o código para <strong>/registro</strong>
                      </div>
                    </div>
                    <div className="equipe-issued-code-wrap">
                      <input
                        type={visible ? 'text' : 'password'}
                        readOnly
                        aria-label={`Código de convite para ${item.email}`}
                        value={item.token}
                        autoComplete="off"
                      />
                      <button
                        type="button"
                        className="equipe-icon-btn"
                        aria-label={visible ? 'Ocultar código' : 'Mostrar código'}
                        aria-pressed={visible}
                        onClick={() =>
                          setRevealedTokens(prev => ({ ...prev, [item.id]: !prev[item.id] }))
                        }
                      >
                        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                      <CopyButton
                        value={item.token}
                        label="Copiar código"
                        copiedLabel="Copiado"
                        copiedAnnouncement={`Código de convite para ${item.email} copiado.`}
                        failedAnnouncement="Não foi possível copiar o código de convite."
                        className="button secondary"
                        onCopyError={() =>
                          setBatchDrawerError('Não foi possível copiar para a área de transferência.')
                        }
                      />
                      <CopyButton
                        value={inviteLink}
                        label="Copiar link"
                        copiedLabel="Link copiado"
                        copiedAnnouncement={`Link de convite para ${item.email} copiado.`}
                        failedAnnouncement="Não foi possível copiar o link de convite."
                        className="button secondary"
                        onCopyError={() =>
                          setBatchDrawerError('Não foi possível copiar para a área de transferência.')
                        }
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}
      </SlideOverDialog>

      {/* Sub-tab Bar */}
      <div className="equipe-tabs" role="tablist" aria-label="Abas de gestão da equipe">
        <button
          ref={el => {
            tabRefs.current[0] = el;
          }}
          type="button"
          role="tab"
          id="tab-members"
          aria-selected={activeTab === 'members'}
          aria-controls="panel-members"
          tabIndex={activeTab === 'members' ? 0 : -1}
          className={'equipe-tab' + (activeTab === 'members' ? ' active' : '')}
          onClick={() => setActiveTab('members')}
          onKeyDown={event => handleTabKeyDown(event, 0)}
        >
          Membros ({counts?.total ?? '–'})
        </button>
        <button
          ref={el => {
            tabRefs.current[1] = el;
          }}
          type="button"
          role="tab"
          id="tab-invitations"
          aria-selected={activeTab === 'invitations'}
          aria-controls="panel-invitations"
          tabIndex={activeTab === 'invitations' ? 0 : -1}
          className={'equipe-tab' + (activeTab === 'invitations' ? ' active' : '')}
          onClick={() => setActiveTab('invitations')}
          onKeyDown={event => handleTabKeyDown(event, 1)}
        >
          Convites ({counts?.pendingInvitations ?? 0} pendentes)
        </button>
        <button
          ref={el => {
            tabRefs.current[2] = el;
          }}
          type="button"
          role="tab"
          id="tab-activations"
          aria-selected={activeTab === 'activations'}
          aria-controls="panel-activations"
          tabIndex={activeTab === 'activations' ? 0 : -1}
          className={'equipe-tab' + (activeTab === 'activations' ? ' active' : '')}
          onClick={() => setActiveTab('activations')}
          onKeyDown={event => handleTabKeyDown(event, 2)}
        >
          Ativações ({counts?.pendingActivations ?? 0})
        </button>
      </div>

      {/* TAB 1: MEMBROS */}
      {activeTab === 'members' ? (
        <div
          role="tabpanel"
          id="panel-members"
          aria-labelledby="tab-members"
          className="equipe-split"
        >
          <section className="equipe-primary">
            <div className="equipe-toolbar">
              <SearchFilterField
                className="api-tokens-search"
                ariaLabel="Filtrar membros"
                placeholder="Filtrar membros por nome, e-mail ou fingerprint…"
                clearLabel="Limpar busca"
                value={memberSearchInput}
                onChange={setMemberSearchInput}
                searchIconSize={16}
                clearIconSize={15}
              />
              <select
                aria-label="Filtrar por papel"
                value={memberRole}
                onChange={event => {
                  const next = applyTeamHubFilterChange(currentQueryState, {
                    role: event.target.value as TeamMemberRoleFilter,
                  });
                  setMemberRole(next.role);
                  setMemberPage(next.page);
                }}
              >
                <option value="all">Papel: Todos</option>
                <option value="author">Papel: Autoria</option>
                <option value="reviewer">Papel: Revisão</option>
                <option value="owner">Papel: Governança</option>
              </select>
              <select
                aria-label="Filtrar por status"
                value={memberStatus}
                onChange={event => {
                  const next = applyTeamHubFilterChange(currentQueryState, {
                    status: event.target.value as TeamMemberStatusFilter,
                  });
                  setMemberStatus(next.status);
                  setMemberPage(next.page);
                }}
              >
                <option value="all">Status: Todas</option>
                <option value="active">Status: Ativas</option>
                <option value="revoked">Status: Revogada</option>
              </select>
              {memberFiltersActive ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={clearMemberFilters}
                >
                  Limpar filtros
                </button>
              ) : null}
              <button
                type="button"
                className="button secondary equipe-export-btn"
                aria-label="Exportar diretório filtrado de membros em CSV"
                disabled={
                  exportingCsv ||
                  membersQuery.isPending ||
                  (membersQuery.data?.total ?? 0) === 0
                }
                onClick={() => void handleExportMembersCsv()}
              >
                <Download size={15} aria-hidden="true" />
                <span>{exportingCsv ? 'Exportando CSV…' : 'Exportar CSV'}</span>
              </button>
            </div>

            <QueryPanelState
              isPending={membersQuery.isPending}
              isError={Boolean(membersQuery.error)}
              error={membersQuery.error}
              errorMessage="Não foi possível carregar o diretório de membros."
              onRetry={() => void membersQuery.refetch()}
              retryDisabled={membersQuery.isFetching}
            >
              {membersList.length === 0 ? (
              <div className="panel">
                {memberFiltersActive ? (
                  <Empty title="Nenhum membro corresponde aos filtros">
                    <p>
                      Ajuste os critérios selecionados ou limpe os filtros para ver todos os
                      membros.
                    </p>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={clearMemberFilters}
                    >
                      Limpar filtros
                    </button>
                  </Empty>
                ) : (
                  <Empty title="Nenhum membro registrado">
                    <p>Use “Convidar em lote” para adicionar novas pessoas ao diretório.</p>
                  </Empty>
                )}
              </div>
            ) : (
              <div className="panel equipe-table-panel">
                <div className="equipe-table-wrap">
                  <table className="equipe-table">
                    <thead>
                      <tr>
                        <th scope="col">Nome</th>
                        <th scope="col">Papel</th>
                        <th scope="col">Status</th>
                        <th scope="col">Fingerprint BLAKE3</th>
                      </tr>
                    </thead>
                    <tbody>
                      {membersList.map(member => {
                        const isSelected = selectedMember?.id === member.id;
                        return (
                          <tr key={member.id} className={isSelected ? 'selected' : undefined}>
                            <td>
                              <button
                                type="button"
                                className="equipe-member-trigger"
                                aria-haspopup="dialog"
                                aria-expanded={isSelected}
                                aria-controls={isSelected ? 'equipe-member-dialog' : undefined}
                                onClick={event => {
                                  lastMemberTriggerRef.current = event.currentTarget;
                                  const memberRecoveryCount =
                                    membersQuery.data?.recoveryRequests.filter(
                                      req =>
                                        req.targetId === member.id &&
                                        req.revision === member.revision,
                                    ).length ?? 0;
                                  setSelectedMemberId(member.id);
                                  setTargetRole(member.role === 'author' ? 'reviewer' : 'author');
                                  setAccountAction(
                                    resolveDefaultAccountAction(member.status, memberRecoveryCount),
                                  );
                                  setRecoveryRequestId('');
                                  setRecoveryToken('');
                                  setMemberDrawerError('');
                                  setMemberDrawerSuccess('');
                                }}
                              >
                                <span className="equipe-member-name">{member.name}</span>
                                <span className="equipe-member-email">{member.email}</span>
                              </button>
                            </td>
                            <td>
                              <span className={`equipe-role-badge role-${member.role}`}>
                                {roleLabel(member.role)}
                              </span>
                            </td>
                            <td>
                              <span className={`equipe-status-pill status-${member.status}`}>
                                {member.status === 'active' ? 'Ativa' : 'Revogada'}
                              </span>
                            </td>
                            <td>
                              <div className="equipe-fp-cell">
                                <span>{shortFingerprint(member.fingerprint)}</span>
                                <CopyButton
                                  value={member.fingerprint}
                                  className="equipe-icon-btn"
                                  title="Copiar fingerprint"
                                  ariaLabel={`Copiar fingerprint de ${member.name}`}
                                  copiedAnnouncement={`Fingerprint de ${member.name} copiado.`}
                                  failedAnnouncement="Não foi possível copiar o fingerprint."
                                  onCopySuccess={() => {
                                    setSuccess(`Fingerprint de ${member.name} copiado.`);
                                  }}
                                  onCopyError={() =>
                                    setError('Não foi possível copiar o fingerprint.')
                                  }
                                />
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div className="equipe-pagination">
                  <span>
                    Página {membersQuery.data?.page ?? 1} de {membersQuery.data?.totalPages ?? 1} ·{' '}
                    {membersQuery.data?.total ?? 0} conta(s)
                  </span>
                  <div className="equipe-pagination-btns">
                    <button
                      type="button"
                      className="arkhe-control-btn"
                      disabled={memberPage <= 1}
                      onClick={() => setMemberPage(p => Math.max(1, p - 1))}
                    >
                      Anterior
                    </button>
                    <button
                      type="button"
                      className="arkhe-control-btn"
                      disabled={memberPage >= (membersQuery.data?.totalPages ?? 1)}
                      onClick={() => setMemberPage(p => p + 1)}
                    >
                      Próxima
                    </button>
                  </div>
                </div>
              </div>
              )}
            </QueryPanelState>
          </section>

          {/* Right-hand Slide-over Member Inspection Dialog */}
          <SlideOverDialog
            id="equipe-member-dialog"
            open={Boolean(selectedMember)}
            onOpenChange={handleMemberDrawerOpenChange}
            busy={busy}
            title={selectedMember?.name ?? ''}
            headerExtra={
              selectedMember ? (
                <span className={`equipe-status-pill status-${selectedMember.status}`}>
                  {selectedMember.status === 'active' ? 'Ativa' : 'Revogada'}
                </span>
              ) : null
            }
            description={selectedMember?.email}
            closeLabel="Fechar painel"
            className="equipe-drawer"
            error={memberDrawerError}
            success={memberDrawerSuccess}
            returnFocusTo={lastMemberTriggerRef}
          >
            {selectedMember ? (
              <>
                <div className="equipe-drawer-meta-row">
                  <span>Papel atual</span>
                  <span className={`equipe-role-badge role-${selectedMember.role}`}>
                    {roleLabel(selectedMember.role)}
                  </span>
                </div>

                <div className="equipe-fp-box">
                  <div className="equipe-fp-box-head">
                    <span>FINGERPRINT BLAKE3</span>
                    <CopyButton
                      value={selectedMember.fingerprint}
                      label="Copiar"
                      copiedLabel="Copiado"
                      copiedAnnouncement={`Fingerprint de ${selectedMember.name} copiado.`}
                      failedAnnouncement="Não foi possível copiar o fingerprint."
                      className="equipe-fp-copy-link"
                      iconSize={13}
                      onCopyError={() =>
                        setMemberDrawerError('Não foi possível copiar para a área de transferência.')
                      }
                    />
                  </div>
                  <p className="equipe-fp-value">b3:{selectedMember.fingerprint}</p>
                </div>

              {/* Role History Timeline */}
              <div className="equipe-drawer-section">
                <h3>Histórico de papéis</h3>
                <div className="equipe-timeline">
                  {[...selectedMember.roleHistory].reverse().map((entry, idx) => (
                    <div
                      key={`${entry.revision}-${idx}`}
                      className={'equipe-timeline-item' + (idx === 0 ? ' current' : '')}
                    >
                      <span className="equipe-timeline-dot" aria-hidden="true" />
                      <div className="equipe-timeline-title">
                        {entry.previousRole
                          ? `${roleLabel(entry.previousRole)} → ${roleLabel(entry.role)}`
                          : `Ingresso como ${roleLabel(entry.role)}`}
                      </div>
                      <div className="equipe-timeline-sub">
                        {entry.actorName
                          ? `Assinado por ${entry.actorName}`
                          : 'Provisionamento inicial'}{' '}
                        · {formatDateShort(entry.validFrom)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Key History */}
              <div className="equipe-drawer-section">
                <h3>Histórico de chaves</h3>
                <div className="equipe-key-list">
                  <div className="equipe-key-item">
                    <span className="equipe-fp-cell">
                      {shortFingerprint(selectedMember.fingerprint)}
                    </span>
                    <span className={`equipe-status-pill status-${selectedMember.status}`}>
                      {selectedMember.status === 'active' ? 'Ativa' : 'Revogada'}
                    </span>
                  </div>
                  {selectedMember.keyHistory.map((item, idx) => (
                    <div className="equipe-key-item" key={idx}>
                      <span className="equipe-fp-cell">{shortFingerprint(item.fingerprint)}</span>
                      <span className="equipe-status-pill status-revoked">
                        {item.status === 'revoked' ? 'Revogada' : 'Substituída'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Local Ed25519 Role Reassignment Form */}
              {selectedMember.role !== 'owner' ? (
                <>
                  {selectedMember.status === 'active' ? (
                    <form
                      key={`role-${selectedMember.id}-${selectedMember.revision}`}
                      className="equipe-drawer-section equipe-drawer-form"
                      onSubmit={event => {
                        event.preventDefault();
                        const form = event.currentTarget;
                        void runOperation(async () => {
                          await withValidatedPemKey(roleKeyInputRef.current, async pem => {
                            const challenge = await api<{ id: string; statement: string }>(
                              `team/members/${selectedMember.id}/role-challenge`,
                              { role: targetRole },
                            );
                            const signature = await signLocally(pem, challenge.statement);
                            await api(`team/members/${selectedMember.id}/role`, {
                              challengeId: challenge.id,
                              signature,
                            });
                            form.reset();
                            setMemberDrawerSuccess(
                              `Papel de ${selectedMember.name} atualizado para ${roleLabel(targetRole)} com assinatura local. Sessões anteriores foram encerradas.`,
                            );
                          });
                        }, 'member');
                      }}
                    >
                      <h3>Reatribuir papel</h3>
                      <fieldset disabled={busy}>
                        <label>
                          Papel de destino
                          <select
                            value={targetRole}
                            onChange={event =>
                              setTargetRole(event.target.value as 'author' | 'reviewer')
                            }
                          >
                            <option value="author">Autoria</option>
                            <option value="reviewer">Revisão</option>
                          </select>
                        </label>
                        <PemKeyFileInput
                          ref={roleKeyInputRef}
                          label="Chave de governança (.pem)"
                          name="governanceKey"
                          required
                          disabled={busy}
                        />
                        <label className="checkbox">
                          <input type="checkbox" required />
                          Registrar transição na trilha de auditoria local com assinatura
                          criptográfica.
                        </label>
                        <button
                          type="submit"
                          className="button full"
                          disabled={busy || targetRole === selectedMember.role}
                        >
                          <PenTool size={15} />
                          {busy ? 'Assinando…' : 'Assinar transição'}
                        </button>
                      </fieldset>
                    </form>
                  ) : null}

                  {/* Revocation & Recovery Controls */}
                  <details className="equipe-drawer-section equipe-drawer-details">
                    <summary>Revogação e recuperação de conta</summary>
                    <form
                      key={`acct-${selectedMember.id}-${selectedMember.revision}`}
                      className="equipe-drawer-form"
                      onSubmit={event => {
                        event.preventDefault();
                        const form = event.currentTarget;
                        void runOperation(async () => {
                          await withValidatedPemKey(accountKeyInputRef.current, async pem => {
                            const challenge = await api<{ id: string; statement: string }>(
                              `accounts/${selectedMember.id}/challenge`,
                              {
                                action: accountAction,
                                ...(accountAction === 'approve-recovery'
                                  ? { requestId: recoveryRequestId }
                                  : {}),
                              },
                            );
                            const signature = await signLocally(pem, challenge.statement);
                            const result = await api<{ token?: string }>(
                              `accounts/${selectedMember.id}/execute`,
                              { challengeId: challenge.id, signature },
                            );
                            setRecoveryToken(result.token || '');
                            form.reset();
                            setMemberDrawerSuccess(
                              result.token
                                ? 'Código de recuperação gerado (válido por 24h). Entregue-o por canal independente.'
                                : 'Decisão assinada registrada e sessões anteriores encerradas.',
                            );
                          });
                        }, 'member');
                      }}
                    >
                      <fieldset disabled={busy}>
                        <label>
                          Ação de ciclo de vida
                          <select
                            value={accountAction}
                            onChange={event => {
                              setAccountAction(
                                event.target.value as
                                  | 'revoke'
                                  | 'issue-recovery'
                                  | 'approve-recovery',
                              );
                              setRecoveryToken('');
                            }}
                          >
                            <option value="revoke" disabled={selectedMember.status === 'revoked'}>
                              Revogar conta e sessões
                            </option>
                            <option value="issue-recovery">Emitir código de recuperação</option>
                            <option value="approve-recovery">
                              Aprovar recuperação solicitada ({memberRecoveries.length})
                            </option>
                          </select>
                        </label>
                        {accountAction === 'approve-recovery' ? (
                          <>
                            <label>
                              Solicitação pendente
                              <select
                                required
                                value={recoveryRequestId}
                                onChange={event => setRecoveryRequestId(event.target.value)}
                              >
                                <option value="">Selecione uma solicitação</option>
                                {memberRecoveries.map(req => (
                                  <option key={req.id} value={req.id}>
                                    {req.id.slice(0, 8)} · {shortFingerprint(req.fingerprint)}
                                  </option>
                                ))}
                              </select>
                            </label>
                            {selectedRecovery ? (
                              <label>
                                Nova chave pública
                                <textarea readOnly rows={3} value={selectedRecovery.publicKey} />
                              </label>
                            ) : null}
                          </>
                        ) : null}
                        <PemKeyFileInput
                          ref={accountKeyInputRef}
                          label="Chave de governança (.pem)"
                          name="ownerKey"
                          required
                          disabled={busy}
                        />
                        <label className="checkbox">
                          <input type="checkbox" required />
                          Conferi a identidade e autorizo esta ação assinada.
                        </label>
                        <button type="submit" className="button secondary full" disabled={busy}>
                          <ShieldCheck size={15} />
                          {busy ? 'Processando…' : 'Assinar decisão'}
                        </button>
                      </fieldset>
                    </form>
                    {recoveryToken ? (
                      <div className="equipe-issued-item" style={{ marginTop: 12 }}>
                        <div>
                          <strong>Código de recuperação</strong>
                          <div className="equipe-member-email">
                            Oriente a pessoa a abrir <strong>/recuperar</strong>.
                          </div>
                        </div>
                        <CopyButton
                          value={recoveryToken}
                          label="Copiar código"
                          copiedLabel="Copiado"
                          copiedAnnouncement="Código de recuperação copiado."
                          failedAnnouncement="Não foi possível copiar o código de recuperação."
                          className="button secondary"
                          onCopySuccess={() => {
                            setMemberDrawerSuccess('Código de recuperação copiado.');
                          }}
                          onCopyError={() =>
                            setMemberDrawerError('Não foi possível copiar o código de recuperação.')
                          }
                        />
                      </div>
                    ) : null}
                  </details>
                </>
              ) : (
                <div className="equipe-drawer-section">
                  <Notice>
                    Contas de governança exigem recuperação operacional independente e não sofrem
                    alteração de papel por este fluxo.
                  </Notice>
                </div>
              )}
              </>
            ) : null}
          </SlideOverDialog>
        </div>
      ) : null}

      {/* TAB 2: CONVITES */}
      {activeTab === 'invitations' ? (
        <div role="tabpanel" id="panel-invitations" aria-labelledby="tab-invitations">
          <div className="equipe-primary">
            <div className="equipe-toolbar">
              <div className="equipe-search-wrap">
                <Search size={16} className="equipe-search-icon" aria-hidden="true" />
                <input
                  ref={inviteSearchRef}
                  type="search"
                  aria-label="Filtrar convites"
                  placeholder="Filtrar convites por e-mail…"
                  value={inviteSearchInput}
                  onChange={event => {
                    setInviteSearchInput(event.target.value);
                  }}
                />
              </div>
              <select
                aria-label="Filtrar convites por papel"
                value={inviteRole}
                onChange={event => {
                  const next = applyTeamHubFilterChange(currentQueryState, {
                    irole: event.target.value as TeamInvitationRoleFilter,
                  });
                  setInviteRole(next.irole);
                  setInvitePage(next.ipage);
                }}
              >
                <option value="all">Papel: Todos</option>
                <option value="author">Papel: Autoria</option>
                <option value="reviewer">Papel: Revisão</option>
              </select>
              <select
                aria-label="Filtrar convites por status"
                value={inviteStatus}
                onChange={event => {
                  const next = applyTeamHubFilterChange(currentQueryState, {
                    istatus: event.target.value as TeamInvitationStatusFilter,
                  });
                  setInviteStatus(next.istatus);
                  setInvitePage(next.ipage);
                }}
              >
                <option value="all">Status: Todos</option>
                <option value="pending">Pendentes</option>
                <option value="consumed">Utilizados</option>
                <option value="revoked">Revogados</option>
                <option value="expired">Expirados</option>
              </select>
              {inviteFiltersActive ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={clearInviteFilters}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>

            <QueryPanelState
              isPending={invitationsQuery.isPending}
              isError={Boolean(invitationsQuery.error)}
              error={invitationsQuery.error}
              errorMessage="Não foi possível carregar os convites."
              onRetry={() => void invitationsQuery.refetch()}
              retryDisabled={invitationsQuery.isFetching}
            >
              {(invitationsQuery.data?.invitations.length ?? 0) === 0 ? (
              <div className="panel">
                {inviteFiltersActive ? (
                  <Empty title="Nenhum convite corresponde aos filtros">
                    <p>
                      Ajuste os critérios selecionados ou limpe os filtros para ver todos os
                      convites.
                    </p>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={clearInviteFilters}
                    >
                      Limpar filtros
                    </button>
                  </Empty>
                ) : (
                  <Empty title="Nenhum convite registrado">
                    <p>Use “Convidar em lote” para emitir códigos de registro de uso único.</p>
                  </Empty>
                )}
              </div>
            ) : (
              <div className="panel equipe-table-panel">
                <div className="equipe-table-wrap">
                  <table className="equipe-table">
                    <thead>
                      <tr>
                        <th scope="col">E-mail</th>
                        <th scope="col">Papel</th>
                        <th scope="col">Status</th>
                        <th scope="col">Emitido em</th>
                        <th scope="col">Detalhes</th>
                        <th scope="col">Ações</th>
                      </tr>
                    </thead>
                    <tbody>
                      {invitationsQuery.data!.invitations.map(inv => (
                        <tr key={inv.id}>
                          <td>
                            <div className="equipe-member-name">{inv.email}</div>
                            <div className="equipe-member-email">Por {inv.createdByName}</div>
                          </td>
                          <td>
                            <span className={`equipe-role-badge role-${inv.role}`}>
                              {roleLabel(inv.role)}
                            </span>
                          </td>
                          <td>
                            <span className={`equipe-status-pill status-${inv.status}`}>
                              {inviteStatusLabel(inv.status)}
                            </span>
                          </td>
                          <td>{new Date(inv.createdAt).toLocaleString('pt-BR')}</td>
                          <td>
                            {inv.status === 'revoked' && inv.revokedAt ? (
                              <span className="equipe-member-email">
                                Revogado por {inv.revokedByName || inv.revokedBy || 'governança'} em{' '}
                                {new Date(inv.revokedAt).toLocaleString('pt-BR')}
                              </span>
                            ) : inv.status === 'consumed' && inv.consumedAt ? (
                              <span className="equipe-member-email">
                                Usado em {new Date(inv.consumedAt).toLocaleString('pt-BR')}
                              </span>
                            ) : inv.expiresAtIso ? (
                              <span className="equipe-member-email">
                                Expira em {new Date(inv.expiresAtIso).toLocaleString('pt-BR')}
                              </span>
                            ) : (
                              '–'
                            )}
                          </td>
                          <td>
                            <div className="equipe-invite-actions">
                              {inv.status === 'pending' ? (
                                <button
                                  type="button"
                                  className="arkhe-control-btn arkhe-control-btn--danger"
                                  aria-haspopup="dialog"
                                  disabled={busy}
                                  onClick={event => {
                                    confirmTriggerRef.current = event.currentTarget;
                                    confirmFallbackRef.current = inviteSearchRef.current;
                                    setConfirmError('');
                                    setConfirmAction({
                                      kind: 'revoke-invitation',
                                      id: inv.id,
                                      email: inv.email,
                                      role: inv.role,
                                    });
                                  }}
                                >
                                  Revogar
                                </button>
                              ) : null}
                              {inv.status !== 'consumed' ? (
                                <button
                                  type="button"
                                  className="arkhe-control-btn"
                                  disabled={busy}
                                  onClick={event => {
                                    lastBatchTriggerRef.current = event.currentTarget;
                                    void runOperation(async () => {
                                      const res = await api<BatchInviteResponse>(
                                        'team/invitations/batch',
                                        { items: [{ email: inv.email, role: inv.role }] },
                                      );
                                      setIssuedInvites(res.issued);
                                      setBatchErrors(res.errors || []);
                                      setShowBatchForm(true);
                                      setBatchDrawerSuccess(`Novo convite emitido para ${inv.email}.`);
                                    }, 'batch');
                                  }}
                                >
                                  <RefreshCw size={12} style={{ marginRight: 4 }} />
                                  Reemitir
                                </button>
                              ) : (
                                <span className="equipe-member-email">–</span>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="equipe-pagination">
                  <span>
                    Página {invitationsQuery.data?.page ?? 1} de{' '}
                    {invitationsQuery.data?.totalPages ?? 1} · {invitationsQuery.data?.total ?? 0}{' '}
                    convite(s)
                  </span>
                  <div className="equipe-pagination-btns">
                    <button
                      type="button"
                      className="arkhe-control-btn"
                      disabled={invitePage <= 1}
                      onClick={() => setInvitePage(p => Math.max(1, p - 1))}
                    >
                      Anterior
                    </button>
                    <button
                      type="button"
                      className="arkhe-control-btn"
                      disabled={invitePage >= (invitationsQuery.data?.totalPages ?? 1)}
                      onClick={() => setInvitePage(p => p + 1)}
                    >
                      Próxima
                    </button>
                  </div>
                </div>
              </div>
              )}
            </QueryPanelState>
          </div>
        </div>
      ) : null}

      {/* TAB 3: ATIVAÇÕES */}
      {activeTab === 'activations' ? (
        <div role="tabpanel" id="panel-activations" aria-labelledby="tab-activations">
          <section className="credential-requests">
            <div className="section-heading">
              <h2 ref={activationsHeadingRef} tabIndex={-1}>
                <Clock3 size={20} />
                Solicitações de ativação
              </h2>
              <span>{pendingActivations.length} pendentes</span>
            </div>
            <QueryPanelState
              isPending={credentialsQuery.isPending}
              isError={Boolean(credentialsQuery.error)}
              error={credentialsQuery.error}
              errorMessage="Não foi possível carregar as solicitações de ativação."
              onRetry={() => void credentialsQuery.refetch()}
              retryDisabled={credentialsQuery.isFetching}
            >
              {pendingActivations.length ? (
              <div className="credential-review-grid">
                <div className="credential-request-list">
                  {pendingActivations.map(row => (
                    <button
                      key={row.id}
                      type="button"
                      aria-pressed={selectedActivationId === row.id}
                      className={
                        'credential-request-item ' +
                        (selectedActivationId === row.id ? 'selected' : '')
                      }
                      onClick={() => {
                        setSelectedActivationId(row.id);
                        setError('');
                        setSuccess('');
                      }}
                    >
                      <span className="credential-request-avatar">
                        {row.name.slice(0, 1).toUpperCase()}
                      </span>
                      <span>
                        <strong>{row.name}</strong>
                        <small>{row.email}</small>
                        <span className="role-chip">{roleLabel(row.role)}</span>
                      </span>
                      <span className="credential-status pending">Analisar</span>
                    </button>
                  ))}
                </div>
                {reviewingActivation ? (
                  <form
                    key={reviewingActivation.id}
                    className="panel credential-review"
                    onSubmit={event => {
                      event.preventDefault();
                      void runOperation(async () => {
                        await withValidatedPemKey(activationKeyInputRef.current, async pem => {
                          const challenge = await api<{ statement: string }>(
                            `credentials/requests/${reviewingActivation.id}/challenge`,
                          );
                          const signature = await signLocally(pem, challenge.statement);
                          await api(`credentials/requests/${reviewingActivation.id}/approve`, {
                            signature,
                          });
                          setSelectedActivationId('');
                          setSuccess(
                            'Credencial ativada com assinatura da governança. A identidade já pode acessar o ambiente.',
                          );
                        });
                      });
                    }}
                  >
                    <p className="eyebrow">CONFERÊNCIA DA IDENTIDADE</p>
                    <h2>{reviewingActivation.name}</h2>
                    <dl>
                      <div>
                        <dt>E-mail</dt>
                        <dd>{reviewingActivation.email}</dd>
                      </div>
                      <div>
                        <dt>Papel</dt>
                        <dd>{roleLabel(reviewingActivation.role)}</dd>
                      </div>
                      <div>
                        <dt>Solicitado em</dt>
                        <dd>{new Date(reviewingActivation.createdAt).toLocaleString('pt-BR')}</dd>
                      </div>
                    </dl>
                    <label>
                      Chave pública da pessoa
                      <textarea readOnly rows={3} value={reviewingActivation.publicKey} className="mono" />
                    </label>
                    <small>Fingerprint BLAKE3 da chave SPKI</small>
                    <Digest value={reviewingActivation.fingerprint} />
                    <Notice>
                      Confira a identidade e o fingerprint por um canal independente antes de
                      ativar. A assinatura vincula esta pessoa, este papel e esta chave.
                    </Notice>
                    <PemKeyFileInput
                      ref={activationKeyInputRef}
                      label="Sua chave de governança Ed25519 (.pem)"
                      name="governanceKey"
                      required
                      disabled={busy}
                    />
                    <label className="checkbox">
                      <input type="checkbox" required disabled={busy} />
                      Conferi a identidade, o papel e a chave pública e autorizo esta ativação.
                    </label>
                    <button className="button full" disabled={busy}>
                      <CheckCircle2 size={16} />
                      {busy ? 'Validando…' : 'Assinar e ativar credencial'}
                    </button>
                    <button
                      className="button secondary full reject-credential"
                      type="button"
                      aria-haspopup="dialog"
                      disabled={busy}
                      onClick={event => {
                        confirmTriggerRef.current = event.currentTarget;
                        confirmFallbackRef.current = activationsHeadingRef.current;
                        setConfirmError('');
                        setConfirmAction({
                          kind: 'reject-activation',
                          id: reviewingActivation.id,
                          name: reviewingActivation.name,
                          email: reviewingActivation.email,
                          role: reviewingActivation.role,
                        });
                      }}
                    >
                      <XCircle size={16} />
                      Rejeitar solicitação
                    </button>
                  </form>
                ) : (
                  <div className="panel">
                    <Empty title="Selecione uma solicitação">
                      <p>Confira a identidade e o papel antes de assinar a ativação.</p>
                    </Empty>
                  </div>
                )}
              </div>
            ) : (
              <div className="panel">
                <Empty title="Nenhuma ativação pendente">
                  <p>
                    As pessoas que concluírem o registro por convite aparecerão aqui para sua
                    análise.
                  </p>
                </Empty>
              </div>
              )}
            </QueryPanelState>

            {decidedActivations.length > 0 ? (
              <details className="panel credential-history">
                <summary>Ver decisões anteriores</summary>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Identidade</th>
                        <th scope="col">Papel</th>
                        <th scope="col">Decisão</th>
                        <th scope="col">Data</th>
                      </tr>
                    </thead>
                    <tbody>
                      {decidedActivations.map(row => (
                          <tr key={row.id}>
                            <td>
                              {row.name}
                              <small className="credential-table-email">{row.email}</small>
                            </td>
                            <td>{roleLabel(row.role)}</td>
                            <td>
                              <span
                                className={
                                  'credential-status ' +
                                  (row.status === 'approved' ? 'active' : 'rejected')
                                }
                              >
                                {row.status === 'approved' ? 'Ativada' : 'Rejeitada'}
                              </span>
                            </td>
                            <td>
                              {row.reviewedAt
                                ? new Date(row.reviewedAt).toLocaleString('pt-BR')
                                : '–'}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ) : null}
          </section>
        </div>
      ) : null}

      <ConfirmDialog
        id="equipe-confirm-dialog"
        open={Boolean(confirmAction)}
        onOpenChange={open => {
          if (!open && !busy) {
            setConfirmAction(null);
            setConfirmError('');
          }
        }}
        eyebrow={
          confirmAction?.kind === 'revoke-invitation'
            ? 'CONFIRMAÇÃO DE REVOGAÇÃO'
            : 'CONFIRMAÇÃO DE REJEIÇÃO'
        }
        title={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Revogar convite pendente'
            : 'Rejeitar solicitação de ativação'
        }
        details={
          confirmAction?.kind === 'revoke-invitation'
            ? [
                { label: 'E-mail', value: confirmAction.email },
                { label: 'Papel', value: roleLabel(confirmAction.role) },
              ]
            : confirmAction
              ? [
                  { label: 'Identidade', value: confirmAction.name },
                  { label: 'E-mail', value: confirmAction.email },
                  { label: 'Papel', value: roleLabel(confirmAction.role) },
                ]
              : undefined
        }
        warning={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Esta ação é irreversível. O código de convite emitido será invalidado imediatamente e não poderá ser reutilizado.'
            : 'Esta ação é irreversível. A solicitação de ativação será rejeitada permanentemente e nenhum acesso será concedido.'
        }
        confirmLabel={
          confirmAction?.kind === 'revoke-invitation'
            ? 'Confirmar revogação'
            : 'Confirmar rejeição'
        }
        pendingLabel={
          confirmAction?.kind === 'revoke-invitation' ? 'Revogando…' : 'Rejeitando…'
        }
        busy={busy}
        error={confirmError}
        returnFocusTo={confirmTriggerRef}
        fallbackFocusRef={confirmFallbackRef}
        onConfirm={executeConfirmAction}
      />
    </>
  );
}

export default function EquipePage() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <EquipeContent />
    </Suspense>
  );
}
