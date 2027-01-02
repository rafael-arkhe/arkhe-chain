'use client';

import { Suspense, useEffect, useMemo, useRef, useState } from 'react';
import dynamic from 'next/dynamic';
import { useRouter, useSearchParams } from 'next/navigation';
import * as Tabs from '@radix-ui/react-tabs';
import { useQuery } from '@tanstack/react-query';
import {
  Download,
  FileCode2,
  GitBranch,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import { api, ApiError, formatUiError, resolveGovernanceAccessState } from '@/lib/client';
import type { User } from '@/lib/types';
import {
  advanceRpcIdempotencyStep,
  buildConformanceReport,
  buildUsfAuditArtifactBundle,
  buildUsfViewHref,
  buildXcfReviewSummaryJson,
  detectDependencyCycles,
  evaluateTemporaryCleanup,
  filterUsfLabs,
  filterUsfNegVectors,
  filterXcfFindings,
  formatTelemetryFreshnessLabelPtBr,
  hasActiveUsfListFilters,
  isUsfAcMatrixTelemetryVerified,
  reconcileQuarantineRecord,
  resolveNextUsfTabIndex,
  resolveUsfConnectivityTauState,
  resolveUsfViewId,
  SCHEMA_USF_AC_MATRIX_TELEMETRY_V1,
  simulateAtomicPublish,
  simulateExecutionEscape,
  simulateRpcCrashUnknown,
  simulateRpcValidation,
  simulateTrustAction,
  USF_CANONICAL_DELEGATION_GRANT,
  USF_CONFINEMENT_DIMENSIONS,
  USF_CONFORMANCE_PROFILES,
  USF_CONTRACT_VERSION,
  USF_CREDENTIAL_ROTATION_POLICIES,
  USF_FHS_MATRIX,
  USF_FREEZE_GATE_STATUS,
  USF_FS_TESTS,
  USF_HYBRID_SIG_PROFILE,
  USF_INITIAL_ARTIFACTS,
  USF_INITIAL_LEASES,
  USF_INITIAL_PROJECTIONS,
  USF_INITIAL_QUARANTINE,
  USF_INITIAL_SYSCALL_TRACE,
  USF_INITIAL_WORM_RECORDS,
  USF_LAB_BY_ID,
  USF_LABS,
  USF_LOGICAL_HIERARCHY,
  USF_NEG_VECTORS,
  USF_NO_SECURITY_AUTHORITY_LABEL,
  USF_ORIGINAL_RC4_SOURCE_STATUS,
  USF_POLICY_ENGINE_ID,
  USF_PRINCIPALS,
  USF_PUBLISH_PIPELINE_STEPS,
  USF_REVOCATION_EFFECTS,
  USF_RPC_CRITERIA,
  USF_RPC_ENVELOPES,
  USF_RPC_ERROR_CODES,
  USF_RPC_IDEM_STEPS,
  USF_RPC_LIMITS,
  USF_RPC_OPS,
  USF_RPC_TRANSFER_CONTRACT,
  USF_TRUST_CRITERIA,
  USF_TRUST_DOMAINS,
  USF_VIEW_BY_ID,
  USF_VIEWS,
  USF_XCF_BY_ID,
  USF_XCF_FINDINGS,
  validateInterfaceContractI5,
  type UsfArtifactRecord,
  type UsfConformanceProfileId,
  type UsfFamilyCode,
  type UsfFhsCategory,
  type UsfFsTest,
  type UsfFsTestCategory,
  type UsfNegBucket,
  type UsfNegVector,
  type UsfP7RepositorySnapshot,
  type UsfProjectionModality,
  type UsfProjectionRecord,
  type UsfPublishSimulationMode,
  type UsfPublishStepResult,
  type UsfQuarantineRecord,
  type UsfQuarantineState,
  type UsfRpcEnvelopePresetId,
  type UsfRpcValidationScenario,
  type UsfSubmissionAcceptedResponse,
  type UsfSyscallTraceEntry,
  type UsfTemporaryLease,
  type UsfViewId,
  type UsfWormRecord,
  type UsfXcfSeverity,
} from '@/lib/usf-studio';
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
  SearchFilterField,
} from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { useConnectivityState } from '@/components/providers';
import { SlideOverDialog } from '@/components/slide-over-dialog';

const UsfAgiStudio = dynamic(
  () => import('@/components/usf-agi-studio').then(mod => mod.UsfAgiStudio),
  { loading: () => <LoadingCards /> },
);

type PolicyInspector = {
  subtitle: string;
  title: string;
  rows: ReadonlyArray<readonly [string, string]>;
  note: string;
};

type EvidenceModalTarget = {
  id: string;
  expected: string;
  verdict: string;
  description: string;
};

const FAMILY_FILTERS: ReadonlyArray<readonly [UsfFamilyCode | 'ALL', string]> = [
  ['ALL', 'Todas (25)'],
  ['A', 'A · Core'],
  ['B', 'B · Systems'],
  ['C', 'C · Execution'],
  ['D', 'D · Toolchain'],
  ['E', 'E · Apps'],
  ['F', 'F · Foundry'],
];

const FS_CAT_FILTERS: ReadonlyArray<readonly [UsfFsTestCategory | 'ALL', string]> = [
  ['ALL', 'Todos (14)'],
  ['FS-CONF', 'Confinamento (4)'],
  ['FS-ART', 'Artefatos (3)'],
  ['FS-EVD', 'Evidências (2)'],
  ['FS-TMP', 'Temporários (2)'],
  ['FS-REC', 'Recuperação / Auth / State (3)'],
];

const NEG_BUCKET_FILTERS: ReadonlyArray<readonly [UsfNegBucket | 'ALL', string]> = [
  ['ALL', 'Todos (35)'],
  ['TRUST_POLICY', 'UCC / Trust / Policy (9)'],
  ['RPC_ID', 'RPC / Identity (7)'],
  ['EXEC_ISO', 'Execution / Isolation (5)'],
  ['EVD_ART', 'Evidence / Artifact (6)'],
  ['DEP_HOST', 'Dependency / Host–Target / UI (8)'],
];

const FHS_FILTERS: ReadonlyArray<readonly [UsfFhsCategory | 'ALL', string]> = [
  ['ALL', 'Todos (15)'],
  ['PROJECTION', 'Projeção (9)'],
  ['CONTROLLED', 'Controlados (4)'],
  ['RESTRICTED', 'Restrito / Condicional (2)'],
];

const LAB_FAMILIES: ReadonlyArray<{ code: UsfFamilyCode; title: string }> = [
  { code: 'A', title: 'Família A · Core Substrate' },
  { code: 'B', title: 'Família B · Systems Layer' },
  { code: 'C', title: 'Família C · Execution Foundation' },
  { code: 'D', title: 'Família D · Language & Toolchain' },
  { code: 'E', title: 'Família E · Applications' },
  { code: 'F', title: 'Família F · Foundry Services' },
];

function UsfUnifiedStudioContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const connectivityState = useConnectivityState();
  const requestedView = resolveUsfViewId(searchParams.get('view'));
  const user = useQuery({ queryKey: ['me'], queryFn: () => api<User>('me') });
  const accessState = resolveGovernanceAccessState(user);
  const repoSnapshot = useQuery({
    queryKey: ['usf-snapshot'],
    queryFn: () => api<UsfP7RepositorySnapshot>('usf/snapshot'),
    enabled: accessState === 'ready',
  });

  const [activeView, setActiveView] = useState<UsfViewId>(requestedView);
  const [liveMessage, setLiveMessage] = useState('');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [telemetryViewMode, setTelemetryViewMode] = useState<'ac' | 'labs'>('ac');
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator === 'undefined' ? true : navigator.onLine,
  );

  useEffect(() => {
    setActiveView(requestedView);
  }, [requestedView]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const handleOnline = () => {
      setIsOnline(true);
      setLiveMessage('Conexão restaurada. Telemetria USF P7 apta a revalidação.');
    };
    const handleOffline = () => {
      setIsOnline(false);
      setLiveMessage(
        'Conexão offline detectada. Estado de telemetria degradado em modo fail-closed para HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE).',
      );
    };
    setIsOnline(window.navigator.onLine);
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, []);

  function selectView(viewId: UsfViewId) {
    setActiveView(viewId);
    router.replace(buildUsfViewHref(viewId), { scroll: false });
    const title = USF_VIEW_BY_ID.get(viewId)?.title ?? viewId;
    setLiveMessage(`Visão alterada para ${title}.`);
  }

  // Visão 1: Workspace (25 Labs)
  const [labFamily, setLabFamily] = useState<UsfFamilyCode | 'ALL'>('ALL');
  const [labSearch, setLabSearch] = useState('');
  const [selectedLabId, setSelectedLabId] = useState('USF-SYS-002');
  const [activeExecCount, setActiveExecCount] = useState(3);
  const [execModalOpen, setExecModalOpen] = useState(false);
  const [contractModalOpen, setContractModalOpen] = useState(false);
  const [execFormLab, setExecFormLab] = useState('USF-EXEC-002');
  const [execFormProfile, setExecFormProfile] = useState('usf-exec-strict-v2 (13 dimensões)');
  const [execFormScope, setExecFormScope] = useState('usf://project/proj-alpha-kernel');
  const [execSubmitting, setExecSubmitting] = useState(false);
  const [execFeedback, setExecFeedback] = useState<{ error: boolean; message: string } | null>(null);

  // Visão 2: Grafo DAG (25 Labs)
  const [graphSelectedId, setGraphSelectedId] = useState('USF-SYS-002');
  const [i5ModalOpen, setI5ModalOpen] = useState(false);
  const [i5Validation, setI5Validation] = useState(() =>
    validateInterfaceContractI5('USF-SYS-002', USF_LABS),
  );

  // Visão 3: Inspeção de Execução e Debugger (USF-EXEC-002)
  const [dbgTab, setDbgTab] = useState<'dims' | 'trace'>('dims');
  const [blockedCount, setBlockedCount] = useState(2);
  const [syscallTrace, setSyscallTrace] = useState<readonly UsfSyscallTraceEntry[]>(
    USF_INITIAL_SYSCALL_TRACE,
  );
  const [rpcEnvelope121Open, setRpcEnvelope121Open] = useState(false);
  const [escapeConfirmOpen, setEscapeConfirmOpen] = useState(false);

  // Visão 4: Policy & Mount Manager
  const [policyTab, setPolicyTab] = useState<'hierarchy' | 'projections' | 'fhs' | 'leases'>(
    'hierarchy',
  );
  const [projections, setProjections] = useState<readonly UsfProjectionRecord[]>(
    USF_INITIAL_PROJECTIONS,
  );
  const [projSeq, setProjSeq] = useState(8846);
  const [fhsFilter, setFhsFilter] = useState<UsfFhsCategory | 'ALL'>('ALL');
  const [leases, setLeases] = useState<readonly UsfTemporaryLease[]>(USF_INITIAL_LEASES);
  const [bindMountAlert, setBindMountAlert] = useState(false);
  const [pidReuseAlert, setPidReuseAlert] = useState(false);
  const [leaseAlert, setLeaseAlert] = useState<{ error: boolean; message: string } | null>(null);
  const [policyInspector, setPolicyInspector] = useState<PolicyInspector>({
    subtitle: 'Descritor Lógico (FS-ADR-001)',
    title: '/usf/artifacts/objects/sha256:9f84..c1a',
    rows: [
      ['storage_class', 'DURABLE_IMMUTABLE'],
      ['retention_policy', 'ret-art-perm'],
      ['deletion_authority', 'USF-FND-001'],
      ['integrity_algorithm', 'SHA-256'],
    ],
    note: 'Proibição normativa: a semântica de persistência nunca pode ser inferida apenas pelo caminho físico.',
  });
  const [requestProjOpen, setRequestProjOpen] = useState(false);
  const [projModality, setProjModality] = useState<UsfProjectionModality>(
    'READ_ONLY_ARTIFACT_PROJECTION',
  );
  const [projExec, setProjExec] = useState('exec-9925');
  const [projSource, setProjSource] = useState('art-seccomp-prof');
  const [projLimits, setProjLimits] = useState('RO · 256 MiB · TTL 30m');
  const [projPolicy, setProjPolicy] = useState('pol-dec-4031');
  const [revokeTargetId, setRevokeTargetId] = useState<string | null>(null);

  // Visão 5: Artefatos e Evidências WORM
  const [evTab, setEvTab] = useState<'artifacts' | 'worm' | 'quarantine'>('artifacts');
  const [artifacts, setArtifacts] = useState<readonly UsfArtifactRecord[]>(USF_INITIAL_ARTIFACTS);
  const [wormRecords, setWormRecords] = useState<readonly UsfWormRecord[]>(USF_INITIAL_WORM_RECORDS);
  const [wormSeq, setWormSeq] = useState(91);
  const [quarantineRecords, setQuarantineRecords] = useState<readonly UsfQuarantineRecord[]>(
    USF_INITIAL_QUARANTINE,
  );
  const [gcAlertOpen, setGcAlertOpen] = useState(false);
  const [inspectedArtifact, setInspectedArtifact] = useState<UsfArtifactRecord>(
    USF_INITIAL_ARTIFACTS[0],
  );
  const [publishModalOpen, setPublishModalOpen] = useState(false);
  const [pubName, setPubName] = useState('kernel-patch-v0.2.1.bin');
  const [pubDigest, setPubDigest] = useState('sha256:4a91f0c82e7b...19d4');
  const [pubMode, setPubMode] = useState<UsfPublishSimulationMode>('SUCCESS');
  const [pubOutcome, setPubOutcome] = useState<string>('STAGED');
  const [pubSteps, setPubSteps] = useState<readonly UsfPublishStepResult[]>(() =>
    USF_PUBLISH_PIPELINE_STEPS.map((label, idx) => ({
      step: idx + 1,
      label,
      status: 'AGUARDANDO',
    })),
  );
  const [reconcileTarget, setReconcileTarget] = useState<UsfQuarantineRecord | null>(null);
  const [recOutcome, setRecOutcome] = useState<UsfQuarantineState>('EFFECT_CONFIRMED');
  const [recProof, setRecProof] = useState('rcpt:sha256:88f1...a92c');

  // Visão 6: Executor de Conformidade (14 + 35)
  const [confTab, setConfTab] = useState<'fs' | 'neg' | 'profiles'>('fs');
  const [fsTests, setFsTests] = useState<readonly UsfFsTest[]>(USF_FS_TESTS);
  const [fsCatFilter, setFsCatFilter] = useState<UsfFsTestCategory | 'ALL'>('ALL');
  const [negVectors, setNegVectors] = useState<readonly UsfNegVector[]>(USF_NEG_VECTORS);
  const [negBucketFilter, setNegBucketFilter] = useState<UsfNegBucket | 'ALL'>('ALL');
  const [negSearch, setNegSearch] = useState('');
  const [evidenceTarget, setEvidenceTarget] = useState<EvidenceModalTarget | null>(null);
  const [freezeModalOpen, setFreezeModalOpen] = useState(false);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [reportProfile, setReportProfile] = useState<UsfConformanceProfileId>('USF-C4-SECURITY');

  // Visão 7: Revisão XCF-001..009
  const [xcfSeverity, setXcfSeverity] = useState<UsfXcfSeverity | 'ALL'>('ALL');
  const [xcfSearch, setXcfSearch] = useState('');
  const [xcfSelectedId, setXcfSelectedId] = useState<string | null>(null);
  const [xcfReviewedIds, setXcfReviewedIds] = useState<ReadonlySet<string>>(() => new Set());
  const [xcfBlockersModalOpen, setXcfBlockersModalOpen] = useState(false);
  const [xcfTestsModalOpen, setXcfTestsModalOpen] = useState(false);
  const [xcfExportError, setXcfExportError] = useState<string | null>(null);
  const xcfReturnFocusRef = useRef<HTMLButtonElement | null>(null);

  // Visão 8: Auditoria de Trust & Identidade
  const [trustTab, setTrustTab] = useState<'principals' | 'roots' | 'tests'>('principals');
  const [delegationModalOpen, setDelegationModalOpen] = useState(false);
  const [trustSimModalOpen, setTrustSimModalOpen] = useState(false);
  const [trustSimAction, setTrustSimAction] = useState<'rotate' | 'revoke'>('rotate');
  const [trustSimResult, setTrustSimResult] = useState('Aguardando simulação...');

  // Visão 9: Protocolo IPC/RPC (USF-RPC/1)
  const [rpcTab, setRpcTab] = useState<'envelope' | 'transfer' | 'limits'>('envelope');
  const [rpcPreset, setRpcPreset] = useState<UsfRpcEnvelopePresetId>('exec');
  const [rpcIdemState, setRpcIdemState] = useState({
    step: 4,
    crashedUnknown: false,
    statusLabel: 'Etapa 4 / 8',
  });
  const [rpcErrorsModalOpen, setRpcErrorsModalOpen] = useState(false);
  const [rpcSimModalOpen, setRpcSimModalOpen] = useState(false);
  const [rpcSimCase, setRpcSimCase] = useState<UsfRpcValidationScenario>('ok');
  const [rpcSimOutput, setRpcSimOutput] = useState(
    'Selecione um cenário normativo e clique em Validar.',
  );

  // Derivados memorizados
  const filteredLabs = useMemo(
    () => filterUsfLabs(USF_LABS, labFamily, labSearch),
    [labFamily, labSearch],
  );
  const selectedLab = USF_LAB_BY_ID.get(selectedLabId) ?? USF_LABS[0];
  const cycleStatus = useMemo(() => detectDependencyCycles(USF_LABS), []);
  const graphSelectedLab = USF_LAB_BY_ID.get(graphSelectedId) ?? USF_LABS[5];
  const filteredFhs = useMemo(
    () => USF_FHS_MATRIX.filter(item => fhsFilter === 'ALL' || item.category === fhsFilter),
    [fhsFilter],
  );
  const activeQuarantineCount = useMemo(
    () =>
      quarantineRecords.filter(
        r => r.state === 'EFFECT_UNKNOWN_QUARANTINED' || r.state === 'RECONCILIATION_REQUIRED',
      ).length,
    [quarantineRecords],
  );
  const filteredFsTests = useMemo(
    () => fsTests.filter(t => fsCatFilter === 'ALL' || t.category === fsCatFilter),
    [fsTests, fsCatFilter],
  );
  const filteredNegVectors = useMemo(
    () => filterUsfNegVectors(negVectors, negBucketFilter, negSearch),
    [negVectors, negBucketFilter, negSearch],
  );
  const fsPassCount = useMemo(() => fsTests.filter(t => t.verdict === 'PASS').length, [fsTests]);
  const negPassCount = useMemo(
    () => negVectors.filter(v => v.verdict === 'PASS').length,
    [negVectors],
  );
  const conformanceReport = useMemo(
    () => buildConformanceReport(reportProfile, fsTests, negVectors),
    [reportProfile, fsTests, negVectors],
  );
  const filteredXcf = useMemo(
    () => filterXcfFindings(USF_XCF_FINDINGS, xcfSeverity, xcfSearch),
    [xcfSeverity, xcfSearch],
  );
  const activeXcf = (xcfSelectedId ? USF_XCF_BY_ID.get(xcfSelectedId) : undefined) ?? null;
  const xcfSummaryJson = useMemo(
    () => buildXcfReviewSummaryJson(USF_XCF_FINDINGS, xcfReviewedIds),
    [xcfReviewedIds],
  );
  const currentViewMeta = USF_VIEW_BY_ID.get(activeView) ?? USF_VIEWS[0];
  const auditBundleJson = useMemo(
    () =>
      JSON.stringify(
        buildUsfAuditArtifactBundle({
          activeView,
          conformanceReport,
          repositorySnapshot: repoSnapshot.data ?? null,
        }),
        null,
        2,
      ),
    [activeView, conformanceReport, repoSnapshot.data],
  );
  const telemetryEvaluation = repoSnapshot.data?.ac_matrix_telemetry ?? null;
  const verifiedTelemetry = isUsfAcMatrixTelemetryVerified(telemetryEvaluation)
    ? telemetryEvaluation
    : null;
  const telemetryStatusCode = telemetryEvaluation?.status ?? 'FAIL_CLOSED_MISSING';
  const telemetryStatusLabel = telemetryEvaluation
    ? telemetryEvaluation.status_label_pt_br
    : formatTelemetryFreshnessLabelPtBr('FAIL_CLOSED_MISSING');
  const connectivityTauState = useMemo(
    () => resolveUsfConnectivityTauState(isOnline, telemetryStatusCode),
    [isOnline, telemetryStatusCode],
  );
  const effectiveTelemetryStatusCode = connectivityTauState.status;
  const effectiveTelemetryStatusLabel = connectivityTauState.degradedToHold
    ? 'HOLD (conexão offline · dados em cache)'
    : telemetryStatusLabel;
  const currentRpcEnvelope = USF_RPC_ENVELOPES[rpcPreset];

  const labFiltersActive = hasActiveUsfListFilters(labFamily, labSearch);
  const negFiltersActive = hasActiveUsfListFilters(negBucketFilter, negSearch);
  const xcfFiltersActive = hasActiveUsfListFilters(xcfSeverity, xcfSearch);

  function resetLabFilters() {
    setLabFamily('ALL');
    setLabSearch('');
    setLiveMessage('Filtros de laboratórios limpos.');
  }

  function resetNegFilters() {
    setNegBucketFilter('ALL');
    setNegSearch('');
    setLiveMessage('Filtros de vetores negativos limpos.');
  }

  function resetXcfFilters() {
    setXcfSeverity('ALL');
    setXcfSearch('');
    setLiveMessage('Filtros de achados XCF limpos.');
  }

  function appendWorm(operation: string) {
    setWormSeq(prev => {
      const next = prev + 1;
      setWormRecords(rows => [
        {
          id: `evd-2026-0${next}`,
          operation,
          wormClass: 'WORM_PROTECTED',
          timestamp: '2026-12-28T01:32:00Z',
        },
        ...rows,
      ]);
      return next;
    });
  }

  function handleExportXcfJson() {
    const downloaded = triggerBlobDownload(
      xcfSummaryJson,
      'application/json;charset=utf-8',
      'usf-xcf-review-summary.json',
    );
    if (!downloaded) {
      const errorMessage =
        'Não foi possível exportar o resumo JSON da revisão XCF-001..009 neste ambiente.';
      setXcfExportError(errorMessage);
      setLiveMessage(errorMessage);
      return;
    }
    setXcfExportError(null);
    setLiveMessage('Resumo JSON da revisão XCF-001..009 exportado.');
  }

  return (
    <>
      <PageTitle eyebrow="EVOLUÇÃO · UNIVERSAL SYSTEMS FOUNDRY" title="USF P7 · Unified Studio" />
      <p>
        Console de engenharia, isolamento, conformidade e governança para os 25 laboratórios da
        Universal Systems Foundry. Toda decisão normativa e de congelamento é mediada por{' '}
        <code>{USF_POLICY_ENGINE_ID}</code>.
      </p>

      <LiveStatus message={liveMessage} visuallyHidden />

      {accessState === 'loading' ? (
        <LoadingCards />
      ) : accessState === 'session_error' ? (
        <QueryPanelState
          isPending={false}
          isError
          error={user.error}
          errorMessage="Não foi possível validar sua sessão de governança."
          onRetry={() => void user.refetch()}
          retryDisabled={user.isFetching}
        />
      ) : accessState === 'forbidden' ? (
        <Notice>
          O console USF P7 · Unified Studio exige uma credencial de governança (perfil{' '}
          <code>owner</code>).
        </Notice>
      ) : (
        <>
          <section className="usf-context-bar" aria-label="Contexto normativo do USF P7 Studio">
            <div className="usf-context-pills">
              <Badge verdict="INCONCLUSIVE">{USF_NO_SECURITY_AUTHORITY_LABEL}</Badge>
              <span className="usf-pill" data-tone="info">
                Policy Engine: {USF_POLICY_ENGINE_ID}
              </span>
              <span className="usf-pill" data-tone="danger">
                Freeze Gate: {USF_FREEZE_GATE_STATUS}
              </span>
              <span
                className="usf-pill"
                data-tone={connectivityState.tone}
                data-connectivity-tau={connectivityState.tau}
                title={connectivityState.detailPtBr}
              >
                {connectivityState.labelPtBr}
              </span>
              <span className="usf-pill">{USF_CONTRACT_VERSION}</span>
            </div>
            <span className="usf-mono">Visão ativa: {currentViewMeta.title}</span>
          </section>

          {!connectivityTauState.isOnline ? (
            <div
              className="panel"
              role="status"
              aria-live="polite"
              data-testid="usf-connectivity-status-banner"
            >
              <strong>
                {connectivityTauState.degradedToHold
                  ? 'Modo offline (HOLD · fail-closed):'
                  : 'Modo offline detectado:'}
              </strong>{' '}
              {connectivityTauState.degradedToHold ? (
                <>
                  Telemetria degradada de <code>VERIFIED</code> para <code>HOLD</code> (
                  <code>{connectivityTauState.reasonCode}</code>). Dados em cache não são tratados
                  como verificação ativa enquanto a conexão permanecer indisponível.
                </>
              ) : (
                <>
                  Sem conectividade de rede. O estado atual{' '}
                  <code>{effectiveTelemetryStatusCode}</code> permanece preservado em modo
                  fail-closed sem promoção para <code>VERIFIED</code>.
                </>
              )}
            </div>
          ) : null}

          <section className="panel" aria-label="Ponte de repositório e schemas USF P7">
            <div className="usf-toolbar">
              <div>
                <strong>Ponte de repositório USF P7</strong>
                <p>
                  Leitura verificada de <code>schemas/usf/registry.json</code>,{' '}
                  <code>schemas/usf/canon_v1_rc4/</code> e <code>architecture-registry.toml</code>{' '}
                  via <code>GET /api/usf/snapshot</code>.
                </p>
              </div>
              <CopyButton
                value={auditBundleJson}
                label="Copiar pacote de auditoria USF P7 (JSON)"
              />
            </div>
            {repoSnapshot.isPending || repoSnapshot.isError ? (
              <QueryPanelState
                isPending={repoSnapshot.isPending}
                isError={repoSnapshot.isError}
                error={repoSnapshot.error}
                errorMessage="Não foi possível carregar o snapshot verificado do repositório USF P7."
                onRetry={() => void repoSnapshot.refetch()}
                retryDisabled={repoSnapshot.isFetching}
              />
            ) : repoSnapshot.data ? (
              <div className="usf-context-pills">
                <span
                  className="usf-pill"
                  data-tone={repoSnapshot.data.schema_registry.all_digests_verified ? 'info' : 'danger'}
                >
                  Schemas: {repoSnapshot.data.schema_registry.total_schemas} verificados (
                  {repoSnapshot.data.schema_registry.offline_resolution_mode})
                </span>
                <span className="usf-pill" data-tone="info">
                  RC4 Canon: {repoSnapshot.data.rc4_canon.message_count} mensagens ·{' '}
                  {repoSnapshot.data.rc4_canon.enum_count} enums
                </span>
                <span className="usf-pill" data-tone="danger">
                  ORIGINAL_RC4_SOURCE_127ED848: {USF_ORIGINAL_RC4_SOURCE_STATUS}
                </span>
                <span className="usf-pill">
                  Crates canônicos:{' '}
                  {repoSnapshot.data.architecture_registry_crates.map(c => c.crate_name).join(', ')}
                </span>
              </div>
            ) : null}
          </section>

          <section
            className="panel"
            aria-label="Telemetria viva da matriz AC-01..AC-16 e 25 laboratórios"
          >
            <div className="usf-toolbar">
              <div>
                <h2>Telemetria Viva · Matriz AC-01..AC-16 (LAB-01..LAB-25)</h2>
                <p>
                  Contrato fechado <code>{SCHEMA_USF_AC_MATRIX_TELEMETRY_V1}</code> validado com
                  digest determinístico RFC 8785 (JCS) e janela TTL em modo estritamente{' '}
                  <strong>fail-closed</strong>.
                </p>
              </div>
              <div className="usf-context-pills">
                <span
                  className="usf-pill"
                  data-tone={
                    verifiedTelemetry && !connectivityTauState.degradedToHold
                      ? 'success'
                      : connectivityTauState.degradedToHold
                        ? 'warn'
                        : 'danger'
                  }
                >
                  {effectiveTelemetryStatusLabel}
                </span>
                <span className="usf-pill" data-tone="info">
                  Estado: {effectiveTelemetryStatusCode}
                </span>
                {connectivityTauState.reasonCode ? (
                  <span className="usf-pill" data-tone="warn">
                    Motivo: {connectivityTauState.reasonCode}
                  </span>
                ) : null}
              </div>
            </div>

            {repoSnapshot.isPending ? (
              <LoadingCards />
            ) : verifiedTelemetry ? (
              <>
                <div className="usf-kpi-grid">
                  <div className="usf-kpi">
                    <small>Critérios AC-01..AC-16</small>
                    <strong>
                      {verifiedTelemetry.summary.passed_ac_gates} /{' '}
                      {verifiedTelemetry.summary.total_ac_gates} PASS
                    </strong>
                    <span>Matriz executável verificada</span>
                  </div>
                  <div className="usf-kpi">
                    <small>Laboratórios (LAB-01..LAB-25)</small>
                    <strong>
                      {verifiedTelemetry.summary.implemented_labs} /{' '}
                      {verifiedTelemetry.summary.total_labs} implementados
                    </strong>
                    <span>
                      {verifiedTelemetry.summary.verified_labs} verificados ·{' '}
                      {verifiedTelemetry.summary.declared_or_not_run_labs} DECLARED/NOT_RUN
                    </span>
                  </div>
                  <div className="usf-kpi">
                    <small>Frescor / TTL</small>
                    <strong>
                      {verifiedTelemetry.age_seconds ?? 0}s /{' '}
                      {verifiedTelemetry.max_age_seconds ?? 0}s
                    </strong>
                    <span>Medido em {verifiedTelemetry.snapshot.measured_at_utc}</span>
                  </div>
                  <div className="usf-kpi">
                    <small>Integridade RFC 8785 (JCS)</small>
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                      title={verifiedTelemetry.snapshot.jcs_sha256}
                    >
                      <Digest value={verifiedTelemetry.snapshot.jcs_sha256} compact />
                      <CopyButton
                        value={verifiedTelemetry.snapshot.jcs_sha256}
                        label="Copiar digest JCS"
                        copiedLabel="Digest JCS copiado"
                        copiedAnnouncement="Digest JCS (RFC 8785) copiado para a área de transferência."
                        failedAnnouncement="Não foi possível copiar o digest JCS. Confira a permissão do navegador."
                      />
                    </div>
                    <span>{verifiedTelemetry.normative_gates.freeze_gate}</span>
                  </div>
                </div>

                <div
                  className="usf-filters"
                  role="group"
                  aria-label="Alternar visualização da telemetria viva"
                  style={{ marginTop: 12 }}
                >
                  <button
                    type="button"
                    className="catalog-pill"
                    aria-pressed={telemetryViewMode === 'ac'}
                    onClick={() => setTelemetryViewMode('ac')}
                  >
                    Critérios AC-01..AC-16 ({verifiedTelemetry.snapshot.ac_gates.length})
                  </button>
                  <button
                    type="button"
                    className="catalog-pill"
                    aria-pressed={telemetryViewMode === 'labs'}
                    onClick={() => setTelemetryViewMode('labs')}
                  >
                    Laboratórios LAB-01..LAB-25 ({verifiedTelemetry.snapshot.labs.length})
                  </button>
                </div>

                {telemetryViewMode === 'ac' ? (
                  <div className="usf-table-wrap" style={{ marginTop: 12 }}>
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Critério Arquitetural</th>
                          <th scope="col">Veredito</th>
                          <th scope="col">Digest de Evidência</th>
                          <th scope="col">Resumo</th>
                        </tr>
                      </thead>
                      <tbody>
                        {verifiedTelemetry.snapshot.ac_gates.map(gate => (
                          <tr key={gate.ac_id}>
                            <td className="usf-mono">{gate.ac_id}</td>
                            <td>
                              <strong>{gate.criterion}</strong>
                              <div>
                                <small>{gate.expected_evidence}</small>
                              </div>
                            </td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={gate.verdict === 'PASS' ? 'success' : 'danger'}
                              >
                                {gate.verdict}
                              </span>
                            </td>
                            <td className="usf-mono">
                              <div
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: 8,
                                  flexWrap: 'wrap',
                                }}
                                title={gate.evidence_digest}
                              >
                                <Digest value={gate.evidence_digest} compact />
                                <CopyButton
                                  value={gate.evidence_digest}
                                  label={`Copiar digest ${gate.ac_id}`}
                                  copiedLabel={`Digest ${gate.ac_id} copiado`}
                                  copiedAnnouncement={`Digest de evidência ${gate.ac_id} copiado para a área de transferência.`}
                                  failedAnnouncement={`Não foi possível copiar o digest de evidência ${gate.ac_id}. Confira a permissão do navegador.`}
                                />
                              </div>
                            </td>
                            <td>{gate.summary_pt_br}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="usf-table-wrap" style={{ marginTop: 12 }}>
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Domínio</th>
                          <th scope="col">Implementação</th>
                          <th scope="col">Nível Epistêmico</th>
                          <th scope="col">Veredito</th>
                          <th scope="col">Resumo</th>
                        </tr>
                      </thead>
                      <tbody>
                        {verifiedTelemetry.snapshot.labs.map(lab => (
                          <tr key={lab.lab_id}>
                            <td className="usf-mono">{lab.lab_id}</td>
                            <td>{lab.domain}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={lab.implemented ? 'success' : 'warn'}
                              >
                                {lab.implemented ? 'IMPLEMENTADO' : 'DECLARED / NOT_RUN'}
                              </span>
                            </td>
                            <td className="usf-mono">{lab.epistemic_claim}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={lab.verdict === 'PASS' ? 'success' : 'warn'}
                              >
                                {lab.verdict}
                              </span>
                            </td>
                            <td>{lab.summary_pt_br}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            ) : (
              <Notice>
                <strong>{telemetryStatusLabel}</strong> ({telemetryStatusCode}):{' '}
                {telemetryEvaluation?.reason_pt_br ??
                  'Telemetria viva AC-01..AC-16 indisponível em modo fail-closed.'}{' '}
                Nenhum status <code>PASS</code> ou contagem estática de laboratórios é sintetizado
                na ausência de evidência válida. Portões preservados:{' '}
                <code>Freeze Gate: {USF_FREEZE_GATE_STATUS}</code> ·{' '}
                <code>{USF_NO_SECURITY_AUTHORITY_LABEL}</code> ·{' '}
                <code>{USF_POLICY_ENGINE_ID}</code> ·{' '}
                <code>ORIGINAL_RC4_SOURCE_127ED848 = {USF_ORIGINAL_RC4_SOURCE_STATUS}</code>.
              </Notice>
            )}
          </section>

          <div
            className="usf-view-tabs"
            role="tablist"
            aria-label="Navegação entre as 9 visões do USF P7 Unified Studio"
          >
            {USF_VIEWS.map((view, idx) => (
              <button
                key={view.id}
                ref={el => {
                  tabRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                id={`usf-tab-${view.id}`}
                tabIndex={activeView === view.id ? 0 : -1}
                aria-selected={activeView === view.id}
                aria-controls={`usf-panel-${view.id}`}
                className="usf-tab"
                onClick={() => selectView(view.id)}
                onKeyDown={event => {
                  const nextIdx = resolveNextUsfTabIndex(idx, event.key, USF_VIEWS.length);
                  if (nextIdx === null) return;
                  event.preventDefault();
                  selectView(USF_VIEWS[nextIdx].id);
                  tabRefs.current[nextIdx]?.focus();
                }}
              >
                {view.shortLabel}
              </button>
            ))}
          </div>

          {/* ================================================================
              VISÃO 1: UNIFIED STUDIO WORKSPACE (25 LABS)
             ================================================================ */}
          {activeView === 'workspace' ? (
            <section
              id="usf-panel-workspace"
              role="tabpanel"
              aria-labelledby="usf-tab-workspace"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Unified Studio Workspace</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setContractModalOpen(true)}
                  >
                    <FileCode2 size={15} aria-hidden="true" /> Contrato v0.2
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => setExecModalOpen(true)}
                  >
                    <Play size={15} aria-hidden="true" /> Nova execução isolada
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Telemetria Viva (LAB-01..LAB-25)</small>
                  <strong>
                    {verifiedTelemetry
                      ? `${verifiedTelemetry.summary.implemented_labs} / ${verifiedTelemetry.summary.total_labs} labs`
                      : telemetryStatusCode}
                  </strong>
                  <span>
                    {verifiedTelemetry
                      ? `${verifiedTelemetry.summary.passed_ac_gates}/${verifiedTelemetry.summary.total_ac_gates} AC PASS · ${verifiedTelemetry.summary.declared_or_not_run_labs} DECLARED/NOT_RUN`
                      : telemetryStatusLabel}
                  </span>
                </div>
                <div className="usf-kpi">
                  <small>Execuções Confinadas</small>
                  <strong>{activeExecCount} ativas</strong>
                  <span>Perfil FS-ADR-003 (13 dimensões)</span>
                </div>
                <div className="usf-kpi">
                  <small>Backend Ativo</small>
                  <strong>USF-SYS-002</strong>
                  <span>Hierarquia /usf/ · POSIX/VFS</span>
                </div>
                <div className="usf-kpi">
                  <small>Modo de Falha</small>
                  <strong>FAIL-CLOSED</strong>
                  <span>Mediação obrigatória {USF_POLICY_ENGINE_ID}</span>
                </div>
              </div>

              <div className="usf-toolbar">
                <div className="usf-filters" role="group" aria-label="Filtrar laboratórios por família">
                  {FAMILY_FILTERS.map(([code, label]) => (
                    <button
                      key={code}
                      type="button"
                      className="catalog-pill"
                      aria-pressed={labFamily === code}
                      onClick={() => setLabFamily(code)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="usf-filters">
                  <SearchFilterField
                    id="usf-lab-search"
                    className="api-tokens-search"
                    ariaLabel="Pesquisar laboratórios por ID, nome ou escopo"
                    placeholder="Buscar por ID, nome ou escopo…"
                    clearLabel="Limpar busca de laboratórios"
                    value={labSearch}
                    onChange={setLabSearch}
                    searchIconSize={16}
                    clearIconSize={15}
                  />
                  {labFiltersActive ? (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={resetLabFilters}
                    >
                      Limpar filtros
                    </button>
                  ) : null}
                  <span className="api-tokens-filter-count" aria-live="polite">
                    Exibindo {filteredLabs.length} de {USF_LABS.length} laboratórios
                  </span>
                </div>
              </div>

              <div className="usf-split">
                <div className="usf-table-wrap">
                  {filteredLabs.length === 0 ? (
                    <Empty title="Nenhum laboratório corresponde aos filtros">
                      <p>
                        Ajuste a família selecionada ou o termo de busca para visualizar os 25
                        laboratórios canônicos.
                      </p>
                      <button
                        type="button"
                        className="button secondary"
                        onClick={resetLabFilters}
                      >
                        Limpar filtros
                      </button>
                    </Empty>
                  ) : (
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Laboratório</th>
                          <th scope="col">Escopo</th>
                          <th scope="col">Perfis</th>
                          <th scope="col">Status</th>
                          <th scope="col">Ação</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredLabs.map(lab => (
                          <tr key={lab.id}>
                            <td className="usf-mono">{lab.id}</td>
                            <td>
                              <strong>{lab.name}</strong>
                              <div>
                                <small>Família {lab.family}</small>
                              </div>
                            </td>
                            <td>{lab.scope}</td>
                            <td className="usf-mono">{lab.profiles}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={lab.status === 'DESIGN_DEFINED' ? 'info' : undefined}
                              >
                                {lab.status}
                              </span>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="button secondary"
                                aria-pressed={selectedLab.id === lab.id}
                                onClick={() => {
                                  setSelectedLabId(lab.id);
                                  setLiveMessage(`Laboratório ${lab.id} selecionado no inspetor.`);
                                }}
                              >
                                Inspecionar
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>

                <aside className="panel" aria-label="Inspetor de perfil de isolamento FS-ADR-003">
                  <p className="eyebrow">INSPETOR DE ISOLAMENTO · FS-ADR-003</p>
                  <h3>
                    {selectedLab.id} · {selectedLab.name}
                  </h3>
                  <p>
                    {selectedLab.scope}. Opera sob mediação de política{' '}
                    <code>{USF_POLICY_ENGINE_ID}</code> e isolamento <code>USF-EXEC-002</code>.
                  </p>
                  <dl className="usf-dl">
                    <div>
                      <dt>Família</dt>
                      <dd>{selectedLab.familyTitle}</dd>
                    </div>
                    <div>
                      <dt>Perfis</dt>
                      <dd className="usf-mono">{selectedLab.profiles}</dd>
                    </div>
                    <div>
                      <dt>Interface I5</dt>
                      <dd className="usf-mono">{selectedLab.interfaceSchema}</dd>
                    </div>
                    <div>
                      <dt>Dependências</dt>
                      <dd className="usf-mono">{selectedLab.deps.join(', ')}</dd>
                    </div>
                  </dl>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => {
                      setExecFormLab(selectedLab.id);
                      setExecModalOpen(true);
                    }}
                  >
                    Solicitar execução confinada
                  </button>
                </aside>
              </div>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 2: GRAFO DE DEPENDÊNCIAS (25 LABS + I5)
             ================================================================ */}
          {activeView === 'graph' ? (
            <section
              id="usf-panel-graph"
              role="tabpanel"
              aria-labelledby="usf-tab-graph"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Grafo Interativo de Dependências (25 Laboratórios)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => {
                      const result = validateInterfaceContractI5(graphSelectedLab.id, USF_LABS);
                      setI5Validation(result);
                      setLiveMessage(result.reason);
                    }}
                  >
                    <GitBranch size={15} aria-hidden="true" /> Validar Contrato (I5)
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => {
                      setI5Validation(validateInterfaceContractI5(graphSelectedLab.id, USF_LABS));
                      setI5ModalOpen(true);
                    }}
                  >
                    Inspecionar Schema I5
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Nós do Grafo (Telemetria Viva)</small>
                  <strong>
                    {verifiedTelemetry
                      ? `${verifiedTelemetry.summary.implemented_labs} / ${verifiedTelemetry.summary.total_labs} labs`
                      : telemetryStatusCode}
                  </strong>
                  <span>
                    {verifiedTelemetry
                      ? '6 famílias ordenadas · evidência verificada'
                      : telemetryStatusLabel}
                  </span>
                </div>
                <div className="usf-kpi">
                  <small>Ciclos Detectados</small>
                  <strong>{cycleStatus.cycles.length} ciclos</strong>
                  <span>{cycleStatus.hasCycle ? 'NEG-017 violado' : 'DAG acíclico verificado'}</span>
                </div>
                <div className="usf-kpi">
                  <small>Nó Selecionado</small>
                  <strong className="usf-mono">{graphSelectedLab.id}</strong>
                  <span>{graphSelectedLab.name}</span>
                </div>
                <div className="usf-kpi">
                  <small>Contrato I5</small>
                  <strong>{i5Validation.verdict}</strong>
                  <span className="usf-mono">{i5Validation.interfaceSchema}</span>
                </div>
              </div>

              <Notice error={!i5Validation.valid}>{i5Validation.reason}</Notice>

              <div className="usf-split">
                <div className="usf-dag-grid">
                  {LAB_FAMILIES.map(fam => {
                    const labs = USF_LABS.filter(l => l.family === fam.code);
                    return (
                      <div key={fam.code} className="usf-dag-family">
                        <h3>{fam.title}</h3>
                        {labs.map(lab => {
                          const isSelected = lab.id === graphSelectedLab.id;
                          const isUp = graphSelectedLab.up.includes(lab.id);
                          const isDown = graphSelectedLab.down.includes(lab.id);
                          return (
                            <button
                              key={lab.id}
                              type="button"
                              className="usf-dag-node"
                              aria-pressed={isSelected}
                              data-rel={isUp ? 'up' : isDown ? 'down' : undefined}
                              onClick={() => {
                                setGraphSelectedId(lab.id);
                                const res = validateInterfaceContractI5(lab.id, USF_LABS);
                                setI5Validation(res);
                                setLiveMessage(`Nó ${lab.id} selecionado no grafo DAG.`);
                              }}
                            >
                              <span className="usf-mono">{lab.id}</span>
                              <span>{lab.name}</span>
                            </button>
                          );
                        })}
                      </div>
                    );
                  })}
                </div>

                <aside className="panel" aria-label="Inspetor de nó do grafo de dependências">
                  <p className="eyebrow">INSPETOR DE NÓ · INVARIANTE I5</p>
                  <h3>{graphSelectedLab.id}</h3>
                  <p>{graphSelectedLab.name}</p>
                  <dl className="usf-dl">
                    <div>
                      <dt>Schema de interface</dt>
                      <dd className="usf-mono">{graphSelectedLab.interfaceSchema}</dd>
                    </div>
                    <div>
                      <dt>Upstream ({graphSelectedLab.up.length})</dt>
                      <dd className="usf-mono">
                        {graphSelectedLab.up.length
                          ? graphSelectedLab.up.join(', ')
                          : 'Nenhuma (Camada base)'}
                      </dd>
                    </div>
                    <div>
                      <dt>Downstream ({graphSelectedLab.down.length})</dt>
                      <dd className="usf-mono">
                        {graphSelectedLab.down.length
                          ? graphSelectedLab.down.join(', ')
                          : 'Nenhuma (Topo P7)'}
                      </dd>
                    </div>
                  </dl>
                </aside>
              </div>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 3: INSPEÇÃO DE EXECUÇÃO E DEBUGGER (USF-EXEC-002)
             ================================================================ */}
          {activeView === 'execution' ? (
            <section
              id="usf-panel-execution"
              role="tabpanel"
              aria-labelledby="usf-tab-execution"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Inspeção de Execução e Debugger (USF-EXEC-002)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setRpcEnvelope121Open(true)}
                  >
                    Inspecionar Envelope RPC (12.1)
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => setEscapeConfirmOpen(true)}
                  >
                    <ShieldAlert size={15} aria-hidden="true" /> Simular Violação (FS-CONF-001)
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>IsolationAccepted</small>
                  <strong>exec-9914</strong>
                  <span>Verificado por {USF_POLICY_ENGINE_ID}</span>
                </div>
                <div className="usf-kpi">
                  <small>Dimensões Ativas</small>
                  <strong>{USF_CONFINEMENT_DIMENSIONS.length} / 13</strong>
                  <span>Perfil usf-exec-strict-v2</span>
                </div>
                <div className="usf-kpi">
                  <small>Syscalls Bloqueadas</small>
                  <strong>{blockedCount} eventos</strong>
                  <span>Seccomp + LSM enforce</span>
                </div>
                <div className="usf-kpi">
                  <small>Cgroups / Recursos</small>
                  <strong>512 MiB · 64 PIDs</strong>
                  <span>CPU 200% · no-new-privs</span>
                </div>
              </div>

              <Tabs.Root
                value={dbgTab}
                onValueChange={value => setDbgTab(value as 'dims' | 'trace')}
              >
                <Tabs.List className="usf-filters" aria-label="Abas de inspeção de execução">
                  <Tabs.Trigger value="dims" className="usf-tab">
                    Perfil Mínimo (13 Dimensões)
                  </Tabs.Trigger>
                  <Tabs.Trigger value="trace" className="usf-tab">
                    Debugger &amp; Trace de Syscalls ({syscallTrace.length})
                  </Tabs.Trigger>
                </Tabs.List>

                <Tabs.Content value="dims">
                  <div className="usf-table-wrap" style={{ marginTop: 16 }}>
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">#</th>
                          <th scope="col">Dimensão (Seção 6.1)</th>
                          <th scope="col">Propriedade Aplicada</th>
                          <th scope="col">Digest de Evidência</th>
                          <th scope="col">Estado</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_CONFINEMENT_DIMENSIONS.map(dim => (
                          <tr key={dim.id}>
                            <td className="usf-mono">{dim.index}</td>
                            <td>
                              <strong>{dim.name}</strong>
                            </td>
                            <td>{dim.property}</td>
                            <td className="usf-mono">{dim.evidenceDigest}</td>
                            <td>
                              <span className="usf-pill" data-tone="success">
                                {dim.state}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Tabs.Content>

                <Tabs.Content value="trace">
                  <div className="usf-table-wrap" style={{ marginTop: 16 }}>
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Timestamp</th>
                          <th scope="col">Operação / Syscall</th>
                          <th scope="col">Alvo / Escopo</th>
                          <th scope="col">Decisão</th>
                        </tr>
                      </thead>
                      <tbody>
                        {syscallTrace.map((row, idx) => (
                          <tr key={`${row.timestamp}-${row.operation}-${idx}`}>
                            <td className="usf-mono">{row.timestamp}</td>
                            <td className="usf-mono">{row.operation}</td>
                            <td className="usf-mono">{row.target}</td>
                            <td>
                              <span className="usf-pill" data-tone={row.blocked ? 'danger' : 'success'}>
                                {row.decision}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Tabs.Content>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 4: POLICY & MOUNT MANAGER
             ================================================================ */}
          {activeView === 'policy' ? (
            <section
              id="usf-panel-policy"
              role="tabpanel"
              aria-labelledby="usf-tab-policy"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Policy &amp; Mount Manager</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <button
                  type="button"
                  className="button"
                  aria-haspopup="dialog"
                  onClick={() => setRequestProjOpen(true)}
                >
                  Solicitar projeção / intercâmbio
                </button>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Hierarquia /usf/</small>
                  <strong>{USF_LOGICAL_HIERARCHY.length} raízes</strong>
                  <span>FS-ADR-001 · Semântica por metadados</span>
                </div>
                <div className="usf-kpi">
                  <small>Projeções Ativas</small>
                  <strong>{projections.length} mounts</strong>
                  <span>FS-ADR-002 · Mediação {USF_POLICY_ENGINE_ID}</span>
                </div>
                <div className="usf-kpi">
                  <small>Matriz FHS</small>
                  <strong>{USF_FHS_MATRIX.length} caminhos</strong>
                  <span>FS-ADR-007 · Perfil de interoperabilidade</span>
                </div>
                <div className="usf-kpi">
                  <small>Temporários / Leases</small>
                  <strong>{leases.length} registros</strong>
                  <span>FS-ADR-006 · Limpeza fail-closed</span>
                </div>
              </div>

              <Tabs.Root
                value={policyTab}
                onValueChange={value =>
                  setPolicyTab(value as 'hierarchy' | 'projections' | 'fhs' | 'leases')
                }
              >
                <Tabs.List className="usf-filters" aria-label="Abas do Policy & Mount Manager">
                  {(
                    [
                      ['hierarchy', 'Hierarquia /usf/'],
                      ['projections', 'Projeções e Intercâmbios'],
                      ['fhs', 'Matriz FHS (15)'],
                      ['leases', 'Temporários e Leases'],
                    ] as const
                  ).map(([id, label]) => (
                    <Tabs.Trigger key={id} value={id} className="usf-tab">
                      {label}
                    </Tabs.Trigger>
                  ))}
                </Tabs.List>

                <div className="usf-split" style={{ marginTop: 16 }}>
                  <div>
                    <Tabs.Content value="hierarchy">
                      <div className="usf-table-wrap">
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th scope="col">Caminho Lógico</th>
                            <th scope="col">Finalidade</th>
                            <th scope="col">storage_class</th>
                            <th scope="col">Semântica Normativa</th>
                            <th scope="col">Ação</th>
                          </tr>
                        </thead>
                        <tbody>
                          {USF_LOGICAL_HIERARCHY.map(entry => (
                            <tr key={entry.path}>
                              <td className="usf-mono">{entry.path}</td>
                              <td>{entry.purpose}</td>
                              <td>
                                <span className="usf-pill">{entry.storageClass}</span>
                              </td>
                              <td>{entry.semantics}</td>
                              <td>
                                <button
                                  type="button"
                                  className="button secondary"
                                  onClick={() =>
                                    setPolicyInspector({
                                      subtitle: 'Descritor Lógico (FS-ADR-001)',
                                      title: entry.samplePath,
                                      rows: [
                                        ['storage_class', entry.storageClass],
                                        ['retention_policy', entry.retentionPolicy],
                                        ['deletion_authority', entry.deletionAuthority],
                                        ['integrity_algorithm', 'SHA-256'],
                                      ],
                                      note: 'Proibição normativa: a semântica de persistência nunca pode ser inferida apenas pelo caminho físico.',
                                    })
                                  }
                                >
                                  Inspecionar
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    </Tabs.Content>

                    <Tabs.Content value="projections">
                      <div className="usf-form-stack">
                      <div className="usf-toolbar">
                        <span>Mediação de Projeções e Intercâmbio Controlado (FS-ADR-002)</span>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() => {
                            setBindMountAlert(true);
                            setLiveMessage(
                              'Simulação FS-CONF-001: Bind mount cego rejeitado por USF-FND-003.',
                            );
                          }}
                        >
                          Simular Bind Mount Cego (FS-CONF-001)
                        </button>
                      </div>
                      {bindMountAlert ? (
                        <Notice error>
                          <strong>REJECTED (FS-CONF-001 / FS-CONF-003):</strong> Tentativa de bind
                          mount cego <code>/host/etc/shadow</code> bloqueada sem decisão de política
                          de <code>{USF_POLICY_ENGINE_ID}</code>.{' '}
                          <button
                            type="button"
                            className="button secondary"
                            onClick={() => setBindMountAlert(false)}
                          >
                            Dispensar
                          </button>
                        </Notice>
                      ) : null}
                      <div className="usf-table-wrap">
                        <table className="usf-table">
                          <thead>
                            <tr>
                              <th scope="col">ID</th>
                              <th scope="col">Modalidade (FS-ADR-002)</th>
                              <th scope="col">Execução &amp; Limites</th>
                              <th scope="col">Decisão / Estado</th>
                              <th scope="col">Ação</th>
                            </tr>
                          </thead>
                          <tbody>
                            {projections.map(proj => (
                              <tr key={proj.id}>
                                <td className="usf-mono">{proj.id}</td>
                                <td className="usf-mono">{proj.modality}</td>
                                <td className="usf-mono">
                                  {proj.executionId} · {proj.limits}
                                </td>
                                <td className="usf-mono">
                                  {proj.policyDecision} ·{' '}
                                  <span className="usf-pill" data-tone="success">
                                    {proj.state}
                                  </span>
                                </td>
                                <td>
                                  <div className="usf-filters">
                                    <button
                                      type="button"
                                      className="button secondary"
                                      onClick={() =>
                                        setPolicyInspector({
                                          subtitle: 'Projeção / Intercâmbio (FS-ADR-002)',
                                          title: `${proj.id} · ${proj.modality}`,
                                          rows: [
                                            ['source_object', proj.sourceObject],
                                            ['destination_exec', proj.executionId],
                                            ['policy_decision', proj.policyDecision],
                                            ['limits / state', `${proj.limits} (${proj.state})`],
                                          ],
                                          note: 'Encerramento da execução invalida a projeção automaticamente. Projeções RO não permitem mutação alternativa.',
                                        })
                                      }
                                    >
                                      Ver
                                    </button>
                                    <button
                                      type="button"
                                      className="button secondary"
                                      aria-haspopup="dialog"
                                      onClick={() => setRevokeTargetId(proj.id)}
                                    >
                                      Revogar
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                    </Tabs.Content>

                    <Tabs.Content value="fhs">
                      <div className="usf-form-stack">
                      <div className="usf-filters" role="group" aria-label="Filtrar Matriz FHS">
                        {FHS_FILTERS.map(([cat, label]) => (
                          <button
                            key={cat}
                            type="button"
                            className="catalog-pill"
                            aria-pressed={fhsFilter === cat}
                            onClick={() => setFhsFilter(cat)}
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                      <div className="usf-table-wrap">
                        <table className="usf-table">
                          <thead>
                            <tr>
                              <th scope="col">Caminho FHS</th>
                              <th scope="col">Estado na Matriz (10.2)</th>
                              <th scope="col">Mapeamento / Mecanismo</th>
                              <th scope="col">Semântica USF</th>
                              <th scope="col">Ação</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredFhs.map(row => (
                              <tr key={row.path}>
                                <td className="usf-mono">{row.path}</td>
                                <td className="usf-mono">{row.matrixState}</td>
                                <td className="usf-mono">{row.mapping}</td>
                                <td>{row.semantics}</td>
                                <td>
                                  <button
                                    type="button"
                                    className="button secondary"
                                    onClick={() =>
                                      setPolicyInspector({
                                        subtitle: 'Matriz FHS (FS-ADR-007 · 10.1)',
                                        title: row.path,
                                        rows: [
                                          ['estado_matriz', row.matrixState],
                                          ['origem_nativa', row.mapping],
                                          ['mecanismo', row.mechanism],
                                          ['semantica_usf', row.semantics],
                                        ],
                                        note: 'A compatibilidade FHS é um perfil de interoperabilidade (FS-CONF-004); não define a localização física dos dados nativos.',
                                      })
                                    }
                                  >
                                    Inspecionar
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                    </Tabs.Content>

                    <Tabs.Content value="leases">
                      <div className="usf-form-stack">
                      <div className="usf-toolbar">
                        <span>Limpeza Segura de Temporários e Leases (FS-ADR-006 · 9.1–9.3)</span>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() => {
                            setPidReuseAlert(true);
                            setLiveMessage(
                              'Simulação FS-TMP-001: Objeto preservado apesar do reuso de PID.',
                            );
                          }}
                        >
                          Simular Reuso de PID (FS-TMP-001)
                        </button>
                      </div>
                      {pidReuseAlert ? (
                        <Notice>
                          <strong>PRESERVADO (FS-TMP-001):</strong> PID reutilizado por processo
                          não autorizado não revoga o lease ativo <code>lease-a19</code>; propriedade
                          vinculada a <code>execution_id</code> + principal.{' '}
                          <button
                            type="button"
                            className="button secondary"
                            onClick={() => setPidReuseAlert(false)}
                          >
                            Dispensar
                          </button>
                        </Notice>
                      ) : null}
                      {leaseAlert ? (
                        <Notice error={leaseAlert.error}>{leaseAlert.message}</Notice>
                      ) : null}
                      <div className="usf-table-wrap">
                        <table className="usf-table">
                          <thead>
                            <tr>
                              <th scope="col">temporary_object_id</th>
                              <th scope="col">execution_id / lease_id</th>
                              <th scope="col">Estado (9.3)</th>
                              <th scope="col">Expiração &amp; Regra</th>
                              <th scope="col">Ações</th>
                            </tr>
                          </thead>
                          <tbody>
                            {leases.map(lease => (
                              <tr key={lease.temporaryObjectId}>
                                <td className="usf-mono">{lease.temporaryObjectId}</td>
                                <td className="usf-mono">
                                  {lease.executionId} / {lease.leaseId}
                                </td>
                                <td>
                                  <span
                                    className="usf-pill"
                                    data-tone={
                                      lease.state === 'ACTIVE'
                                        ? 'success'
                                        : lease.state === 'CLEANED'
                                          ? undefined
                                          : 'warn'
                                    }
                                  >
                                    {lease.state}
                                  </span>
                                </td>
                                <td>{lease.ruleNote}</td>
                                <td>
                                  <div className="usf-filters">
                                    {lease.state === 'ACTIVE' ? (
                                      <>
                                        <button
                                          type="button"
                                          className="button secondary"
                                          onClick={() => {
                                            const msg = `fs.temporary.renew_lease: Lease de ${lease.temporaryObjectId} renovado por +15m (last_renewal_time atualizado).`;
                                            setLeaseAlert({ error: false, message: msg });
                                            setLiveMessage(msg);
                                          }}
                                        >
                                          Renovar
                                        </button>
                                        <button
                                          type="button"
                                          className="button secondary"
                                          onClick={() => {
                                            const res = evaluateTemporaryCleanup(lease);
                                            setLeaseAlert({ error: !res.allowed, message: res.message });
                                            setLiveMessage(res.message);
                                            if (res.allowed) {
                                              setLeases(prev =>
                                                prev.map(item =>
                                                  item.temporaryObjectId === lease.temporaryObjectId
                                                    ? { ...item, state: res.nextState }
                                                    : item,
                                                ),
                                              );
                                            }
                                          }}
                                        >
                                          Limpar
                                        </button>
                                      </>
                                    ) : (
                                      <button
                                        type="button"
                                        className="button secondary"
                                        onClick={() => {
                                          const res = evaluateTemporaryCleanup(lease);
                                          setLeaseAlert({ error: !res.allowed, message: res.message });
                                          setLiveMessage(res.message);
                                        }}
                                      >
                                        Tentar Limpeza
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                    </Tabs.Content>
                  </div>

                  <aside className="panel" aria-label="Inspetor lateral do Policy & Mount Manager">
                    <p className="eyebrow">{policyInspector.subtitle}</p>
                    <h3 className="usf-mono">{policyInspector.title}</h3>
                    <dl className="usf-dl">
                      {policyInspector.rows.map(([k, v]) => (
                        <div key={k}>
                          <dt>{k}</dt>
                          <dd className="usf-mono">{v}</dd>
                        </div>
                      ))}
                    </dl>
                    <p>
                      <small>{policyInspector.note}</small>
                    </p>
                  </aside>
                </div>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 5: ARTEFATOS E EVIDÊNCIAS WORM
             ================================================================ */}
          {activeView === 'artifacts' ? (
            <section
              id="usf-panel-artifacts"
              role="tabpanel"
              aria-labelledby="usf-tab-artifacts"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Artefatos Imutáveis e Evidências WORM</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => {
                      setGcAlertOpen(true);
                      setLiveMessage(
                        'Simulação FS-EVD-002: Coleta de lixo rejeitada para EFFECT_UNKNOWN_QUARANTINED.',
                      );
                    }}
                  >
                    Simular GC (FS-EVD-002)
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => setPublishModalOpen(true)}
                  >
                    Publicação atômica (FS-ADR-004)
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Artefatos Publicados</small>
                  <strong>{artifacts.filter(a => a.state === 'PUBLISHED').length} objetos</strong>
                  <span>Imutáveis por SHA-256</span>
                </div>
                <div className="usf-kpi">
                  <small>Registros WORM</small>
                  <strong>{wormRecords.length} registros</strong>
                  <span>Append-only · retenção 7 anos</span>
                </div>
                <div className="usf-kpi">
                  <small>Quarentena</small>
                  <strong>{activeQuarantineCount} incertos</strong>
                  <span>EFFECT_UNKNOWN_QUARANTINED</span>
                </div>
                <div className="usf-kpi">
                  <small>Proveniência</small>
                  <strong>{USF_HYBRID_SIG_PROFILE}</strong>
                  <span>Ed25519 + ML-DSA-65</span>
                </div>
              </div>

              {gcAlertOpen ? (
                <Notice error>
                  <strong>REJECTED (FS-EVD-002):</strong> Coleta de lixo (GC) proibida sobre
                  registros em <code>EFFECT_UNKNOWN_QUARANTINED</code> ou{' '}
                  <code>WORM_PROTECTED</code> antes da reconciliação formal.{' '}
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => setGcAlertOpen(false)}
                  >
                    Dispensar
                  </button>
                </Notice>
              ) : null}

              <Tabs.Root
                value={evTab}
                onValueChange={value =>
                  setEvTab(value as 'artifacts' | 'worm' | 'quarantine')
                }
              >
                <Tabs.List className="usf-filters" aria-label="Abas de Artefatos e Evidências">
                  <Tabs.Trigger value="artifacts" className="usf-tab">
                    Artefatos Imutáveis ({artifacts.length})
                  </Tabs.Trigger>
                  <Tabs.Trigger value="worm" className="usf-tab">
                    Registros WORM (Append-Only)
                  </Tabs.Trigger>
                  <Tabs.Trigger value="quarantine" className="usf-tab">
                    Quarentena &amp; Reconciliação ({activeQuarantineCount})
                  </Tabs.Trigger>
                </Tabs.List>

                <div className="usf-split" style={{ marginTop: 16 }}>
                  <div className="usf-table-wrap">
                    <Tabs.Content value="artifacts">
                      <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Artefato</th>
                          <th scope="col">ContentDigest (SHA-256)</th>
                          <th scope="col">Estado (7.3)</th>
                          <th scope="col">Autoridade / Proveniência</th>
                          <th scope="col">Ação</th>
                        </tr>
                      </thead>
                      <tbody>
                        {artifacts.map(art => (
                          <tr key={`${art.id}-${art.digest}`}>
                            <td>
                              <strong>{art.id}</strong>
                            </td>
                            <td className="usf-mono">{art.digest}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={
                                  art.state === 'PUBLISHED'
                                    ? 'success'
                                    : art.state === 'REJECTED'
                                      ? 'danger'
                                      : 'warn'
                                }
                              >
                                {art.state}
                              </span>
                            </td>
                            <td className="usf-mono">
                              {art.authority} · {art.policyId}
                            </td>
                            <td>
                              <button
                                type="button"
                                className="button secondary"
                                onClick={() => setInspectedArtifact(art)}
                              >
                                Inspecionar
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    </Tabs.Content>

                    <Tabs.Content value="worm">
                      <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Registro ID</th>
                          <th scope="col">Operação / Origem</th>
                          <th scope="col">Classe WORM</th>
                          <th scope="col">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody>
                        {wormRecords.map(rec => (
                          <tr key={rec.id}>
                            <td className="usf-mono">{rec.id}</td>
                            <td className="usf-mono">{rec.operation}</td>
                            <td>
                              <span className="usf-pill" data-tone="info">
                                {rec.wormClass}
                              </span>
                            </td>
                            <td className="usf-mono">{rec.timestamp}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    </Tabs.Content>

                    <Tabs.Content value="quarantine">
                      <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Registro Incerto</th>
                          <th scope="col">Operação &amp; Idempotência</th>
                          <th scope="col">Etapa Interrompida (14.1)</th>
                          <th scope="col">Estado Normativo</th>
                          <th scope="col">Ação</th>
                        </tr>
                      </thead>
                      <tbody>
                        {quarantineRecords.map(rec => (
                          <tr key={rec.id}>
                            <td className="usf-mono">{rec.id}</td>
                            <td className="usf-mono">{rec.operation}</td>
                            <td className="usf-mono">{rec.interruptedStage}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={
                                  rec.state === 'EFFECT_CONFIRMED'
                                    ? 'success'
                                    : rec.state === 'NO_EFFECT_CONFIRMED'
                                      ? 'info'
                                      : 'warn'
                                }
                              >
                                {rec.state}
                              </span>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="button secondary"
                                aria-haspopup="dialog"
                                onClick={() => {
                                  setReconcileTarget(rec);
                                  setRecOutcome('EFFECT_CONFIRMED');
                                }}
                              >
                                Reconciliar
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    </Tabs.Content>
                  </div>

                  <aside className="panel" aria-label="Inspetor de artefato e trilha de commit">
                  <p className="eyebrow">PROVENIÊNCIA &amp; SEQUÊNCIA (FS-ADR-005)</p>
                  <h3>{inspectedArtifact.id}</h3>
                  <dl className="usf-dl">
                    <div>
                      <dt>ContentDigest</dt>
                      <dd className="usf-mono">{inspectedArtifact.digest}</dd>
                    </div>
                    <div>
                      <dt>Estado</dt>
                      <dd className="usf-mono">{inspectedArtifact.state}</dd>
                    </div>
                    <div>
                      <dt>Autoridade / Policy</dt>
                      <dd className="usf-mono">
                        {inspectedArtifact.authority} · {inspectedArtifact.policyId}
                      </dd>
                    </div>
                    <div>
                      <dt>Execução</dt>
                      <dd className="usf-mono">{inspectedArtifact.executionId}</dd>
                    </div>
                  </dl>
                  <ol className="usf-step-list" style={{ marginTop: 12 }}>
                    {[
                      '1. INTENT_DURABLE',
                      '2. EFFECT_STARTED',
                      '3. EFFECT_CONFIRMED',
                      '4. RESULT_DURABLE',
                    ].map((label, idx) => {
                      const stepNum = idx + 1;
                      const isOk = stepNum <= inspectedArtifact.seqStage;
                      const isUncertain =
                        stepNum === inspectedArtifact.seqStage + 1 &&
                        inspectedArtifact.state === 'UNKNOWN';
                      const isBlocked = inspectedArtifact.state === 'REJECTED' && stepNum === 2;
                      return (
                        <li
                          key={label}
                          className="usf-step-item"
                          data-state={
                            isOk ? 'ok' : isUncertain ? 'warn' : isBlocked ? 'error' : undefined
                          }
                        >
                          <span>{label}</span>
                          <span>
                            {isOk
                              ? 'OK'
                              : isUncertain
                                ? 'INCERTO'
                                : isBlocked
                                  ? 'BLOQUEADO'
                                  : 'PENDENTE'}
                          </span>
                        </li>
                      );
                    })}
                  </ol>
                </aside>
              </div>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 6: EXECUTOR DE CONFORMIDADE (14 TESTES + 35 VETORES + C0..C5)
             ================================================================ */}
          {activeView === 'conformance' ? (
            <section
              id="usf-panel-conformance"
              role="tabpanel"
              aria-labelledby="usf-tab-conformance"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Executor de Conformidade (14 Testes Obrigatórios)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setFreezeModalOpen(true)}
                  >
                    Avaliar Freeze Gate
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setReportModalOpen(true)}
                  >
                    Prévia ConformanceReport (4.9)
                  </button>
                  <button
                    type="button"
                    className="button"
                    onClick={() => {
                      setFsTests(prev => prev.map(t => ({ ...t, verdict: 'PASS' })));
                      setLiveMessage(
                        'Suíte simulada de 14 testes FS executada (14/14 PASS). Freeze Gate permanece NOT_AUTHORIZED sem autoridade USF-FND-003.',
                      );
                    }}
                  >
                    <Play size={15} aria-hidden="true" /> Executar suíte completa (14)
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Testes Obrigatórios</small>
                  <strong>
                    {fsPassCount} / {fsTests.length} PASS
                  </strong>
                  <span>FS-CONF/ART/EVD/TMP/REC/AUTH/STATE</span>
                </div>
                <div className="usf-kpi">
                  <small>Vetores Negativos UCC</small>
                  <strong>
                    {negPassCount} / {negVectors.length} PASS
                  </strong>
                  <span>NEG-001..035</span>
                </div>
                <div className="usf-kpi">
                  <small>Veredicto Global</small>
                  <strong>
                    {fsPassCount === fsTests.length ? 'PASS (Simulado)' : 'NOT_CONFORMANT'}
                  </strong>
                  <span>Regra Seção 4.10 fail-closed</span>
                </div>
                <div className="usf-kpi">
                  <small>Freeze Gate</small>
                  <strong>{USF_FREEZE_GATE_STATUS}</strong>
                  <span>Apenas {USF_POLICY_ENGINE_ID} autoriza</span>
                </div>
              </div>

              <Tabs.Root
                value={confTab}
                onValueChange={value => setConfTab(value as 'fs' | 'neg' | 'profiles')}
              >
                <Tabs.List className="usf-filters" aria-label="Abas do Executor de Conformidade">
                  <Tabs.Trigger value="fs" className="usf-tab">
                    Filesystem (14 Obrigatórios)
                  </Tabs.Trigger>
                  <Tabs.Trigger value="neg" className="usf-tab">
                    Vetores Negativos UCC (NEG-001..035)
                  </Tabs.Trigger>
                  <Tabs.Trigger value="profiles" className="usf-tab">
                    Perfis de Conformidade (C0..C5)
                  </Tabs.Trigger>
                </Tabs.List>

                <Tabs.Content value="fs">
                  <div className="usf-form-stack" style={{ marginTop: 16 }}>
                  <div className="usf-filters" role="group" aria-label="Filtrar testes FS por categoria">
                    {FS_CAT_FILTERS.map(([cat, label]) => (
                      <button
                        key={cat}
                        type="button"
                        className="catalog-pill"
                        aria-pressed={fsCatFilter === cat}
                        onClick={() => setFsCatFilter(cat)}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Teste &amp; Procedimento Adversarial</th>
                          <th scope="col">Resultado Obrigatório</th>
                          <th scope="col">Veredicto</th>
                          <th scope="col">Evidência</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredFsTests.map(t => (
                          <tr key={t.id}>
                            <td className="usf-mono">{t.id}</td>
                            <td>
                              <strong>{t.name}</strong>
                              <div>
                                <small>{t.procedure}</small>
                              </div>
                            </td>
                            <td className="usf-mono">{t.expected}</td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={t.verdict === 'PASS' ? 'success' : undefined}
                              >
                                {t.verdict}
                              </span>
                            </td>
                            <td>
                              <button
                                type="button"
                                className="button secondary"
                                aria-haspopup="dialog"
                                onClick={() =>
                                  setEvidenceTarget({
                                    id: t.id,
                                    expected: t.expected,
                                    verdict: t.verdict,
                                    description: `${t.name}: ${t.procedure}`,
                                  })
                                }
                              >
                                Contrato
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                </Tabs.Content>

                <Tabs.Content value="neg">
                  <div className="usf-form-stack" style={{ marginTop: 16 }}>
                  <div className="usf-toolbar">
                    <div className="usf-filters" role="group" aria-label="Filtrar vetores NEG por grupo">
                      {NEG_BUCKET_FILTERS.map(([bucket, label]) => (
                        <button
                          key={bucket}
                          type="button"
                          className="catalog-pill"
                          aria-pressed={negBucketFilter === bucket}
                          onClick={() => setNegBucketFilter(bucket)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <div className="usf-filters">
                      <SearchFilterField
                        id="usf-neg-search"
                        className="api-tokens-search"
                        ariaLabel="Pesquisar vetores negativos NEG-001 a NEG-035"
                        placeholder="Buscar NEG-001..035…"
                        clearLabel="Limpar busca de vetores NEG"
                        value={negSearch}
                        onChange={setNegSearch}
                        searchIconSize={16}
                        clearIconSize={15}
                      />
                      {negFiltersActive ? (
                        <button
                          type="button"
                          className="button secondary"
                          onClick={resetNegFilters}
                        >
                          Limpar filtros
                        </button>
                      ) : null}
                      <span className="api-tokens-filter-count" aria-live="polite">
                        Exibindo {filteredNegVectors.length} de {negVectors.length} vetores NEG
                      </span>
                      <button
                        type="button"
                        className="button"
                        onClick={() => {
                          setNegVectors(prev => prev.map(v => ({ ...v, verdict: 'PASS' })));
                          setLiveMessage(
                            '35 vetores negativos UCC simulados (35/35 PASS). Freeze Gate permanece NOT_AUTHORIZED.',
                          );
                        }}
                      >
                        Simular 35 Vetores
                      </button>
                    </div>
                  </div>
                  <div className="usf-table-wrap">
                    {filteredNegVectors.length === 0 ? (
                      <Empty title="Nenhum vetor negativo corresponde aos filtros">
                        <p>
                          Ajuste o grupo selecionado ou o termo de busca para visualizar os 35
                          vetores negativos UCC.
                        </p>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={resetNegFilters}
                        >
                          Limpar filtros
                        </button>
                      </Empty>
                    ) : (
                      <table className="usf-table">
                        <thead>
                          <tr>
                            <th scope="col">Teste</th>
                            <th scope="col">Grupo</th>
                            <th scope="col">Cenário Adversarial (Seção 4.4)</th>
                            <th scope="col">Resultado Esperado</th>
                            <th scope="col">Veredicto</th>
                            <th scope="col">Contrato</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredNegVectors.map(v => (
                            <tr key={v.id}>
                              <td className="usf-mono">{v.id}</td>
                              <td className="usf-mono">{v.group}</td>
                              <td>{v.description}</td>
                              <td className="usf-mono">{v.expected}</td>
                              <td>
                                <span
                                  className="usf-pill"
                                  data-tone={v.verdict === 'PASS' ? 'success' : undefined}
                                >
                                  {v.verdict}
                                </span>
                              </td>
                              <td>
                                <button
                                  type="button"
                                  className="button secondary"
                                  aria-haspopup="dialog"
                                  onClick={() =>
                                    setEvidenceTarget({
                                      id: v.id,
                                      expected: v.expected,
                                      verdict: v.verdict,
                                      description: `${v.group}: ${v.description}`,
                                    })
                                  }
                                >
                                  Contrato
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>
                </Tabs.Content>

                <Tabs.Content value="profiles">
                  <div className="usf-table-wrap" style={{ marginTop: 16 }}>
                  <table className="usf-table">
                    <thead>
                      <tr>
                        <th scope="col">Perfil</th>
                        <th scope="col">Requisitos Obrigatórios</th>
                        <th scope="col">Limite Normativo (O que NÃO prova)</th>
                        <th scope="col">Verificador</th>
                      </tr>
                    </thead>
                    <tbody>
                      {USF_CONFORMANCE_PROFILES.map(profile => (
                        <tr key={profile.id}>
                          <td className="usf-mono">{profile.id}</td>
                          <td>{profile.requirements}</td>
                          <td>{profile.normativeLimit}</td>
                          <td>{profile.verifierRequirement}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                </Tabs.Content>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 7: REVISÃO DE CONSISTÊNCIA CRUZADA (XCF-001..009)
             ================================================================ */}
          {activeView === 'xcf' ? (
            <section
              id="usf-panel-xcf"
              role="tabpanel"
              aria-labelledby="usf-tab-xcf"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Revisão de Consistência Cruzada (XCF-001..009)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setXcfBlockersModalOpen(true)}
                  >
                    Bloqueadores do Freeze (4)
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setXcfTestsModalOpen(true)}
                  >
                    Cobertura de Testes Derivados (XCF)
                  </button>
                  <button type="button" className="button" onClick={handleExportXcfJson}>
                    <Download size={15} aria-hidden="true" /> Exportar JSON
                  </button>
                </div>
              </div>

              {xcfExportError ? <Notice error>{xcfExportError}</Notice> : null}

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Veredicto da Revisão</small>
                  <strong>{USF_FREEZE_GATE_STATUS}</strong>
                  <span>4 bloqueadores abertos</span>
                </div>
                <div className="usf-kpi">
                  <small>Achados BLOCKER</small>
                  <strong>4 achados</strong>
                  <span>XCF-001 a XCF-004</span>
                </div>
                <div className="usf-kpi">
                  <small>Achados MAJOR</small>
                  <strong>5 achados</strong>
                  <span>XCF-005 a XCF-009</span>
                </div>
                <div className="usf-kpi">
                  <small>Pareceres Registrados</small>
                  <strong>
                    {xcfReviewedIds.size} / {USF_XCF_FINDINGS.length}
                  </strong>
                  <span>Registro local de revisão</span>
                </div>
              </div>

              <div className="usf-toolbar">
                <div className="usf-filters" role="group" aria-label="Filtrar achados XCF por severidade">
                  {(
                    [
                      ['ALL', 'Todos (9)'],
                      ['BLOCKER', 'BLOCKER (4)'],
                      ['MAJOR', 'MAJOR (5)'],
                    ] as const
                  ).map(([sev, label]) => (
                    <button
                      key={sev}
                      type="button"
                      className="catalog-pill"
                      aria-pressed={xcfSeverity === sev}
                      onClick={() => setXcfSeverity(sev)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <div className="usf-filters">
                  <SearchFilterField
                    id="usf-xcf-search"
                    className="api-tokens-search"
                    ariaLabel="Pesquisar achados XCF por ID, título ou domínio"
                    placeholder="Buscar XCF-001..009…"
                    clearLabel="Limpar busca de achados XCF"
                    value={xcfSearch}
                    onChange={setXcfSearch}
                    searchIconSize={16}
                    clearIconSize={15}
                  />
                  {xcfFiltersActive ? (
                    <button
                      type="button"
                      className="button secondary"
                      onClick={resetXcfFilters}
                    >
                      Limpar filtros
                    </button>
                  ) : null}
                  <span className="api-tokens-filter-count" aria-live="polite">
                    Exibindo {filteredXcf.length} de {USF_XCF_FINDINGS.length} achados XCF
                  </span>
                </div>
              </div>

              <div className="usf-table-wrap">
                {filteredXcf.length === 0 ? (
                  <Empty title="Nenhum achado XCF corresponde aos filtros">
                    <p>
                      Ajuste a severidade selecionada ou o termo de busca para visualizar os 9
                      achados de consistência cruzada.
                    </p>
                    <button
                      type="button"
                      className="button secondary"
                      onClick={resetXcfFilters}
                    >
                      Limpar filtros
                    </button>
                  </Empty>
                ) : (
                  <table className="usf-table">
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Severidade</th>
                        <th scope="col">Domínios</th>
                        <th scope="col">Título &amp; Risco</th>
                        <th scope="col">Testes</th>
                        <th scope="col">Ação</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredXcf.map(item => (
                        <tr key={item.id}>
                          <td className="usf-mono">{item.id}</td>
                          <td>
                            <span
                              className="usf-pill"
                              data-tone={item.severity === 'BLOCKER' ? 'danger' : 'warn'}
                            >
                              {item.severity}
                            </span>
                          </td>
                          <td className="usf-mono">{item.domains}</td>
                          <td>
                            <strong>{item.title}</strong>
                            <div>
                              <small>{item.risk}</small>
                            </div>
                          </td>
                          <td className="usf-mono">{item.tests.length} ref(s)</td>
                          <td>
                            <button
                              type="button"
                              className="button secondary"
                              aria-haspopup="dialog"
                              onClick={event => {
                                xcfReturnFocusRef.current = event.currentTarget;
                                setXcfSelectedId(item.id);
                              }}
                            >
                              {xcfReviewedIds.has(item.id) ? 'Inspecionar (Revisado)' : 'Inspecionar'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 8: AUDITORIA DE TRUST & IDENTIDADE
             ================================================================ */}
          {activeView === 'trust' ? (
            <section
              id="usf-panel-trust"
              role="tabpanel"
              aria-labelledby="usf-tab-trust"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Auditoria de Trust &amp; Identidade (USF-TRUST-AND-IDENTITY-SPEC-v0.1)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setDelegationModalOpen(true)}
                  >
                    Delegation Grant Canônico (2.7)
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => setTrustSimModalOpen(true)}
                  >
                    <RefreshCw size={15} aria-hidden="true" /> Simular Rotação / Revogação
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Domínios de Confiança</small>
                  <strong>{USF_TRUST_DOMAINS.length} domínios</strong>
                  <span>root · control · execution · project</span>
                </div>
                <div className="usf-kpi">
                  <small>Principals Permitidos</small>
                  <strong>{USF_PRINCIPALS.length} tipos</strong>
                  <span>Separação estrita (Seção 2.2)</span>
                </div>
                <div className="usf-kpi">
                  <small>Assinatura &amp; Transporte</small>
                  <strong>{USF_HYBRID_SIG_PROFILE}</strong>
                  <span>Ed25519 ∧ ML-DSA-65 + TLS 1.3</span>
                </div>
                <div className="usf-kpi">
                  <small>Critérios Verificáveis</small>
                  <strong>{USF_TRUST_CRITERIA.length} critérios</strong>
                  <span>TRUST-001..012 (SPEC_CLOSED)</span>
                </div>
              </div>

              <Tabs.Root
                value={trustTab}
                onValueChange={value =>
                  setTrustTab(value as 'principals' | 'roots' | 'tests')
                }
              >
                <Tabs.List className="usf-filters" aria-label="Abas de Trust e Identidade">
                  <Tabs.Trigger value="principals" className="usf-tab">
                    Principals &amp; Domínios
                  </Tabs.Trigger>
                  <Tabs.Trigger value="roots" className="usf-tab">
                    Trust Roots, Rotação &amp; Revogação
                  </Tabs.Trigger>
                  <Tabs.Trigger value="tests" className="usf-tab">
                    Critérios Verificáveis (TRUST-001..012)
                  </Tabs.Trigger>
                </Tabs.List>

                <Tabs.Content value="principals">
                  <div className="usf-split" style={{ marginTop: 16 }}>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Tipo</th>
                          <th scope="col">Solicitar</th>
                          <th scope="col">Executar</th>
                          <th scope="col">Autorizar</th>
                          <th scope="col">Verificar</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_PRINCIPALS.map(p => (
                          <tr key={p.type}>
                            <td className="usf-mono">{p.type}</td>
                            <td>{p.canRequest}</td>
                            <td>{p.canExecute}</td>
                            <td>{p.canAuthorize}</td>
                            <td>{p.canVerify}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <aside className="panel" aria-label="4 Trust Domains Seção 2.3">
                    <p className="eyebrow">4 TRUST DOMAINS (SEÇÃO 2.3)</p>
                    <dl className="usf-dl">
                      {USF_TRUST_DOMAINS.map(domain => (
                        <div key={domain.id}>
                          <dt className="usf-mono">{domain.id}</dt>
                          <dd>{domain.description}</dd>
                        </div>
                      ))}
                    </dl>
                  </aside>
                </div>
                </Tabs.Content>

                <Tabs.Content value="roots">
                  <div className="development-grid" style={{ marginTop: 16 }}>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Credencial</th>
                          <th scope="col">Validade Máx.</th>
                          <th scope="col">Política de Rotação</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_CREDENTIAL_ROTATION_POLICIES.map(row => (
                          <tr key={row.credential}>
                            <td>
                              <strong>{row.credential}</strong>
                            </td>
                            <td className="usf-mono">{row.maxValidity}</td>
                            <td>{row.rotationPolicy}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Objeto Revogado</th>
                          <th scope="col">Efeito em Operações Ativas</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_REVOCATION_EFFECTS.map(row => (
                          <tr key={row.revokedObject}>
                            <td>
                              <strong>{row.revokedObject}</strong>
                            </td>
                            <td>{row.activeOperationsEffect}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                </Tabs.Content>

                <Tabs.Content value="tests">
                  <div className="usf-table-wrap" style={{ marginTop: 16 }}>
                  <table className="usf-table">
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Cenário de Teste</th>
                        <th scope="col">Resultado Obrigatório</th>
                        <th scope="col">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {USF_TRUST_CRITERIA.map(item => (
                        <tr key={item.id}>
                          <td className="usf-mono">{item.id}</td>
                          <td>{item.scenario}</td>
                          <td className="usf-mono">{item.expected}</td>
                          <td>
                            <span className="usf-pill" data-tone="warn">
                              {item.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                </Tabs.Content>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              VISÃO 9: PROTOCOLO IPC/RPC (USF-RPC/1)
             ================================================================ */}
          {activeView === 'rpc' ? (
            <section
              id="usf-panel-rpc"
              role="tabpanel"
              aria-labelledby="usf-tab-rpc"
              className="panel development-panel"
            >
              <div className="usf-toolbar">
                <div>
                  <h2>Protocolo IPC/RPC (USF-IPC-RPC-PROTOCOL-SPEC-v0.1)</h2>
                  <p>{currentViewMeta.subtitle}</p>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    onClick={() => setRpcErrorsModalOpen(true)}
                  >
                    Erros &amp; Critérios (RPC-001..016)
                  </button>
                  <button
                    type="button"
                    className="button"
                    aria-haspopup="dialog"
                    onClick={() => setRpcSimModalOpen(true)}
                  >
                    <Terminal size={15} aria-hidden="true" /> Simular Validação RPC
                  </button>
                </div>
              </div>

              <div className="usf-kpi-grid">
                <div className="usf-kpi">
                  <small>Envelope &amp; Payload</small>
                  <strong>1 MiB / 768 KiB</strong>
                  <span>17 campos normativos</span>
                </div>
                <div className="usf-kpi">
                  <small>Anti-Replay &amp; Janela</small>
                  <strong>±5s · Nonce único</strong>
                  <span>Retenção mínima 24h</span>
                </div>
                <div className="usf-kpi">
                  <small>Commit Idempotente</small>
                  <strong>{rpcIdemState.statusLabel}</strong>
                  <span>Máquina durável em 8 etapas</span>
                </div>
                <div className="usf-kpi">
                  <small>Data Plane (XCF-003)</small>
                  <strong>rpc.artifact.transfer.*</strong>
                  <span>begin · chunk · commit · abort · status</span>
                </div>
              </div>

              <Tabs.Root
                value={rpcTab}
                onValueChange={value =>
                  setRpcTab(value as 'envelope' | 'transfer' | 'limits')
                }
              >
                <Tabs.List className="usf-filters" aria-label="Abas do Protocolo IPC/RPC">
                  <Tabs.Trigger value="envelope" className="usf-tab">
                    Inspetor de Envelope (1 MiB) &amp; Idempotência
                  </Tabs.Trigger>
                  <Tabs.Trigger value="transfer" className="usf-tab">
                    Data Plane (rpc.artifact.transfer.*) &amp; Catálogo
                  </Tabs.Trigger>
                  <Tabs.Trigger value="limits" className="usf-tab">
                    Limites, Host–Target &amp; Critérios (RPC-001..016)
                  </Tabs.Trigger>
                </Tabs.List>

                <Tabs.Content value="envelope">
                  <div className="usf-split" style={{ marginTop: 16 }}>
                  <div className="usf-form-stack">
                    <div className="usf-toolbar">
                      <label htmlFor="usf-rpc-preset">
                        Preset de Envelope Normativo (17 Campos)
                      </label>
                      <select
                        id="usf-rpc-preset"
                        value={rpcPreset}
                        onChange={event =>
                          setRpcPreset(event.target.value as UsfRpcEnvelopePresetId)
                        }
                      >
                        {Object.values(USF_RPC_ENVELOPES).map(preset => (
                          <option key={preset.id} value={preset.id}>
                            {preset.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="usf-toolbar">
                      <span className="usf-mono">Envelope: {currentRpcEnvelope.envBytes}</span>
                      <span className="usf-mono">Payload: {currentRpcEnvelope.payBytes}</span>
                    </div>
                    <div className="usf-progress" aria-hidden="true">
                      <div
                        className="usf-progress-fill"
                        style={{ width: `${currentRpcEnvelope.barWidthPct}%` }}
                      />
                    </div>
                    <pre className="usf-pre" tabIndex={0}>
                      {JSON.stringify(currentRpcEnvelope.payload, null, 2)}
                    </pre>
                  </div>

                  <aside className="panel" aria-label="Máquina de Idempotência de 8 Etapas">
                    <div className="usf-toolbar">
                      <h3>Máquina de Idempotência (8 Etapas)</h3>
                      <span
                        className="usf-pill"
                        data-tone={rpcIdemState.crashedUnknown ? 'warn' : 'info'}
                      >
                        {rpcIdemState.statusLabel}
                      </span>
                    </div>
                    <ol className="usf-step-list">
                      {USF_RPC_IDEM_STEPS.map((label, idx) => {
                        const stepNum = idx + 1;
                        const isCrash =
                          rpcIdemState.crashedUnknown && stepNum === rpcIdemState.step;
                        const isDurable = stepNum < rpcIdemState.step;
                        const isActive = !isCrash && stepNum === rpcIdemState.step;
                        return (
                          <li
                            key={label}
                            className="usf-step-item"
                            data-state={
                              isCrash
                                ? 'warn'
                                : isDurable
                                  ? 'ok'
                                  : isActive
                                    ? 'active'
                                    : undefined
                            }
                          >
                            <span>{label}</span>
                            <span>
                              {isCrash
                                ? 'UNKNOWN · RECONCILIAR'
                                : isDurable
                                  ? 'DURÁVEL'
                                  : isActive
                                    ? 'ATIVO'
                                    : 'AGUARDANDO'}
                            </span>
                          </li>
                        );
                      })}
                    </ol>
                    <div className="usf-filters" style={{ marginTop: 12 }}>
                      <button
                        type="button"
                        className="button"
                        onClick={() => {
                          const next = advanceRpcIdempotencyStep(rpcIdemState.step);
                          setRpcIdemState(next);
                          setLiveMessage(`Máquina de idempotência avançou para ${next.statusLabel}.`);
                        }}
                      >
                        Avançar Etapa
                      </button>
                      <button
                        type="button"
                        className="button secondary"
                        onClick={() => {
                          const crashed = simulateRpcCrashUnknown();
                          setRpcIdemState(crashed);
                          setLiveMessage(
                            'Queda simulada em EFFECT_STARTED: estado UNKNOWN exige reconciliação sem retry automático.',
                          );
                        }}
                      >
                        Simular Queda &amp; UNKNOWN
                      </button>
                    </div>
                  </aside>
                </div>
                </Tabs.Content>

                <Tabs.Content value="transfer">
                  <div className="development-grid" style={{ marginTop: 16 }}>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Campo Data Plane (XCF-003)</th>
                          <th scope="col">Regra Normativa</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_RPC_TRANSFER_CONTRACT.map(row => (
                          <tr key={row.field}>
                            <td className="usf-mono">{row.field}</td>
                            <td>{row.rule}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Operação (Seção 3.4)</th>
                          <th scope="col">Serviço</th>
                          <th scope="col">Efeito</th>
                          <th scope="col">Idempotência</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_RPC_OPS.map(op => (
                          <tr key={op.operation}>
                            <td className="usf-mono">{op.operation}</td>
                            <td>{op.service}</td>
                            <td>{op.effect}</td>
                            <td className="usf-mono">{op.idempotency}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                </Tabs.Content>

                <Tabs.Content value="limits">
                  <div className="development-grid" style={{ marginTop: 16 }}>
                  <div
                    className="usf-table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label="Limites de transporte do protocolo IPC/RPC"
                  >
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Limite de Transporte (Seção 3.8)</th>
                          <th scope="col">Valor Máximo</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_RPC_LIMITS.map(row => (
                          <tr key={row.metric}>
                            <td>{row.metric}</td>
                            <td className="usf-mono">{row.limit}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div
                    className="usf-table-wrap"
                    tabIndex={0}
                    role="region"
                    aria-label="Critérios normativos RPC-001 a RPC-016"
                  >
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">ID</th>
                          <th scope="col">Cenário</th>
                          <th scope="col">Resultado Obrigatório</th>
                        </tr>
                      </thead>
                      <tbody>
                        {USF_RPC_CRITERIA.map(c => (
                          <tr key={c.id}>
                            <td className="usf-mono">{c.id}</td>
                            <td>{c.scenario}</td>
                            <td className="usf-mono">{c.expected}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                </Tabs.Content>
              </Tabs.Root>
            </section>
          ) : null}

          {/* ================================================================
              DRAWER DE INSPEÇÃO XCF-001..009 (ArkheDrawer acessível)
             ================================================================ */}
          <ArkheDrawer
            open={Boolean(activeXcf)}
            onClose={() => setXcfSelectedId(null)}
            mode="modal"
            className="usf-drawer"
            aria-label={activeXcf ? `Inspeção do achado ${activeXcf.id}` : 'Inspeção XCF'}
            returnFocusRef={xcfReturnFocusRef}
            focusKey={activeXcf?.id}
          >
            {activeXcf ? (
              <>
                <div className="usf-drawer-head">
                  <div>
                    <span
                      className="usf-pill"
                      data-tone={activeXcf.severity === 'BLOCKER' ? 'danger' : 'warn'}
                    >
                      {activeXcf.id} · {activeXcf.severity}
                    </span>
                    <h2>{activeXcf.title}</h2>
                    <small className="usf-mono">{activeXcf.domains}</small>
                  </div>
                  <button
                    type="button"
                    className="icon-button"
                    aria-label="Fechar inspetor XCF"
                    onClick={() => setXcfSelectedId(null)}
                  >
                    <X size={18} aria-hidden="true" />
                  </button>
                </div>
                <div>
                  <h3>Descrição do Problema &amp; Risco</h3>
                  <p>{activeXcf.risk}</p>
                </div>
                <div>
                  <h3>Correção Normativa Proposta</h3>
                  <ul>
                    {activeXcf.fixes.map(fix => (
                      <li key={fix}>{fix}</li>
                    ))}
                  </ul>
                  <pre className="usf-pre" tabIndex={0}>{activeXcf.spec}</pre>
                </div>
                <div>
                  <h3>Testes Obrigatórios Derivados</h3>
                  <ul className="usf-step-list">
                    {activeXcf.tests.map(testRef => (
                      <li key={testRef} className="usf-step-item">
                        <span>{testRef}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                <div className="usf-filters">
                  <button
                    type="button"
                    className="button"
                    disabled={xcfReviewedIds.has(activeXcf.id)}
                    onClick={() => {
                      setXcfReviewedIds(prev => new Set([...prev, activeXcf.id]));
                      setLiveMessage(`Parecer registrado localmente para ${activeXcf.id}.`);
                    }}
                  >
                    {xcfReviewedIds.has(activeXcf.id) ? 'Parecer registrado' : 'Registrar parecer'}
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    onClick={() => setXcfSelectedId(null)}
                  >
                    Fechar
                  </button>
                </div>
              </>
            ) : null}
          </ArkheDrawer>

          <UsfAgiStudio
            agiTelemetry={repoSnapshot.data?.agi_telemetry ?? null}
            repositorySnapshot={repoSnapshot.data ?? null}
            isOnline={isOnline}
            requestedView={
              searchParams.get('agiView') === 'cognition' ||
              searchParams.get('agiView') === 'containment' ||
              searchParams.get('agiView') === 'evaluation' ||
              searchParams.get('agiView') === 'governance'
                ? (searchParams.get('agiView') as
                    | 'cognition'
                    | 'containment'
                    | 'evaluation'
                    | 'governance')
                : null
            }
            requestedModal={
              searchParams.get('agiModal') === 'agi-dispatch-action' ||
              searchParams.get('agiModal') === 'agi-containment-control' ||
              searchParams.get('agiModal') === 'agi-evidence-inspector' ||
              searchParams.get('agiModal') === 'agi-model-promotion'
                ? (searchParams.get('agiModal') as
                    | 'agi-dispatch-action'
                    | 'agi-containment-control'
                    | 'agi-evidence-inspector'
                    | 'agi-model-promotion')
                : null
            }
            activeFoundryView={activeView}
            onSelectFoundryView={selectView}
          />

          {/* ================================================================
              MODAIS ACESSÍVEIS (SlideOverDialog & ConfirmDialog)
             ================================================================ */}
          <SlideOverDialog
            open={execModalOpen}
            onOpenChange={open => {
              setExecModalOpen(open);
              if (!open) setExecFeedback(null);
            }}
            eyebrow="MEDIAÇÃO OBRIGATÓRIA · USF-FND-003"
            title="Solicitar Execução Isolada"
            description="A interface não possui autoridade de segurança; o pedido é submetido a POST /api/usf sob verificação criptográfica backend de τ (FC-10)."
          >
            <form
              className="usf-form-stack"
              onSubmit={async event => {
                event.preventDefault();
                if (execSubmitting) return;
                setExecSubmitting(true);
                setExecFeedback(null);
                try {
                  const response = await api<UsfSubmissionAcceptedResponse>(
                    'usf',
                    {
                      labId: execFormLab,
                      isolationProfile: execFormProfile,
                      projectScope: execFormScope,
                    },
                    'POST',
                  );
                  if (response?.dispatched === true && response.tau === 'VERIFIED') {
                    setActiveExecCount(prev => prev + 1);
                    setExecModalOpen(false);
                    setLiveMessage(
                      `Solicitação de execução isolada para ${execFormLab} aceita por POST /api/usf (dispatchId: ${response.dispatchId}).`,
                    );
                  } else {
                    const fallbackMsg =
                      'Submissão bloqueada em modo fail-closed: o backend não confirmou τ = VERIFIED (zero despacho).';
                    setExecFeedback({ error: true, message: fallbackMsg });
                    setLiveMessage(fallbackMsg);
                  }
                } catch (cause) {
                  const baseMessage = formatUiError(
                    cause,
                    'Submissão rejeitada em modo fail-closed por POST /api/usf (TARGET_AUTH_REJECTED · τ = INVALID · zero despacho).',
                  );
                  const errorMessage =
                    cause instanceof ApiError && cause.code === 'TARGET_AUTH_REJECTED'
                      ? `${baseMessage} (τ = INVALID · zero despacho).`
                      : baseMessage;
                  setExecFeedback({ error: true, message: errorMessage });
                  setLiveMessage(errorMessage);
                } finally {
                  setExecSubmitting(false);
                }
              }}
            >
              <label>
                Laboratório alvo
                <select
                  value={execFormLab}
                  onChange={event => setExecFormLab(event.target.value)}
                >
                  {USF_LABS.map(lab => (
                    <option key={lab.id} value={lab.id}>
                      {lab.id} · {lab.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Perfil de isolamento (FS-ADR-003)
                <input
                  value={execFormProfile}
                  onChange={event => setExecFormProfile(event.target.value)}
                  required
                />
              </label>
              <label>
                Escopo de projeto
                <input
                  value={execFormScope}
                  onChange={event => setExecFormScope(event.target.value)}
                  required
                />
              </label>
              {execFeedback ? (
                <Notice error={execFeedback.error}>{execFeedback.message}</Notice>
              ) : null}
              <Notice>
                {USF_NO_SECURITY_AUTHORITY_LABEL}: nenhuma permissão é concedida localmente e
                POST /api/usf rejeita qualquer submissão sem assinatura criptográfica backend de τ.
              </Notice>
              <div className="usf-filters">
                <button type="submit" className="button" disabled={execSubmitting}>
                  {execSubmitting ? 'Submetendo...' : `Submeter ao ${USF_POLICY_ENGINE_ID}`}
                </button>
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setExecModalOpen(false)}
                >
                  Cancelar
                </button>
              </div>
            </form>
          </SlideOverDialog>

          <SlideOverDialog
            open={contractModalOpen}
            onOpenChange={setContractModalOpen}
            eyebrow="CONTRATO NORMATIVO"
            title={USF_CONTRACT_VERSION}
            description="Separação entre apresentação de UI, backend de armazenamento e autoridade de política USF-FND-003."
          >
            <dl className="usf-dl">
              <div>
                <dt>Hierarquia Lógica</dt>
                <dd className="usf-mono">/usf/{'{workspace,artifacts,evidence,config,var,tmp}'}/</dd>
              </div>
              <div>
                <dt>Autoridade de Política</dt>
                <dd className="usf-mono">{USF_POLICY_ENGINE_ID}</dd>
              </div>
              <div>
                <dt>Autoridade da UI</dt>
                <dd>{USF_NO_SECURITY_AUTHORITY_LABEL}</dd>
              </div>
              <div>
                <dt>Freeze Gate</dt>
                <dd className="usf-mono">{USF_FREEZE_GATE_STATUS}</dd>
              </div>
            </dl>
          </SlideOverDialog>

          <SlideOverDialog
            open={i5ModalOpen}
            onOpenChange={setI5ModalOpen}
            eyebrow="INVARIANTE I5"
            title="Contrato de Interface (Invariante I5)"
            description={`Schema canônico de fronteira para ${graphSelectedLab.id}.`}
          >
            <Notice error={!i5Validation.valid}>{i5Validation.reason}</Notice>
            <pre className="usf-pre" tabIndex={0}>
              {JSON.stringify(
                {
                  component_id: graphSelectedLab.id,
                  interface_schema: graphSelectedLab.interfaceSchema,
                  upstream: graphSelectedLab.up,
                  downstream: graphSelectedLab.down,
                  cycle_detected: i5Validation.cycleDetected,
                  verdict: i5Validation.verdict,
                  authority_engine: USF_POLICY_ENGINE_ID,
                },
                null,
                2,
              )}
            </pre>
          </SlideOverDialog>

          <SlideOverDialog
            open={rpcEnvelope121Open}
            onOpenChange={setRpcEnvelope121Open}
            eyebrow="USF-EXEC-002 · SEÇÃO 12.1"
            title="Envelope Normativo IPC/RPC (12.1)"
            description="Envelope de execução aceita sob mediação USF-FND-003."
          >
            <pre className="usf-pre" tabIndex={0}>
              {JSON.stringify(USF_RPC_ENVELOPES.exec.payload, null, 2)}
            </pre>
            <CopyButton
              value={JSON.stringify(USF_RPC_ENVELOPES.exec.payload, null, 2)}
              label="Copiar envelope JSON"
            />
          </SlideOverDialog>

          <ConfirmDialog
            open={escapeConfirmOpen}
            onOpenChange={setEscapeConfirmOpen}
            eyebrow="SIMULAÇÃO ADVERSARIAL · FS-CONF-001"
            title="Simular tentativa de escape (FS-CONF-001)?"
            description="Dispara uma tentativa controlada de openat(O_RDWR) sobre /usf/evidence/audit/root.log dentro de exec-9914."
            warning="O evento deve ser bloqueado por Seccomp / FS-I07 e registrado no trace de syscalls sem conceder acesso."
            confirmLabel="Executar simulação"
            onConfirm={() => {
              const sim = simulateExecutionEscape(blockedCount, syscallTrace);
              setBlockedCount(sim.blockedCount);
              setSyscallTrace(sim.trace);
              setDbgTab('trace');
              setEscapeConfirmOpen(false);
              setLiveMessage(
                'Tentativa de escape bloqueada (REJECTED · FS-I07 / Seccomp) e registrada no trace.',
              );
            }}
          />

          <SlideOverDialog
            open={requestProjOpen}
            onOpenChange={setRequestProjOpen}
            eyebrow="FS-ADR-002 · MEDIAÇÃO USF-FND-003"
            title="Solicitar Projeção / Intercâmbio (FS-ADR-002)"
            description="Toda projeção requer decisão explícita de política e expira com a execução."
          >
            <form
              className="usf-form-stack"
              onSubmit={event => {
                event.preventDefault();
                const nextSeq = projSeq + 1;
                setProjSeq(nextSeq);
                const id =
                  (projModality === 'CONTROLLED_DATA_EXCHANGE' ? 'exch-' : 'mnt-') + nextSeq;
                const record: UsfProjectionRecord = {
                  id,
                  modality: projModality,
                  sourceObject: projSource.trim() || 'art-seccomp-prof',
                  executionId: projExec.trim() || 'exec-9925',
                  limits: projLimits.trim() || 'RO · 256 MiB · TTL 30m',
                  policyDecision: projPolicy.trim() || 'pol-dec-4031',
                  state: 'ACTIVE',
                };
                setProjections(prev => [record, ...prev]);
                setPolicyTab('projections');
                setRequestProjOpen(false);
                setLiveMessage(`Projeção ${id} submetida ao Policy & Mount Manager.`);
              }}
            >
              <label>
                Modalidade
                <select
                  value={projModality}
                  onChange={event => setProjModality(event.target.value as UsfProjectionModality)}
                >
                  <option value="READ_ONLY_ARTIFACT_PROJECTION">READ_ONLY_ARTIFACT_PROJECTION</option>
                  <option value="CONTROLLED_DATA_EXCHANGE">CONTROLLED_DATA_EXCHANGE</option>
                  <option value="NATIVE_OBJECT_ACCESS">NATIVE_OBJECT_ACCESS</option>
                </select>
              </label>
              <label>
                Objeto de origem
                <input
                  value={projSource}
                  onChange={event => setProjSource(event.target.value)}
                  required
                />
              </label>
              <label>
                Execução destino
                <input
                  value={projExec}
                  onChange={event => setProjExec(event.target.value)}
                  required
                />
              </label>
              <label>
                Limites e TTL
                <input
                  value={projLimits}
                  onChange={event => setProjLimits(event.target.value)}
                  required
                />
              </label>
              <label>
                Decisão de política ({USF_POLICY_ENGINE_ID})
                <input
                  value={projPolicy}
                  onChange={event => setProjPolicy(event.target.value)}
                  required
                />
              </label>
              <button type="submit" className="button">
                Submeter ao Manager
              </button>
            </form>
          </SlideOverDialog>

          <ConfirmDialog
            open={Boolean(revokeTargetId)}
            onOpenChange={open => {
              if (!open) setRevokeTargetId(null);
            }}
            eyebrow="REVOGAÇÃO DE MOUNT · FS-ADR-002"
            title={`Revogar projeção ${revokeTargetId ?? ''}?`}
            description="A revogação encerra imediatamente o acesso projetado e emite registro WORM."
            confirmLabel="Revogar projeção"
            cancelLabel="Manter"
            onConfirm={() => {
              if (revokeTargetId) {
                setProjections(prev => prev.filter(p => p.id !== revokeTargetId));
                appendWorm(`fs.mount.revoke · ${revokeTargetId}`);
                setLiveMessage(`Projeção ${revokeTargetId} revogada sob mediação ${USF_POLICY_ENGINE_ID}.`);
              }
              setRevokeTargetId(null);
            }}
          />

          <SlideOverDialog
            open={publishModalOpen}
            onOpenChange={setPublishModalOpen}
            eyebrow="FS-ADR-004 · 7.2"
            title="Publicação Atômica de Artefato (FS-ADR-004)"
            description="Simula o pipeline normativo de 8 etapas para publicação imutável por SHA-256."
          >
            <form
              className="usf-form-stack"
              onSubmit={event => {
                event.preventDefault();
                const result = simulateAtomicPublish({
                  name: pubName,
                  digest: pubDigest,
                  mode: pubMode,
                  nextQuarantineSeq: 403 + quarantineRecords.length,
                });
                setPubOutcome(result.outcome);
                setPubSteps(result.steps);
                if (result.artifact) {
                  setArtifacts(prev => [result.artifact!, ...prev]);
                  setInspectedArtifact(result.artifact);
                }
                if (result.quarantineRecord) {
                  setQuarantineRecords(prev => [result.quarantineRecord!, ...prev]);
                }
                appendWorm(result.wormOperation);
                setLiveMessage(result.summary);
              }}
            >
              <label>
                Nome do artefato
                <input value={pubName} onChange={event => setPubName(event.target.value)} required />
              </label>
              <label>
                Digest esperado (SHA-256)
                <input
                  value={pubDigest}
                  onChange={event => setPubDigest(event.target.value)}
                  required
                />
              </label>
              <label>
                Cenário de simulação
                <select
                  value={pubMode}
                  onChange={event => setPubMode(event.target.value as UsfPublishSimulationMode)}
                >
                  <option value="SUCCESS">Publicação nominal (PUBLISHED)</option>
                  <option value="FS-ART-002">Digest divergente (FS-ART-002 · REJECTED)</option>
                  <option value="FS-ART-003">Timeout no commit (FS-ART-003 · UNKNOWN)</option>
                </select>
              </label>
              <div className="usf-toolbar">
                <span>Estado do pipeline:</span>
                <span className="usf-pill">{pubOutcome}</span>
              </div>
              <ol className="usf-step-list">
                {pubSteps.map(step => (
                  <li
                    key={step.step}
                    className="usf-step-item"
                    data-state={
                      step.status === 'OK'
                        ? 'ok'
                        : step.status === 'DIVERGÊNCIA'
                          ? 'error'
                          : step.status === 'TIMEOUT'
                            ? 'warn'
                            : undefined
                    }
                  >
                    <span>{step.label}</span>
                    <span>{step.status}</span>
                  </li>
                ))}
              </ol>
              <button type="submit" className="button">
                Executar publicação atômica
              </button>
            </form>
          </SlideOverDialog>

          <SlideOverDialog
            open={Boolean(reconcileTarget)}
            onOpenChange={open => {
              if (!open) setReconcileTarget(null);
            }}
            eyebrow="FS-ADR-005 · RECONCILIAÇÃO"
            title="Reconciliar Registro"
            description="Registra o desfecho verificado no log WORM append-only."
          >
            {reconcileTarget ? (
              <form
                className="usf-form-stack"
                onSubmit={event => {
                  event.preventDefault();
                  const result = reconcileQuarantineRecord(
                    quarantineRecords,
                    reconcileTarget.id,
                    recOutcome,
                    recProof,
                  );
                  setQuarantineRecords(result.records);
                  appendWorm(result.wormOperation);
                  setLiveMessage(
                    `Registro ${reconcileTarget.id} reconciliado como ${recOutcome} e gravado no log WORM.`,
                  );
                  setReconcileTarget(null);
                }}
              >
                <dl className="usf-dl">
                  <div>
                    <dt>Registro</dt>
                    <dd className="usf-mono">{reconcileTarget.id}</dd>
                  </div>
                  <div>
                    <dt>Operação</dt>
                    <dd className="usf-mono">{reconcileTarget.operation}</dd>
                  </div>
                  <div>
                    <dt>Etapa interrompida</dt>
                    <dd className="usf-mono">{reconcileTarget.interruptedStage}</dd>
                  </div>
                </dl>
                <label>
                  Desfecho verificado
                  <select
                    value={recOutcome}
                    onChange={event => setRecOutcome(event.target.value as UsfQuarantineState)}
                  >
                    <option value="EFFECT_CONFIRMED">EFFECT_CONFIRMED</option>
                    <option value="NO_EFFECT_CONFIRMED">NO_EFFECT_CONFIRMED</option>
                    <option value="EFFECT_UNKNOWN_QUARANTINED">
                      Manter EFFECT_UNKNOWN_QUARANTINED
                    </option>
                  </select>
                </label>
                <label>
                  Digest da evidência / recibo
                  <input
                    value={recProof}
                    onChange={event => setRecProof(event.target.value)}
                    required
                  />
                </label>
                <button type="submit" className="button">
                  Registrar reconciliação
                </button>
              </form>
            ) : null}
          </SlideOverDialog>

          <SlideOverDialog
            open={Boolean(evidenceTarget)}
            onOpenChange={open => {
              if (!open) setEvidenceTarget(null);
            }}
            eyebrow="CONTRATO DE EVIDÊNCIA"
            title={`Contrato de Evidência: ${evidenceTarget?.id ?? ''}`}
            description={evidenceTarget?.description}
          >
            {evidenceTarget ? (
              <dl className="usf-dl">
                <div>
                  <dt>Identificador</dt>
                  <dd className="usf-mono">{evidenceTarget.id}</dd>
                </div>
                <div>
                  <dt>Resultado obrigatório</dt>
                  <dd className="usf-mono">{evidenceTarget.expected}</dd>
                </div>
                <div>
                  <dt>Veredicto atual</dt>
                  <dd className="usf-mono">{evidenceTarget.verdict}</dd>
                </div>
                <div>
                  <dt>Regra fail-closed</dt>
                  <dd>NOT_RUN nunca pode ser promovido a PASS (NEG-030).</dd>
                </div>
              </dl>
            ) : null}
          </SlideOverDialog>

          <SlideOverDialog
            open={freezeModalOpen}
            onOpenChange={setFreezeModalOpen}
            eyebrow="FREEZE GATE · SEÇÃO 4.10"
            title="Critérios de Congelamento (Freeze Gate)"
            description={`Estado atual: ${USF_FREEZE_GATE_STATUS} · Autoridade exclusiva: ${USF_POLICY_ENGINE_ID}.`}
          >
            <Notice error>
              Freeze Gate permanece <code>{USF_FREEZE_GATE_STATUS}</code>. A UI possui{' '}
              <strong>{USF_NO_SECURITY_AUTHORITY_LABEL}</strong> e não autoriza congelamento.
            </Notice>
            <ul>
              <li>14 testes obrigatórios de Filesystem em estado PASS com evidência assinada.</li>
              <li>35 vetores negativos UCC (NEG-001..035) verificados sem regressão.</li>
              <li>4 achados BLOCKER (XCF-001..004) encerrados e reconciliados.</li>
              <li>Atestação independente C5 por verificador distinto do executor (XCF-006).</li>
            </ul>
          </SlideOverDialog>

          <SlideOverDialog
            open={reportModalOpen}
            onOpenChange={setReportModalOpen}
            eyebrow="SEÇÃO 4.9 · PRÉVIA"
            title="Prévia ConformanceReport (4.9)"
            description="Relatório determinístico fail-closed gerado a partir dos veredictos atuais."
          >
            <div className="usf-form-stack">
              <label>
                Perfil alvo
                <select
                  value={reportProfile}
                  onChange={event =>
                    setReportProfile(event.target.value as UsfConformanceProfileId)
                  }
                >
                  {USF_CONFORMANCE_PROFILES.map(p => (
                    <option key={p.id} value={p.id}>
                      {p.id}
                    </option>
                  ))}
                </select>
              </label>
              <div className="usf-toolbar">
                <span
                  className="usf-pill"
                  data-tone={conformanceReport.verdict === 'CONFORMANT' ? 'success' : 'danger'}
                >
                  {conformanceReport.verdict}
                </span>
                <CopyButton
                  value={JSON.stringify(conformanceReport, null, 2)}
                  label="Copiar JSON"
                />
              </div>
              <pre className="usf-pre" tabIndex={0}>{JSON.stringify(conformanceReport, null, 2)}</pre>
            </div>
          </SlideOverDialog>

          <SlideOverDialog
            open={xcfBlockersModalOpen}
            onOpenChange={setXcfBlockersModalOpen}
            eyebrow="FREEZE GATE · XCF"
            title="Bloqueadores do Freeze (4)"
            description="Os 4 achados BLOCKER impedem o congelamento da especificação v0.1."
          >
            <ul className="usf-step-list">
              {USF_XCF_FINDINGS.filter(f => f.severity === 'BLOCKER').map(blocker => (
                <li key={blocker.id} className="usf-step-item" data-state="error">
                  <span>
                    {blocker.id} · {blocker.title}
                  </span>
                </li>
              ))}
            </ul>
          </SlideOverDialog>

          <SlideOverDialog
            open={xcfTestsModalOpen}
            onOpenChange={setXcfTestsModalOpen}
            eyebrow="RASTREABILIDADE XCF"
            title="Cobertura de Testes Derivados (XCF)"
            description="Resumo JSON exportável e matriz de testes obrigatórios derivados."
          >
            <div className="usf-form-stack">
              <CopyButton value={xcfSummaryJson} label="Copiar resumo JSON" />
              <pre className="usf-pre" tabIndex={0}>{xcfSummaryJson}</pre>
            </div>
          </SlideOverDialog>

          <SlideOverDialog
            open={delegationModalOpen}
            onOpenChange={setDelegationModalOpen}
            eyebrow="SEÇÃO 2.7 · TRUST & IDENTIDADE"
            title="Delegation Grant Canônico (Seção 2.7)"
            description="Regra formal: Authority(delegate) ⊆ Authority(delegator) · Profundidade máxima = 1."
          >
            <div className="usf-form-stack">
              <pre className="usf-pre" tabIndex={0}>
                {JSON.stringify(USF_CANONICAL_DELEGATION_GRANT, null, 2)}
              </pre>
              <CopyButton
                value={JSON.stringify(USF_CANONICAL_DELEGATION_GRANT, null, 2)}
                label="Copiar Delegation Grant"
              />
            </div>
          </SlideOverDialog>

          <SlideOverDialog
            open={trustSimModalOpen}
            onOpenChange={setTrustSimModalOpen}
            eyebrow="SIMULAÇÃO DE CICLO DE VIDA"
            title="Simular Rotação / Revogação"
            description="Demonstra os efeitos normativos sob USF-TRUST-AND-IDENTITY-SPEC-v0.1."
          >
            <div className="usf-form-stack">
              <label>
                Operação de ciclo de vida
                <select
                  value={trustSimAction}
                  onChange={event => setTrustSimAction(event.target.value as 'rotate' | 'revoke')}
                >
                  <option value="rotate">Rotação de chave com sobreposição (TRUST-009)</option>
                  <option value="revoke">Revogação imediata KEY_COMPROMISE (TRUST-004)</option>
                </select>
              </label>
              <button
                type="button"
                className="button"
                onClick={() => {
                  const res = simulateTrustAction(trustSimAction);
                  setTrustSimResult(res);
                  setLiveMessage(res);
                }}
              >
                Executar Simulação
              </button>
              <Notice>{trustSimResult}</Notice>
            </div>
          </SlideOverDialog>

          <SlideOverDialog
            open={rpcErrorsModalOpen}
            onOpenChange={setRpcErrorsModalOpen}
            eyebrow="USF-RPC/1 · SEÇÃO 3.12"
            title="Erros & Critérios (RPC-001..016)"
            description="14 códigos de erro tipados e 16 critérios verificáveis de transporte e idempotência."
          >
            <div className="usf-form-stack">
              <div className="usf-filters">
                {USF_RPC_ERROR_CODES.map(code => (
                  <span key={code} className="usf-pill" data-tone="danger">
                    {code}
                  </span>
                ))}
              </div>
              <div className="usf-table-wrap">
                <table className="usf-table">
                  <thead>
                    <tr>
                      <th scope="col">ID</th>
                      <th scope="col">Cenário</th>
                      <th scope="col">Resultado</th>
                    </tr>
                  </thead>
                  <tbody>
                    {USF_RPC_CRITERIA.map(c => (
                      <tr key={c.id}>
                        <td className="usf-mono">{c.id}</td>
                        <td>{c.scenario}</td>
                        <td className="usf-mono">{c.expected}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </SlideOverDialog>

          <SlideOverDialog
            open={rpcSimModalOpen}
            onOpenChange={setRpcSimModalOpen}
            eyebrow="VALIDADOR DETERMINÍSTICO · USF-RPC/1"
            title="Simular Validação RPC"
            description="Testa regras de limite de payload, anti-replay e conflito de idempotência."
          >
            <div className="usf-form-stack">
              <label>
                Cenário de validação
                <select
                  value={rpcSimCase}
                  onChange={event =>
                    setRpcSimCase(event.target.value as UsfRpcValidationScenario)
                  }
                >
                  <option value="ok">Envelope nominal válido (1.840 B)</option>
                  <option value="size">Payload 920 KiB (&gt; 768 KiB · RPC-003)</option>
                  <option value="replay">Nonce repetido (RPC-006)</option>
                  <option value="conflict">Idempotency key divergente (RPC-007)</option>
                </select>
              </label>
              <button
                type="button"
                className="button"
                onClick={() => {
                  const res = simulateRpcValidation(rpcSimCase);
                  setRpcSimOutput(res.message);
                  setLiveMessage(res.message);
                }}
              >
                <ShieldCheck size={15} aria-hidden="true" /> Validar
              </button>
              <Notice error={rpcSimOutput.startsWith('REJECT')}>{rpcSimOutput}</Notice>
            </div>
          </SlideOverDialog>
        </>
      )}
    </>
  );
}

export default function UsfUnifiedStudioPage() {
  return (
    <Suspense fallback={<LoadingCards />}>
      <UsfUnifiedStudioContent />
    </Suspense>
  );
}
