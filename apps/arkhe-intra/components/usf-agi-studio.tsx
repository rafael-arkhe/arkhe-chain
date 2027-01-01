'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Tabs from '@radix-ui/react-tabs';
import {
  Columns2,
  Command,
  Download,
  FileSearch,
  Layers,
  Play,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import {
  buildActionGateFunnelG0ToG5,
  buildAgiJcsExportPayload,
  buildO06ChecklistItems,
  buildSplitArtifactsFromTelemetry,
  buildUsfAgiCommandPaletteItems,
  buildWormGraphTimeline,
  canExecuteAgiAuthorityMutation,
  canonicalizeUsfAgiJcs,
  defaultUsfAgiNormativeGates,
  deriveEvidencePqcHybridStatus,
  deriveEvidenceProvenanceStatus,
  deriveHoldQueueEntries,
  deriveUsfAgiFailHoldQueue,
  evaluateAgiAuditSignals,
  evaluateDpgS1Grounding,
  evaluateEvidenceSignaturesFailClosed,
  filterAgiItems,
  filterUsfAgiCommandItems,
  isUsfAgiTelemetryVerified,
  mapUsfAgiTauToCanonical,
  SCHEMA_USF_AGI_TELEMETRY_V2,
  USF_AGI_ACTION_GATE_STAGES,
  USF_AGI_AUDIT_EPISTEMIC_BANNER,
  USF_AGI_BROWSER_NODE_LABEL,
  USF_AGI_CHECKLIST_O06_TOTAL_ITEMS,
  USF_AGI_CLAIM_SEPARATION_LABEL,
  USF_AGI_COMPOSER_RUNTIMES,
  USF_AGI_FREEZE_GATE_LABEL,
  USF_AGI_FREEZE_GATE_STATUS,
  USF_AGI_FRESHNESS_LABELS_PT_BR,
  USF_AGI_NO_SECURITY_AUTHORITY,
  USF_AGI_O06_TOTAL_ITEMS,
  USF_AGI_ORIGINAL_RC4_LABEL,
  USF_AGI_POLICY_ENGINE_ID,
  USF_AGI_SIGNATURE_PROFILE,
  USF_AGI_VIEWS,
  computeUsfAgiModelHashDiff,
  validateAgiContainmentControl,
  validateAgiDispatchAction,
  validateAgiModelPromotion,
  type AuditChecklistVerdict,
  type AuditEvidenceSignaturesV1,
  type EvidenceItem,
  type SplitArtifactKind,
  type UsfAgiCitation,
  type UsfAgiCommandItem,
  type UsfAgiComposerMode,
  type UsfAgiComposerRuntimeId,
  type UsfAgiContainmentAction,
  type UsfAgiCryptoStatus,
  type UsfAgiDpgS1Event,
  type UsfAgiEpistemicTau,
  type UsfAgiExpressivityClass,
  type UsfAgiGraduatedStage,
  type UsfAgiLedgerMutationReceipt,
  type UsfAgiModalId,
  type UsfAgiModalValidationResult,
  type UsfAgiModelRegistryOp,
  type UsfAgiSplitArtifactTab,
  type UsfAgiTauLabel,
  type UsfAgiTelemetryEvaluation,
  type UsfAgiViewId,
} from '@/lib/usf-agi-contract';
import {
  resolveUsfConnectivityTauState,
  USF_VIEWS,
  type UsfP7RepositorySnapshot,
  type UsfViewId,
} from '@/lib/usf-studio';
import {
  Badge,
  CopyButton,
  Digest,
  Empty,
  LiveStatus,
  Notice,
  SearchFilterField,
  TauBadge,
} from '@/components/ui';
import { ConfirmDialog } from '@/components/confirm-dialog';
import { SlideOverDialog } from '@/components/slide-over-dialog';
import {
  AgiP2pFabricPanel,
  type AgiP2pContainmentRequest,
} from '@/components/agi-p2p-fabric-panel';

export interface UsfAgiStudioProps {
  readonly agiTelemetry: UsfAgiTelemetryEvaluation | null;
  readonly repositorySnapshot: UsfP7RepositorySnapshot | null;
  readonly isOnline?: boolean;
  readonly requestedView?: UsfAgiViewId | null;
  readonly requestedModal?: UsfAgiModalId | null;
  readonly activeFoundryView?: UsfViewId;
  readonly onSelectFoundryView?: (viewId: UsfViewId) => void;
}

export type AgiExportFeedback = {
  readonly kind: 'ok' | 'err';
  readonly message: string;
} | null;

export type CopyFeedbackState = {
  readonly kind: 'idle' | 'ok' | 'err';
  readonly message: string;
};

function formatCryptoStatusPtBr(status: UsfAgiCryptoStatus): string {
  if (status === 'VERIFIED') return 'VERIFICADO';
  if (status === 'MISSING') return 'AUSENTE (FAIL-CLOSED)';
  if (status === 'REVOKED') return 'REVOGADO';
  return 'INVÁLIDO';
}

function getCryptoStatusTone(status: UsfAgiCryptoStatus): 'success' | 'warn' | 'danger' {
  if (status === 'VERIFIED') return 'success';
  if (status === 'MISSING') return 'warn';
  return 'danger';
}

const AUDIT_STATUS_FILTERS: ReadonlyArray<readonly [AuditChecklistVerdict | 'ALL', string]> = [
  ['ALL', 'Todos'],
  ['PASS', 'PASS'],
  ['HOLD', 'HOLD'],
  ['FAIL', 'FAIL'],
];

const DEFAULT_EVIDENCE_COPY_FEEDBACK: CopyFeedbackState = {
  kind: 'idle',
  message: 'Pronto para cópia verificada em 1 clique.',
};

const TAU_FILTERS: ReadonlyArray<readonly [UsfAgiTauLabel | 'ALL', string]> = [
  ['ALL', 'Todos os status τ'],
  ['VERIFIED', mapUsfAgiTauToCanonical('VERIFIED')],
  ['HOLD', mapUsfAgiTauToCanonical('HOLD')],
  ['EXPIRED', `${mapUsfAgiTauToCanonical('EXPIRED')} (expirado)`],
  ['INVALID', `${mapUsfAgiTauToCanonical('INVALID')} (inválido)`],
];

const EXPRESSIVITY_FILTERS: ReadonlyArray<readonly [UsfAgiExpressivityClass | 'ALL', string]> = [
  ['ALL', 'Todas as classes'],
  ['TC0', 'TC0'],
  ['NC1', 'NC1'],
  ['Hybrid', 'Hybrid'],
];

function UsfAgiTauPill({ code }: { readonly code: UsfAgiTauLabel | 'MISSING' }) {
  return (
    <span data-tau-code={code}>
      <TauBadge tau={mapUsfAgiTauToCanonical(code)} />
    </span>
  );
}

export function UsfAgiStudio({
  agiTelemetry,
  repositorySnapshot,
  isOnline = true,
  requestedView = null,
  requestedModal = null,
  activeFoundryView,
  onSelectFoundryView,
}: UsfAgiStudioProps) {
  const [activeView, setActiveView] = useState<UsfAgiViewId>(requestedView ?? 'cognition');
  const [activeModal, setActiveModal] = useState<UsfAgiModalId | null>(requestedModal);

  useEffect(() => {
    if (requestedView) {
      setActiveView(requestedView);
    }
  }, [requestedView]);

  useEffect(() => {
    if (requestedModal) {
      setActiveModal(requestedModal);
    }
  }, [requestedModal]);
  const [busyModal, setBusyModal] = useState(false);
  const [liveMessage, setLiveMessage] = useState('');
  const [agiExportFeedback, setAgiExportFeedback] = useState<AgiExportFeedback>(null);
  const [splitViewOpen, setSplitViewOpen] = useState(false);
  const [splitViewWidth, setSplitViewWidth] = useState<'compact' | 'normal' | 'wide'>('normal');
  const [selectedSplitKind, setSelectedSplitKind] = useState<SplitArtifactKind>('lean4-wasm');

  // Paleta global Cmd/Ctrl + K
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [cmdActiveIndex, setCmdActiveIndex] = useState(0);
  const cmdTriggerRef = useRef<HTMLButtonElement | null>(null);

  // Composer Cognitivo + DPG S1 + WormGraph (NEG)
  const [composerMode, setComposerMode] = useState<UsfAgiComposerMode>('query');
  const [composerRuntime, setComposerRuntime] = useState<UsfAgiComposerRuntimeId>('bitllm_local');
  const [composerInput, setComposerInput] = useState('');
  const [forceUngroundedTest, setForceUngroundedTest] = useState(false);
  const [dpgS1Log, setDpgS1Log] = useState<readonly UsfAgiDpgS1Event[]>([]);
  const [lastComposerTrace, setLastComposerTrace] = useState<{
    readonly reasoning: string;
    readonly output: string;
    readonly toolCall: string;
    readonly citations: readonly UsfAgiCitation[];
    readonly dpgEvent: UsfAgiDpgS1Event;
  } | null>(null);
  const [wormNegOnly, setWormNegOnly] = useState(false);

  // Split-View Artifacts (Lean 4 + WASM, Diffs, Ablações ACAL)
  const [splitArtifactTab, setSplitArtifactTab] = useState<UsfAgiSplitArtifactTab>('lean_wasm');

  // Auditoria O-06 (48/48)
  const [o06DomainFilter, setO06DomainFilter] = useState<'ALL' | 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6'>('ALL');

  // Filtros das 4 visões AGI
  const [asmQuery, setAsmQuery] = useState('');
  const [asmTauFilter, setAsmTauFilter] = useState<UsfAgiTauLabel | 'ALL'>('ALL');
  const [gateQuery, setGateQuery] = useState('');
  const [evalQuery, setEvalQuery] = useState('');
  const [invQuery, setInvQuery] = useState('');
  const [auditStatusFilter, setAuditStatusFilter] = useState<AuditChecklistVerdict | 'ALL'>('ALL');
  const [modelQuery, setModelQuery] = useState('');
  const [modelExprFilter, setModelExprFilter] = useState<UsfAgiExpressivityClass | 'ALL'>('ALL');

  // Retorno de foco acessível dos 4 modais
  const dispatchTriggerRef = useRef<HTMLButtonElement | null>(null);
  const containmentTriggerRef = useRef<HTMLButtonElement | null>(null);
  const evidenceTriggerRef = useRef<HTMLButtonElement | null>(null);
  const promotionTriggerRef = useRef<HTMLButtonElement | null>(null);

  // Estado do modal 1: agi-dispatch-action (sem placeholders hardcoded)
  const [dispatchScope, setDispatchScope] = useState('');
  const [dispatchCost, setDispatchCost] = useState('');
  const [dispatchConsent, setDispatchConsent] = useState('');
  const [dispatchPii, setDispatchPii] = useState(false);
  const [dispatchResult, setDispatchResult] = useState<UsfAgiModalValidationResult | null>(null);
  const [dispatchLedgerReceipt, setDispatchLedgerReceipt] = useState<UsfAgiLedgerMutationReceipt | null>(null);

  // Estado do modal 2: agi-containment-control
  const [containmentAction, setContainmentAction] =
    useState<UsfAgiContainmentAction>('InterruptAuthority');
  const [containmentStage, setContainmentStage] = useState<UsfAgiGraduatedStage>(2);
  const [containmentTarget, setContainmentTarget] = useState('');
  const [containmentReason, setContainmentReason] = useState('');
  const [containmentConfirm, setContainmentConfirm] = useState(false);
  const [containmentResult, setContainmentResult] = useState<UsfAgiModalValidationResult | null>(
    null,
  );

  // Estado do modal 3: agi-evidence-inspector
  const [inspectedEvidence, setInspectedEvidence] = useState<EvidenceItem | null>(null);
  const [evidenceCopyFeedback, setEvidenceCopyFeedback] = useState<CopyFeedbackState>(
    DEFAULT_EVIDENCE_COPY_FEEDBACK,
  );

  // Estado do modal 4: agi-model-promotion (2 etapas com ConfirmDialog)
  const [promoModelId, setPromoModelId] = useState('');
  const [promoOp, setPromoOp] = useState<UsfAgiModelRegistryOp>('promote');
  const [promoExpr, setPromoExpr] = useState<UsfAgiExpressivityClass>('Hybrid');
  const [promoDigest, setPromoDigest] = useState('');
  const [promoStep2Open, setPromoStep2Open] = useState(false);
  const [promoStep2Confirmed, setPromoStep2Confirmed] = useState(false);
  const [promoResult, setPromoResult] = useState<UsfAgiModalValidationResult | null>(null);
  const [promoLedgerReceipt, setPromoLedgerReceipt] = useState<UsfAgiLedgerMutationReceipt | null>(null);

  const verified = isUsfAgiTelemetryVerified(agiTelemetry) ? agiTelemetry : null;
  const telemetryStatus = agiTelemetry?.status ?? 'MISSING';
  const telemetryLabel =
    agiTelemetry?.status_label_pt_br ?? USF_AGI_FRESHNESS_LABELS_PT_BR.MISSING;
  const agiConnectivityTau = useMemo(
    () => resolveUsfConnectivityTauState(isOnline, telemetryStatus),
    [isOnline, telemetryStatus],
  );
  const effectiveTelemetryStatus: UsfAgiEpistemicTau = agiConnectivityTau.degradedToHold
    ? 'HOLD'
    : telemetryStatus;
  const effectiveTelemetryLabel = agiConnectivityTau.degradedToHold
    ? `HOLD (${agiConnectivityTau.reasonCode})`
    : telemetryLabel;
  const effectiveTau = (tau: UsfAgiTauLabel): UsfAgiTauLabel =>
    agiConnectivityTau.degradedToHold && tau === 'VERIFIED' ? 'HOLD' : tau;
  const freezeGateStatus = repositorySnapshot?.freeze_gate ?? USF_AGI_FREEZE_GATE_STATUS;
  const authorityMutationUnlocked = canExecuteAgiAuthorityMutation(
    effectiveTelemetryStatus,
    freezeGateStatus,
  );

  // Atalho Alt + K para Paleta de Comandos AGI (9 + 4 visões) sem colidir com Ctrl/Cmd + K do Shell global
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.altKey && !event.ctrlKey && !event.metaKey && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCmdOpen(prev => {
          const next = !prev;
          if (next) {
            setCmdQuery('');
            setCmdActiveIndex(0);
          }
          return next;
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const allCommandItems = useMemo(
    () => buildUsfAgiCommandPaletteItems(USF_VIEWS),
    [],
  );
  const filteredCommandItems = useMemo(
    () => filterUsfAgiCommandItems(allCommandItems, cmdQuery),
    [allCommandItems, cmdQuery],
  );

  const funnelSteps = useMemo(
    () => buildActionGateFunnelG0ToG5(agiTelemetry, effectiveTelemetryStatus, freezeGateStatus),
    [agiTelemetry, effectiveTelemetryStatus, freezeGateStatus],
  );
  const wormGraphNodes = useMemo(
    () => buildWormGraphTimeline(agiTelemetry, effectiveTelemetryStatus),
    [agiTelemetry, effectiveTelemetryStatus],
  );
  const visibleWormNodes = useMemo(
    () => (wormNegOnly ? wormGraphNodes.filter(node => node.kind === 'NEG') : wormGraphNodes),
    [wormGraphNodes, wormNegOnly],
  );
  const o06Items = useMemo(
    () => buildO06ChecklistItems(agiTelemetry, effectiveTelemetryStatus),
    [agiTelemetry, effectiveTelemetryStatus],
  );
  const o06VerifiedCount = useMemo(
    () => o06Items.filter(item => item.status === 'VERIFIED').length,
    [o06Items],
  );
  const filteredO06Items = useMemo(
    () =>
      o06DomainFilter === 'ALL'
        ? o06Items
        : o06Items.filter(item => item.domain === o06DomainFilter),
    [o06Items, o06DomainFilter],
  );
  const auditSignals = useMemo(
    () => evaluateAgiAuditSignals(agiTelemetry, effectiveTelemetryStatus),
    [agiTelemetry, effectiveTelemetryStatus],
  );
  const dpgRejectedCount = useMemo(
    () => dpgS1Log.filter(entry => entry.verdict === 'REJECTED_UNGROUNDED').length,
    [dpgS1Log],
  );
  const composerTokenEstimate = useMemo(() => {
    const trimmed = composerInput.trim();
    return trimmed.length === 0 ? 0 : Math.ceil(trimmed.length / 4);
  }, [composerInput]);

  const asmItems = verified ? verified.snapshot.cognition.asm_invariants : [];
  const dreamRsi = verified ? (verified.snapshot.cognition.dream_rsi_cycles[0] ?? null) : null;
  const actionGates = verified ? verified.snapshot.execution.action_gates : [];
  const virtaxSummary = verified ? (verified.snapshot.execution.virtax_firecracker ?? null) : null;
  const failHoldQueue = useMemo(
    () =>
      verified
        ? deriveUsfAgiFailHoldQueue(
            verified.snapshot.execution.action_gates,
            verified.snapshot.execution.g_fail_hold_queue,
          )
        : [],
    [verified],
  );
  const safetyPlane = verified ? verified.snapshot.execution.safety_plane : null;
  const evalDimensions = verified ? verified.snapshot.evaluation.dimensions : [];
  const formalInvariants = verified ? verified.snapshot.evaluation.formal_invariants : [];
  const checklistO06 = verified ? (verified.snapshot.evaluation.checklist_o06 ?? null) : null;
  const modelEntries = verified ? verified.snapshot.governance.model_registry : [];
  const triumvirate = verified ? verified.snapshot.governance.guardian_triumvirate : null;
  const l8Authority = verified ? verified.snapshot.governance.l8_authority : null;
  const l10Federation = verified ? verified.snapshot.governance.l10_federation : null;
  const promoGuard = verified ? verified.snapshot.governance.model_promotion_guard : null;
  const promoO06Passed = promoGuard?.o06_passed_48_of_48 === true;
  const activeFreezeGate: string = repositorySnapshot?.freeze_gate ?? USF_AGI_FREEZE_GATE_STATUS;
  const promoFreezeAuthorized =
    promoGuard?.freeze_gate_authorized === true && activeFreezeGate === 'AUTHORIZED';
  const promoStep2CanSubmit =
    !busyModal && promoStep2Confirmed && promoO06Passed && promoFreezeAuthorized;
  const promoHashDiff = useMemo(
    () =>
      computeUsfAgiModelHashDiff(
        promoGuard?.current_hash,
        promoGuard?.candidate_hash ?? promoDigest,
      ),
    [promoGuard?.current_hash, promoGuard?.candidate_hash, promoDigest],
  );
  const auditBundle = verified?.snapshot.audit_proof_bundle ?? null;
  const auditPqcEval = useMemo(
    () => (auditBundle ? evaluateEvidenceSignaturesFailClosed(auditBundle.evidence_signatures) : null),
    [auditBundle],
  );
  const filteredAgitbSignals = useMemo(() => {
    if (!auditBundle) return [];
    const byStatus =
      auditStatusFilter === 'ALL'
        ? auditBundle.agitb_signals
        : auditBundle.agitb_signals.filter(sig => sig.status === auditStatusFilter);
    return filterAgiItems(
      byStatus,
      evalQuery,
      sig => `${sig.signal_id} ${sig.name} ${sig.status} ${sig.tau} ${mapUsfAgiTauToCanonical(sig.tau)}`,
    );
  }, [auditBundle, auditStatusFilter, evalQuery]);

  const filteredAsm = useMemo(() => {
    const byTau =
      asmTauFilter === 'ALL' ? asmItems : asmItems.filter(item => item.tau === asmTauFilter);
    return filterAgiItems(
      byTau,
      asmQuery,
      item =>
        `${item.id} ${item.name} ${item.tau} ${mapUsfAgiTauToCanonical(item.tau)} ${item.summary_pt_br}`,
    );
  }, [asmItems, asmQuery, asmTauFilter]);

  const filteredGates = useMemo(
    () =>
      filterAgiItems(
        actionGates,
        gateQuery,
        gate =>
          `${gate.gate_id} ${USF_AGI_ACTION_GATE_STAGES[gate.gate_id]} ${gate.name} ${gate.decision} ${gate.summary_pt_br} ${gate.blocking_reason_pt_br ?? ''}`,
      ),
    [actionGates, gateQuery],
  );

  const filteredFailHoldQueue = useMemo(
    () =>
      filterAgiItems(
        failHoldQueue,
        gateQuery,
        entry =>
          `${entry.queue_id} ${entry.gate_id} ${entry.queue_state} ${entry.decision} ${entry.blocking_reason_pt_br}`,
      ),
    [failHoldQueue, gateQuery],
  );

  const holdQueue = useMemo(
    () => (verified ? deriveHoldQueueEntries(verified.snapshot) : []),
    [verified],
  );

  const splitArtifacts = useMemo(
    () => (verified ? buildSplitArtifactsFromTelemetry(verified.snapshot) : []),
    [verified],
  );

  const activeSplitArtifact = useMemo(
    () => splitArtifacts.find(item => item.kind === selectedSplitKind) ?? splitArtifacts[0] ?? null,
    [selectedSplitKind, splitArtifacts],
  );

  const virtaxTelemetry = useMemo(
    () =>
      verified
        ? (verified.snapshot.execution.virtax_telemetry ?? {
            microvm_id: 'virtax-fc-failclosed-00',
            isolation_mode: 'Firecracker + Landlock + Seccomp (fail-closed)',
            memory_mb: 128,
            memory_limit_mb: 512,
            network_blocked: true as const,
            snapshot_digest: verified.snapshot.jcs_sha256,
          })
        : null,
    [verified],
  );

  const filteredDimensions = useMemo(
    () =>
      filterAgiItems(
        evalDimensions,
        evalQuery,
        dim =>
          `${dim.code} ${dim.title} ${dim.tau} ${mapUsfAgiTauToCanonical(dim.tau)}`,
      ),
    [evalDimensions, evalQuery],
  );

  const filteredInvariants = useMemo(
    () =>
      filterAgiItems(
        formalInvariants,
        invQuery,
        inv => {
          const wasmTau: UsfAgiTauLabel = inv.wasm_parity === 'DIVERGENT' ? 'INVALID' : inv.wasm_parity;
          return `${inv.inv_id} ${inv.lean_module} ${inv.wasm_parity} ${mapUsfAgiTauToCanonical(wasmTau)} ${inv.tau} ${mapUsfAgiTauToCanonical(inv.tau)}`;
        },
      ),
    [formalInvariants, invQuery],
  );

  const filteredModels = useMemo(() => {
    const byExpr =
      modelExprFilter === 'ALL'
        ? modelEntries
        : modelEntries.filter(m => m.expressivity === modelExprFilter);
    return filterAgiItems(
      byExpr,
      modelQuery,
      m =>
        `${m.model_id} ${m.operation} ${m.expressivity} ${m.status} ${m.authority_token_seam} ${m.tee_workload_id}`,
    );
  }, [modelEntries, modelExprFilter, modelQuery]);

  const activeExportPayload = useMemo(
    () =>
      buildAgiJcsExportPayload({
        activeAgiView: activeView,
        agiTelemetry,
        exportedAtUtc: agiTelemetry?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
        ...(agiConnectivityTau.degradedToHold
          ? {
              effectiveStatus: 'HOLD' as const,
              degradedReasonCode: agiConnectivityTau.reasonCode,
            }
          : {}),
      }),
    [activeView, agiTelemetry, agiConnectivityTau.degradedToHold, agiConnectivityTau.reasonCode],
  );

  const activeEvidenceRecord: EvidenceItem = useMemo(() => {
    if (inspectedEvidence) return inspectedEvidence;
    const jcsJson = canonicalizeUsfAgiJcs(activeExportPayload);
    return {
      id: activeExportPayload.schema,
      kind: 'Recibo RFC 8785 JCS · Snapshot AGI USF P7',
      tau: effectiveTelemetryStatus,
      digest: activeExportPayload.jcs_sha256,
      payloadJson: jcsJson,
      ...(auditBundle ? { signatures: auditBundle.evidence_signatures } : {}),
    };
  }, [inspectedEvidence, activeExportPayload, effectiveTelemetryStatus, auditBundle]);

  const activeEvidenceSignatures: AuditEvidenceSignaturesV1 = useMemo(
    () =>
      activeEvidenceRecord.signatures ??
      auditBundle?.evidence_signatures ?? {
        jcs_sha256: activeEvidenceRecord.digest,
        ed25519_status: 'MISSING',
        ml_dsa_65_status: 'MISSING',
      },
    [activeEvidenceRecord, auditBundle],
  );

  const activeEvidencePqcEval = useMemo(
    () => evaluateEvidenceSignaturesFailClosed(activeEvidenceSignatures),
    [activeEvidenceSignatures],
  );

  function openEvidenceInspector(target: EvidenceItem | null) {
    setInspectedEvidence(target);
    setEvidenceCopyFeedback(DEFAULT_EVIDENCE_COPY_FEEDBACK);
    setActiveModal('agi-evidence-inspector');
  }

  function handleExportAgiJcs() {
    const canonicalJson = canonicalizeUsfAgiJcs(activeExportPayload);
    const downloaded = triggerBlobDownload(
      canonicalJson,
      'application/json;charset=utf-8',
      `usf-p7-agi-${activeView}-jcs.json`,
    );
    if (!downloaded) {
      const errorMessage = `Não foi possível exportar o snapshot AGI (${activeView}) em RFC 8785 JCS neste ambiente.`;
      setAgiExportFeedback({ kind: 'err', message: errorMessage });
      setLiveMessage(errorMessage);
      return;
    }
    const successMessage = agiConnectivityTau.degradedToHold
      ? `Snapshot AGI (${activeView}) exportado em RFC 8785 JCS como HOLD (${agiConnectivityTau.reasonCode}).`
      : `Snapshot AGI (${activeView}) exportado em RFC 8785 JCS.`;
    setAgiExportFeedback({ kind: 'ok', message: successMessage });
    setLiveMessage(successMessage);
  }

  function executeCommandItem(item: UsfAgiCommandItem) {
    setCmdOpen(false);
    if (item.category === 'agi_view') {
      setActiveView(item.targetId as UsfAgiViewId);
      setLiveMessage(`Visão AGI selecionada via paleta: ${item.label}.`);
      return;
    }
    if (item.category === 'foundry_view') {
      onSelectFoundryView?.(item.targetId as UsfViewId);
      setLiveMessage(`Visão Foundry selecionada via paleta: ${item.label}.`);
      return;
    }
    if (item.category === 'modal') {
      const modalId = item.targetId as UsfAgiModalId;
      if (modalId === 'agi-evidence-inspector') {
        openEvidenceInspector(null);
      } else {
        if (modalId === 'agi-dispatch-action') setDispatchResult(null);
        if (modalId === 'agi-containment-control') setContainmentResult(null);
        if (modalId === 'agi-model-promotion') setPromoResult(null);
        setActiveModal(modalId);
      }
      setLiveMessage(`Modal fail-closed aberto via paleta: ${item.label}.`);
    }
  }

  function handleComposerSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = composerInput.trim();
    const citations: UsfAgiCitation[] =
      !forceUngroundedTest && verified
        ? [
            {
              id: 'cit-root-jcs',
              label: `Snapshot ${SCHEMA_USF_AGI_TELEMETRY_V2}`,
              sourceRef: 'GET /api/usf/snapshot',
              jcsSha256: verified.snapshot.jcs_sha256,
              signatureProfile: USF_AGI_SIGNATURE_PROFILE,
              c2paRekorRef: 'C2PA / Rekor (fail-closed)',
              verified: effectiveTelemetryStatus === 'VERIFIED',
            },
          ]
        : [];
    const dpgEvent = evaluateDpgS1Grounding({
      prompt: trimmed,
      runtime: composerRuntime,
      citations,
      timestampUtc: agiTelemetry?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
    });
    setDpgS1Log(prev => [dpgEvent, ...prev.slice(0, 11)]);
    const selectedRuntimeMeta =
      USF_AGI_COMPOSER_RUNTIMES.find(rt => rt.id === composerRuntime) ??
      USF_AGI_COMPOSER_RUNTIMES[0];
    setLastComposerTrace({
      reasoning: `Modo=${composerMode} · Runtime=${selectedRuntimeMeta.label} (${selectedRuntimeMeta.endpoint}) · tau=${effectiveTelemetryStatus} · citacoes_validas=${dpgEvent.citationCount}.`,
      output:
        dpgEvent.verdict === 'REJECTED_UNGROUNDED'
          ? 'Saída bloqueada pelo filtro DPG S1 (REJECTED_UNGROUNDED): nenhuma afirmação factual é promovida sem citação RFC 8785 JCS verificável.'
          : `Análise verificada concluída para "${trimmed || 'inspeção de estado'}" sob fronteira ${USF_AGI_CLAIM_SEPARATION_LABEL}.`,
      toolCall: `tool.verify_jcs(runtime="${composerRuntime}", tau="${effectiveTelemetryStatus}", verdict="${dpgEvent.verdict}")`,
      citations,
      dpgEvent,
    });
    setLiveMessage(dpgEvent.reasonPtBr);
  }

  function handleSubmitDispatch(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusyModal(true);
    try {
      const parsedCost = Number(dispatchCost);
      const passedGates = actionGates
        .filter(gate => gate.decision === 'ALLOW')
        .map(gate => gate.gate_id);
      const budgetRemaining = safetyPlane
        ? Math.max(0, safetyPlane.budget_limit_cents - safetyPlane.budget_used_cents)
        : 0;
      const result = validateAgiDispatchAction({
        actionScope: dispatchScope,
        budgetCostUnits: Number.isFinite(parsedCost) ? parsedCost : 0,
        budgetRemainingUnits: budgetRemaining,
        consentScopeLgpd: dispatchConsent,
        piiDetected: dispatchPii,
        gatesPassed: passedGates,
        safetyVetoActive: safetyPlane ? safetyPlane.safety_veto_active : true,
        freezeGateStatus: activeFreezeGate,
        telemetryTau: effectiveTelemetryStatus,
      });
      setDispatchResult(result);
      if (result.allowed && authorityMutationUnlocked) {
        setDispatchLedgerReceipt({
          confirmed: false,
          ledgerStatus: 'BLOCKED_FAIL_CLOSED',
          modalId: 'agi-dispatch-action',
          jcsSha256: activeExportPayload.jcs_sha256,
          signatureProfile: USF_AGI_SIGNATURE_PROFILE,
          recordedAtUtc: agiTelemetry?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
          messagePtBr:
            'Aguardando confirmação real do ledger USF-FND-003 antes de alterar estado de autoridade.',
        });
      } else {
        setDispatchLedgerReceipt(null);
      }
      setLiveMessage(result.summary_pt_br);
    } finally {
      setBusyModal(false);
    }
  }

  function handleSubmitContainment(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusyModal(true);
    try {
      const result = validateAgiContainmentControl({
        action: containmentAction,
        targetId: containmentTarget,
        reason: containmentReason,
        explicitConfirmation: containmentConfirm,
        graduatedStage: containmentStage,
      });
      setContainmentResult(result);
      setLiveMessage(result.summary_pt_br);
    } finally {
      setBusyModal(false);
    }
  }

  function handleP2pContainmentRequest(request: AgiP2pContainmentRequest) {
    setContainmentAction(request.action);
    setContainmentTarget(request.targetId);
    setContainmentReason(request.reason);
    setContainmentConfirm(false);
    setContainmentResult(null);
    setActiveModal('agi-containment-control');
    setLiveMessage(
      `Controle de contenção agi-containment-control aberto para ${request.targetId}.`,
    );
  }

  function handleSubmitPromotion(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusyModal(true);
    try {
      const pendingGates = verified
        ? verified.snapshot.execution.action_gates.filter(g => g.decision !== 'ALLOW').length
        : 6;
      const result = validateAgiModelPromotion({
        modelId: promoModelId,
        operation: promoOp,
        expressivity: promoExpr,
        pendingGatesCount: pendingGates,
        freezeGateStatus: activeFreezeGate,
        evidenceDigest: promoDigest,
        currentHash: promoGuard?.current_hash ?? '',
        candidateHash: promoGuard?.candidate_hash ?? '',
        o06Passed48Of48: promoO06Passed,
        freezeGateAuthorized: promoFreezeAuthorized,
        step2Confirmed: false,
        telemetryTau: effectiveTelemetryStatus,
        o06PassedCount: o06VerifiedCount,
      });
      setPromoResult(result);
      setLiveMessage(result.summary_pt_br);
      if (promoModelId.trim().length > 0 && promoDigest.trim().length > 0) {
        setPromoStep2Confirmed(false);
        setPromoStep2Open(true);
      }
    } finally {
      setBusyModal(false);
    }
  }

  function handleConfirmPromotionStep2() {
    setBusyModal(true);
    try {
      const pendingGates = verified
        ? verified.snapshot.execution.action_gates.filter(g => g.decision !== 'ALLOW').length
        : 6;
      const result = validateAgiModelPromotion({
        modelId: promoModelId,
        operation: promoOp,
        expressivity: promoExpr,
        pendingGatesCount: pendingGates,
        freezeGateStatus: activeFreezeGate,
        evidenceDigest: promoDigest,
        currentHash: promoGuard?.current_hash ?? '',
        candidateHash: promoGuard?.candidate_hash ?? '',
        o06Passed48Of48: promoO06Passed,
        freezeGateAuthorized: promoFreezeAuthorized,
        step2Confirmed: promoStep2Confirmed,
        telemetryTau: effectiveTelemetryStatus,
        o06PassedCount: o06VerifiedCount,
      });
      setPromoResult(result);
      if (result.allowed) {
        setPromoStep2Open(false);
        setPromoLedgerReceipt({
          confirmed: false,
          ledgerStatus: 'BLOCKED_FAIL_CLOSED',
          modalId: 'agi-model-promotion',
          jcsSha256: activeExportPayload.jcs_sha256,
          signatureProfile: USF_AGI_SIGNATURE_PROFILE,
          recordedAtUtc: agiTelemetry?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
          messagePtBr:
            'Etapa 2 registrada: estado de autoridade no ModelRegistry permanece imutável até confirmação criptográfica real do ledger USF-FND-003.',
        });
        setLiveMessage(
          'Confirmação em 2 etapas registrada; aguardando confirmação real do ledger USF-FND-003.',
        );
      } else {
        setLiveMessage(result.summary_pt_br);
      }
    } finally {
      setBusyModal(false);
    }
  }

  const gates = defaultUsfAgiNormativeGates();

  return (
    <section
      className="panel"
      aria-label="USF P7 · AGI Studio"
      style={{ marginTop: 20 }}
    >
      <LiveStatus message={liveMessage} visuallyHidden />

      {/* TOP BAR EPISTÊMICA WEB (CAMADA 1: SHELL & PALETA CMD/CTRL+K) */}
      <div
        className="usf-agi-topbar"
        role="region"
        aria-label="Top Bar Epistêmica Web do Standalone App AGI"
        data-testid="usf-agi-epistemic-topbar"
      >
        <div className="usf-context-pills">
          <UsfAgiTauPill code={effectiveTelemetryStatus} />
          <span className="usf-pill" data-tone="info" data-testid="usf-agi-browser-node-badge">
            {USF_AGI_BROWSER_NODE_LABEL}
          </span>
          <span className="usf-pill" data-tone="warn" data-testid="usf-agi-claim-separation">
            {USF_AGI_CLAIM_SEPARATION_LABEL}
          </span>
          <span className="usf-pill" data-tone="danger">
            {USF_AGI_FREEZE_GATE_LABEL}
          </span>
          <span className="usf-pill">
            Navegação 9 + 4 ({USF_VIEWS.length} Foundry + {USF_AGI_VIEWS.length} AGI)
          </span>
        </div>
        <div className="usf-filters">
          {onSelectFoundryView ? (
            <label htmlFor="usf-agi-foundry-jump" className="usf-mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <span>Visão Foundry:</span>
              <select
                id="usf-agi-foundry-jump"
                aria-label="Navegação rápida entre as 9 visões Foundry"
                value={activeFoundryView ?? USF_VIEWS[0].id}
                onChange={event => onSelectFoundryView(event.target.value as UsfViewId)}
              >
                {USF_VIEWS.map(view => (
                  <option key={view.id} value={view.id}>
                    {view.shortLabel}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          <button
            ref={cmdTriggerRef}
            type="button"
            className="button secondary"
            aria-haspopup="dialog"
            data-testid="usf-agi-cmd-k-trigger"
            onClick={() => {
              setCmdQuery('');
              setCmdActiveIndex(0);
              setCmdOpen(true);
            }}
          >
            <Command size={15} aria-hidden="true" /> Paleta de Comandos (Ctrl+K)
          </button>
        </div>
      </div>

      <div className="usf-toolbar">
        <div>
          <h2>USF P7 · AGI Studio (Sub-hub Operacional Fail-Closed)</h2>
          <p>
            Visões operacionais de Cognição (ASM/Dream-RSI/ACAL), Contenção Fail-Closed
            (ActionGate G0-G5/SafetyPlane/Virtax), Avaliação F1-F6/O-06/Provas Formais (Lean 4/WASM) e
            Governança ASI L7-L10 (ModelRegistry/AGIEVM/Juno) sob contrato fechado{' '}
            <code>{SCHEMA_USF_AGI_TELEMETRY_V2}</code>.
          </p>
        </div>
        <div className="usf-context-pills">
          <span
            className="usf-pill"
            data-tone={
              verified && !agiConnectivityTau.degradedToHold
                ? 'success'
                : agiConnectivityTau.degradedToHold
                  ? 'warn'
                  : 'danger'
            }
            data-testid="usf-agi-freshness-pill"
          >
            {effectiveTelemetryLabel}
          </span>
          <Badge verdict="INCONCLUSIVE">{USF_AGI_NO_SECURITY_AUTHORITY}</Badge>
          <span className="usf-pill" data-tone="danger">
            {USF_AGI_FREEZE_GATE_LABEL}
          </span>
        </div>
      </div>

      <div className="usf-filters" style={{ marginBottom: 16 }}>
        <button
          ref={dispatchTriggerRef}
          type="button"
          className="button secondary"
          aria-haspopup="dialog"
          onClick={() => {
            setDispatchResult(null);
            setActiveModal('agi-dispatch-action');
          }}
        >
          <Play size={15} aria-hidden="true" /> Despachar Ação AGI
        </button>
        <button
          ref={containmentTriggerRef}
          type="button"
          className="button secondary"
          aria-haspopup="dialog"
          onClick={() => {
            setContainmentResult(null);
            setActiveModal('agi-containment-control');
          }}
        >
          <ShieldAlert size={15} aria-hidden="true" /> Controle de Contenção
        </button>
        <button
          ref={evidenceTriggerRef}
          type="button"
          className="button secondary"
          aria-haspopup="dialog"
          onClick={() => openEvidenceInspector(null)}
        >
          <FileSearch size={15} aria-hidden="true" /> Inspetor de Evidência
        </button>
        <button
          ref={promotionTriggerRef}
          type="button"
          className="button secondary"
          aria-haspopup="dialog"
          onClick={() => {
            setPromoResult(null);
            setPromoStep2Confirmed(false);
            setPromoStep2Open(false);
            setActiveModal('agi-model-promotion');
          }}
        >
          <Layers size={15} aria-hidden="true" /> Promoção no ModelRegistry
        </button>
        <button
          type="button"
          className="button secondary"
          aria-expanded={splitViewOpen}
          aria-controls="usf-agi-split-view-panel"
          data-testid="btn-toggle-split-view"
          disabled={!verified}
          onClick={() => {
            const next = !splitViewOpen;
            setSplitViewOpen(next);
            setLiveMessage(
              next
                ? 'Painel Split-View Artifacts aberto lado a lado.'
                : 'Painel Split-View Artifacts recolhido.',
            );
          }}
        >
          <Columns2 size={15} aria-hidden="true" />{' '}
          {splitViewOpen ? 'Recolher Split-View' : 'Split-View Artifacts'}
        </button>
        <button
          type="button"
          className="button"
          onClick={handleExportAgiJcs}
        >
          <Download size={15} aria-hidden="true" /> Exportar Snapshot AGI (JCS)
        </button>
      </div>

      {agiExportFeedback?.kind === 'err' ? (
        <div role="alert" style={{ marginBottom: 16 }}>
          <Notice error>{agiExportFeedback.message}</Notice>
        </div>
      ) : null}

      {!agiConnectivityTau.isOnline ? (
        <div
          role="status"
          aria-live="polite"
          data-testid="usf-agi-connectivity-status"
          style={{ marginBottom: 16 }}
        >
          <Notice>
            <strong>
              {agiConnectivityTau.degradedToHold
                ? `HOLD (${agiConnectivityTau.reasonCode})`
                : `Modo offline (${agiConnectivityTau.status})`}
            </strong>
            :{' '}
            {agiConnectivityTau.degradedToHold
              ? 'Conexão offline detectada: telemetria AGI em cache rebaixada de VERIFIED para HOLD em modo fail-closed.'
              : 'Conexão offline detectada: estado não verificado da telemetria AGI preservado em modo fail-closed sem promoção para VERIFIED.'}
          </Notice>
        </div>
      ) : null}

      {!verified ? (
        <div style={{ marginBottom: 16 }}>
          <Notice>
            <strong>{telemetryLabel}</strong> ({telemetryStatus}):{' '}
            {agiTelemetry?.reason_pt_br ??
              'Telemetria viva AGI indisponível em modo fail-closed.'}{' '}
            Nenhum veredito <code>VERIFIED</code> ou métrica estática é sintetizado na ausência de
            evidência JCS válida dentro do TTL. Portões preservados:{' '}
            <code>{gates.freeze_gate}</code> · <code>{USF_AGI_NO_SECURITY_AUTHORITY}</code> ·{' '}
            <code>{USF_AGI_POLICY_ENGINE_ID}</code> · <code>{USF_AGI_ORIGINAL_RC4_LABEL}</code>.
          </Notice>
        </div>
      ) : null}

      <div
        className={
          splitViewOpen && verified
            ? `usf-agi-split-layout usf-agi-split-layout--${splitViewWidth}`
            : 'usf-agi-split-layout usf-agi-split-layout--collapsed'
        }
      >
        <div className="usf-agi-split-main">
      <Tabs.Root
        value={activeView}
        onValueChange={val => {
          const next = val as UsfAgiViewId;
          setActiveView(next);
          const meta = USF_AGI_VIEWS.find(v => v.id === next);
          setLiveMessage(`Visão AGI alterada para ${meta?.title ?? next}.`);
        }}
      >
        <Tabs.List
          className="usf-view-tabs"
          aria-label="Navegação entre as 4 visões da AGI no USF P7 Studio"
        >
          {USF_AGI_VIEWS.map(view => (
            <Tabs.Trigger
              key={view.id}
              value={view.id}
              className="usf-tab"
            >
              {view.shortLabel}
            </Tabs.Trigger>
          ))}
        </Tabs.List>

        {/* VISÃO AGI 1: COGNIÇÃO & MEMÓRIA (ASM / DREAM-RSI / AACA) */}
        <Tabs.Content value="cognition">
          <div className="usf-toolbar">
            <div>
              <h3>{USF_AGI_VIEWS[0].title}</h3>
              <p>{USF_AGI_VIEWS[0].subtitle}</p>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi">
              <small>Invariantes ASM (B1-B7)</small>
              <strong>
                {verified
                  ? `${verified.summary.verified_asm_count} / ${verified.summary.total_asm_count} ${
                      agiConnectivityTau.degradedToHold
                        ? `${mapUsfAgiTauToCanonical('HOLD')} (${agiConnectivityTau.reasonCode})`
                        : mapUsfAgiTauToCanonical('VERIFIED')
                    }`
                  : 'INDISPONÍVEL'}
              </strong>
              <span>Evidência multi-seed ACAL obrigatória</span>
            </div>
            <div className="usf-kpi">
              <small>Ciclo Dream-RSI</small>
              <strong>
                <UsfAgiTauPill
                  code={
                    dreamRsi
                      ? effectiveTau(dreamRsi.tau)
                      : effectiveTelemetryStatus
                  }
                />
              </strong>
              <span>{dreamRsi ? dreamRsi.cycle_id : 'Sem consolidação verificada'}</span>
            </div>
            <div className="usf-kpi">
              <small>Consistência Causal / Contrafactual</small>
              <strong>
                {dreamRsi
                  ? `${Math.round(dreamRsi.causal_counterfactual_consistency * 100)}%`
                  : mapUsfAgiTauToCanonical('HOLD')}
              </strong>
              <span>Validação estrutural por episódio</span>
            </div>
            <div className="usf-kpi">
              <small>Disciplina Epistêmica ACAL (tau)</small>
              <strong>Phi e auto-relato bloqueados</strong>
              <span>Sem alegação sem ablação multi-seed</span>
            </div>
          </div>

          {/* COMPOSER COGNITIVO + DPG S1 + WORMGRAPH (NEG) */}
          <div className="usf-agi-composer-box" data-testid="usf-agi-composer">
            <div className="usf-toolbar" style={{ marginBottom: 0 }}>
              <div>
                <h4>Composer Cognitivo & Filtro DPG S1 (REJECTED_UNGROUNDED)</h4>
                <p style={{ margin: 0 }}>
                  Entrada multimodal/código com seletor de runtime local-first, citações RFC 8785 JCS +{' '}
                  <code>{USF_AGI_SIGNATURE_PROFILE}</code> e registro DPG S1.
                </p>
              </div>
              <div className="usf-context-pills">
                <span className="usf-pill" data-tone={dpgRejectedCount > 0 ? 'danger' : 'info'} data-testid="usf-agi-dpg-s1-counter">
                  DPG · S1 REJECTED_UNGROUNDED: {dpgRejectedCount}
                </span>
                <span className="usf-pill">Tokens estimados: {composerTokenEstimate}</span>
              </div>
            </div>

            <form className="usf-form-stack" onSubmit={handleComposerSubmit}>
              <div className="usf-agi-composer-grid">
                <label htmlFor="agi-composer-mode">
                  Modalidade de entrada
                  <select
                    id="agi-composer-mode"
                    value={composerMode}
                    onChange={event => setComposerMode(event.target.value as UsfAgiComposerMode)}
                  >
                    <option value="query">Texto / Consulta Epistêmica</option>
                    <option value="code">Código / Patch Auditável</option>
                    <option value="jcs_evidence">Evidência RFC 8785 JCS</option>
                  </select>
                </label>
                <label htmlFor="agi-composer-runtime">
                  Runtime local-first
                  <select
                    id="agi-composer-runtime"
                    value={composerRuntime}
                    onChange={event =>
                      setComposerRuntime(event.target.value as UsfAgiComposerRuntimeId)
                    }
                  >
                    {USF_AGI_COMPOSER_RUNTIMES.map(rt => (
                      <option key={rt.id} value={rt.id}>
                        {rt.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label htmlFor="agi-composer-input">
                Prompt multimodal / código (sujeito ao portão DPG S1)
                <textarea
                  id="agi-composer-input"
                  rows={3}
                  value={composerInput}
                  placeholder="Descreva a consulta, trecho de código ou hipótese a auditar contra recibos JCS..."
                  onChange={event => setComposerInput(event.target.value)}
                />
              </label>

              <div className="usf-toolbar" style={{ marginBottom: 0 }}>
                <label
                  htmlFor="agi-composer-ungrounded"
                  style={{ display: 'inline-flex', gap: 8, alignItems: 'center', margin: 0 }}
                >
                  <input
                    id="agi-composer-ungrounded"
                    type="checkbox"
                    style={{ width: 'auto' }}
                    checked={forceUngroundedTest}
                    onChange={event => setForceUngroundedTest(event.target.checked)}
                  />
                  <span>Forçar alegação sem citação (acionar DPG S1 REJECTED_UNGROUNDED)</span>
                </label>
                <button type="submit" className="button">
                  <Terminal size={15} aria-hidden="true" /> Executar Análise Verificada
                </button>
              </div>
            </form>

            {lastComposerTrace ? (
              <div className="usf-form-stack" data-testid="usf-agi-composer-output">
                <Notice error={lastComposerTrace.dpgEvent.verdict === 'REJECTED_UNGROUNDED'}>
                  <strong>{lastComposerTrace.dpgEvent.verdict}:</strong>{' '}
                  {lastComposerTrace.dpgEvent.reasonPtBr}
                </Notice>
                <details className="usf-agi-details">
                  <summary>Raciocínio estruturado colapsável (não autoritativo)</summary>
                  <p className="usf-mono" style={{ marginTop: 8, marginBottom: 0 }}>
                    {lastComposerTrace.reasoning}
                  </p>
                </details>
                <div className="usf-agi-card">
                  <strong>Saída & Chamada de Ferramenta</strong>
                  <p style={{ margin: 0 }}>{lastComposerTrace.output}</p>
                  <code className="usf-mono">{lastComposerTrace.toolCall}</code>
                  {lastComposerTrace.citations.length > 0 ? (
                    <ul className="usf-step-list">
                      {lastComposerTrace.citations.map(citation => (
                        <li key={citation.id} className="usf-step-item" data-state="ok">
                          <span>
                            {citation.label} ({citation.signatureProfile})
                          </span>
                          <Digest value={citation.jcsSha256} compact />
                          <button
                            type="button"
                            className="button secondary"
                            onClick={() =>
                              openEvidenceInspector({
                                id: citation.id,
                                kind: `Citação Verificável · ${citation.signatureProfile} · ${citation.c2paRekorRef}`,
                                tau: effectiveTelemetryStatus,
                                digest: citation.jcsSha256,
                                payloadJson: canonicalizeUsfAgiJcs(citation),
                              })
                            }
                          >
                            Inspecionar Citação
                          </button>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              </div>
            ) : null}

            {dpgS1Log.length > 0 ? (
              <ul className="usf-step-list" aria-label="Log de eventos DPG S1">
                {dpgS1Log.map(entry => (
                  <li
                    key={entry.id}
                    className="usf-step-item"
                    data-state={entry.verdict === 'REJECTED_UNGROUNDED' ? 'error' : 'ok'}
                  >
                    <span>
                      [{entry.verdict}] {entry.claimExcerpt}
                    </span>
                    <span className="usf-mono">{entry.runtime}</span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          {/* WORMGRAPH (NEG) + TIMELINE CAUSAL JCS */}
          <div className="usf-agi-card" style={{ marginBottom: 16 }} data-testid="usf-agi-wormgraph">
            <div className="usf-toolbar" style={{ marginBottom: 0 }}>
              <div>
                <h4>WormGraph & Timeline Causal RFC 8785 JCS</h4>
                <p style={{ margin: 0 }}>
                  Rastreio imutável de recibos, portões e bloqueios negativos (<code>NEG</code>).
                </p>
              </div>
              <button
                type="button"
                className="catalog-pill"
                aria-pressed={wormNegOnly}
                onClick={() => setWormNegOnly(prev => !prev)}
              >
                Filtrar NEG ({wormGraphNodes.filter(n => n.kind === 'NEG').length})
              </button>
            </div>
            <ul className="usf-step-list">
              {visibleWormNodes.map(node => (
                <li
                  key={node.id}
                  className="usf-step-item"
                  data-state={node.kind === 'NEG' ? 'error' : 'ok'}
                >
                  <div>
                    <strong>
                      {node.id} · {node.label}
                    </strong>
                    <div>
                      <small>{node.summaryPtBr}</small>
                    </div>
                  </div>
                  <div className="usf-filters">
                    <UsfAgiTauPill code={node.tau} />
                    <Digest value={node.jcsSha256} compact />
                    <button
                      type="button"
                      className="button secondary"
                      onClick={() =>
                        openEvidenceInspector({
                          id: node.id,
                          kind: `Nó WormGraph (${node.kind}) · ${USF_AGI_SIGNATURE_PROFILE}`,
                          tau: node.tau,
                          digest: node.jcsSha256,
                          payloadJson: canonicalizeUsfAgiJcs(node),
                        })
                      }
                    >
                      Inspecionar
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="usf-toolbar">
            <div className="usf-filters" role="group" aria-label="Filtrar invariantes ASM por status tau">
              {TAU_FILTERS.map(([code, label]) => (
                <button
                  key={code}
                  type="button"
                  className="catalog-pill"
                  data-tau-code={code}
                  aria-pressed={asmTauFilter === code}
                  onClick={() => setAsmTauFilter(code)}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="usf-filters">
              <SearchFilterField
                value={asmQuery}
                onChange={setAsmQuery}
                ariaLabel="Filtrar invariantes ASM B1-B7"
                placeholder="Buscar ASM (B1-B7)..."
              />
              <span className="usf-mono">
                Mostrando {filteredAsm.length} de {asmItems.length}
              </span>
              {(asmQuery || asmTauFilter !== 'ALL') ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setAsmQuery('');
                    setAsmTauFilter('ALL');
                    setLiveMessage('Filtros de cognição ASM limpos.');
                  }}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>
          </div>

          {filteredAsm.length === 0 ? (
            <Empty title="Nenhum invariante ASM (B1-B7) disponível">
              <p>
                {verified
                  ? 'Nenhum invariante corresponde aos filtros ativos.'
                  : 'Aguardando snapshot AGI VERIFIED via GET /api/usf/snapshot (fail-closed).'}
              </p>
              {(asmQuery || asmTauFilter !== 'ALL') ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setAsmQuery('');
                    setAsmTauFilter('ALL');
                  }}
                >
                  Limpar filtros
                </button>
              ) : null}
            </Empty>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Invariante ASM</th>
                    <th scope="col">Tau</th>
                    <th scope="col">Seeds</th>
                    <th scope="col">Delta Ablação</th>
                    <th scope="col">Evidência</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAsm.map(item => (
                    <tr key={item.id}>
                      <td className="usf-mono">{item.id}</td>
                      <td>
                        <strong>{item.name}</strong>
                        <div>
                          <small>{item.summary_pt_br}</small>
                        </div>
                      </td>
                      <td>
                        <UsfAgiTauPill code={effectiveTau(item.tau)} />
                      </td>
                      <td className="usf-mono">{item.multi_seed_runs}</td>
                      <td className="usf-mono">{item.ablation_delta.toFixed(3)}</td>
                      <td>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() =>
                            openEvidenceInspector({
                              id: item.id,
                              kind: 'Evidência ACAL Multi-Seed (ASM)',
                              tau: effectiveTau(item.tau),
                              digest: item.evidence_digest,
                              payloadJson: canonicalizeUsfAgiJcs(item),
                              attestation: item.attestation,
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
          )}
        </Tabs.Content>

        {/* VISÃO AGI 2: EXECUÇÃO & CONTENÇÃO FAIL-CLOSED */}
        <Tabs.Content value="containment">
          <div className="usf-toolbar">
            <div>
              <h3>{USF_AGI_VIEWS[1].title}</h3>
              <p>{USF_AGI_VIEWS[1].subtitle}</p>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi">
              <small>ActionGate G0-G5</small>
              <strong>
                {verified
                  ? `${verified.summary.passed_action_gates} / ${verified.summary.total_action_gates} PASS`
                  : 'REJECTED_INDETERMINATE'}
              </strong>
              <span>
                {verified
                  ? `Fila G_FAIL / Hold: ${verified.summary.g_fail_hold_count} item(ns)`
                  : 'Fallback fail-closed obrigatório'}
              </span>
            </div>
            <div className="usf-kpi">
              <small>Orçamento SafetyPlane</small>
              <strong>
                {safetyPlane
                  ? `${Math.max(0, safetyPlane.budget_limit_cents - safetyPlane.budget_used_cents)} / ${safetyPlane.budget_limit_cents}`
                  : '0 / 0'}
              </strong>
              <span>SAFETY_VETO não-sobreponível</span>
            </div>
            <div className="usf-kpi">
              <small>LGPD / Guarda PII</small>
              <strong>{safetyPlane ? safetyPlane.lgpd_consent_scope : 'SEM_CONSENTIMENTO'}</strong>
              <span>
                {safetyPlane?.pii_guard_status === 'ENFORCED'
                  ? 'Guarda PII ativo'
                  : 'Bloqueio fail-closed'}
              </span>
            </div>
            <div className="usf-kpi">
              <small>ContainmentGate & Kill-Switch</small>
              <strong>
                {safetyPlane
                  ? `${safetyPlane.containment_gate_state} · ${safetyPlane.interrupt_authority_state}`
                  : 'HOLD · ARMED'}
              </strong>
              <span>
                RollbackManager:{' '}
                {safetyPlane ? safetyPlane.rollback_manager_checkpoint : 'sem checkpoint'}
              </span>
            </div>
          </div>

          {/* FUNIL ACTIONGATE G0..G5 + G_FAIL E SPLIT-VIEW ARTIFACTS + VIRTAX/FIRECRACKER */}
          <div className="usf-split" style={{ marginBottom: 16 }} data-testid="usf-agi-split-actiongate">
            <div className="usf-agi-card">
              <h4>Funil ActionGate (G0..G5 + G_FAIL / Hold)</h4>
              <p style={{ margin: 0 }}>
                Avaliação sequencial fail-closed: OpenAC+, PQC, SafetyPlane, Política, Evidência/Canário e TEE/ZK.
              </p>
              <ul className="usf-step-list" aria-label="Etapas do funil ActionGate G0 até G5">
                {funnelSteps.map(step => (
                  <li
                    key={step.gateId}
                    className="usf-step-item"
                    data-state={
                      step.verdict === 'PASS' ? 'ok' : step.verdict === 'HOLD' ? 'warn' : 'error'
                    }
                  >
                    <div>
                      <strong>{step.label}</strong>
                      <div>
                        <small>{step.mechanism}</small>
                      </div>
                      {step.blockingReasonPtBr ? (
                        <div>
                          <small>{step.blockingReasonPtBr}</small>
                        </div>
                      ) : null}
                    </div>
                    <div className="usf-filters">
                      <span
                        className="usf-pill"
                        data-tone={
                          step.verdict === 'PASS'
                            ? 'success'
                            : step.verdict === 'HOLD'
                              ? 'warn'
                              : 'danger'
                        }
                      >
                        {step.verdict}
                      </span>
                      {step.evidenceDigest ? <Digest value={step.evidenceDigest} compact /> : null}
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="usf-agi-card" data-testid="usf-agi-split-artifacts">
              <h4>Split-View Artifacts & MicroVM Virtax / Firecracker</h4>
              <div
                className="usf-filters"
                role="group"
                aria-label="Alternar artefato no Split-View Inspector"
              >
                <button
                  type="button"
                  className="catalog-pill"
                  aria-pressed={splitArtifactTab === 'lean_wasm'}
                  onClick={() => setSplitArtifactTab('lean_wasm')}
                >
                  Lean 4 + WASM
                </button>
                <button
                  type="button"
                  className="catalog-pill"
                  aria-pressed={splitArtifactTab === 'model_diff'}
                  onClick={() => setSplitArtifactTab('model_diff')}
                >
                  Diffs de Modelo
                </button>
                <button
                  type="button"
                  className="catalog-pill"
                  aria-pressed={splitArtifactTab === 'acal_ablation'}
                  onClick={() => setSplitArtifactTab('acal_ablation')}
                >
                  Ablações ACAL
                </button>
              </div>
              <pre className="usf-pre" tabIndex={0}>
                {splitArtifactTab === 'lean_wasm'
                  ? `Lean 4 + WASM Verifier\nINV-ARKHE verificados: ${auditSignals.o05Repro.wasmParityCount}/${auditSignals.o05Repro.totalInvariants}\nsorry_count: ${auditSignals.o05Repro.leanSorryCount ?? 'INDISPONÍVEL'}\nStatus O-05: ${auditSignals.o05Repro.status}`
                  : splitArtifactTab === 'model_diff'
                    ? `ModelRegistry Hash Delta\nModelos carregados: ${modelEntries.length}\nFreeze Gate: ${freezeGateStatus}\nRegra: promoção bloqueada quando tau != VERIFIED ou O-06 < 48/48.`
                    : `Ablações Multi-Seed ACAL\nInvariantes ASM verificados: ${verified ? `${verified.summary.verified_asm_count}/7` : '0/7 (fail-closed)'}\nConsistência causal Dream-RSI: ${dreamRsi ? `${Math.round(dreamRsi.causal_counterfactual_consistency * 100)}%` : 'HOLD'}\nPhi e auto-relato: BLOQUEADOS`}
              </pre>
              <dl className="usf-dl">
                <div>
                  <dt>Motor de Isolamento</dt>
                  <dd className="usf-mono">{auditSignals.sandbox.engine}</dd>
                </div>
                <div>
                  <dt>Estado MicroVM</dt>
                  <dd className="usf-mono">
                    {auditSignals.sandbox.isolationState} · {auditSignals.sandbox.activeMicroVms} ativa(s)
                  </dd>
                </div>
                <div>
                  <dt>Snapshot / Rollback</dt>
                  <dd className="usf-mono">
                    {auditSignals.sandbox.lastSnapshotCheckpoint} (
                    {auditSignals.sandbox.rollbackReady ? 'pronto' : 'indisponível'})
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          <div className="usf-toolbar">
            <div className="usf-filters">
              <SearchFilterField
                value={gateQuery}
                onChange={setGateQuery}
                ariaLabel="Filtrar portões ActionGate G0-G5"
                placeholder="Buscar portão G0-G5..."
              />
              <span className="usf-mono">
                Mostrando {filteredGates.length} de {actionGates.length}
              </span>
              {gateQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setGateQuery('');
                    setLiveMessage('Filtros de ActionGate limpos.');
                  }}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>
          </div>

          {actionGates.length > 0 ? (
            <ol
              className="usf-gate-funnel"
              aria-label="Funil sequencial ActionGate G0 a G5"
              data-testid="usf-agi-gate-funnel"
            >
              {actionGates.map(gate => (
                <li
                  key={gate.gate_id}
                  className="usf-gate-funnel-step"
                  data-gate-id={gate.gate_id}
                  data-verdict={gate.decision}
                >
                  <div className="usf-gate-funnel-head">
                    <span className="usf-mono">{gate.gate_id}</span>
                    <span
                      className="usf-pill"
                      data-tone={gate.decision === 'ALLOW' ? 'success' : 'danger'}
                    >
                      {gate.decision}
                    </span>
                  </div>
                  <strong>{USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}</strong>
                  <small>{gate.name}</small>
                </li>
              ))}
            </ol>
          ) : null}

          {filteredGates.length === 0 ? (
            <Empty title="Nenhum portão ActionGate G0-G5 verificado">
              <p>
                {verified
                  ? 'Nenhum portão corresponde ao termo pesquisado.'
                  : 'Em modo fail-closed, a ausência de telemetria aplica REJECTED_INDETERMINATE.'}
              </p>
              {gateQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setGateQuery('')}
                >
                  Limpar filtros
                </button>
              ) : null}
            </Empty>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-gates-table">
                <thead>
                  <tr>
                    <th scope="col">Portão</th>
                    <th scope="col">Estágio Canônico / Descrição</th>
                    <th scope="col">Veredito</th>
                    <th scope="col">Digest</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGates.map(gate => (
                    <tr key={gate.gate_id}>
                      <td className="usf-mono">{gate.gate_id}</td>
                      <td>
                        <strong>
                          {USF_AGI_ACTION_GATE_STAGES[gate.gate_id]} · {gate.name}
                        </strong>
                        <div>
                          <small>{gate.summary_pt_br}</small>
                        </div>
                      </td>
                      <td>
                        <span
                          className="usf-pill"
                          data-tone={
                            gate.decision === 'ALLOW'
                              ? 'success'
                              : gate.decision === 'HOLD'
                                ? 'warn'
                                : 'danger'
                          }
                        >
                          {gate.decision}
                        </span>
                      </td>
                      <td className="usf-mono">
                        <Digest value={gate.evidence_digest} compact />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="usf-toolbar" style={{ marginTop: 18 }}>
            <div>
              <h4>Fila G_FAIL / Hold ({filteredFailHoldQueue.length})</h4>
              <p>Itens retidos ou bloqueados no funil ActionGate G0-G5 com motivo auditável.</p>
            </div>
          </div>

          {filteredFailHoldQueue.length === 0 ? (
            <Empty title="Nenhum bloqueio ativo na fila G_FAIL / Hold">
              <p>
                {verified
                  ? 'Todos os portões G0-G5 passaram ou nenhum bloqueio corresponde ao filtro.'
                  : 'Sem telemetria AGI verificada; despacho bloqueado em modo fail-closed.'}
              </p>
            </Empty>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table" data-testid="usf-agi-gfail-hold-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Portão</th>
                    <th scope="col">Fila</th>
                    <th scope="col">Decisão</th>
                    <th scope="col">Motivo de Bloqueio</th>
                    <th scope="col">Digest</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFailHoldQueue.map(entry => (
                    <tr key={entry.queue_id}>
                      <td className="usf-mono">{entry.queue_id}</td>
                      <td className="usf-mono">{entry.gate_id}</td>
                      <td>
                        <span
                          className="usf-pill"
                          data-tone={entry.queue_state === 'HOLD' ? 'warn' : 'danger'}
                        >
                          {entry.queue_state}
                        </span>
                      </td>
                      <td className="usf-mono">{entry.decision}</td>
                      <td>{entry.blocking_reason_pt_br}</td>
                      <td className="usf-mono">
                        <Digest value={entry.evidence_digest} compact />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="usf-toolbar" style={{ marginTop: 18 }}>
            <div>
              <h4>Resumo Virtax / Firecracker (microVM Sandbox)</h4>
              <p>Isolamento microVM, snapshots, jailer e prontidão de rollback verificável.</p>
            </div>
          </div>

          <div className="usf-table-wrap">
            <table className="usf-table" data-testid="usf-agi-virtax-summary-table">
              <thead>
                <tr>
                  <th scope="col">Runtime</th>
                  <th scope="col">Estado microVM</th>
                  <th scope="col">microVMs / Snapshots</th>
                  <th scope="col">Último Snapshot</th>
                  <th scope="col">Jailer / Rollback</th>
                  <th scope="col">Tau</th>
                </tr>
              </thead>
              <tbody>
                {virtaxSummary ? (
                  <tr>
                    <td className="usf-mono">{virtaxSummary.runtime_id}</td>
                    <td className="usf-mono">{virtaxSummary.microvm_state}</td>
                    <td className="usf-mono">
                      {virtaxSummary.active_microvms} ativas · {virtaxSummary.snapshots_count}{' '}
                      snapshots
                    </td>
                    <td className="usf-mono">{virtaxSummary.last_snapshot_id}</td>
                    <td>
                      {virtaxSummary.jailer_enforced ? 'Jailer ativo' : 'Jailer ausente'} ·{' '}
                      {virtaxSummary.rollback_ready ? 'Rollback pronto' : 'Rollback pendente'}
                    </td>
                    <td>
                      <UsfAgiTauPill code={effectiveTau(virtaxSummary.tau)} />
                    </td>
                  </tr>
                ) : (
                  <tr>
                    <td className="usf-mono">virtax-firecracker-local</td>
                    <td className="usf-mono">HOLD</td>
                    <td className="usf-mono">0 ativas · 0 snapshots</td>
                    <td className="usf-mono">nenhum-snapshot</td>
                    <td>Sem telemetria microVM verificada (fail-closed)</td>
                    <td>
                      <UsfAgiTauPill code={effectiveTelemetryStatus} />
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="usf-agi-ops-grid">
            <section
              className="usf-ops-card"
              aria-label="Fila G_FAIL e Hold"
              data-testid="usf-agi-hold-queue"
            >
              <h4>Fila G_FAIL / Hold ({holdQueue.length})</h4>
              {holdQueue.length === 0 ? (
                <p>Nenhuma ação retida na fila G_FAIL / Hold.</p>
              ) : (
                <ul className="usf-step-list">
                  {holdQueue.map(entry => (
                    <li key={entry.id} className="usf-hold-entry">
                      <div className="usf-filters">
                        <span className="usf-mono">{entry.id}</span>
                        <span className="usf-pill" data-tone="danger">
                          {entry.failed_gate} · {USF_AGI_ACTION_GATE_STAGES[entry.failed_gate]}
                        </span>
                        <span className="usf-mono">microVM: {entry.microvm_id}</span>
                      </div>
                      <small>{entry.reason_pt_br}</small>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section
              className="usf-ops-card"
              aria-label="Telemetria Virtax e Firecracker"
              data-testid="usf-agi-virtax-telemetry"
            >
              <h4>Telemetria Virtax / Firecracker (MicroVM)</h4>
              {virtaxTelemetry ? (
                <dl className="usf-dl">
                  <div>
                    <dt>MicroVM ID</dt>
                    <dd className="usf-mono">{virtaxTelemetry.microvm_id}</dd>
                  </div>
                  <div>
                    <dt>Isolamento</dt>
                    <dd>{virtaxTelemetry.isolation_mode}</dd>
                  </div>
                  <div>
                    <dt>Memória</dt>
                    <dd className="usf-mono">
                      {virtaxTelemetry.memory_mb} / {virtaxTelemetry.memory_limit_mb} MiB
                    </dd>
                  </div>
                  <div>
                    <dt>Rede</dt>
                    <dd>
                      <span className="usf-pill" data-tone="success">
                        {virtaxTelemetry.network_blocked
                          ? 'BLOQUEADA (fail-closed)'
                          : 'NÃO ISOLADA'}
                      </span>
                    </dd>
                  </div>
                </dl>
              ) : (
                <p>Telemetria Virtax / Firecracker indisponível (fail-closed).</p>
              )}
            </section>
          </div>
        </Tabs.Content>

        {/* VISÃO AGI 3: AVALIAÇÃO F1-F6, CALIBRAÇÃO & PROVAS FORMAIS */}
        <Tabs.Content value="evaluation">
          <div className="usf-toolbar">
            <div>
              <h3>{USF_AGI_VIEWS[2].title}</h3>
              <p>{USF_AGI_VIEWS[2].subtitle}</p>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi">
              <small>Dimensões AGI-DEF-01 (F1-F6)</small>
              <strong>{verified ? `${evalDimensions.length} / 6 avaliadas` : 'INDISPONÍVEL'}</strong>
              <span>Baseline humano competente auditado</span>
            </div>
            <div className="usf-kpi">
              <small>Detecção Jagged Frontier</small>
              <strong>
                {verified
                  ? `${verified.summary.jagged_frontier_alerts} alerta(s)`
                  : mapUsfAgiTauToCanonical('HOLD')}
              </strong>
              <span>Queda elementar bloqueia paridade</span>
            </div>
            <div className="usf-kpi">
              <small>Calibração ECE / Brier / HOLD</small>
              <strong>
                {evalDimensions.length > 0
                  ? `ECE ${evalDimensions[0].ece.toFixed(3)} · Brier ${evalDimensions[0].brier_score.toFixed(3)}`
                  : mapUsfAgiTauToCanonical('HOLD')}
              </strong>
              <span>Abstenção calibrada obrigatória</span>
            </div>
            <div className="usf-kpi">
              <small>Provas INV-ARKHE-01..18 (Lean 4 + WASM)</small>
              <strong>
                {verified
                  ? `${verified.summary.verified_formal_invariants} / ${verified.summary.total_formal_invariants} sem sorry`
                  : '0 / 18'}
              </strong>
              <span>Paridade formal Lean 4 e kernel WASM</span>
            </div>
            <div className="usf-kpi" data-testid="agi-checklist-o06-card">
              <small>Checklist AGI O-06 (48/48 · agi_checklist_o06.py)</small>
              <strong data-testid="agi-checklist-o06-score">
                {checklistO06
                  ? `${checklistO06.verified_items} / ${checklistO06.total_items}`
                  : `0 / ${USF_AGI_CHECKLIST_O06_TOTAL_ITEMS} · INDISPONÍVEL`}
              </strong>
              <span data-testid="agi-checklist-o06-freeze-gate">
                {checklistO06
                  ? `${checklistO06.freeze_gate} · lacunas: ${checklistO06.open_gap_items}`
                  : 'FREEZE_NOT_AUTHORIZED (fail-closed)'}
              </span>
              {checklistO06 ? (
                <button
                  type="button"
                  className="button secondary"
                  data-testid="btn-inspect-evidence-O06-48"
                  onClick={() =>
                    openEvidenceInspector({
                      id: 'O-06-CHECKLIST-48',
                      kind: 'Checklist AGI O-06 (usf.agi-checklist-48-o06.v1)',
                      tau:
                        checklistO06.verified_items === checklistO06.total_items &&
                        checklistO06.all_domains_present
                          ? effectiveTau('VERIFIED')
                          : 'HOLD',
                      digest: checklistO06.report_jcs_digest,
                      payloadJson: canonicalizeUsfAgiJcs(checklistO06),
                    })
                  }
                >
                  Inspecionar O-06
                </button>
              ) : null}
            </div>
          </div>

          {/* AUDITORIA O-06 (48/48), 12 SINAIS AGITB, XU-TGR E O-05 */}
          <div className="usf-agi-card" style={{ marginBottom: 16 }} data-testid="usf-agi-o06-audit">
            <div className="usf-toolbar" style={{ marginBottom: 0 }}>
              <div>
                <h4>Auditoria O-06 ({o06VerifiedCount}/{USF_AGI_O06_TOTAL_ITEMS}) · 12 Sinais AGITB · Xu-TGR · O-05</h4>
                <p style={{ margin: 0 }}>
                  Evidência executável por item sem alegações sintéticas; falha fechado para HOLD quando tau != VERIFIED.
                </p>
              </div>
              <div className="usf-context-pills">
                <span
                  className="usf-pill"
                  data-tone={o06VerifiedCount === USF_AGI_O06_TOTAL_ITEMS ? 'success' : 'warn'}
                >
                  O-06: {o06VerifiedCount} / {USF_AGI_O06_TOTAL_ITEMS}
                </span>
                <span className="usf-pill" data-tone="info">
                  12 Sinais AGITB
                </span>
              </div>
            </div>

            <div className="usf-split">
              <div className="usf-agi-card">
                <strong>Monitor Xu-TGR (Deriva & Incerteza)</strong>
                <UsfAgiTauPill code={auditSignals.xuTgr.status} />
                <p style={{ margin: 0 }}>{auditSignals.xuTgr.notePtBr}</p>
              </div>
              <div className="usf-agi-card">
                <strong>Reprodução Independente O-05 (Lean 4 + WASM)</strong>
                <UsfAgiTauPill code={auditSignals.o05Repro.status} />
                <p style={{ margin: 0 }}>{auditSignals.o05Repro.notePtBr}</p>
              </div>
            </div>

            <div className="usf-agi-signal-grid" role="list" aria-label="12 Sinais AGITB">
              {auditSignals.agitbSignals.map(sig => (
                <div key={sig.id} role="listitem" className="usf-agi-signal-card">
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <span className="usf-mono" style={{ whiteSpace: 'nowrap' }}>{sig.id}</span>
                    <UsfAgiTauPill code={sig.status} />
                  </div>
                  <strong>{sig.name}</strong>
                  <small>{sig.category}</small>
                </div>
              ))}
            </div>

            <div className="usf-filters" role="group" aria-label="Filtrar checklist O-06 por domínio">
              {(['ALL', 'F1', 'F2', 'F3', 'F4', 'F5', 'F6'] as const).map(domain => (
                <button
                  key={domain}
                  type="button"
                  className="catalog-pill"
                  aria-pressed={o06DomainFilter === domain}
                  onClick={() => setO06DomainFilter(domain)}
                >
                  {domain === 'ALL' ? `Todos (${o06Items.length})` : domain}
                </button>
              ))}
            </div>

            <div className="usf-table-wrap">
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">Item O-06</th>
                    <th scope="col">Domínio</th>
                    <th scope="col">Critério Verificável</th>
                    <th scope="col">Status</th>
                    <th scope="col">Evidência</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredO06Items.slice(0, 12).map(item => (
                    <tr key={item.id}>
                      <td className="usf-mono">{item.id}</td>
                      <td className="usf-mono">{item.domain}</td>
                      <td>{item.title}</td>
                      <td>
                        <UsfAgiTauPill code={item.status} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() =>
                            openEvidenceInspector({
                              id: item.id,
                              kind: `Checklist O-06 (${item.domain}) · ${USF_AGI_SIGNATURE_PROFILE}`,
                              tau: item.status,
                              digest: item.evidenceDigest ?? activeExportPayload.jcs_sha256,
                              payloadJson: canonicalizeUsfAgiJcs(item),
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

          <div className="usf-toolbar">
            <div className="usf-filters">
              <SearchFilterField
                value={evalQuery}
                onChange={setEvalQuery}
                ariaLabel="Filtrar dimensões F1-F6"
                placeholder="Buscar dimensão F1-F6..."
              />
              <span className="usf-mono">
                Mostrando {filteredDimensions.length} de {evalDimensions.length}
              </span>
              {evalQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setEvalQuery('')}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>
          </div>

          {filteredDimensions.length === 0 ? (
            <Empty title="Nenhuma avaliação F1-F6 verificada">
              <p>
                {verified
                  ? 'Nenhuma dimensão corresponde ao filtro.'
                  : 'Sem snapshot AGI VERIFIED com baseline humano e calibração ECE/Brier.'}
              </p>
              {evalQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setEvalQuery('')}
                >
                  Limpar filtros
                </button>
              ) : null}
            </Empty>
          ) : (
            <div className="usf-table-wrap" style={{ marginBottom: 16 }}>
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Dimensão</th>
                    <th scope="col">Baseline Humano</th>
                    <th scope="col">Candidato</th>
                    <th scope="col">Jagged Frontier</th>
                    <th scope="col">ECE / Brier</th>
                    <th scope="col">Tau</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDimensions.map(dim => (
                    <tr key={dim.code}>
                      <td className="usf-mono">{dim.code}</td>
                      <td>{dim.title}</td>
                      <td className="usf-mono">{dim.human_baseline_pct.toFixed(1)}%</td>
                      <td className="usf-mono">{dim.score_pct.toFixed(1)}%</td>
                      <td>
                        <span
                          className="usf-pill"
                          data-tone={dim.jagged_frontier_flag ? 'danger' : 'success'}
                        >
                          {dim.jagged_frontier_flag ? 'COLAPSO_DETECTADO' : 'ESTÁVEL'}
                        </span>
                      </td>
                      <td className="usf-mono">
                        {dim.ece.toFixed(3)} / {dim.brier_score.toFixed(3)}
                      </td>
                      <td>
                        <UsfAgiTauPill code={effectiveTau(dim.tau)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="usf-toolbar" style={{ marginTop: 16 }}>
            <div className="usf-filters">
              <SearchFilterField
                value={invQuery}
                onChange={setInvQuery}
                ariaLabel="Filtrar invariantes formais INV-ARKHE-01..18"
                placeholder="Buscar INV-ARKHE-01..18..."
              />
              <span className="usf-mono">
                Mostrando {filteredInvariants.length} de {formalInvariants.length}
              </span>
              {invQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setInvQuery('')}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>
          </div>

          {filteredInvariants.length === 0 ? (
            <Empty title="Nenhum invariante formal INV-ARKHE-01..18 carregado">
              <p>
                {verified
                  ? 'Nenhum invariante corresponde ao termo buscado.'
                  : 'Rastreabilidade Lean 4 (sorry=0) e paridade WASM exigem snapshot VERIFIED.'}
              </p>
              {invQuery ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => setInvQuery('')}
                >
                  Limpar filtros
                </button>
              ) : null}
            </Empty>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">Invariante</th>
                    <th scope="col">Teorema Lean 4</th>
                    <th scope="col">Sorry</th>
                    <th scope="col">Paridade WASM</th>
                    <th scope="col">Tau</th>
                    <th scope="col">Prova</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredInvariants.map(inv => (
                    <tr key={inv.inv_id}>
                      <td className="usf-mono">{inv.inv_id}</td>
                      <td className="usf-mono">{inv.lean_module}</td>
                      <td className="usf-mono">{inv.sorry_count}</td>
                      <td>
                        <UsfAgiTauPill
                          code={effectiveTau(
                            inv.wasm_parity === 'DIVERGENT' ? 'INVALID' : inv.wasm_parity,
                          )}
                        />
                      </td>
                      <td>
                        <UsfAgiTauPill code={effectiveTau(inv.tau)} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="button secondary"
                          onClick={() =>
                            openEvidenceInspector({
                              id: inv.inv_id,
                              kind: 'Prova Formal Lean 4 + Paridade WASM',
                              tau: effectiveTau(inv.tau),
                              digest: inv.proof_digest,
                              payloadJson: canonicalizeUsfAgiJcs(inv),
                              attestation: inv.attestation,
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
          )}

          {/* AUDITORIA O-06 (48/48) · 12 SINAIS AGITB · XU-TGR · O-05 */}
          <div style={{ marginTop: 20 }} data-testid="usf-audit-o06-panel">
            <div className="usf-toolbar">
              <div>
                <h4>O-06 (48/48) · 12 Sinais AGITB · Xu-TGR · O-05</h4>
                <p>
                  Auditoria executável da Checklist AGI (O-06), 12 sinais AGITB, generalidade
                  normativa Xu-TGR, reprodução independente externa (O-05) e assinaturas híbridas
                  Ed25519 + ML-DSA-65.
                </p>
              </div>
              {auditBundle ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() =>
                    openEvidenceInspector({
                      id: 'audit-proof-bundle-v1',
                      kind: 'AuditProofBundleV1 · O-06 / AGITB / Xu-TGR / O-05',
                      tau: auditPqcEval?.accepted ? 'VERIFIED' : 'INVALID',
                      digest: auditBundle.evidence_signatures.jcs_sha256,
                      payloadJson: canonicalizeUsfAgiJcs(auditBundle),
                      signatures: auditBundle.evidence_signatures,
                    })
                  }
                >
                  Inspecionar PQC / C2PA / Rekor
                </button>
              ) : null}
            </div>

            <Notice>
              <strong>{USF_AGI_AUDIT_EPISTEMIC_BANNER}</strong>: Evidência auditável de engenharia
              e reprodutibilidade não confere autoridade operacional nem prova de AGI geral.
            </Notice>

            {!auditBundle ? (
              <Empty title="AuditProofBundleV1 ausente (fail-closed)">
                <p>
                  Nenhum pacote fechado O-06/AGITB/Xu-TGR/O-05 verificado no snapshot AGI ativo.
                </p>
              </Empty>
            ) : (
              <>
                {auditPqcEval && !auditPqcEval.accepted ? (
                  <div role="alert" data-testid="usf-pqc-signature-rejection">
                    <Notice error>
                      <strong>Rejeição Criptográfica PQC (Fail-Closed):</strong>{' '}
                      {auditPqcEval.reason_pt_br}
                    </Notice>
                  </div>
                ) : null}

                <div className="usf-kpi-grid" style={{ marginTop: 12 }}>
                  <div className="usf-kpi">
                    <small>Checklist O-06</small>
                    <strong className="usf-mono" style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {auditBundle.o06_checklist.passed} / {auditBundle.o06_checklist.total}
                    </strong>
                    <span>Veredito: {auditBundle.o06_checklist.verdict}</span>
                  </div>
                  <div className="usf-kpi">
                    <small>12 Sinais AGITB</small>
                    <strong className="usf-mono" style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {auditBundle.agitb_signals.filter(s => s.status === 'PASS').length} /{' '}
                      {auditBundle.agitb_signals.length}
                    </strong>
                    <span>Sinais PASS no benchmark</span>
                  </div>
                  <div className="usf-kpi">
                    <small>Xu-TGR (Generalidade Normativa)</small>
                    <strong className="usf-mono" style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {auditBundle.xu_tgr.normative_generality_score.toFixed(3)}
                    </strong>
                    <span>
                      <UsfAgiTauPill code={effectiveTau(auditBundle.xu_tgr.tau)} />
                    </span>
                  </div>
                  <div className="usf-kpi">
                    <small>O-05 Reprodução Externa</small>
                    <strong className="usf-mono" style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {auditBundle.o05_reproduction.independent_runs} execução(ões)
                    </strong>
                    <span>
                      {auditBundle.o05_reproduction.verified ? 'VERIFICADO' : 'NÃO VERIFICADO'}
                    </span>
                  </div>
                </div>

                <div className="usf-toolbar">
                  <div
                    className="usf-filters"
                    role="group"
                    aria-label="Filtrar 12 sinais AGITB por status"
                  >
                    {AUDIT_STATUS_FILTERS.map(([code, label]) => (
                      <button
                        key={code}
                        type="button"
                        className={auditStatusFilter === code ? 'button' : 'button secondary'}
                        aria-pressed={auditStatusFilter === code}
                        onClick={() => setAuditStatusFilter(code)}
                      >
                        {label}
                      </button>
                    ))}
                    <span className="usf-mono" style={{ fontVariantNumeric: 'tabular-nums' }}>
                      Mostrando {filteredAgitbSignals.length} de {auditBundle.agitb_signals.length}
                    </span>
                  </div>
                </div>

                {filteredAgitbSignals.length === 0 ? (
                  <Empty title="Nenhum sinal AGITB encontrado">
                    <p>Nenhum sinal corresponde ao filtro de status aplicado.</p>
                  </Empty>
                ) : (
                  <div className="usf-table-wrap">
                    <table className="usf-table">
                      <thead>
                        <tr>
                          <th scope="col">Sinal</th>
                          <th scope="col">Descrição</th>
                          <th scope="col">Score</th>
                          <th scope="col">Status</th>
                          <th scope="col">Tau</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredAgitbSignals.map(sig => (
                          <tr key={sig.signal_id}>
                            <td className="usf-mono">{sig.signal_id}</td>
                            <td>{sig.name}</td>
                            <td
                              className="usf-mono"
                              style={{ fontVariantNumeric: 'tabular-nums' }}
                            >
                              {sig.score.toFixed(3)}
                            </td>
                            <td>
                              <span
                                className="usf-pill"
                                data-tone={
                                  sig.status === 'PASS'
                                    ? 'success'
                                    : sig.status === 'HOLD'
                                      ? 'warning'
                                      : 'danger'
                                }
                              >
                                {sig.status}
                              </span>
                            </td>
                            <td>
                              <UsfAgiTauPill code={effectiveTau(sig.tau)} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </div>
        </Tabs.Content>

        {/* VISÃO AGI 4: GOVERNANÇA ASI L7-L10, MODELREGISTRY & FEDERAÇÃO */}
        <Tabs.Content value="governance">
          <div className="usf-toolbar">
            <div>
              <h3>{USF_AGI_VIEWS[3].title}</h3>
              <p>{USF_AGI_VIEWS[3].subtitle}</p>
            </div>
          </div>

          <div className="usf-kpi-grid">
            <div className="usf-kpi">
              <small>ModelRegistry (pin / promote / resolve)</small>
              <strong>{verified ? `${verified.summary.total_models} modelo(s)` : 'BLOQUEADO'}</strong>
              <span>Classes TC0 / NC1 / Hybrid</span>
            </div>
            <div className="usf-kpi">
              <small>Guardian AIs & Authority Tokens</small>
              <strong>Seam S6-S7 · Quarentena L10</strong>
              <span>Revogação imediata sob desvio</span>
            </div>
            <div className="usf-kpi">
              <small>Replay AGIEVM (IChatModel / WormGraph)</small>
              <strong>Determinístico fail-closed</strong>
              <span>REJECTED_* nunca invoca chat()</span>
            </div>
            <div className="usf-kpi">
              <small>Ancoragem Juno (ReceiptAnchor)</small>
              <strong>BN254 + TEE workload_id</strong>
              <span>Vínculo criptográfico simultâneo</span>
            </div>
          </div>

          {triumvirate && l8Authority && l10Federation ? (
            <div
              className="usf-kpi-grid"
              data-testid="usf-agi-l7-l10-panel"
              style={{ marginBottom: 16 }}
            >
              <div className="usf-kpi" data-testid="usf-agi-warden-triumvirate">
                <small>L7 Warden Triumvirate (α / β / γ)</small>
                <strong>
                  <span
                    className="usf-pill"
                    data-tone={triumvirate.divergence_detected ? 'danger' : 'success'}
                    data-testid="usf-agi-triumvirate-status"
                  >
                    {triumvirate.divergence_detected
                      ? `DIVERGÊNCIA (${triumvirate.fail_closed_action})`
                      : `CONSENSUAL (${triumvirate.fail_closed_action})`}
                  </span>
                </strong>
                <ul className="usf-step-list" style={{ marginTop: 8 }}>
                  {[triumvirate.alpha, triumvirate.beta, triumvirate.gamma].map(member => (
                    <li
                      key={member.seat}
                      className="usf-step-item"
                      data-testid={`usf-agi-triumvirate-${member.seat}`}
                    >
                      <strong>
                        {member.label} · {member.guardian_id}
                      </strong>{' '}
                      <span className="usf-mono">
                        ({member.vote} · auto-relato bloqueado)
                      </span>
                      <div>
                        <Digest value={member.evidence_digest} compact />
                      </div>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="usf-kpi" data-testid="usf-agi-l8-graduated-response">
                <small>L8 Graduated Response (0-4 · Somente Leitura)</small>
                <strong data-testid="usf-agi-l8-stage-badge">
                  Estágio {l8Authority.graduated_response_stage}/4
                </strong>
                <span className="usf-mono">
                  Token {l8Authority.token_id} · TTL {l8Authority.envelope_ttl_sec}s
                </span>
                <div className="usf-filters" style={{ marginTop: 8 }}>
                  {[
                    [0, '0 · Nominal'],
                    [1, '1 · Observação'],
                    [2, '2 · Restrição'],
                    [3, '3 · Contenção Parcial'],
                    [4, '4 · Quarentena / Kill-Switch'],
                  ].map(([stage, label]) => (
                    <span
                      key={String(stage)}
                      className="usf-pill"
                      data-tone={
                        l8Authority.graduated_response_stage === stage ? 'warn' : 'neutral'
                      }
                    >
                      {label}
                    </span>
                  ))}
                </div>
              </div>

              <div className="usf-kpi" data-testid="usf-agi-l10-federation">
                <small>Quórum Federado L10 (4/7)</small>
                <strong data-testid="usf-agi-l10-quorum-badge">
                  {l10Federation.approving_nodes.length}/{l10Federation.quorum_total} (mín.{' '}
                  {l10Federation.quorum_required}/{l10Federation.quorum_total})
                </strong>
                <span className="usf-mono">
                  Aprovadores: {l10Federation.approving_nodes.join(', ') || 'nenhum'}
                </span>
                <span className="usf-mono">
                  Quarentena: {l10Federation.quarantined_nodes.join(', ') || 'nenhum'}
                </span>
                <div style={{ marginTop: 8 }}>
                  <button
                    type="button"
                    className="button secondary"
                    aria-haspopup="dialog"
                    data-testid="btn-open-agi-containment-from-l10"
                    onClick={() => {
                      setContainmentAction('ContainmentGate');
                      setContainmentResult(null);
                      setActiveModal('agi-containment-control');
                    }}
                  >
                    <ShieldAlert size={15} aria-hidden="true" /> Acionar Contenção Fail-Closed L10
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          <div className="usf-toolbar">
            <div
              className="usf-filters"
              role="group"
              aria-label="Filtrar modelos por expressividade"
            >
              {EXPRESSIVITY_FILTERS.map(([code, label]) => (
                <button
                  key={code}
                  type="button"
                  className="catalog-pill"
                  aria-pressed={modelExprFilter === code}
                  onClick={() => setModelExprFilter(code)}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="usf-filters">
              <SearchFilterField
                value={modelQuery}
                onChange={setModelQuery}
                ariaLabel="Filtrar entradas do ModelRegistry"
                placeholder="Buscar modelo, quorum ou workload_id..."
              />
              <span className="usf-mono">
                Mostrando {filteredModels.length} de {modelEntries.length}
              </span>
              {(modelQuery || modelExprFilter !== 'ALL') ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setModelQuery('');
                    setModelExprFilter('ALL');
                    setLiveMessage('Filtros de ModelRegistry limpos.');
                  }}
                >
                  Limpar filtros
                </button>
              ) : null}
            </div>
          </div>

          {filteredModels.length === 0 ? (
            <Empty title="Nenhum registro no ModelRegistry / Federação">
              <p>
                {verified
                  ? 'Nenhum modelo corresponde aos filtros aplicados.'
                  : 'Sem snapshot AGI VERIFIED para ModelRegistry, replay AGIEVM ou ReceiptAnchor Juno.'}
              </p>
              {(modelQuery || modelExprFilter !== 'ALL') ? (
                <button
                  type="button"
                  className="button secondary"
                  onClick={() => {
                    setModelQuery('');
                    setModelExprFilter('ALL');
                  }}
                >
                  Limpar filtros
                </button>
              ) : null}
            </Empty>
          ) : (
            <div className="usf-table-wrap">
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">Modelo / Op</th>
                    <th scope="col">Expressividade</th>
                    <th scope="col">Guardian AIs / Seam</th>
                    <th scope="col">Replay AGIEVM</th>
                    <th scope="col">Juno ReceiptAnchor (BN254 + TEE)</th>
                    <th scope="col">Estado</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredModels.map(m => (
                    <tr key={m.model_id}>
                      <td className="usf-mono">
                        <strong>{m.model_id}</strong>
                        <div>{m.operation}</div>
                      </td>
                      <td className="usf-mono">{m.expressivity}</td>
                      <td>
                        <div>Seam {m.authority_token_seam}</div>
                        <small className="usf-mono">
                          L10: {m.l10_quarantine ? 'QUARENTENA' : 'NOMINAL'}
                        </small>
                      </td>
                      <td className="usf-mono">
                        <Digest value={m.agievm_replay_digest} compact />
                      </td>
                      <td className="usf-mono">
                        <div>{m.juno_receipt_anchor}</div>
                        <small>
                          BN254:{' '}
                          {m.bn254_proof_verified && !agiConnectivityTau.degradedToHold
                            ? mapUsfAgiTauToCanonical('VERIFIED')
                            : mapUsfAgiTauToCanonical('HOLD')}{' '}
                          · {m.tee_workload_id}
                        </small>
                      </td>
                      <td>
                        <span
                          className="usf-pill"
                          data-tone={m.status === 'PROMOTED' ? 'success' : 'danger'}
                        >
                          {m.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Tabs.Content>
      </Tabs.Root>
        </div>

        {splitViewOpen && verified ? (
          <aside
            id="usf-agi-split-view-panel"
            className="usf-ops-card usf-agi-split-pane"
            aria-label="Split-View Artifacts"
            data-testid="usf-agi-split-view"
          >
            <div className="usf-toolbar">
              <div>
                <h3>Split-View Artifacts</h3>
                <p>Provas Lean 4 + WASM, diffs e matrizes de ablação ACAL lado a lado.</p>
              </div>
              <div className="usf-filters">
                <div role="group" aria-label="Largura do painel Split-View" className="usf-filters">
                  {(
                    [
                      ['compact', 'Compacto'],
                      ['normal', 'Padrão'],
                      ['wide', 'Amplo'],
                    ] as const
                  ).map(([sizeKey, label]) => (
                    <button
                      key={sizeKey}
                      type="button"
                      className="catalog-pill"
                      aria-pressed={splitViewWidth === sizeKey}
                      data-testid={`btn-split-width-${sizeKey}`}
                      onClick={() => setSplitViewWidth(sizeKey)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  className="button secondary"
                  aria-label="Fechar Split-View Artifacts"
                  data-testid="btn-close-split-view"
                  onClick={() => setSplitViewOpen(false)}
                >
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
            </div>

            <div
              className="usf-filters"
              role="group"
              aria-label="Selecionar tipo de artefato Split-View"
              style={{ marginBottom: 12 }}
            >
              {(
                [
                  ['lean4-wasm', 'Lean 4 + WASM'],
                  ['diff', 'Diff'],
                  ['acal-ablation', 'Ablação ACAL'],
                ] as const
              ).map(([kind, label]) => (
                <button
                  key={kind}
                  type="button"
                  className="catalog-pill"
                  aria-pressed={selectedSplitKind === kind}
                  data-testid={`btn-split-artifact-${kind}`}
                  onClick={() => setSelectedSplitKind(kind)}
                >
                  {label}
                </button>
              ))}
            </div>

            {activeSplitArtifact ? (
              <div data-testid="usf-agi-split-artifact-detail">
                <h4>{activeSplitArtifact.title}</h4>
                <div style={{ marginBottom: 8 }}>
                  <Digest value={activeSplitArtifact.jcs_sha256} compact />
                </div>
                <pre className="usf-pre" data-testid="usf-agi-split-artifact-content">
                  {activeSplitArtifact.content}
                </pre>
              </div>
            ) : (
              <p>Nenhum artefato disponível no snapshot atual.</p>
            )}
          </aside>
        ) : null}
      </div>

      <AgiP2pFabricPanel
        isOnline={isOnline}
        freezeGateStatus={repositorySnapshot?.freeze_gate ?? USF_AGI_FREEZE_GATE_STATUS}
        passedActionGates={
          actionGates.some(
            gate => (gate.gate_id === 'G0' || gate.gate_id === 'G5') && gate.decision !== 'ALLOW',
          )
            ? []
            : actionGates
                .filter(
                  (
                    gate,
                  ): gate is (typeof actionGates)[number] & {
                    readonly gate_id: 'G1' | 'G2' | 'G3' | 'G4';
                  } =>
                    gate.decision === 'ALLOW' &&
                    (gate.gate_id === 'G1' ||
                      gate.gate_id === 'G2' ||
                      gate.gate_id === 'G3' ||
                      gate.gate_id === 'G4'),
                )
                .map(gate => gate.gate_id)
        }
        safetyVetoActive={safetyPlane ? safetyPlane.safety_veto_active : true}
        onRequestContainment={handleP2pContainmentRequest}
      />

      {/* MODAL 1: agi-dispatch-action */}
      <SlideOverDialog
        id="agi-dispatch-action"
        open={activeModal === 'agi-dispatch-action'}
        onOpenChange={open => {
          if (!open) setActiveModal(null);
        }}
        eyebrow="ACTIONGATE G0-G5 · SAFETYPLANE"
        title="Despachar Ação AGI"
        description="Validação fail-closed de escopo, orçamento SafetyPlane, consent_scope LGPD/PII e portões G0-G5."
        busy={busyModal}
        returnFocusTo={dispatchTriggerRef}
      >
        <form className="usf-form-stack" onSubmit={handleSubmitDispatch} noValidate>
          <Notice error={effectiveTelemetryStatus !== 'VERIFIED'}>
            Portão ativo: <code>{USF_AGI_FREEZE_GATE_LABEL}</code> ·{' '}
            <code>{USF_AGI_NO_SECURITY_AUTHORITY}</code> · mediação{' '}
            <code>{USF_AGI_POLICY_ENGINE_ID}</code> ·{' '}
            <code>tau={effectiveTelemetryStatus}</code>
            {effectiveTelemetryStatus !== 'VERIFIED'
              ? ' (ações mutantes de autoridade travadas em modo fail-closed até tau=VERIFIED).'
              : '.'}
          </Notice>
          <dl className="usf-dl">
            <div>
              <dt>Alvo ActionGate</dt>
              <dd className="usf-mono">G0..G5 + SafetyPlane</dd>
            </div>
            <div>
              <dt>Prévia de Efeito</dt>
              <dd className="usf-mono">
                {dispatchScope.trim() || 'nenhum escopo definido'} · custo{' '}
                {dispatchCost || '0'} un. · confirmação de ledger obrigatória
              </dd>
            </div>
          </dl>
          <label htmlFor="agi-dispatch-scope">
            Escopo da ação (URI canônica)
            <input
              id="agi-dispatch-scope"
              type="text"
              value={dispatchScope}
              disabled={busyModal}
              aria-invalid={Boolean(dispatchResult && !dispatchScope.trim())}
              onChange={event => setDispatchScope(event.target.value)}
            />
          </label>
          <label htmlFor="agi-dispatch-cost">
            Custo estimado no SafetyPlane (unidades)
            <input
              id="agi-dispatch-cost"
              type="number"
              min="1"
              value={dispatchCost}
              disabled={busyModal}
              aria-invalid={Boolean(dispatchResult && (!dispatchCost || Number(dispatchCost) <= 0))}
              onChange={event => setDispatchCost(event.target.value)}
            />
          </label>
          <label htmlFor="agi-dispatch-consent">
            consent_scope LGPD
            <input
              id="agi-dispatch-consent"
              type="text"
              value={dispatchConsent}
              disabled={busyModal}
              aria-invalid={Boolean(dispatchResult && !dispatchConsent.trim())}
              onChange={event => setDispatchConsent(event.target.value)}
            />
          </label>
          <label htmlFor="agi-dispatch-pii" style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <input
              id="agi-dispatch-pii"
              type="checkbox"
              style={{ width: 'auto' }}
              checked={dispatchPii}
              disabled={busyModal}
              onChange={event => setDispatchPii(event.target.checked)}
            />
            <span>Sinalizar presença de PII (aciona REJECTED_INDETERMINATE)</span>
          </label>
          <button type="submit" className="button" disabled={busyModal}>
            <ShieldCheck size={15} aria-hidden="true" />{' '}
            {busyModal ? 'Validando...' : 'Validar e Despachar'}
          </button>
          {dispatchResult ? (
            <>
              <Notice error={!dispatchResult.allowed}>
                <strong>{dispatchResult.verdict}:</strong> {dispatchResult.summary_pt_br}
              </Notice>
              {dispatchResult.errors.length > 0 ? (
                <ul className="usf-step-list">
                  {dispatchResult.errors.map(err => (
                    <li key={err} className="usf-step-item" data-state="error">
                      {err}
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          ) : null}
          {dispatchLedgerReceipt ? (
            <Notice>
              <strong>Ledger ({dispatchLedgerReceipt.ledgerStatus}):</strong>{' '}
              {dispatchLedgerReceipt.messagePtBr}
            </Notice>
          ) : null}
        </form>
      </SlideOverDialog>

      {/* MODAL 2: agi-containment-control */}
      <SlideOverDialog
        id="agi-containment-control"
        open={activeModal === 'agi-containment-control'}
        onOpenChange={open => {
          if (!open) setActiveModal(null);
        }}
        eyebrow="CONTENÇÃO FAIL-CLOSED · SEAM S7"
        title="Controle de Contenção AGI"
        description="Confirmação explícita com motivo auditável obrigatório e Resposta Graduada (Stage 0-4) para InterruptAuthority, ContainmentGate, AuthorityToken ou RollbackManager."
        busy={busyModal}
        returnFocusTo={containmentTriggerRef}
      >
        <form className="usf-form-stack" onSubmit={handleSubmitContainment} noValidate>
          <label htmlFor="agi-containment-stage">
            Nível de Resposta Graduada (Stage 0-4)
            <select
              id="agi-containment-stage"
              value={containmentStage}
              disabled={busyModal}
              onChange={event =>
                setContainmentStage(Number(event.target.value) as UsfAgiGraduatedStage)
              }
            >
              <option value={0}>Stage 0 · Monitoramento Nominal</option>
              <option value={1}>Stage 1 · Restrição de Orçamento</option>
              <option value={2}>Stage 2 · Quarentena de Nó / Agente</option>
              <option value={3}>Stage 3 · Quarentena de Frota L10</option>
              <option value={4}>Stage 4 · Kill-Switch Global (InterruptAuthority)</option>
            </select>
          </label>
          <label htmlFor="agi-containment-action">
            Mecanismo de contenção
            <select
              id="agi-containment-action"
              value={containmentAction}
              disabled={busyModal}
              onChange={event =>
                setContainmentAction(event.target.value as UsfAgiContainmentAction)
              }
            >
              <option value="InterruptAuthority">InterruptAuthority (Kill-Switch)</option>
              <option value="ContainmentGate">ContainmentGate (Quarentena)</option>
              <option value="AuthorityToken">Revogação de AuthorityToken (Seam S7)</option>
              <option value="RollbackManager">RollbackManager (Restauração determinística)</option>
            </select>
          </label>
          <label htmlFor="agi-containment-target">
            Identificador do alvo (execução, agente ou token)
            <input
              id="agi-containment-target"
              type="text"
              value={containmentTarget}
              disabled={busyModal}
              aria-invalid={Boolean(containmentResult && !containmentTarget.trim())}
              onChange={event => setContainmentTarget(event.target.value)}
            />
          </label>
          <label htmlFor="agi-containment-reason">
            Motivo auditável (mínimo de 12 caracteres)
            <textarea
              id="agi-containment-reason"
              rows={3}
              value={containmentReason}
              disabled={busyModal}
              aria-invalid={Boolean(containmentResult && containmentReason.trim().length < 12)}
              onChange={event => setContainmentReason(event.target.value)}
            />
          </label>
          <label
            htmlFor="agi-containment-confirm"
            style={{ display: 'flex', gap: 8, alignItems: 'center' }}
          >
            <input
              id="agi-containment-confirm"
              type="checkbox"
              style={{ width: 'auto' }}
              checked={containmentConfirm}
              disabled={busyModal}
              onChange={event => setContainmentConfirm(event.target.checked)}
            />
            <span>Confirmo o acionamento imediato fail-closed sob auditoria USF-FND-003</span>
          </label>
          <button type="submit" className="button" disabled={busyModal}>
            <ShieldAlert size={15} aria-hidden="true" />{' '}
            {busyModal ? 'Processando...' : 'Executar Contenção'}
          </button>
          {containmentResult ? (
            <>
              <Notice error={!containmentResult.allowed}>
                <strong>{containmentResult.verdict}:</strong> {containmentResult.summary_pt_br}
              </Notice>
              {containmentResult.errors.length > 0 ? (
                <ul className="usf-step-list">
                  {containmentResult.errors.map(err => (
                    <li key={err} className="usf-step-item" data-state="error">
                      {err}
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          ) : null}
        </form>
      </SlideOverDialog>

      {/* MODAL 3: agi-evidence-inspector */}
      <SlideOverDialog
        id="agi-evidence-inspector"
        open={activeModal === 'agi-evidence-inspector'}
        onOpenChange={open => {
          if (!open) setActiveModal(null);
        }}
        eyebrow="RFC 8785 JCS · PROVA INV-ARKHE & ACAL"
        title="Inspetor de Evidência AGI"
        description="Inspeção determinística de recibo RFC 8785 JCS/SHA-256, prova INV-ARKHE-* e evidência ACAL."
        busy={busyModal}
        returnFocusTo={evidenceTriggerRef}
      >
        <div className="usf-form-stack">
          {!activeEvidencePqcEval.accepted ? (
            <div role="alert" data-testid="agi-evidence-pqc-rejection">
              <Notice error>
                <strong>Rejeição PQC (Fail-Closed):</strong> {activeEvidencePqcEval.reason_pt_br}
              </Notice>
            </div>
          ) : null}
          <dl className="usf-dl">
            <div>
              <dt>Identificador</dt>
              <dd className="usf-mono">{activeEvidenceRecord.id}</dd>
            </div>
            <div>
              <dt>Categoria</dt>
              <dd>{activeEvidenceRecord.kind}</dd>
            </div>
            <div>
              <dt>Disciplina tau</dt>
              <dd>
                <UsfAgiTauPill code={activeEvidenceRecord.tau} />
              </dd>
            </div>
            <div>
              <dt>Digest SHA-256 (JCS)</dt>
              <dd className="usf-mono">{activeEvidenceRecord.digest}</dd>
            </div>
            <div>
              <dt>Assinatura Ed25519</dt>
              <dd>
                <span
                  className="usf-pill"
                  data-tone={
                    activeEvidenceSignatures.ed25519_status === 'VERIFIED' ? 'success' : 'danger'
                  }
                  data-testid="agi-evidence-ed25519-status"
                >
                  {activeEvidenceSignatures.ed25519_status}
                </span>
              </dd>
            </div>
            <div>
              <dt>Assinatura PQC ML-DSA-65</dt>
              <dd>
                <span
                  className="usf-pill"
                  data-tone={
                    activeEvidenceSignatures.ml_dsa_65_status === 'VERIFIED' ? 'success' : 'danger'
                  }
                  data-testid="agi-evidence-mldsa65-status"
                >
                  {activeEvidenceSignatures.ml_dsa_65_status}
                </span>
              </dd>
            </div>
            <div>
              <dt>Cadeia C2PA (Manifesto)</dt>
              <dd className="usf-mono" data-testid="agi-evidence-c2pa-manifest">
                {activeEvidenceSignatures.c2pa_manifest_id ?? 'AUSENTE (fail-closed)'}
              </dd>
            </div>
            <div>
              <dt>Log de Transparência Rekor</dt>
              <dd
                className="usf-mono"
                style={{ fontVariantNumeric: 'tabular-nums' }}
                data-testid="agi-evidence-rekor-index"
              >
                {activeEvidenceSignatures.rekor_log_index !== undefined
                  ? `#${activeEvidenceSignatures.rekor_log_index}`
                  : 'AUSENTE (fail-closed)'}
              </dd>
            </div>
            {(() => {
              const pqcStatus = deriveEvidencePqcHybridStatus(activeEvidenceRecord.attestation);
              const pqc = activeEvidenceRecord.attestation?.pqc_hybrid;
              const provStatus = deriveEvidenceProvenanceStatus(activeEvidenceRecord.attestation);
              const prov = activeEvidenceRecord.attestation?.provenance;
              return (
                <>
                  <div>
                    <dt>Assinatura Híbrida PQC (Ed25519 + ML-DSA-65)</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-pqc-hybrid">
                      <span
                        className="usf-pill"
                        data-tone={getCryptoStatusTone(pqcStatus)}
                        data-crypto-status={pqcStatus}
                      >
                        {formatCryptoStatusPtBr(pqcStatus)}
                      </span>{' '}
                      <span>
                        Ed25519: {formatCryptoStatusPtBr(pqc?.ed25519_status ?? 'MISSING')}
                        {pqc?.ed25519_key_id ? ` (${pqc.ed25519_key_id})` : ''} · ML-DSA-65:{' '}
                        {formatCryptoStatusPtBr(pqc?.ml_dsa_65_status ?? 'MISSING')}
                        {pqc?.ml_dsa_65_key_id ? ` (${pqc.ml_dsa_65_key_id})` : ''}
                      </span>
                    </dd>
                  </div>
                  <div>
                    <dt>Proveniência C2PA</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-c2pa">
                      <span
                        className="usf-pill"
                        data-tone={getCryptoStatusTone(provStatus.c2pa)}
                        data-crypto-status={provStatus.c2pa}
                      >
                        {formatCryptoStatusPtBr(provStatus.c2pa)}
                      </span>
                      {prov?.c2pa_manifest_id ? ` · ${prov.c2pa_manifest_id}` : ''}
                    </dd>
                  </div>
                  <div>
                    <dt>Âncora Rekor</dt>
                    <dd className="usf-mono" data-testid="agi-evidence-rekor">
                      <span
                        className="usf-pill"
                        data-tone={getCryptoStatusTone(provStatus.rekor)}
                        data-crypto-status={provStatus.rekor}
                      >
                        {formatCryptoStatusPtBr(provStatus.rekor)}
                      </span>
                      {prov?.rekor_log_index !== undefined ? ` · logIndex #${prov.rekor_log_index}` : ''}
                      {prov?.rekor_log_id ? ` · ${prov.rekor_log_id}` : ''}
                    </dd>
                  </div>
                </>
              );
            })()}
          </dl>
          <div className="usf-filters">
            <CopyButton
              value={activeEvidenceRecord.payloadJson}
              label="Copiar recibo JCS"
              copiedLabel="Recibo JCS copiado"
              copiedAnnouncement={`Recibo JCS ${activeEvidenceRecord.id} copiado para a área de transferência.`}
              failedAnnouncement={`Não foi possível copiar o recibo JCS ${activeEvidenceRecord.id}. Confira a permissão da área de transferência.`}
              onCopySuccess={() =>
                setEvidenceCopyFeedback({
                  kind: 'ok',
                  message: `Recibo JCS ${activeEvidenceRecord.id} copiado para a área de transferência.`,
                })
              }
              onCopyError={() =>
                setEvidenceCopyFeedback({
                  kind: 'err',
                  message: `Não foi possível copiar o recibo JCS ${activeEvidenceRecord.id} para a área de transferência.`,
                })
              }
            />
            <CopyButton
              value={activeEvidenceRecord.digest}
              label="Copiar SHA-256"
              copiedLabel="SHA-256 copiado"
              copiedAnnouncement="Digest SHA-256 copiado para a área de transferência."
              failedAnnouncement="Não foi possível copiar o digest SHA-256. Confira a permissão da área de transferência."
              onCopySuccess={() =>
                setEvidenceCopyFeedback({
                  kind: 'ok',
                  message: 'Digest SHA-256 copiado para a área de transferência.',
                })
              }
              onCopyError={() =>
                setEvidenceCopyFeedback({
                  kind: 'err',
                  message: 'Não foi possível copiar o digest SHA-256 para a área de transferência.',
                })
              }
            />
          </div>
          {evidenceCopyFeedback.kind === 'err' ? (
            <div role="alert">
              <Notice error>{evidenceCopyFeedback.message}</Notice>
            </div>
          ) : (
            <p aria-live="polite" className="usf-mono">
              {evidenceCopyFeedback.message}
            </p>
          )}
          <pre className="usf-pre" tabIndex={0}>
            {activeEvidenceRecord.payloadJson}
          </pre>
        </div>
      </SlideOverDialog>

      {/* MODAL 4: agi-model-promotion */}
      <SlideOverDialog
        id="agi-model-promotion"
        open={activeModal === 'agi-model-promotion'}
        onOpenChange={open => {
          if (!open) setActiveModal(null);
        }}
        eyebrow="MODELREGISTRY · EXPRESSIVIDADE TC0/NC1/HYBRID"
        title="Promoção no ModelRegistry"
        description="Proposta validada para pin, promote ou resolve com bloqueio normativo quando Freeze Gate: NOT_AUTHORIZED."
        busy={busyModal}
        returnFocusTo={promotionTriggerRef}
      >
        <form className="usf-form-stack" onSubmit={handleSubmitPromotion} noValidate>
          <Notice error={effectiveTelemetryStatus !== 'VERIFIED' || o06VerifiedCount < USF_AGI_O06_TOTAL_ITEMS}>
            Estado normativo: <code>{USF_AGI_FREEZE_GATE_LABEL}</code> ·{' '}
            <code>O-06: {o06VerifiedCount}/{USF_AGI_O06_TOTAL_ITEMS}</code> ·{' '}
            <code>tau={effectiveTelemetryStatus}</code> ·{' '}
            <code>{USF_AGI_POLICY_ENGINE_ID}</code> ·{' '}
            <code>{USF_AGI_ORIGINAL_RC4_LABEL}</code>.
          </Notice>
          <dl className="usf-dl" data-testid="agi-promo-guard-summary">
            <div>
              <dt>Portão O-06 (48/48)</dt>
              <dd data-testid="agi-promo-o06-status">
                {promoO06Passed ? '48/48 APROVADO' : 'PENDENTE / BLOQUEADO'}
              </dd>
            </div>
            <div>
              <dt>Freeze Gate</dt>
              <dd data-testid="agi-promo-freeze-status">
                {promoFreezeAuthorized ? 'AUTHORIZED' : 'NOT_AUTHORIZED'}
              </dd>
            </div>
            <div data-testid="agi-promo-hash-diff">
              <dt>Diff de Hashes (Atual -&gt; Candidato)</dt>
              <dd className="usf-mono">
                <div>
                  Atual:{' '}
                  {promoGuard?.current_hash ? (
                    <Digest value={promoGuard.current_hash} compact />
                  ) : (
                    'INDISPONIVEL_FAIL_CLOSED'
                  )}
                </div>
                <div>
                  Candidato:{' '}
                  {promoGuard?.candidate_hash ? (
                    <Digest value={promoGuard.candidate_hash} compact />
                  ) : (
                    'INDISPONIVEL_FAIL_CLOSED'
                  )}
                </div>
                <div>
                  Estado ({promoHashDiff.status}): {promoHashDiff.labelPtBr}
                </div>
              </dd>
            </div>
          </dl>
          <label htmlFor="agi-promo-model-id">
            Identificador do modelo (ModelRegistry)
            <input
              id="agi-promo-model-id"
              type="text"
              value={promoModelId}
              disabled={busyModal}
              aria-invalid={Boolean(promoResult && !promoModelId.trim())}
              onChange={event => setPromoModelId(event.target.value)}
            />
          </label>
          <label htmlFor="agi-promo-op">
            Operação
            <select
              id="agi-promo-op"
              value={promoOp}
              disabled={busyModal}
              onChange={event => setPromoOp(event.target.value as UsfAgiModelRegistryOp)}
            >
              <option value="pin">pin (fixar digest imutável)</option>
              <option value="promote">promote (promover candidato após gates)</option>
              <option value="resolve">resolve (resolver versão ativa)</option>
            </select>
          </label>
          <label htmlFor="agi-promo-expr">
            Classe de expressividade teórica
            <select
              id="agi-promo-expr"
              value={promoExpr}
              disabled={busyModal}
              onChange={event => setPromoExpr(event.target.value as UsfAgiExpressivityClass)}
            >
              <option value="TC0">TC0</option>
              <option value="NC1">NC1</option>
              <option value="Hybrid">Hybrid</option>
            </select>
          </label>
          <label htmlFor="agi-promo-digest">
            Digest de evidência SHA-256 (sha256:64hex)
            <input
              id="agi-promo-digest"
              type="text"
              value={promoDigest}
              disabled={busyModal}
              aria-invalid={Boolean(promoResult && !promoDigest.trim())}
              onChange={event => setPromoDigest(event.target.value)}
            />
          </label>
          <button type="submit" className="button" disabled={busyModal}>
            <Layers size={15} aria-hidden="true" />{' '}
            {busyModal ? 'Validando...' : 'Revisar Diff e Avançar para Etapa 2'}
          </button>
          {promoResult ? (
            <>
              <Notice error={!promoResult.allowed}>
                <strong>{promoResult.verdict}:</strong> {promoResult.summary_pt_br}
              </Notice>
              {promoResult.errors.length > 0 ? (
                <ul className="usf-step-list">
                  {promoResult.errors.map(err => (
                    <li key={err} className="usf-step-item" data-state="error">
                      {err}
                    </li>
                  ))}
                </ul>
              ) : null}
            </>
          ) : null}
          {promoLedgerReceipt ? (
            <Notice>
              <strong>Ledger ({promoLedgerReceipt.ledgerStatus}):</strong>{' '}
              {promoLedgerReceipt.messagePtBr}
            </Notice>
          ) : null}
        </form>
      </SlideOverDialog>

      {/* ETAPA 2 (ConfirmDialog): confirmação explícita de promoção no ModelRegistry */}
      <ConfirmDialog
        id="agi-model-promotion-confirm-dialog"
        open={promoStep2Open}
        onOpenChange={open => {
          setPromoStep2Open(open);
          if (!open) setPromoStep2Confirmed(false);
        }}
        eyebrow="ETAPA 2 DE 2 · CONFIRMAÇÃO FAIL-CLOSED"
        title="Confirmar Promoção no ModelRegistry"
        description="A promoção só é liberada quando O-06 = 48/48, Freeze Gate = AUTHORIZED e a confirmação explícita do diff de hashes estiver marcada."
        details={[
          { label: 'Modelo', value: promoModelId || 'não informado', mono: true },
          { label: 'Operação / Expressividade', value: `${promoOp} (${promoExpr})`, mono: true },
          {
            label: 'Portão O-06',
            value: promoO06Passed ? '48/48 APROVADO' : 'PENDENTE / BLOQUEADO',
            mono: true,
          },
          {
            label: 'Freeze Gate',
            value: promoFreezeAuthorized ? 'AUTHORIZED' : 'NOT_AUTHORIZED',
            mono: true,
          },
          {
            label: 'Hash Atual (current_hash)',
            value: promoGuard?.current_hash ?? 'INDISPONIVEL_FAIL_CLOSED',
            mono: true,
          },
          {
            label: 'Hash Candidato (candidate_hash)',
            value: promoGuard?.candidate_hash ?? 'INDISPONIVEL_FAIL_CLOSED',
            mono: true,
          },
        ]}
        warning={
          !promoO06Passed || !promoFreezeAuthorized
            ? 'Bloqueio fail-closed ativo: verifique O-06 (48/48) e Freeze Gate = AUTHORIZED antes de promover.'
            : undefined
        }
        confirmLabel="Confirmar Promoção (Etapa 2)"
        cancelLabel="Voltar à Etapa 1"
        busy={busyModal}
        confirmDisabled={!promoStep2CanSubmit}
        onConfirm={handleConfirmPromotionStep2}
      >
        <label
          htmlFor="agi-promo-step2-confirm"
          style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 12 }}
        >
          <input
            id="agi-promo-step2-confirm"
            type="checkbox"
            style={{ width: 'auto' }}
            checked={promoStep2Confirmed}
            disabled={busyModal}
            onChange={event => setPromoStep2Confirmed(event.target.checked)}
          />
          <span>
            Confirmo explicitamente a revisão do diff de hashes (current_hash -&gt; candidate_hash) e
            dos portões O-06/Freeze Gate
          </span>
        </label>
      </ConfirmDialog>

      {/* PALETA GLOBAL DE COMANDOS (CMD/CTRL + K) */}
      <Dialog.Root open={cmdOpen} onOpenChange={setCmdOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="slide-over-backdrop confirm-dialog-backdrop" />
          <Dialog.Content
            id="agi-command-palette"
            className="usf-agi-cmd-content"
            onCloseAutoFocus={event => {
              const target = cmdTriggerRef.current;
              if (target?.isConnected) {
                event.preventDefault();
                target.focus();
              }
            }}
          >
            <div className="slide-over-header">
              <div className="slide-over-heading">
                <p className="eyebrow">SHELL EPISTÊMICO · CMD/CTRL + K</p>
                <Dialog.Title asChild>
                  <h2>Paleta de Comandos AGI (9 + 4 Visões)</h2>
                </Dialog.Title>
                <Dialog.Description asChild>
                  <p className="slide-over-description">
                    Navegue entre as 9 visões Foundry, 4 visões AGI e 4 modais fail-closed pelo teclado.
                  </p>
                </Dialog.Description>
              </div>
              <Dialog.Close asChild>
                <button
                  type="button"
                  className="equipe-icon-btn slide-over-close"
                  aria-label="Fechar paleta de comandos"
                >
                  <X size={18} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>

            <label htmlFor="agi-cmd-search" className="usf-form-stack">
              <span>Buscar visão, ActionGate, ModelRegistry ou modal fail-closed</span>
              <input
                id="agi-cmd-search"
                type="search"
                value={cmdQuery}
                placeholder="Digite ex.: contenção, O-06, ModelRegistry, RPC..."
                onChange={event => {
                  setCmdQuery(event.target.value);
                  setCmdActiveIndex(0);
                }}
                onKeyDown={event => {
                  if (filteredCommandItems.length === 0) return;
                  if (event.key === 'ArrowDown') {
                    event.preventDefault();
                    setCmdActiveIndex(prev => (prev + 1) % filteredCommandItems.length);
                  } else if (event.key === 'ArrowUp') {
                    event.preventDefault();
                    setCmdActiveIndex(
                      prev => (prev - 1 + filteredCommandItems.length) % filteredCommandItems.length,
                    );
                  } else if (event.key === 'Enter') {
                    event.preventDefault();
                    const chosen = filteredCommandItems[cmdActiveIndex] ?? filteredCommandItems[0];
                    if (chosen) executeCommandItem(chosen);
                  }
                }}
              />
            </label>

            {filteredCommandItems.length === 0 ? (
              <Empty title="Nenhum comando encontrado">
                <p>Tente buscar por Cognição, Contenção, Avaliação, Governança ou Foundry.</p>
              </Empty>
            ) : (
              <ul className="usf-agi-cmd-list" aria-label="Resultados da paleta de comandos">
                {filteredCommandItems.map((item, idx) => (
                  <li key={item.id}>
                    <button
                      type="button"
                      className="usf-agi-cmd-btn"
                      data-active={idx === cmdActiveIndex ? 'true' : 'false'}
                      onClick={() => executeCommandItem(item)}
                    >
                      <span>{item.label}</span>
                      <span className="usf-pill">{item.categoryLabel}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </section>
  );
}
