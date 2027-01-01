'use client';

import { useMemo, useRef, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import {
  Download,
  FileSearch,
  Layers,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { triggerBlobDownload } from '@arkhe/offline-web-policy/blob-download';
import {
  buildAgiJcsExportPayload,
  canonicalizeUsfAgiJcs,
  defaultUsfAgiNormativeGates,
  deriveEvidencePqcHybridStatus,
  deriveEvidenceProvenanceStatus,
  evaluateEvidenceSignaturesFailClosed,
  filterAgiItems,
  isUsfAgiTelemetryVerified,
  mapUsfAgiTauToCanonical,
  SCHEMA_USF_AGI_TELEMETRY_V2,
  USF_AGI_AUDIT_EPISTEMIC_BANNER,
  USF_AGI_CHECKLIST_O06_TOTAL_ITEMS,
  USF_AGI_FREEZE_GATE_LABEL,
  USF_AGI_FREEZE_GATE_STATUS,
  USF_AGI_FRESHNESS_LABELS_PT_BR,
  USF_AGI_NO_SECURITY_AUTHORITY,
  USF_AGI_ORIGINAL_RC4_LABEL,
  USF_AGI_POLICY_ENGINE_ID,
  USF_AGI_VIEWS,
  validateAgiContainmentControl,
  validateAgiDispatchAction,
  validateAgiModelPromotion,
  type AuditChecklistVerdict,
  type AuditEvidenceSignaturesV1,
  type EvidenceItem,
  type UsfAgiContainmentAction,
  type UsfAgiCryptoStatus,
  type UsfAgiExpressivityClass,
  type UsfAgiModalId,
  type UsfAgiModalValidationResult,
  type UsfAgiModelRegistryOp,
  type UsfAgiTauLabel,
  type UsfAgiTelemetryEvaluation,
  type UsfAgiViewId,
} from '@/lib/usf-agi-contract';
import {
  resolveUsfConnectivityTauState,
  type UsfP7RepositorySnapshot,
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
}: UsfAgiStudioProps) {
  const [activeView, setActiveView] = useState<UsfAgiViewId>('cognition');
  const [activeModal, setActiveModal] = useState<UsfAgiModalId | null>(null);
  const [busyModal, setBusyModal] = useState(false);
  const [liveMessage, setLiveMessage] = useState('');
  const [agiExportFeedback, setAgiExportFeedback] = useState<AgiExportFeedback>(null);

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

  // Estado do modal 2: agi-containment-control
  const [containmentAction, setContainmentAction] =
    useState<UsfAgiContainmentAction>('InterruptAuthority');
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

  const verified = isUsfAgiTelemetryVerified(agiTelemetry) ? agiTelemetry : null;
  const telemetryStatus = agiTelemetry?.status ?? 'MISSING';
  const telemetryLabel =
    agiTelemetry?.status_label_pt_br ?? USF_AGI_FRESHNESS_LABELS_PT_BR.MISSING;
  const agiConnectivityTau = useMemo(
    () => resolveUsfConnectivityTauState(isOnline, telemetryStatus),
    [isOnline, telemetryStatus],
  );
  const effectiveTelemetryStatus = agiConnectivityTau.degradedToHold
    ? ('HOLD' as const)
    : telemetryStatus;
  const effectiveTelemetryLabel = agiConnectivityTau.degradedToHold
    ? `HOLD (${agiConnectivityTau.reasonCode})`
    : telemetryLabel;
  const effectiveTau = (tau: UsfAgiTauLabel): UsfAgiTauLabel =>
    agiConnectivityTau.degradedToHold && tau === 'VERIFIED' ? 'HOLD' : tau;

  const asmItems = verified ? verified.snapshot.cognition.asm_invariants : [];
  const dreamRsi = verified ? (verified.snapshot.cognition.dream_rsi_cycles[0] ?? null) : null;
  const actionGates = verified ? verified.snapshot.execution.action_gates : [];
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
        gate => `${gate.gate_id} ${gate.name} ${gate.decision} ${gate.summary_pt_br}`,
      ),
    [actionGates, gateQuery],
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
      });
      setDispatchResult(result);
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
        : 4;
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
        : 4;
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
      });
      setPromoResult(result);
      setLiveMessage(result.summary_pt_br);
      if (result.allowed) {
        setPromoStep2Open(false);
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

      <div className="usf-toolbar">
        <div>
          <h2>USF P7 · AGI Studio (Sub-hub Operacional Fail-Closed)</h2>
          <p>
            Visões operacionais de Cognição (ASM/Dream-RSI/ACAL), Contenção Fail-Closed
            (ActionGate G1-G4/SafetyPlane), Avaliação F1-F6/Provas Formais (Lean 4/WASM) e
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
              <small>ActionGate G1-G4</small>
              <strong>
                {verified
                  ? `${verified.summary.passed_action_gates} / ${verified.summary.total_action_gates} PASS`
                  : 'REJECTED_INDETERMINATE'}
              </strong>
              <span>Fallback fail-closed obrigatório</span>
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

          <div className="usf-toolbar">
            <div className="usf-filters">
              <SearchFilterField
                value={gateQuery}
                onChange={setGateQuery}
                ariaLabel="Filtrar portões ActionGate G1-G4"
                placeholder="Buscar portão G1-G4..."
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

          {filteredGates.length === 0 ? (
            <Empty title="Nenhum portão ActionGate G1-G4 verificado">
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
              <table className="usf-table">
                <thead>
                  <tr>
                    <th scope="col">Portão</th>
                    <th scope="col">Descrição</th>
                    <th scope="col">Veredito</th>
                    <th scope="col">Digest</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGates.map(gate => (
                    <tr key={gate.gate_id}>
                      <td className="usf-mono">{gate.gate_id}</td>
                      <td>
                        <strong>{gate.name}</strong>
                        <div>
                          <small>{gate.summary_pt_br}</small>
                        </div>
                      </td>
                      <td>
                        <span
                          className="usf-pill"
                          data-tone={gate.decision === 'ALLOW' ? 'success' : 'danger'}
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

      <AgiP2pFabricPanel
        isOnline={isOnline}
        freezeGateStatus={repositorySnapshot?.freeze_gate ?? USF_AGI_FREEZE_GATE_STATUS}
        passedActionGates={actionGates
          .filter(gate => gate.decision === 'ALLOW')
          .map(gate => gate.gate_id)}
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
        eyebrow="ACTIONGATE G1-G4 · SAFETYPLANE"
        title="Despachar Ação AGI"
        description="Validação fail-closed de escopo, orçamento SafetyPlane, consent_scope LGPD/PII e portões G1-G4."
        busy={busyModal}
        returnFocusTo={dispatchTriggerRef}
      >
        <form className="usf-form-stack" onSubmit={handleSubmitDispatch} noValidate>
          <Notice>
            Portão ativo: <code>{USF_AGI_FREEZE_GATE_LABEL}</code> ·{' '}
            <code>{USF_AGI_NO_SECURITY_AUTHORITY}</code> · mediação{' '}
            <code>{USF_AGI_POLICY_ENGINE_ID}</code>.
          </Notice>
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
        description="Confirmação explícita com motivo auditável obrigatório para InterruptAuthority, ContainmentGate, AuthorityToken ou RollbackManager."
        busy={busyModal}
        returnFocusTo={containmentTriggerRef}
      >
        <form className="usf-form-stack" onSubmit={handleSubmitContainment} noValidate>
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
          <Notice>
            Estado normativo: <code>{USF_AGI_FREEZE_GATE_LABEL}</code> ·{' '}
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
    </section>
  );
}
