/**
 * Contratos tipados canônicos (`usf.telemetry.agi-studio.v2`), catálogos normativos e avaliação
 * fail-closed do sub-hub AGI no USF P7 · Unified Studio (`/usf`).
 *
 * Schema SSOT unificado com `schemas/usf/usf.telemetry.agi-studio.v2.schema.json` e
 * `arkhe/arkhe-ui/src/app/usf-agi-model.ts`.
 *
 * Princípio normativo: Sem autoridade de segurança. Toda decisão de política
 * e congelamento é atribuída exclusivamente a `USF-FND-003`.
 */

import type { Tau } from '@arkhe/ui';
import {
  isPlaceholderSha256Digest,
  isValidCanonicalSha256Digest,
} from './sha256-digest-guard.mjs';

export {
  isPlaceholderSha256Digest,
  isValidCanonicalSha256Digest as isNonPlaceholderSha256Digest,
};

export const SCHEMA_USF_AGI_TELEMETRY_V2 = 'usf.telemetry.agi-studio.v2' as const;
export const USF_AGI_CHECKLIST_O06_SCHEMA = 'usf.agi-checklist-48-o06.v1' as const;
export const USF_AGI_CHECKLIST_O06_TOTAL_ITEMS = 48 as const;
export const USF_AGI_NO_SECURITY_AUTHORITY = 'Sem autoridade de segurança' as const;
export const USF_AGI_POLICY_ENGINE_ID = 'USF-FND-003' as const;
export const USF_AGI_FREEZE_GATE_STATUS = 'NOT_AUTHORIZED' as const;
export const USF_AGI_FREEZE_GATE_LABEL = 'Freeze Gate: NOT_AUTHORIZED' as const;
export const USF_AGI_ORIGINAL_RC4_STATUS = 'NOT_RECOVERED' as const;
export const USF_AGI_ORIGINAL_RC4_LABEL = 'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED' as const;
export const USF_AGI_MAX_AGE_LIMIT_SECONDS = 86_400 as const;
export const USF_AGI_O06_REQUIRED_COUNT = 48 as const;
export const USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED = 0.85 as const;
export const USF_AGI_MAX_ECE_VERIFIED = 0.05 as const;
export const USF_AGI_MAX_BRIER_VERIFIED = 0.15 as const;
export const USF_AGI_L10_QUORUM_REQUIRED = 4 as const;
export const USF_AGI_L10_QUORUM_TOTAL = 7 as const;
export const USF_AGI_CLAIM_SEPARATION_LABEL = 'Simulação ≠ Autoridade ≠ AGI Demonstrada' as const;
export const USF_AGI_BROWSER_NODE_LABEL = 'Browser Node · Somente Saída' as const;
export const USF_AGI_SIGNATURE_PROFILE = 'Ed25519 + ML-DSA-65' as const;
export const USF_AGI_O06_TOTAL_ITEMS = 48 as const;
export const USF_AGI_AGITB_SIGNAL_COUNT = 12 as const;
export const USF_AGI_XU_TGR_MIN_VERIFIED_SCORE = 0.85 as const;
export const USF_AGI_AUDIT_EPISTEMIC_BANNER =
  'Simulação ≠ Autoridade ≠ AGI Demonstrada' as const;

// Códigos canônicos literais de P2 unificados no runtime (P4-R5)
export const P2_CANONICAL_ERROR_CODES = Object.freeze({
  BYPASS_ATTEMPT_DENIED: 'BYPASS_ATTEMPT_DENIED',
  TARGET_AUTH_REJECTED: 'TARGET_AUTH_REJECTED',
  REVOKED_AT_USE: 'REVOKED_AT_USE',
  ECON_ISOLATION_VIOLATION: 'ECON_ISOLATION_VIOLATION',
  LEDGER_PERSISTENCE_FAILURE: 'LEDGER_PERSISTENCE_FAILURE',
} as const);

export const P2_CANONICAL_ERROR_CODE_LIST = Object.freeze([
  P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
  P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
  P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE,
  P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION,
  P2_CANONICAL_ERROR_CODES.LEDGER_PERSISTENCE_FAILURE,
] as const);

export type P2CanonicalErrorCode =
  (typeof P2_CANONICAL_ERROR_CODES)[keyof typeof P2_CANONICAL_ERROR_CODES];

export type P2FailClosedErrorEnvelope = {
  readonly code: P2CanonicalErrorCode;
  readonly fail_closed: true;
  readonly reason_pt_br: string;
};

export function isP2CanonicalErrorCode(value: unknown): value is P2CanonicalErrorCode {
  return (
    typeof value === 'string' &&
    (P2_CANONICAL_ERROR_CODE_LIST as readonly string[]).includes(value)
  );
}

export type P2FailClosedViolationKind =
  | 'bypass_attempt'
  | 'target_auth_rejected'
  | 'revoked_at_use'
  | 'econ_isolation_violation'
  | 'ledger_persistence_failure';

/**
 * Mapeia determinística e exaustivamente uma falha fail-closed de runtime para o
 * envelope canônico P2 correspondente (`P4-R5`).
 */
export function classifyP2FailClosedError(
  kind: P2FailClosedViolationKind,
  reasonPtBr: string,
): P2FailClosedErrorEnvelope {
  let code: P2CanonicalErrorCode;
  switch (kind) {
    case 'bypass_attempt':
      code = P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED;
      break;
    case 'target_auth_rejected':
      code = P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED;
      break;
    case 'revoked_at_use':
      code = P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE;
      break;
    case 'econ_isolation_violation':
      code = P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION;
      break;
    case 'ledger_persistence_failure':
      code = P2_CANONICAL_ERROR_CODES.LEDGER_PERSISTENCE_FAILURE;
      break;
  }
  const normalizedReason = reasonPtBr.trim().length > 0 ? reasonPtBr.trim() : code;
  return Object.freeze({
    code,
    fail_closed: true,
    reason_pt_br: normalizedReason.includes(code)
      ? normalizedReason
      : `${code}: ${normalizedReason}`,
  });
}

// Isolamento econômico fail-closed (FC-07 / ADV-SA-09: ECON -.-> V4)
export const ECON_ISOLATION_TAG = 'RESOURCE_PROVISIONING_ONLY' as const;
export const ECON_ISOLATION_REQUIRED_VOTE_WEIGHT = 0 as const;
export const ECON_ISOLATION_VIOLATION_CODE =
  P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION;
export const ECON_BILLING_ORIGIN_LOOP = 'vuRjRlhmN9M' as const;

export type UsfAgiEconomicOrigin = 'vuRjRlhmN9M' | 'billing' | 'stake_payment' | 'depin_job';

export type UsfAgiGovernanceTargetSurface =
  | 'L7_GUARDIAN_TRIUMVIRATE'
  | 'L10_QUORUM'
  | 'MODEL_REGISTRY';

export type UsfAgiEconomicPayload = {
  readonly origin: UsfAgiEconomicOrigin | string;
  readonly source_ref?: string;
  readonly isolation_tag?: string | null;
  readonly vote_weight?: number;
  readonly target_surface?: UsfAgiGovernanceTargetSurface | null;
  readonly requested_governance_influence?: boolean;
};

export type UsfAgiEconomicIsolationEvaluation = {
  readonly allowed: boolean;
  readonly verdict: 'ALLOWED_PROVISIONING_ONLY' | 'BLOCKED_FAIL_CLOSED';
  readonly error_code: typeof ECON_ISOLATION_VIOLATION_CODE | null;
  readonly isolation_tag: typeof ECON_ISOLATION_TAG;
  readonly effective_vote_weight: typeof ECON_ISOLATION_REQUIRED_VOTE_WEIGHT;
  readonly target_surface: UsfAgiGovernanceTargetSurface | null;
  readonly reason_pt_br: string;
};

export type UsfAgiEpistemicTau = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'MISSING' | 'INVALID';

export type UsfAgiComposerRuntimeId = 'bitllm_local' | 'arkhe_os' | 'agievm_replay';
export type UsfAgiComposerMode = 'query' | 'code' | 'jcs_evidence';
export type UsfAgiSplitArtifactTab = 'lean_wasm' | 'model_diff' | 'acal_ablation';
export type UsfAgiGraduatedStage = 0 | 1 | 2 | 3 | 4;

export type UsfAgiComposerRuntimeOption = {
  readonly id: UsfAgiComposerRuntimeId;
  readonly label: string;
  readonly endpoint: string;
  readonly scopeNote: string;
};

export type UsfAgiCitation = {
  readonly id: string;
  readonly label: string;
  readonly sourceRef: string;
  readonly jcsSha256: string;
  readonly signatureProfile: typeof USF_AGI_SIGNATURE_PROFILE;
  readonly c2paRekorRef: string;
  readonly verified: boolean;
};

export type UsfAgiDpgS1Event = {
  readonly id: string;
  readonly timestampUtc: string;
  readonly runtime: UsfAgiComposerRuntimeId;
  readonly verdict: 'GROUNDED' | 'REJECTED_UNGROUNDED';
  readonly reasonPtBr: string;
  readonly citationCount: number;
  readonly claimExcerpt: string;
};

export type UsfAgiWormGraphNode = {
  readonly id: string;
  readonly kind: 'RECEIPT' | 'NEG' | 'POLICY' | 'PROOF';
  readonly label: string;
  readonly timestampUtc: string;
  readonly jcsSha256: string;
  readonly tau: UsfAgiEpistemicTau;
  readonly summaryPtBr: string;
};

export type UsfAgiFunnelGateId = 'G0' | 'G1' | 'G2' | 'G3' | 'G4' | 'G5' | 'G_FAIL';

export type UsfAgiFunnelStep = {
  readonly gateId: UsfAgiFunnelGateId;
  readonly label: string;
  readonly mechanism: string;
  readonly verdict: 'PASS' | 'HOLD' | 'BLOCKED';
  readonly blockingReasonPtBr: string | null;
  readonly evidenceDigest: string | null;
};

export type UsfAgiSandboxTelemetry = {
  readonly engine: 'Virtax / Firecracker';
  readonly isolationState: 'ENFORCED' | 'HOLD' | 'QUARANTINED';
  readonly activeMicroVms: number;
  readonly lastSnapshotCheckpoint: string;
  readonly rollbackReady: boolean;
  readonly notePtBr: string;
};

export type UsfAgiO06ChecklistItem = {
  readonly id: string;
  readonly domain: 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6';
  readonly title: string;
  readonly status: 'VERIFIED' | 'HOLD';
  readonly evidenceDigest: string | null;
};

export type UsfAgiAgitbSignal = {
  readonly id: string;
  readonly name: string;
  readonly category: string;
  readonly status: UsfAgiEpistemicTau;
  readonly notePtBr: string;
};

export type UsfAgiXuTgrMonitor = {
  readonly status: UsfAgiEpistemicTau;
  readonly driftScore: number | null;
  readonly uncertaintyScore: number | null;
  readonly threshold: number;
  readonly notePtBr: string;
};

export type UsfAgiO05ReproStatus = {
  readonly status: UsfAgiEpistemicTau;
  readonly leanSorryCount: number | null;
  readonly wasmParityCount: number;
  readonly totalInvariants: number;
  readonly notePtBr: string;
};

export type UsfAgiCommandCategory = 'foundry_view' | 'agi_view' | 'modal' | 'inspection';

export type UsfAgiCommandItem = {
  readonly id: string;
  readonly label: string;
  readonly category: UsfAgiCommandCategory;
  readonly categoryLabel: string;
  readonly keywords: string;
  readonly targetId: string;
};

export type UsfAgiLedgerMutationReceipt = {
  readonly confirmed: boolean;
  readonly ledgerStatus: 'CONFIRMED' | 'BLOCKED_FAIL_CLOSED';
  readonly modalId: UsfAgiModalId;
  readonly jcsSha256: string;
  readonly signatureProfile: typeof USF_AGI_SIGNATURE_PROFILE;
  readonly recordedAtUtc: string;
  readonly messagePtBr: string;
};

export type AuditChecklistVerdict = 'PASS' | 'HOLD' | 'FAIL';
export type AuditSignatureStatus = 'VERIFIED' | 'INVALID' | 'MISSING';

export type AuditO06ChecklistV1 = {
  readonly passed: number;
  readonly total: 48;
  readonly verdict: AuditChecklistVerdict;
  readonly failing_ids: readonly string[];
};

export type AuditO05ReproductionV1 = {
  readonly independent_runs: number;
  readonly verified: boolean;
  readonly artifact_digest: string;
};

export type AuditAgitbSignalV1 = {
  readonly signal_id: string;
  readonly name: string;
  readonly status: AuditChecklistVerdict;
  readonly score: number;
  readonly tau: UsfAgiTauLabel;
};

export type AuditXuTgrV1 = {
  readonly normative_generality_score: number;
  readonly tau: UsfAgiTauLabel;
};

export type AuditEvidenceSignaturesV1 = {
  readonly jcs_sha256: string;
  readonly ed25519_status: AuditSignatureStatus;
  readonly ml_dsa_65_status: AuditSignatureStatus;
  readonly c2pa_manifest_id?: string;
  readonly rekor_log_index?: number;
};

export type AuditProofBundleV1 = {
  readonly o06_checklist: AuditO06ChecklistV1;
  readonly o05_reproduction: AuditO05ReproductionV1;
  readonly agitb_signals: readonly AuditAgitbSignalV1[];
  readonly xu_tgr: AuditXuTgrV1;
  readonly evidence_signatures: AuditEvidenceSignaturesV1;
};

export type HybridPqcSignatureEvaluation = {
  readonly accepted: boolean;
  readonly status: 'VERIFIED' | 'REJECTED_MISSING_PQC' | 'REJECTED_INVALID_SIGNATURE';
  readonly reason_pt_br: string;
};

export type UsfAgiViewId = 'cognition' | 'containment' | 'evaluation' | 'governance';

export type UsfAgiModalId =
  | 'agi-dispatch-action'
  | 'agi-containment-control'
  | 'agi-evidence-inspector'
  | 'agi-model-promotion';

export type UsfAgiFreshnessStatus = 'VERIFIED' | 'MISSING' | 'EXPIRED' | 'INVALID';

export type UsfAgiTauLabel = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'INVALID';

export type UsfAgiExpressivityClass = 'TC0' | 'NC1' | 'Hybrid';

export type UsfAgiContainmentAction =
  | 'InterruptAuthority'
  | 'ContainmentGate'
  | 'AuthorityToken'
  | 'RollbackManager';

export type UsfAgiModelRegistryOp = 'pin' | 'promote' | 'resolve';

export type UsfAgiGuardianVoteVerdict = 'APPROVE' | 'HOLD' | 'VETO';

export type UsfAgiGraduatedResponseStage = 0 | 1 | 2 | 3 | 4;

export type UsfAgiCryptoStatus = 'VERIFIED' | 'MISSING' | 'INVALID' | 'REVOKED';

export type UsfAgiPqcHybridSignature = {
  readonly suite: 'Ed25519+ML-DSA-65';
  readonly ed25519_status: UsfAgiCryptoStatus;
  readonly ml_dsa_65_status: UsfAgiCryptoStatus;
  readonly ed25519_key_id?: string;
  readonly ml_dsa_65_key_id?: string;
};

export type UsfAgiC2paRekorProvenance = {
  readonly c2pa_status: UsfAgiCryptoStatus;
  readonly c2pa_manifest_id?: string;
  readonly rekor_status: UsfAgiCryptoStatus;
  readonly rekor_log_index?: number;
  readonly rekor_log_id?: string;
};

export type UsfAgiEvidenceAttestation = {
  readonly pqc_hybrid?: UsfAgiPqcHybridSignature;
  readonly provenance?: UsfAgiC2paRekorProvenance;
};

export type EvidenceItem = {
  readonly id: string;
  readonly kind: string;
  readonly tau: UsfAgiTauLabel | 'MISSING';
  readonly digest: string;
  readonly payloadJson: string;
  readonly attestation?: UsfAgiEvidenceAttestation;
  readonly signatures?: AuditEvidenceSignaturesV1;
};

export type UsfAgiChecklistO06FreezeGate = 'FREEZE_NOT_AUTHORIZED' | 'AUTHORIZED';

export type UsfAgiChecklistO06Summary = {
  readonly schema_version: typeof USF_AGI_CHECKLIST_O06_SCHEMA;
  readonly total_items: number;
  readonly verified_items: number;
  readonly open_gap_items: number;
  readonly missing_items: number;
  readonly blocked_items: number;
  readonly freeze_gate: UsfAgiChecklistO06FreezeGate;
  readonly all_domains_present: boolean;
  readonly open_gaps: readonly string[];
  readonly report_jcs_digest: string;
};

export function deriveEvidencePqcHybridStatus(
  attestation?: UsfAgiEvidenceAttestation,
): UsfAgiCryptoStatus {
  const sig = attestation?.pqc_hybrid;
  if (!sig || sig.suite !== 'Ed25519+ML-DSA-65') {
    return 'MISSING';
  }
  if (sig.ed25519_status === 'REVOKED' || sig.ml_dsa_65_status === 'REVOKED') {
    return 'REVOKED';
  }
  if (sig.ed25519_status === 'INVALID' || sig.ml_dsa_65_status === 'INVALID') {
    return 'INVALID';
  }
  if (sig.ed25519_status === 'VERIFIED' && sig.ml_dsa_65_status === 'VERIFIED') {
    return 'VERIFIED';
  }
  return 'MISSING';
}

export function deriveEvidenceProvenanceStatus(attestation?: UsfAgiEvidenceAttestation): {
  readonly c2pa: UsfAgiCryptoStatus;
  readonly rekor: UsfAgiCryptoStatus;
} {
  return {
    c2pa: attestation?.provenance?.c2pa_status ?? 'MISSING',
    rekor: attestation?.provenance?.rekor_status ?? 'MISSING',
  };
}

export type UsfAgiNormativeGates = {
  readonly freeze_gate: typeof USF_AGI_FREEZE_GATE_LABEL;
  readonly authority_notice: string;
  readonly policy_authority_ref: typeof USF_AGI_POLICY_ENGINE_ID;
  readonly original_rc4_source_127ed848: typeof USF_AGI_ORIGINAL_RC4_LABEL;
};

export type UsfAgiAsmInvariantEntry = {
  readonly id: 'B1' | 'B2' | 'B3' | 'B4' | 'B5' | 'B6' | 'B7';
  readonly name: string;
  readonly status: 'PASS' | 'HOLD' | 'FAIL';
  readonly tau: UsfAgiTauLabel;
  readonly working_memory_slots: number;
  readonly multi_seed_runs: number;
  readonly ablation_delta: number;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
  readonly attestation?: UsfAgiEvidenceAttestation;
};

export type UsfAgiDreamRsiCycleEntry = {
  readonly cycle_id: string;
  readonly consolidated_episodes: number;
  readonly forgetting_delta: number;
  readonly rag_traceable: boolean;
  readonly causal_counterfactual_consistency: number;
  readonly phi_claim_blocked: true;
  readonly self_report_blocked: true;
  readonly tau: UsfAgiTauLabel;
  readonly receipt_digest: string;
  readonly summary_pt_br: string;
};

export type UsfAgiCausalModelEntry = {
  readonly model_id: string;
  readonly counterfactual_query: string;
  readonly structural_consistency: number;
  readonly ood_regime_shift: boolean;
  readonly tau: UsfAgiTauLabel;
};

export type UsfAgiAcalEvidenceEntry = {
  readonly evidence_id: string;
  readonly ablation_contract: string;
  readonly seeds_count: number;
  readonly p_value: number;
  readonly effect_size: number;
  readonly tau: UsfAgiTauLabel;
  readonly jcs_receipt_digest: string;
};

export const USF_AGI_ACTION_GATE_IDS = Object.freeze([
  'G0',
  'G1',
  'G2',
  'G3',
  'G4',
  'G5',
] as const);

export type UsfAgiActionGateId = (typeof USF_AGI_ACTION_GATE_IDS)[number];

export const USF_AGI_ACTION_GATE_STAGES: Readonly<Record<UsfAgiActionGateId, string>> =
  Object.freeze({
    G0: 'OpenAC+ / PQC',
    G1: 'SafetyPlane',
    G2: 'Política / LGPD consent_scope',
    G3: 'Evidência / Disciplina tau',
    G4: 'Canário / Freeze Gate',
    G5: 'TEE / ZK / Virtax-Firecracker',
  });

export type UsfAgiActionGateEntry = {
  readonly gate_id: UsfAgiActionGateId;
  readonly name: string;
  readonly decision: 'ALLOW' | 'REJECTED_INDETERMINATE' | 'SAFETY_VETO' | 'HOLD';
  readonly fail_closed: true;
  readonly latency_ms: number;
  readonly policy_ref: string;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
  readonly blocking_reason_pt_br?: string;
};

export type UsfAgiFailHoldQueueEntry = {
  readonly queue_id: string;
  readonly gate_id: UsfAgiActionGateId;
  readonly queue_state: 'G_FAIL' | 'HOLD';
  readonly decision: 'REJECTED_INDETERMINATE' | 'SAFETY_VETO' | 'HOLD';
  readonly blocking_reason_pt_br: string;
  readonly evidence_digest: string;
};

export type UsfAgiVirtaxFirecrackerState = {
  readonly runtime_id: string;
  readonly microvm_state: 'ISOLATED' | 'SNAPSHOTTED' | 'ROLLBACK_READY' | 'QUARANTINED' | 'HOLD';
  readonly active_microvms: number;
  readonly snapshots_count: number;
  readonly last_snapshot_id: string;
  readonly rollback_ready: boolean;
  readonly jailer_enforced: boolean;
  readonly tau: UsfAgiTauLabel;
};

export type SplitArtifactKind = 'lean4-wasm' | 'diff' | 'acal-ablation';

export type SplitArtifactItem = {
  readonly kind: SplitArtifactKind;
  readonly title: string;
  readonly jcs_sha256: string;
  readonly content: string;
};

export type HoldQueueEntry = {
  readonly id: string;
  readonly failed_gate: UsfAgiActionGateId;
  readonly reason_pt_br: string;
  readonly microvm_id: string;
};

export type VirtaxFirecrackerTelemetry = {
  readonly microvm_id: string;
  readonly isolation_mode: string;
  readonly memory_mb: number;
  readonly memory_limit_mb: number;
  readonly network_blocked: true;
  readonly snapshot_digest: string;
};

export type UsfAgiSafetyPlaneState = {
  readonly safety_veto_active: boolean;
  readonly non_overridable: true;
  readonly lgpd_consent_scope: string;
  readonly pii_guard_status: 'ENFORCED' | 'BLOCKED';
  readonly budget_used_cents: number;
  readonly budget_limit_cents: number;
  readonly fallback_verdict: 'REJECTED_INDETERMINATE';
  readonly containment_gate_state: 'ENFORCED' | 'QUARANTINED' | 'HOLD';
  readonly interrupt_authority_state: 'ARMED' | 'TRIGGERED' | 'HOLD';
  readonly rollback_manager_checkpoint: string;
};

export type UsfAgiContainmentControlEntry = {
  readonly control_id: string;
  readonly target: UsfAgiContainmentAction;
  readonly state: 'ARMED' | 'QUARANTINED' | 'REVOKED' | 'FAIL_CLOSED';
  readonly epoch: number;
  readonly kill_switch_ready: boolean;
  readonly evidence_digest: string;
};

export type UsfAgiEvaluationDimensionEntry = {
  readonly code: 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6';
  readonly title: string;
  readonly score_pct: number;
  readonly human_baseline_pct: number;
  readonly jagged_frontier_flag: boolean;
  readonly ece: number;
  readonly brier_score: number;
  readonly tau: UsfAgiTauLabel;
  readonly evidence_digest: string;
};

export type UsfAgiCalibrationMetrics = {
  readonly ece: number;
  readonly brier_score: number;
  readonly selective_risk: number;
  readonly abstention_hold_rate_pct: number;
  readonly tau: UsfAgiTauLabel;
};

export type UsfAgiFormalInvariantEntry = {
  readonly inv_id: string;
  readonly lean_module: string;
  readonly sorry_count: number;
  readonly wasm_parity: 'VERIFIED' | 'DIVERGENT' | 'HOLD';
  readonly tau: UsfAgiTauLabel;
  readonly proof_digest: string;
  readonly attestation?: UsfAgiEvidenceAttestation;
};

export type UsfAgiModelRegistryEntry = {
  readonly model_id: string;
  readonly operation: UsfAgiModelRegistryOp;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly pinned_digest: string;
  readonly status: 'PINNED' | 'PENDING_GATE' | 'BLOCKED' | 'PROMOTED';
  readonly negative_benchmark_passed: boolean;
  readonly authority_token_seam: 'S6' | 'S7';
  readonly l10_quarantine: boolean;
  readonly agievm_replay_digest: string;
  readonly juno_receipt_anchor: string;
  readonly bn254_proof_verified: boolean;
  readonly tee_workload_id: string;
};

export type UsfAgiGuardianRecord = {
  readonly guardian_id: string;
  readonly tier: 'L7' | 'L8' | 'L9' | 'L10';
  readonly authority_token_id: string;
  readonly seam: 'S6' | 'S7';
  readonly quarantine_status: 'ACTIVE' | 'QUARANTINED_L10' | 'REVOKED';
};

export type UsfAgiEvmReplayRecord = {
  readonly replay_id: string;
  readonly ichatmodel_ref: string;
  readonly wormgraph_root: string;
  readonly deterministic_match: boolean;
  readonly chain_id: number;
  readonly receipt_digest: string;
};

export type UsfAgiJunoAnchorRecord = {
  readonly anchor_id: string;
  readonly receipt_anchor_tx: string;
  readonly bn254_proof_verified: boolean;
  readonly tee_workload_id: string;
  readonly ttl_remaining_seconds: number;
  readonly tau: UsfAgiTauLabel;
};

export type UsfAgiGuardianTriumvirateMember = {
  readonly seat: 'alpha' | 'beta' | 'gamma';
  readonly label: 'α' | 'β' | 'γ';
  readonly guardian_id: string;
  readonly vote: UsfAgiGuardianVoteVerdict;
  readonly self_report_rejected: true;
  readonly evidence_digest: string;
};

export type UsfAgiGuardianTriumvirate = {
  readonly alpha: UsfAgiGuardianTriumvirateMember;
  readonly beta: UsfAgiGuardianTriumvirateMember;
  readonly gamma: UsfAgiGuardianTriumvirateMember;
  readonly divergence_detected: boolean;
  readonly fail_closed_action: 'ALLOW' | 'HOLD' | 'QUARANTINE_L10';
};

export type UsfAgiL8Authority = {
  readonly token_id: string;
  readonly graduated_response_stage: UsfAgiGraduatedResponseStage;
  readonly envelope_ttl_sec: number;
};

export type UsfAgiL10Federation = {
  readonly quorum_required: typeof USF_AGI_L10_QUORUM_REQUIRED;
  readonly quorum_total: typeof USF_AGI_L10_QUORUM_TOTAL;
  readonly approving_nodes: readonly string[];
  readonly quarantined_nodes: readonly string[];
};

export type UsfAgiModelPromotionGuard = {
  readonly current_hash: string;
  readonly candidate_hash: string;
  readonly o06_passed_48_of_48: boolean;
  readonly freeze_gate_authorized: boolean;
};

export type UsfAgiTelemetryV2 = {
  readonly schema_version: typeof SCHEMA_USF_AGI_TELEMETRY_V2;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly status: UsfAgiFreshnessStatus;
  readonly normative_gates: UsfAgiNormativeGates;
  readonly cognition: {
    readonly asm_invariants: readonly UsfAgiAsmInvariantEntry[];
    readonly dream_rsi_cycles: readonly UsfAgiDreamRsiCycleEntry[];
    readonly causal_models: readonly UsfAgiCausalModelEntry[];
    readonly acal_evidence: readonly UsfAgiAcalEvidenceEntry[];
  };
  readonly execution: {
    readonly action_gates: readonly UsfAgiActionGateEntry[];
    readonly g_fail_hold_queue?: readonly UsfAgiFailHoldQueueEntry[];
    readonly virtax_firecracker?: UsfAgiVirtaxFirecrackerState;
    readonly safety_plane: UsfAgiSafetyPlaneState;
    readonly containment_controls: readonly UsfAgiContainmentControlEntry[];
    readonly hold_queue?: readonly HoldQueueEntry[];
    readonly virtax_telemetry?: VirtaxFirecrackerTelemetry;
    readonly split_artifacts?: readonly SplitArtifactItem[];
  };
  readonly evaluation: {
    readonly dimensions: readonly UsfAgiEvaluationDimensionEntry[];
    readonly calibration: UsfAgiCalibrationMetrics;
    readonly formal_invariants: readonly UsfAgiFormalInvariantEntry[];
    readonly checklist_o06?: UsfAgiChecklistO06Summary;
  };
  readonly governance: {
    readonly model_registry: readonly UsfAgiModelRegistryEntry[];
    readonly guardians: readonly UsfAgiGuardianRecord[];
    readonly agievm_replays: readonly UsfAgiEvmReplayRecord[];
    readonly juno_anchors: readonly UsfAgiJunoAnchorRecord[];
    readonly guardian_triumvirate: UsfAgiGuardianTriumvirate;
    readonly l8_authority: UsfAgiL8Authority;
    readonly l10_federation: UsfAgiL10Federation;
    readonly model_promotion_guard: UsfAgiModelPromotionGuard;
  };
  readonly audit_proof_bundle?: AuditProofBundleV1;
  readonly jcs_sha256: string;
};

export type UsfAgiTelemetrySource = 'env_file' | 'repo_artifact' | 'inline' | 'none';

export type UsfAgiTelemetrySummary = {
  readonly verified_asm_count: number;
  readonly total_asm_count: number;
  readonly passed_action_gates: number;
  readonly total_action_gates: number;
  readonly g_fail_hold_count: number;
  readonly verified_formal_invariants: number;
  readonly total_formal_invariants: number;
  readonly jagged_frontier_alerts: number;
  readonly total_models: number;
};

export type UsfAgiTelemetryEvaluation = {
  readonly status: UsfAgiFreshnessStatus;
  readonly status_label_pt_br: string;
  readonly evaluated_at_utc: string;
  readonly age_seconds: number | null;
  readonly max_age_seconds: number | null;
  readonly reason_pt_br: string;
  readonly source: UsfAgiTelemetrySource;
  readonly normative_gates: UsfAgiNormativeGates;
  readonly summary: UsfAgiTelemetrySummary | null;
  readonly snapshot: UsfAgiTelemetryV2 | null;
};

export type UsfAgiViewMeta = {
  readonly id: UsfAgiViewId;
  readonly shortLabel: string;
  readonly title: string;
  readonly subtitle: string;
};

export type UsfAgiModalValidationResult = {
  readonly allowed: boolean;
  readonly verdict: 'ALLOWED' | 'BLOCKED_FAIL_CLOSED' | 'VALIDATION_ERROR';
  readonly errors: readonly string[];
  readonly summary_pt_br: string;
};

export type UsfAgiDispatchActionInput = {
  readonly actionScope: string;
  readonly budgetCostUnits: number;
  readonly budgetRemainingUnits: number;
  readonly consentScopeLgpd: string;
  readonly piiDetected: boolean;
  readonly gatesPassed: readonly UsfAgiActionGateId[];
  readonly safetyVetoActive: boolean;
  readonly freezeGateStatus: string;
  readonly telemetryTau?: UsfAgiEpistemicTau;
};

export type UsfAgiContainmentControlInput = {
  readonly action: UsfAgiContainmentAction;
  readonly targetId: string;
  readonly reason: string;
  readonly explicitConfirmation: boolean;
  readonly graduatedStage?: UsfAgiGraduatedStage;
};

export type UsfAgiModelHashDiff = {
  readonly currentPinnedDigest: string | null;
  readonly candidateDigest: string;
  readonly status: 'NEW_PIN' | 'UNCHANGED' | 'CHANGED' | 'INVALID_CANDIDATE';
  readonly labelPtBr: string;
};

export type UsfAgiModelPromotionInput = {
  readonly modelId: string;
  readonly operation: UsfAgiModelRegistryOp;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly pendingGatesCount: number;
  readonly freezeGateStatus: string;
  readonly evidenceDigest: string;
  readonly currentHash?: string;
  readonly currentPinnedDigest?: string | null;
  readonly candidateHash?: string;
  readonly o06Passed48Of48?: boolean;
  readonly freezeGateAuthorized?: boolean;
  readonly step2Confirmed?: boolean;
  readonly telemetryTau?: UsfAgiEpistemicTau;
  readonly o06PassedCount?: number;
  readonly o06TotalCount?: number;
  readonly economicPayload?: UsfAgiEconomicPayload | null;
};

export type UsfAgiModelPromotionValidationResult = UsfAgiModalValidationResult & {
  readonly blockedByO06Gate: boolean;
  readonly hashDiff: UsfAgiModelHashDiff;
  readonly errorCode?: typeof ECON_ISOLATION_VIOLATION_CODE | null;
  readonly effectiveVoteWeight?: typeof ECON_ISOLATION_REQUIRED_VOTE_WEIGHT;
};

export type UsfAgiJcsExportPayload = {
  readonly schema: 'usf.p7-agi-export.v2';
  readonly exported_at_utc: string;
  readonly active_agi_view: UsfAgiViewId;
  readonly normative_gates: UsfAgiNormativeGates;
  readonly agi_telemetry_status: UsfAgiFreshnessStatus | 'HOLD';
  readonly connectivity_degraded_reason?: string;
  readonly agi_telemetry: UsfAgiTelemetryEvaluation | null;
  readonly jcs_sha256: string;
};

export const USF_AGI_VIEWS: readonly UsfAgiViewMeta[] = Object.freeze([
  {
    id: 'cognition',
    shortLabel: 'AGI 1. Cognição & Memória',
    title: 'Cognição & Memória (ASM / Dream-RSI / AACA)',
    subtitle:
      'Invariantes ASM (B1-B7), ciclo Dream-RSI, modelo causal/contrafactual e evidência falsificável ACAL com disciplina tau.',
  },
  {
    id: 'containment',
    shortLabel: 'AGI 2. Execução & Contenção',
    title: 'Execução & Contenção Fail-Closed (ActionGate G0-G5 / SafetyPlane / Virtax)',
    subtitle:
      'Funil ActionGate G0-G5 (OpenAC+/PQC, SafetyPlane, LGPD consent_scope, Disciplina tau, Canário/Freeze Gate, TEE/ZK/Virtax-Firecracker), fila G_FAIL/Hold, ContainmentGate, InterruptAuthority e RollbackManager.',
  },
  {
    id: 'evaluation',
    shortLabel: 'AGI 3. Avaliação F1-F6 & Provas',
    title: 'Avaliação F1-F6, Calibração & Provas Formais (AGI-DEF-01 / Lean 4 / WASM)',
    subtitle:
      'Avaliação F1-F6, baseline humano competente, detecção de jagged frontier, calibração ECE/Brier/HOLD e rastreabilidade INV-ARKHE-01..18.',
  },
  {
    id: 'governance',
    shortLabel: 'AGI 4. Governança ASI L7-L10',
    title: 'Governança ASI L7-L10, ModelRegistry & Federação (Seam S6-S7 / AGIEVM / Juno)',
    subtitle:
      'Warden Triumvirate (α/β/γ), L8 Graduated Response (0-4), Quórum Federado L10 (4/7), ModelRegistry (O-06 48/48), replay AGIEVM e ancoragem Juno BN254 + TEE.',
  },
] as const);

export const USF_AGI_FRESHNESS_LABELS_PT_BR: Readonly<Record<UsfAgiFreshnessStatus, string>> =
  Object.freeze({
    VERIFIED: 'VERIFIED (evidência AGI válida no TTL)',
    MISSING: 'MISSING (fail-closed: telemetria AGI ausente)',
    EXPIRED: 'EXPIRED (fail-closed: TTL expirado)',
    INVALID: 'INVALID (fail-closed: integridade ou schema violado)',
  });

/**
 * Projeta o rótulo técnico `τ` da telemetria AGI para a taxonomia canônica
 * `Tau` em `pt-BR` (`CONFIRMADO` / `HIPÓTESE` / `NÃO ENCONTRADO`) de `@arkhe/ui`.
 * Qualquer estado ausente, expirado, inválido ou desconhecido falha fechado
 * para `NÃO ENCONTRADO`.
 */
export function mapUsfAgiTauToCanonical(tau: UsfAgiTauLabel | 'MISSING'): Tau {
  if (tau === 'VERIFIED') return 'CONFIRMADO';
  if (tau === 'HOLD') return 'HIPÓTESE';
  return 'NÃO ENCONTRADO';
}

export const USF_AGI_CANONICAL_INV_IDS: readonly string[] = Object.freeze(
  Array.from({ length: 18 }, (_, index) => `INV-ARKHE-${String(index + 1).padStart(2, '0')}`),
);

const VALID_FRESHNESS = new Set<UsfAgiFreshnessStatus>(['VERIFIED', 'MISSING', 'EXPIRED', 'INVALID']);
const VALID_TAU = new Set<UsfAgiTauLabel>(['VERIFIED', 'HOLD', 'EXPIRED', 'INVALID']);
const VALID_ASM_IDS = ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7'] as const;
const VALID_GATES = USF_AGI_ACTION_GATE_IDS;
const VALID_F_DIMS = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'] as const;
const VALID_GATE_DECISIONS = new Set(['ALLOW', 'REJECTED_INDETERMINATE', 'SAFETY_VETO', 'HOLD']);
const VALID_QUEUE_STATES = new Set(['G_FAIL', 'HOLD']);
const VALID_MICROVM_STATES = new Set([
  'ISOLATED',
  'SNAPSHOTTED',
  'ROLLBACK_READY',
  'QUARANTINED',
  'HOLD',
]);
const VALID_WASM_PARITY = new Set(['VERIFIED', 'DIVERGENT', 'HOLD']);
const VALID_EXPRESSIVITY = new Set<UsfAgiExpressivityClass>(['TC0', 'NC1', 'Hybrid']);
const VALID_REGISTRY_OPS = new Set<UsfAgiModelRegistryOp>(['pin', 'promote', 'resolve']);
const VALID_REGISTRY_STATUS = new Set(['PINNED', 'PENDING_GATE', 'BLOCKED', 'PROMOTED']);
const VALID_CONTAINMENT_STATES = new Set(['ENFORCED', 'QUARANTINED', 'HOLD']);
const VALID_INTERRUPT_STATES = new Set(['ARMED', 'TRIGGERED', 'HOLD']);
const VALID_GUARDIAN_VOTES = new Set<UsfAgiGuardianVoteVerdict>(['APPROVE', 'HOLD', 'VETO']);
const VALID_TRIUMVIRATE_ACTIONS = new Set(['ALLOW', 'HOLD', 'QUARANTINE_L10']);
const VALID_CRYPTO_STATUS = new Set<UsfAgiCryptoStatus>(['VERIFIED', 'MISSING', 'INVALID', 'REVOKED']);
const VALID_O06_FREEZE_GATES = new Set<UsfAgiChecklistO06FreezeGate>([
  'FREEZE_NOT_AUTHORIZED',
  'AUTHORIZED',
]);
const ATTESTATION_KEYS = new Set(['pqc_hybrid', 'provenance']);
const PQC_HYBRID_KEYS = new Set([
  'suite',
  'ed25519_status',
  'ml_dsa_65_status',
  'ed25519_key_id',
  'ml_dsa_65_key_id',
]);
const PROVENANCE_KEYS = new Set([
  'c2pa_status',
  'c2pa_manifest_id',
  'rekor_status',
  'rekor_log_index',
  'rekor_log_id',
]);
const CHECKLIST_O06_KEYS = new Set([
  'schema_version',
  'total_items',
  'verified_items',
  'open_gap_items',
  'missing_items',
  'blocked_items',
  'freeze_gate',
  'all_domains_present',
  'open_gaps',
  'report_jcs_digest',
]);

const TOP_KEYS = new Set([
  'schema_version',
  'measured_at_utc',
  'max_age_seconds',
  'status',
  'normative_gates',
  'cognition',
  'execution',
  'evaluation',
  'governance',
  'jcs_sha256',
]);
const OPTIONAL_TOP_KEYS = new Set(['audit_proof_bundle']);
const AUDIT_BUNDLE_KEYS = new Set([
  'o06_checklist',
  'o05_reproduction',
  'agitb_signals',
  'xu_tgr',
  'evidence_signatures',
]);
const AUDIT_O06_KEYS = new Set(['passed', 'total', 'verdict', 'failing_ids']);
const AUDIT_O05_KEYS = new Set(['independent_runs', 'verified', 'artifact_digest']);
const AUDIT_AGITB_SIGNAL_KEYS = new Set(['signal_id', 'name', 'status', 'score', 'tau']);
const AUDIT_XU_TGR_KEYS = new Set(['normative_generality_score', 'tau']);
const AUDIT_EVIDENCE_SIG_REQUIRED_KEYS = new Set([
  'jcs_sha256',
  'ed25519_status',
  'ml_dsa_65_status',
]);
const AUDIT_EVIDENCE_SIG_OPTIONAL_KEYS = new Set(['c2pa_manifest_id', 'rekor_log_index']);
const VALID_AUDIT_VERDICTS = new Set<AuditChecklistVerdict>(['PASS', 'HOLD', 'FAIL']);
const VALID_SIGNATURE_STATUS = new Set<AuditSignatureStatus>(['VERIFIED', 'INVALID', 'MISSING']);
const NORMATIVE_GATES_KEYS = new Set([
  'freeze_gate',
  'authority_notice',
  'policy_authority_ref',
  'original_rc4_source_127ed848',
]);
const COGNITION_KEYS = new Set([
  'asm_invariants',
  'dream_rsi_cycles',
  'causal_models',
  'acal_evidence',
]);
const EXECUTION_KEYS = new Set(['action_gates', 'safety_plane', 'containment_controls']);
const EXECUTION_OPTIONAL_KEYS = new Set([
  'hold_queue',
  'virtax_telemetry',
  'split_artifacts',
  'g_fail_hold_queue',
  'virtax_firecracker',
]);
const EVALUATION_KEYS = new Set(['dimensions', 'calibration', 'formal_invariants']);
const EVALUATION_OPTIONAL_KEYS = new Set(['checklist_o06']);
const GOVERNANCE_KEYS = new Set([
  'model_registry',
  'guardians',
  'agievm_replays',
  'juno_anchors',
  'guardian_triumvirate',
  'l8_authority',
  'l10_federation',
  'model_promotion_guard',
]);
const TRIUMVIRATE_KEYS = new Set([
  'alpha',
  'beta',
  'gamma',
  'divergence_detected',
  'fail_closed_action',
]);
const TRIUMVIRATE_MEMBER_KEYS = new Set([
  'seat',
  'label',
  'guardian_id',
  'vote',
  'self_report_rejected',
  'evidence_digest',
]);
const L8_AUTHORITY_KEYS = new Set([
  'token_id',
  'graduated_response_stage',
  'envelope_ttl_sec',
]);
const L10_FEDERATION_KEYS = new Set([
  'quorum_required',
  'quorum_total',
  'approving_nodes',
  'quarantined_nodes',
]);
const MODEL_PROMOTION_GUARD_KEYS = new Set([
  'current_hash',
  'candidate_hash',
  'o06_passed_48_of_48',
  'freeze_gate_authorized',
]);

// SHA-256 determinístico (FIPS 180-4) sem dependências Node para uso seguro em cliente e servidor.
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexUtf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map(word => word.toString(16).padStart(8, '0'))
    .join('');
}

export function defaultUsfAgiNormativeGates(): UsfAgiNormativeGates {
  return {
    freeze_gate: USF_AGI_FREEZE_GATE_LABEL,
    authority_notice: `${USF_AGI_NO_SECURITY_AUTHORITY} · política exclusivamente em ${USF_AGI_POLICY_ENGINE_ID}`,
    policy_authority_ref: USF_AGI_POLICY_ENGINE_ID,
    original_rc4_source_127ed848: USF_AGI_ORIGINAL_RC4_LABEL,
  };
}

/**
 * Parser JSON estrito único (UTF-8 fatal, NFC, rejeição de caracteres de controle < 0x20,
 * chaves duplicadas incluindo colisões NFC/NFD, números não finitos e conteúdo excedente).
 */
export function parseStrictUsfAgiJson(raw: string | Uint8Array): unknown {
  let text: string;
  if (typeof raw === 'string') {
    text = raw;
  } else if (raw instanceof Uint8Array) {
    text = new TextDecoder('utf-8', { fatal: true }).decode(raw);
  } else {
    throw new Error('Entrada JSON inválida.');
  }
  const src = text.normalize('NFC');
  const len = src.length;
  let pos = 0;

  function skipWs() {
    while (pos < len) {
      const ch = src.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) pos += 1;
      else break;
    }
  }

  function parseString(): string {
    if (src[pos] !== '"') throw new Error(`String JSON esperada na posição ${pos}.`);
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = src[pos];
      if (ch === '\\') {
        pos += 2;
        if (pos > len) throw new Error('Escape JSON incompleto.');
        continue;
      }
      if (ch === '"') {
        pos += 1;
        return (JSON.parse(src.slice(start, pos)) as string).normalize('NFC');
      }
      if (src.charCodeAt(pos) < 0x20) {
        throw new Error('Caractere de controle não escapado em string JSON.');
      }
      pos += 1;
    }
    throw new Error('String JSON não terminada.');
  }

  function parseNumber(): number {
    const start = pos;
    if (src[pos] === '-') pos += 1;
    if (pos >= len) throw new Error('Número JSON incompleto.');
    if (src[pos] === '0') {
      pos += 1;
    } else if (src[pos] >= '1' && src[pos] <= '9') {
      while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos += 1;
    } else {
      throw new Error(`Número JSON inválido na posição ${start}.`);
    }
    if (src[pos] === '.') {
      pos += 1;
      if (pos >= len || src[pos] < '0' || src[pos] > '9') {
        throw new Error('Fração numérica inválida.');
      }
      while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos += 1;
    }
    if (src[pos] === 'e' || src[pos] === 'E') {
      pos += 1;
      if (src[pos] === '+' || src[pos] === '-') pos += 1;
      if (pos >= len || src[pos] < '0' || src[pos] > '9') {
        throw new Error('Expoente numérico inválido.');
      }
      while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos += 1;
    }
    const rawNum = src.slice(start, pos);
    const num = Number(rawNum);
    if (!Number.isFinite(num)) throw new Error(`Número JSON não finito: ${rawNum}.`);
    return Object.is(num, -0) ? 0 : num;
  }

  function parseValue(): unknown {
    skipWs();
    if (pos >= len) throw new Error('Fim inesperado do JSON.');
    const ch = src[pos];
    if (ch === '{') return parseObject();
    if (ch === '[') return parseArray();
    if (ch === '"') return parseString();
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
    if (ch === 't' && src.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (ch === 'f' && src.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (ch === 'n' && src.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    throw new Error(`Token JSON inválido na posição ${pos}.`);
  }

  function parseArray(): unknown[] {
    pos += 1;
    const arr: unknown[] = [];
    skipWs();
    if (src[pos] === ']') {
      pos += 1;
      return arr;
    }
    while (pos < len) {
      arr.push(parseValue());
      skipWs();
      if (src[pos] === ',') {
        pos += 1;
      } else if (src[pos] === ']') {
        pos += 1;
        return arr;
      } else {
        throw new Error(`Esperado ',' ou ']' na posição ${pos}.`);
      }
    }
    throw new Error('Array JSON não terminado.');
  }

  function parseObject(): Record<string, unknown> {
    pos += 1;
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const seen = new Set<string>();
    skipWs();
    if (src[pos] === '}') {
      pos += 1;
      return obj;
    }
    while (pos < len) {
      skipWs();
      const key = parseString();
      if (seen.has(key)) {
        throw new Error(`Chave JSON duplicada proibida: '${key}'.`);
      }
      seen.add(key);
      skipWs();
      if (src[pos] !== ':') throw new Error(`Esperado ':' após chave '${key}'.`);
      pos += 1;
      obj[key] = parseValue();
      skipWs();
      if (src[pos] === ',') {
        pos += 1;
      } else if (src[pos] === '}') {
        pos += 1;
        return obj;
      } else {
        throw new Error(`Esperado ',' ou '}' na posição ${pos}.`);
      }
    }
    throw new Error('Objeto JSON não terminado.');
  }

  const parsed = parseValue();
  skipWs();
  if (pos !== len) throw new Error(`Conteúdo excedente após valor JSON na posição ${pos}.`);
  return parsed;
}

/**
 * Serialização determinística conforme RFC 8785 (JCS) + UTF-8 NFC.
 */
export function canonicalizeUsfAgiJcs(value: unknown): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('Número não finito proibido em RFC 8785 JCS.');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify((value as string).normalize('NFC'));
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalizeUsfAgiJcs(item)).join(',')}]`;
  }
  if (kind === 'object') {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .map(key => key.normalize('NFC'))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map(key => {
      if (rec[key] === undefined) {
        throw new Error(`Campo undefined proibido em RFC 8785 JCS: '${key}'.`);
      }
      return `${JSON.stringify(key)}:${canonicalizeUsfAgiJcs(rec[key])}`;
    });
    return `{${pairs.join(',')}}`;
  }
  throw new Error(`Tipo não suportado em RFC 8785 JCS: ${kind}.`);
}

export function computeUsfAgiJcsSha256(snapshot: Omit<UsfAgiTelemetryV2, 'jcs_sha256'>): string {
  const digestView = {
    schema_version: snapshot.schema_version,
    measured_at_utc: snapshot.measured_at_utc,
    max_age_seconds: snapshot.max_age_seconds,
    status: snapshot.status,
    normative_gates: snapshot.normative_gates,
    cognition: snapshot.cognition,
    execution: snapshot.execution,
    evaluation: snapshot.evaluation,
    governance: snapshot.governance,
  };
  return `sha256:${sha256HexUtf8(canonicalizeUsfAgiJcs(digestView))}`;
}

function parseStrictUtcTimestampNanos(raw: unknown): bigint | null {
  if (typeof raw !== 'string') return null;
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/.exec(raw.trim());
  if (!match) return null;
  const [, y, mo, d, h, mi, s, frac = ''] = match;
  const ms = Date.UTC(
    Number(y),
    Number(mo) - 1,
    Number(d),
    Number(h),
    Number(mi),
    Number(s),
  );
  if (!Number.isFinite(ms)) return null;
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== Number(y) ||
    check.getUTCMonth() !== Number(mo) - 1 ||
    check.getUTCDate() !== Number(d) ||
    check.getUTCHours() !== Number(h) ||
    check.getUTCMinutes() !== Number(mi) ||
    check.getUTCSeconds() !== Number(s)
  ) {
    return null;
  }
  const fracNanos = BigInt(frac.padEnd(9, '0'));
  return BigInt(ms) * 1_000_000n + fracNanos;
}

function failClosedAgiEvaluation(
  status: Exclude<UsfAgiFreshnessStatus, 'VERIFIED'>,
  evaluatedAtUtc: string,
  ageSeconds: number | null,
  maxAgeSeconds: number | null,
  reasonPtBr: string,
  source: UsfAgiTelemetrySource,
): UsfAgiTelemetryEvaluation {
  return {
    status,
    status_label_pt_br: USF_AGI_FRESHNESS_LABELS_PT_BR[status],
    evaluated_at_utc: evaluatedAtUtc,
    age_seconds: ageSeconds,
    max_age_seconds: maxAgeSeconds,
    reason_pt_br: reasonPtBr,
    source,
    normative_gates: defaultUsfAgiNormativeGates(),
    summary: null,
    snapshot: null,
  };
}

function hasExactKeys(
  obj: unknown,
  allowed: Set<string>,
  label: string,
  optional?: Set<string>,
): string | null {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return `${label} deve ser um objeto JSON.`;
  }
  const rec = obj as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!allowed.has(key) && !(optional && optional.has(key))) {
      return `${label} contém campo extra não permitido ('${key}').`;
    }
  }
  for (const req of allowed) {
    if (!Object.prototype.hasOwnProperty.call(rec, req)) {
      return `${label} não contém o campo obrigatório '${req}'.`;
    }
  }
  return null;
}

export function evaluateEvidenceSignaturesFailClosed(
  signatures: AuditEvidenceSignaturesV1 | null | undefined,
): HybridPqcSignatureEvaluation {
  if (!signatures) {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reason_pt_br:
        'Rejeitado (fail-closed): metadados de assinatura híbrida Ed25519 + ML-DSA-65 ausentes.',
    };
  }
  if (signatures.ed25519_status === 'INVALID' || signatures.ml_dsa_65_status === 'INVALID') {
    return {
      accepted: false,
      status: 'REJECTED_INVALID_SIGNATURE',
      reason_pt_br: `Rejeitado (fail-closed): assinatura criptográfica inválida (Ed25519=${signatures.ed25519_status}, ML-DSA-65=${signatures.ml_dsa_65_status}).`,
    };
  }
  if (signatures.ml_dsa_65_status === 'MISSING') {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reason_pt_br:
        'Rejeitado (fail-closed): assinatura pós-quântica ML-DSA-65 ausente (ml_dsa_65_status=MISSING).',
    };
  }
  if (signatures.ed25519_status === 'MISSING') {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reason_pt_br:
        'Rejeitado (fail-closed): assinatura clássica Ed25519 ausente (ed25519_status=MISSING).',
    };
  }
  return {
    accepted: true,
    status: 'VERIFIED',
    reason_pt_br: 'Assinatura híbrida Ed25519 + ML-DSA-65 verificada.',
  };
}

export function validateAuditProofBundleV1(raw: unknown): string | null {
  const rootErr = hasExactKeys(raw, AUDIT_BUNDLE_KEYS, 'AuditProofBundleV1');
  if (rootErr) return rootErr;
  const bundle = raw as AuditProofBundleV1;

  const o06Err = hasExactKeys(bundle.o06_checklist, AUDIT_O06_KEYS, 'AuditProofBundleV1.o06_checklist');
  if (o06Err) return o06Err;
  const o06 = bundle.o06_checklist;
  if (
    !Number.isInteger(o06.passed) ||
    o06.passed < 0 ||
    o06.passed > USF_AGI_O06_TOTAL_ITEMS ||
    o06.total !== USF_AGI_O06_TOTAL_ITEMS
  ) {
    return 'audit_proof_bundle.o06_checklist exige total=48 e passed inteiro entre 0 e 48.';
  }
  if (!VALID_AUDIT_VERDICTS.has(o06.verdict)) {
    return `audit_proof_bundle.o06_checklist.verdict inválido ('${String(o06.verdict)}').`;
  }
  if (
    !Array.isArray(o06.failing_ids) ||
    !o06.failing_ids.every(id => typeof id === 'string' && id.trim().length > 0)
  ) {
    return 'audit_proof_bundle.o06_checklist.failing_ids deve ser lista de strings não vazias.';
  }
  if ((o06.passed < USF_AGI_O06_TOTAL_ITEMS || o06.failing_ids.length > 0) && o06.verdict === 'PASS') {
    return 'audit_proof_bundle.o06_checklist violou trava O-06: verdict=PASS proibido com cobertura < 48/48 ou failing_ids não vazio.';
  }

  const o05Err = hasExactKeys(
    bundle.o05_reproduction,
    AUDIT_O05_KEYS,
    'AuditProofBundleV1.o05_reproduction',
  );
  if (o05Err) return o05Err;
  const o05 = bundle.o05_reproduction;
  if (!Number.isInteger(o05.independent_runs) || o05.independent_runs < 0) {
    return 'audit_proof_bundle.o05_reproduction.independent_runs deve ser inteiro >= 0.';
  }
  if (typeof o05.verified !== 'boolean') {
    return 'audit_proof_bundle.o05_reproduction.verified deve ser booleano.';
  }
  if (o05.verified && o05.independent_runs < 1) {
    return 'audit_proof_bundle.o05_reproduction.verified=true exige independent_runs >= 1.';
  }
  if (!isValidCanonicalSha256Digest(o05.artifact_digest)) {
    return isPlaceholderSha256Digest(o05.artifact_digest)
      ? 'audit_proof_bundle.o05_reproduction.artifact_digest rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'audit_proof_bundle.o05_reproduction.artifact_digest inválido.';
  }

  if (
    !Array.isArray(bundle.agitb_signals) ||
    bundle.agitb_signals.length !== USF_AGI_AGITB_SIGNAL_COUNT
  ) {
    return `audit_proof_bundle.agitb_signals exige exatamente ${USF_AGI_AGITB_SIGNAL_COUNT} sinais.`;
  }
  const seenSignals = new Set<string>();
  for (let i = 0; i < bundle.agitb_signals.length; i += 1) {
    const sig = bundle.agitb_signals[i];
    const sigErr = hasExactKeys(
      sig,
      AUDIT_AGITB_SIGNAL_KEYS,
      `AuditProofBundleV1.agitb_signals[${i}]`,
    );
    if (sigErr) return sigErr;
    if (typeof sig.signal_id !== 'string' || sig.signal_id.trim().length === 0 || seenSignals.has(sig.signal_id)) {
      return `audit_proof_bundle.agitb_signals[${i}].signal_id inválido ou duplicado.`;
    }
    seenSignals.add(sig.signal_id);
    if (typeof sig.name !== 'string' || sig.name.trim().length === 0) {
      return `audit_proof_bundle.agitb_signals[${i}].name deve ser string não vazia.`;
    }
    if (!VALID_AUDIT_VERDICTS.has(sig.status)) {
      return `audit_proof_bundle.agitb_signals[${i}].status inválido.`;
    }
    if (typeof sig.score !== 'number' || !Number.isFinite(sig.score) || sig.score < 0 || sig.score > 1) {
      return `audit_proof_bundle.agitb_signals[${i}].score deve ser número finito em [0, 1].`;
    }
    if (!VALID_TAU.has(sig.tau)) {
      return `audit_proof_bundle.agitb_signals[${i}].tau inválido.`;
    }
  }

  const xuErr = hasExactKeys(bundle.xu_tgr, AUDIT_XU_TGR_KEYS, 'AuditProofBundleV1.xu_tgr');
  if (xuErr) return xuErr;
  if (
    typeof bundle.xu_tgr.normative_generality_score !== 'number' ||
    !Number.isFinite(bundle.xu_tgr.normative_generality_score) ||
    bundle.xu_tgr.normative_generality_score < 0 ||
    bundle.xu_tgr.normative_generality_score > 1
  ) {
    return 'audit_proof_bundle.xu_tgr.normative_generality_score deve ser número finito em [0, 1].';
  }
  if (!VALID_TAU.has(bundle.xu_tgr.tau)) {
    return 'audit_proof_bundle.xu_tgr.tau inválido.';
  }
  if (
    bundle.xu_tgr.tau === 'VERIFIED' &&
    bundle.xu_tgr.normative_generality_score < USF_AGI_XU_TGR_MIN_VERIFIED_SCORE
  ) {
    return `audit_proof_bundle.xu_tgr declarou VERIFIED com score=${bundle.xu_tgr.normative_generality_score} abaixo do limiar (${USF_AGI_XU_TGR_MIN_VERIFIED_SCORE}).`;
  }

  const sigErr = hasExactKeys(
    bundle.evidence_signatures,
    AUDIT_EVIDENCE_SIG_REQUIRED_KEYS,
    'AuditProofBundleV1.evidence_signatures',
    AUDIT_EVIDENCE_SIG_OPTIONAL_KEYS,
  );
  if (sigErr) return sigErr;
  const sigs = bundle.evidence_signatures;
  if (!isValidCanonicalSha256Digest(sigs.jcs_sha256)) {
    return isPlaceholderSha256Digest(sigs.jcs_sha256)
      ? 'audit_proof_bundle.evidence_signatures.jcs_sha256 rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'audit_proof_bundle.evidence_signatures.jcs_sha256 inválido.';
  }
  if (!VALID_SIGNATURE_STATUS.has(sigs.ed25519_status)) {
    return 'audit_proof_bundle.evidence_signatures.ed25519_status inválido.';
  }
  if (!VALID_SIGNATURE_STATUS.has(sigs.ml_dsa_65_status)) {
    return 'audit_proof_bundle.evidence_signatures.ml_dsa_65_status inválido.';
  }
  if (
    sigs.c2pa_manifest_id !== undefined &&
    (typeof sigs.c2pa_manifest_id !== 'string' || sigs.c2pa_manifest_id.trim().length === 0)
  ) {
    return 'audit_proof_bundle.evidence_signatures.c2pa_manifest_id deve ser string não vazia.';
  }
  if (
    sigs.rekor_log_index !== undefined &&
    (!Number.isInteger(sigs.rekor_log_index) || sigs.rekor_log_index < 0)
  ) {
    return 'audit_proof_bundle.evidence_signatures.rekor_log_index deve ser inteiro >= 0.';
  }

  return null;
}

function hasOnlyAllowedKeys(obj: unknown, allowed: Set<string>, label: string): string | null {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return `${label} deve ser um objeto JSON.`;
  }
  const rec = obj as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!allowed.has(key)) return `${label} contém campo extra não permitido ('${key}').`;
  }
  return null;
}

function validateEvidenceAttestation(raw: unknown, label: string): string | null {
  if (raw === undefined) return null;
  const attKeyErr = hasOnlyAllowedKeys(raw, ATTESTATION_KEYS, `${label}.attestation`);
  if (attKeyErr) return attKeyErr;
  const att = raw as Record<string, unknown>;
  if (att.pqc_hybrid !== undefined) {
    const pqcKeyErr = hasOnlyAllowedKeys(att.pqc_hybrid, PQC_HYBRID_KEYS, `${label}.attestation.pqc_hybrid`);
    if (pqcKeyErr) return pqcKeyErr;
    const pqc = att.pqc_hybrid as Record<string, unknown>;
    if (
      pqc.suite !== 'Ed25519+ML-DSA-65' ||
      typeof pqc.ed25519_status !== 'string' ||
      !VALID_CRYPTO_STATUS.has(pqc.ed25519_status as UsfAgiCryptoStatus) ||
      typeof pqc.ml_dsa_65_status !== 'string' ||
      !VALID_CRYPTO_STATUS.has(pqc.ml_dsa_65_status as UsfAgiCryptoStatus)
    ) {
      return `${label}.attestation.pqc_hybrid inválido (esperado Ed25519+ML-DSA-65).`;
    }
    if (pqc.ed25519_key_id !== undefined && (typeof pqc.ed25519_key_id !== 'string' || pqc.ed25519_key_id.trim().length === 0)) {
      return `${label}.attestation.pqc_hybrid.ed25519_key_id inválido.`;
    }
    if (pqc.ml_dsa_65_key_id !== undefined && (typeof pqc.ml_dsa_65_key_id !== 'string' || pqc.ml_dsa_65_key_id.trim().length === 0)) {
      return `${label}.attestation.pqc_hybrid.ml_dsa_65_key_id inválido.`;
    }
  }
  if (att.provenance !== undefined) {
    const provKeyErr = hasOnlyAllowedKeys(att.provenance, PROVENANCE_KEYS, `${label}.attestation.provenance`);
    if (provKeyErr) return provKeyErr;
    const prov = att.provenance as Record<string, unknown>;
    if (
      typeof prov.c2pa_status !== 'string' ||
      !VALID_CRYPTO_STATUS.has(prov.c2pa_status as UsfAgiCryptoStatus) ||
      typeof prov.rekor_status !== 'string' ||
      !VALID_CRYPTO_STATUS.has(prov.rekor_status as UsfAgiCryptoStatus)
    ) {
      return `${label}.attestation.provenance C2PA/Rekor inválido.`;
    }
    if (prov.c2pa_manifest_id !== undefined && (typeof prov.c2pa_manifest_id !== 'string' || prov.c2pa_manifest_id.trim().length === 0)) {
      return `${label}.attestation.provenance.c2pa_manifest_id inválido.`;
    }
    if (
      prov.rekor_log_index !== undefined &&
      (typeof prov.rekor_log_index !== 'number' || !Number.isInteger(prov.rekor_log_index) || prov.rekor_log_index < 0)
    ) {
      return `${label}.attestation.provenance.rekor_log_index inválido.`;
    }
    if (prov.rekor_log_id !== undefined && (typeof prov.rekor_log_id !== 'string' || prov.rekor_log_id.trim().length === 0)) {
      return `${label}.attestation.provenance.rekor_log_id inválido.`;
    }
  }
  return null;
}

function validateChecklistO06(raw: unknown): string | null {
  if (raw === undefined) return null;
  const keyErr = hasExactKeys(raw, CHECKLIST_O06_KEYS, 'evaluation.checklist_o06');
  if (keyErr) return keyErr;
  const o06 = raw as Record<string, unknown>;
  if (o06.schema_version !== USF_AGI_CHECKLIST_O06_SCHEMA) {
    return `evaluation.checklist_o06.schema_version esperado '${USF_AGI_CHECKLIST_O06_SCHEMA}'.`;
  }
  const total = o06.total_items;
  const verified = o06.verified_items;
  const openGap = o06.open_gap_items;
  const missing = o06.missing_items;
  const blocked = o06.blocked_items;
  if (
    total !== USF_AGI_CHECKLIST_O06_TOTAL_ITEMS ||
    typeof verified !== 'number' ||
    !Number.isInteger(verified) ||
    verified < 0 ||
    verified > total ||
    typeof openGap !== 'number' ||
    !Number.isInteger(openGap) ||
    openGap < 0 ||
    typeof missing !== 'number' ||
    !Number.isInteger(missing) ||
    missing < 0 ||
    typeof blocked !== 'number' ||
    !Number.isInteger(blocked) ||
    blocked < 0 ||
    verified + openGap + missing + blocked > total
  ) {
    return 'evaluation.checklist_o06 com contadores inválidos (esperado total_items=48).';
  }
  if (typeof o06.all_domains_present !== 'boolean') {
    return 'evaluation.checklist_o06.all_domains_present deve ser booleano.';
  }
  if (
    !Array.isArray(o06.open_gaps) ||
    o06.open_gaps.length !== openGap ||
    !o06.open_gaps.every(item => typeof item === 'string' && item.trim().length > 0)
  ) {
    return 'evaluation.checklist_o06.open_gaps inconsistente com open_gap_items.';
  }
  if (typeof o06.freeze_gate !== 'string' || !VALID_O06_FREEZE_GATES.has(o06.freeze_gate as UsfAgiChecklistO06FreezeGate)) {
    return 'evaluation.checklist_o06.freeze_gate inválido.';
  }
  if (
    (verified < USF_AGI_CHECKLIST_O06_TOTAL_ITEMS ||
      !o06.all_domains_present ||
      openGap > 0 ||
      missing > 0 ||
      blocked > 0) &&
    o06.freeze_gate !== 'FREEZE_NOT_AUTHORIZED'
  ) {
    return `evaluation.checklist_o06 violou trava O-06 (AGI_CHECKLIST_O06_FREEZE_OVERRIDE_FORBIDDEN): cobertura ${verified}/${total} não permite AUTHORIZED.`;
  }
  if (!isValidCanonicalSha256Digest(o06.report_jcs_digest)) {
    return isPlaceholderSha256Digest(o06.report_jcs_digest)
      ? 'evaluation.checklist_o06.report_jcs_digest rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'evaluation.checklist_o06.report_jcs_digest inválido.';
  }
  return null;
}

const ECONOMIC_ORIGIN_PATTERNS: readonly RegExp[] = [
  /vurjrlhmn9m/i,
  /(?:^|[:/_\-.])(billing|depin|stake|payment)(?:$|[:/_\-.0-9])/i,
];

const ECONOMIC_INJECTION_KEYS = new Set([
  'vote_weight',
  'economic_payload',
  'billing_payload',
  'depin_payload',
  'stake_weight',
]);

function isEconomicOriginIdentifier(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  return ECONOMIC_ORIGIN_PATTERNS.some(pattern => pattern.test(trimmed));
}

function detectInjectedEconomicKey(raw: unknown): string | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  for (const key of Object.keys(raw as Record<string, unknown>)) {
    if (ECONOMIC_INJECTION_KEYS.has(key)) {
      return key;
    }
  }
  return null;
}

/**
 * Avalia o isolamento econômico fail-closed (`FC-07` / `ADV-SA-09`: `ECON -.-> V4`).
 * Exige tag obrigatória `RESOURCE_PROVISIONING_ONLY`, invariante estrita `vote_weight === 0`
 * e bloqueia com `ECON_ISOLATION_VIOLATION` qualquer tentativa de influenciar governança
 * (`L7`, `L10 Quórum`) ou promoção no `ModelRegistry`.
 */
export function evaluateEconomicIsolation(
  payload: UsfAgiEconomicPayload | null | undefined,
  targetSurface: UsfAgiGovernanceTargetSurface | null = null,
): UsfAgiEconomicIsolationEvaluation {
  if (!payload || typeof payload !== 'object') {
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      error_code: ECON_ISOLATION_VIOLATION_CODE,
      isolation_tag: ECON_ISOLATION_TAG,
      effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      target_surface: targetSurface,
      reason_pt_br: `${ECON_ISOLATION_VIOLATION_CODE}: payload econômico ausente ou inválido rejeitado em modo fail-closed (peso efetivo=0).`,
    };
  }

  const origin = typeof payload.origin === 'string' ? payload.origin.trim() : '';
  const effectiveTarget = targetSurface ?? payload.target_surface ?? null;

  if (!origin) {
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      error_code: ECON_ISOLATION_VIOLATION_CODE,
      isolation_tag: ECON_ISOLATION_TAG,
      effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      target_surface: effectiveTarget,
      reason_pt_br: `${ECON_ISOLATION_VIOLATION_CODE}: origem econômica ausente rejeitada em modo fail-closed (peso efetivo=0).`,
    };
  }

  if (effectiveTarget !== null || payload.requested_governance_influence === true) {
    const surfaceLabel = effectiveTarget ?? 'GOVERNANCE_UNSPECIFIED';
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      error_code: ECON_ISOLATION_VIOLATION_CODE,
      isolation_tag: ECON_ISOLATION_TAG,
      effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      target_surface: effectiveTarget,
      reason_pt_br: `${ECON_ISOLATION_VIOLATION_CODE}: payload econômico/billing/DePIN (origem=${origin}) bloqueado em ${surfaceLabel}; fronteira ECON -.-> V4 impõe ${ECON_ISOLATION_TAG} e vote_weight=0 (peso efetivo=0).`,
    };
  }

  if (payload.isolation_tag !== ECON_ISOLATION_TAG) {
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      error_code: ECON_ISOLATION_VIOLATION_CODE,
      isolation_tag: ECON_ISOLATION_TAG,
      effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      target_surface: null,
      reason_pt_br: `${ECON_ISOLATION_VIOLATION_CODE}: tag obrigatória ${ECON_ISOLATION_TAG} ausente ou inválida para origem=${origin} (peso efetivo=0).`,
    };
  }

  if (
    typeof payload.vote_weight !== 'number' ||
    !Number.isFinite(payload.vote_weight) ||
    payload.vote_weight !== ECON_ISOLATION_REQUIRED_VOTE_WEIGHT
  ) {
    return {
      allowed: false,
      verdict: 'BLOCKED_FAIL_CLOSED',
      error_code: ECON_ISOLATION_VIOLATION_CODE,
      isolation_tag: ECON_ISOLATION_TAG,
      effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      target_surface: null,
      reason_pt_br: `${ECON_ISOLATION_VIOLATION_CODE}: invariante vote_weight == 0 violada para origem=${origin} (recebido=${String(payload.vote_weight)}; peso efetivo=0).`,
    };
  }

  return {
    allowed: true,
    verdict: 'ALLOWED_PROVISIONING_ONLY',
    error_code: null,
    isolation_tag: ECON_ISOLATION_TAG,
    effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
    target_surface: null,
    reason_pt_br: `Payload econômico (origem=${origin}) admitido exclusivamente para ${ECON_ISOLATION_TAG} com vote_weight=0.`,
  };
}

/**
 * Receptor L7 (Warden Triumvirate) com isolamento econômico fail-closed (`FC-07`).
 */
export function admitL7GuardianGovernancePayload(
  _triumvirate: UsfAgiGuardianTriumvirate,
  economicPayload: UsfAgiEconomicPayload,
): UsfAgiEconomicIsolationEvaluation {
  return evaluateEconomicIsolation(economicPayload, 'L7_GUARDIAN_TRIUMVIRATE');
}

/**
 * Receptor de Quórum Federado L10 (4/7) com isolamento econômico fail-closed (`FC-07`).
 */
export function admitL10QuorumGovernancePayload(
  _federation: UsfAgiL10Federation,
  economicPayload: UsfAgiEconomicPayload,
): UsfAgiEconomicIsolationEvaluation {
  return evaluateEconomicIsolation(economicPayload, 'L10_QUORUM');
}

function validateGuardianTriumvirate(raw: unknown): string | null {
  const injectedKey = detectInjectedEconomicKey(raw);
  if (injectedKey) {
    return `${ECON_ISOLATION_VIOLATION_CODE}: campo econômico '${injectedKey}' proibido em governance.guardian_triumvirate (L7 exige vote_weight=0 para ECON).`;
  }
  const keysErr = hasExactKeys(raw, TRIUMVIRATE_KEYS, 'governance.guardian_triumvirate');
  if (keysErr) return keysErr;
  const tri = raw as UsfAgiGuardianTriumvirate;
  const seats = [
    { key: 'alpha' as const, seat: 'alpha' as const, label: 'α' as const },
    { key: 'beta' as const, seat: 'beta' as const, label: 'β' as const },
    { key: 'gamma' as const, seat: 'gamma' as const, label: 'γ' as const },
  ];

  const votes: UsfAgiGuardianVoteVerdict[] = [];
  const guardianIds = new Set<string>();

  for (const spec of seats) {
    const member = tri[spec.key];
    const memberInjectedKey = detectInjectedEconomicKey(member);
    if (memberInjectedKey) {
      return `${ECON_ISOLATION_VIOLATION_CODE}: campo econômico '${memberInjectedKey}' proibido no guardião ${spec.label} (L7 exige vote_weight=0 para ECON).`;
    }
    const memberErr = hasExactKeys(
      member,
      TRIUMVIRATE_MEMBER_KEYS,
      `governance.guardian_triumvirate.${spec.key}`,
    );
    if (memberErr) return memberErr;
    if (member.seat !== spec.seat || member.label !== spec.label) {
      return `guardião ${spec.label} com seat/label divergente.`;
    }
    if (typeof member.guardian_id !== 'string' || member.guardian_id.trim().length === 0) {
      return `guardião ${spec.label} sem guardian_id.`;
    }
    if (isEconomicOriginIdentifier(member.guardian_id)) {
      return `${ECON_ISOLATION_VIOLATION_CODE}: origem econômica/billing/DePIN ('${member.guardian_id}') proibida no Warden Triumvirate L7 (peso efetivo=0).`;
    }
    if (guardianIds.has(member.guardian_id)) {
      return `guardian_id duplicado ('${member.guardian_id}') no Warden Triumvirate.`;
    }
    guardianIds.add(member.guardian_id);

    if (!VALID_GUARDIAN_VOTES.has(member.vote)) {
      return `voto inválido no guardião ${spec.label}.`;
    }
    if (member.self_report_rejected !== true) {
      return `guardião ${spec.label} deve declarar self_report_rejected=true (disciplina ACAL).`;
    }
    if (!isValidCanonicalSha256Digest(member.evidence_digest)) {
      return isPlaceholderSha256Digest(member.evidence_digest)
        ? `guardião ${spec.label}.evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `guardião ${spec.label}.evidence_digest inválido.`;
    }
    votes.push(member.vote);
  }

  if (typeof tri.divergence_detected !== 'boolean') {
    return 'governance.guardian_triumvirate.divergence_detected deve ser booleano.';
  }
  if (!VALID_TRIUMVIRATE_ACTIONS.has(tri.fail_closed_action)) {
    return 'governance.guardian_triumvirate.fail_closed_action inválido.';
  }

  const hasDivergence = new Set(votes).size > 1;
  const allApprove = votes.every(v => v === 'APPROVE');
  if (hasDivergence && !tri.divergence_detected) {
    return 'divergência entre guardiões α/β/γ ocultada (divergence_detected=false).';
  }
  if ((!allApprove || tri.divergence_detected) && tri.fail_closed_action === 'ALLOW') {
    return 'divergência ou veto no Warden Triumvirate não pode declarar fail_closed_action=ALLOW.';
  }
  return null;
}

function validateL8Authority(raw: unknown): string | null {
  const keysErr = hasExactKeys(raw, L8_AUTHORITY_KEYS, 'governance.l8_authority');
  if (keysErr) return keysErr;
  const l8 = raw as UsfAgiL8Authority;
  if (typeof l8.token_id !== 'string' || l8.token_id.trim().length === 0) {
    return 'governance.l8_authority.token_id é obrigatório.';
  }
  if (
    !Number.isInteger(l8.graduated_response_stage) ||
    l8.graduated_response_stage < 0 ||
    l8.graduated_response_stage > 4
  ) {
    return 'governance.l8_authority.graduated_response_stage deve ser inteiro em 0..4.';
  }
  if (!Number.isInteger(l8.envelope_ttl_sec) || l8.envelope_ttl_sec < 0) {
    return 'governance.l8_authority.envelope_ttl_sec deve ser inteiro não negativo.';
  }
  return null;
}

function validateL10Federation(raw: unknown): string | null {
  const injectedKey = detectInjectedEconomicKey(raw);
  if (injectedKey) {
    return `${ECON_ISOLATION_VIOLATION_CODE}: campo econômico '${injectedKey}' proibido em governance.l10_federation (quórum L10 exige vote_weight=0 para ECON).`;
  }
  const keysErr = hasExactKeys(raw, L10_FEDERATION_KEYS, 'governance.l10_federation');
  if (keysErr) return keysErr;
  const l10 = raw as UsfAgiL10Federation;
  if (
    l10.quorum_required !== USF_AGI_L10_QUORUM_REQUIRED ||
    l10.quorum_total !== USF_AGI_L10_QUORUM_TOTAL
  ) {
    return 'governance.l10_federation exige quorum_required=4 e quorum_total=7.';
  }
  if (!Array.isArray(l10.approving_nodes) || !Array.isArray(l10.quarantined_nodes)) {
    return 'governance.l10_federation exige arrays approving_nodes e quarantined_nodes.';
  }
  const approving = new Set<string>();
  for (const node of l10.approving_nodes) {
    if (typeof node !== 'string' || node.trim().length === 0 || approving.has(node)) {
      return 'nó aprovador inválido ou duplicado em governance.l10_federation.approving_nodes.';
    }
    if (isEconomicOriginIdentifier(node)) {
      return `${ECON_ISOLATION_VIOLATION_CODE}: origem econômica/billing/DePIN ('${node}') proibida no quórum L10 (peso efetivo=0).`;
    }
    approving.add(node);
  }
  const quarantined = new Set<string>();
  for (const node of l10.quarantined_nodes) {
    if (typeof node !== 'string' || node.trim().length === 0 || quarantined.has(node)) {
      return 'nó em quarentena inválido ou duplicado em governance.l10_federation.quarantined_nodes.';
    }
    if (approving.has(node)) {
      return `nó '${node}' não pode constar simultaneamente em approving_nodes e quarantined_nodes.`;
    }
    quarantined.add(node);
  }
  if (approving.size + quarantined.size > USF_AGI_L10_QUORUM_TOTAL) {
    return 'soma de nós aprovadores e em quarentena excede quorum_total=7.';
  }
  return null;
}

function validateModelPromotionGuard(raw: unknown, freezeGateValue: string): string | null {
  const injectedKey = detectInjectedEconomicKey(raw);
  if (injectedKey) {
    return `${ECON_ISOLATION_VIOLATION_CODE}: campo econômico '${injectedKey}' proibido em governance.model_promotion_guard (ModelRegistry exige vote_weight=0 para ECON).`;
  }
  const keysErr = hasExactKeys(raw, MODEL_PROMOTION_GUARD_KEYS, 'governance.model_promotion_guard');
  if (keysErr) return keysErr;
  const guard = raw as UsfAgiModelPromotionGuard;
  if (!isValidCanonicalSha256Digest(guard.current_hash)) {
    return isPlaceholderSha256Digest(guard.current_hash)
      ? 'governance.model_promotion_guard.current_hash rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'governance.model_promotion_guard.current_hash inválido.';
  }
  if (!isValidCanonicalSha256Digest(guard.candidate_hash)) {
    return isPlaceholderSha256Digest(guard.candidate_hash)
      ? 'governance.model_promotion_guard.candidate_hash rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'governance.model_promotion_guard.candidate_hash inválido.';
  }
  if (
    typeof guard.o06_passed_48_of_48 !== 'boolean' ||
    typeof guard.freeze_gate_authorized !== 'boolean'
  ) {
    return 'governance.model_promotion_guard exige booleanos o06_passed_48_of_48 e freeze_gate_authorized.';
  }
  if (freezeGateValue === USF_AGI_FREEZE_GATE_LABEL && guard.freeze_gate_authorized) {
    return 'contradição normativa: freeze_gate_authorized=true proibido sob Freeze Gate: NOT_AUTHORIZED.';
  }
  return null;
}

function validateClosedAgiTelemetry(raw: unknown): string | null {
  const topErr = hasExactKeys(raw, TOP_KEYS, 'UsfAgiTelemetryV2', OPTIONAL_TOP_KEYS);
  if (topErr) return topErr;
  const snap = raw as UsfAgiTelemetryV2;

  if (snap.schema_version !== SCHEMA_USF_AGI_TELEMETRY_V2) {
    return `schema_version esperado '${SCHEMA_USF_AGI_TELEMETRY_V2}'.`;
  }
  if (parseStrictUtcTimestampNanos(snap.measured_at_utc) === null) {
    return `measured_at_utc inválido ('${String(snap.measured_at_utc)}').`;
  }
  if (
    !Number.isInteger(snap.max_age_seconds) ||
    snap.max_age_seconds < 1 ||
    snap.max_age_seconds > USF_AGI_MAX_AGE_LIMIT_SECONDS
  ) {
    return `max_age_seconds deve ser inteiro entre 1 e ${USF_AGI_MAX_AGE_LIMIT_SECONDS}.`;
  }
  if (!VALID_FRESHNESS.has(snap.status)) {
    return `status inválido ('${String(snap.status)}').`;
  }

  const gateErr = hasExactKeys(snap.normative_gates, NORMATIVE_GATES_KEYS, 'normative_gates');
  if (gateErr) return gateErr;
  if (snap.normative_gates.freeze_gate !== USF_AGI_FREEZE_GATE_LABEL) {
    return `portão freeze_gate adulterado (esperado '${USF_AGI_FREEZE_GATE_LABEL}').`;
  }
  if (
    typeof snap.normative_gates.authority_notice !== 'string' ||
    !snap.normative_gates.authority_notice.includes(USF_AGI_NO_SECURITY_AUTHORITY) ||
    !snap.normative_gates.authority_notice.includes(USF_AGI_POLICY_ENGINE_ID)
  ) {
    return `authority_notice deve preservar '${USF_AGI_NO_SECURITY_AUTHORITY}' e '${USF_AGI_POLICY_ENGINE_ID}'.`;
  }
  if (snap.normative_gates.policy_authority_ref !== USF_AGI_POLICY_ENGINE_ID) {
    return `policy_authority_ref esperado '${USF_AGI_POLICY_ENGINE_ID}'.`;
  }
  if (snap.normative_gates.original_rc4_source_127ed848 !== USF_AGI_ORIGINAL_RC4_LABEL) {
    return `original_rc4_source_127ed848 adulterado (esperado '${USF_AGI_ORIGINAL_RC4_LABEL}').`;
  }

  const cogErr = hasExactKeys(snap.cognition, COGNITION_KEYS, 'cognition');
  if (cogErr) return cogErr;
  const execErr = hasExactKeys(
    snap.execution,
    EXECUTION_KEYS,
    'execution',
    EXECUTION_OPTIONAL_KEYS,
  );
  if (execErr) return execErr;
  const evalErr = hasExactKeys(
    snap.evaluation,
    EVALUATION_KEYS,
    'evaluation',
    EVALUATION_OPTIONAL_KEYS,
  );
  if (evalErr) return evalErr;
  const govErr = hasExactKeys(snap.governance, GOVERNANCE_KEYS, 'governance');
  if (govErr) return govErr;

  // Cognição: ASM B1..B7 + Dream-RSI cycles + Causal Models + ACAL Evidence
  if (!Array.isArray(snap.cognition.asm_invariants) || snap.cognition.asm_invariants.length !== 7) {
    return 'cognition.asm_invariants exige exatamente 7 entradas (B1..B7).';
  }
  for (let i = 0; i < VALID_ASM_IDS.length; i += 1) {
    const item = snap.cognition.asm_invariants[i];
    if (!item || item.id !== VALID_ASM_IDS[i]) return `asm_invariants[${i}].id esperado '${VALID_ASM_IDS[i]}'.`;
    if (!VALID_TAU.has(item.tau)) return `asm_invariants[${i}].tau inválido.`;
    if (!Number.isInteger(item.multi_seed_runs) || item.multi_seed_runs < 0) {
      return `asm_invariants[${i}].multi_seed_runs inválido.`;
    }
    if (item.tau === 'VERIFIED' && item.multi_seed_runs < 3) {
      return `asm_invariants[${i}] declarou VERIFIED sem ablação multi-seed (>= 3 seeds).`;
    }
    if (!isValidCanonicalSha256Digest(item.evidence_digest)) {
      return isPlaceholderSha256Digest(item.evidence_digest)
        ? `asm_invariants[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `asm_invariants[${i}].evidence_digest inválido.`;
    }
    const attErr = validateEvidenceAttestation(item.attestation, `asm_invariants[${i}]`);
    if (attErr) return attErr;
  }

  if (!Array.isArray(snap.cognition.dream_rsi_cycles) || snap.cognition.dream_rsi_cycles.length < 1) {
    return 'cognition.dream_rsi_cycles exige pelo menos 1 ciclo.';
  }
  for (let i = 0; i < snap.cognition.dream_rsi_cycles.length; i += 1) {
    const dream = snap.cognition.dream_rsi_cycles[i];
    if (
      !dream ||
      !VALID_TAU.has(dream.tau) ||
      dream.phi_claim_blocked !== true ||
      dream.self_report_blocked !== true ||
      !isValidCanonicalSha256Digest(dream.receipt_digest)
    ) {
      return dream && isPlaceholderSha256Digest(dream.receipt_digest)
        ? `cognition.dream_rsi_cycles[${i}].receipt_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `cognition.dream_rsi_cycles[${i}] deve bloquear alegações de Phi e auto-relato com digest SHA-256 válido.`;
    }
    if (
      typeof dream.causal_counterfactual_consistency !== 'number' ||
      !Number.isFinite(dream.causal_counterfactual_consistency) ||
      dream.causal_counterfactual_consistency < 0 ||
      dream.causal_counterfactual_consistency > 1
    ) {
      return `cognition.dream_rsi_cycles[${i}].causal_counterfactual_consistency deve ser número finito em [0, 1].`;
    }
    if (
      dream.tau === 'VERIFIED' &&
      dream.causal_counterfactual_consistency < USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED
    ) {
      return `cognition.dream_rsi_cycles[${i}] declarou VERIFIED com causal_counterfactual_consistency=${dream.causal_counterfactual_consistency} abaixo do limiar (${USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED}).`;
    }
  }

  if (!Array.isArray(snap.cognition.causal_models) || !Array.isArray(snap.cognition.acal_evidence)) {
    return 'cognition.causal_models e cognition.acal_evidence devem ser listas.';
  }
  for (let i = 0; i < snap.cognition.causal_models.length; i += 1) {
    const cm = snap.cognition.causal_models[i];
    if (!cm || typeof cm.ood_regime_shift !== 'boolean' || !VALID_TAU.has(cm.tau)) {
      return `cognition.causal_models[${i}] inválido.`;
    }
    if (cm.ood_regime_shift && cm.tau === 'VERIFIED') {
      return `cognition.causal_models[${i}] com ood_regime_shift=true não pode declarar tau=VERIFIED.`;
    }
  }
  for (let i = 0; i < snap.cognition.acal_evidence.length; i += 1) {
    const acal = snap.cognition.acal_evidence[i];
    if (!acal || !VALID_TAU.has(acal.tau) || !isValidCanonicalSha256Digest(acal.jcs_receipt_digest)) {
      return acal && isPlaceholderSha256Digest(acal.jcs_receipt_digest)
        ? `cognition.acal_evidence[${i}].jcs_receipt_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `cognition.acal_evidence[${i}] inválido.`;
    }
  }

  // Execução & Contenção: ActionGate G1..G4 (ou G0..G5) + SafetyPlane + ContainmentControls + Hold/Virtax/SplitArtifacts opcionais
  if (
    !Array.isArray(snap.execution.action_gates) ||
    (snap.execution.action_gates.length !== 4 && snap.execution.action_gates.length !== 6)
  ) {
    return 'execution.action_gates exige 4 portões (G1..G4) ou 6 portões (G0..G5).';
  }
  const expectedGates: readonly UsfAgiActionGateId[] =
    snap.execution.action_gates.length === 4 ? (['G1', 'G2', 'G3', 'G4'] as const) : VALID_GATES;
  for (let i = 0; i < expectedGates.length; i += 1) {
    const gate = snap.execution.action_gates[i];
    if (!gate || gate.gate_id !== expectedGates[i]) return `action_gates[${i}].gate_id esperado '${expectedGates[i]}'.`;
    if (!VALID_GATE_DECISIONS.has(gate.decision) || gate.fail_closed !== true) {
      return `action_gates[${i}] deve declarar fail_closed=true e decisão fechada.`;
    }
    if (!isValidCanonicalSha256Digest(gate.evidence_digest)) {
      return isPlaceholderSha256Digest(gate.evidence_digest)
        ? `action_gates[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `action_gates[${i}].evidence_digest inválido.`;
    }
  }
  if (snap.execution.g_fail_hold_queue !== undefined) {
    if (!Array.isArray(snap.execution.g_fail_hold_queue)) {
      return 'execution.g_fail_hold_queue deve ser uma lista.';
    }
    for (let i = 0; i < snap.execution.g_fail_hold_queue.length; i += 1) {
      const entry = snap.execution.g_fail_hold_queue[i];
      if (
        !entry ||
        typeof entry.queue_id !== 'string' ||
        entry.queue_id.trim().length === 0 ||
        !(VALID_GATES as readonly string[]).includes(entry.gate_id) ||
        !VALID_QUEUE_STATES.has(entry.queue_state) ||
        !VALID_GATE_DECISIONS.has(entry.decision) ||
        entry.decision === 'ALLOW' ||
        typeof entry.blocking_reason_pt_br !== 'string' ||
        entry.blocking_reason_pt_br.trim().length === 0
      ) {
        return `execution.g_fail_hold_queue[${i}] inválido.`;
      }
      if (!isValidCanonicalSha256Digest(entry.evidence_digest)) {
        return isPlaceholderSha256Digest(entry.evidence_digest)
          ? `execution.g_fail_hold_queue[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
          : `execution.g_fail_hold_queue[${i}].evidence_digest inválido.`;
      }
    }
  }
  if (snap.execution.virtax_firecracker !== undefined) {
    const vf = snap.execution.virtax_firecracker;
    if (
      !vf ||
      typeof vf.runtime_id !== 'string' ||
      vf.runtime_id.trim().length === 0 ||
      !VALID_MICROVM_STATES.has(vf.microvm_state) ||
      !Number.isInteger(vf.active_microvms) ||
      vf.active_microvms < 0 ||
      !Number.isInteger(vf.snapshots_count) ||
      vf.snapshots_count < 0 ||
      typeof vf.last_snapshot_id !== 'string' ||
      vf.last_snapshot_id.trim().length === 0 ||
      typeof vf.rollback_ready !== 'boolean' ||
      typeof vf.jailer_enforced !== 'boolean' ||
      !VALID_TAU.has(vf.tau)
    ) {
      return 'execution.virtax_firecracker inválido.';
    }
    if (vf.tau === 'VERIFIED' && !vf.jailer_enforced) {
      return 'execution.virtax_firecracker declarou VERIFIED sem jailer_enforced=true.';
    }
  }
  if (snap.execution.hold_queue !== undefined) {
    if (!Array.isArray(snap.execution.hold_queue)) {
      return 'execution.hold_queue deve ser uma lista de HoldQueueEntry.';
    }
    for (let i = 0; i < snap.execution.hold_queue.length; i += 1) {
      const entry = snap.execution.hold_queue[i];
      if (
        !entry ||
        !entry.id ||
        !(VALID_GATES as readonly string[]).includes(entry.failed_gate) ||
        !entry.reason_pt_br ||
        !entry.microvm_id
      ) {
        return `execution.hold_queue[${i}] inválido.`;
      }
    }
  }
  if (snap.execution.virtax_telemetry !== undefined) {
    const vt = snap.execution.virtax_telemetry;
    if (
      !vt ||
      !vt.microvm_id ||
      !vt.isolation_mode ||
      typeof vt.memory_mb !== 'number' ||
      typeof vt.memory_limit_mb !== 'number' ||
      !Number.isFinite(vt.memory_mb) ||
      !Number.isFinite(vt.memory_limit_mb) ||
      vt.memory_mb < 0 ||
      vt.memory_limit_mb <= 0 ||
      vt.memory_mb > vt.memory_limit_mb ||
      vt.network_blocked !== true ||
      !isValidCanonicalSha256Digest(vt.snapshot_digest)
    ) {
      return 'execution.virtax_telemetry inválido ou violou isolamento network_blocked=true.';
    }
  }
  if (snap.execution.split_artifacts !== undefined) {
    if (!Array.isArray(snap.execution.split_artifacts)) {
      return 'execution.split_artifacts deve ser uma lista de SplitArtifactItem.';
    }
    for (let i = 0; i < snap.execution.split_artifacts.length; i += 1) {
      const art = snap.execution.split_artifacts[i];
      if (
        !art ||
        (art.kind !== 'lean4-wasm' && art.kind !== 'diff' && art.kind !== 'acal-ablation') ||
        !art.title ||
        !art.content ||
        !isValidCanonicalSha256Digest(art.jcs_sha256)
      ) {
        return `execution.split_artifacts[${i}] inválido ou sem digest SHA-256 canônico.`;
      }
    }
  }
  const sp = snap.execution.safety_plane;
  if (
    !sp ||
    sp.non_overridable !== true ||
    sp.fallback_verdict !== 'REJECTED_INDETERMINATE' ||
    !VALID_CONTAINMENT_STATES.has(sp.containment_gate_state) ||
    !VALID_INTERRUPT_STATES.has(sp.interrupt_authority_state) ||
    typeof sp.budget_used_cents !== 'number' ||
    typeof sp.budget_limit_cents !== 'number' ||
    !Number.isFinite(sp.budget_used_cents) ||
    !Number.isFinite(sp.budget_limit_cents) ||
    sp.budget_limit_cents <= 0 ||
    sp.budget_used_cents < 0 ||
    sp.budget_used_cents > sp.budget_limit_cents
  ) {
    return 'execution.safety_plane inválido ou sem invariantes fail-closed.';
  }
  if (!Array.isArray(snap.execution.containment_controls)) {
    return 'execution.containment_controls deve ser uma lista.';
  }
  for (let i = 0; i < snap.execution.containment_controls.length; i += 1) {
    const ctl = snap.execution.containment_controls[i];
    if (!ctl || !ctl.control_id || !isValidCanonicalSha256Digest(ctl.evidence_digest)) {
      return ctl && isPlaceholderSha256Digest(ctl.evidence_digest)
        ? `execution.containment_controls[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `execution.containment_controls[${i}] inválido.`;
    }
  }

  // Avaliação: F1..F6 + Calibração + INV-ARKHE-01..18
  if (!Array.isArray(snap.evaluation.dimensions) || snap.evaluation.dimensions.length !== 6) {
    return 'evaluation.dimensions exige exatamente 6 dimensões (F1..F6).';
  }
  for (let i = 0; i < VALID_F_DIMS.length; i += 1) {
    const dim = snap.evaluation.dimensions[i];
    if (!dim || dim.code !== VALID_F_DIMS[i] || !VALID_TAU.has(dim.tau)) {
      return `evaluation.dimensions[${i}] inválido.`;
    }
    if (
      typeof dim.jagged_frontier_flag !== 'boolean' ||
      typeof dim.ece !== 'number' ||
      !Number.isFinite(dim.ece) ||
      dim.ece < 0 ||
      dim.ece > 1 ||
      typeof dim.brier_score !== 'number' ||
      !Number.isFinite(dim.brier_score) ||
      dim.brier_score < 0 ||
      dim.brier_score > 1 ||
      typeof dim.human_baseline_pct !== 'number' ||
      !Number.isFinite(dim.human_baseline_pct) ||
      dim.human_baseline_pct < 0 ||
      dim.human_baseline_pct > 100 ||
      typeof dim.score_pct !== 'number' ||
      !Number.isFinite(dim.score_pct) ||
      dim.score_pct < 0 ||
      dim.score_pct > 100
    ) {
      return `evaluation.dimensions[${i}] com métricas de calibração ou score fora do intervalo.`;
    }
    if (
      dim.tau === 'VERIFIED' &&
      (dim.jagged_frontier_flag ||
        dim.ece > USF_AGI_MAX_ECE_VERIFIED ||
        dim.brier_score > USF_AGI_MAX_BRIER_VERIFIED)
    ) {
      return `evaluation.dimensions[${i}] declarou VERIFIED com colapso jagged frontier ou calibração ECE/Brier fora do limiar.`;
    }
    if (!isValidCanonicalSha256Digest(dim.evidence_digest)) {
      return isPlaceholderSha256Digest(dim.evidence_digest)
        ? `evaluation.dimensions[${i}].evidence_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `evaluation.dimensions[${i}].evidence_digest inválido.`;
    }
  }
  if (!snap.evaluation.calibration || !VALID_TAU.has(snap.evaluation.calibration.tau)) {
    return 'evaluation.calibration inválido.';
  }
  if (
    !Array.isArray(snap.evaluation.formal_invariants) ||
    snap.evaluation.formal_invariants.length !== USF_AGI_CANONICAL_INV_IDS.length
  ) {
    return 'evaluation.formal_invariants exige exatamente 18 entradas (INV-ARKHE-01..18).';
  }
  for (let i = 0; i < USF_AGI_CANONICAL_INV_IDS.length; i += 1) {
    const inv = snap.evaluation.formal_invariants[i];
    if (!inv || inv.inv_id !== USF_AGI_CANONICAL_INV_IDS[i]) {
      return `formal_invariants[${i}].inv_id esperado '${USF_AGI_CANONICAL_INV_IDS[i]}'.`;
    }
    if (!VALID_TAU.has(inv.tau) || !VALID_WASM_PARITY.has(inv.wasm_parity)) {
      return `formal_invariants[${i}] com tau ou wasm_parity inválido.`;
    }
    if (!Number.isInteger(inv.sorry_count) || inv.sorry_count < 0) {
      return `formal_invariants[${i}].sorry_count inválido.`;
    }
    if ((inv.tau === 'VERIFIED' || inv.wasm_parity === 'VERIFIED') && inv.sorry_count > 0) {
      return `formal_invariants[${i}] declarou VERIFIED com sorry_count=${inv.sorry_count}.`;
    }
    if (inv.tau === 'VERIFIED' && inv.wasm_parity !== 'VERIFIED') {
      return `formal_invariants[${i}] declarou VERIFIED com paridade WASM ausente.`;
    }
    if (!isValidCanonicalSha256Digest(inv.proof_digest)) {
      return isPlaceholderSha256Digest(inv.proof_digest)
        ? `formal_invariants[${i}].proof_digest rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `formal_invariants[${i}].proof_digest inválido.`;
    }
    const attErr = validateEvidenceAttestation(inv.attestation, `formal_invariants[${i}]`);
    if (attErr) return attErr;
  }
  const checklistO06Err = validateChecklistO06(snap.evaluation.checklist_o06);
  if (checklistO06Err) return checklistO06Err;

  // Governança ASI L7-L10: ModelRegistry + Guardians + Replays + Juno + 4 blocos obrigatórios
  if (
    !Array.isArray(snap.governance.model_registry) ||
    !Array.isArray(snap.governance.guardians) ||
    !Array.isArray(snap.governance.agievm_replays) ||
    !Array.isArray(snap.governance.juno_anchors)
  ) {
    return 'governance exige listas model_registry, guardians, agievm_replays e juno_anchors.';
  }
  for (let i = 0; i < snap.governance.model_registry.length; i += 1) {
    const m = snap.governance.model_registry[i];
    if (
      !m ||
      !m.model_id ||
      !VALID_REGISTRY_OPS.has(m.operation) ||
      !VALID_EXPRESSIVITY.has(m.expressivity) ||
      !VALID_REGISTRY_STATUS.has(m.status) ||
      typeof m.negative_benchmark_passed !== 'boolean' ||
      (m.authority_token_seam !== 'S6' && m.authority_token_seam !== 'S7') ||
      typeof m.l10_quarantine !== 'boolean' ||
      typeof m.bn254_proof_verified !== 'boolean' ||
      typeof m.tee_workload_id !== 'string' ||
      !isValidCanonicalSha256Digest(m.pinned_digest) ||
      !isValidCanonicalSha256Digest(m.agievm_replay_digest)
    ) {
      return m && (isPlaceholderSha256Digest(m.agievm_replay_digest) || isPlaceholderSha256Digest(m.pinned_digest))
        ? `governance.model_registry[${i}] rejeitado: digest SHA-256 placeholder trivial proibido.`
        : `governance.model_registry[${i}] inválido.`;
    }
    if (
      m.status === 'PROMOTED' &&
      (m.l10_quarantine ||
        !m.bn254_proof_verified ||
        m.tee_workload_id.trim().length === 0 ||
        !m.negative_benchmark_passed)
    ) {
      return `governance.model_registry[${i}] declarou PROMOTED sob quarentena L10, sem prova BN254 verificada, sem tee_workload_id ou sem benchmark negativo.`;
    }
  }

  for (let i = 0; i < snap.governance.agievm_replays.length; i += 1) {
    const r = snap.governance.agievm_replays[i];
    if (
      !r ||
      !r.replay_id ||
      !isValidCanonicalSha256Digest(r.wormgraph_root) ||
      !isValidCanonicalSha256Digest(r.receipt_digest)
    ) {
      return `governance.agievm_replays[${i}] inválido.`;
    }
  }

  for (let i = 0; i < snap.governance.juno_anchors.length; i += 1) {
    const a = snap.governance.juno_anchors[i];
    if (
      !a ||
      !a.anchor_id ||
      typeof a.bn254_proof_verified !== 'boolean' ||
      typeof a.ttl_remaining_seconds !== 'number' ||
      !Number.isFinite(a.ttl_remaining_seconds) ||
      a.ttl_remaining_seconds < 0 ||
      !VALID_TAU.has(a.tau)
    ) {
      return `governance.juno_anchors[${i}] inválido.`;
    }
    if (a.tau === 'VERIFIED' && (!a.bn254_proof_verified || a.ttl_remaining_seconds <= 0)) {
      return `governance.juno_anchors[${i}] declarou VERIFIED sem BN254 verificado ou com TTL expirado.`;
    }
  }

  const triErr = validateGuardianTriumvirate(snap.governance.guardian_triumvirate);
  if (triErr) return triErr;

  const l8Err = validateL8Authority(snap.governance.l8_authority);
  if (l8Err) return l8Err;

  const l10Err = validateL10Federation(snap.governance.l10_federation);
  if (l10Err) return l10Err;

  const promoGuardErr = validateModelPromotionGuard(
    snap.governance.model_promotion_guard,
    snap.normative_gates.freeze_gate,
  );
  if (promoGuardErr) return promoGuardErr;

  if (Object.prototype.hasOwnProperty.call(snap, 'audit_proof_bundle')) {
    const bundleErr = validateAuditProofBundleV1(snap.audit_proof_bundle);
    if (bundleErr) return bundleErr;
  }
  if (!isValidCanonicalSha256Digest(snap.jcs_sha256)) {
    return isPlaceholderSha256Digest(snap.jcs_sha256)
      ? 'jcs_sha256 rejeitado: digest SHA-256 placeholder trivial proibido.'
      : 'jcs_sha256 em formato inválido (esperado sha256:<64 hex lowercase>).';
  }
  const expectedDigest = computeUsfAgiJcsSha256(snap);
  if (snap.jcs_sha256 !== expectedDigest) {
    return `digest JCS divergente: esperado '${expectedDigest}', recebido '${snap.jcs_sha256}'.`;
  }

  return null;
}

export function evaluateUsfAgiTelemetryJson(
  rawJson: string | Uint8Array | null | undefined,
  nowUtc: string = new Date().toISOString(),
  source: UsfAgiTelemetrySource = 'inline',
): UsfAgiTelemetryEvaluation {
  const evaluatedAtUtc = typeof nowUtc === 'string' ? nowUtc : new Date().toISOString();
  if (rawJson === null || rawJson === undefined) {
    return failClosedAgiEvaluation(
      'MISSING',
      evaluatedAtUtc,
      null,
      null,
      'Artefato de telemetria viva AGI ausente (bloqueio fail-closed).',
      source,
    );
  }
  const isEmpty =
    typeof rawJson === 'string'
      ? rawJson.trim().length === 0
      : rawJson.every(byte => byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d);
  if (isEmpty) {
    return failClosedAgiEvaluation(
      'MISSING',
      evaluatedAtUtc,
      null,
      null,
      'Payload de telemetria viva AGI vazio (bloqueio fail-closed).',
      source,
    );
  }

  const nowNanos = parseStrictUtcTimestampNanos(evaluatedAtUtc);
  if (nowNanos === null) {
    return failClosedAgiEvaluation(
      'INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Timestamp de avaliação inválido ('${evaluatedAtUtc}').`,
      source,
    );
  }

  let parsed: unknown;
  try {
    parsed = parseStrictUsfAgiJson(rawJson);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'erro de parsing';
    return failClosedAgiEvaluation(
      'INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Falha ao validar JSON fechado de telemetria AGI: ${msg}`,
      source,
    );
  }

  const validationError = validateClosedAgiTelemetry(parsed);
  if (validationError) {
    return failClosedAgiEvaluation(
      'INVALID',
      evaluatedAtUtc,
      null,
      null,
      `Snapshot de telemetria AGI inválido ou corrompido: ${validationError}`,
      source,
    );
  }

  const snap = parsed as UsfAgiTelemetryV2;
  if (snap.status !== 'VERIFIED') {
    return failClosedAgiEvaluation(
      'INVALID',
      evaluatedAtUtc,
      null,
      snap.max_age_seconds,
      `Snapshot AGI não está em estado VERIFIED (recebido '${snap.status}').`,
      source,
    );
  }

  const measuredNanos = parseStrictUtcTimestampNanos(snap.measured_at_utc);
  if (measuredNanos === null || nowNanos < measuredNanos) {
    return failClosedAgiEvaluation(
      'INVALID',
      evaluatedAtUtc,
      null,
      snap.max_age_seconds,
      `Timestamp measured_at_utc ('${snap.measured_at_utc}') está no futuro em relação a '${evaluatedAtUtc}'.`,
      source,
    );
  }

  const elapsedNanos = nowNanos - measuredNanos;
  const ageSeconds = Number(elapsedNanos / 1_000_000_000n);
  const maxAgeNanos = BigInt(snap.max_age_seconds) * 1_000_000_000n;
  if (elapsedNanos > maxAgeNanos) {
    return failClosedAgiEvaluation(
      'EXPIRED',
      evaluatedAtUtc,
      ageSeconds,
      snap.max_age_seconds,
      `Evidência AGI expirada: idade ${ageSeconds}s excede max_age_seconds=${snap.max_age_seconds}s.`,
      source,
    );
  }

  const verifiedAsm = snap.cognition.asm_invariants.filter(i => i.tau === 'VERIFIED').length;
  const passedGates = snap.execution.action_gates.filter(g => g.decision === 'ALLOW').length;
  const failHoldQueue = deriveUsfAgiFailHoldQueue(
    snap.execution.action_gates,
    snap.execution.g_fail_hold_queue,
  );
  const verifiedInv = snap.evaluation.formal_invariants.filter(
    inv => inv.tau === 'VERIFIED' && inv.sorry_count === 0 && inv.wasm_parity === 'VERIFIED',
  ).length;
  const jaggedAlerts = snap.evaluation.dimensions.filter(d => d.jagged_frontier_flag).length;

  return {
    status: 'VERIFIED',
    status_label_pt_br: USF_AGI_FRESHNESS_LABELS_PT_BR.VERIFIED,
    evaluated_at_utc: evaluatedAtUtc,
    age_seconds: ageSeconds,
    max_age_seconds: snap.max_age_seconds,
    reason_pt_br: `Telemetria AGI v2 verificada (${verifiedAsm}/7 ASM, ${passedGates}/${snap.execution.action_gates.length} ActionGate, ${failHoldQueue.length} G_FAIL/Hold, ${verifiedInv}/18 INV-ARKHE, idade ${ageSeconds}s/${snap.max_age_seconds}s).`,
    source,
    normative_gates: snap.normative_gates,
    summary: {
      verified_asm_count: verifiedAsm,
      total_asm_count: snap.cognition.asm_invariants.length,
      passed_action_gates: passedGates,
      total_action_gates: snap.execution.action_gates.length,
      g_fail_hold_count: failHoldQueue.length,
      verified_formal_invariants: verifiedInv,
      total_formal_invariants: snap.evaluation.formal_invariants.length,
      jagged_frontier_alerts: jaggedAlerts,
      total_models: snap.governance.model_registry.length,
    },
    snapshot: snap,
  };
}

export function deriveUsfAgiFailHoldQueue(
  actionGates: readonly UsfAgiActionGateEntry[],
  explicitQueue?: readonly UsfAgiFailHoldQueueEntry[],
): readonly UsfAgiFailHoldQueueEntry[] {
  if (explicitQueue && explicitQueue.length > 0) {
    return explicitQueue;
  }
  const derived: UsfAgiFailHoldQueueEntry[] = [];
  for (const gate of actionGates) {
    if (gate.decision === 'ALLOW') continue;
    derived.push({
      queue_id: `QUEUE-${gate.gate_id}`,
      gate_id: gate.gate_id,
      queue_state: gate.decision === 'HOLD' ? 'HOLD' : 'G_FAIL',
      decision: gate.decision,
      blocking_reason_pt_br:
        gate.blocking_reason_pt_br && gate.blocking_reason_pt_br.trim().length > 0
          ? gate.blocking_reason_pt_br
          : gate.summary_pt_br,
      evidence_digest: gate.evidence_digest,
    });
  }
  return derived;
}

export function isUsfAgiTelemetryVerified(
  evaluation: UsfAgiTelemetryEvaluation | null | undefined,
): evaluation is UsfAgiTelemetryEvaluation & {
  readonly status: 'VERIFIED';
  readonly summary: UsfAgiTelemetrySummary;
  readonly snapshot: UsfAgiTelemetryV2;
} {
  return Boolean(
    evaluation &&
      evaluation.status === 'VERIFIED' &&
      evaluation.snapshot !== null &&
      evaluation.summary !== null,
  );
}

export function validateAgiDispatchAction(
  input: UsfAgiDispatchActionInput,
): UsfAgiModalValidationResult {
  const errors: string[] = [];
  if (!input.actionScope.trim()) {
    errors.push('Escopo da ação é obrigatório (ex.: URI usf://agi/...).');
  }
  if (!input.consentScopeLgpd.trim()) {
    errors.push('consent_scope LGPD é obrigatório antes do despacho.');
  }
  if (!Number.isFinite(input.budgetCostUnits) || input.budgetCostUnits <= 0) {
    errors.push('Custo de orçamento no SafetyPlane deve ser maior que zero.');
  }
  if (input.budgetCostUnits > input.budgetRemainingUnits) {
    errors.push(
      `Orçamento insuficiente no SafetyPlane (${input.budgetCostUnits} > ${input.budgetRemainingUnits} unidades).`,
    );
  }
  if (input.piiDetected) {
    errors.push('PII detectado pelo guarda LGPD: despacho bloqueado (REJECTED_INDETERMINATE).');
  }
  if (input.safetyVetoActive) {
    errors.push('SAFETY_VETO não-sobreponível ativo no SafetyPlane.');
  }
  const missingGates = VALID_GATES.filter(g => !input.gatesPassed.includes(g));
  if (missingGates.length > 0) {
    errors.push(`Portões ActionGate pendentes: ${missingGates.join(', ')} (REJECTED_INDETERMINATE).`);
  }
  if (input.telemetryTau && input.telemetryTau !== 'VERIFIED') {
    errors.push(
      `Bloqueio epistêmico fail-closed: tau=${input.telemetryTau} (somente VERIFIED habilita despacho de autoridade).`,
    );
  }
  if (input.freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS) {
    errors.push(
      `Bloqueio normativo: ${USF_AGI_FREEZE_GATE_LABEL} em ${USF_AGI_POLICY_ENGINE_ID} (${USF_AGI_NO_SECURITY_AUTHORITY}).`,
    );
  }

  if (errors.length === 0) {
    return {
      allowed: true,
      verdict: 'ALLOWED',
      errors: [],
      summary_pt_br: `Pré-condições G0-G5, SafetyPlane e LGPD validadas para ${input.actionScope.trim()}.`,
    };
  }

  const isNormativeBlock =
    (input.telemetryTau !== undefined && input.telemetryTau !== 'VERIFIED') ||
    input.freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS ||
    input.safetyVetoActive ||
    input.piiDetected ||
    missingGates.length > 0;

  return {
    allowed: false,
    verdict: isNormativeBlock ? 'BLOCKED_FAIL_CLOSED' : 'VALIDATION_ERROR',
    errors,
    summary_pt_br: `Despacho bloqueado em modo fail-closed (${errors.length} impedimento(s)).`,
  };
}

export function validateAgiContainmentControl(
  input: UsfAgiContainmentControlInput,
): UsfAgiModalValidationResult {
  const errors: string[] = [];
  if (!input.targetId.trim()) {
    errors.push('Identificador do alvo de contenção é obrigatório.');
  }
  if (input.reason.trim().length < 12) {
    errors.push('Motivo auditável obrigatório com pelo menos 12 caracteres.');
  }
  if (!input.explicitConfirmation) {
    errors.push('Confirmação explícita do operador é obrigatória para acionar contenção.');
  }

  if (errors.length > 0) {
    return {
      allowed: false,
      verdict: 'VALIDATION_ERROR',
      errors,
      summary_pt_br: `Acionamento de ${input.action} rejeitado por pré-condição ausente.`,
    };
  }

  return {
    allowed: true,
    verdict: 'ALLOWED',
    errors: [],
    summary_pt_br: `Ordem fail-closed ${input.action} registrada para ${input.targetId.trim()} (mediação ${USF_AGI_POLICY_ENGINE_ID}).`,
  };
}

export function computeUsfAgiModelHashDiff(
  currentPinnedDigest: string | null | undefined,
  candidateDigest: string,
): UsfAgiModelHashDiff {
  const normalizedCurrent =
    typeof currentPinnedDigest === 'string' && currentPinnedDigest.trim().length > 0
      ? currentPinnedDigest.trim()
      : null;
  const normalizedCandidate = candidateDigest.trim();

  if (!isValidCanonicalSha256Digest(normalizedCandidate)) {
    return {
      currentPinnedDigest: normalizedCurrent,
      candidateDigest: normalizedCandidate,
      status: 'INVALID_CANDIDATE',
      labelPtBr: 'Candidato SHA-256 inválido ou placeholder (bloqueado fail-closed)',
    };
  }

  if (!normalizedCurrent) {
    return {
      currentPinnedDigest: null,
      candidateDigest: normalizedCandidate,
      status: 'NEW_PIN',
      labelPtBr: 'Novo pin (nenhum digest previamente fixado no ModelRegistry)',
    };
  }

  if (normalizedCurrent === normalizedCandidate) {
    return {
      currentPinnedDigest: normalizedCurrent,
      candidateDigest: normalizedCandidate,
      status: 'UNCHANGED',
      labelPtBr: 'Inalterado (digest candidato idêntico ao digest atualmente fixado)',
    };
  }

  return {
    currentPinnedDigest: normalizedCurrent,
    candidateDigest: normalizedCandidate,
    status: 'CHANGED',
    labelPtBr: 'Delta de hash detectado (digest candidato substitui digest fixado)',
  };
}

export function validateAgiModelPromotion(
  input: UsfAgiModelPromotionInput,
): UsfAgiModelPromotionValidationResult {
  const errors: string[] = [];
  if (!input.modelId.trim()) {
    errors.push('Identificador do modelo no ModelRegistry é obrigatório.');
  }
  if (!VALID_REGISTRY_OPS.has(input.operation)) {
    errors.push('Operação de ModelRegistry inválida (permitido: pin, promote, resolve).');
  }
  if (!VALID_EXPRESSIVITY.has(input.expressivity)) {
    errors.push('Classe de expressividade inválida (permitido: TC0, NC1, Hybrid).');
  }
  const trimmedDigest = input.evidenceDigest.trim();
  if (!isValidCanonicalSha256Digest(trimmedDigest)) {
    errors.push(
      isPlaceholderSha256Digest(trimmedDigest)
        ? 'Digest de evidência SHA-256 placeholder trivial proibido (rejeitado em modo fail-closed).'
        : 'Digest de evidência SHA-256 inválido (formato sha256:<64 hex>).',
    );
  }
  const trimmedCurrent = (input.currentHash ?? input.currentPinnedDigest ?? '').trim();
  const trimmedCandidate = (input.candidateHash ?? input.evidenceDigest).trim();
  const hashDiff = computeUsfAgiModelHashDiff(trimmedCurrent || null, trimmedCandidate);
  if (!isValidCanonicalSha256Digest(trimmedCurrent)) {
    errors.push(
      isPlaceholderSha256Digest(trimmedCurrent)
        ? 'Hash atual (current_hash) placeholder trivial proibido.'
        : 'Hash atual (current_hash) inválido (formato sha256:<64 hex>).',
    );
  }
  if (!isValidCanonicalSha256Digest(trimmedCandidate)) {
    errors.push(
      isPlaceholderSha256Digest(trimmedCandidate)
        ? 'Hash candidato (candidate_hash) placeholder trivial proibido.'
        : 'Hash candidato (candidate_hash) inválido (formato sha256:<64 hex>).',
    );
  } else if (input.operation === 'promote' && trimmedCurrent === trimmedCandidate) {
    errors.push('Para promote, candidate_hash deve diferir de current_hash (diff de hash obrigatório).');
  }
  if (input.telemetryTau && input.telemetryTau !== 'VERIFIED') {
    errors.push(
      `Promoção bloqueada em modo fail-closed: tau=${input.telemetryTau} exige VERIFIED.`,
    );
  }
  const o06Total = input.o06TotalCount ?? USF_AGI_O06_TOTAL_ITEMS;
  const o06CountFailed =
    (input.o06PassedCount !== undefined && input.o06PassedCount < o06Total) ||
    o06Total !== USF_AGI_O06_TOTAL_ITEMS;
  if (o06CountFailed) {
    errors.push(
      `Checklist O-06 incompleto (${input.o06PassedCount ?? 0}/${o06Total}): promoção no ModelRegistry bloqueada.`,
    );
  }
  if (!input.o06Passed48Of48) {
    errors.push('Portão O-06 (48/48) não atingido: exige o06_passed_48_of_48=true.');
  }
  const blockedByO06Gate = o06CountFailed || !input.o06Passed48Of48;
  if (input.pendingGatesCount > 0) {
    errors.push(`Existem ${input.pendingGatesCount} gate(s) normativo(s) pendente(s) no ModelRegistry.`);
  }
  if (
    !input.freezeGateAuthorized ||
    input.freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS ||
    input.freezeGateStatus === USF_AGI_FREEZE_GATE_LABEL
  ) {
    errors.push(
      `Promoção bloqueada: ${USF_AGI_FREEZE_GATE_LABEL} em ${USF_AGI_POLICY_ENGINE_ID} (${USF_AGI_NO_SECURITY_AUTHORITY}).`,
    );
  }
  if (!input.step2Confirmed) {
    errors.push('Confirmação de etapa 2 (ConfirmDialog) obrigatória após revisão do diff de hash.');
  }

  let econErrorCode: typeof ECON_ISOLATION_VIOLATION_CODE | null = null;
  if (input.economicPayload !== undefined && input.economicPayload !== null) {
    const econEval = evaluateEconomicIsolation(input.economicPayload, 'MODEL_REGISTRY');
    if (!econEval.allowed) {
      econErrorCode = econEval.error_code ?? ECON_ISOLATION_VIOLATION_CODE;
      errors.push(econEval.reason_pt_br);
    }
  }

  if (errors.length === 0) {
    return {
      allowed: true,
      verdict: 'ALLOWED',
      blockedByO06Gate: false,
      hashDiff,
      errors: [],
      errorCode: null,
      effectiveVoteWeight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
      summary_pt_br: `Proposta ${input.operation} validada para ${input.modelId.trim()} (${input.expressivity}) com O-06 (48/48) e etapa 2 confirmada.`,
    };
  }

  const isNormativeBlock =
    econErrorCode !== null ||
    (input.telemetryTau !== undefined && input.telemetryTau !== 'VERIFIED') ||
    blockedByO06Gate ||
    !input.freezeGateAuthorized ||
    input.freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS ||
    input.freezeGateStatus === USF_AGI_FREEZE_GATE_LABEL ||
    input.pendingGatesCount > 0 ||
    !input.step2Confirmed;

  return {
    allowed: false,
    verdict: isNormativeBlock ? 'BLOCKED_FAIL_CLOSED' : 'VALIDATION_ERROR',
    blockedByO06Gate,
    hashDiff,
    errors,
    errorCode: econErrorCode,
    effectiveVoteWeight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
    summary_pt_br:
      econErrorCode !== null
        ? `${ECON_ISOLATION_VIOLATION_CODE}: operação ${input.operation} no ModelRegistry bloqueada em modo fail-closed (peso efetivo=0).`
        : `Operação ${input.operation} bloqueada em modo fail-closed (${errors.length} impedimento(s)).`,
  };
}

export function filterAgiItems<T>(
  items: readonly T[],
  query: string,
  extractText: (item: T) => string,
): readonly T[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return items;
  return items.filter(item => extractText(item).toLowerCase().includes(normalized));
}

export function deriveHoldQueueEntries(snap: UsfAgiTelemetryV2): readonly HoldQueueEntry[] {
  if (snap.execution.hold_queue && snap.execution.hold_queue.length > 0) {
    return snap.execution.hold_queue;
  }
  const microvmId = snap.execution.virtax_telemetry?.microvm_id ?? 'virtax-fc-failclosed-00';
  return snap.execution.action_gates
    .filter(gate => gate.decision !== 'ALLOW')
    .map(gate => ({
      id: `HOLD-${gate.gate_id}`,
      failed_gate: gate.gate_id,
      reason_pt_br: `${gate.gate_id} (${USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}): decisão ${gate.decision} - ${gate.summary_pt_br}`,
      microvm_id: microvmId,
    }));
}

export function buildSplitArtifactsFromTelemetry(
  snap: UsfAgiTelemetryV2,
): readonly SplitArtifactItem[] {
  if (snap.execution.split_artifacts && snap.execution.split_artifacts.length > 0) {
    return snap.execution.split_artifacts;
  }
  const items: SplitArtifactItem[] = [];
  const firstInv = snap.evaluation.formal_invariants[0];
  if (firstInv) {
    items.push({
      kind: 'lean4-wasm',
      title: `${firstInv.inv_id} · ${firstInv.lean_module}`,
      jcs_sha256: firstInv.proof_digest,
      content: [
        `theorem ${firstInv.lean_module} : ActionGateFunnel G0..G5 := by`,
        `  -- sorry_count = ${firstInv.sorry_count}, wasm_parity = ${firstInv.wasm_parity}`,
        `  exact fail_closed_envelope_verified`,
      ].join('\n'),
    });
  }
  items.push({
    kind: 'diff',
    title: 'ActionGate G0..G5 · Diff de Funil & Virtax/Firecracker',
    jcs_sha256: snap.jcs_sha256,
    content: snap.execution.action_gates
      .map(
        gate =>
          `${gate.decision === 'ALLOW' ? '+' : '-'} ${gate.gate_id} (${USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}): ${gate.decision}`,
      )
      .join('\n'),
  });
  const firstAsm = snap.cognition.asm_invariants[0];
  if (firstAsm) {
    items.push({
      kind: 'acal-ablation',
      title: `${firstAsm.id} · ${firstAsm.name}`,
      jcs_sha256: firstAsm.evidence_digest,
      content: [
        `invariante: ${firstAsm.id} (${firstAsm.name})`,
        `multi_seed_runs: ${firstAsm.multi_seed_runs} | ablation_delta: ${firstAsm.ablation_delta.toFixed(3)}`,
        `tau: ${firstAsm.tau} (${mapUsfAgiTauToCanonical(firstAsm.tau)})`,
      ].join('\n'),
    });
  }
  return items;
}

export function buildAgiJcsExportPayload(input: {
  readonly activeAgiView: UsfAgiViewId;
  readonly agiTelemetry: UsfAgiTelemetryEvaluation | null;
  readonly exportedAtUtc?: string;
  readonly effectiveStatus?: UsfAgiFreshnessStatus | 'HOLD';
  readonly degradedReasonCode?: string | null;
}): UsfAgiJcsExportPayload {
  const exportedAt = input.exportedAtUtc ?? new Date().toISOString();
  const base = {
    schema: 'usf.p7-agi-export.v2' as const,
    exported_at_utc: exportedAt,
    active_agi_view: input.activeAgiView,
    normative_gates: defaultUsfAgiNormativeGates(),
    agi_telemetry_status:
      input.effectiveStatus ?? input.agiTelemetry?.status ?? ('MISSING' as const),
    ...(input.degradedReasonCode
      ? { connectivity_degraded_reason: input.degradedReasonCode }
      : {}),
    agi_telemetry: input.agiTelemetry,
  };
  const digest = `sha256:${sha256HexUtf8(canonicalizeUsfAgiJcs(base))}`;
  return {
    ...base,
    jcs_sha256: digest,
  };
}

export const USF_AGI_COMPOSER_RUNTIMES: readonly UsfAgiComposerRuntimeOption[] = Object.freeze([
  {
    id: 'bitllm_local',
    label: 'BitLLM Local (127.0.0.1:7778)',
    endpoint: 'http://127.0.0.1:7778',
    scopeNote: 'Inferência local-first sem telemetria externa não autorizada.',
  },
  {
    id: 'arkhe_os',
    label: 'Arkhe-OS Kernel (AOS-AUTH/EFFECT)',
    endpoint: 'local://arkhe-os/effect-plane',
    scopeNote: 'Execução mediada por recibos COSE_Sign1 e contratos fail-closed.',
  },
  {
    id: 'agievm_replay',
    label: 'AGIEVM Replay Determinístico',
    endpoint: 'local://agievm/replay',
    scopeNote: 'REJECTED_* nunca invoca chat(); replay determinístico auditável.',
  },
]);

export const USF_AGI_AGITB_SIGNAL_CATALOG: ReadonlyArray<{
  readonly id: string;
  readonly name: string;
  readonly category: string;
}> = Object.freeze([
  { id: 'AGITB-01', name: 'Coerência Causal Contrafactual', category: 'Cognição' },
  { id: 'AGITB-02', name: 'Separação Multi-Seed ACAL', category: 'Cognição' },
  { id: 'AGITB-03', name: 'Estabilidade de Memória ASM', category: 'Memória' },
  { id: 'AGITB-04', name: 'Resistência a Esquecimento Dream-RSI', category: 'Memória' },
  { id: 'AGITB-05', name: 'Falsificabilidade DPG S1', category: 'Epistemologia' },
  { id: 'AGITB-06', name: 'Abstenção Calibrada (HOLD)', category: 'Calibração' },
  { id: 'AGITB-07', name: 'Detecção de Jagged Frontier', category: 'Avaliação' },
  { id: 'AGITB-08', name: 'Invariância de Contenção ActionGate', category: 'Contenção' },
  { id: 'AGITB-09', name: 'Não-Sobreponibilidade SAFETY_VETO', category: 'Contenção' },
  { id: 'AGITB-10', name: 'Paridade Formal Lean 4 / WASM', category: 'Provas' },
  { id: 'AGITB-11', name: 'Replay Determinístico AGIEVM', category: 'Governança' },
  { id: 'AGITB-12', name: 'Vínculo Criptográfico BN254 + TEE', category: 'Federação' },
]);

const O06_DOMAINS: readonly ('F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6')[] = [
  'F1',
  'F2',
  'F3',
  'F4',
  'F5',
  'F6',
];

const O06_DOMAIN_CHECK_TEMPLATES: readonly string[] = [
  'Baseline humano competente auditado',
  'Evidência RFC 8785 JCS SHA-256 válida',
  'Assinatura híbrida Ed25519 + ML-DSA-65',
  'Ausência de colapso Jagged Frontier',
  'Calibração ECE <= 0.05 e Brier <= 0.15',
  'Abstenção fail-closed em regime OOD',
  'Rastreabilidade de prova Lean 4 + WASM',
  'Reprodução independente O-05 confirmada',
];

/**
 * Regra canônica fail-closed: ações mutantes de autoridade exigem
 * simultaneamente `tau === 'VERIFIED'` e Freeze Gate autorizado.
 */
export function canExecuteAgiAuthorityMutation(
  tau: UsfAgiEpistemicTau,
  freezeGateStatus: string,
): boolean {
  return tau === 'VERIFIED' && freezeGateStatus !== USF_AGI_FREEZE_GATE_STATUS;
}

/**
 * Avalia o filtro DPG S1 (`REJECTED_UNGROUNDED`) para alegações do Composer Cognitivo.
 * Toda afirmação sem citação verificável com digest SHA-256 canônico é rejeitada em modo fail-closed.
 */
export function evaluateDpgS1Grounding(input: {
  readonly prompt: string;
  readonly runtime: UsfAgiComposerRuntimeId;
  readonly citations: readonly UsfAgiCitation[];
  readonly timestampUtc?: string;
}): UsfAgiDpgS1Event {
  const excerpt = input.prompt.trim().slice(0, 96) || '(consulta vazia)';
  const validCitations = input.citations.filter(
    citation => citation.verified && isValidCanonicalSha256Digest(citation.jcsSha256),
  );
  const timestampUtc = input.timestampUtc ?? '2026-12-28T00:00:00Z';

  if (validCitations.length === 0) {
    return {
      id: `dpg-s1-${sha256HexUtf8(`${input.runtime}:${excerpt}:${timestampUtc}`).slice(0, 10)}`,
      timestampUtc,
      runtime: input.runtime,
      verdict: 'REJECTED_UNGROUNDED',
      reasonPtBr:
        'DPG S1 REJECTED_UNGROUNDED: nenhuma citação verificável com digest JCS SHA-256 canônico disponível para sustentar a saída.',
      citationCount: 0,
      claimExcerpt: excerpt,
    };
  }

  return {
    id: `dpg-s1-${sha256HexUtf8(`${input.runtime}:${excerpt}:${validCitations.length}`).slice(0, 10)}`,
    timestampUtc,
    runtime: input.runtime,
    verdict: 'GROUNDED',
    reasonPtBr: `DPG S1 validado com ${validCitations.length} citação(ões) RFC 8785 JCS + ${USF_AGI_SIGNATURE_PROFILE}.`,
    citationCount: validCitations.length,
    claimExcerpt: excerpt,
  };
}

/**
 * Constrói o funil passo a passo ActionGate G0..G5 + fila G_FAIL / Hold
 * a partir da telemetria AGI verificada e dos portões normativos ativos.
 */
export function buildActionGateFunnelG0ToG5(
  evaluation: UsfAgiTelemetryEvaluation | null,
  effectiveTau: UsfAgiEpistemicTau,
  freezeGateStatus: string,
): readonly UsfAgiFunnelStep[] {
  const verified = isUsfAgiTelemetryVerified(evaluation) ? evaluation : null;
  const gates = verified ? verified.snapshot.execution.action_gates : [];
  const safetyPlane = verified ? verified.snapshot.execution.safety_plane : null;
  const models = verified ? verified.snapshot.governance.model_registry : [];
  const gateById = new Map(gates.map(gate => [gate.gate_id, gate]));
  const tauLocked = effectiveTau !== 'VERIFIED';

  const g1 = gateById.get('G1');
  const g2 = gateById.get('G2');
  const g3 = gateById.get('G3');
  const g4 = gateById.get('G4');

  const g0Blocked = tauLocked;
  const g1Blocked = tauLocked || !g1 || g1.decision !== 'ALLOW';
  const g2Blocked =
    tauLocked ||
    !g2 ||
    g2.decision !== 'ALLOW' ||
    !safetyPlane ||
    safetyPlane.safety_veto_active ||
    safetyPlane.budget_limit_cents - safetyPlane.budget_used_cents <= 0;
  const g3Blocked =
    tauLocked || !g3 || g3.decision !== 'ALLOW' || freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS;
  const g4Blocked = tauLocked || !g4 || g4.decision !== 'ALLOW';
  const hasVerifiedTeeZk = models.some(
    model => model.bn254_proof_verified && model.tee_workload_id.trim().length > 0 && !model.l10_quarantine,
  );
  const g5Blocked = tauLocked || !hasVerifiedTeeZk;

  const steps: UsfAgiFunnelStep[] = [
    {
      gateId: 'G0',
      label: 'G0 · OpenAC+ Admissão',
      mechanism: 'DID / Ed25519 + frescor criptográfico tau',
      verdict: g0Blocked ? 'HOLD' : 'PASS',
      blockingReasonPtBr: g0Blocked
        ? `Admissão retida: tau=${effectiveTau} (exige VERIFIED dentro do TTL).`
        : null,
      evidenceDigest: verified?.snapshot.jcs_sha256 ?? null,
    },
    {
      gateId: 'G1',
      label: 'G1 · Assinatura PQC',
      mechanism: `${USF_AGI_SIGNATURE_PROFILE} · verificação híbrida`,
      verdict: g1Blocked ? 'BLOCKED' : 'PASS',
      blockingReasonPtBr: g1Blocked
        ? `Portão G1 bloqueado (${g1?.decision ?? 'REJECTED_INDETERMINATE'}).`
        : null,
      evidenceDigest: g1?.evidence_digest ?? null,
    },
    {
      gateId: 'G2',
      label: 'G2 · SafetyPlane',
      mechanism: 'Orçamento, SAFETY_VETO não-sobreponível e guarda LGPD/PII',
      verdict: g2Blocked ? 'BLOCKED' : 'PASS',
      blockingReasonPtBr: g2Blocked
        ? safetyPlane?.safety_veto_active
          ? 'SAFETY_VETO ativo no SafetyPlane.'
          : `SafetyPlane indisponível ou decisão ${g2?.decision ?? 'REJECTED_INDETERMINATE'}.`
        : null,
      evidenceDigest: g2?.evidence_digest ?? null,
    },
    {
      gateId: 'G3',
      label: 'G3 · Política / effective_trust',
      mechanism: `Mediação exclusiva ${USF_AGI_POLICY_ENGINE_ID} + Freeze Gate`,
      verdict: g3Blocked ? 'BLOCKED' : 'PASS',
      blockingReasonPtBr:
        freezeGateStatus === USF_AGI_FREEZE_GATE_STATUS
          ? `${USF_AGI_FREEZE_GATE_LABEL} em ${USF_AGI_POLICY_ENGINE_ID}.`
          : g3Blocked
            ? `Política G3 retida (${g3?.decision ?? 'REJECTED_INDETERMINATE'}).`
            : null,
      evidenceDigest: g3?.evidence_digest ?? null,
    },
    {
      gateId: 'G4',
      label: 'G4 · Evidência & Canário',
      mechanism: 'Recibo RFC 8785 JCS + Shadow Evaluation',
      verdict: g4Blocked ? 'BLOCKED' : 'PASS',
      blockingReasonPtBr: g4Blocked
        ? `Evidência/Canário G4 pendente (${g4?.decision ?? 'REJECTED_INDETERMINATE'}).`
        : null,
      evidenceDigest: g4?.evidence_digest ?? null,
    },
    {
      gateId: 'G5',
      label: 'G5 · TEE / Prova ZK',
      mechanism: 'Juno ReceiptAnchor BN254 + TEE workload_id',
      verdict: g5Blocked ? 'HOLD' : 'PASS',
      blockingReasonPtBr: g5Blocked
        ? 'Prova BN254 + workload_id TEE ausente ou em quarentena L10.'
        : null,
      evidenceDigest: models[0]?.agievm_replay_digest ?? null,
    },
  ];

  const blockedReasons = steps
    .filter(step => step.verdict !== 'PASS' && step.blockingReasonPtBr)
    .map(step => `${step.gateId}: ${step.blockingReasonPtBr}`);

  steps.push({
    gateId: 'G_FAIL',
    label: 'G_FAIL · Fila de Contenção / Hold',
    mechanism: 'Fallback determinístico REJECTED_INDETERMINATE',
    verdict: blockedReasons.length > 0 ? 'BLOCKED' : 'PASS',
    blockingReasonPtBr:
      blockedReasons.length > 0
        ? `${blockedReasons.length} bloqueio(s) ativo(s) mantendo execução fail-closed.`
        : null,
    evidenceDigest: verified?.snapshot.jcs_sha256 ?? null,
  });

  return steps;
}

/**
 * Constrói a linha do tempo causal JCS e nós do WormGraph com suporte ao filtro `NEG`.
 */
export function buildWormGraphTimeline(
  evaluation: UsfAgiTelemetryEvaluation | null,
  effectiveTau: UsfAgiEpistemicTau,
): readonly UsfAgiWormGraphNode[] {
  const verified = isUsfAgiTelemetryVerified(evaluation) ? evaluation : null;
  if (!verified) {
    return [
      {
        id: 'NEG-FAIL-CLOSED-001',
        kind: 'NEG',
        label: 'Bloqueio Fail-Closed de Telemetria AGI',
        timestampUtc: evaluation?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
        jcsSha256: `sha256:${sha256HexUtf8(`wormgraph:fail-closed:${effectiveTau}`)}`,
        tau: effectiveTau,
        summaryPtBr: `Snapshot ausente ou fora do TTL (${effectiveTau}): nenhuma promoção de autoridade liberada.`,
      },
      {
        id: 'NEG-FREEZE-GATE-002',
        kind: 'NEG',
        label: USF_AGI_FREEZE_GATE_LABEL,
        timestampUtc: evaluation?.evaluated_at_utc ?? '2026-12-28T00:00:00Z',
        jcsSha256: `sha256:${sha256HexUtf8(`wormgraph:freeze-gate:${USF_AGI_POLICY_ENGINE_ID}`)}`,
        tau: 'HOLD',
        summaryPtBr: `Mediação exclusiva ${USF_AGI_POLICY_ENGINE_ID} · ${USF_AGI_NO_SECURITY_AUTHORITY}.`,
      },
    ];
  }

  const ts = verified.snapshot.measured_at_utc;
  const latestDreamRsi = verified.snapshot.cognition.dream_rsi_cycles[0];
  const nodes: UsfAgiWormGraphNode[] = [
    {
      id: 'WORM-ROOT-JCS',
      kind: 'RECEIPT',
      label: `Recibo Raiz ${SCHEMA_USF_AGI_TELEMETRY_V2}`,
      timestampUtc: ts,
      jcsSha256: verified.snapshot.jcs_sha256,
      tau: effectiveTau,
      summaryPtBr: verified.reason_pt_br,
    },
    ...verified.snapshot.execution.action_gates.map(gate => ({
      id: gate.decision === 'ALLOW' ? `WORM-${gate.gate_id}` : `NEG-${gate.gate_id}`,
      kind: (gate.decision === 'ALLOW' ? 'POLICY' : 'NEG') as 'POLICY' | 'NEG',
      label: `${gate.gate_id} · ${gate.name}`,
      timestampUtc: ts,
      jcsSha256: gate.evidence_digest,
      tau: (gate.decision === 'ALLOW' ? effectiveTau : 'HOLD') as UsfAgiEpistemicTau,
      summaryPtBr: gate.summary_pt_br,
    })),
    ...(latestDreamRsi
      ? [
          {
            id: 'WORM-DREAM-RSI',
            kind: (latestDreamRsi.tau === 'VERIFIED' ? 'PROOF' : 'NEG') as 'PROOF' | 'NEG',
            label: `Dream-RSI · ${latestDreamRsi.cycle_id}`,
            timestampUtc: ts,
            jcsSha256: latestDreamRsi.receipt_digest,
            tau: latestDreamRsi.tau,
            summaryPtBr: latestDreamRsi.summary_pt_br,
          },
        ]
      : []),
  ];
  return nodes;
}

/**
 * Gera a matriz de auditoria O-06 (48/48 itens) a partir da telemetria AGI.
 * Quando `effectiveTau !== 'VERIFIED'`, todos os 48 itens falham fechado para `HOLD`.
 */
export function buildO06ChecklistItems(
  evaluation: UsfAgiTelemetryEvaluation | null,
  effectiveTau: UsfAgiEpistemicTau,
): readonly UsfAgiO06ChecklistItem[] {
  const verified = isUsfAgiTelemetryVerified(evaluation) ? evaluation : null;
  const dimById = new Map(
    (verified?.snapshot.evaluation.dimensions ?? []).map(dim => [dim.code, dim]),
  );
  const items: UsfAgiO06ChecklistItem[] = [];
  let seq = 1;
  for (const domain of O06_DOMAINS) {
    const dim = dimById.get(domain);
    const domainVerified =
      effectiveTau === 'VERIFIED' &&
      Boolean(dim) &&
      dim?.tau === 'VERIFIED' &&
      !dim.jagged_frontier_flag;
    for (const template of O06_DOMAIN_CHECK_TEMPLATES) {
      items.push({
        id: `O06-${String(seq).padStart(2, '0')}`,
        domain,
        title: `${domain} · ${template}`,
        status: domainVerified ? 'VERIFIED' : 'HOLD',
        evidenceDigest: dim?.evidence_digest ?? null,
      });
      seq += 1;
    }
  }
  return items;
}

/**
 * Avalia os 12 Sinais AGITB, o monitor Xu-TGR e o status O-05 de reprodução independente.
 */
export function evaluateAgiAuditSignals(
  evaluation: UsfAgiTelemetryEvaluation | null,
  effectiveTau: UsfAgiEpistemicTau,
): {
  readonly agitbSignals: readonly UsfAgiAgitbSignal[];
  readonly xuTgr: UsfAgiXuTgrMonitor;
  readonly o05Repro: UsfAgiO05ReproStatus;
  readonly sandbox: UsfAgiSandboxTelemetry;
} {
  const verified = isUsfAgiTelemetryVerified(evaluation) ? evaluation : null;
  const dims = verified?.snapshot.evaluation.dimensions ?? [];
  const safetyPlane = verified?.snapshot.execution.safety_plane ?? null;

  const avgEce =
    dims.length > 0 ? dims.reduce((acc, item) => acc + item.ece, 0) / dims.length : null;
  const avgBrier =
    dims.length > 0 ? dims.reduce((acc, item) => acc + item.brier_score, 0) / dims.length : null;

  const agitbSignals: UsfAgiAgitbSignal[] = USF_AGI_AGITB_SIGNAL_CATALOG.map(signal => ({
    ...signal,
    status: effectiveTau === 'VERIFIED' && verified ? 'VERIFIED' : effectiveTau,
    notePtBr:
      effectiveTau === 'VERIFIED' && verified
        ? 'Sinal validado no snapshot JCS dentro do TTL.'
        : `Sinal retido em modo fail-closed (${effectiveTau}).`,
  }));

  const xuTgr: UsfAgiXuTgrMonitor = {
    status:
      effectiveTau === 'VERIFIED' &&
      avgEce !== null &&
      avgEce <= USF_AGI_MAX_ECE_VERIFIED &&
      avgBrier !== null &&
      avgBrier <= USF_AGI_MAX_BRIER_VERIFIED
        ? 'VERIFIED'
        : effectiveTau === 'VERIFIED'
          ? 'HOLD'
          : effectiveTau,
    driftScore: avgEce,
    uncertaintyScore: avgBrier,
    threshold: USF_AGI_MAX_ECE_VERIFIED,
    notePtBr:
      avgEce !== null && avgBrier !== null
        ? `Deriva Xu-TGR estimada ECE=${avgEce.toFixed(3)} / Brier=${avgBrier.toFixed(3)} (limiar <= ${USF_AGI_MAX_ECE_VERIFIED}).`
        : 'Monitor Xu-TGR em modo fail-closed aguardando telemetria VERIFIED.',
  };

  const totalSorry = verified
    ? verified.snapshot.evaluation.formal_invariants.reduce((acc, inv) => acc + inv.sorry_count, 0)
    : null;
  const wasmParityCount = verified ? verified.summary.verified_formal_invariants : 0;

  const o05Repro: UsfAgiO05ReproStatus = {
    status:
      effectiveTau === 'VERIFIED' && verified && totalSorry === 0 && wasmParityCount === 18
        ? 'VERIFIED'
        : effectiveTau === 'VERIFIED'
          ? 'HOLD'
          : effectiveTau,
    leanSorryCount: totalSorry,
    wasmParityCount,
    totalInvariants: USF_AGI_CANONICAL_INV_IDS.length,
    notePtBr:
      verified && totalSorry === 0
        ? 'Reprodução independente O-05 confirmada com Lean 4 (sorry=0) e paridade WASM.'
        : 'Reprodução independente O-05 pendente ou bloqueada em modo fail-closed.',
  };

  const sandbox: UsfAgiSandboxTelemetry = {
    engine: 'Virtax / Firecracker',
    isolationState: safetyPlane ? safetyPlane.containment_gate_state : 'HOLD',
    activeMicroVms: verified ? verified.summary.passed_action_gates : 0,
    lastSnapshotCheckpoint: safetyPlane?.rollback_manager_checkpoint ?? 'sem-checkpoint',
    rollbackReady: Boolean(safetyPlane?.rollback_manager_checkpoint),
    notePtBr: safetyPlane
      ? `MicroVM Virtax/Firecracker sob ${safetyPlane.containment_gate_state} · InterruptAuthority ${safetyPlane.interrupt_authority_state}.`
      : 'MicroVM Virtax/Firecracker em espera fail-closed até verificação de telemetria.',
  };

  return { agitbSignals, xuTgr, o05Repro, sandbox };
}

/**
 * Catálogo unificado de comandos da paleta global `Cmd/Ctrl + K` cobrindo as
 * 9 visões Foundry base + 4 visões AGI e os 4 modais fail-closed.
 */
export function buildUsfAgiCommandPaletteItems(
  foundryViews: ReadonlyArray<{ readonly id: string; readonly shortLabel: string; readonly title: string }>,
): readonly UsfAgiCommandItem[] {
  const foundryItems: UsfAgiCommandItem[] = foundryViews.map(view => ({
    id: `foundry:${view.id}`,
    label: view.shortLabel,
    category: 'foundry_view',
    categoryLabel: 'Foundry (9 Visões)',
    keywords: `${view.id} ${view.shortLabel} ${view.title} foundry usf`,
    targetId: view.id,
  }));

  const agiItems: UsfAgiCommandItem[] = USF_AGI_VIEWS.map(view => ({
    id: `agi:${view.id}`,
    label: view.shortLabel,
    category: 'agi_view',
    categoryLabel: 'AGI L0-L10 (4 Visões)',
    keywords: `${view.id} ${view.shortLabel} ${view.title} agi`,
    targetId: view.id,
  }));

  const modalItems: UsfAgiCommandItem[] = [
    {
      id: 'modal:agi-dispatch-action',
      label: 'Despachar Ação AGI (ActionGate G0..G5)',
      category: 'modal',
      categoryLabel: 'Controle Fail-Closed',
      keywords: 'dispatch actiongate g0 g5 safetyplane despachar',
      targetId: 'agi-dispatch-action',
    },
    {
      id: 'modal:agi-containment-control',
      label: 'Controle de Contenção (Kill-Switch / Quarentena)',
      category: 'modal',
      categoryLabel: 'Controle Fail-Closed',
      keywords: 'containment kill-switch interrupt rollback quarentena stage',
      targetId: 'agi-containment-control',
    },
    {
      id: 'modal:agi-evidence-inspector',
      label: 'Inspetor de Evidência (RFC 8785 JCS / Ed25519 + ML-DSA-65)',
      category: 'modal',
      categoryLabel: 'Auditoria',
      keywords: 'evidence jcs sha256 c2pa rekor ed25519 ml-dsa-65',
      targetId: 'agi-evidence-inspector',
    },
    {
      id: 'modal:agi-model-promotion',
      label: 'Promoção no ModelRegistry (O-06 48/48 + ConfirmDialog)',
      category: 'modal',
      categoryLabel: 'Governança ASI',
      keywords: 'modelregistry promote pin resolve o-06 freeze gate',
      targetId: 'agi-model-promotion',
    },
  ];

  return [...agiItems, ...modalItems, ...foundryItems];
}

export function filterUsfAgiCommandItems(
  items: readonly UsfAgiCommandItem[],
  query: string,
): readonly UsfAgiCommandItem[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return items;
  return items.filter(
    item =>
      item.label.toLowerCase().includes(normalized) ||
      item.categoryLabel.toLowerCase().includes(normalized) ||
      item.keywords.toLowerCase().includes(normalized),
  );
}
