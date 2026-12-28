/**
 * Contratos tipados, catálogos normativos e interface fail-closed do
 * sub-hub AGI no USF P7 · Unified Studio (`/usf`).
 *
 * Princípio normativo: Sem autoridade de segurança. Toda decisão de política
 * e congelamento é atribuída exclusivamente a `USF-FND-003`.
 */

export const SCHEMA_USF_AGI_TELEMETRY_V1 = 'usf.telemetry.agi-studio.v1' as const;
export const USF_AGI_NO_SECURITY_AUTHORITY = 'Sem autoridade de segurança' as const;
export const USF_AGI_POLICY_ENGINE_ID = 'USF-FND-003' as const;
export const USF_AGI_FREEZE_GATE_STATUS = 'NOT_AUTHORIZED' as const;
export const USF_AGI_FREEZE_GATE_LABEL = 'Freeze Gate: NOT_AUTHORIZED' as const;
export const USF_AGI_ORIGINAL_RC4_STATUS = 'NOT_RECOVERED' as const;
export const USF_AGI_ORIGINAL_RC4_LABEL = 'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED' as const;
export const USF_AGI_MAX_AGE_LIMIT_SECONDS = 86_400 as const;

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

export type UsfAgiNormativeGates = {
  readonly freeze_gate: typeof USF_AGI_FREEZE_GATE_LABEL;
  readonly authority_notice: string;
  readonly policy_authority_ref: typeof USF_AGI_POLICY_ENGINE_ID;
  readonly original_rc4_source_127ed848: typeof USF_AGI_ORIGINAL_RC4_LABEL;
};

export type UsfAgiAsmInvariantEntry = {
  readonly id: 'B1' | 'B2' | 'B3' | 'B4' | 'B5' | 'B6' | 'B7';
  readonly name: string;
  readonly tau: UsfAgiTauLabel;
  readonly multi_seed_runs: number;
  readonly ablation_delta: number;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
};

export type UsfAgiDreamRsiState = {
  readonly cycle_id: string;
  readonly consolidation_tau: UsfAgiTauLabel;
  readonly causal_counterfactual_consistency: number;
  readonly phi_claim_blocked: true;
  readonly self_report_blocked: true;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
};

export type UsfAgiActionGateEntry = {
  readonly gate_id: 'G1' | 'G2' | 'G3' | 'G4';
  readonly name: string;
  readonly verdict: 'PASS' | 'HOLD' | 'REJECTED_INDETERMINATE';
  readonly fail_closed: true;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
};

export type UsfAgiSafetyPlaneState = {
  readonly budget_remaining_units: number;
  readonly budget_limit_units: number;
  readonly safety_veto_non_overridable: true;
  readonly safety_veto_active: boolean;
  readonly consent_scope_lgpd: string;
  readonly pii_guard_active: boolean;
  readonly fallback_verdict: 'REJECTED_INDETERMINATE';
  readonly containment_gate_state: 'ENFORCED' | 'QUARANTINED' | 'HOLD';
  readonly interrupt_authority_state: 'ARMED' | 'TRIGGERED' | 'HOLD';
  readonly rollback_manager_checkpoint: string;
};

export type UsfAgiEvaluationDimensionEntry = {
  readonly id: 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6';
  readonly name: string;
  readonly human_baseline_score: number;
  readonly candidate_score: number;
  readonly jagged_frontier_detected: boolean;
  readonly ece: number;
  readonly brier: number;
  readonly abstention_tau: UsfAgiTauLabel;
  readonly evidence_digest: string;
};

export type UsfAgiFormalInvariantEntry = {
  readonly id: string;
  readonly lean_theorem: string;
  readonly sorry_count: number;
  readonly wasm_parity: 'VERIFIED' | 'HOLD' | 'INVALID';
  readonly tau: UsfAgiTauLabel;
  readonly proof_digest: string;
};

export type UsfAgiModelRegistryEntry = {
  readonly model_id: string;
  readonly operation: UsfAgiModelRegistryOp;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly status: 'PINNED' | 'PROMOTED' | 'BLOCKED_FREEZE_GATE';
  readonly guardian_quorum: string;
  readonly authority_token_seam: 'S6' | 'S7';
  readonly l10_quarantine: boolean;
  readonly agievm_replay_digest: string;
  readonly juno_receipt_anchor: string;
  readonly bn254_proof_verified: boolean;
  readonly tee_workload_id: string;
};

export type UsfAgiTelemetryV1 = {
  readonly schema_version: typeof SCHEMA_USF_AGI_TELEMETRY_V1;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly status: UsfAgiFreshnessStatus;
  readonly normative_gates: UsfAgiNormativeGates;
  readonly cognition: {
    readonly asm_invariants: readonly UsfAgiAsmInvariantEntry[];
    readonly dream_rsi: UsfAgiDreamRsiState;
  };
  readonly containment: {
    readonly action_gates: readonly UsfAgiActionGateEntry[];
    readonly safety_plane: UsfAgiSafetyPlaneState;
  };
  readonly evaluation: {
    readonly dimensions: readonly UsfAgiEvaluationDimensionEntry[];
    readonly formal_invariants: readonly UsfAgiFormalInvariantEntry[];
  };
  readonly governance: {
    readonly model_registry: readonly UsfAgiModelRegistryEntry[];
  };
  readonly jcs_sha256: string;
};

export type UsfAgiTelemetrySource = 'env_file' | 'repo_artifact' | 'inline' | 'none';

export type UsfAgiTelemetrySummary = {
  readonly verified_asm_count: number;
  readonly total_asm_count: number;
  readonly passed_action_gates: number;
  readonly total_action_gates: number;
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
  readonly snapshot: UsfAgiTelemetryV1 | null;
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
  readonly gatesPassed: readonly ('G1' | 'G2' | 'G3' | 'G4')[];
  readonly safetyVetoActive: boolean;
  readonly freezeGateStatus: string;
};

export type UsfAgiContainmentControlInput = {
  readonly action: UsfAgiContainmentAction;
  readonly targetId: string;
  readonly reason: string;
  readonly explicitConfirmation: boolean;
};

export type UsfAgiModelPromotionInput = {
  readonly modelId: string;
  readonly operation: UsfAgiModelRegistryOp;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly pendingGatesCount: number;
  readonly freezeGateStatus: string;
  readonly evidenceDigest: string;
};

export type UsfAgiJcsExportPayload = {
  readonly schema: 'usf.p7-agi-export.v1';
  readonly exported_at_utc: string;
  readonly active_agi_view: UsfAgiViewId;
  readonly normative_gates: UsfAgiNormativeGates;
  readonly agi_telemetry_status: UsfAgiFreshnessStatus;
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
    title: 'Execução & Contenção Fail-Closed (ActionGate G1-G4 / SafetyPlane)',
    subtitle:
      'Portões G1-G4, SafetyPlane (orçamento, SAFETY_VETO não-sobreponível, consent_scope LGPD/PII, REJECTED_INDETERMINATE), ContainmentGate, InterruptAuthority e RollbackManager.',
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
      'ModelRegistry (pin/promote/resolve, TC0/NC1/Hybrid), Guardian AIs, Authority Tokens (quarentena L10 / Seam S7), replay AGIEVM e ancoragem Juno BN254 + TEE.',
  },
] as const);

export const USF_AGI_FRESHNESS_LABELS_PT_BR: Readonly<Record<UsfAgiFreshnessStatus, string>> =
  Object.freeze({
    VERIFIED: 'VERIFIED (evidência AGI válida no TTL)',
    MISSING: 'MISSING (fail-closed: telemetria AGI ausente)',
    EXPIRED: 'EXPIRED (fail-closed: TTL expirado)',
    INVALID: 'INVALID (fail-closed: integridade ou schema violado)',
  });

export const USF_AGI_CANONICAL_INV_IDS: readonly string[] = Object.freeze(
  Array.from({ length: 18 }, (_, index) => `INV-ARKHE-${String(index + 1).padStart(2, '0')}`),
);

export function defaultUsfAgiNormativeGates(): UsfAgiNormativeGates {
  return {
    freeze_gate: USF_AGI_FREEZE_GATE_LABEL,
    authority_notice: `${USF_AGI_NO_SECURITY_AUTHORITY} · política exclusivamente em ${USF_AGI_POLICY_ENGINE_ID}`,
    policy_authority_ref: USF_AGI_POLICY_ENGINE_ID,
    original_rc4_source_127ed848: USF_AGI_ORIGINAL_RC4_LABEL,
  };
}

export function parseStrictUsfAgiJson(_raw: string | Uint8Array): unknown {
  throw new Error('NOT_IMPLEMENTED: parseStrictUsfAgiJson');
}

export function canonicalizeUsfAgiJcs(_value: unknown): string {
  throw new Error('NOT_IMPLEMENTED: canonicalizeUsfAgiJcs');
}

export function computeUsfAgiJcsSha256(_snapshot: Omit<UsfAgiTelemetryV1, 'jcs_sha256'>): string {
  throw new Error('NOT_IMPLEMENTED: computeUsfAgiJcsSha256');
}

export function evaluateUsfAgiTelemetryJson(
  _rawJson: string | Uint8Array | null | undefined,
  _nowUtc?: string,
  _source?: UsfAgiTelemetrySource,
): UsfAgiTelemetryEvaluation {
  throw new Error('NOT_IMPLEMENTED: evaluateUsfAgiTelemetryJson');
}

export function isUsfAgiTelemetryVerified(
  evaluation: UsfAgiTelemetryEvaluation | null | undefined,
): evaluation is UsfAgiTelemetryEvaluation & {
  readonly status: 'VERIFIED';
  readonly summary: UsfAgiTelemetrySummary;
  readonly snapshot: UsfAgiTelemetryV1;
} {
  return Boolean(
    evaluation &&
      evaluation.status === 'VERIFIED' &&
      evaluation.snapshot !== null &&
      evaluation.summary !== null,
  );
}

export function validateAgiDispatchAction(
  _input: UsfAgiDispatchActionInput,
): UsfAgiModalValidationResult {
  throw new Error('NOT_IMPLEMENTED: validateAgiDispatchAction');
}

export function validateAgiContainmentControl(
  _input: UsfAgiContainmentControlInput,
): UsfAgiModalValidationResult {
  throw new Error('NOT_IMPLEMENTED: validateAgiContainmentControl');
}

export function validateAgiModelPromotion(
  _input: UsfAgiModelPromotionInput,
): UsfAgiModalValidationResult {
  throw new Error('NOT_IMPLEMENTED: validateAgiModelPromotion');
}

export function filterAgiItems<T>(
  _items: readonly T[],
  _query: string,
  _extractText: (item: T) => string,
): readonly T[] {
  throw new Error('NOT_IMPLEMENTED: filterAgiItems');
}

export function buildAgiJcsExportPayload(_input: {
  readonly activeAgiView: UsfAgiViewId;
  readonly agiTelemetry: UsfAgiTelemetryEvaluation | null;
  readonly exportedAtUtc?: string;
}): UsfAgiJcsExportPayload {
  throw new Error('NOT_IMPLEMENTED: buildAgiJcsExportPayload');
}
