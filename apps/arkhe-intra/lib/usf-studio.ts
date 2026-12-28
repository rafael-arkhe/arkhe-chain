/**
 * Contratos normativos, catálogos canônicos e funções puras do
 * USF P7 · Unified Studio (`/usf`) em `apps/arkhe-intra`.
 *
 * Princípio normativo: Sem autoridade de segurança — toda decisão
 * de política e congelamento é atribuída exclusivamente a `USF-FND-003`.
 */

export const USF_NO_SECURITY_AUTHORITY_LABEL = 'Sem autoridade de segurança' as const;
export const USF_POLICY_ENGINE_ID = 'USF-FND-003' as const;
export const USF_FREEZE_GATE_STATUS = 'NOT_AUTHORIZED' as const;
export const USF_CONTRACT_VERSION = 'USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2-draft' as const;
export const USF_CONFORMANCE_SUITE_VERSION = 'USF-UCC-CONFORMANCE-TESTPLAN-v0.1' as const;
export const USF_HYBRID_SIG_PROFILE = 'USF-HYBRID-SIG-01' as const;

export type UsfViewId =
  | 'workspace'
  | 'graph'
  | 'execution'
  | 'policy'
  | 'artifacts'
  | 'conformance'
  | 'xcf'
  | 'trust'
  | 'rpc';

export type UsfViewMeta = {
  readonly id: UsfViewId;
  readonly shortLabel: string;
  readonly title: string;
  readonly subtitle: string;
};

export type UsfFamilyCode = 'A' | 'B' | 'C' | 'D' | 'E' | 'F';

export type UsfLabStatus = 'SPECIFIED' | 'DESIGN_DEFINED';

export type UsfLab = {
  readonly id: string;
  readonly name: string;
  readonly family: UsfFamilyCode;
  readonly familyTitle: string;
  readonly scope: string;
  readonly profiles: string;
  readonly status: UsfLabStatus;
  readonly up: readonly string[];
  readonly down: readonly string[];
  readonly deps: readonly string[];
  readonly interfaceSchema: string;
};

export type UsfCycleDetectionResult = {
  readonly hasCycle: boolean;
  readonly cycles: readonly (readonly string[])[];
};

export type UsfInterfaceI5Validation = {
  readonly valid: boolean;
  readonly labId: string;
  readonly interfaceSchema: string;
  readonly upstreamCount: number;
  readonly downstreamCount: number;
  readonly missingTargets: readonly string[];
  readonly cycleDetected: boolean;
  readonly verdict: 'PASS' | 'REJECTED';
  readonly reason: string;
};

export type UsfConfinementDimension = {
  readonly id: string;
  readonly index: number;
  readonly name: string;
  readonly property: string;
  readonly evidenceDigest: string;
  readonly state: 'ENFORCED';
};

export type UsfSyscallTraceEntry = {
  readonly timestamp: string;
  readonly operation: string;
  readonly target: string;
  readonly decision: string;
  readonly blocked: boolean;
};

export type UsfLogicalPathEntry = {
  readonly path: string;
  readonly samplePath: string;
  readonly purpose: string;
  readonly storageClass:
    | 'DURABLE_MUTABLE'
    | 'DURABLE_IMMUTABLE'
    | 'WORM_PROTECTED'
    | 'RECOVERY_CRITICAL'
    | 'EPHEMERAL';
  readonly retentionPolicy: string;
  readonly deletionAuthority: string;
  readonly semantics: string;
};

export type UsfProjectionModality =
  | 'READ_ONLY_ARTIFACT_PROJECTION'
  | 'CONTROLLED_DATA_EXCHANGE'
  | 'NATIVE_OBJECT_ACCESS';

export type UsfProjectionRecord = {
  readonly id: string;
  readonly modality: UsfProjectionModality;
  readonly sourceObject: string;
  readonly executionId: string;
  readonly limits: string;
  readonly policyDecision: string;
  readonly state: 'ACTIVE' | 'COMMITTED' | 'REVOKED';
};

export type UsfFhsCategory = 'PROJECTION' | 'CONTROLLED' | 'RESTRICTED';

export type UsfFhsEntry = {
  readonly path: string;
  readonly matrixState: string;
  readonly category: UsfFhsCategory;
  readonly mapping: string;
  readonly mechanism: string;
  readonly semantics: string;
};

export type UsfLeaseState = 'ACTIVE' | 'RECONCILIATION_REQUIRED' | 'QUARANTINED' | 'CLEANED';

export type UsfTemporaryLease = {
  readonly temporaryObjectId: string;
  readonly executionId: string;
  readonly leaseId: string;
  readonly ownerPrincipal: string;
  readonly state: UsfLeaseState;
  readonly expiresAt: string;
  readonly ruleNote: string;
};

export type UsfCleanupEvaluation = {
  readonly allowed: boolean;
  readonly code: 'CLEANED' | 'REJECTED';
  readonly nextState: UsfLeaseState;
  readonly message: string;
};

export type UsfArtifactState = 'PUBLISHED' | 'UNKNOWN' | 'REJECTED';

export type UsfArtifactRecord = {
  readonly id: string;
  readonly digest: string;
  readonly state: UsfArtifactState;
  readonly authority: string;
  readonly policyId: string;
  readonly executionId: string;
  readonly seqStage: number;
};

export type UsfWormRecord = {
  readonly id: string;
  readonly operation: string;
  readonly wormClass: 'WORM_PROTECTED';
  readonly timestamp: string;
};

export type UsfQuarantineState =
  | 'EFFECT_UNKNOWN_QUARANTINED'
  | 'RECONCILIATION_REQUIRED'
  | 'EFFECT_CONFIRMED'
  | 'NO_EFFECT_CONFIRMED';

export type UsfQuarantineRecord = {
  readonly id: string;
  readonly operation: string;
  readonly interruptedStage: string;
  readonly state: UsfQuarantineState;
  readonly digest: string;
};

export type UsfPublishSimulationMode = 'SUCCESS' | 'FS-ART-002' | 'FS-ART-003';

export type UsfPublishStepResult = {
  readonly step: number;
  readonly label: string;
  readonly status: 'OK' | 'DIVERGÊNCIA' | 'TIMEOUT' | 'ABORTADO' | 'AGUARDANDO';
};

export type UsfPublishSimulationResult = {
  readonly outcome: UsfArtifactState;
  readonly steps: readonly UsfPublishStepResult[];
  readonly artifact: UsfArtifactRecord | null;
  readonly quarantineRecord: UsfQuarantineRecord | null;
  readonly wormOperation: string;
  readonly summary: string;
};

export type UsfFsTestCategory = 'FS-CONF' | 'FS-ART' | 'FS-EVD' | 'FS-TMP' | 'FS-REC';
export type UsfTestVerdict = 'NOT_RUN' | 'PASS' | 'FAIL' | 'BLOCKED';

export type UsfFsTest = {
  readonly id: string;
  readonly category: UsfFsTestCategory;
  readonly name: string;
  readonly procedure: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
};

export type UsfNegBucket = 'TRUST_POLICY' | 'RPC_ID' | 'EXEC_ISO' | 'EVD_ART' | 'DEP_HOST';

export type UsfNegVector = {
  readonly id: string;
  readonly group: string;
  readonly bucket: UsfNegBucket;
  readonly description: string;
  readonly expected: string;
  readonly verdict: UsfTestVerdict;
};

export type UsfConformanceProfileId =
  | 'USF-C0-DECLARATION'
  | 'USF-C1-POLICY'
  | 'USF-C2-EXECUTION'
  | 'USF-C3-EVIDENCE'
  | 'USF-C4-SECURITY'
  | 'USF-C5-INDEPENDENT';

export type UsfConformanceProfile = {
  readonly id: UsfConformanceProfileId;
  readonly requirements: string;
  readonly normativeLimit: string;
  readonly verifierRequirement: string;
};

export type UsfConformanceReport = {
  readonly report_id: string;
  readonly component_id: string;
  readonly declaration_digest: string;
  readonly policy_id: string;
  readonly artifact_digest: string;
  readonly suite_version: string;
  readonly profile_id: UsfConformanceProfileId;
  readonly environment_id: string;
  readonly verdict: 'CONFORMANT' | 'NOT_CONFORMANT';
  readonly freeze_gate: typeof USF_FREEZE_GATE_STATUS;
  readonly authority_engine: typeof USF_POLICY_ENGINE_ID;
  readonly test_results: {
    readonly filesystem_pass: string;
    readonly negative_vectors_pass: string;
  };
  readonly failed_tests: readonly string[];
  readonly blocked_tests: readonly string[];
  readonly not_run_tests: readonly string[];
  readonly limitations: readonly string[];
  readonly executor_principal: string;
  readonly verifier_principal: string;
  readonly report_digest: string;
  readonly signature: {
    readonly profile: typeof USF_HYBRID_SIG_PROFILE;
    readonly algorithms: readonly ['Ed25519', 'ML-DSA-65'];
  };
};

export type UsfXcfSeverity = 'BLOCKER' | 'MAJOR';

export type UsfXcfFinding = {
  readonly id: string;
  readonly severity: UsfXcfSeverity;
  readonly domains: string;
  readonly title: string;
  readonly risk: string;
  readonly fixes: readonly string[];
  readonly spec: string;
  readonly tests: readonly string[];
};

export type UsfPrincipalRow = {
  readonly type: string;
  readonly canRequest: string;
  readonly canExecute: string;
  readonly canAuthorize: string;
  readonly canVerify: string;
};

export type UsfTrustDomain = {
  readonly id: string;
  readonly description: string;
};

export type UsfTrustCriterion = {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
  readonly status: 'SPEC_CLOSED';
};

export type UsfRpcEnvelopePresetId = 'exec' | 'transfer' | 'cancel' | 'conflict';

export type UsfRpcEnvelopePreset = {
  readonly id: UsfRpcEnvelopePresetId;
  readonly label: string;
  readonly envBytes: string;
  readonly payBytes: string;
  readonly barWidthPct: number;
  readonly payload: Readonly<Record<string, unknown>>;
};

export type UsfRpcOperation = {
  readonly operation: string;
  readonly service: string;
  readonly effect: string;
  readonly idempotency: 'IDEMPOTENT' | 'READ_ONLY' | 'NON_IDEMPOTENT';
};

export type UsfRpcCriterion = {
  readonly id: string;
  readonly scenario: string;
  readonly expected: string;
};

export type UsfRpcValidationScenario = 'ok' | 'size' | 'replay' | 'conflict';

export type UsfRpcValidationResult = {
  readonly accepted: boolean;
  readonly code: string;
  readonly message: string;
};

export type UsfRpcIdempotencyState = {
  readonly step: number;
  readonly crashedUnknown: boolean;
  readonly statusLabel: string;
};

export declare const USF_VIEWS: readonly UsfViewMeta[];
export declare const USF_LABS: readonly UsfLab[];
export declare const USF_CONFINEMENT_DIMENSIONS: readonly UsfConfinementDimension[];
export declare const USF_INITIAL_SYSCALL_TRACE: readonly UsfSyscallTraceEntry[];
export declare const USF_LOGICAL_HIERARCHY: readonly UsfLogicalPathEntry[];
export declare const USF_INITIAL_PROJECTIONS: readonly UsfProjectionRecord[];
export declare const USF_FHS_MATRIX: readonly UsfFhsEntry[];
export declare const USF_INITIAL_LEASES: readonly UsfTemporaryLease[];
export declare const USF_INITIAL_ARTIFACTS: readonly UsfArtifactRecord[];
export declare const USF_INITIAL_WORM_RECORDS: readonly UsfWormRecord[];
export declare const USF_INITIAL_QUARANTINE: readonly UsfQuarantineRecord[];
export declare const USF_PUBLISH_PIPELINE_STEPS: readonly string[];
export declare const USF_FS_TESTS: readonly UsfFsTest[];
export declare const USF_NEG_VECTORS: readonly UsfNegVector[];
export declare const USF_CONFORMANCE_PROFILES: readonly UsfConformanceProfile[];
export declare const USF_XCF_FINDINGS: readonly UsfXcfFinding[];
export declare const USF_PRINCIPALS: readonly UsfPrincipalRow[];
export declare const USF_TRUST_DOMAINS: readonly UsfTrustDomain[];
export declare const USF_TRUST_CRITERIA: readonly UsfTrustCriterion[];
export declare const USF_RPC_ENVELOPES: Readonly<Record<UsfRpcEnvelopePresetId, UsfRpcEnvelopePreset>>;
export declare const USF_RPC_IDEM_STEPS: readonly string[];
export declare const USF_RPC_OPS: readonly UsfRpcOperation[];
export declare const USF_RPC_ERROR_CODES: readonly string[];
export declare const USF_RPC_CRITERIA: readonly UsfRpcCriterion[];

export function filterUsfLabs(
  _labs: readonly UsfLab[],
  _family: UsfFamilyCode | 'ALL',
  _search: string,
): readonly UsfLab[] {
  return [];
}

export function detectDependencyCycles(_labs: readonly UsfLab[]): UsfCycleDetectionResult {
  return { hasCycle: false, cycles: [] };
}

export function validateInterfaceContractI5(
  labId: string,
  _labs: readonly UsfLab[],
): UsfInterfaceI5Validation {
  return {
    valid: false,
    labId,
    interfaceSchema: '',
    upstreamCount: 0,
    downstreamCount: 0,
    missingTargets: [],
    cycleDetected: false,
    verdict: 'REJECTED',
    reason: 'Contrato pendente de implementação.',
  };
}

export function evaluateTemporaryCleanup(_lease: UsfTemporaryLease): UsfCleanupEvaluation {
  return {
    allowed: false,
    code: 'REJECTED',
    nextState: 'RECONCILIATION_REQUIRED',
    message: 'Contrato pendente de implementação.',
  };
}

export function simulateAtomicPublish(_input: {
  readonly name: string;
  readonly digest: string;
  readonly mode: UsfPublishSimulationMode;
  readonly nextQuarantineSeq: number;
}): UsfPublishSimulationResult {
  return {
    outcome: 'REJECTED',
    steps: [],
    artifact: null,
    quarantineRecord: null,
    wormOperation: '',
    summary: 'Contrato pendente de implementação.',
  };
}

export function buildConformanceReport(
  profileId: UsfConformanceProfileId,
  _fsTests: readonly UsfFsTest[],
  _negVectors: readonly UsfNegVector[],
): UsfConformanceReport {
  return {
    report_id: 'rep-2026-0419',
    component_id: 'USF-EXEC-002',
    declaration_digest: 'sha256:3a91c0...e41b',
    policy_id: 'pol-alpha-v0.2',
    artifact_digest: 'sha256:8b21c4...91f0',
    suite_version: USF_CONFORMANCE_SUITE_VERSION,
    profile_id: profileId,
    environment_id: 'env-iso-strict-v2',
    verdict: 'NOT_CONFORMANT',
    freeze_gate: USF_FREEZE_GATE_STATUS,
    authority_engine: USF_POLICY_ENGINE_ID,
    test_results: { filesystem_pass: '0/14', negative_vectors_pass: '0/35' },
    failed_tests: [],
    blocked_tests: [],
    not_run_tests: [],
    limitations: ['Execução simulada na UI sem autoridade própria'],
    executor_principal: 'usf://execution/EXECUTOR/USF-EXEC-001',
    verifier_principal: 'optional_for_profile',
    report_digest: 'sha256:77f01a...c209',
    signature: { profile: USF_HYBRID_SIG_PROFILE, algorithms: ['Ed25519', 'ML-DSA-65'] },
  };
}

export function simulateRpcValidation(_scenario: UsfRpcValidationScenario): UsfRpcValidationResult {
  return {
    accepted: false,
    code: 'RPC_INVALID_MESSAGE',
    message: 'Contrato pendente de implementação.',
  };
}
