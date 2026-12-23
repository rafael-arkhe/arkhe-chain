"""Bounded cognitive cycle.

These modules implement the control substrates named in the architecture
notes: online learning with consolidation, hierarchical planning, affect,
a self-model of capabilities, an ethics veto, social belief tracking,
a sensorimotor body, meta-parameter control, and endogenous goals.

They do not constitute general intelligence, consciousness, or moral agency.
Plans are proposals. The ethics weights cannot be rewritten by the learner.
"""

try:
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle
except ImportError:  # pragma: no cover - allows stdlib-only gate/perception imports
    AgenticCognitiveCycle = None  # type: ignore[assignment,misc]

try:
    from arkhe_runtime.softspace2_governance import (
        M7GovernanceGate,
        RetrievedMemoryTaintGuard,
    )
except ImportError:  # pragma: no cover - allows stdlib-only gate/perception imports
    M7GovernanceGate = None  # type: ignore[assignment,misc]
    RetrievedMemoryTaintGuard = None  # type: ignore[assignment,misc]

from arkhe_runtime.ag8_neural_rl_gate import (
    AG8_DECISION_DIGEST_DOMAIN,
    AG8_GATE_ID,
    AG8_SCHEMA_VERSION,
    DEFAULT_MIN_RL_PROBABILISTIC_SAFETY,
    DEFAULT_MIN_RNN_RETENTION_ACCURACY,
    DEFAULT_MIN_RNN_SEQUENCE_LENGTH,
    DEFAULT_VANILLA_GAP_TOLERANCE,
    Ag8AlgorithmFamily,
    Ag8AlgorithmId,
    Ag8EpistemicState,
    Ag8GateError,
    Ag8GateStatus,
    Ag8GateVerdict,
    Ag8ModelSubmission,
    Ag8NeuralRlGate,
    Ag8NeuralRlGateProtocol,
    NeuralVerificationArtifact,
    NeuralVerificationMethod,
    RlPolicyVerification,
    RlVerificationMode,
    RnnLongSequenceMemoryReport,
    RobustnessVanillaGapReport,
    compute_ag8_decision_digest,
)
from arkhe_runtime.growth_cro_gates import (
    AbExperimentGate,
    AbExperimentObservation,
    AbExperimentSpec,
    AbGateStatus,
    AbGateVerdict,
    CapiDeduplicationGate,
    CapiDedupStatus,
    CapiDedupVerdict,
    CapiEventEnvelope,
    CapiSourceChannel,
    GrowthCroGateError,
    GtmMotion,
    PmfDiscoveryGate,
    PmfGateEvidence,
    PmfGateStatus,
    PmfGateVerdict,
    UtmAttributionSanitizer,
    UtmSanitizationResult,
    compute_fixed_horizon_sample_size,
)
from arkhe_runtime.softspace2_kv_lifecycle import Softspace2KvLifecycleController
from arkhe_runtime.softspace2_phase0 import (
    CANONICAL_SOFTSPACE2_CONTRACT_RELPATH,
    PHASE0_OD_IDS,
    CapacitySpecification,
    CapacityUnit,
    ContractFreezeStatus,
    CryptoBindingRecord,
    CryptoSuiteClass,
    DecisionState,
    OpenDecisionRecord,
    Phase0FreezeError,
    Phase0FreezeEvaluation,
    Phase0FreezeEvaluator,
    compute_decision_evidence_sha256,
    default_contract_path,
    load_phase0_contract_decisions,
)

__all__ = [
    "AG8_DECISION_DIGEST_DOMAIN",
    "AG8_GATE_ID",
    "AG8_SCHEMA_VERSION",
    "DEFAULT_MIN_RL_PROBABILISTIC_SAFETY",
    "DEFAULT_MIN_RNN_RETENTION_ACCURACY",
    "DEFAULT_MIN_RNN_SEQUENCE_LENGTH",
    "DEFAULT_VANILLA_GAP_TOLERANCE",
    "Ag8AlgorithmFamily",
    "Ag8AlgorithmId",
    "Ag8EpistemicState",
    "Ag8GateError",
    "Ag8GateStatus",
    "Ag8GateVerdict",
    "Ag8ModelSubmission",
    "Ag8NeuralRlGate",
    "Ag8NeuralRlGateProtocol",
    "NeuralVerificationArtifact",
    "NeuralVerificationMethod",
    "RlPolicyVerification",
    "RlVerificationMode",
    "RnnLongSequenceMemoryReport",
    "RobustnessVanillaGapReport",
    "compute_ag8_decision_digest",
    "AbExperimentGate",
    "AbExperimentObservation",
    "AbExperimentSpec",
    "AbGateStatus",
    "AbGateVerdict",
    "AgenticCognitiveCycle",
    "CANONICAL_SOFTSPACE2_CONTRACT_RELPATH",
    "CapiDedupStatus",
    "CapiDedupVerdict",
    "CapiDeduplicationGate",
    "CapiEventEnvelope",
    "CapiSourceChannel",
    "GrowthCroGateError",
    "GtmMotion",
    "M7GovernanceGate",
    "PmfDiscoveryGate",
    "PmfGateEvidence",
    "PmfGateStatus",
    "PmfGateVerdict",
    "RetrievedMemoryTaintGuard",
    "Softspace2KvLifecycleController",
    "UtmAttributionSanitizer",
    "UtmSanitizationResult",
    "compute_fixed_horizon_sample_size",
    "PHASE0_OD_IDS",
    "CapacitySpecification",
    "CapacityUnit",
    "ContractFreezeStatus",
    "CryptoBindingRecord",
    "CryptoSuiteClass",
    "DecisionState",
    "OpenDecisionRecord",
    "Phase0FreezeError",
    "Phase0FreezeEvaluation",
    "Phase0FreezeEvaluator",
    "compute_decision_evidence_sha256",
    "default_contract_path",
    "load_phase0_contract_decisions",
]
