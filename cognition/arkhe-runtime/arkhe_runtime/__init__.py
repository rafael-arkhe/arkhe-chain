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
    "AgenticCognitiveCycle",
    "CANONICAL_SOFTSPACE2_CONTRACT_RELPATH",
    "M7GovernanceGate",
    "RetrievedMemoryTaintGuard",
    "Softspace2KvLifecycleController",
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
