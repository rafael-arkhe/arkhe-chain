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

from arkhe_runtime.softspace2_phase0 import (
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
)

__all__ = [
    "AgenticCognitiveCycle",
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
]
