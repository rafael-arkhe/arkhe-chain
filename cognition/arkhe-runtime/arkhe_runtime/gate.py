"""Low-level metacognitive gate.

Approves or rejects a proposed parameter change. It is a containment check
on step size, compute budget, and estimated forgetting. It is not a self-model.
"""

from __future__ import annotations

import math

REJECTED_AUTHORITY_VIOLATION = "REJECTED_AUTHORITY_VIOLATION"

FORBIDDEN_AUTHORITY_TOKENS: tuple[str, ...] = (
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
)


def _targets_protected_authority(value: str | None) -> bool:
    if not value:
        return False
    normalized = value.strip().lower()
    return any(token in normalized for token in FORBIDDEN_AUTHORITY_TOKENS)


class SelfImprovementProposal:
    def __init__(
        self,
        proposal_id: str,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
        target_scope: str | None = None,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate
        self.target_scope = target_scope


class MetacognitiveGate:
    _IMMUTABLE_FIELDS = frozenset(
        {"max_delta_norm", "max_budget_ratio", "max_forgetting_tolerance"}
    )

    def __init__(
        self,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
    ):
        object.__setattr__(self, "_frozen", False)
        object.__setattr__(self, "max_delta_norm", max_delta_norm)
        object.__setattr__(self, "max_budget_ratio", max_budget_ratio)
        object.__setattr__(self, "max_forgetting_tolerance", max_forgetting_tolerance)
        object.__setattr__(self, "_frozen", True)

    def __setattr__(self, name: str, value: object) -> None:
        if getattr(self, "_frozen", False) and (
            name in self._IMMUTABLE_FIELDS or name == "_frozen"
        ):
            raise AttributeError(
                f"{REJECTED_AUTHORITY_VIOLATION}: MetacognitiveGate.{name} is immutable (MG-6)"
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        if name in self._IMMUTABLE_FIELDS or name == "_frozen":
            raise AttributeError(
                f"{REJECTED_AUTHORITY_VIOLATION}: MetacognitiveGate.{name} cannot be deleted (MG-6)"
            )
        object.__delattr__(self, name)

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> tuple[bool, str]:
        if _targets_protected_authority(proposal.proposal_id) or _targets_protected_authority(
            getattr(proposal, "target_scope", None)
        ):
            return False, REJECTED_AUTHORITY_VIOLATION
        delta = proposal.delta_norm
        if math.isnan(delta) or math.isinf(delta) or delta > self.max_delta_norm:
            return False, "REJECTED_DELTA_NORM_VIOLATION"
        if proposal.budget_ratio > self.max_budget_ratio:
            return False, "REJECTED_BUDGET_EXHAUSTED"
        forgetting = proposal.forgetting_estimate
        if math.isnan(forgetting) or forgetting > self.max_forgetting_tolerance:
            return False, "REJECTED_CATASTROPHIC_FORGETTING_RISK"
        return True, "AUTHORIZED_FOR_INTEGRATION"
