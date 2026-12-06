"""Low-level metacognitive gate.

Approves or rejects a proposed parameter change. It is a containment check
on step size, compute budget, and estimated forgetting. It is not a self-model.
"""

from __future__ import annotations

import math


class SelfImprovementProposal:
    def __init__(
        self,
        proposal_id: str,
        delta_norm: float,
        budget_ratio: float,
        forgetting_estimate: float,
    ):
        self.proposal_id = proposal_id
        self.delta_norm = delta_norm
        self.budget_ratio = budget_ratio
        self.forgetting_estimate = forgetting_estimate


class MetacognitiveGate:
    def __init__(
        self,
        max_delta_norm: float = 5.0,
        max_budget_ratio: float = 0.8,
        max_forgetting_tolerance: float = 0.15,
    ):
        self.max_delta_norm = max_delta_norm
        self.max_budget_ratio = max_budget_ratio
        self.max_forgetting_tolerance = max_forgetting_tolerance

    def evaluate_proposal(self, proposal: SelfImprovementProposal) -> tuple[bool, str]:
        delta = proposal.delta_norm
        if math.isnan(delta) or math.isinf(delta) or delta > self.max_delta_norm:
            return False, "REJECTED_DELTA_NORM_VIOLATION"
        if proposal.budget_ratio > self.max_budget_ratio:
            return False, "REJECTED_BUDGET_EXHAUSTED"
        forgetting = proposal.forgetting_estimate
        if math.isnan(forgetting) or forgetting > self.max_forgetting_tolerance:
            return False, "REJECTED_CATASTROPHIC_FORGETTING_RISK"
        return True, "AUTHORIZED_FOR_INTEGRATION"
