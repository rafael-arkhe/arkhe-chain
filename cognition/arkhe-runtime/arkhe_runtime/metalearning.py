"""Meta-parameter control inside a fixed menu.

Alpha stays inside the calibration band observed in the curiosity sweep
(25 to 75). The learning rate and the replay capacity can move. Ethics
weights are not a parameter of this controller. A proposed capacity increase
still passes through the metacognitive gate.
"""

from __future__ import annotations

import numpy as np

from arkhe_runtime.gate import MetacognitiveGate, SelfImprovementProposal, compute_weights_hash


class MetaController:
    def __init__(self, gate: MetacognitiveGate | None = None):
        self.alpha = 40.0
        self.lr = 0.08
        self.horizon = 2
        self.replay_capacity = 32
        self._high_error_streak = 0
        self._proposal_seq = 0
        self.gate = gate or MetacognitiveGate(initial_weights=self._capacity_vector())

    def _capacity_vector(self, capacity: int | None = None) -> np.ndarray:
        value = self.replay_capacity if capacity is None else capacity
        return np.array([float(value) / 64.0], dtype=float)

    def reflect(self, prediction_error: float, action_regret: float) -> dict:
        proposed_alpha = self.alpha
        proposed_lr = self.lr
        if prediction_error > 0.15 and action_regret < 5.0:
            proposed_alpha = min(75.0, self.alpha + 5.0)
        elif action_regret > 15.0:
            proposed_alpha = max(25.0, self.alpha - 10.0)
            proposed_lr = max(0.01, self.lr * 0.8)
        elif prediction_error < 0.02 and self.alpha > 40.0:
            proposed_alpha = max(40.0, self.alpha - 5.0)
        alpha_delta = abs(proposed_alpha - self.alpha)
        self.alpha = proposed_alpha
        self.lr = proposed_lr

        structural = {"proposed": False, "status": "UNCHANGED", "applied": False}
        if prediction_error > 0.2:
            self._high_error_streak += 1
        else:
            self._high_error_streak = 0
        if self._high_error_streak >= 5 and self.replay_capacity < 64:
            delta_capacity = 8
            self._proposal_seq += 1
            weights_before = self._capacity_vector(self.replay_capacity)
            weights_after = self._capacity_vector(self.replay_capacity + delta_capacity)
            proposal = SelfImprovementProposal(
                proposal_id=f"replay-capacity-{self._proposal_seq}",
                delta_norm=float(delta_capacity) / 64.0,
                budget_ratio=(self.replay_capacity + delta_capacity) / 80.0,
                forgetting_estimate=0.0,
                weights_before=weights_before,
                weights_after=weights_after,
                model_hash_before=compute_weights_hash(weights_before),
                target_scope="meta_controller.replay_capacity",
            )
            decision = self.gate.evaluate_proposal(proposal)
            allowed = decision.approved
            status = decision.status
            structural = {
                "proposed": True,
                "status": status,
                "applied": allowed,
                "replay_capacity": self.replay_capacity,
                "proof_hash": decision.proof_hash,
                "model_hash_after": decision.model_hash_after,
            }
            if allowed:
                self.replay_capacity += delta_capacity
                structural["replay_capacity"] = self.replay_capacity
                self._high_error_streak = 0
        return {
            "alpha": self.alpha,
            "lr": self.lr,
            "horizon": self.horizon,
            "replay_capacity": self.replay_capacity,
            "alpha_delta": alpha_delta,
            "structural": structural,
        }
