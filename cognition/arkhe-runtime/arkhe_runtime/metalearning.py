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
    ALPHA_MIN = 25.0
    ALPHA_MAX = 75.0
    LR_MIN = 0.01
    LR_MAX = 0.20
    HORIZON_MIN = 1
    HORIZON_MAX = 5

    def __init__(self, gate: MetacognitiveGate | None = None):
        self.alpha = 40.0
        self.lr = 0.08
        self.horizon = 2
        self._horizon_score = 2.0
        self.replay_capacity = 32
        self._high_error_streak = 0
        self._proposal_seq = 0
        self.gate = gate or MetacognitiveGate(initial_weights=self._capacity_vector())

    def _capacity_vector(self, capacity: int | None = None) -> np.ndarray:
        value = self.replay_capacity if capacity is None else capacity
        return np.array([float(value) / 64.0], dtype=float)

    def reflect(self, prediction_error: float, action_regret: float) -> dict:
        err = max(0.0, float(prediction_error)) if np.isfinite(prediction_error) else 0.0
        reg = max(0.0, float(action_regret)) if np.isfinite(action_regret) else 0.0

        # Smooth continuous gates in [0, 1) replacing hard threshold branches.
        error_gate = float(np.tanh(err / 0.15))
        regret_gate = float(np.tanh(reg / 10.0))

        alpha_target = 40.0 + 35.0 * error_gate * (1.0 - regret_gate) - 15.0 * regret_gate
        proposed_alpha = float(
            np.clip(self.alpha + 0.35 * (alpha_target - self.alpha), self.ALPHA_MIN, self.ALPHA_MAX)
        )

        lr_target = 0.08 + 0.08 * error_gate * (1.0 - regret_gate) - 0.07 * regret_gate
        proposed_lr = float(
            np.clip(self.lr + 0.30 * (lr_target - self.lr), self.LR_MIN, self.LR_MAX)
        )

        horizon_target = float(self.HORIZON_MIN) + float(self.HORIZON_MAX - self.HORIZON_MIN) * max(
            error_gate, regret_gate
        )
        self._horizon_score = float(
            np.clip(
                self._horizon_score + 0.35 * (horizon_target - self._horizon_score),
                float(self.HORIZON_MIN),
                float(self.HORIZON_MAX),
            )
        )
        proposed_horizon = int(np.clip(round(self._horizon_score), self.HORIZON_MIN, self.HORIZON_MAX))

        alpha_delta = abs(proposed_alpha - self.alpha)
        self.alpha = proposed_alpha
        self.lr = proposed_lr
        self.horizon = proposed_horizon

        structural = {"proposed": False, "status": "UNCHANGED", "applied": False}
        if error_gate > 0.75:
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
            "error_gate": error_gate,
            "regret_gate": regret_gate,
            "structural": structural,
        }
