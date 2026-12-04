"""Meta-parameter control inside a fixed menu.

Alpha stays inside the calibration band observed in the curiosity sweep
(25 to 75). The learning rate and the replay capacity can move. Ethics
weights are not a parameter of this controller. A proposed capacity increase
still passes through the metacognitive gate.
"""

from __future__ import annotations

from arkhe_runtime.gate import MetacognitiveGate, SelfImprovementProposal


class MetaController:
    def __init__(self, gate: MetacognitiveGate | None = None):
        self.alpha = 40.0
        self.lr = 0.08
        self.horizon = 2
        self.replay_capacity = 32
        self.gate = gate or MetacognitiveGate()
        self._high_error_streak = 0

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
            proposal = SelfImprovementProposal(
                proposal_id="replay-capacity",
                delta_norm=float(delta_capacity) / 64.0,
                budget_ratio=(self.replay_capacity + delta_capacity) / 80.0,
                forgetting_estimate=0.0,
            )
            allowed, status = self.gate.evaluate_proposal(proposal)
            structural = {
                "proposed": True,
                "status": status,
                "applied": allowed,
                "replay_capacity": self.replay_capacity,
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
