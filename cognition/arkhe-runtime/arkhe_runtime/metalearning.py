"""Meta-parameter control inside a fixed menu.

Alpha stays inside the calibration band observed in the curiosity sweep
(25 to 75). The learning rate and the replay capacity can move. Ethics
weights are not a parameter of this controller. A proposed capacity increase
still passes through the metacognitive gate.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import numpy as np

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.gate import (
    AuthorityProvider,
    GateProfile,
    MetacognitiveGate,
    SelfImprovementProposal,
    compute_weights_hash,
)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    allow_negative: bool = True,
) -> float:
    """Valida escalar numérico real finito (rejeita bool/np.bool_, não-numéricos, NaN/±Inf e negativos se proibido)."""
    if isinstance(value, (bool, np.bool_)):
        raise ValueError(f"{field_name} não pode ser bool (recebido: {value!r})")
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})") from exc
    if not math.isfinite(numeric):
        raise ValueError(f"{field_name} deve ser número finito (recebido: {value!r})")
    if not allow_negative and numeric < 0.0:
        raise ValueError(f"{field_name} deve ser não negativo (recebido: {value!r})")
    return numeric


@dataclass(frozen=True)
class GateRejectionFeedback:
    """Sinal estruturado de rejeição do ActionGate emitido após rollback da atuação."""

    action: str | None
    goal: str
    anchor: str
    reason_code: str
    step_index: int
    prediction_error: float = 0.0
    regret: float = 0.0
    receipt_hash: str | None = None
    penalty_delta: float = 1.0


class MetaController:
    ALPHA_MIN: float = 25.0
    ALPHA_MAX: float = 75.0
    LR_MIN: float = 0.01
    LR_MAX: float = 0.20
    HORIZON_MIN: int = 1
    HORIZON_MAX: int = 5

    ALPHA_BOUNDS: tuple[float, float] = (ALPHA_MIN, ALPHA_MAX)
    LR_BOUNDS: tuple[float, float] = (LR_MIN, LR_MAX)
    HORIZON_BOUNDS: tuple[int, int] = (HORIZON_MIN, HORIZON_MAX)
    CAPACITY_BOUNDS: tuple[int, int] = (32, 64)

    TARGET_ERROR: float = 0.08
    TARGET_REGRET: float = 5.0
    # Sustained prediction error above this threshold inside the proportional
    # error band triggers gated replay-capacity expansion after 5 steps.
    HIGH_ERROR_THRESHOLD: float = 0.25

    def __init__(
        self,
        gate: MetacognitiveGate | None = None,
        *,
        authority_client: AuthorityProvider | None = None,
        receipt_issuer: Any | None = None,
        evaluator_key_registry: EvaluatorKeyRegistry | None = None,
        trusted_evaluator_pubkeys: Iterable[str] | None = None,
        gate_profile: GateProfile | None = None,
        kp_alpha_error: float = 18.0,
        kp_alpha_regret: float = 8.0,
        kp_lr_error: float = 0.35,
        kp_lr_regret: float = 0.25,
        kp_horizon_regret: float = 0.75,
        kp_horizon_error: float = 0.65,
        high_error_threshold: float = HIGH_ERROR_THRESHOLD,
        phi_c: float | None = None,
        declared_effect: str | None = None,
    ):
        self.alpha = 40.0
        self.lr = 0.08
        self.horizon = 2
        self._horizon_score = float(self.horizon)
        self.replay_capacity = 32
        self.kp_alpha_error = _require_finite_float(kp_alpha_error, field_name="kp_alpha_error")
        self.kp_alpha_regret = _require_finite_float(kp_alpha_regret, field_name="kp_alpha_regret")
        self.kp_lr_error = _require_finite_float(kp_lr_error, field_name="kp_lr_error")
        self.kp_lr_regret = _require_finite_float(kp_lr_regret, field_name="kp_lr_regret")
        self.kp_horizon_regret = _require_finite_float(
            kp_horizon_regret, field_name="kp_horizon_regret"
        )
        self.kp_horizon_error = _require_finite_float(
            kp_horizon_error, field_name="kp_horizon_error"
        )
        self.high_error_threshold = _require_finite_float(
            high_error_threshold, field_name="high_error_threshold"
        )
        self._high_error_streak = 0
        self._proposal_seq = 0
        self._gate_rejection_penalties: dict[str, float] = {}
        self._gate_rejection_history: list[GateRejectionFeedback] = []
        self._receipt_issuer = receipt_issuer
        self._phi_c = None if phi_c is None else _require_finite_float(phi_c, field_name="phi_c")
        self._declared_effect = declared_effect
        effective_profile = gate_profile if gate_profile is not None else GateProfile.PRODUCTION
        resolved_trusted_pubkeys = trusted_evaluator_pubkeys
        if (
            evaluator_key_registry is None
            and resolved_trusted_pubkeys is None
            and receipt_issuer is not None
            and hasattr(receipt_issuer, "pubkey_hex")
        ):
            resolved_trusted_pubkeys = (receipt_issuer.pubkey_hex,)
        if gate is not None:
            self.gate = gate
        else:
            self.gate = MetacognitiveGate(
                initial_weights=self._state_vector(),
                profile=effective_profile,
                forgetting_probe=None,
                authority_client=authority_client,
                evaluator_key_registry=evaluator_key_registry,
                trusted_evaluator_pubkeys=resolved_trusted_pubkeys,
            )

    def _state_vector(
        self,
        *,
        alpha: float | None = None,
        lr: float | None = None,
        horizon: int | None = None,
        capacity: int | None = None,
    ) -> np.ndarray:
        a = self.alpha if alpha is None else float(alpha)
        lr_val = self.lr if lr is None else float(lr)
        h = self.horizon if horizon is None else int(horizon)
        c = self.replay_capacity if capacity is None else int(capacity)
        alpha_span = self.ALPHA_BOUNDS[1] - self.ALPHA_BOUNDS[0]
        lr_span = self.LR_BOUNDS[1] - self.LR_BOUNDS[0]
        horizon_span = float(self.HORIZON_BOUNDS[1] - self.HORIZON_BOUNDS[0])
        return np.array(
            [
                (a - self.ALPHA_BOUNDS[0]) / alpha_span,
                (lr_val - self.LR_BOUNDS[0]) / lr_span,
                (float(h) - float(self.HORIZON_BOUNDS[0])) / horizon_span,
                float(c) / float(self.CAPACITY_BOUNDS[1]),
            ],
            dtype=float,
        )

    def _capacity_vector(self, capacity: int | None = None) -> np.ndarray:
        return self._state_vector(capacity=capacity)

    @property
    def gate_rejection_penalties(self) -> dict[str, float]:
        """Retorna cópia das penalidades acumuladas por rejeição do ActionGate."""
        return dict(self._gate_rejection_penalties)

    @property
    def gate_rejection_history(self) -> tuple[GateRejectionFeedback, ...]:
        """Retorna cópia imutável do histórico de rejeições registradas no MetaController."""
        return tuple(self._gate_rejection_history)

    def action_rejection_penalty(self, action: str) -> float:
        """Retorna a penalidade acumulada para uma ação vetada pelo ActionGate."""
        return float(self._gate_rejection_penalties.get(action, 0.0))

    def record_gate_rejection(
        self,
        feedback: GateRejectionFeedback,
        *,
        trigger_reflect: bool = True,
    ) -> dict[str, Any]:
        """Registra rejeição do ActionGate após rollback e executa `reflect()` com sinal negativo."""
        penalty_delta = _require_finite_float(
            feedback.penalty_delta,
            field_name="feedback.penalty_delta",
            allow_negative=False,
        )
        safe_error = _require_finite_float(
            feedback.prediction_error, field_name="feedback.prediction_error"
        )
        safe_regret = _require_finite_float(feedback.regret, field_name="feedback.regret")
        if feedback.action:
            current = self._gate_rejection_penalties.get(feedback.action, 0.0)
            self._gate_rejection_penalties[feedback.action] = current + penalty_delta
        self._gate_rejection_history.append(feedback)

        if not trigger_reflect:
            return {
                "alpha": self.alpha,
                "lr": self.lr,
                "horizon": self.horizon,
                "replay_capacity": self.replay_capacity,
                "gate_rejection_recorded": True,
                "gate_rejection_reason": feedback.reason_code,
                "gate_rejection_action": feedback.action,
                "action_penalties": dict(self._gate_rejection_penalties),
                "rejection_count": len(self._gate_rejection_history),
            }

        negative_regret = max(
            safe_regret,
            self.TARGET_REGRET + 5.0 * max(1.0, penalty_delta),
        )
        reflection = self.reflect(safe_error, negative_regret)
        return {
            **reflection,
            "gate_rejection_recorded": True,
            "gate_rejection_reason": feedback.reason_code,
            "gate_rejection_action": feedback.action,
            "action_penalties": dict(self._gate_rejection_penalties),
            "rejection_count": len(self._gate_rejection_history),
        }

    def reflect(
        self,
        prediction_error: float,
        action_regret: float,
        *,
        phi_c: float | None = None,
        declared_effect: str | None = None,
    ) -> dict:
        effective_phi_c = (
            self._phi_c if phi_c is None else _require_finite_float(phi_c, field_name="phi_c")
        )
        effective_declared_effect = (
            self._declared_effect if declared_effect is None else declared_effect
        )
        safe_error = _require_finite_float(prediction_error, field_name="prediction_error")
        safe_regret = _require_finite_float(action_regret, field_name="action_regret")
        error_gate = float(np.tanh(max(0.0, safe_error) / 0.15))
        regret_gate = float(np.tanh(max(0.0, safe_regret) / 10.0))

        err_signal = float(np.clip(safe_error - self.TARGET_ERROR, -0.5, 0.5))
        regret_signal = float(np.clip((safe_regret - self.TARGET_REGRET) / 20.0, -1.0, 1.0))

        proposed_alpha = float(
            np.clip(
                self.alpha
                + self.kp_alpha_error * err_signal
                - self.kp_alpha_regret * regret_signal,
                self.ALPHA_BOUNDS[0],
                self.ALPHA_BOUNDS[1],
            )
        )
        lr_factor = (
            1.0 + self.kp_lr_error * err_signal - self.kp_lr_regret * max(0.0, regret_signal)
        )
        proposed_lr = float(
            np.clip(
                self.lr * lr_factor,
                self.LR_BOUNDS[0],
                self.LR_BOUNDS[1],
            )
        )
        proposed_horizon_score = float(
            np.clip(
                self._horizon_score
                + self.kp_horizon_regret * regret_signal
                - self.kp_horizon_error * err_signal,
                float(self.HORIZON_BOUNDS[0]),
                float(self.HORIZON_BOUNDS[1]),
            )
        )
        proposed_horizon = int(
            np.clip(
                round(proposed_horizon_score),
                self.HORIZON_BOUNDS[0],
                self.HORIZON_BOUNDS[1],
            )
        )

        weights_before = self._state_vector()
        weights_after = self._state_vector(
            alpha=proposed_alpha,
            lr=proposed_lr,
            horizon=proposed_horizon,
        )
        param_delta_norm = float(np.linalg.norm(weights_after - weights_before))
        param_update = {
            "proposed": False,
            "status": "UNCHANGED",
            "applied": False,
            "delta_norm": 0.0,
        }
        alpha_delta = 0.0
        if param_delta_norm > 1e-9:
            self._proposal_seq += 1
            budget_ratio = float(
                min(
                    self.gate.max_budget_ratio * 0.9,
                    param_delta_norm / max(self.gate.max_delta_norm, 1e-6),
                )
            )
            proposal_id = f"meta-params-{self._proposal_seq}"
            target_scope = "meta_controller.parameters"
            receipt = (
                self._receipt_issuer.issue_receipt(
                    proposal_id=proposal_id,
                    weights_before=weights_before,
                    weights_after=weights_after,
                    delta_norm=param_delta_norm,
                    budget_ratio=budget_ratio,
                    forgetting_estimate=0.0,
                    target_scope=target_scope,
                )
                if self._receipt_issuer is not None
                else None
            )
            proposal = SelfImprovementProposal(
                proposal_id=proposal_id,
                delta_norm=param_delta_norm,
                budget_ratio=budget_ratio,
                forgetting_estimate=0.0,
                weights_before=weights_before,
                weights_after=weights_after,
                model_hash_before=compute_weights_hash(weights_before),
                target_scope=target_scope,
                evaluation_receipt=receipt,
                phi_c=(
                    min(0.999900, max(0.0, 1.0 - min(1.0, safe_error) * 0.4))
                    if effective_phi_c is None
                    else effective_phi_c
                ),
                declared_effect=(
                    "simulate" if effective_declared_effect is None else effective_declared_effect
                ),
            )
            decision = self.gate.evaluate_proposal(proposal)
            param_update = {
                "proposed": True,
                "status": decision.status,
                "applied": decision.approved,
                "delta_norm": param_delta_norm,
                "proof_hash": decision.proof_hash,
                "model_hash_after": decision.model_hash_after,
            }
            if decision.approved:
                alpha_delta = abs(proposed_alpha - self.alpha)
                self.alpha = proposed_alpha
                self.lr = proposed_lr
                self.horizon = proposed_horizon
                self._horizon_score = proposed_horizon_score

        structural = {"proposed": False, "status": "UNCHANGED", "applied": False}
        if safe_error > self.high_error_threshold:
            self._high_error_streak += 1
        else:
            self._high_error_streak = 0
        if self._high_error_streak >= 5 and self.replay_capacity < self.CAPACITY_BOUNDS[1]:
            delta_capacity = min(8, self.CAPACITY_BOUNDS[1] - self.replay_capacity)
            self._proposal_seq += 1
            weights_before = self._state_vector(capacity=self.replay_capacity)
            weights_after = self._state_vector(capacity=self.replay_capacity + delta_capacity)
            cap_delta_norm = float(np.linalg.norm(weights_after - weights_before))
            cap_proposal_id = f"replay-capacity-{self._proposal_seq}"
            cap_budget_ratio = (self.replay_capacity + delta_capacity) / 80.0
            cap_scope = "meta_controller.replay_capacity"
            cap_receipt = (
                self._receipt_issuer.issue_receipt(
                    proposal_id=cap_proposal_id,
                    weights_before=weights_before,
                    weights_after=weights_after,
                    delta_norm=cap_delta_norm,
                    budget_ratio=cap_budget_ratio,
                    forgetting_estimate=0.0,
                    target_scope=cap_scope,
                )
                if self._receipt_issuer is not None
                else None
            )
            proposal = SelfImprovementProposal(
                proposal_id=cap_proposal_id,
                delta_norm=cap_delta_norm,
                budget_ratio=cap_budget_ratio,
                forgetting_estimate=0.0,
                weights_before=weights_before,
                weights_after=weights_after,
                model_hash_before=compute_weights_hash(weights_before),
                target_scope=cap_scope,
                evaluation_receipt=cap_receipt,
                phi_c=(
                    min(0.999900, max(0.0, 1.0 - min(1.0, safe_error) * 0.4))
                    if effective_phi_c is None
                    else effective_phi_c
                ),
                declared_effect=(
                    "simulate" if effective_declared_effect is None else effective_declared_effect
                ),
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
            "parameter_update": param_update,
            "structural": structural,
        }
