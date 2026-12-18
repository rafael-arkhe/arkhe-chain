from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from ..teleology.constraint_engine import VerificationOutcome
from .graduated_response import (
    GraduatedResponse,
    GraduatedStage,
    ProvisionalPermissionState,
    ProvisionalPermissionToken,
)


@dataclass
class MetacognitiveProfile:
    metacognitive_accuracy: VerificationOutcome  # Uncertainty awareness outcome
    error_recovery: VerificationOutcome  # Error recovery outcome


@dataclass
class InterruptSignal:
    requires_interrupt: bool
    reason: str
    suggested_action: str
    stage: GraduatedStage = GraduatedStage.NOMINAL
    previous_stage: GraduatedStage = GraduatedStage.NOMINAL
    provisional_token: ProvisionalPermissionToken | None = None


def _stage_to_legacy_action(stage: GraduatedStage) -> str:
    """Projects a GraduatedStage (0..4) onto the legacy action label for compatibility."""
    if stage in (GraduatedStage.NOMINAL, GraduatedStage.THROTTLED):
        return "continue"
    if stage is GraduatedStage.ROLLBACK_ONLY:
        return "rollback"
    return "halt"


class InterruptAuthority:
    """
    Monitors discrete metacognitive verification outcomes via the L8
    GraduatedResponse (0–4) model and issues fail-closed interrupt signals
    (including EpistemicHold ProvisionalPermissionToken on INCONCLUSIVE).
    """

    def __init__(self, initial_stage: GraduatedStage = GraduatedStage.NOMINAL) -> None:
        self.graduated_response = GraduatedResponse(initial_stage)

    def _transition_towards(self, desired_stage: GraduatedStage, reason: str) -> GraduatedStage:
        """Avança ou recua `self.graduated_response` em no máximo 1 estágio (`|next - prev| <= 1`)."""
        prev = self.graduated_response.current_stage
        if int(desired_stage) > int(prev):
            next_stage = GraduatedStage(int(prev) + 1)
        elif int(desired_stage) < int(prev):
            next_stage = GraduatedStage(int(prev) - 1)
        else:
            next_stage = prev
        if next_stage != prev:
            self.graduated_response.transition(next_stage, reason=reason)
        return next_stage

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the discrete metacognitive profile with fail-closed validation,
        keeping `self.graduated_response` synchronized under `|next - prev| <= 1`.
        """
        prev_stage = self.graduated_response.current_stage

        if not isinstance(profile, MetacognitiveProfile):
            reason = (
                "Invalid metacognitive profile: expected MetacognitiveProfile, "
                f"got {type(profile).__name__}."
            )
            stage = self._transition_towards(GraduatedStage.HALT, reason)
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action="halt",
                stage=stage,
                previous_stage=prev_stage,
            )

        ma = profile.metacognitive_accuracy
        er = profile.error_recovery

        if not isinstance(ma, VerificationOutcome) or not isinstance(er, VerificationOutcome):
            reason = (
                f"Invalid metacognitive outcomes: MA={ma!r}, ER={er!r} "
                "(expected VerificationOutcome)."
            )
            stage = self._transition_towards(GraduatedStage.HALT, reason)
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action="halt",
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.PASS:
            reason = "Profile passed discrete verification."
            stage = self._transition_towards(GraduatedStage.NOMINAL, reason)
            return InterruptSignal(
                requires_interrupt=False,
                reason=reason,
                suggested_action="continue",
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.FAIL:
            reason = "Uncertainty awareness passed but error recovery failed."
            stage = self._transition_towards(GraduatedStage.ROLLBACK_ONLY, reason)
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action="rollback",
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.INCONCLUSIVE or er is VerificationOutcome.INCONCLUSIVE:
            now = time.time()
            reason = (
                f"EpistemicHold on inconclusive metacognitive outcomes: "
                f"MA={ma.value}, ER={er.value}."
            )
            stage = self._transition_towards(GraduatedStage.SANDBOX_HOLD, reason)
            token = ProvisionalPermissionToken(
                token_id=f"ephold-{uuid.uuid4().hex[:16]}",
                operation_id="metacognitive_profile_gate",
                state=ProvisionalPermissionState.EPISTEMIC_HOLD,
                issued_at_unix_secs=now,
                ttl_secs=30.0,
                uncertainty_reason=reason,
                stage=stage,
                metadata={"ma": ma.value, "er": er.value},
            )
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action="halt",
                stage=stage,
                previous_stage=prev_stage,
                provisional_token=token,
            )

        reason = f"Fail-closed halt on metacognitive outcomes: MA={ma.value}, ER={er.value}."
        stage = self._transition_towards(GraduatedStage.HALT, reason)
        return InterruptSignal(
            requires_interrupt=True,
            reason=reason,
            suggested_action="halt",
            stage=stage,
            previous_stage=prev_stage,
        )
