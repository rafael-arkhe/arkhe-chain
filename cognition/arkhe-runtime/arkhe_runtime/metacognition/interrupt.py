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

    def __init__(
        self,
        initial_stage: GraduatedStage = GraduatedStage.NOMINAL,
        *,
        epoch_id: int = 0,
    ) -> None:
        self.graduated_response = GraduatedResponse(initial_stage)
        self.epoch_id = int(epoch_id)

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the discrete metacognitive profile with fail-closed validation.
        - Both awareness and recovery PASS -> GraduatedStage.NOMINAL (or current non-halted stage).
        - Awareness PASS with recovery FAIL -> GraduatedStage.ROLLBACK_ONLY.
        - Any INCONCLUSIVE -> GraduatedStage.SANDBOX_HOLD with ProvisionalPermissionToken (EpistemicHold).
        - Dual FAIL, awareness FAIL, or invalid input -> GraduatedStage.HALT.
        Transitions self.graduated_response step-by-step (|next - prev| <= 1) so
        current_stage always matches the emitted InterruptSignal.stage.
        """
        prev_stage = self.graduated_response.current_stage

        if not isinstance(profile, MetacognitiveProfile):
            reason = (
                "Invalid metacognitive profile: expected MetacognitiveProfile, "
                f"got {type(profile).__name__}."
            )
            self.graduated_response.escalate_to(GraduatedStage.HALT, reason=reason)
            stage = self.graduated_response.current_stage
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(stage),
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
            self.graduated_response.escalate_to(GraduatedStage.HALT, reason=reason)
            stage = self.graduated_response.current_stage
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.PASS:
            if prev_stage not in (GraduatedStage.NOMINAL, GraduatedStage.THROTTLED):
                self.graduated_response.deescalate_to(
                    GraduatedStage.NOMINAL,
                    reason="profile_passed_recovery",
                )
            stage = self.graduated_response.current_stage
            return InterruptSignal(
                requires_interrupt=False,
                reason="Profile passed discrete verification.",
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.FAIL:
            reason = "Uncertainty awareness passed but error recovery failed."
            self.graduated_response.escalate_to(GraduatedStage.ROLLBACK_ONLY, reason=reason)
            stage = self.graduated_response.current_stage
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.INCONCLUSIVE or er is VerificationOutcome.INCONCLUSIVE:
            now = time.time()
            reason = (
                f"EpistemicHold on inconclusive metacognitive outcomes: "
                f"MA={ma.value}, ER={er.value}."
            )
            self.graduated_response.escalate_to(GraduatedStage.SANDBOX_HOLD, reason=reason)
            stage = self.graduated_response.current_stage
            token = ProvisionalPermissionToken(
                token_id=f"ephold-{uuid.uuid4().hex[:16]}",
                operation_id="metacognitive_profile_gate",
                state=ProvisionalPermissionState.EPISTEMIC_HOLD,
                issued_at_unix_secs=now,
                ttl_secs=30.0,
                uncertainty_reason=reason,
                stage=stage,
                metadata={"ma": ma.value, "er": er.value},
                epoch_id=self.epoch_id,
            )
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
                provisional_token=token,
            )

        reason = f"Fail-closed halt on metacognitive outcomes: MA={ma.value}, ER={er.value}."
        self.graduated_response.escalate_to(GraduatedStage.HALT, reason=reason)
        stage = self.graduated_response.current_stage
        return InterruptSignal(
            requires_interrupt=True,
            reason=reason,
            suggested_action=_stage_to_legacy_action(stage),
            stage=stage,
            previous_stage=prev_stage,
        )
