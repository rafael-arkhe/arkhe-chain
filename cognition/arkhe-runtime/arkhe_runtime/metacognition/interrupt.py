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

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the discrete metacognitive profile with fail-closed validation.
        - Both awareness and recovery PASS -> GraduatedStage.NOMINAL (or current non-halted stage).
        - Awareness PASS with recovery FAIL -> GraduatedStage.ROLLBACK_ONLY.
        - Any INCONCLUSIVE -> GraduatedStage.SANDBOX_HOLD with ProvisionalPermissionToken (EpistemicHold).
        - Dual FAIL, awareness FAIL, or invalid input -> GraduatedStage.HALT.
        """
        prev_stage = self.graduated_response.current_stage

        if not isinstance(profile, MetacognitiveProfile):
            target = GraduatedStage.HALT
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    "Invalid metacognitive profile: expected MetacognitiveProfile, "
                    f"got {type(profile).__name__}."
                ),
                suggested_action=_stage_to_legacy_action(target),
                stage=target,
                previous_stage=prev_stage,
            )

        ma = profile.metacognitive_accuracy
        er = profile.error_recovery

        if not isinstance(ma, VerificationOutcome) or not isinstance(er, VerificationOutcome):
            target = GraduatedStage.HALT
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    f"Invalid metacognitive outcomes: MA={ma!r}, ER={er!r} "
                    "(expected VerificationOutcome)."
                ),
                suggested_action=_stage_to_legacy_action(target),
                stage=target,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.PASS:
            stage = (
                prev_stage
                if prev_stage in (GraduatedStage.NOMINAL, GraduatedStage.THROTTLED)
                else GraduatedStage.NOMINAL
            )
            return InterruptSignal(
                requires_interrupt=False,
                reason="Profile passed discrete verification.",
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.FAIL:
            target = GraduatedStage.ROLLBACK_ONLY
            return InterruptSignal(
                requires_interrupt=True,
                reason="Uncertainty awareness passed but error recovery failed.",
                suggested_action=_stage_to_legacy_action(target),
                stage=target,
                previous_stage=prev_stage,
            )

        if ma is VerificationOutcome.INCONCLUSIVE or er is VerificationOutcome.INCONCLUSIVE:
            target = GraduatedStage.SANDBOX_HOLD
            now = time.time()
            reason = (
                f"EpistemicHold on inconclusive metacognitive outcomes: "
                f"MA={ma.value}, ER={er.value}."
            )
            token = ProvisionalPermissionToken(
                token_id=f"ephold-{uuid.uuid4().hex[:16]}",
                operation_id="metacognitive_profile_gate",
                state=ProvisionalPermissionState.EPISTEMIC_HOLD,
                issued_at_unix_secs=now,
                ttl_secs=30.0,
                uncertainty_reason=reason,
                stage=target,
                metadata={"ma": ma.value, "er": er.value},
            )
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(target),
                stage=target,
                previous_stage=prev_stage,
                provisional_token=token,
            )

        target = GraduatedStage.HALT
        return InterruptSignal(
            requires_interrupt=True,
            reason=(f"Fail-closed halt on metacognitive outcomes: MA={ma.value}, ER={er.value}."),
            suggested_action=_stage_to_legacy_action(target),
            stage=target,
            previous_stage=prev_stage,
        )
