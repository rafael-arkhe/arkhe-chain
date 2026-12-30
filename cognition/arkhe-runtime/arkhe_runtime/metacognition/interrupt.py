from __future__ import annotations

import math
import threading
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

from ..teleology.constraint_engine import VerificationOutcome
from .graduated_response import (
    AuthorityKeyRegistry,
    DitlApprovalEnvelope,
    DitlReplayRegistry,
    GraduatedResponse,
    GraduatedStage,
    ProvisionalPermissionState,
    ProvisionalPermissionToken,
)

HALT_RECOVERY_OPERATION_ID = "metacognitive_halt_recovery"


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


def _resolve_now_unix_secs(now_unix_secs: float | None) -> float:
    """Valida e resolve timestamp UNIX em modo fail-closed (rejeita bool, não-finito e negativo)."""
    if now_unix_secs is None:
        return time.time()
    if isinstance(now_unix_secs, bool) or not isinstance(now_unix_secs, (int, float)):
        raise ValueError(
            f"invalid_now_unix_secs: expected finite non-negative float, got {now_unix_secs!r}."
        )
    resolved = float(now_unix_secs)
    if not math.isfinite(resolved) or resolved < 0.0:
        raise ValueError(
            f"invalid_now_unix_secs: expected finite non-negative float, got {now_unix_secs!r}."
        )
    return 0.0 if resolved == 0.0 else resolved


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
        replay_registry: DitlReplayRegistry | None = None,
    ) -> None:
        if isinstance(epoch_id, bool) or not isinstance(epoch_id, int) or epoch_id < 0:
            raise ValueError(
                f"invalid_epoch_id: expected non-negative int (non-bool), got {epoch_id!r}."
            )
        if replay_registry is not None and not isinstance(replay_registry, DitlReplayRegistry):
            raise ValueError(
                "invalid_ditl_replay_registry: expected DitlReplayRegistry or None, "
                f"got {type(replay_registry).__name__}."
            )
        self._lock = threading.RLock()
        self.graduated_response = GraduatedResponse(initial_stage)
        self.epoch_id = epoch_id
        self.replay_registry: DitlReplayRegistry = (
            replay_registry if replay_registry is not None else DitlReplayRegistry()
        )

    def preview_profile(
        self,
        profile: MetacognitiveProfile,
        *,
        now_unix_secs: float | None = None,
    ) -> InterruptSignal:
        """
        Pure read-only evaluation of a discrete metacognitive profile without mutating
        self.graduated_response or consuming entries in self.replay_registry.
        """
        validated_now = _resolve_now_unix_secs(now_unix_secs) if now_unix_secs is not None else None
        with self._lock:
            prev_stage = self.graduated_response.current_stage

            if not isinstance(profile, MetacognitiveProfile):
                reason = (
                    "Invalid metacognitive profile: expected MetacognitiveProfile, "
                    f"got {type(profile).__name__}."
                )
                stage = GraduatedStage.HALT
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
                stage = GraduatedStage.HALT
                return InterruptSignal(
                    requires_interrupt=True,
                    reason=reason,
                    suggested_action=_stage_to_legacy_action(stage),
                    stage=stage,
                    previous_stage=prev_stage,
                )

            if ma is VerificationOutcome.PASS and er is VerificationOutcome.PASS:
                if prev_stage not in (GraduatedStage.NOMINAL, GraduatedStage.THROTTLED):
                    reason = (
                        f"Fail-closed latch: stage {prev_stage.name} cannot de-escalate "
                        "without cryptographically verified DITL approval."
                    )
                    return InterruptSignal(
                        requires_interrupt=True,
                        reason=reason,
                        suggested_action=_stage_to_legacy_action(prev_stage),
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    )
                return InterruptSignal(
                    requires_interrupt=False,
                    reason="Profile passed discrete verification.",
                    suggested_action=_stage_to_legacy_action(prev_stage),
                    stage=prev_stage,
                    previous_stage=prev_stage,
                )

            if ma is VerificationOutcome.PASS and er is VerificationOutcome.FAIL:
                reason = "Uncertainty awareness passed but error recovery failed."
                stage = GraduatedStage(max(int(prev_stage), int(GraduatedStage.ROLLBACK_ONLY)))
                return InterruptSignal(
                    requires_interrupt=True,
                    reason=reason,
                    suggested_action=_stage_to_legacy_action(stage),
                    stage=stage,
                    previous_stage=prev_stage,
                )

            if ma is VerificationOutcome.INCONCLUSIVE or er is VerificationOutcome.INCONCLUSIVE:
                now = _resolve_now_unix_secs(validated_now)
                reason = (
                    f"EpistemicHold on inconclusive metacognitive outcomes: "
                    f"MA={ma.value}, ER={er.value}."
                )
                stage = GraduatedStage(max(int(prev_stage), int(GraduatedStage.SANDBOX_HOLD)))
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
            stage = GraduatedStage.HALT
            return InterruptSignal(
                requires_interrupt=True,
                reason=reason,
                suggested_action=_stage_to_legacy_action(stage),
                stage=stage,
                previous_stage=prev_stage,
            )

    def analyze_profile(
        self,
        profile: MetacognitiveProfile,
        *,
        ditl_token: ProvisionalPermissionToken | None = None,
        trusted_keys: AuthorityKeyRegistry | Iterable[str] | None = None,
        now_unix_secs: float | None = None,
        replay_registry: DitlReplayRegistry | None = None,
    ) -> InterruptSignal:
        """
        Analyzes the discrete metacognitive profile with fail-closed validation.
        - Both awareness and recovery PASS -> GraduatedStage.NOMINAL (or current non-halted stage).
          De-escalation from SANDBOX_HOLD, ROLLBACK_ONLY, or HALT requires a cryptographically
          verified DITL ProvisionalPermissionToken bound to the active epoch.
        - Awareness PASS with recovery FAIL -> GraduatedStage.ROLLBACK_ONLY.
        - Any INCONCLUSIVE -> GraduatedStage.SANDBOX_HOLD with ProvisionalPermissionToken (EpistemicHold).
        - Dual FAIL, awareness FAIL, or invalid input -> GraduatedStage.HALT.
        Transitions self.graduated_response step-by-step (|next - prev| <= 1) under self._lock so
        current_stage always matches the emitted InterruptSignal.stage.
        """
        validated_now = _resolve_now_unix_secs(now_unix_secs) if now_unix_secs is not None else None
        with self._lock:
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
                    ditl_verified = (
                        isinstance(ditl_token, ProvisionalPermissionToken)
                        and ditl_token.is_actuation_allowed(
                            trusted_keys,
                            now_unix_secs=validated_now,
                            expected_epoch_id=self.epoch_id,
                        )
                        and isinstance(ditl_token.ditl_envelope, DitlApprovalEnvelope)
                    )
                    if not ditl_verified:
                        reason = (
                            f"Fail-closed latch: stage {prev_stage.name} cannot de-escalate "
                            "without cryptographically verified DITL approval."
                        )
                        stage = self.graduated_response.current_stage
                        return InterruptSignal(
                            requires_interrupt=True,
                            reason=reason,
                            suggested_action=_stage_to_legacy_action(stage),
                            stage=stage,
                            previous_stage=prev_stage,
                        )

                    assert ditl_token is not None
                    assert ditl_token.ditl_envelope is not None
                    envelope = ditl_token.ditl_envelope

                    if not isinstance(ditl_token.stage, GraduatedStage) or int(
                        ditl_token.stage
                    ) < int(prev_stage):
                        reason = (
                            "Fail-closed latch: DITL token stage "
                            f"{ditl_token.stage!r} is insufficient for active stage {prev_stage.name}."
                        )
                        stage = self.graduated_response.current_stage
                        return InterruptSignal(
                            requires_interrupt=True,
                            reason=reason,
                            suggested_action=_stage_to_legacy_action(stage),
                            stage=stage,
                            previous_stage=prev_stage,
                        )

                    if prev_stage is GraduatedStage.HALT and (
                        ditl_token.operation_id != HALT_RECOVERY_OPERATION_ID
                        or envelope.operation_id != HALT_RECOVERY_OPERATION_ID
                    ):
                        reason = (
                            "Fail-closed latch: HALT recovery requires "
                            f"operation_id='{HALT_RECOVERY_OPERATION_ID}', "
                            f"got '{ditl_token.operation_id}'."
                        )
                        stage = self.graduated_response.current_stage
                        return InterruptSignal(
                            requires_interrupt=True,
                            reason=reason,
                            suggested_action=_stage_to_legacy_action(stage),
                            stage=stage,
                            previous_stage=prev_stage,
                        )

                    active_replay_registry = (
                        self.replay_registry if replay_registry is None else replay_registry
                    )
                    if not isinstance(active_replay_registry, DitlReplayRegistry):
                        reason = (
                            "Fail-closed latch: valid DitlReplayRegistry is required "
                            "for single-use DITL recovery."
                        )
                        stage = self.graduated_response.current_stage
                        return InterruptSignal(
                            requires_interrupt=True,
                            reason=reason,
                            suggested_action=_stage_to_legacy_action(stage),
                            stage=stage,
                            previous_stage=prev_stage,
                        )

                    replay_key = f"interrupt_deescalate:{ditl_token.token_id}:{envelope.nonce}"
                    try:
                        active_replay_registry.consume(replay_key)
                    except ValueError as exc:
                        reason = f"Fail-closed latch: DITL replay rejected ({exc})."
                        stage = self.graduated_response.current_stage
                        return InterruptSignal(
                            requires_interrupt=True,
                            reason=reason,
                            suggested_action=_stage_to_legacy_action(stage),
                            stage=stage,
                            previous_stage=prev_stage,
                        )

                    self.graduated_response.deescalate_to(
                        GraduatedStage.NOMINAL,
                        reason="ditl_verified_recovery",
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
                now = _resolve_now_unix_secs(validated_now)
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
