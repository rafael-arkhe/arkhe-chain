from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Any

from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, Verdict
from .graduated_response import (
    AuthorityToken,
    AuthorityTokenError,
    DitlApprovalError,
    GraduatedResponse,
    GraduatedStage,
    ProvisionalPermissionState,
    ProvisionalPermissionToken,
    SafetyLeaseVerifierProtocol,
    StageJumpError,
)
from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, CheckpointHandle, RollbackManager

_VALID_SUGGESTED_ACTIONS = frozenset({"continue", "rollback", "halt", "epistemic_hold"})


def check_containment(
    *,
    halted: bool,
    rollback_manager: RollbackManager | None,
    halt_reason: str | None = None,
    l4_gate: Any | None = None,
    require_gate: bool = False,
    on_halt: Callable[[str], None] | None = None,
) -> GateDecision | None:
    """Shared fail-closed containment guard for halt latch, managers, and L2 kill switch.

    Returns a fail-closed ``GateDecision`` with ``allowed=False, action="halt"``
    when containment blocks execution, or ``None`` when execution may proceed.
    When ``on_halt`` is provided and a new containment violation is detected
    (while ``halted`` is False), invokes ``on_halt(reason)`` to latch the halt.
    """
    if halted:
        reason = halt_reason or "cognitive cycle halt latch is engaged."
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {reason}",
            error=halt_reason or "halt_latch_engaged",
        )

    if rollback_manager is None:
        err = "rollback_manager must not be None."
        if on_halt is not None:
            on_halt(err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {err}",
            error=err,
        )

    if require_gate and l4_gate is None:
        err = "l4_gate must not be None."
        if on_halt is not None:
            on_halt(err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {err}",
            error=err,
        )

    try:
        if hasattr(rollback_manager, "containment_status") and callable(
            rollback_manager.containment_status
        ):
            status = rollback_manager.containment_status()
            ks_engaged = bool(status.kill_switch_engaged)
            prepared_lease = bool(status.has_prepared_lease)
        else:
            ks_engaged = bool(rollback_manager.kill_switch_engaged)
            prepared_lease = bool(getattr(rollback_manager, "has_prepared_rollback", False))
    except Exception as exc:
        ks_err = f"Failed to read L2 kill switch state: {exc}"
        if on_halt is not None:
            on_halt(ks_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {ks_err}",
            error=ks_err,
        )

    if ks_engaged:
        ks_err = "L2 kill switch is engaged."
        if on_halt is not None:
            on_halt(ks_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {ks_err}",
            error=ks_err,
        )

    if prepared_lease:
        prep_err = "unreconciled PREPARED rollback lease exists."
        if on_halt is not None:
            on_halt(prep_err)
        return GateDecision(
            allowed=False,
            action="halt",
            reason=f"Fail-closed halt: {prep_err}",
            error=prep_err,
        )

    return None


def _validate_interrupt_signal(signal: Any) -> str | None:
    """Validates an InterruptSignal fail-closed. Returns error description or None."""
    if not isinstance(signal, InterruptSignal):
        return f"InterruptAuthority returned invalid signal type: {type(signal).__name__}."
    if not isinstance(signal.requires_interrupt, bool):
        return (
            "InterruptSignal.requires_interrupt must be bool, "
            f"got {type(signal.requires_interrupt).__name__}."
        )
    if not isinstance(signal.reason, str) or not signal.reason.strip():
        return "InterruptSignal.reason must be a non-empty string."
    if (
        not isinstance(signal.suggested_action, str)
        or signal.suggested_action not in _VALID_SUGGESTED_ACTIONS
    ):
        return f"InterruptSignal.suggested_action invalid: {signal.suggested_action!r}."
    if not signal.requires_interrupt and signal.suggested_action != "continue":
        return (
            "Inconsistent InterruptSignal: requires_interrupt=False with "
            f"suggested_action={signal.suggested_action!r}."
        )
    return None


@dataclass
class GateDecision:
    """Outcome emitted by the L4 MetacognitiveGate enforcement boundary."""

    allowed: bool
    action: str  # "continue", "rollback", "halt", or "epistemic_hold"
    reason: str
    interrupt_signal: InterruptSignal | None = None
    verdict: Verdict | None = None
    restored_checkpoint: CheckpointHandle | Checkpoint | None = None
    error: str | None = None
    stage: GraduatedStage = GraduatedStage.NOMINAL
    previous_stage: GraduatedStage = GraduatedStage.NOMINAL
    provisional_token: ProvisionalPermissionToken | None = None
    epistemic_hold: bool = False


class MetacognitiveGate:
    """
    Composable L4 fail-closed enforcement boundary coordinating
    InterruptAuthority, TrajectoryEvaluator, and RollbackManager.
    """

    def __init__(
        self,
        interrupt_authority: InterruptAuthority,
        rollback_manager: RollbackManager,
        trajectory_evaluator: TrajectoryEvaluator,
        *,
        initial_stage: GraduatedStage = GraduatedStage.NOMINAL,
        safety_lease_verifier: SafetyLeaseVerifierProtocol | None = None,
    ):
        if interrupt_authority is None:
            raise ValueError("interrupt_authority must not be None.")
        if rollback_manager is None:
            raise ValueError("rollback_manager must not be None.")
        if trajectory_evaluator is None:
            raise ValueError("trajectory_evaluator must not be None.")
        self.interrupt_authority = interrupt_authority
        self.rollback_manager = rollback_manager
        self.trajectory_evaluator = trajectory_evaluator
        self.graduated_response = GraduatedResponse(initial_stage)
        self.safety_lease_verifier = safety_lease_verifier
        self._pending_provisional_tokens: dict[str, ProvisionalPermissionToken] = {}

    def _escalate_on_rejection(
        self,
        desired_stage: GraduatedStage,
        reason: str,
        *,
        commit_stage: bool,
    ) -> GraduatedStage:
        """Avança `graduated_response` em no máximo 1 passo (`|next - prev| <= 1`) em rejeições."""
        prev = self.graduated_response.current_stage
        next_stage = GraduatedStage(int(prev) + 1) if int(desired_stage) > int(prev) else prev
        if commit_stage and next_stage != prev:
            self.graduated_response.transition(next_stage, reason=reason)
        return next_stage

    def _try_rollback(
        self,
        checkpoint_id: str | None,
    ) -> tuple[CheckpointHandle | Checkpoint | None, str | None]:
        if self.rollback_manager is None:
            return None, "rollback_manager must not be None."
        try:
            target_id = (
                checkpoint_id
                if checkpoint_id is not None
                else self.rollback_manager.current_state_id
            )
        except Exception as exc:
            return None, f"Failed to resolve rollback checkpoint: {exc}"
        if target_id is None:
            return None, "No checkpoint available for rollback."
        try:
            restored = self.rollback_manager.rollback(target_id)
            return restored, None
        except Exception as exc:
            return None, f"Rollback to checkpoint '{target_id}' failed: {exc}"

    @staticmethod
    def _combine_errors(primary: str, rollback_err: str | None) -> str:
        if rollback_err is None:
            return primary
        return f"{primary} ({rollback_err})"

    def _evaluate_core(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        ditl_approval_hash: str | None = None,
        safety_lease_verifier: SafetyLeaseVerifierProtocol | None = None,
        provisional_token: ProvisionalPermissionToken | None = None,
        commit_stage: bool = False,
    ) -> tuple[GateDecision, bool, str | None]:
        """Shared fail-closed L4/L8 gate evaluation without rolling back.

        Returns `(decision, needs_rollback, reason_prefix)` where `reason_prefix`,
        when set, is used by `enforce()` to format combined rollback errors.
        """
        prev_stage = self.graduated_response.current_stage

        containment = check_containment(
            halted=halted,
            rollback_manager=self.rollback_manager,
        )
        if containment is not None:
            containment.stage = prev_stage
            containment.previous_stage = prev_stage
            return containment, False, None

        effective_stage = prev_stage
        if requested_stage is not None:
            try:
                if isinstance(requested_stage, bool):
                    raise TypeError("bool is not a valid GraduatedStage")
                target_stage = GraduatedStage(int(requested_stage))
            except (TypeError, ValueError) as exc:
                err = f"invalid_graduated_stage: {requested_stage!r} ({exc})"
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    "Fail-closed halt: ",
                )
            if not self.graduated_response.can_transition(target_stage):
                jump_err = StageJumpError(prev_stage, target_stage)
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {jump_err}",
                        error="illegal_stage_jump",
                        stage=prev_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )
            effective_stage = target_stage

        if effective_stage >= GraduatedStage.SANDBOX_HOLD:
            if requested_stage is not None and commit_stage and effective_stage != prev_stage:
                self.graduated_response.transition(
                    effective_stage, reason="stage_blocks_actuation"
                )
            action = "halt" if effective_stage is GraduatedStage.HALT else "rollback"
            err = f"stage_blocks_actuation: effective_stage={effective_stage.name}({int(effective_stage)})"
            return (
                GateDecision(
                    allowed=False,
                    action=action,
                    reason=f"Fail-closed {action}: {err}",
                    error="stage_blocks_actuation",
                    stage=effective_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        require_authority = (
            commit_stage
            or authority_token is not None
            or safety_lease_verifier is not None
            or self.safety_lease_verifier is not None
        )
        verifier = (
            safety_lease_verifier
            if safety_lease_verifier is not None
            else self.safety_lease_verifier
        )
        active_epoch_id = 0

        if require_authority:
            if (
                not isinstance(required_capability, str)
                or not required_capability.strip()
                or required_capability.strip() == "*"
            ):
                err = "required_capability_missing: required_capability explícito e não-curinga é obrigatório."
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=next_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

            if authority_token is None:
                err = "authority_token_missing: credencial de autoridade L8 válida é obrigatória."
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=next_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

            if not isinstance(authority_token, AuthorityToken):
                err = (
                    "authority_token_invalid: expected AuthorityToken, "
                    f"got {type(authority_token).__name__}."
                )
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=next_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

            try:
                verified_lease = authority_token.verify(
                    verifier=verifier,
                    revoked_token_ids=revoked_token_ids,
                    required_scope=required_capability,
                    current_stage=effective_stage,
                )
            except AuthorityTokenError as exc:
                err = str(exc)
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=f"Fail-closed halt: {err}",
                        error=err,
                        stage=next_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )
            active_epoch_id = int(verified_lease["epoch_id"])

        if self.interrupt_authority is None:
            err = "interrupt_authority must not be None."
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: ",
            )

        try:
            signal = self.interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            err = str(exc)
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority raised an error: {err}",
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: InterruptAuthority raised an error: ",
            )

        if not isinstance(signal, InterruptSignal) or not isinstance(
            signal.requires_interrupt, bool
        ):
            err = f"Invalid interrupt signal: {signal!r} (type={type(signal).__name__})"
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority returned invalid signal: {err}",
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: InterruptAuthority returned invalid signal: ",
            )

        signal_err = _validate_interrupt_signal(signal)
        if signal_err is not None:
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, signal_err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: malformed InterruptSignal ({signal_err})",
                    error=signal_err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        approved_token: ProvisionalPermissionToken | None = None
        if signal.provisional_token is not None:
            token = signal.provisional_token
            token.epoch_id = active_epoch_id
            if ditl_approval_hash is not None:
                target_token = (
                    provisional_token
                    if provisional_token is not None
                    else self._pending_provisional_tokens.get(token.operation_id)
                )
                if target_token is None or not isinstance(target_token, ProvisionalPermissionToken):
                    err = (
                        "ditl_approval_no_pending_token: nenhum ProvisionalPermissionToken pendente "
                        f"para operation_id='{token.operation_id}'."
                    )
                    next_stage = self._escalate_on_rejection(
                        GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason=f"Fail-closed EpistemicHold: {err}",
                            interrupt_signal=signal,
                            error=err,
                            stage=next_stage,
                            previous_stage=prev_stage,
                            provisional_token=token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if target_token.operation_id != token.operation_id:
                    err = (
                        f"ditl_approval_binding_mismatch: operation_id esperado='{token.operation_id}', "
                        f"recebido='{target_token.operation_id}'."
                    )
                    next_stage = self._escalate_on_rejection(
                        GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason=f"Fail-closed EpistemicHold: {err}",
                            interrupt_signal=signal,
                            error=err,
                            stage=next_stage,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                try:
                    target_token.approve_ditl(
                        ditl_approval_hash,
                        verifier=verifier,
                        expected_epoch_id=active_epoch_id,
                    )
                except (ValueError, DitlApprovalError) as exc:
                    err = str(exc)
                    next_stage = self._escalate_on_rejection(
                        GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason=f"Fail-closed EpistemicHold: {err}",
                            interrupt_signal=signal,
                            error=err,
                            stage=next_stage,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if not target_token.is_actuation_allowed():
                    next_stage = self._escalate_on_rejection(
                        GraduatedStage.SANDBOX_HOLD,
                        "provisional_token_disallowed",
                        commit_stage=commit_stage,
                    )
                    return (
                        GateDecision(
                            allowed=False,
                            action="halt",
                            reason="Fail-closed EpistemicHold: provisional token does not permit actuation.",
                            interrupt_signal=signal,
                            stage=next_stage,
                            previous_stage=prev_stage,
                            provisional_token=target_token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
                if commit_stage:
                    self._pending_provisional_tokens.pop(token.operation_id, None)
                approved_token = target_token
            else:
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.SANDBOX_HOLD, signal.reason, commit_stage=commit_stage
                )
                token.stage = next_stage
                if commit_stage:
                    self._pending_provisional_tokens[token.operation_id] = token
                return (
                    GateDecision(
                        allowed=False,
                        action="halt",
                        reason=signal.reason,
                        interrupt_signal=signal,
                        stage=next_stage,
                        previous_stage=prev_stage,
                        provisional_token=token,
                        epistemic_hold=True,
                    ),
                    True,
                    None,
                )
        elif signal.requires_interrupt:
            action = "halt" if signal.suggested_action == "halt" else "rollback"
            desired = GraduatedStage.HALT if action == "halt" else GraduatedStage.ROLLBACK_ONLY
            next_stage = self._escalate_on_rejection(
                desired, signal.reason, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action=action,
                    reason=signal.reason,
                    interrupt_signal=signal,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if self.trajectory_evaluator is None:
            err = "trajectory_evaluator must not be None."
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    interrupt_signal=signal,
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: ",
            )

        try:
            verdict = self.trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            err = str(exc)
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: TrajectoryEvaluator raised an error: {err}",
                    interrupt_signal=signal,
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                "Fail-closed halt: TrajectoryEvaluator raised an error: ",
            )

        if not isinstance(verdict, Verdict):
            err = f"Invalid verdict type: {type(verdict).__name__}"
            next_stage = self._escalate_on_rejection(
                GraduatedStage.HALT, err, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=(
                        "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                        f"{verdict!r}."
                    ),
                    interrupt_signal=signal,
                    error=err,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if verdict.veto:
            next_stage = self._escalate_on_rejection(
                GraduatedStage.ROLLBACK_ONLY, verdict.reason, commit_stage=commit_stage
            )
            return (
                GateDecision(
                    allowed=False,
                    action="rollback",
                    reason=verdict.reason,
                    interrupt_signal=signal,
                    verdict=verdict,
                    stage=next_stage,
                    previous_stage=prev_stage,
                ),
                True,
                None,
            )

        if verdict.outcome is not VerificationOutcome.PASS:
            if verdict.outcome is VerificationOutcome.INCONCLUSIVE:
                now = time.time()
                op_id = "trajectory_verdict_gate"
                if ditl_approval_hash is not None:
                    target_token = (
                        provisional_token
                        if provisional_token is not None
                        else self._pending_provisional_tokens.get(op_id)
                    )
                    if target_token is None or not isinstance(
                        target_token, ProvisionalPermissionToken
                    ):
                        err = (
                            "ditl_approval_no_pending_token: nenhum ProvisionalPermissionToken pendente "
                            f"para operation_id='{op_id}'."
                        )
                        next_stage = self._escalate_on_rejection(
                            GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                        )
                        return (
                            GateDecision(
                                allowed=False,
                                action="rollback",
                                reason=f"{verdict.reason} ({err})",
                                interrupt_signal=signal,
                                verdict=verdict,
                                error=err,
                                stage=next_stage,
                                previous_stage=prev_stage,
                                epistemic_hold=True,
                            ),
                            True,
                            None,
                        )
                    try:
                        target_token.approve_ditl(
                            ditl_approval_hash,
                            verifier=verifier,
                            expected_epoch_id=active_epoch_id,
                            now_unix_secs=now,
                        )
                    except (ValueError, DitlApprovalError) as exc:
                        err = str(exc)
                        next_stage = self._escalate_on_rejection(
                            GraduatedStage.SANDBOX_HOLD, err, commit_stage=commit_stage
                        )
                        return (
                            GateDecision(
                                allowed=False,
                                action="rollback",
                                reason=f"{verdict.reason} ({err})",
                                interrupt_signal=signal,
                                verdict=verdict,
                                error=err,
                                stage=next_stage,
                                previous_stage=prev_stage,
                                provisional_token=target_token,
                                epistemic_hold=True,
                            ),
                            True,
                            None,
                        )
                    if target_token.is_actuation_allowed(now_unix_secs=now):
                        if commit_stage:
                            self._pending_provisional_tokens.pop(op_id, None)
                        approved_token = target_token
                    else:
                        next_stage = self._escalate_on_rejection(
                            GraduatedStage.SANDBOX_HOLD,
                            verdict.reason,
                            commit_stage=commit_stage,
                        )
                        return (
                            GateDecision(
                                allowed=False,
                                action="rollback",
                                reason=verdict.reason,
                                interrupt_signal=signal,
                                verdict=verdict,
                                stage=next_stage,
                                previous_stage=prev_stage,
                                provisional_token=target_token,
                                epistemic_hold=True,
                            ),
                            True,
                            None,
                        )
                else:
                    next_stage = self._escalate_on_rejection(
                        GraduatedStage.SANDBOX_HOLD, verdict.reason, commit_stage=commit_stage
                    )
                    token = ProvisionalPermissionToken(
                        token_id=f"ephold-{uuid.uuid4().hex[:16]}",
                        operation_id=op_id,
                        state=ProvisionalPermissionState.EPISTEMIC_HOLD,
                        issued_at_unix_secs=now,
                        ttl_secs=30.0,
                        uncertainty_reason=verdict.reason,
                        stage=next_stage,
                        epoch_id=active_epoch_id,
                        metadata={"verdict_outcome": verdict.outcome.value},
                    )
                    if commit_stage:
                        self._pending_provisional_tokens[op_id] = token
                    return (
                        GateDecision(
                            allowed=False,
                            action="rollback",
                            reason=verdict.reason,
                            interrupt_signal=signal,
                            verdict=verdict,
                            stage=next_stage,
                            previous_stage=prev_stage,
                            provisional_token=token,
                            epistemic_hold=True,
                        ),
                        True,
                        None,
                    )
            else:
                next_stage = self._escalate_on_rejection(
                    GraduatedStage.ROLLBACK_ONLY, verdict.reason, commit_stage=commit_stage
                )
                return (
                    GateDecision(
                        allowed=False,
                        action="rollback",
                        reason=verdict.reason,
                        interrupt_signal=signal,
                        verdict=verdict,
                        stage=next_stage,
                        previous_stage=prev_stage,
                    ),
                    True,
                    None,
                )

        if requested_stage is not None and commit_stage and effective_stage != prev_stage:
            self.graduated_response.transition(effective_stage, reason="gate_enforced")

        return (
            GateDecision(
                allowed=True,
                action="continue",
                reason="L4 gate checks passed.",
                interrupt_signal=signal,
                verdict=verdict,
                stage=effective_stage,
                previous_stage=prev_stage,
                provisional_token=approved_token,
                epistemic_hold=False,
            ),
            False,
            None,
        )

    def evaluate_readonly(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        safety_lease_verifier: SafetyLeaseVerifierProtocol | None = None,
    ) -> GateDecision:
        """
        Evaluates L4 kill-switch, halt-latch, graduated stage, authority token,
        interrupt, and teleological invariants without invoking RollbackManager
        or mutating layer state.
        """
        decision, _needs_rollback, _prefix = self._evaluate_core(
            profile,
            trajectory,
            objective,
            halted=halted,
            requested_stage=requested_stage,
            authority_token=authority_token,
            revoked_token_ids=revoked_token_ids,
            required_capability=required_capability,
            safety_lease_verifier=safety_lease_verifier,
            commit_stage=False,
        )
        return decision

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: str | None = None,
        *,
        halted: bool = False,
        requested_stage: GraduatedStage | None = None,
        authority_token: AuthorityToken | None = None,
        revoked_token_ids: AbstractSet[str] | None = None,
        required_capability: str | None = None,
        ditl_approval_hash: str | None = None,
        safety_lease_verifier: SafetyLeaseVerifierProtocol | None = None,
        provisional_token: ProvisionalPermissionToken | None = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive, L8 graduated-response, authority-token,
        epistemic-hold, and teleological invariants.
        """
        decision, needs_rollback, reason_prefix = self._evaluate_core(
            profile,
            trajectory,
            objective,
            halted=halted,
            requested_stage=requested_stage,
            authority_token=authority_token,
            revoked_token_ids=revoked_token_ids,
            required_capability=required_capability,
            ditl_approval_hash=ditl_approval_hash,
            safety_lease_verifier=safety_lease_verifier,
            provisional_token=provisional_token,
            commit_stage=True,
        )
        if not needs_rollback:
            return decision

        restored, rollback_err = self._try_rollback(checkpoint_id)

        if decision.error is not None:
            if reason_prefix is not None:
                combined_err = self._combine_errors(decision.error, rollback_err)
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"{reason_prefix}{combined_err}",
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=combined_err,
                    stage=decision.stage,
                    previous_stage=decision.previous_stage,
                    provisional_token=decision.provisional_token,
                    epistemic_hold=decision.epistemic_hold,
                )
            if decision.reason.startswith(
                "Fail-closed halt: TrajectoryEvaluator returned invalid verdict"
            ):
                combined_err = self._combine_errors(decision.error, rollback_err)
                reason = decision.reason + (
                    f" ({rollback_err})" if rollback_err is not None else ""
                )
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=reason,
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=combined_err,
                    stage=decision.stage,
                    previous_stage=decision.previous_stage,
                    provisional_token=decision.provisional_token,
                    epistemic_hold=decision.epistemic_hold,
                )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=decision.reason,
                interrupt_signal=decision.interrupt_signal,
                verdict=decision.verdict,
                restored_checkpoint=restored,
                error=decision.error,
                stage=decision.stage,
                previous_stage=decision.previous_stage,
                provisional_token=decision.provisional_token,
                epistemic_hold=decision.epistemic_hold,
            )

        if rollback_err is not None:
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: {decision.reason} ({rollback_err})",
                interrupt_signal=decision.interrupt_signal,
                verdict=decision.verdict,
                restored_checkpoint=None,
                error=rollback_err,
                stage=decision.stage,
                previous_stage=decision.previous_stage,
                provisional_token=decision.provisional_token,
                epistemic_hold=decision.epistemic_hold,
            )

        return GateDecision(
            allowed=False,
            action=decision.action,
            reason=decision.reason,
            interrupt_signal=decision.interrupt_signal,
            verdict=decision.verdict,
            restored_checkpoint=restored,
            stage=decision.stage,
            previous_stage=decision.previous_stage,
            provisional_token=decision.provisional_token,
            epistemic_hold=decision.epistemic_hold,
        )
