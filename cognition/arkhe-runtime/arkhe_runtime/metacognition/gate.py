from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, Verdict
from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, CheckpointHandle, RollbackManager

_VALID_SUGGESTED_ACTIONS = frozenset({"continue", "rollback", "halt"})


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
        ks_engaged = bool(rollback_manager.kill_switch_engaged)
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
    action: str  # "continue", "rollback", or "halt"
    reason: str
    interrupt_signal: InterruptSignal | None = None
    verdict: Verdict | None = None
    restored_checkpoint: CheckpointHandle | Checkpoint | None = None
    error: str | None = None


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
    ) -> tuple[GateDecision, bool, str | None]:
        """Shared fail-closed L4 gate evaluation without mutating state or rolling back.

        Returns `(decision, needs_rollback, reason_prefix)` where `reason_prefix`,
        when set, is used by `enforce()` to format combined rollback errors.
        """
        if self.rollback_manager is None:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason="Fail-closed halt: rollback_manager must not be None.",
                    error="rollback_manager must not be None.",
                ),
                False,
                None,
            )

        if halted:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason="Fail-closed halt: cognitive cycle halt latch is engaged.",
                    error="halt_latch_engaged",
                ),
                False,
                None,
            )

        try:
            prepared_lease = bool(getattr(self.rollback_manager, "has_prepared_lease", False))
        except Exception as exc:
            lease_err = f"Failed to read rollback lease state: {exc}"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {lease_err}",
                    error=lease_err,
                ),
                False,
                None,
            )

        if prepared_lease:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason="Fail-closed halt: unreconciled PREPARED rollback lease is active.",
                    error="unreconciled_prepared_rollback_lease",
                ),
                False,
                None,
            )

        try:
            ks_engaged = bool(self.rollback_manager.kill_switch_engaged)
        except Exception as exc:
            ks_err = f"Failed to read L2 kill switch state: {exc}"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {ks_err}",
                    error=ks_err,
                ),
                False,
                None,
            )

        if ks_engaged:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason="Fail-closed halt: L2 kill switch is engaged.",
                    error="L2 kill switch is engaged.",
                ),
                False,
                None,
            )

        try:
            prepared_rollback = bool(self.rollback_manager.has_prepared_rollback)
        except Exception as exc:
            prep_err = f"Failed to read PREPARED rollback lease state: {exc}"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {prep_err}",
                    error=prep_err,
                ),
                False,
                None,
            )

        if prepared_rollback:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason="Fail-closed halt: unreconciled PREPARED rollback lease exists.",
                    error="unreconciled PREPARED rollback lease exists.",
                ),
                False,
                None,
            )

        if self.interrupt_authority is None:
            err = "interrupt_authority must not be None."
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    error=err,
                ),
                True,
                "Fail-closed halt: ",
            )

        try:
            signal = self.interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            err = str(exc)
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority raised an error: {err}",
                    error=err,
                ),
                True,
                "Fail-closed halt: InterruptAuthority raised an error: ",
            )

        if not isinstance(signal, InterruptSignal) or not isinstance(
            signal.requires_interrupt, bool
        ):
            err = f"Invalid interrupt signal: {signal!r} (type={type(signal).__name__})"
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: InterruptAuthority returned invalid signal: {err}",
                    error=err,
                ),
                True,
                "Fail-closed halt: InterruptAuthority returned invalid signal: ",
            )

        signal_err = _validate_interrupt_signal(signal)
        if signal_err is not None:
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: malformed InterruptSignal ({signal_err})",
                    error=signal_err,
                ),
                True,
                None,
            )

        if signal.requires_interrupt:
            action = "halt" if signal.suggested_action == "halt" else "rollback"
            return (
                GateDecision(
                    allowed=False,
                    action=action,
                    reason=signal.reason,
                    interrupt_signal=signal,
                ),
                True,
                None,
            )

        if self.trajectory_evaluator is None:
            err = "trajectory_evaluator must not be None."
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {err}",
                    interrupt_signal=signal,
                    error=err,
                ),
                True,
                "Fail-closed halt: ",
            )

        try:
            verdict = self.trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            err = str(exc)
            return (
                GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: TrajectoryEvaluator raised an error: {err}",
                    interrupt_signal=signal,
                    error=err,
                ),
                True,
                "Fail-closed halt: TrajectoryEvaluator raised an error: ",
            )

        if not isinstance(verdict, Verdict):
            err = f"Invalid verdict type: {type(verdict).__name__}"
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
                ),
                True,
                None,
            )

        if verdict.veto or verdict.outcome is not VerificationOutcome.PASS:
            return (
                GateDecision(
                    allowed=False,
                    action="rollback",
                    reason=verdict.reason,
                    interrupt_signal=signal,
                    verdict=verdict,
                ),
                True,
                None,
            )

        return (
            GateDecision(
                allowed=True,
                action="continue",
                reason="L4 gate checks passed.",
                interrupt_signal=signal,
                verdict=verdict,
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
    ) -> GateDecision:
        """
        Evaluates L4 kill-switch, halt-latch, interrupt, and teleological
        invariants without invoking RollbackManager or mutating layer state.
        """
        decision, _needs_rollback, _prefix = self._evaluate_core(
            profile, trajectory, objective, halted=halted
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
    ) -> GateDecision:
        """
        Enforces L4 metacognitive and teleological invariants.

        - If any manager (`interrupt_authority`, `rollback_manager`, `trajectory_evaluator`)
          is None at runtime, fails closed with `action="halt"`.
        - If the L2 kill switch or halt latch is engaged, fails closed with `action="halt"`.
        - If InterruptAuthority returns a malformed InterruptSignal or raises, fails closed
          with rollback and `action="halt"`.
        - If InterruptAuthority interrupts or TrajectoryEvaluator vetoes, executes
          rollback to the target checkpoint (or latest saved checkpoint) and returns
          a non-allowed decision.
        - If no checkpoint exists, rollback fails, or any authority/evaluator/constraint/
          callback raises an exception or returns a malformed signal/verdict, returns
          a fail-closed halt decision.
        """
        decision, needs_rollback, reason_prefix = self._evaluate_core(
            profile, trajectory, objective, halted=halted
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
                )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=decision.reason,
                interrupt_signal=decision.interrupt_signal,
                verdict=decision.verdict,
                restored_checkpoint=restored,
                error=decision.error,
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
            )

        return GateDecision(
            allowed=False,
            action=decision.action,
            reason=decision.reason,
            interrupt_signal=decision.interrupt_signal,
            verdict=decision.verdict,
            restored_checkpoint=restored,
        )
