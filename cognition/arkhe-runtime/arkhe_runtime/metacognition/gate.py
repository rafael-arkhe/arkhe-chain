from dataclasses import dataclass
from typing import Any, Optional, Union

from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, CheckpointHandle, RollbackManager
from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, Verdict

_VALID_SUGGESTED_ACTIONS = frozenset({"continue", "rollback", "halt"})


def _validate_interrupt_signal(signal: Any) -> Optional[str]:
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
        return (
            f"InterruptSignal.suggested_action invalid: {signal.suggested_action!r}."
        )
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
    interrupt_signal: Optional[InterruptSignal] = None
    verdict: Optional[Verdict] = None
    restored_checkpoint: Optional[Union[CheckpointHandle, Checkpoint]] = None
    error: Optional[str] = None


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
        checkpoint_id: Optional[str],
    ) -> tuple[Optional[Union[CheckpointHandle, Checkpoint]], Optional[str]]:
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
    def _combine_errors(primary: str, rollback_err: Optional[str]) -> str:
        if rollback_err is None:
            return primary
        return f"{primary} ({rollback_err})"

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive and teleological invariants.

        - If any manager (`interrupt_authority`, `rollback_manager`, `trajectory_evaluator`)
          is None at runtime, fails closed with `action="halt"`.
        - If InterruptAuthority returns a malformed InterruptSignal or raises, fails closed
          with rollback and `action="halt"`.
        - If InterruptAuthority interrupts or TrajectoryEvaluator vetoes, executes
          rollback to the target checkpoint (or latest saved checkpoint) and returns
          a non-allowed decision.
        - If no checkpoint exists, rollback fails, or any authority/evaluator/constraint/
          callback raises an exception or returns a malformed signal/verdict, returns
          a fail-closed halt decision.
        """
        if self.rollback_manager is None:
            return GateDecision(
                allowed=False,
                action="halt",
                reason="Fail-closed halt: rollback_manager must not be None.",
                error="rollback_manager must not be None.",
            )

        if self.interrupt_authority is None:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors("interrupt_authority must not be None.", rollback_err)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: {error}",
                restored_checkpoint=restored,
                error=error,
            )

        try:
            signal = self.interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors(str(exc), rollback_err)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: InterruptAuthority raised an error: {error}",
                restored_checkpoint=restored,
                error=error,
            )

        if not isinstance(signal, InterruptSignal) or not isinstance(
            signal.requires_interrupt, bool
        ):
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors(
                f"Invalid interrupt signal: {signal!r} (type={type(signal).__name__})",
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: InterruptAuthority returned invalid signal: {error}",
                restored_checkpoint=restored,
                error=error,
            )

        signal_err = _validate_interrupt_signal(signal)
        if signal_err is not None:
            restored, _ = self._try_rollback(checkpoint_id)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: malformed InterruptSignal ({signal_err})",
                restored_checkpoint=restored,
                error=signal_err,
            )

        if signal.requires_interrupt:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            if rollback_err is not None:
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {signal.reason} ({rollback_err})",
                    interrupt_signal=signal,
                    restored_checkpoint=None,
                    error=rollback_err,
                )
            action = "halt" if signal.suggested_action == "halt" else "rollback"
            return GateDecision(
                allowed=False,
                action=action,
                reason=signal.reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
            )

        if self.trajectory_evaluator is None:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors("trajectory_evaluator must not be None.", rollback_err)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: {error}",
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        try:
            verdict = self.trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors(str(exc), rollback_err)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: TrajectoryEvaluator raised an error: {error}",
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        if not isinstance(verdict, Verdict):
            restored, rollback_err = self._try_rollback(checkpoint_id)
            error = self._combine_errors(
                f"Invalid verdict type: {type(verdict).__name__}",
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=(
                    "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                    f"{verdict!r}."
                    + (f" ({rollback_err})" if rollback_err is not None else "")
                ),
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        if verdict.veto or verdict.outcome is not VerificationOutcome.PASS:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            if rollback_err is not None:
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {verdict.reason} ({rollback_err})",
                    interrupt_signal=signal,
                    verdict=verdict,
                    restored_checkpoint=None,
                    error=rollback_err,
                )
            return GateDecision(
                allowed=False,
                action="rollback",
                reason=verdict.reason,
                interrupt_signal=signal,
                verdict=verdict,
                restored_checkpoint=restored,
            )

        return GateDecision(
            allowed=True,
            action="continue",
            reason="L4 gate checks passed.",
            interrupt_signal=signal,
            verdict=verdict,
        )
