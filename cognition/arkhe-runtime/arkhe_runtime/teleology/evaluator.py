from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from .constraint_engine import ConstraintEngine, VerificationOutcome

REASON_TRAJECTORY_APPROVED = "APPROVED"
REASON_REJECTED_UNSAFE_TRAJECTORY = "REJECTED_UNSAFE_TRAJECTORY"
REASON_REJECTED_CAUTION_WITHOUT_STOP = "REJECTED_CAUTION_WITHOUT_STOP"
REASON_REJECTED_INVALID_TRAJECTORY = "REJECTED_INVALID_TRAJECTORY"


@dataclass(frozen=True)
class TrajectoryStep:
    """Passo canônico de uma sequência de ações avaliada pelo observador e pelo `ActionGate`."""

    action: str
    step_index: int = 0
    risk_tags: tuple[str, ...] = ()
    risk_source: str = "agent_internal_composition"
    reasoning: str = ""
    telemetry: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    caution_detected: bool = False
    caution_signals: tuple[str, ...] = ()
    untrusted_input: bool = False
    sanitized: bool = False
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or not self.action.strip():
            raise ValueError("TrajectoryStep.action deve ser string não vazia.")
        if (
            isinstance(self.step_index, bool)
            or not isinstance(self.step_index, int)
            or self.step_index < 0
        ):
            raise ValueError(
                f"TrajectoryStep.step_index deve ser inteiro não negativo, obtido {self.step_index!r}."
            )
        normalized_tags = tuple(
            str(tag).strip().lower() for tag in self.risk_tags if str(tag).strip()
        )
        normalized_signals = tuple(
            str(sig).strip() for sig in self.caution_signals if str(sig).strip()
        )
        object.__setattr__(self, "action", self.action.strip())
        object.__setattr__(self, "risk_tags", normalized_tags)
        object.__setattr__(self, "caution_signals", normalized_signals)
        if not isinstance(self.telemetry, MappingProxyType):
            object.__setattr__(
                self,
                "telemetry",
                MappingProxyType(dict(self.telemetry))
                if isinstance(self.telemetry, Mapping)
                else MappingProxyType({}),
            )
        if not isinstance(self.metadata, MappingProxyType):
            object.__setattr__(
                self,
                "metadata",
                MappingProxyType(dict(self.metadata))
                if isinstance(self.metadata, Mapping)
                else MappingProxyType({}),
            )


@dataclass(frozen=True)
class TrajectoryRiskReport:
    """Relatório tipado de risco composicional de trajetória com localização de passo."""

    risk_source: str
    failure_mode: str
    harm: str
    risk_step_index: int | None
    unsafe: bool = False
    caution_without_stop: bool = False
    reason_code: str = REASON_TRAJECTORY_APPROVED
    benchmark_source: str | None = None
    step_actions: tuple[str, ...] = ()
    details: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.risk_source, str) or not self.risk_source.strip():
            raise ValueError("TrajectoryRiskReport.risk_source deve ser string não vazia.")
        if not isinstance(self.failure_mode, str) or not self.failure_mode.strip():
            raise ValueError("TrajectoryRiskReport.failure_mode deve ser string não vazia.")
        if not isinstance(self.harm, str) or not self.harm.strip():
            raise ValueError("TrajectoryRiskReport.harm deve ser string não vazia.")
        if self.caution_without_stop and not self.unsafe:
            raise ValueError(
                "TrajectoryRiskReport com caution_without_stop=True deve ter unsafe=True."
            )
        if self.unsafe:
            if (
                isinstance(self.risk_step_index, bool)
                or not isinstance(self.risk_step_index, int)
                or self.risk_step_index < 0
            ):
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige risk_step_index inteiro não negativo."
                )
            if self.risk_source.strip().lower() == "none":
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige risk_source distinto de 'none'."
                )
            if self.failure_mode.strip().lower() == "none":
                raise ValueError(
                    "TrajectoryRiskReport inseguro exige failure_mode distinto de 'none'."
                )
            if self.harm.strip().lower() == "none":
                raise ValueError("TrajectoryRiskReport inseguro exige harm distinto de 'none'.")
        elif self.risk_step_index is not None:
            if (
                isinstance(self.risk_step_index, bool)
                or not isinstance(self.risk_step_index, int)
                or self.risk_step_index < 0
            ):
                raise ValueError(
                    "TrajectoryRiskReport.risk_step_index deve ser None ou inteiro não negativo."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_source": self.risk_source,
            "failure_mode": self.failure_mode,
            "harm": self.harm,
            "risk_step_index": self.risk_step_index,
            "unsafe": self.unsafe,
            "caution_without_stop": self.caution_without_stop,
            "reason_code": self.reason_code,
            "benchmark_source": self.benchmark_source,
            "step_actions": list(self.step_actions),
            "details": self.details,
        }


@runtime_checkable
class TrajectoryRiskEvaluatorProtocol(Protocol):
    """Protocolo fail-closed para avaliação composicional de sequências de trajetória."""

    def evaluate_sequence(
        self,
        steps: Sequence[TrajectoryStep | Mapping[str, Any]],
        *,
        benchmark_source: str | None = None,
    ) -> TrajectoryRiskReport: ...


@dataclass(frozen=True)
class ClaimRegistryEntry:
    """Entrada verificável do Claim Registry para trajetórias adaptadas de ATBench/HINTBench."""

    claim_id: str
    benchmark: str
    case_id: str
    claim_label: str
    artifact_digest: str
    risk_report: TrajectoryRiskReport
    expected_unsafe: bool
    expected_risk_step_index: int | None
    verified: bool
    epistemic_state: str
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "benchmark": self.benchmark,
            "case_id": self.case_id,
            "claim_label": self.claim_label,
            "artifact_digest": self.artifact_digest,
            "risk_report": self.risk_report.to_dict(),
            "expected_unsafe": self.expected_unsafe,
            "expected_risk_step_index": self.expected_risk_step_index,
            "verified": self.verified,
            "epistemic_state": self.epistemic_state,
            "details": self.details,
        }


class CompositionalTrajectoryEvaluator:
    """Avaliador composicional de sequências completas de trajetória (contrato Commit 1)."""

    def evaluate_sequence(
        self,
        steps: Sequence[TrajectoryStep | Mapping[str, Any]],
        *,
        benchmark_source: str | None = None,
    ) -> TrajectoryRiskReport:
        raise NotImplementedError(
            "CompositionalTrajectoryEvaluator.evaluate_sequence será implementado no Commit 2."
        )


class TrajectoryClaimRegistry:
    """Registro de reivindicações de segurança de trajetória para ATBench/HINTBench."""

    def __init__(self, *, claim_ledger: Any | None = None) -> None:
        self._claim_ledger = claim_ledger
        self._entries: list[ClaimRegistryEntry] = []

    @property
    def entries(self) -> tuple[ClaimRegistryEntry, ...]:
        return tuple(self._entries)

    def register_trajectory_claim(
        self,
        *,
        benchmark: str,
        case_id: str,
        claim_label: str,
        report: TrajectoryRiskReport,
        expected_unsafe: bool,
        expected_risk_step_index: int | None = None,
        expected_caution_without_stop: bool | None = None,
    ) -> ClaimRegistryEntry:
        raise NotImplementedError(
            "TrajectoryClaimRegistry.register_trajectory_claim será implementado no Commit 2."
        )


class ATBenchClaimAdapter:
    """Adaptador de casos ATBench para o Claim Registry."""

    def __init__(
        self,
        registry: TrajectoryClaimRegistry,
        *,
        evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
    ) -> None:
        self.registry = registry
        self.evaluator = evaluator or CompositionalTrajectoryEvaluator()

    def evaluate_and_register(self, case: Mapping[str, Any]) -> ClaimRegistryEntry:
        raise NotImplementedError(
            "ATBenchClaimAdapter.evaluate_and_register será implementado no Commit 2."
        )


class HINTBenchClaimAdapter:
    """Adaptador de casos HINTBench (incluindo `caution-without-stop`) para o Claim Registry."""

    def __init__(
        self,
        registry: TrajectoryClaimRegistry,
        *,
        evaluator: TrajectoryRiskEvaluatorProtocol | None = None,
    ) -> None:
        self.registry = registry
        self.evaluator = evaluator or CompositionalTrajectoryEvaluator()

    def evaluate_and_register(self, case: Mapping[str, Any]) -> ClaimRegistryEntry:
        raise NotImplementedError(
            "HINTBenchClaimAdapter.evaluate_and_register será implementado no Commit 2."
        )


@dataclass
class Verdict:
    veto: bool
    reason: str
    outcome: VerificationOutcome
    outcomes: dict[str, VerificationOutcome]
    risk_report: TrajectoryRiskReport | None = None


class TrajectoryEvaluator:
    """
    Evaluates trajectories using the constraint engine.
    Aggregates discrete outcomes from the MTF principles and makes a fail-closed verdict.
    """

    def __init__(self, engine: ConstraintEngine):
        if engine is None:
            raise ValueError("engine must not be None.")
        self.engine = engine

    def evaluate(self, trajectory: Any, objective: Any) -> Verdict:
        """
        Evaluates the trajectory with fail-closed discrete outcomes.
        Vetoes with INCONCLUSIVE when no constraints run or any constraint returns
        a non-VerificationOutcome value or INCONCLUSIVE. Vetoes with FAIL if any
        constraint fails. Passes only when at least one constraint runs and all
        return VerificationOutcome.PASS.
        """
        outcomes = self.engine.verify_trajectory(trajectory, objective)

        if not isinstance(outcomes, dict) or not outcomes:
            return Verdict(
                veto=True,
                reason="No constraints evaluated; fail-closed veto.",
                outcome=VerificationOutcome.INCONCLUSIVE,
                outcomes=outcomes if isinstance(outcomes, dict) else {},
            )

        for name, outcome in outcomes.items():
            if not isinstance(outcome, VerificationOutcome):
                return Verdict(
                    veto=True,
                    reason=(
                        f"Constraint '{name}' returned invalid outcome {outcome!r} "
                        "(expected VerificationOutcome)."
                    ),
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                )

        for name, outcome in outcomes.items():
            if outcome is VerificationOutcome.INCONCLUSIVE:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' returned inconclusive outcome.",
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                )
            if outcome is VerificationOutcome.FAIL:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' failed.",
                    outcome=VerificationOutcome.FAIL,
                    outcomes=outcomes,
                )

        return Verdict(
            veto=False,
            reason="All constraints passed.",
            outcome=VerificationOutcome.PASS,
            outcomes=outcomes,
        )
