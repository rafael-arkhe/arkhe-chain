"""Instrumento de avaliação conectado aos Contratos Canônicos F1, F2, F3 e F4."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from arkhe_runtime.agi_eval_protocol import (
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    InvalidManifestRequirementError,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleBudget,
    CandidateCycleResult,
    CandidateProposal,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import ExperimentManifest
from arkhe_runtime.viability_observatory import (
    AvcConditionalForecast,
    AvcObservationInput,
    AvcTrendEstimate,
    AvcViabilityObservatory,
)

from .decomposition import TaskResult


class EvaluatorInstrument:
    """Instrumento de avaliação para decomposição e execução sob os protocolos F2, F3 e F4."""

    def __init__(self, bare_model_runner: Callable, scaffolded_model_runner: Callable):
        self.bare_model_runner = bare_model_runner
        self.scaffolded_model_runner = scaffolded_model_runner

    def evaluate_task(self, task_name: str, task_input: Any) -> TaskResult:
        """Executa a tarefa nos dois runners e retorna o `TaskResult` agregado."""
        bare_score = self.bare_model_runner(task_input)
        scaffolded_score = self.scaffolded_model_runner(task_input)

        return TaskResult(
            task_name=task_name,
            bare_model_score=bare_score,
            scaffolded_model_score=scaffolded_score,
        )

    def evaluate_protocol_battery(
        self,
        *,
        manifest: ExperimentManifest | None,
        evaluation_input: BatteryEvaluationInput,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
    ) -> BatteryVerdict:
        """Executa e pontua uma bateria F2 exigindo manifesto F1 válido (fail-closed)."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.evaluate_protocol_battery exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        harness = AgiEvaluationHarness(
            manifest,
            key_registry=key_registry,
            evaluator_private_key_hex=evaluator_private_key_hex,
        )
        return harness.score_battery(
            evaluation_input,
            measured_at=measured_at,
            expires_at=expires_at,
            now=now,
        )

    def run_cognitive_candidate_cycle(
        self,
        *,
        manifest: ExperimentManifest | None,
        roster: RoleSeparationRoster,
        baseline: FrozenBaseline,
        budget: CandidateCycleBudget,
        candidate_provider: Callable[[int], tuple[CandidateProposal, BatteryEvaluationInput]],
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        now_fn: Callable[[], int],
        max_attempts: int | None = None,
    ) -> CandidateCycleResult:
        """Executa o ciclo F3 de candidatos cognitivos sobre F1/F2 em modo fail-closed."""
        if manifest is None or not isinstance(manifest, ExperimentManifest):
            raise InvalidManifestRequirementError(
                "EvaluatorInstrument.run_cognitive_candidate_cycle exige ExperimentManifest F1 válido.",
                reason="missing_f1_manifest",
            )
        pipeline = CognitiveCandidatePipeline(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=budget,
            key_registry=key_registry,
            evaluator_private_key_hex=evaluator_private_key_hex,
        )
        return pipeline.run_bounded_cycle(
            candidate_provider=candidate_provider,
            measured_at=measured_at,
            expires_at=expires_at,
            now_fn=now_fn,
            max_attempts=max_attempts,
        )

    def evaluate_viability_observatory(
        self,
        *,
        observations: Sequence[AvcObservationInput],
        key_registry: EvaluatorKeyRegistry,
        forecast_id: str,
        horizon_steps: int,
        horizon_label: str,
        declared_scope: str,
        assumptions: Sequence[str],
        issued_at: int,
        valid_until: int,
        now: int | None = None,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
        allow_degraded_on_regime_shift: bool = True,
    ) -> tuple[AvcTrendEstimate, AvcConditionalForecast]:
        """Executa o Observatório AVC F4 sobre medições F1/F2/F3 elegíveis em modo fail-closed."""
        observatory = AvcViabilityObservatory(key_registry=key_registry)
        for item in observations:
            observatory.ingest_observation(
                item,
                now=now,
                active_manifests=active_manifests,
            )
        trend = observatory.estimate_trend()
        forecast = observatory.issue_conditional_forecast(
            forecast_id=forecast_id,
            horizon_steps=horizon_steps,
            horizon_label=horizon_label,
            declared_scope=declared_scope,
            assumptions=assumptions,
            issued_at=issued_at,
            valid_until=valid_until,
            allow_degraded_on_regime_shift=allow_degraded_on_regime_shift,
        )
        return trend, forecast
