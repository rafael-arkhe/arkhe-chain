"""Instrumento de avaliação conectado aos Contratos Canônicos F1 e F2."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from arkhe_runtime.agi_eval_protocol import (
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    InvalidManifestRequirementError,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import ExperimentManifest

from .decomposition import TaskResult


class EvaluatorInstrument:
    """Instrumento de avaliação para decomposição e execução sob o protocolo F2."""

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
