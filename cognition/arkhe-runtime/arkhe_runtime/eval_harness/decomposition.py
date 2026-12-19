"""Instrumento de decomposição ancorado no Contrato Canônico F1."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from arkhe_runtime.eval_receipt import canonical_json_bytes
from arkhe_runtime.experiment_contract import (
    EvaluationOutcome,
    ExperimentManifest,
    MeasurementRecord,
    sign_measurement,
)


@dataclass(frozen=True)
class TaskResult:
    """Resultado de decomposição por tarefa compatível com o contrato canônico F1."""

    task_name: str
    bare_model_score: float  # Pontuação sem scaffolding
    scaffolded_model_score: float  # Pontuação com scaffolding (ex.: CoT, MACI)

    def to_measurement(
        self,
        *,
        manifest: ExperimentManifest,
        evaluator_private_key_hex: str,
        measured_at: int,
        expires_at: int,
        min_scaffolded_score: float = 0.0,
        measurement_id: str | None = None,
    ) -> MeasurementRecord:
        """Emite `MeasurementRecord` assinado pelo avaliador independente vinculado ao manifesto."""
        scaffold_contribution = self.scaffolded_model_score - self.bare_model_score
        metrics = {
            "bare_model_score": float(self.bare_model_score),
            "scaffold_contribution": float(scaffold_contribution),
            "scaffolded_model_score": float(self.scaffolded_model_score),
        }
        receipt_hash = hashlib.sha256(
            canonical_json_bytes(
                {
                    "artifact_digest": manifest.artifact_digest(),
                    "metrics": metrics,
                    "task_name": self.task_name,
                }
            )
        ).hexdigest()
        outcome = (
            EvaluationOutcome.PASS
            if self.scaffolded_model_score >= min_scaffolded_score
            else EvaluationOutcome.FAIL
        )
        return sign_measurement(
            measurement_id=measurement_id or f"meas-decomp-{self.task_name}-{measured_at}",
            task_id=self.task_name,
            manifest=manifest,
            metrics=metrics,
            outcome=outcome,
            measured_at=measured_at,
            expires_at=expires_at,
            receipt_hash=receipt_hash,
            evaluator_private_key_hex=evaluator_private_key_hex,
        )


class DecompositionInstrument:
    """Instrumento para decompor ganhos de desempenho entre o modelo puro e o scaffolding."""

    def decompose(self, result: TaskResult) -> dict[str, float]:
        """Decompõe a pontuação para identificar a contribuição exata do scaffolding."""
        scaffold_contribution = result.scaffolded_model_score - result.bare_model_score

        return {
            "model_capacity": result.bare_model_score,
            "scaffold_contribution": scaffold_contribution,
            "total_score": result.scaffolded_model_score,
        }
