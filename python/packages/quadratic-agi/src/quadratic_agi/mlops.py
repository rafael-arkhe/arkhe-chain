"""Acoplamento do pacote `quadratic-agi` ao servidor MLflow HTTP via `arkhe-runtime`.

Registra execuções de auditoria quadrática CP-SAT com rastreabilidade completa:
commit Git, hash SHA-256 do manifesto DVC, hiperparâmetros de busca e métricas de auditoria.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from arkhe_runtime.mlops_tracking import (
    ExperimentTracker,
    MlflowHttpTracker,
    MlflowTagSchema,
    compute_dvc_manifest_sha256,
    load_dvc_remote_config,
)

QUADRATIC_AGI_REPO_ID = "quadratic-agi"
DEFAULT_QUADRATIC_EXPERIMENT_NAME = "quadratic-agi-audit"


@dataclass(frozen=True)
class QuadraticAuditRunRecord:
    """Resumo imutável de um run de auditoria `quadratic-agi` registrado no MLflow."""

    experiment_id: str
    run_id: str
    dvc_manifest_sha256: str
    tags: dict[str, str]


class QuadraticAgiMlflowReporter:
    """Adaptador fino que acopla `quadratic-agi` diretamente ao servidor MLflow HTTP."""

    def __init__(
        self,
        tracker: ExperimentTracker | None = None,
        *,
        tracking_uri: str | None = None,
        experiment_name: str = DEFAULT_QUADRATIC_EXPERIMENT_NAME,
    ) -> None:
        self.tracker: ExperimentTracker = (
            tracker if tracker is not None else MlflowHttpTracker(tracking_uri=tracking_uri)
        )
        self.experiment_name = experiment_name

    def log_audit_run(
        self,
        *,
        run_name: str,
        git_commit: str,
        dvc_config_path: str | Path,
        k_values: Sequence[int],
        metrics: Mapping[str, float],
        tracked_artifacts: Mapping[str, str] | None = None,
        extra_params: Mapping[str, Any] | None = None,
        eval_gate_status: str = "pending",
    ) -> QuadraticAuditRunRecord:
        """Envia uma execução de auditoria `quadratic-agi` ao servidor MLflow HTTP."""
        remote_cfg = load_dvc_remote_config(dvc_config_path)
        manifest_sha256 = compute_dvc_manifest_sha256(
            dvc_config_path,
            tracked_artifacts=tracked_artifacts,
        )
        tag_schema = MlflowTagSchema(
            repo=QUADRATIC_AGI_REPO_ID,
            git_commit=git_commit,
            dvc_manifest_sha256=manifest_sha256,
            dvc_remote=remote_cfg.remote_name,
            dvc_bucket_url=remote_cfg.url,
            eval_gate_status=eval_gate_status,
        )

        experiment_id = self.tracker.ensure_experiment(self.experiment_name)
        run_id = self.tracker.start_run(experiment_id, run_name=run_name, tags=tag_schema)

        params: dict[str, Any] = {
            "k_values": ",".join(str(int(k)) for k in k_values),
            "dvc_remote": remote_cfg.remote_name,
        }
        if extra_params:
            params.update(extra_params)

        try:
            self.tracker.log_batch(run_id, params=params, metrics=metrics)
            self.tracker.end_run(run_id, status="FINISHED")
        except Exception:
            try:
                self.tracker.end_run(run_id, status="FAILED")
            except Exception:
                pass
            raise

        return QuadraticAuditRunRecord(
            experiment_id=experiment_id,
            run_id=run_id,
            dvc_manifest_sha256=manifest_sha256,
            tags=tag_schema.to_mlflow_tags(),
        )
