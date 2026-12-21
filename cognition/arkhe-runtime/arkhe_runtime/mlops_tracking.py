"""Interface canônica `ExperimentTracker`, `EvalRunRecord` e `DriftCheckVerdict` (MLOps/LLMOps).

Define o contrato fail-closed para rastreamento reproduzível de experimentos e avaliação contínua
(RAG, serving e drift) no `arkhe-runtime`, consumindo diretamente os digests verificados do
`ModelArtifactManifest` (`dataset_manifest_blake3`, `weights_sha256` e `manifest_digest`) sem
duplicar o `PretrainingPromotionGate`.

Regras invariantes (`INV-ARKHE-MLOPS-01`):
- Todo registro de execução (`EvalRunRecord`) vincula `commit_sha`, `model_id`, `model_version`,
  `dataset_manifest_blake3`, `weights_sha256`, parâmetros, métricas finitas e digests de artefatos.
- Aliases mutáveis (`latest`, `stable`, `prod`, etc.) são rejeitados via `is_mutable_model_alias`.
- Vereditos de drift/latência (`DriftCheckVerdict`) são fail-closed: métricas ausentes, não finitas
  ou acima do envelope configurado bloqueiam aprovação (`passed=False`).
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.model_artifact_manifest import (
    ModelArtifactManifest,
    is_mutable_model_alias,
)

MLOPS_TRACKING_SCHEMA_VERSION = "arkhe.mlops.eval-run-record.v1"
DRIFT_VERDICT_SCHEMA_VERSION = "arkhe.mlops.drift-check-verdict.v1"
DRIFT_ENVELOPE_SCHEMA_VERSION = "arkhe.mlops.drift-envelope.v1"
MLOPS_LEDGER_FILENAME = "experiment_ledger.jsonl"
MLOPS_TRACKING_INVARIANT = "INV-ARKHE-MLOPS-01"

DEFAULT_MAX_LATENCY_P99_MS: float = 100.0
DEFAULT_MAX_LATENCY_REGRESSION_PCT: float = 15.0
DEFAULT_MAX_EMBEDDING_DRIFT_PSI: float = 0.20
DEFAULT_MAX_REFUSAL_RATE_DELTA: float = 0.05
DEFAULT_MIN_RAG_FAITHFULNESS: float = 0.80

ALLOWED_COMMIT_SHA_LENGTHS: frozenset[int] = frozenset({40, 64})


class MlopsTrackingError(ValueError):
    """Erro fail-closed na validação, persistência ou verificação de rastreamento MLOps."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_mlops_tracking_record",
        invariant: str = MLOPS_TRACKING_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class DriftVerdictStatus(str, Enum):
    """Status canônico fail-closed do veredito de avaliação de drift e latência."""

    PASS = "PASS"
    REJECTED_DRIFT_REGRESSION = "REJECTED_DRIFT_REGRESSION"
    REJECTED_LATENCY_REGRESSION = "REJECTED_LATENCY_REGRESSION"
    REJECTED_QUALITY_REGRESSION = "REJECTED_QUALITY_REGRESSION"
    REJECTED_INVALID_RECORD = "REJECTED_INVALID_RECORD"


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MlopsTrackingError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_immutable_model_identifier(value: Any, field_name: str) -> str:
    cleaned = _require_non_empty_str(value, field_name)
    if is_mutable_model_alias(cleaned):
        raise MlopsTrackingError(
            f"Alias mutável proibido em '{field_name}': {cleaned!r}.",
            reason=f"mutable_alias_forbidden_{field_name}",
        )
    return cleaned


def _require_non_zero_hex(
    value: Any,
    field_name: str,
    *,
    allowed_lengths: frozenset[int] = frozenset({64}),
) -> str:
    if not isinstance(value, str):
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ser string hexadecimal.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) not in allowed_lengths:
        expected = "/".join(str(n) for n in sorted(allowed_lengths))
        raise MlopsTrackingError(
            f"Campo '{field_name}' deve ter {expected} dígitos hexadecimais; "
            f"recebido {len(cleaned)}.",
            reason=f"invalid_{field_name}",
        )
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise MlopsTrackingError(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
        ) from exc
    if cleaned == "0" * len(cleaned):
        raise MlopsTrackingError(
            f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).",
            reason=f"zero_{field_name}",
        )
    return cleaned


def _require_strict_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise MlopsTrackingError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"non_positive_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo permitido ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise MlopsTrackingError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo permitido ({max_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return fval


def _normalize_params(params: Mapping[str, Any]) -> dict[str, str | int | float | bool]:
    if not isinstance(params, Mapping):
        raise MlopsTrackingError(
            "params deve ser um mapeamento válido.",
            reason="invalid_params",
        )
    normalized: dict[str, str | int | float | bool] = {}
    for key in sorted(params.keys()):
        clean_key = _require_non_empty_str(key, "param_key")
        val = params[key]
        if isinstance(val, bool):
            normalized[clean_key] = val
        elif isinstance(val, int):
            normalized[clean_key] = int(val)
        elif isinstance(val, float):
            normalized[clean_key] = round(_require_finite_float(val, f"params.{clean_key}"), 6)
        elif isinstance(val, str):
            normalized[clean_key] = val
        else:
            raise MlopsTrackingError(
                f"Parâmetro '{clean_key}' possui tipo não suportado: {type(val).__name__}.",
                reason="invalid_param_value",
            )
    return normalized


def _normalize_metrics(metrics: Mapping[str, Any]) -> dict[str, float]:
    if not isinstance(metrics, Mapping) or len(metrics) == 0:
        raise MlopsTrackingError(
            "metrics deve ser um mapeamento não vazio de métricas numéricas finitas.",
            reason="empty_or_invalid_metrics",
        )
    normalized: dict[str, float] = {}
    for key in sorted(metrics.keys()):
        clean_key = _require_non_empty_str(key, "metric_key")
        fval = _require_finite_float(metrics[key], f"metrics.{clean_key}")
        normalized[clean_key] = round(fval, 6)
    return normalized


def _normalize_artifact_digests(digests: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(digests, Mapping):
        raise MlopsTrackingError(
            "artifact_digests deve ser um mapeamento válido.",
            reason="invalid_artifact_digests",
        )
    normalized: dict[str, str] = {}
    for key in sorted(digests.keys()):
        clean_key = _require_non_empty_str(key, "artifact_digest_key")
        normalized[clean_key] = _require_non_zero_hex(
            digests[key], f"artifact_digests.{clean_key}", allowed_lengths=frozenset({64})
        )
    return normalized


def _normalize_tags(tags: Mapping[str, Any]) -> dict[str, str]:
    if not isinstance(tags, Mapping):
        raise MlopsTrackingError(
            "tags deve ser um mapeamento válido.",
            reason="invalid_tags",
        )
    normalized: dict[str, str] = {}
    for key in sorted(tags.keys()):
        clean_key = _require_non_empty_str(key, "tag_key")
        val = tags[key]
        if not isinstance(val, str):
            raise MlopsTrackingError(
                f"Tag '{clean_key}' deve ser string; recebido {type(val).__name__}.",
                reason="invalid_tag_value",
            )
        normalized[clean_key] = val
    return normalized


@dataclass(frozen=True)
class DriftEnvelope:
    """Envelope operacional fail-closed para detecção de regressão de latência, drift e RAG."""

    max_latency_p99_ms: float = DEFAULT_MAX_LATENCY_P99_MS
    max_latency_regression_pct: float = DEFAULT_MAX_LATENCY_REGRESSION_PCT
    max_embedding_drift_psi: float = DEFAULT_MAX_EMBEDDING_DRIFT_PSI
    max_refusal_rate_delta: float = DEFAULT_MAX_REFUSAL_RATE_DELTA
    min_rag_faithfulness: float = DEFAULT_MIN_RAG_FAITHFULNESS
    max_cost_per_request_usd: float | None = None
    baseline_latency_p99_ms: float | None = None
    baseline_refusal_rate: float | None = None
    schema_version: str = DRIFT_ENVELOPE_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o envelope de drift/latência."""
        if self.schema_version != DRIFT_ENVELOPE_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em DriftEnvelope: {self.schema_version!r}.",
                reason="invalid_envelope_schema_version",
            )
        max_latency_p99_ms = _require_finite_float(
            self.max_latency_p99_ms, "max_latency_p99_ms", strictly_positive=True
        )
        max_latency_regression_pct = _require_finite_float(
            self.max_latency_regression_pct, "max_latency_regression_pct", min_value=0.0
        )
        max_embedding_drift_psi = _require_finite_float(
            self.max_embedding_drift_psi, "max_embedding_drift_psi", min_value=0.0
        )
        max_refusal_rate_delta = _require_finite_float(
            self.max_refusal_rate_delta,
            "max_refusal_rate_delta",
            min_value=0.0,
            max_value=1.0,
        )
        min_rag_faithfulness = _require_finite_float(
            self.min_rag_faithfulness,
            "min_rag_faithfulness",
            min_value=0.0,
            max_value=1.0,
        )
        max_cost = (
            None
            if self.max_cost_per_request_usd is None
            else round(
                _require_finite_float(
                    self.max_cost_per_request_usd,
                    "max_cost_per_request_usd",
                    strictly_positive=True,
                ),
                6,
            )
        )
        baseline_latency = (
            None
            if self.baseline_latency_p99_ms is None
            else round(
                _require_finite_float(
                    self.baseline_latency_p99_ms,
                    "baseline_latency_p99_ms",
                    strictly_positive=True,
                ),
                6,
            )
        )
        baseline_refusal = (
            None
            if self.baseline_refusal_rate is None
            else round(
                _require_finite_float(
                    self.baseline_refusal_rate,
                    "baseline_refusal_rate",
                    min_value=0.0,
                    max_value=1.0,
                ),
                6,
            )
        )
        return {
            "baseline_latency_p99_ms": baseline_latency,
            "baseline_refusal_rate": baseline_refusal,
            "max_cost_per_request_usd": max_cost,
            "max_embedding_drift_psi": round(max_embedding_drift_psi, 6),
            "max_latency_p99_ms": round(max_latency_p99_ms, 6),
            "max_latency_regression_pct": round(max_latency_regression_pct, 6),
            "max_refusal_rate_delta": round(max_refusal_rate_delta, 6),
            "min_rag_faithfulness": round(min_rag_faithfulness, 6),
            "schema_version": self.schema_version,
        }

    def compute_envelope_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do envelope configurado."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class EvalRunRecord:
    """Registro imutável e determinístico de uma execução de avaliação (RAG, serving e drift)."""

    run_id: str
    experiment_name: str
    commit_sha: str
    model_id: str
    model_version: str
    dataset_manifest_blake3: str
    weights_sha256: str
    params: Mapping[str, str | int | float | bool]
    metrics: Mapping[str, float]
    recorded_at: int
    manifest_digest: str | None = None
    artifact_digests: Mapping[str, str] = field(default_factory=dict)
    tags: Mapping[str, str] = field(default_factory=dict)
    schema_version: str = MLOPS_TRACKING_SCHEMA_VERSION

    @classmethod
    def from_model_manifest(
        cls,
        *,
        run_id: str,
        experiment_name: str,
        commit_sha: str,
        manifest: ModelArtifactManifest,
        params: Mapping[str, str | int | float | bool],
        metrics: Mapping[str, float],
        recorded_at: int,
        artifact_digests: Mapping[str, str] | None = None,
        tags: Mapping[str, str] | None = None,
    ) -> EvalRunRecord:
        """Constrói `EvalRunRecord` consumindo digests de um `ModelArtifactManifest` existente."""
        if not isinstance(manifest, ModelArtifactManifest):
            raise MlopsTrackingError(
                "manifest deve ser instância válida de ModelArtifactManifest.",
                reason="invalid_model_artifact_manifest",
            )
        manifest_digest = manifest.compute_manifest_digest()
        merged_digests = dict(artifact_digests or {})
        merged_digests.setdefault("model_artifact_manifest_sha256", manifest_digest)
        merged_tags = dict(tags or {})
        merged_tags.setdefault("scale_tier", str(manifest.scale_tier))
        return cls(
            run_id=run_id,
            experiment_name=experiment_name,
            commit_sha=commit_sha,
            model_id=manifest.model_id,
            model_version=manifest.model_version,
            dataset_manifest_blake3=manifest.dataset_manifest_blake3,
            weights_sha256=manifest.weights_sha256,
            manifest_digest=manifest_digest,
            params=dict(params),
            metrics=dict(metrics),
            recorded_at=recorded_at,
            artifact_digests=merged_digests,
            tags=merged_tags,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o registro em dicionário canônico."""
        if self.schema_version != MLOPS_TRACKING_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em EvalRunRecord: {self.schema_version!r}.",
                reason="invalid_schema_version",
            )
        run_id = _require_non_empty_str(self.run_id, "run_id")
        experiment_name = _require_non_empty_str(self.experiment_name, "experiment_name")
        commit_sha = _require_non_zero_hex(
            self.commit_sha, "commit_sha", allowed_lengths=ALLOWED_COMMIT_SHA_LENGTHS
        )
        model_id = _require_immutable_model_identifier(self.model_id, "model_id")
        model_version = _require_immutable_model_identifier(self.model_version, "model_version")
        dataset_manifest_blake3 = _require_non_zero_hex(
            self.dataset_manifest_blake3, "dataset_manifest_blake3"
        )
        weights_sha256 = _require_non_zero_hex(self.weights_sha256, "weights_sha256")
        manifest_digest = (
            None
            if self.manifest_digest is None
            else _require_non_zero_hex(self.manifest_digest, "manifest_digest")
        )
        recorded_at = _require_strict_pos_int(self.recorded_at, "recorded_at")
        return {
            "artifact_digests": _normalize_artifact_digests(self.artifact_digests),
            "commit_sha": commit_sha,
            "dataset_manifest_blake3": dataset_manifest_blake3,
            "experiment_name": experiment_name,
            "manifest_digest": manifest_digest,
            "metrics": _normalize_metrics(self.metrics),
            "model_id": model_id,
            "model_version": model_version,
            "params": _normalize_params(self.params),
            "recorded_at": recorded_at,
            "run_id": run_id,
            "schema_version": self.schema_version,
            "tags": _normalize_tags(self.tags),
            "weights_sha256": weights_sha256,
        }

    def compute_record_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do `EvalRunRecord`."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class DriftCheckVerdict:
    """Veredito fail-closed de verificação de regressão de drift, latência e qualidade RAG."""

    run_id: str
    record_digest: str
    passed: bool
    status: DriftVerdictStatus
    reasons: tuple[str, ...]
    observed_metrics: Mapping[str, float]
    envelope_digest: str
    checked_at: int
    schema_version: str = DRIFT_VERDICT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência fail-closed do veredito e serializa em formato canônico."""
        if self.schema_version != DRIFT_VERDICT_SCHEMA_VERSION:
            raise MlopsTrackingError(
                f"schema_version incompatível em DriftCheckVerdict: {self.schema_version!r}.",
                reason="invalid_verdict_schema_version",
            )
        run_id = _require_non_empty_str(self.run_id, "run_id")
        record_digest = _require_non_zero_hex(self.record_digest, "record_digest")
        envelope_digest = _require_non_zero_hex(self.envelope_digest, "envelope_digest")
        checked_at = _require_strict_pos_int(self.checked_at, "checked_at")
        if not isinstance(self.passed, bool):
            raise MlopsTrackingError(
                f"Campo 'passed' deve ser booleano; recebido {self.passed!r}.",
                reason="invalid_passed",
            )
        if not isinstance(self.status, DriftVerdictStatus):
            raise MlopsTrackingError(
                f"Campo 'status' deve ser DriftVerdictStatus; recebido {self.status!r}.",
                reason="invalid_status",
            )
        clean_reasons = tuple(_require_non_empty_str(item, "reason") for item in self.reasons)
        if self.passed:
            if self.status is not DriftVerdictStatus.PASS or len(clean_reasons) > 0:
                raise MlopsTrackingError(
                    "Inconsistência fail-closed: veredito aprovado exige status=PASS e reasons vazio.",
                    reason="inconsistent_passing_verdict",
                )
        else:
            if self.status is DriftVerdictStatus.PASS or len(clean_reasons) == 0:
                raise MlopsTrackingError(
                    "Inconsistência fail-closed: veredito reprovado exige status de rejeição e reasons não vazio.",
                    reason="inconsistent_failing_verdict",
                )
        normalized_metrics = _normalize_metrics(self.observed_metrics)
        return {
            "checked_at": checked_at,
            "envelope_digest": envelope_digest,
            "observed_metrics": normalized_metrics,
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "record_digest": record_digest,
            "run_id": run_id,
            "schema_version": self.schema_version,
            "status": self.status.value,
        }

    def compute_verdict_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do veredito de drift."""
        return sha256_canonical(self.to_canonical_dict())

    def verify_fail_closed(self) -> DriftCheckVerdict:
        """Valida estruturalmente o veredito em modo fail-closed e retorna a própria instância."""
        self.to_canonical_dict()
        return self


@runtime_checkable
class ExperimentTracker(Protocol):
    """Protocolo fino de rastreamento de experimentos (MLflow opt-in + ledger local determinístico)."""

    @property
    def backend_name(self) -> str:
        """Identificador do backend ativo (`mlflow+local` ou `local_ledger`)."""
        ...

    def log_run(self, record: EvalRunRecord) -> str:
        """Registra parâmetros, métricas e digests do `EvalRunRecord` e retorna `record_digest`."""
        ...

    def evaluate_drift(
        self,
        record: EvalRunRecord,
        envelope: DriftEnvelope,
        *,
        checked_at: int | None = None,
    ) -> DriftCheckVerdict:
        """Avalia regressão de drift/latência contra `DriftEnvelope` em modo fail-closed."""
        ...

    def read_records(self) -> tuple[EvalRunRecord, ...]:
        """Lê e verifica a integridade dos registros persistidos no ledger local."""
        ...


__all__ = [
    "ALLOWED_COMMIT_SHA_LENGTHS",
    "DEFAULT_MAX_EMBEDDING_DRIFT_PSI",
    "DEFAULT_MAX_LATENCY_P99_MS",
    "DEFAULT_MAX_LATENCY_REGRESSION_PCT",
    "DEFAULT_MAX_REFUSAL_RATE_DELTA",
    "DEFAULT_MIN_RAG_FAITHFULNESS",
    "DRIFT_ENVELOPE_SCHEMA_VERSION",
    "DRIFT_VERDICT_SCHEMA_VERSION",
    "MLOPS_LEDGER_FILENAME",
    "MLOPS_TRACKING_INVARIANT",
    "MLOPS_TRACKING_SCHEMA_VERSION",
    "DriftCheckVerdict",
    "DriftEnvelope",
    "DriftVerdictStatus",
    "EvalRunRecord",
    "ExperimentTracker",
    "MlopsTrackingError",
]
