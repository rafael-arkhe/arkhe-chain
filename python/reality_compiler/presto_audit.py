"""Contrato e auditor fail-closed PRESTO para anti-vazamento algébrico same-row e ablação circular.

Extensão 100% stdlib-only acoplada a ``reality_compiler`` (reutilizando
``HoldoutLeakageError`` e ``CircularVerificationError`` de
``reality_compiler.evaluation_revision``), sem dependências externas.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from reality_compiler.evaluation_revision import (
    CircularVerificationError,
    HoldoutLeakageError,
)

DEFAULT_CIRCULAR_PROXIES: tuple[str, ...] = (
    "tr_log_testduration",
    "mean_n_steps",
)

TARGET_DERIVED_OPERATIONS: frozenset[str] = frozenset(
    {
        "lag",
        "diff",
        "pct_change",
        "rolling",
        "ewm",
        "expanding",
        "cumsum",
        "target_derived",
    }
)


class AlgebraicLeakageError(HoldoutLeakageError):
    """Violação fail-closed de recuperabilidade algébrica do alvo na mesma linha (t)."""

    def __init__(
        self,
        message: str,
        *,
        findings: tuple[SameRowLeakageFinding, ...] = (),
    ) -> None:
        super().__init__(message)
        self.findings: tuple[SameRowLeakageFinding, ...] = findings


@dataclass(frozen=True)
class FeatureTransformSpec:
    """Especificação declarativa de transformação temporal/derivada de uma feature."""

    feature_name: str
    operation: str
    source_column: str
    shift_periods: int = 0
    uses_target: bool = True


@dataclass(frozen=True)
class SameRowLeakageFinding:
    """Achado imutável de recuperabilidade algébrica intra-linha do alvo."""

    feature_names: tuple[str, ...]
    target_name: str
    detection_method: str
    formula_hint: str
    max_abs_error: float
    r2_score: float | None
    row_count: int


@dataclass(frozen=True)
class CircularAblationReport:
    """Relatório imutável e determinístico de ablação obrigatória de features circulares."""

    metric_name: str
    detected_circular_proxies: tuple[str, ...]
    ablated_features: tuple[str, ...]
    metric_with_proxies: float
    metric_without_proxies: float
    metric_delta: float
    ablation_completed: bool
    tautological_dominance_detected: bool
    report_sha256: str


@runtime_checkable
class PrestoAntiLeakageAuditorProtocol(Protocol):
    """Protocolo público do auditor PRESTO de vazamento same-row e ablação circular."""

    def audit_same_row_leakage(
        self,
        rows: Sequence[Mapping[str, float | int | None]],
        *,
        target_name: str,
        feature_names: Sequence[str] | None = None,
        transform_specs: Sequence[FeatureTransformSpec] = (),
        fail_closed: bool = True,
    ) -> tuple[SameRowLeakageFinding, ...]: ...

    def audit_circular_feature_ablation(
        self,
        *,
        feature_names: Sequence[str],
        metric_name: str,
        metric_with_proxies: float,
        metric_without_proxies: float | None = None,
        ablated_features: Sequence[str] = (),
        manifest_circular_proxies: Sequence[str] = (),
        max_allowed_metric_drop: float | None = None,
    ) -> CircularAblationReport: ...


class PrestoAntiLeakageAuditor:
    """Auditor fail-closed PRESTO para vazamento algébrico same-row e proxies circulares."""

    def __init__(
        self,
        *,
        r2_threshold: float = 0.999999,
        residual_tolerance: float = 1e-6,
        min_valid_rows: int = 3,
        circular_proxies: Sequence[str] = DEFAULT_CIRCULAR_PROXIES,
    ) -> None:
        self.r2_threshold = float(r2_threshold)
        self.residual_tolerance = float(residual_tolerance)
        self.min_valid_rows = int(min_valid_rows)
        self.circular_proxies = tuple(circular_proxies)

    def audit_same_row_leakage(
        self,
        rows: Sequence[Mapping[str, float | int | None]],
        *,
        target_name: str,
        feature_names: Sequence[str] | None = None,
        transform_specs: Sequence[FeatureTransformSpec] = (),
        fail_closed: bool = True,
    ) -> tuple[SameRowLeakageFinding, ...]:
        raise NotImplementedError("Implementação PRESTO pendente (Commit 2).")

    def audit_circular_feature_ablation(
        self,
        *,
        feature_names: Sequence[str],
        metric_name: str,
        metric_with_proxies: float,
        metric_without_proxies: float | None = None,
        ablated_features: Sequence[str] = (),
        manifest_circular_proxies: Sequence[str] = (),
        max_allowed_metric_drop: float | None = None,
    ) -> CircularAblationReport:
        raise NotImplementedError("Implementação PRESTO pendente (Commit 2).")


__all__ = [
    "DEFAULT_CIRCULAR_PROXIES",
    "TARGET_DERIVED_OPERATIONS",
    "AlgebraicLeakageError",
    "CircularAblationReport",
    "CircularVerificationError",
    "FeatureTransformSpec",
    "HoldoutLeakageError",
    "PrestoAntiLeakageAuditor",
    "PrestoAntiLeakageAuditorProtocol",
    "SameRowLeakageFinding",
]
