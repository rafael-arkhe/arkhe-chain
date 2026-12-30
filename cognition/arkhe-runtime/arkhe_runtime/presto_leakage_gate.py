"""Protocolo e contratos fail-closed do portão PRESTO Anti-Leakage e Ablação Circular SDLC.

Define a interface `PrestoLeakageVerdict`, o protocolo `PrestoLeakageAuditor` e os contratos
canônicos (`SameRowLeakageFinding`, `CircularAblationRecord`, `PrestoAuditReceipt`) exigidos
pelo `DriftEnvelope` antes da aprovação de modelos preditivos SDLC (`INV-ARKHE-PRESTO-01`).

Controles normativos:
1. Detecção de recuperabilidade algébrica same-row (`diff_k` aditivo/subtrativo,
   `pct_change_k` multiplicativo/percentual, afinidade direta e combinação linear OLS);
2. Ablação obrigatória de features circulares SDLC (`tr_log_testduration`, `mean_n_steps`
   e features circulares adicionais declaradas pelo envelope).
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import sha256_jcs_canonical

PRESTO_GATE_SCHEMA_VERSION = "arkhe.mlops.presto-audit-receipt.v1"
PRESTO_GATE_INVARIANT = "INV-ARKHE-PRESTO-01"

DEFAULT_CIRCULAR_SDLC_FEATURES: tuple[str, ...] = (
    "tr_log_testduration",
    "mean_n_steps",
)

DEFAULT_MAX_RECOVERABLE_R2: float = 0.999
DEFAULT_ALGEBRAIC_REL_TOL: float = 1e-4
DEFAULT_ALGEBRAIC_ABS_TOL: float = 1e-6
MIN_AUDIT_ROWS: int = 5


class PrestoLeakageGateError(ValueError):
    """Erro fail-closed na validação ou auditoria PRESTO anti-leakage / ablação circular."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_presto_audit_input",
        invariant: str = PRESTO_GATE_INVARIANT,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class PrestoVerdictStatus(str, Enum):
    """Status canônico fail-closed do veredito de auditoria PRESTO."""

    PASS = "PASS"
    REJECTED_SAME_ROW_LEAKAGE = "REJECTED_SAME_ROW_LEAKAGE"
    REJECTED_MISSING_CIRCULAR_ABLATION = "REJECTED_MISSING_CIRCULAR_ABLATION"
    REJECTED_CIRCULAR_FEATURE_DEPENDENCE = "REJECTED_CIRCULAR_FEATURE_DEPENDENCE"
    REJECTED_INVALID_AUDIT_INPUT = "REJECTED_INVALID_AUDIT_INPUT"


class SameRowRecoveryKind(str, Enum):
    """Categoria de recuperabilidade algébrica same-row detectada no conjunto de avaliação."""

    DIRECT_AFFINE = "DIRECT_AFFINE"
    DIFF_K_ADDITIVE = "DIFF_K_ADDITIVE"
    DIFF_K_SUBTRACTIVE = "DIFF_K_SUBTRACTIVE"
    PCT_CHANGE_K_RATIO = "PCT_CHANGE_K_RATIO"
    PCT_CHANGE_K_PERCENT = "PCT_CHANGE_K_PERCENT"
    MULTIVARIATE_LINEAR = "MULTIVARIATE_LINEAR"


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PrestoLeakageGateError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PrestoLeakageGateError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise PrestoLeakageGateError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise PrestoLeakageGateError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo ({min_value}).",
            reason=f"out_of_range_{field_name}",
        )
    if max_value is not None and fval > max_value:
        raise PrestoLeakageGateError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo ({max_value}).",
            reason=f"out_of_range_{field_name}",
        )
    return fval


def normalize_feature_name(name: Any, *, field_name: str = "feature_name") -> str:
    """Normaliza nome de feature em formato canônico minúsculo e sem espaços externos."""
    return _require_non_empty_str(name, field_name).lower()


@dataclass(frozen=True)
class SameRowLeakageFinding:
    """Registro imutável de um achado de recuperabilidade algébrica same-row."""

    kind: SameRowRecoveryKind
    involved_features: tuple[str, ...]
    formula: str
    recoverable_r2: float
    max_abs_error: float

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o achado de leakage same-row."""
        if not isinstance(self.kind, SameRowRecoveryKind):
            raise PrestoLeakageGateError(
                f"Campo 'kind' deve ser SameRowRecoveryKind; recebido {self.kind!r}.",
                reason="invalid_finding_kind",
            )
        if not self.involved_features:
            raise PrestoLeakageGateError(
                "SameRowLeakageFinding exige ao menos uma feature envolvida.",
                reason="empty_involved_features",
            )
        clean_features = tuple(
            _require_non_empty_str(feat, "involved_feature") for feat in self.involved_features
        )
        formula = _require_non_empty_str(self.formula, "formula")
        r2 = _require_finite_float(
            self.recoverable_r2, "recoverable_r2", min_value=0.0, max_value=1.0
        )
        max_err = _require_finite_float(self.max_abs_error, "max_abs_error", min_value=0.0)
        return {
            "formula": formula,
            "involved_features": list(clean_features),
            "kind": self.kind.value,
            "max_abs_error": round(max_err, 6),
            "recoverable_r2": round(r2, 6),
        }


@dataclass(frozen=True)
class CircularAblationRecord:
    """Evidência imutável de ablação obrigatória de uma feature circular SDLC."""

    feature_name: str
    metric_name: str
    baseline_metric: float
    ablated_metric: float
    ablation_applied_to_candidate: bool = True
    higher_is_better: bool = True

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa a evidência de ablação circular."""
        feature_name = normalize_feature_name(self.feature_name, field_name="feature_name")
        metric_name = _require_non_empty_str(self.metric_name, "metric_name")
        baseline = _require_finite_float(self.baseline_metric, "baseline_metric")
        ablated = _require_finite_float(self.ablated_metric, "ablated_metric")
        if not isinstance(self.ablation_applied_to_candidate, bool):
            raise PrestoLeakageGateError(
                "Campo 'ablation_applied_to_candidate' deve ser booleano.",
                reason="invalid_ablation_applied_to_candidate",
            )
        if not isinstance(self.higher_is_better, bool):
            raise PrestoLeakageGateError(
                "Campo 'higher_is_better' deve ser booleano.",
                reason="invalid_higher_is_better",
            )
        performance_drop = (baseline - ablated) if self.higher_is_better else (ablated - baseline)
        return {
            "ablated_metric": round(ablated, 6),
            "ablation_applied_to_candidate": self.ablation_applied_to_candidate,
            "baseline_metric": round(baseline, 6),
            "feature_name": feature_name,
            "higher_is_better": self.higher_is_better,
            "metric_name": metric_name,
            "performance_drop": round(performance_drop, 6),
        }


@runtime_checkable
class PrestoLeakageVerdict(Protocol):
    """Protocolo canônico fail-closed do veredito de auditoria PRESTO (same-row + ablação)."""

    @property
    def passed(self) -> bool: ...

    @property
    def status(self) -> PrestoVerdictStatus: ...

    @property
    def reasons(self) -> tuple[str, ...]: ...

    @property
    def same_row_findings(self) -> tuple[SameRowLeakageFinding, ...]: ...

    @property
    def missing_circular_ablations(self) -> tuple[str, ...]: ...

    @property
    def max_recoverable_r2(self) -> float: ...

    @property
    def circular_ablation_verified(self) -> bool: ...

    @property
    def schema_version(self) -> str: ...

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência fail-closed e serializa o recibo em dicionário canônico."""
        ...

    def compute_receipt_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do recibo de auditoria PRESTO."""
        ...

    def verify_fail_closed(self) -> PrestoLeakageVerdict:
        """Valida estruturalmente o veredito em modo fail-closed e retorna a própria instância."""
        ...


@dataclass(frozen=True)
class PrestoAuditReceipt:
    """Recibo determinístico e imutável de auditoria PRESTO (implementa `PrestoLeakageVerdict`)."""

    passed: bool
    status: PrestoVerdictStatus
    reasons: tuple[str, ...]
    audited_row_count: int
    audited_feature_names: tuple[str, ...]
    same_row_findings: tuple[SameRowLeakageFinding, ...]
    required_circular_features: tuple[str, ...]
    circular_ablations: tuple[CircularAblationRecord, ...]
    missing_circular_ablations: tuple[str, ...]
    max_recoverable_r2: float
    circular_ablation_verified: bool
    schema_version: str = PRESTO_GATE_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida consistência fail-closed do recibo PRESTO e serializa em formato canônico."""
        if self.schema_version != PRESTO_GATE_SCHEMA_VERSION:
            raise PrestoLeakageGateError(
                f"schema_version incompatível em PrestoAuditReceipt: {self.schema_version!r}.",
                reason="invalid_presto_schema_version",
            )
        if not isinstance(self.passed, bool):
            raise PrestoLeakageGateError(
                f"Campo 'passed' deve ser booleano; recebido {self.passed!r}.",
                reason="invalid_passed",
            )
        if not isinstance(self.status, PrestoVerdictStatus):
            raise PrestoLeakageGateError(
                f"Campo 'status' deve ser PrestoVerdictStatus; recebido {self.status!r}.",
                reason="invalid_status",
            )
        if not isinstance(self.circular_ablation_verified, bool):
            raise PrestoLeakageGateError(
                "Campo 'circular_ablation_verified' deve ser booleano.",
                reason="invalid_circular_ablation_verified",
            )
        if (
            isinstance(self.audited_row_count, bool)
            or not isinstance(self.audited_row_count, int)
            or self.audited_row_count < MIN_AUDIT_ROWS
        ):
            raise PrestoLeakageGateError(
                f"audited_row_count deve ser inteiro >= {MIN_AUDIT_ROWS}; "
                f"recebido {self.audited_row_count!r}.",
                reason="insufficient_audit_rows",
            )

        clean_reasons = tuple(_require_non_empty_str(r, "reason") for r in self.reasons)
        clean_features = tuple(
            _require_non_empty_str(f, "audited_feature_name") for f in self.audited_feature_names
        )
        clean_required = tuple(
            sorted(
                {
                    normalize_feature_name(f, field_name="required_circular_feature")
                    for f in self.required_circular_features
                }
            )
        )
        clean_missing = tuple(
            sorted(
                {
                    normalize_feature_name(f, field_name="missing_circular_ablation")
                    for f in self.missing_circular_ablations
                }
            )
        )
        canonical_findings = [f.to_canonical_dict() for f in self.same_row_findings]
        canonical_ablations = sorted(
            (a.to_canonical_dict() for a in self.circular_ablations),
            key=lambda item: item["feature_name"],
        )
        max_r2 = _require_finite_float(
            self.max_recoverable_r2, "max_recoverable_r2", min_value=0.0, max_value=1.0
        )

        if self.passed:
            if (
                self.status is not PrestoVerdictStatus.PASS
                or len(clean_reasons) > 0
                or len(canonical_findings) > 0
                or len(clean_missing) > 0
                or not self.circular_ablation_verified
            ):
                raise PrestoLeakageGateError(
                    "Inconsistência fail-closed: PrestoAuditReceipt aprovado exige status=PASS, "
                    "reasons vazio, zero achados same-row e ablação circular verificada.",
                    reason="inconsistent_passing_presto_receipt",
                )
        else:
            if self.status is PrestoVerdictStatus.PASS or len(clean_reasons) == 0:
                raise PrestoLeakageGateError(
                    "Inconsistência fail-closed: PrestoAuditReceipt reprovado exige status de "
                    "rejeição e reasons não vazio.",
                    reason="inconsistent_failing_presto_receipt",
                )

        return {
            "audited_feature_names": list(clean_features),
            "audited_row_count": self.audited_row_count,
            "circular_ablation_verified": self.circular_ablation_verified,
            "circular_ablations": canonical_ablations,
            "invariant": PRESTO_GATE_INVARIANT,
            "max_recoverable_r2": round(max_r2, 6),
            "missing_circular_ablations": list(clean_missing),
            "passed": self.passed,
            "reasons": list(clean_reasons),
            "required_circular_features": list(clean_required),
            "same_row_findings": canonical_findings,
            "schema_version": self.schema_version,
            "status": self.status.value,
        }

    def compute_receipt_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do recibo PRESTO."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def verify_fail_closed(self) -> PrestoAuditReceipt:
        """Valida estruturalmente o recibo em modo fail-closed e retorna a própria instância."""
        self.to_canonical_dict()
        return self


@runtime_checkable
class PrestoLeakageAuditor(Protocol):
    """Protocolo do auditor PRESTO (recuperabilidade algébrica same-row + ablação circular)."""

    def audit_dataset_and_ablation(
        self,
        *,
        feature_names: Sequence[str],
        rows: Sequence[Sequence[float]],
        targets: Sequence[float],
        circular_ablations: Sequence[CircularAblationRecord] = (),
        required_circular_features: Sequence[str] = DEFAULT_CIRCULAR_SDLC_FEATURES,
        candidate_feature_names: Sequence[str] | None = None,
        max_recoverable_r2: float = DEFAULT_MAX_RECOVERABLE_R2,
        rel_tol: float = DEFAULT_ALGEBRAIC_REL_TOL,
        abs_tol: float = DEFAULT_ALGEBRAIC_ABS_TOL,
        min_ablated_metric: float | None = None,
    ) -> PrestoAuditReceipt:
        """Audita recuperabilidade algébrica same-row e ablação obrigatória de features circulares."""
        ...

    def audit_payload(
        self,
        payload: Mapping[str, Any],
        *,
        required_circular_features: Sequence[str] = (),
        max_recoverable_r2: float | None = None,
    ) -> PrestoAuditReceipt:
        """Valida e audita um payload JSON estruturado de evidência PRESTO SDLC."""
        ...


__all__ = [
    "DEFAULT_ALGEBRAIC_ABS_TOL",
    "DEFAULT_ALGEBRAIC_REL_TOL",
    "DEFAULT_CIRCULAR_SDLC_FEATURES",
    "DEFAULT_MAX_RECOVERABLE_R2",
    "MIN_AUDIT_ROWS",
    "PRESTO_GATE_INVARIANT",
    "PRESTO_GATE_SCHEMA_VERSION",
    "CircularAblationRecord",
    "PrestoAuditReceipt",
    "PrestoLeakageAuditor",
    "PrestoLeakageGateError",
    "PrestoLeakageVerdict",
    "PrestoVerdictStatus",
    "SameRowLeakageFinding",
    "SameRowRecoveryKind",
    "normalize_feature_name",
]
