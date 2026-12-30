"""Protocolo e contratos fail-closed do portão PRESTO Anti-Leakage e Ablação Circular SDLC.

Define a interface `PrestoLeakageVerdict`, o protocolo `PrestoLeakageAuditor` e os contratos
canônicos (`SameRowLeakageFinding`, `CircularAblationRecord`, `PrestoAuditReceipt`) exigidos
pelo `DriftEnvelope` antes da aprovação de modelos preditivos SDLC (`INV-ARKHE-PRESTO-01`).

Controles normativos:
1. Detecção de recuperabilidade algébrica same-row (`diff_k` aditivo/subtrativo,
   `pct_change_k` multiplicativo/percentual, afinidade direta e combinação linear OLS);
2. Ablação obrigatória de features circulares SDLC (`tr_log_testduration`, `mean_n_steps`
   e features circulares adicionais declaradas pelo envelope).

Contrato de dependência opcional (`numpy`):
- Os tipos leves e protocolos (`PrestoLeakageVerdict`, `PrestoLeakageGateError`,
  `PrestoVerdictStatus`, `SameRowRecoveryKind`, `SameRowLeakageFinding`,
  `CircularAblationRecord`, `PrestoAuditReceipt`, `normalize_feature_name` e
  `audit_circular_feature_ablation`) permanecem 100% stdlib-only.
- Operações numéricas OLS / álgebra linear da fronteira `PrestoLeakageAuditor` falham
  fechado levantando `PrestoLeakageGateError(..., reason=REASON_NUMPY_UNAVAILABLE)` quando
  `numpy` não está disponível no ambiente.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import sha256_jcs_canonical

_NUMPY_UNLOADED: Any = object()

if TYPE_CHECKING:
    import numpy as np
else:
    np: Any = _NUMPY_UNLOADED

PRESTO_GATE_SCHEMA_VERSION = "arkhe.mlops.presto-audit-receipt.v1"
PRESTO_GATE_INVARIANT = "INV-ARKHE-PRESTO-01"
REASON_NUMPY_UNAVAILABLE = "numpy_unavailable"

DEFAULT_CIRCULAR_SDLC_FEATURES: tuple[str, ...] = (
    "tr_log_testduration",
    "mean_n_steps",
)

DEFAULT_MAX_RECOVERABLE_R2: float = 0.999
DEFAULT_ALGEBRAIC_REL_TOL: float = 1e-4
DEFAULT_ALGEBRAIC_ABS_TOL: float = 1e-6
MIN_AUDIT_ROWS: int = 5


class PrestoLeakageGateError(ValueError):
    """Erro fail-closed na validação ou auditoria PRESTO anti-leakage / ablação circular.

    Também sinaliza indisponibilidade da dependência numérica opcional `numpy`
    (`reason=REASON_NUMPY_UNAVAILABLE`) no ponto de execução de auditorias OLS / álgebra linear.
    """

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


def _require_numpy(operation: str = "presto_numeric_audit") -> Any:
    """Importa `numpy` sob demanda em modo fail-closed antes de executar álgebra linear / OLS."""
    if np is None:
        raise PrestoLeakageGateError(
            f"FAIL_CLOSED: operação numérica PRESTO '{operation}' exige o pacote `numpy` instalado.",
            reason=REASON_NUMPY_UNAVAILABLE,
        )
    if np is not _NUMPY_UNLOADED:
        return np
    try:
        import numpy as numpy_mod
    except ModuleNotFoundError as exc:
        raise PrestoLeakageGateError(
            f"FAIL_CLOSED: operação numérica PRESTO '{operation}' exige o pacote `numpy` instalado.",
            reason=REASON_NUMPY_UNAVAILABLE,
        ) from exc
    return numpy_mod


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
    """Protocolo do auditor PRESTO (recuperabilidade algébrica same-row + ablação circular).

    Contrato fail-closed: implementações que dependem de backend numérico (`numpy`) para
    auditoria OLS / álgebra linear devem levantar `PrestoLeakageGateError` com
    `reason=REASON_NUMPY_UNAVAILABLE` quando a dependência estiver ausente, sem bloquear a
    importação dos tipos leves e protocolos stdlib deste módulo.
    """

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
        """Audita recuperabilidade algébrica same-row e ablação obrigatória de features circulares.

        Levanta `PrestoLeakageGateError(reason=REASON_NUMPY_UNAVAILABLE)` em modo fail-closed
        quando o backend numérico `numpy` não está disponível.
        """
        ...

    def audit_payload(
        self,
        payload: Mapping[str, Any],
        *,
        required_circular_features: Sequence[str] = (),
        max_recoverable_r2: float | None = None,
    ) -> PrestoAuditReceipt:
        """Valida e audita um payload JSON estruturado de evidência PRESTO SDLC.

        Levanta `PrestoLeakageGateError(reason=REASON_NUMPY_UNAVAILABLE)` em modo fail-closed
        quando o backend numérico `numpy` não está disponível.
        """
        ...


_ALLOWED_PRESTO_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {
        "feature_names",
        "rows",
        "targets",
        "circular_ablations",
        "required_circular_features",
        "candidate_feature_names",
        "max_recoverable_r2",
        "rel_tol",
        "abs_tol",
        "min_ablated_metric",
    }
)

_ALLOWED_CIRCULAR_ABLATION_FIELDS: frozenset[str] = frozenset(
    {
        "feature_name",
        "metric_name",
        "baseline_metric",
        "ablated_metric",
        "ablation_applied_to_candidate",
        "higher_is_better",
    }
)


def _compute_r2(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    """Calcula coeficiente de determinação R² limitado a [0.0, 1.0] em modo determinístico."""
    numpy_mod = _require_numpy("_compute_r2")
    ss_tot = float(numpy_mod.sum((y_true - numpy_mod.mean(y_true)) ** 2))
    if ss_tot <= 1e-15:
        max_err = float(numpy_mod.max(numpy_mod.abs(y_true - y_pred)))
        return 1.0 if max_err <= DEFAULT_ALGEBRAIC_ABS_TOL else 0.0
    ss_res = float(numpy_mod.sum((y_true - y_pred) ** 2))
    if not math.isfinite(ss_res):
        return 0.0
    r2 = 1.0 - (ss_res / ss_tot)
    if not math.isfinite(r2):
        return 0.0
    return float(min(1.0, max(0.0, r2)))


def _validate_numeric_matrix(
    feature_names: Sequence[str],
    rows: Sequence[Sequence[float]],
    targets: Sequence[float],
) -> tuple[tuple[str, ...], np.ndarray, np.ndarray]:
    """Valida em modo fail-closed nomes de features, matriz tabular e vetor alvo."""
    numpy_mod = _require_numpy("_validate_numeric_matrix")
    if isinstance(feature_names, (str, bytes)) or not isinstance(feature_names, Sequence):
        raise PrestoLeakageGateError(
            "feature_names deve ser sequência não vazia de strings.",
            reason="invalid_feature_names",
        )
    if len(feature_names) == 0:
        raise PrestoLeakageGateError(
            "feature_names não pode ser vazio.",
            reason="empty_feature_names",
        )
    clean_names = tuple(_require_non_empty_str(name, "feature_name") for name in feature_names)
    normalized_seen: set[str] = set()
    for name in clean_names:
        norm = name.lower()
        if norm in normalized_seen:
            raise PrestoLeakageGateError(
                f"Feature duplicada detectada em feature_names: {name!r}.",
                reason="duplicate_feature_names",
            )
        normalized_seen.add(norm)

    if isinstance(rows, (str, bytes)) or not isinstance(rows, Sequence):
        raise PrestoLeakageGateError(
            "rows deve ser sequência bidimensional de números finitos.",
            reason="invalid_rows",
        )
    if isinstance(targets, (str, bytes)) or not isinstance(targets, Sequence):
        raise PrestoLeakageGateError(
            "targets deve ser sequência numérica finita.",
            reason="invalid_targets",
        )
    if len(rows) < MIN_AUDIT_ROWS:
        raise PrestoLeakageGateError(
            f"Auditoria PRESTO exige ao menos {MIN_AUDIT_ROWS} linhas; recebido {len(rows)}.",
            reason="insufficient_audit_rows",
        )
    if len(rows) != len(targets):
        raise PrestoLeakageGateError(
            f"Quantidade de linhas ({len(rows)}) diverge da quantidade de alvos ({len(targets)}).",
            reason="rows_targets_length_mismatch",
        )

    expected_width = len(clean_names)
    parsed_rows: list[list[float]] = []
    for row_idx, row in enumerate(rows):
        if isinstance(row, (str, bytes)) or not isinstance(row, Sequence):
            raise PrestoLeakageGateError(
                f"Linha {row_idx} deve ser sequência numérica.",
                reason="invalid_row_type",
            )
        if len(row) != expected_width:
            raise PrestoLeakageGateError(
                f"Largura incompatível na linha {row_idx}: esperado {expected_width}, "
                f"obtido {len(row)}.",
                reason="row_width_mismatch",
            )
        parsed_rows.append(
            [
                _require_finite_float(val, f"rows[{row_idx}][{col_idx}]")
                for col_idx, val in enumerate(row)
            ]
        )

    parsed_targets = [
        _require_finite_float(val, f"targets[{idx}]") for idx, val in enumerate(targets)
    ]
    return (
        clean_names,
        numpy_mod.asarray(parsed_rows, dtype=numpy_mod.float64),
        numpy_mod.asarray(parsed_targets, dtype=numpy_mod.float64),
    )


def audit_same_row_algebraic_recoverability(
    *,
    feature_names: Sequence[str],
    rows: Sequence[Sequence[float]],
    targets: Sequence[float],
    max_recoverable_r2: float = DEFAULT_MAX_RECOVERABLE_R2,
    rel_tol: float = DEFAULT_ALGEBRAIC_REL_TOL,
    abs_tol: float = DEFAULT_ALGEBRAIC_ABS_TOL,
) -> tuple[tuple[SameRowLeakageFinding, ...], float]:
    """Audita recuperabilidade algébrica same-row (`diff_k`, `pct_change_k`, afim e OLS).

    Retorna `(findings, max_recoverable_r2_observed)`.
    """
    numpy_mod = _require_numpy("audit_same_row_algebraic_recoverability")
    r2_threshold = _require_finite_float(
        max_recoverable_r2, "max_recoverable_r2", min_value=0.0, max_value=1.0
    )
    rtol = _require_finite_float(rel_tol, "rel_tol", min_value=0.0, max_value=1.0)
    atol = _require_finite_float(abs_tol, "abs_tol", min_value=0.0, max_value=1.0)

    names, x_mat, y_vec = _validate_numeric_matrix(feature_names, rows, targets)
    n_rows, n_cols = x_mat.shape
    ss_tot = float(numpy_mod.sum((y_vec - numpy_mod.mean(y_vec)) ** 2))
    target_non_constant = ss_tot > 1e-15

    findings: list[SameRowLeakageFinding] = []
    max_r2_observed = 0.0

    # 1. Recuperabilidade afim direta de feature única: y ≈ a * f_j + b
    if target_non_constant:
        for j in range(n_cols):
            col = x_mat[:, j]
            if float(numpy_mod.sum((col - numpy_mod.mean(col)) ** 2)) <= 1e-15:
                continue
            design = numpy_mod.column_stack((col, numpy_mod.ones(n_rows, dtype=numpy_mod.float64)))
            coeffs, *_ = numpy_mod.linalg.lstsq(design, y_vec, rcond=None)
            pred = design @ coeffs
            r2 = _compute_r2(y_vec, pred)
            max_r2_observed = max(max_r2_observed, r2)
            max_err = float(numpy_mod.max(numpy_mod.abs(y_vec - pred)))
            if r2 >= r2_threshold or numpy_mod.allclose(pred, y_vec, rtol=rtol, atol=atol):
                findings.append(
                    SameRowLeakageFinding(
                        kind=SameRowRecoveryKind.DIRECT_AFFINE,
                        involved_features=(names[j],),
                        formula=f"y ≈ {coeffs[0]:.6g} * {names[j]} + {coeffs[1]:.6g}",
                        recoverable_r2=r2,
                        max_abs_error=max_err,
                    )
                )

    # 2. Recuperabilidade algébrica same-row via diff_k: y ≈ f_a + f_b ou y ≈ f_a - f_b
    for j in range(n_cols):
        col_j = x_mat[:, j]
        for k in range(j + 1, n_cols):
            col_k = x_mat[:, k]
            col_j_nonzero = bool(numpy_mod.any(numpy_mod.abs(col_j) > atol))
            col_k_nonzero = bool(numpy_mod.any(numpy_mod.abs(col_k) > atol))
            if not (col_j_nonzero and col_k_nonzero):
                continue

            # Aditiva: y ≈ f_j + f_k (ex.: lag_k + diff_k)
            pred_add = col_j + col_k
            r2_add = _compute_r2(y_vec, pred_add)
            max_err_add = float(numpy_mod.max(numpy_mod.abs(y_vec - pred_add)))
            if numpy_mod.allclose(pred_add, y_vec, rtol=rtol, atol=atol) or (
                target_non_constant and r2_add >= r2_threshold
            ):
                max_r2_observed = max(max_r2_observed, r2_add)
                findings.append(
                    SameRowLeakageFinding(
                        kind=SameRowRecoveryKind.DIFF_K_ADDITIVE,
                        involved_features=(names[j], names[k]),
                        formula=f"y ≈ {names[j]} + {names[k]}",
                        recoverable_r2=r2_add,
                        max_abs_error=max_err_add,
                    )
                )

            # Subtrativa: y ≈ f_j - f_k ou y ≈ f_k - f_j
            for left_idx, right_idx in ((j, k), (k, j)):
                pred_sub = x_mat[:, left_idx] - x_mat[:, right_idx]
                r2_sub = _compute_r2(y_vec, pred_sub)
                max_err_sub = float(numpy_mod.max(numpy_mod.abs(y_vec - pred_sub)))
                if numpy_mod.allclose(pred_sub, y_vec, rtol=rtol, atol=atol) or (
                    target_non_constant and r2_sub >= r2_threshold
                ):
                    max_r2_observed = max(max_r2_observed, r2_sub)
                    findings.append(
                        SameRowLeakageFinding(
                            kind=SameRowRecoveryKind.DIFF_K_SUBTRACTIVE,
                            involved_features=(names[left_idx], names[right_idx]),
                            formula=f"y ≈ {names[left_idx]} - {names[right_idx]}",
                            recoverable_r2=r2_sub,
                            max_abs_error=max_err_sub,
                        )
                    )

    # 3. Recuperabilidade algébrica same-row via pct_change_k:
    #    y ≈ f_lag * (1 + f_pct) ou y ≈ f_lag * (1 + f_pct / 100)
    for j in range(n_cols):
        col_lag = x_mat[:, j]
        if not bool(numpy_mod.any(numpy_mod.abs(col_lag) > atol)):
            continue
        for k in range(n_cols):
            if j == k:
                continue
            col_pct = x_mat[:, k]
            if not bool(numpy_mod.any(numpy_mod.abs(col_pct) > atol)):
                continue

            pred_ratio = col_lag * (1.0 + col_pct)
            r2_ratio = _compute_r2(y_vec, pred_ratio)
            max_err_ratio = float(numpy_mod.max(numpy_mod.abs(y_vec - pred_ratio)))
            if numpy_mod.allclose(pred_ratio, y_vec, rtol=rtol, atol=atol) or (
                target_non_constant and r2_ratio >= r2_threshold
            ):
                max_r2_observed = max(max_r2_observed, r2_ratio)
                findings.append(
                    SameRowLeakageFinding(
                        kind=SameRowRecoveryKind.PCT_CHANGE_K_RATIO,
                        involved_features=(names[j], names[k]),
                        formula=f"y ≈ {names[j]} * (1 + {names[k]})",
                        recoverable_r2=r2_ratio,
                        max_abs_error=max_err_ratio,
                    )
                )

            pred_pct = col_lag * (1.0 + col_pct / 100.0)
            r2_pct = _compute_r2(y_vec, pred_pct)
            max_err_pct = float(numpy_mod.max(numpy_mod.abs(y_vec - pred_pct)))
            if numpy_mod.allclose(pred_pct, y_vec, rtol=rtol, atol=atol) or (
                target_non_constant and r2_pct >= r2_threshold
            ):
                max_r2_observed = max(max_r2_observed, r2_pct)
                findings.append(
                    SameRowLeakageFinding(
                        kind=SameRowRecoveryKind.PCT_CHANGE_K_PERCENT,
                        involved_features=(names[j], names[k]),
                        formula=f"y ≈ {names[j]} * (1 + {names[k]} / 100)",
                        recoverable_r2=r2_pct,
                        max_abs_error=max_err_pct,
                    )
                )

    # 4. Recuperabilidade linear multivariada (OLS) quando o sistema é sobredeterminado
    if target_non_constant and n_cols >= 2 and n_rows >= n_cols + 3:
        design = numpy_mod.column_stack((x_mat, numpy_mod.ones(n_rows, dtype=numpy_mod.float64)))
        coeffs, *_ = numpy_mod.linalg.lstsq(design, y_vec, rcond=None)
        pred_ols = design @ coeffs
        r2_ols = _compute_r2(y_vec, pred_ols)
        max_r2_observed = max(max_r2_observed, r2_ols)
        max_err_ols = float(numpy_mod.max(numpy_mod.abs(y_vec - pred_ols)))
        if r2_ols >= r2_threshold and not findings:
            findings.append(
                SameRowLeakageFinding(
                    kind=SameRowRecoveryKind.MULTIVARIATE_LINEAR,
                    involved_features=names,
                    formula="y ≈ X @ w + b (recuperabilidade linear multivariada same-row)",
                    recoverable_r2=r2_ols,
                    max_abs_error=max_err_ols,
                )
            )

    return tuple(findings), round(float(min(1.0, max(0.0, max_r2_observed))), 6)


def audit_circular_feature_ablation(
    *,
    feature_names: Sequence[str],
    circular_ablations: Sequence[CircularAblationRecord],
    required_circular_features: Sequence[str] = DEFAULT_CIRCULAR_SDLC_FEATURES,
    candidate_feature_names: Sequence[str] | None = None,
    min_ablated_metric: float | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], bool]:
    """Valida ablação obrigatória de features circulares SDLC (`tr_log_testduration`, `mean_n_steps`, etc.).

    Retorna `(required_features, missing_ablations, extra_reasons, circular_ablation_verified)`.
    """
    normalized_dataset_features = {
        normalize_feature_name(f, field_name="feature_name") for f in feature_names
    }
    base_required = (
        tuple(required_circular_features)
        if required_circular_features
        else DEFAULT_CIRCULAR_SDLC_FEATURES
    )
    required_set: set[str] = {
        normalize_feature_name(f, field_name="required_circular_feature") for f in base_required
    }
    # Sempre exige ablação se qualquer feature circular canônica estiver presente no dataset.
    for canonical_circular in DEFAULT_CIRCULAR_SDLC_FEATURES:
        if canonical_circular in normalized_dataset_features:
            required_set.add(canonical_circular)

    ablations_by_feature: dict[str, CircularAblationRecord] = {}
    for record in circular_ablations:
        if not isinstance(record, CircularAblationRecord):
            raise PrestoLeakageGateError(
                "circular_ablations deve conter apenas instâncias de CircularAblationRecord.",
                reason="invalid_circular_ablation_record",
            )
        record.to_canonical_dict()
        norm_name = normalize_feature_name(record.feature_name, field_name="feature_name")
        if norm_name in ablations_by_feature:
            raise PrestoLeakageGateError(
                f"Registro de ablação circular duplicado para feature {norm_name!r}.",
                reason="duplicate_circular_ablation_record",
            )
        ablations_by_feature[norm_name] = record

    min_floor = (
        None
        if min_ablated_metric is None
        else _require_finite_float(min_ablated_metric, "min_ablated_metric")
    )

    missing_ablations: list[str] = []
    extra_reasons: list[str] = []
    retained_features: set[str] = set()

    for feat in sorted(required_set):
        ablation = ablations_by_feature.get(feat)
        if ablation is None:
            missing_ablations.append(feat)
            continue
        if not ablation.ablation_applied_to_candidate:
            retained_features.add(feat)
        if min_floor is not None and ablation.higher_is_better:
            if ablation.ablated_metric + 1e-12 < min_floor:
                extra_reasons.append(f"presto_ablated_metric_below_floor:{feat}")

    if candidate_feature_names is not None:
        if isinstance(candidate_feature_names, (str, bytes)) or not isinstance(
            candidate_feature_names, Sequence
        ):
            raise PrestoLeakageGateError(
                "candidate_feature_names deve ser sequência de strings.",
                reason="invalid_candidate_feature_names",
            )
        normalized_candidate = {
            normalize_feature_name(f, field_name="candidate_feature_name")
            for f in candidate_feature_names
        }
        for feat in sorted(required_set & normalized_candidate):
            retained_features.add(feat)

    if retained_features:
        extra_reasons.append("presto_circular_feature_retained_in_candidate")

    verified = len(missing_ablations) == 0 and len(extra_reasons) == 0
    return (
        tuple(sorted(required_set)),
        tuple(missing_ablations),
        tuple(dict.fromkeys(extra_reasons)),
        verified,
    )


class DefaultPrestoLeakageAuditor:
    """Auditor determinístico fail-closed PRESTO (same-row + ablação circular SDLC)."""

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
        """Executa auditoria algébrica same-row e verificação de ablação circular obrigatória."""
        findings, observed_max_r2 = audit_same_row_algebraic_recoverability(
            feature_names=feature_names,
            rows=rows,
            targets=targets,
            max_recoverable_r2=max_recoverable_r2,
            rel_tol=rel_tol,
            abs_tol=abs_tol,
        )
        required_feats, missing_ablations, ablation_extra_reasons, ablation_verified = (
            audit_circular_feature_ablation(
                feature_names=feature_names,
                circular_ablations=circular_ablations,
                required_circular_features=required_circular_features,
                candidate_feature_names=candidate_feature_names,
                min_ablated_metric=min_ablated_metric,
            )
        )

        reasons: list[str] = []
        if findings:
            reasons.append("presto_same_row_leakage_detected")
            for finding in findings:
                tag = f"presto_same_row_{finding.kind.value.lower()}"
                if tag not in reasons:
                    reasons.append(tag)
        if missing_ablations:
            reasons.append("presto_missing_circular_ablation")
            for feat in missing_ablations:
                reasons.append(f"presto_missing_circular_ablation:{feat}")
        for reason in ablation_extra_reasons:
            if reason not in reasons:
                reasons.append(reason)

        if not reasons:
            status = PrestoVerdictStatus.PASS
            passed = True
        elif findings:
            status = PrestoVerdictStatus.REJECTED_SAME_ROW_LEAKAGE
            passed = False
        elif missing_ablations:
            status = PrestoVerdictStatus.REJECTED_MISSING_CIRCULAR_ABLATION
            passed = False
        else:
            status = PrestoVerdictStatus.REJECTED_CIRCULAR_FEATURE_DEPENDENCE
            passed = False

        return PrestoAuditReceipt(
            passed=passed,
            status=status,
            reasons=tuple(reasons),
            audited_row_count=len(rows),
            audited_feature_names=tuple(
                _require_non_empty_str(name, "feature_name") for name in feature_names
            ),
            same_row_findings=findings,
            required_circular_features=required_feats,
            circular_ablations=tuple(circular_ablations),
            missing_circular_ablations=missing_ablations,
            max_recoverable_r2=observed_max_r2,
            circular_ablation_verified=ablation_verified,
        ).verify_fail_closed()

    def audit_payload(
        self,
        payload: Mapping[str, Any],
        *,
        required_circular_features: Sequence[str] = (),
        max_recoverable_r2: float | None = None,
    ) -> PrestoAuditReceipt:
        """Valida em modo fail-closed um payload JSON estruturado e emite `PrestoAuditReceipt`."""
        if not isinstance(payload, Mapping):
            raise PrestoLeakageGateError(
                "Payload de auditoria PRESTO deve ser um objeto JSON válido.",
                reason="invalid_presto_audit_payload",
            )
        unknown_keys = sorted(set(payload.keys()) - _ALLOWED_PRESTO_PAYLOAD_FIELDS)
        if unknown_keys:
            raise PrestoLeakageGateError(
                f"Campos desconhecidos no payload de auditoria PRESTO: {', '.join(unknown_keys)}.",
                reason="unknown_presto_audit_fields",
            )

        raw_feature_names = payload.get("feature_names")
        raw_rows = payload.get("rows")
        raw_targets = payload.get("targets")
        if raw_feature_names is None or raw_rows is None or raw_targets is None:
            raise PrestoLeakageGateError(
                "Payload de auditoria PRESTO exige 'feature_names', 'rows' e 'targets'.",
                reason="missing_presto_dataset_fields",
            )

        raw_ablations = payload.get("circular_ablations", [])
        if isinstance(raw_ablations, (str, bytes)) or not isinstance(raw_ablations, list):
            raise PrestoLeakageGateError(
                "Campo 'circular_ablations' deve ser lista de objetos JSON.",
                reason="invalid_circular_ablations",
            )
        parsed_ablations: list[CircularAblationRecord] = []
        for idx, item in enumerate(raw_ablations):
            if not isinstance(item, Mapping):
                raise PrestoLeakageGateError(
                    f"circular_ablations[{idx}] deve ser um objeto JSON.",
                    reason="invalid_circular_ablation_item",
                )
            unknown_item_keys = sorted(set(item.keys()) - _ALLOWED_CIRCULAR_ABLATION_FIELDS)
            if unknown_item_keys:
                raise PrestoLeakageGateError(
                    f"Campos desconhecidos em circular_ablations[{idx}]: "
                    f"{', '.join(unknown_item_keys)}.",
                    reason="unknown_circular_ablation_fields",
                )
            parsed_ablations.append(
                CircularAblationRecord(
                    feature_name=item.get("feature_name", ""),
                    metric_name=item.get("metric_name", ""),
                    baseline_metric=item.get("baseline_metric"),
                    ablated_metric=item.get("ablated_metric"),
                    ablation_applied_to_candidate=item.get("ablation_applied_to_candidate", True),
                    higher_is_better=item.get("higher_is_better", True),
                )
            )

        raw_required = payload.get("required_circular_features")
        if raw_required is not None and (
            isinstance(raw_required, (str, bytes)) or not isinstance(raw_required, list)
        ):
            raise PrestoLeakageGateError(
                "Campo 'required_circular_features' deve ser lista de strings.",
                reason="invalid_required_circular_features",
            )
        merged_required: list[str] = []
        for seq in (required_circular_features, raw_required or ()):
            for feat in seq:
                norm = normalize_feature_name(feat, field_name="required_circular_features")
                if norm not in merged_required:
                    merged_required.append(norm)
        effective_required = (
            tuple(merged_required) if merged_required else DEFAULT_CIRCULAR_SDLC_FEATURES
        )

        payload_r2 = payload.get("max_recoverable_r2")
        if max_recoverable_r2 is not None and payload_r2 is not None:
            effective_r2 = min(
                _require_finite_float(
                    max_recoverable_r2, "max_recoverable_r2", min_value=0.0, max_value=1.0
                ),
                _require_finite_float(
                    payload_r2, "max_recoverable_r2", min_value=0.0, max_value=1.0
                ),
            )
        elif max_recoverable_r2 is not None:
            effective_r2 = max_recoverable_r2
        elif payload_r2 is not None:
            effective_r2 = payload_r2
        else:
            effective_r2 = DEFAULT_MAX_RECOVERABLE_R2

        return self.audit_dataset_and_ablation(
            feature_names=raw_feature_names,
            rows=raw_rows,
            targets=raw_targets,
            circular_ablations=parsed_ablations,
            required_circular_features=effective_required,
            candidate_feature_names=payload.get("candidate_feature_names"),
            max_recoverable_r2=effective_r2,
            rel_tol=payload.get("rel_tol", DEFAULT_ALGEBRAIC_REL_TOL),
            abs_tol=payload.get("abs_tol", DEFAULT_ALGEBRAIC_ABS_TOL),
            min_ablated_metric=payload.get("min_ablated_metric"),
        )


def audit_presto_sdlc_payload(
    payload: Mapping[str, Any],
    *,
    required_circular_features: Sequence[str] = (),
    max_recoverable_r2: float | None = None,
) -> PrestoAuditReceipt:
    """Atalho determinístico para auditar payload JSON PRESTO SDLC via `DefaultPrestoLeakageAuditor`."""
    return DefaultPrestoLeakageAuditor().audit_payload(
        payload,
        required_circular_features=required_circular_features,
        max_recoverable_r2=max_recoverable_r2,
    )


__all__ = [
    "DEFAULT_ALGEBRAIC_ABS_TOL",
    "DEFAULT_ALGEBRAIC_REL_TOL",
    "DEFAULT_CIRCULAR_SDLC_FEATURES",
    "DEFAULT_MAX_RECOVERABLE_R2",
    "MIN_AUDIT_ROWS",
    "PRESTO_GATE_INVARIANT",
    "PRESTO_GATE_SCHEMA_VERSION",
    "REASON_NUMPY_UNAVAILABLE",
    "CircularAblationRecord",
    "DefaultPrestoLeakageAuditor",
    "PrestoAuditReceipt",
    "PrestoLeakageAuditor",
    "PrestoLeakageGateError",
    "PrestoLeakageVerdict",
    "PrestoVerdictStatus",
    "SameRowLeakageFinding",
    "SameRowRecoveryKind",
    "audit_circular_feature_ablation",
    "audit_presto_sdlc_payload",
    "audit_same_row_algebraic_recoverability",
    "normalize_feature_name",
]
