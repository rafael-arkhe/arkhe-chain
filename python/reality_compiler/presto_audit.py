"""Contrato e auditor fail-closed PRESTO para anti-vazamento algébrico same-row e ablação circular.

Extensão 100% stdlib-only acoplada a ``reality_compiler`` (reutilizando
``HoldoutLeakageError`` e ``CircularVerificationError`` de
``reality_compiler.evaluation_revision``), sem dependências externas.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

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


def _canonical_sha256(payload: Any) -> str:
    """Calcula digest SHA-256 determinístico sobre JSON canônico sem NaN/Inf."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _normalize_feature_name(name: str) -> str:
    """Normaliza identificador de feature para comparação case-insensitive determinística."""
    return name.strip().casefold()


def _is_finite_number(value: Any) -> bool:
    """Retorna True se o valor for int/float finito (excluindo bool, None, NaN e Inf)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _fit_ols_mgs(
    x_columns: Sequence[Sequence[float]],
    y_values: Sequence[float],
) -> tuple[float, float, int] | None:
    """Calcula projeção OLS via Modified Gram-Schmidt em stdlib pura com suporte a colinearidade.

    Retorna ``(r2_score, max_abs_error, active_rank)`` ou ``None`` se o problema for
    subdeterminado (``len(y_values) <= active_rank``) ou se o alvo tiver variância nula.
    """
    n = len(y_values)
    if n < 3:
        return None

    y_mean = sum(y_values) / n
    ss_tot = sum((y - y_mean) ** 2 for y in y_values)
    if ss_tot <= 1e-18:
        return None

    # Base ortonormal começando pelo intercepto constante 1 / sqrt(n)
    inv_sqrt_n = 1.0 / math.sqrt(n)
    q_basis: list[list[float]] = [[inv_sqrt_n] * n]

    for col in x_columns:
        mean_c = sum(col) / n
        centered = [v - mean_c for v in col]
        col_norm = math.sqrt(sum(v * v for v in centered))
        if col_norm <= 1e-12:
            continue
        vec = [v / col_norm for v in centered]
        # Ortogonalização Modified Gram-Schmidt contra a base atual
        for q in q_basis:
            proj = sum(q[i] * vec[i] for i in range(n))
            for i in range(n):
                vec[i] -= proj * q[i]
        rem_norm = math.sqrt(sum(v * v for v in vec))
        if rem_norm <= 1e-10:
            # Coluna linearmente dependente de features anteriores (colinearidade pura)
            continue
        q_basis.append([v / rem_norm for v in vec])

    active_rank = len(q_basis)
    if active_rank <= 1 or n <= active_rank:
        return None

    # Projeção direta: y_hat = sum_k (q_k . y) * q_k
    y_hat = [0.0] * n
    for q in q_basis:
        coeff = sum(q[i] * y_values[i] for i in range(n))
        for i in range(n):
            y_hat[i] += coeff * q[i]

    ss_res = sum((y_values[i] - y_hat[i]) ** 2 for i in range(n))
    max_abs_error = max(abs(y_values[i] - y_hat[i]) for i in range(n))
    r2_score = 1.0 - (ss_res / ss_tot)
    return r2_score, max_abs_error, active_rank


def _check_pairwise_algebraic_identity(
    feat_a: str,
    vals_a: Sequence[float],
    feat_b: str,
    vals_b: Sequence[float],
    y_vals: Sequence[float],
    *,
    target_name: str,
    tolerance: float,
) -> SameRowLeakageFinding | None:
    """Verifica identidades algébricas exatas na mesma linha entre um par de features e o alvo."""
    n = len(y_vals)
    y_scale = max(1.0, max(abs(y) for y in y_vals))
    scaled_tol = tolerance * y_scale

    candidates: list[tuple[str, list[float] | None]] = [
        (f"{feat_a} + {feat_b}", [vals_a[i] + vals_b[i] for i in range(n)]),
        (f"{feat_a} - {feat_b}", [vals_a[i] - vals_b[i] for i in range(n)]),
        (f"{feat_b} - {feat_a}", [vals_b[i] - vals_a[i] for i in range(n)]),
        (f"{feat_a} * (1 + {feat_b})", [vals_a[i] * (1.0 + vals_b[i]) for i in range(n)]),
        (f"{feat_b} * (1 + {feat_a})", [vals_b[i] * (1.0 + vals_a[i]) for i in range(n)]),
        (f"{feat_a} * {feat_b}", [vals_a[i] * vals_b[i] for i in range(n)]),
    ]

    if all(abs(1.0 + vals_b[i]) > 1e-12 for i in range(n)):
        candidates.append(
            (f"{feat_a} / (1 + {feat_b})", [vals_a[i] / (1.0 + vals_b[i]) for i in range(n)])
        )
    if all(abs(1.0 + vals_a[i]) > 1e-12 for i in range(n)):
        candidates.append(
            (f"{feat_b} / (1 + {feat_a})", [vals_b[i] / (1.0 + vals_a[i]) for i in range(n)])
        )
    if all(abs(vals_b[i]) > 1e-12 for i in range(n)):
        candidates.append((f"{feat_a} / {feat_b}", [vals_a[i] / vals_b[i] for i in range(n)]))
    if all(abs(vals_a[i]) > 1e-12 for i in range(n)):
        candidates.append((f"{feat_b} / {feat_a}", [vals_b[i] / vals_a[i] for i in range(n)]))

    for formula, preds in candidates:
        if preds is None:
            continue
        max_err = max(abs(preds[i] - y_vals[i]) for i in range(n))
        if max_err <= scaled_tol:
            return SameRowLeakageFinding(
                feature_names=(feat_a, feat_b),
                target_name=target_name,
                detection_method="pairwise_algebraic_reconstruction",
                formula_hint=f"{target_name} == {formula}",
                max_abs_error=max_err,
                r2_score=1.0,
                row_count=n,
            )
    return None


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
        if not math.isfinite(r2_threshold) or not (0.0 < r2_threshold <= 1.0):
            raise ValueError("`r2_threshold` deve ser um float finito em (0, 1].")
        if not math.isfinite(residual_tolerance) or residual_tolerance <= 0.0:
            raise ValueError("`residual_tolerance` deve ser um float finito > 0.")
        if min_valid_rows < 3:
            raise ValueError("`min_valid_rows` deve ser >= 3.")
        self.r2_threshold = float(r2_threshold)
        self.residual_tolerance = float(residual_tolerance)
        self.min_valid_rows = int(min_valid_rows)
        self.circular_proxies = tuple(circular_proxies)

    def _audit_transform_specs(
        self,
        transform_specs: Sequence[FeatureTransformSpec],
        *,
        target_name: str,
        active_features: set[str],
    ) -> list[SameRowLeakageFinding]:
        """Rejeita transformações derivadas do alvo sem `shift_periods >= 1`."""
        findings: list[SameRowLeakageFinding] = []
        norm_target = _normalize_feature_name(target_name)
        for spec in transform_specs:
            if active_features and spec.feature_name not in active_features:
                continue
            op = spec.operation.strip().casefold()
            derived_from_target = (
                spec.uses_target or _normalize_feature_name(spec.source_column) == norm_target
            )
            if derived_from_target and op in TARGET_DERIVED_OPERATIONS and spec.shift_periods < 1:
                findings.append(
                    SameRowLeakageFinding(
                        feature_names=(spec.feature_name,),
                        target_name=target_name,
                        detection_method="transform_spec_unshifted",
                        formula_hint=(
                            f"{spec.feature_name} = {op}({spec.source_column}) "
                            f"com shift_periods={spec.shift_periods} (< 1)"
                        ),
                        max_abs_error=0.0,
                        r2_score=None,
                        row_count=0,
                    )
                )
        return findings

    def audit_same_row_leakage(
        self,
        rows: Sequence[Mapping[str, float | int | None]],
        *,
        target_name: str,
        feature_names: Sequence[str] | None = None,
        transform_specs: Sequence[FeatureTransformSpec] = (),
        fail_closed: bool = True,
    ) -> tuple[SameRowLeakageFinding, ...]:
        """Audita recuperabilidade algébrica do alvo na mesma linha (`t`) em modo fail-closed."""
        if not isinstance(target_name, str) or not target_name.strip():
            raise AlgebraicLeakageError(
                "FAIL_CLOSED: `target_name` ausente ou vazio na auditoria PRESTO same-row."
            )
        if not rows:
            raise AlgebraicLeakageError(
                "FAIL_CLOSED: conjunto de linhas vazio na auditoria PRESTO same-row."
            )

        # Validação fail-closed da coluna alvo em todas as linhas
        for idx, row in enumerate(rows):
            if target_name not in row:
                raise AlgebraicLeakageError(
                    f"FAIL_CLOSED: coluna alvo '{target_name}' ausente na linha {idx}."
                )
            target_val = row[target_name]
            if not _is_finite_number(target_val):
                raise AlgebraicLeakageError(
                    f"FAIL_CLOSED: valor não finito ou inválido na coluna alvo "
                    f"'{target_name}' (linha {idx}): {target_val!r}."
                )

        if feature_names is None:
            inferred: list[str] = []
            seen: set[str] = set()
            for row in rows:
                for key in row:
                    if key != target_name and key not in seen:
                        seen.add(key)
                        inferred.append(key)
            resolved_features = tuple(inferred)
        else:
            resolved_features = tuple(dict.fromkeys(feature_names))

        if not resolved_features:
            raise AlgebraicLeakageError(
                "FAIL_CLOSED: nenhuma feature informada para auditoria PRESTO same-row."
            )

        # Rejeita valores não finitos (NaN/Inf) em features; `None` de warm-up de lag é tolerado
        for idx, row in enumerate(rows):
            for feat in resolved_features:
                if feat not in row:
                    continue
                val = row[feat]
                if val is not None and not _is_finite_number(val):
                    raise AlgebraicLeakageError(
                        f"FAIL_CLOSED: feature '{feat}' contém valor não finito na linha {idx}: {val!r}."
                    )

        findings: list[SameRowLeakageFinding] = []
        findings.extend(
            self._audit_transform_specs(
                transform_specs,
                target_name=target_name,
                active_features=set(resolved_features),
            )
        )

        # Filtra linhas em que todas as features auditadas são finitas (descartando warm-up None)
        valid_rows: list[Mapping[str, float | int | None]] = [
            row
            for row in rows
            if all(
                feat in row and row[feat] is not None and _is_finite_number(row[feat])
                for feat in resolved_features
            )
        ]

        if len(valid_rows) < self.min_valid_rows:
            if findings and fail_closed:
                raise AlgebraicLeakageError(
                    "FAIL_CLOSED: vazamento algébrico same-row detectado na especificação "
                    f"de transformações ({len(findings)} achado(s)).",
                    findings=tuple(findings),
                )
            raise AlgebraicLeakageError(
                f"FAIL_CLOSED: linhas válidas insuficientes ({len(valid_rows)} < "
                f"{self.min_valid_rows}) para auditar recuperabilidade algébrica same-row."
            )

        y_vals = [float(row[target_name]) for row in valid_rows]  # type: ignore[arg-type]
        col_data: dict[str, list[float]] = {
            feat: [float(row[feat]) for row in valid_rows]  # type: ignore[arg-type]
            for feat in resolved_features
        }
        y_scale = max(1.0, max(abs(y) for y in y_vals))
        scaled_tol = self.residual_tolerance * y_scale

        # 1. Reconstrução exata univariada (cópia/escala/afim direta do alvo)
        for feat in resolved_features:
            ols_single = _fit_ols_mgs([col_data[feat]], y_vals)
            if ols_single is not None:
                r2_val, max_err, _ = ols_single
                if r2_val >= self.r2_threshold and max_err <= scaled_tol:
                    findings.append(
                        SameRowLeakageFinding(
                            feature_names=(feat,),
                            target_name=target_name,
                            detection_method="single_feature_affine_reconstruction",
                            formula_hint=f"{target_name} ~= a * {feat} + b",
                            max_abs_error=max_err,
                            r2_score=r2_val,
                            row_count=len(valid_rows),
                        )
                    )

        # 2. Reconstrução algébrica par-a-par (cobre lag_k + diff_k e lag_k * (1 + pct_change_k))
        for i in range(len(resolved_features)):
            for j in range(i + 1, len(resolved_features)):
                feat_a = resolved_features[i]
                feat_b = resolved_features[j]
                pair_finding = _check_pairwise_algebraic_identity(
                    feat_a,
                    col_data[feat_a],
                    feat_b,
                    col_data[feat_b],
                    y_vals,
                    target_name=target_name,
                    tolerance=self.residual_tolerance,
                )
                if pair_finding is not None:
                    findings.append(pair_finding)

        # 3. Reconstrução linear multivariada via OLS (Modified Gram-Schmidt stdlib-only)
        if len(resolved_features) >= 2:
            ols_multi = _fit_ols_mgs([col_data[f] for f in resolved_features], y_vals)
            if ols_multi is not None:
                r2_val, max_err, _ = ols_multi
                if r2_val >= self.r2_threshold and max_err <= scaled_tol:
                    findings.append(
                        SameRowLeakageFinding(
                            feature_names=resolved_features,
                            target_name=target_name,
                            detection_method="linear_ols_reconstruction",
                            formula_hint=(
                                f"{target_name} ~= linear_combination({', '.join(resolved_features)})"
                            ),
                            max_abs_error=max_err,
                            r2_score=r2_val,
                            row_count=len(valid_rows),
                        )
                    )

        result = tuple(findings)
        if result and fail_closed:
            summary = "; ".join(f"{f.detection_method}: {f.formula_hint}" for f in result[:3])
            raise AlgebraicLeakageError(
                f"FAIL_CLOSED: recuperabilidade algébrica same-row detectada para "
                f"'{target_name}' ({len(result)} achado(s)): {summary}",
                findings=result,
            )
        return result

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
        """Exige ablação explícita de proxies circulares e emite relatório determinístico SHA-256."""
        if not isinstance(metric_name, str) or not metric_name.strip():
            raise CircularVerificationError(
                "FAIL_CLOSED: `metric_name` ausente ou vazio na auditoria de ablação circular."
            )
        if not _is_finite_number(metric_with_proxies):
            raise CircularVerificationError(
                f"FAIL_CLOSED: `metric_with_proxies` inválido ou não finito: {metric_with_proxies!r}."
            )
        if max_allowed_metric_drop is not None and (
            not _is_finite_number(max_allowed_metric_drop) or float(max_allowed_metric_drop) < 0.0
        ):
            raise CircularVerificationError(
                "FAIL_CLOSED: `max_allowed_metric_drop` deve ser finito e >= 0."
            )

        catalog_norm = {
            _normalize_feature_name(p)
            for p in (*self.circular_proxies, *manifest_circular_proxies)
            if isinstance(p, str) and p.strip()
        }
        detected = tuple(
            dict.fromkeys(
                feat
                for feat in feature_names
                if isinstance(feat, str) and _normalize_feature_name(feat) in catalog_norm
            )
        )
        norm_ablated = {
            _normalize_feature_name(feat)
            for feat in ablated_features
            if isinstance(feat, str) and feat.strip()
        }

        if not detected:
            base_metric = float(metric_with_proxies)
            payload = {
                "metric_name": metric_name.strip(),
                "detected_circular_proxies": [],
                "ablated_features": [],
                "metric_with_proxies": round(base_metric, 12),
                "metric_without_proxies": round(base_metric, 12),
                "metric_delta": 0.0,
                "ablation_completed": True,
                "tautological_dominance_detected": False,
            }
            return CircularAblationReport(
                metric_name=metric_name.strip(),
                detected_circular_proxies=(),
                ablated_features=(),
                metric_with_proxies=base_metric,
                metric_without_proxies=base_metric,
                metric_delta=0.0,
                ablation_completed=True,
                tautological_dominance_detected=False,
                report_sha256=_canonical_sha256(payload),
            )

        if metric_without_proxies is None or not _is_finite_number(metric_without_proxies):
            raise CircularVerificationError(
                "FAIL_CLOSED: proxies circulares tautológicos detectados "
                f"({', '.join(detected)}) sem ablação explícita registrada "
                "(`metric_without_proxies` ausente ou não finito)."
            )

        missing_from_ablation = tuple(
            feat for feat in detected if _normalize_feature_name(feat) not in norm_ablated
        )
        if missing_from_ablation:
            raise CircularVerificationError(
                "FAIL_CLOSED: ablação circular incompleta; proxies tautológicos não "
                f"removidos na rodada de ablação: {', '.join(missing_from_ablation)}."
            )

        with_val = float(metric_with_proxies)
        without_val = float(metric_without_proxies)
        metric_delta = with_val - without_val
        dominance_detected = max_allowed_metric_drop is not None and abs(metric_delta) > float(
            max_allowed_metric_drop
        )
        if dominance_detected:
            raise CircularVerificationError(
                "FAIL_CLOSED: dominância tautológica detectada após ablação de proxies "
                f"circulares ({', '.join(detected)}): |delta({metric_name.strip()})|="
                f"{abs(metric_delta):.6f} excede limite {float(max_allowed_metric_drop):.6f}."
            )

        ablated_tuple = tuple(dict.fromkeys(ablated_features))
        payload = {
            "metric_name": metric_name.strip(),
            "detected_circular_proxies": list(detected),
            "ablated_features": list(ablated_tuple),
            "metric_with_proxies": round(with_val, 12),
            "metric_without_proxies": round(without_val, 12),
            "metric_delta": round(metric_delta, 12),
            "ablation_completed": True,
            "tautological_dominance_detected": False,
        }
        return CircularAblationReport(
            metric_name=metric_name.strip(),
            detected_circular_proxies=detected,
            ablated_features=ablated_tuple,
            metric_with_proxies=with_val,
            metric_without_proxies=without_val,
            metric_delta=metric_delta,
            ablation_completed=True,
            tautological_dominance_detected=False,
            report_sha256=_canonical_sha256(payload),
        )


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
