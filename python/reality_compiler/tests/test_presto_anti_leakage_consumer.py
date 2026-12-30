"""Testes consumidores fail-closed para o auditor PRESTO anti-vazamento e ablação circular.

Reproduz o bug clássico de ``add_lag_features()`` com ``diff_k``/``pct_change_k`` não
deslocados (recuperabilidade algébrica na mesma linha ``t``) e a rejeição fail-closed de
proxies circulares tautológicos (``tr_log_testduration``, ``mean_n_steps`` e lista de
manifesto) sem ablação explícita registrada.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.evaluation_revision import (  # noqa: E402
    CircularVerificationError,
    HoldoutLeakageError,
)
from reality_compiler.presto_audit import (  # noqa: E402
    DEFAULT_CIRCULAR_PROXIES,
    AlgebraicLeakageError,
    CircularAblationReport,
    FeatureTransformSpec,
    PrestoAntiLeakageAuditor,
    PrestoAntiLeakageAuditorProtocol,
    SameRowLeakageFinding,
)


def _add_lag_features_series(
    values: list[float],
    *,
    lags: tuple[int, ...] = (1, 2),
    shift_derived: int = 0,
) -> list[dict[str, float | None]]:
    """Reproduz ``add_lag_features()`` com opção de deslocamento seguro (`shift_derived >= 1`).

    Quando ``shift_derived == 0`` (bug PRESTO), ``diff_k`` = ``y[t] - y[t-k]`` e
    ``pct_change_k`` = ``(y[t] - y[t-k]) / y[t-k]``, permitindo reconstruir ``y[t]``
    algebricamente na mesma linha ``t`` a partir de ``lag_k``.
    """
    rows: list[dict[str, float | None]] = []
    for idx, y_val in enumerate(values):
        row: dict[str, float | None] = {"target": y_val}
        for k in lags:
            row[f"lag_{k}"] = values[idx - k] if idx - k >= 0 else None
            base_idx = idx - shift_derived
            prev_idx = base_idx - k
            if base_idx >= 0 and prev_idx >= 0:
                diff_val = values[base_idx] - values[prev_idx]
                pct_val = diff_val / values[prev_idx]
            else:
                diff_val = None
                pct_val = None
            row[f"diff_{k}"] = diff_val
            row[f"pct_change_{k}"] = pct_val
        rows.append(row)
    return rows


def test_presto_auditor_implements_protocol_and_error_hierarchy() -> None:
    """Contrato estrutural: protocolo verificável em runtime e hierarquia de exceções."""
    auditor = PrestoAntiLeakageAuditor()
    assert isinstance(auditor, PrestoAntiLeakageAuditorProtocol)
    assert issubclass(AlgebraicLeakageError, HoldoutLeakageError)
    assert "tr_log_testduration" in DEFAULT_CIRCULAR_PROXIES
    assert "mean_n_steps" in DEFAULT_CIRCULAR_PROXIES


def test_same_row_algebraic_leakage_blocks_unshifted_diff_and_pct_change() -> None:
    """Rejeita fail-closed `diff_k` e `pct_change_k` não deslocados (`shift=0`) e aprova `shift>=1`."""
    auditor = PrestoAntiLeakageAuditor()
    series = [10.0, 12.5, 11.2, 15.8, 14.1, 19.3, 18.0, 23.7, 21.4, 27.9]

    # Caso 1: add_lag_features() com diff_1 não deslocado (y_t = lag_1 + diff_1)
    leaky_diff_rows = _add_lag_features_series(series, lags=(1,), shift_derived=0)
    with pytest.raises(AlgebraicLeakageError) as diff_exc:
        auditor.audit_same_row_leakage(
            leaky_diff_rows,
            target_name="target",
            feature_names=("lag_1", "diff_1"),
        )
    assert isinstance(diff_exc.value, HoldoutLeakageError)
    assert len(diff_exc.value.findings) >= 1
    assert any(
        isinstance(f, SameRowLeakageFinding) and "diff_1" in f.feature_names
        for f in diff_exc.value.findings
    )

    # Caso 2: add_lag_features() com pct_change_1 não deslocado (y_t = lag_1 * (1 + pct_change_1))
    with pytest.raises(AlgebraicLeakageError) as pct_exc:
        auditor.audit_same_row_leakage(
            leaky_diff_rows,
            target_name="target",
            feature_names=("lag_1", "pct_change_1"),
        )
    assert len(pct_exc.value.findings) >= 1
    assert any(
        "pct_change_1" in f.feature_names and "lag_1" in f.feature_names
        for f in pct_exc.value.findings
    )

    # Caso 3: especificação declarativa sem shift >= 1 é bloqueada mesmo sem coluna lag_k presente
    unshifted_specs = (
        FeatureTransformSpec(
            feature_name="diff_1",
            operation="diff",
            source_column="target",
            shift_periods=0,
            uses_target=True,
        ),
        FeatureTransformSpec(
            feature_name="pct_change_1",
            operation="pct_change",
            source_column="target",
            shift_periods=0,
            uses_target=True,
        ),
    )
    with pytest.raises(AlgebraicLeakageError) as spec_exc:
        auditor.audit_same_row_leakage(
            leaky_diff_rows,
            target_name="target",
            feature_names=("diff_1", "pct_change_1"),
            transform_specs=unshifted_specs,
        )
    assert any(f.detection_method == "transform_spec_unshifted" for f in spec_exc.value.findings)

    # Caso 4 (positivo): quando diff_1 e pct_change_1 têm shift >= 1, não há vazamento same-row
    safe_rows = _add_lag_features_series(series, lags=(1, 2), shift_derived=1)
    safe_specs = (
        FeatureTransformSpec(
            feature_name="lag_1",
            operation="lag",
            source_column="target",
            shift_periods=1,
            uses_target=True,
        ),
        FeatureTransformSpec(
            feature_name="diff_1",
            operation="diff",
            source_column="target",
            shift_periods=1,
            uses_target=True,
        ),
        FeatureTransformSpec(
            feature_name="pct_change_1",
            operation="pct_change",
            source_column="target",
            shift_periods=1,
            uses_target=True,
        ),
    )
    findings = auditor.audit_same_row_leakage(
        safe_rows,
        target_name="target",
        feature_names=("lag_1", "diff_1", "pct_change_1"),
        transform_specs=safe_specs,
    )
    assert findings == ()


def test_same_row_linear_ols_reconstruction_blocks_multivariate_leakage() -> None:
    """Detecta reconstrução linear exata do alvo por combinação multivariada na mesma linha."""
    auditor = PrestoAntiLeakageAuditor()
    rows = [
        {"f1": 1.0, "f2": 2.0, "noise": 0.4, "target": 2.0 * 1.0 - 3.0 * 2.0 + 5.0},
        {"f1": 2.5, "f2": -1.0, "noise": 1.7, "target": 2.0 * 2.5 - 3.0 * (-1.0) + 5.0},
        {"f1": -3.0, "f2": 4.2, "noise": -0.9, "target": 2.0 * (-3.0) - 3.0 * 4.2 + 5.0},
        {"f1": 4.1, "f2": 0.5, "noise": 2.3, "target": 2.0 * 4.1 - 3.0 * 0.5 + 5.0},
        {"f1": 0.2, "f2": -2.7, "noise": -1.1, "target": 2.0 * 0.2 - 3.0 * (-2.7) + 5.0},
        {"f1": 5.5, "f2": 3.1, "noise": 0.8, "target": 2.0 * 5.5 - 3.0 * 3.1 + 5.0},
    ]

    with pytest.raises(AlgebraicLeakageError) as exc:
        auditor.audit_same_row_leakage(rows, target_name="target")

    assert any(f.detection_method == "linear_ols_reconstruction" for f in exc.value.findings)
    assert any(f.r2_score is not None and f.r2_score >= 0.999999 for f in exc.value.findings)


def test_circular_feature_ablation_rejects_tautological_proxies() -> None:
    """Rejeita proxies tautológicos sem ablação explícita ou com dominância circular e emite relatório."""
    auditor = PrestoAntiLeakageAuditor()
    features_with_proxies = (
        "cpu_cores",
        "tr_log_testduration",
        "mean_n_steps",
        "queue_depth",
    )

    # Negativo 1: proxies circulares presentes sem ablação executada -> CircularVerificationError
    with pytest.raises(CircularVerificationError):
        auditor.audit_circular_feature_ablation(
            feature_names=features_with_proxies,
            metric_name="r2",
            metric_with_proxies=0.96,
            metric_without_proxies=None,
        )

    # Negativo 2: ablação parcial que omite `mean_n_steps` -> CircularVerificationError
    with pytest.raises(CircularVerificationError):
        auditor.audit_circular_feature_ablation(
            feature_names=features_with_proxies,
            metric_name="r2",
            metric_with_proxies=0.96,
            metric_without_proxies=0.81,
            ablated_features=("tr_log_testduration",),
        )

    # Negativo 3: proxy customizado declarado no manifesto sem ablação -> CircularVerificationError
    with pytest.raises(CircularVerificationError):
        auditor.audit_circular_feature_ablation(
            feature_names=("cpu_cores", "custom_elapsed_oracle"),
            metric_name="r2",
            metric_with_proxies=0.94,
            metric_without_proxies=None,
            manifest_circular_proxies=("custom_elapsed_oracle",),
        )

    # Negativo 4: ablação demonstra colapso tautológico acima do limite permitido -> CircularVerificationError
    with pytest.raises(CircularVerificationError):
        auditor.audit_circular_feature_ablation(
            feature_names=features_with_proxies,
            metric_name="r2",
            metric_with_proxies=0.96,
            metric_without_proxies=0.31,
            ablated_features=("tr_log_testduration", "mean_n_steps"),
            max_allowed_metric_drop=0.20,
        )

    # Positivo 1: ablação explícita completa com delta registrado emite CircularAblationReport determinístico
    report = auditor.audit_circular_feature_ablation(
        feature_names=features_with_proxies,
        metric_name="r2",
        metric_with_proxies=0.88,
        metric_without_proxies=0.84,
        ablated_features=("tr_log_testduration", "mean_n_steps"),
        max_allowed_metric_drop=0.10,
    )
    assert isinstance(report, CircularAblationReport)
    assert report.ablation_completed is True
    assert report.tautological_dominance_detected is False
    assert set(report.detected_circular_proxies) == {"tr_log_testduration", "mean_n_steps"}
    assert report.metric_delta == pytest.approx(0.04, abs=1e-9)
    assert len(report.report_sha256) == 64

    # Positivo 2: conjunto sem proxies circulares produz relatório limpo com delta zero
    clean_report = auditor.audit_circular_feature_ablation(
        feature_names=("cpu_cores", "queue_depth"),
        metric_name="r2",
        metric_with_proxies=0.82,
    )
    assert clean_report.detected_circular_proxies == ()
    assert clean_report.ablation_completed is True
    assert clean_report.metric_delta == 0.0
    assert len(clean_report.report_sha256) == 64


def test_fail_closed_on_empty_or_non_finite_inputs() -> None:
    """Rejeita entradas vazias ou não finitas (NaN/Inf) em modo fail-closed."""
    auditor = PrestoAntiLeakageAuditor()

    with pytest.raises(AlgebraicLeakageError):
        auditor.audit_same_row_leakage([], target_name="target")

    with pytest.raises(AlgebraicLeakageError):
        auditor.audit_same_row_leakage(
            [
                {"lag_1": 1.0, "target": float("nan")},
                {"lag_1": 2.0, "target": 3.0},
                {"lag_1": 3.0, "target": 4.0},
            ],
            target_name="target",
        )

    with pytest.raises(CircularVerificationError):
        auditor.audit_circular_feature_ablation(
            feature_names=("tr_log_testduration",),
            metric_name="r2",
            metric_with_proxies=float("nan"),
            metric_without_proxies=0.5,
            ablated_features=("tr_log_testduration",),
        )
