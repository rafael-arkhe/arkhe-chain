"""Contratos e ajustador determinístico de curvas IsoFLOP e Gate F4.

Implementa em Python puro (sem novas dependências externas) os contratos
imutáveis de entrada/saída e o motor fail-closed para:
- Ajuste determinístico de parábolas IsoFLOP `L(log N)` por degrau da escada
  obrigatória `50M -> 200M -> 500M` (e degraus adicionais opcionais);
- Ajuste de leis de potência log-log para alocação ótima de parâmetros e tokens
  (`N*(C)`, `D*(C)`, `L*(C)`);
- Extrapolação para alvos `1B–8B` (local-first) e `70B+` (frontier) nos regimes
  `COMPUTE_OPTIMAL` e `INFERENCE_OPTIMAL`;
- Emissão automática de `ForecastRecord` F4 congelado acoplado ao
  `ExperimentManifest` F1 e bloqueio fail-closed (Gate F4) de runs-alvo sem a
  escada `50M -> 200M -> 500M`.

Preserva integralmente os invariantes `F0-I02`, `F0-I03`, `F0-I06`, `F0-I07`,
`F0-I08` e `F0-I10`.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.eval_receipt import (
    DEFAULT_ISOFLOP_NUMERIC_TOLERANCE,
    NumericTolerancePolicy,
    VerificationMode,
    normalize_canonical_float,
    sha256_canonical,
    verify_exact_digest,
    verify_numeric_within_tolerance,
)
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
)

ISOFLOP_SCALING_FITTER_VERSION = "arkhe.f4.isoflop-scaling-fitter.v1"
ISOFLOP_EMPIRICAL_REPORT_VERSION = "arkhe.f4.isoflop-empirical-report.v1"

REQUIRED_ISOFLOP_LADDER_SCALES_M: tuple[int, ...] = (50, 200, 500)
TARGET_RUN_LADDER_GATE_MIN_PARAMS: int = 1_000_000_000
FLOPS_PER_PARAM_TOKEN: float = 6.0
DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE: float = 0.05
DEFAULT_ISOFLOP_CONFIDENCE_LEVEL: float = 0.95
DEFAULT_INFERENCE_OVERTRAIN_MULTIPLIER: float = 5.0
DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT: float = 2.0
MIN_POINTS_PER_ISOFLOP_RUNG: int = 3
_MIN_QUADRATIC_CURVATURE: float = 1e-12
_MIN_LOSS_HALF_WIDTH: float = 0.01
_MIN_LOG_LOSS_SE: float = 0.01
_OPTIMUM_BRACKET_MIN_FACTOR: float = 0.2
_OPTIMUM_BRACKET_MAX_FACTOR: float = 5.0


class AllocationRegime(str, Enum):
    """Regime de alocação parâmetros/tokens para o alvo de pré-treinamento."""

    COMPUTE_OPTIMAL = "compute_optimal"
    INFERENCE_OPTIMAL = "inference_optimal"


class IsoFlopGateStatus(str, Enum):
    """Resultado determinístico do Gate F4 de pré-lançamento IsoFLOP."""

    APPROVED_CONDITIONAL = "APPROVED_CONDITIONAL"
    BLOCKED = "BLOCKED"


class IsoFlopScalingError(ExperimentContractError):
    """Erro fail-closed do ajustador IsoFLOP ou do Gate F4."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "isoflop_scaling_violation",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IsoFlopScalingError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.strip()


def _require_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise IsoFlopScalingError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise IsoFlopScalingError(
            f"Campo inteiro '{field_name}' deve ser não negativo: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    strictly_positive: bool = False,
    min_value: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IsoFlopScalingError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise IsoFlopScalingError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if strictly_positive and fval <= 0.0:
        raise IsoFlopScalingError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if min_value is not None and fval < min_value:
        raise IsoFlopScalingError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return normalize_canonical_float(fval, field_name=field_name)


def _z_multiplier(confidence_level: float) -> float:
    lvl = _require_finite_float(confidence_level, "confidence_level", strictly_positive=True)
    if lvl >= 1.0:
        raise IsoFlopScalingError(
            f"confidence_level deve pertencer ao intervalo (0.0, 1.0): {confidence_level!r}.",
            reason="invalid_confidence_level",
            invariant="F0-I10",
        )
    if lvl >= 0.99:
        return 2.576
    if lvl >= 0.95:
        return 1.96
    if lvl >= 0.90:
        return 1.645
    return 1.282


def _format_scale_label(target_params: int, regime: AllocationRegime) -> str:
    if target_params >= 1_000_000_000:
        billions = target_params / 1_000_000_000.0
        scale_str = f"{int(billions)}B" if billions.is_integer() else f"{billions:.2f}B"
    else:
        millions = target_params / 1_000_000.0
        scale_str = f"{int(millions)}M" if millions.is_integer() else f"{millions:.2f}M"
    return f"{scale_str}:{regime.value}"


def compute_isoflop_prediction_error_pct(predicted_loss: float, actual_loss: float) -> float:
    """Calcula `|loss_actual - loss_predicted| / loss_predicted * 100` de forma determinística."""
    pred = _require_finite_float(predicted_loss, "predicted_loss", strictly_positive=True)
    actual = _require_finite_float(actual_loss, "actual_loss", strictly_positive=True)
    return round(abs(actual - pred) / pred * 100.0, 6)


def validate_required_ladder_scales_m(
    present_scales_m: Sequence[int] | set[int] | frozenset[int],
    *,
    required_scales_m: Sequence[int] = REQUIRED_ISOFLOP_LADDER_SCALES_M,
) -> tuple[int, ...]:
    """Valida a cobertura obrigatória dos degraus IsoFLOP (50M -> 200M -> 500M) em fonte única."""
    normalized = {_require_positive_int(scale, "rung_scale_m") for scale in present_scales_m}
    missing = [scale for scale in required_scales_m if scale not in normalized]
    if missing:
        missing_str = ", ".join(f"{s}M" for s in missing)
        raise IsoFlopScalingError(
            "Gate F4 bloqueado: escada IsoFLOP obrigatória 50M -> 200M -> 500M incompleta "
            f"(degraus ausentes: {missing_str}).",
            reason="missing_required_isoflop_ladder_rungs",
            invariant="F0-I03",
        )
    return tuple(sorted(normalized))


def fit_log_log_loss_curve(
    flop_budgets: Sequence[float],
    validation_losses: Sequence[float],
    *,
    target_flop_budget: float,
) -> tuple[float, float, float, float]:
    """Ajusta `log(loss) = intercept + slope * log(C)` e extrapola para `target_flop_budget`."""
    if len(flop_budgets) != len(validation_losses):
        raise IsoFlopScalingError(
            "flop_budgets e validation_losses devem ter o mesmo comprimento.",
            reason="mismatched_isoflop_curve_lengths",
            invariant="F0-I03",
        )
    clean_cs = [
        _require_finite_float(c, "flop_budget", strictly_positive=True) for c in flop_budgets
    ]
    clean_ls = [
        _require_finite_float(loss, "validation_loss", strictly_positive=True)
        for loss in validation_losses
    ]
    target_c = _require_finite_float(
        target_flop_budget, "target_flop_budget", strictly_positive=True
    )
    intercept, slope, _resid_std = _fit_log_log_ols(clean_cs, clean_ls)

    lx = [math.log(c) for c in clean_cs]
    ly = [math.log(loss) for loss in clean_ls]
    y_bar = sum(ly) / float(len(ly))
    sst = sum((y - y_bar) ** 2 for y in ly)
    sse = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(lx, ly, strict=True))
    r_squared = 1.0 - (sse / sst) if sst > 0.0 else 1.0
    r_squared = min(1.0, max(0.0, r_squared))

    extrapolated_log_loss = intercept + slope * math.log(target_c)
    if not math.isfinite(extrapolated_log_loss) or extrapolated_log_loss > 700.0:
        raise IsoFlopScalingError(
            "Extrapolação IsoFLOP produziu perda não finita ou instável.",
            reason="non_finite_isoflop_extrapolation",
            invariant="F0-I08",
        )
    extrapolated_loss = math.exp(extrapolated_log_loss)
    if not math.isfinite(extrapolated_loss) or extrapolated_loss <= 0.0:
        raise IsoFlopScalingError(
            "Extrapolação IsoFLOP produziu perda inválida.",
            reason="invalid_isoflop_extrapolation",
            invariant="F0-I08",
        )
    return (
        round(intercept, 6),
        round(slope, 6),
        round(r_squared, 6),
        round(extrapolated_loss, 6),
    )


@dataclass(frozen=True)
class IsoFlopEmpiricalRunReport:
    """Protocolo/contrato imutável de medição empírica de erro de extrapolação IsoFLOP F4."""

    predicted_loss: float
    actual_loss: float
    prediction_error_pct: float
    forecast_id: str
    evidence_digest: str
    max_allowed_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT
    target_params: int | None = None
    target_tokens: int | None = None
    target_compute_flops: float | None = None
    ladder_scales: tuple[int, ...] = ()
    seed: int | None = None
    schema_version: str = ISOFLOP_EMPIRICAL_REPORT_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem o campo `evidence_digest`."""
        pred = _require_finite_float(self.predicted_loss, "predicted_loss", strictly_positive=True)
        actual = _require_finite_float(self.actual_loss, "actual_loss", strictly_positive=True)
        err_pct = _require_finite_float(
            self.prediction_error_pct, "prediction_error_pct", min_value=0.0
        )
        max_err = _require_finite_float(
            self.max_allowed_error_pct, "max_allowed_error_pct", strictly_positive=True
        )
        clean_fc_id = _require_non_empty_str(self.forecast_id, "forecast_id")
        clean_schema = _require_non_empty_str(self.schema_version, "schema_version")
        target_params = (
            _require_positive_int(self.target_params, "target_params")
            if self.target_params is not None
            else None
        )
        target_tokens = (
            _require_positive_int(self.target_tokens, "target_tokens")
            if self.target_tokens is not None
            else None
        )
        target_flops = (
            _require_finite_float(
                self.target_compute_flops, "target_compute_flops", strictly_positive=True
            )
            if self.target_compute_flops is not None
            else None
        )
        scales = tuple(_require_positive_int(s, "ladder_scale") for s in self.ladder_scales)
        seed_val = _require_non_neg_int(self.seed, "seed") if self.seed is not None else None
        return {
            "actual_loss": round(actual, 6),
            "forecast_id": clean_fc_id,
            "ladder_scales": list(scales),
            "max_allowed_error_pct": round(max_err, 6),
            "predicted_loss": round(pred, 6),
            "prediction_error_pct": round(err_pct, 6),
            "schema_version": clean_schema,
            "seed": seed_val,
            "target_compute_flops": (f"{target_flops:.12e}" if target_flops is not None else None),
            "target_params": target_params,
            "target_tokens": target_tokens,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico deste relatório empírico IsoFLOP."""
        return sha256_canonical(self.to_canonical_dict())

    @classmethod
    def from_measurement(
        cls,
        *,
        predicted_loss: float,
        actual_loss: float,
        forecast_id: str,
        max_allowed_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
        target_params: int | None = None,
        target_tokens: int | None = None,
        target_compute_flops: float | None = None,
        ladder_scales: Sequence[int] = (),
        seed: int | None = None,
    ) -> IsoFlopEmpiricalRunReport:
        """Constrói relatório empírico assinado por digest SHA-256 canônico."""
        pred = round(
            _require_finite_float(predicted_loss, "predicted_loss", strictly_positive=True), 6
        )
        actual = round(_require_finite_float(actual_loss, "actual_loss", strictly_positive=True), 6)
        err_pct = compute_isoflop_prediction_error_pct(pred, actual)
        provisional = cls(
            predicted_loss=pred,
            actual_loss=actual,
            prediction_error_pct=err_pct,
            forecast_id=_require_non_empty_str(forecast_id, "forecast_id"),
            evidence_digest="",
            max_allowed_error_pct=round(
                _require_finite_float(
                    max_allowed_error_pct, "max_allowed_error_pct", strictly_positive=True
                ),
                6,
            ),
            target_params=target_params,
            target_tokens=target_tokens,
            target_compute_flops=target_compute_flops,
            ladder_scales=tuple(int(s) for s in ladder_scales),
            seed=seed,
        )
        return cls(
            predicted_loss=provisional.predicted_loss,
            actual_loss=provisional.actual_loss,
            prediction_error_pct=provisional.prediction_error_pct,
            forecast_id=provisional.forecast_id,
            evidence_digest=provisional.canonical_digest(),
            max_allowed_error_pct=provisional.max_allowed_error_pct,
            target_params=provisional.target_params,
            target_tokens=provisional.target_tokens,
            target_compute_flops=provisional.target_compute_flops,
            ladder_scales=provisional.ladder_scales,
            seed=provisional.seed,
            schema_version=provisional.schema_version,
        )


def verify_isoflop_empirical_report(
    report: IsoFlopEmpiricalRunReport,
    *,
    forecast: IsoFlopScalingForecast | None = None,
    max_prediction_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
    numeric_tolerance: NumericTolerancePolicy = DEFAULT_ISOFLOP_NUMERIC_TOLERANCE,
) -> None:
    """Verifica integridade exata do digest, acoplamento ao forecast e tolerância numérica explícita."""
    if not isinstance(report, IsoFlopEmpiricalRunReport):
        raise IsoFlopScalingError(
            "Relatório empírico IsoFLOP deve ser instância válida de IsoFlopEmpiricalRunReport.",
            reason="invalid_isoflop_empirical_report",
            invariant="F0-I08",
        )
    if (
        not isinstance(numeric_tolerance, NumericTolerancePolicy)
        or numeric_tolerance.mode is not VerificationMode.NUMERIC_TOLERANCE
    ):
        raise IsoFlopScalingError(
            "verify_isoflop_empirical_report exige NumericTolerancePolicy explícita válida.",
            reason="invalid_numeric_tolerance_policy",
            invariant="F0-I03",
        )
    threshold = _require_finite_float(
        max_prediction_error_pct, "max_prediction_error_pct", strictly_positive=True
    )
    canonical = report.to_canonical_dict()
    digest = (
        report.evidence_digest.strip().lower() if isinstance(report.evidence_digest, str) else ""
    )
    if len(digest) != 64 or digest == "0" * 64:
        raise IsoFlopScalingError(
            "evidence_digest do relatório empírico IsoFLOP ausente ou inválido.",
            reason="invalid_isoflop_empirical_report_digest",
            invariant="F0-I03",
        )
    try:
        raw = bytes.fromhex(digest)
    except ValueError as exc:
        raise IsoFlopScalingError(
            "evidence_digest do relatório empírico IsoFLOP não é hexadecimal válido.",
            reason="invalid_isoflop_empirical_report_digest",
            invariant="F0-I03",
        ) from exc
    if len(raw) != 32:
        raise IsoFlopScalingError(
            "evidence_digest do relatório empírico IsoFLOP não é hexadecimal válido.",
            reason="invalid_isoflop_empirical_report_digest",
            invariant="F0-I03",
        )

    expected_digest = sha256_canonical(canonical)
    digest_check = verify_exact_digest(expected_digest, digest, field_name="evidence_digest")
    if not digest_check.passed:
        raise IsoFlopScalingError(
            "evidence_digest do relatório empírico IsoFLOP diverge do conteúdo canônico.",
            reason="isoflop_empirical_report_digest_mismatch",
            invariant="F0-I03",
        )

    expected_err = compute_isoflop_prediction_error_pct(report.predicted_loss, report.actual_loss)
    err_check = verify_numeric_within_tolerance(
        expected_err,
        float(report.prediction_error_pct),
        policy=numeric_tolerance,
    )
    if not err_check.passed:
        raise IsoFlopScalingError(
            f"prediction_error_pct ({report.prediction_error_pct:.6f}%) diverge do cálculo "
            f"determinístico ({expected_err:.6f}%) sob política {numeric_tolerance.policy_id}.",
            reason="isoflop_prediction_error_mismatch",
            invariant="F0-I10",
        )

    if forecast is not None:
        if not isinstance(forecast, IsoFlopScalingForecast):
            raise IsoFlopScalingError(
                "forecast deve ser instância válida de IsoFlopScalingForecast.",
                reason="invalid_isoflop_forecast_type",
                invariant="F0-I08",
            )
        if report.forecast_id.strip() != forecast.forecast_record.forecast_id:
            raise IsoFlopScalingError(
                f"forecast_id do relatório empírico ({report.forecast_id!r}) diverge do "
                f"IsoFlopScalingForecast ({forecast.forecast_record.forecast_id!r}).",
                reason="isoflop_empirical_forecast_id_mismatch",
                invariant="F0-I08",
            )
        loss_check = verify_numeric_within_tolerance(
            float(forecast.target_allocation.predicted_validation_loss),
            float(report.predicted_loss),
            policy=numeric_tolerance,
        )
        if not loss_check.passed:
            raise IsoFlopScalingError(
                "predicted_loss do relatório empírico diverge de "
                f"target_allocation.predicted_validation_loss sob política {numeric_tolerance.policy_id}.",
                reason="isoflop_empirical_predicted_loss_mismatch",
                invariant="F0-I08",
            )

    if float(report.prediction_error_pct) > threshold:
        raise IsoFlopScalingError(
            f"Erro empírico de extrapolação IsoFLOP ({report.prediction_error_pct:.4f}%) excede "
            f"o limiar pré-registrado ({threshold:.4f}%).",
            reason="isoflop_prediction_error_exceeded",
            invariant="F0-I08",
        )


def _solve_3x3(matrix: list[list[float]], rhs: list[float]) -> tuple[float, float, float]:
    """Resolve sistema linear 3x3 por eliminação de Gauss com pivoteamento parcial."""
    aug = [matrix[i][:] + [rhs[i]] for i in range(3)]
    for col in range(3):
        pivot_row = max(range(col, 3), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot_row][col]) < 1e-18:
            raise IsoFlopScalingError(
                "Matriz de design IsoFLOP singular; forneça pontos com escalas N distintas.",
                reason="singular_isoflop_design_matrix",
                invariant="F0-I10",
            )
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        pivot = aug[col][col]
        for row in range(col + 1, 3):
            factor = aug[row][col] / pivot
            for j in range(col, 4):
                aug[row][j] -= factor * aug[col][j]

    sol = [0.0, 0.0, 0.0]
    for row in range(2, -1, -1):
        acc = aug[row][3] - sum(aug[row][j] * sol[j] for j in range(row + 1, 3))
        sol[row] = acc / aug[row][row]
    return sol[0], sol[1], sol[2]


def _fit_centered_quadratic(
    xs: Sequence[float],
    ys: Sequence[float],
) -> tuple[float, float, float, float, float]:
    """Ajusta `y(u) = a*u^2 + b*u + c` com `u = x - mean(x)` e retorna `(a, b, c, x_bar, r2)`."""
    n = len(xs)
    x_bar = sum(xs) / float(n)
    us = [x - x_bar for x in xs]

    s0 = float(n)
    s1 = sum(us)
    s2 = sum(u * u for u in us)
    s3 = sum(u * u * u for u in us)
    s4 = sum(u * u * u * u for u in us)

    t0 = sum(ys)
    t1 = sum(u * y for u, y in zip(us, ys, strict=True))
    t2 = sum(u * u * y for u, y in zip(us, ys, strict=True))

    a, b, c = _solve_3x3(
        [
            [s4, s3, s2],
            [s3, s2, s1],
            [s2, s1, s0],
        ],
        [t2, t1, t0],
    )

    y_bar = t0 / float(n)
    ss_tot = sum((y - y_bar) ** 2 for y in ys)
    ss_res = sum((y - (a * u * u + b * u + c)) ** 2 for u, y in zip(us, ys, strict=True))
    r_squared = 1.0 if ss_tot <= 1e-18 else max(0.0, 1.0 - ss_res / ss_tot)
    return a, b, c, x_bar, r_squared


def _fit_log_log_ols(
    xs: Sequence[float],
    ys: Sequence[float],
) -> tuple[float, float, float]:
    """Ajusta regressão linear `log(y) = intercept + slope * log(x)` em Python puro."""
    n = len(xs)
    if n < 2:
        raise IsoFlopScalingError(
            f"Ajuste de lei de potência exige ao menos 2 degraus IsoFLOP, recebido {n}.",
            reason="insufficient_isoflop_rungs",
            invariant="F0-I03",
        )
    lx = [math.log(x) for x in xs]
    ly = [math.log(y) for y in ys]
    x_bar = sum(lx) / float(n)
    y_bar = sum(ly) / float(n)
    sxx = sum((x - x_bar) ** 2 for x in lx)
    if sxx <= 1e-18:
        raise IsoFlopScalingError(
            "Orçamentos de compute dos degraus IsoFLOP não possuem variação suficiente.",
            reason="degenerate_ladder_compute_range",
            invariant="F0-I10",
        )
    sxy = sum((x - x_bar) * (y - y_bar) for x, y in zip(lx, ly, strict=True))
    slope = sxy / sxx
    intercept = y_bar - slope * x_bar
    if n <= 2:
        resid_std = _MIN_LOG_LOSS_SE
    else:
        sse = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(lx, ly, strict=True))
        resid_std = math.sqrt(sse / float(n - 2))
    return intercept, slope, resid_std


@dataclass(frozen=True)
class IsoFlopPoint:
    """Observação empírica de um ponto `(N, D, L)` em uma curva IsoFLOP."""

    params: int
    tokens: int
    validation_loss: float
    run_id: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ponto IsoFLOP em dicionário canônico determinístico."""
        params = _require_positive_int(self.params, "params")
        tokens = _require_positive_int(self.tokens, "tokens")
        loss = _require_finite_float(
            self.validation_loss, "validation_loss", strictly_positive=True
        )
        payload: dict[str, Any] = {
            "params": params,
            "tokens": tokens,
            "validation_loss": round(loss, 8),
        }
        if self.run_id is not None:
            payload["run_id"] = _require_non_empty_str(self.run_id, "run_id")
        return payload


@dataclass(frozen=True)
class IsoFlopRungSpec:
    """Degrau IsoFLOP de compute fixo contendo medições em múltiplos tamanhos `N`."""

    rung_scale_m: int
    compute_flops: float
    points: tuple[IsoFlopPoint, ...]
    rung_label: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o degrau IsoFLOP em dicionário canônico determinístico."""
        scale_m = _require_positive_int(self.rung_scale_m, "rung_scale_m")
        compute_flops = _require_finite_float(
            self.compute_flops, "compute_flops", strictly_positive=True
        )
        if isinstance(self.points, (str, bytes)) or not isinstance(self.points, Sequence):
            raise IsoFlopScalingError(
                "points deve ser sequência não vazia de IsoFlopPoint.",
                reason="invalid_isoflop_points",
                invariant="F0-I03",
            )
        canonical_points = []
        for point in self.points:
            if not isinstance(point, IsoFlopPoint):
                raise IsoFlopScalingError(
                    "Cada ponto do degrau deve ser instância válida de IsoFlopPoint.",
                    reason="invalid_isoflop_point_type",
                    invariant="F0-I03",
                )
            canonical_points.append(point.to_canonical_dict())
        canonical_points.sort(key=lambda item: (item["params"], item["tokens"]))
        label = (
            f"{scale_m}M"
            if self.rung_label is None
            else _require_non_empty_str(self.rung_label, "rung_label")
        )
        return {
            "compute_flops": float(f"{compute_flops:.12e}"),
            "points": canonical_points,
            "rung_label": label,
            "rung_scale_m": scale_m,
        }


@dataclass(frozen=True)
class IsoFlopTargetSpec:
    """Especificação do run-alvo (`1B–8B` ou `70B+`) para extrapolação e Gate F4."""

    target_params: int
    allocation_regime: AllocationRegime = AllocationRegime.INFERENCE_OPTIMAL
    target_tokens_per_param: float | None = None
    inference_overtrain_multiplier: float | None = None
    target_scale_label: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação do alvo em dicionário canônico determinístico."""
        target_params = _require_positive_int(self.target_params, "target_params")
        if not isinstance(self.allocation_regime, AllocationRegime):
            raise IsoFlopScalingError(
                f"allocation_regime inválido: {self.allocation_regime!r}.",
                reason="invalid_allocation_regime",
                invariant="F0-I03",
            )
        label = (
            _format_scale_label(target_params, self.allocation_regime)
            if self.target_scale_label is None
            else _require_non_empty_str(self.target_scale_label, "target_scale_label")
        )
        payload: dict[str, Any] = {
            "allocation_regime": self.allocation_regime.value,
            "target_params": target_params,
            "target_scale_label": label,
        }
        if self.target_tokens_per_param is not None:
            payload["target_tokens_per_param"] = round(
                _require_finite_float(
                    self.target_tokens_per_param,
                    "target_tokens_per_param",
                    strictly_positive=True,
                ),
                6,
            )
        if self.inference_overtrain_multiplier is not None:
            payload["inference_overtrain_multiplier"] = round(
                _require_finite_float(
                    self.inference_overtrain_multiplier,
                    "inference_overtrain_multiplier",
                    strictly_positive=True,
                ),
                6,
            )
        return payload


@dataclass(frozen=True)
class IsoFlopRungOptimum:
    """Ótimo ajustado de parâmetros, tokens e perda mínima em um degrau IsoFLOP."""

    rung_scale_m: int
    compute_flops: float
    optimal_params: int
    optimal_tokens: int
    optimal_tokens_per_param: float
    min_validation_loss: float
    quadratic_curvature_a: float
    r_squared: float
    point_count: int

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ótimo do degrau em dicionário canônico determinístico."""
        return {
            "compute_flops": float(f"{self.compute_flops:.12e}"),
            "min_validation_loss": round(self.min_validation_loss, 8),
            "optimal_params": int(self.optimal_params),
            "optimal_tokens": int(self.optimal_tokens),
            "optimal_tokens_per_param": round(self.optimal_tokens_per_param, 6),
            "point_count": int(self.point_count),
            "quadratic_curvature_a": round(self.quadratic_curvature_a, 8),
            "r_squared": round(self.r_squared, 6),
            "rung_scale_m": int(self.rung_scale_m),
        }


@dataclass(frozen=True)
class IsoFlopPowerLawFit:
    """Leis de potência log-log ajustadas sobre os ótimos da escada IsoFLOP."""

    alpha_params: float
    coeff_params: float
    alpha_tokens: float
    coeff_tokens: float
    alpha_loss: float
    coeff_loss: float
    residual_std_log_loss: float
    mean_curvature_a: float
    rung_count: int

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o ajuste de lei de potência em dicionário canônico determinístico."""
        return {
            "alpha_loss": round(self.alpha_loss, 8),
            "alpha_params": round(self.alpha_params, 8),
            "alpha_tokens": round(self.alpha_tokens, 8),
            "coeff_loss": float(f"{self.coeff_loss:.12e}"),
            "coeff_params": float(f"{self.coeff_params:.12e}"),
            "coeff_tokens": float(f"{self.coeff_tokens:.12e}"),
            "mean_curvature_a": round(self.mean_curvature_a, 8),
            "residual_std_log_loss": round(self.residual_std_log_loss, 8),
            "rung_count": int(self.rung_count),
        }


@dataclass(frozen=True)
class IsoFlopTargetAllocation:
    """Alocação extrapolada de parâmetros/tokens e perda prevista para o alvo."""

    allocation_regime: AllocationRegime
    target_scale_label: str
    target_params: int
    target_tokens: int
    target_tokens_per_param: float
    target_compute_flops: float
    compute_optimal_params_at_budget: int
    compute_optimal_tokens_at_budget: int
    compute_optimal_tokens_per_param: float
    overtrain_multiplier: float
    predicted_validation_loss: float
    loss_lower_bound: float
    loss_upper_bound: float
    confidence_level: float

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a alocação-alvo em dicionário canônico determinístico."""
        return {
            "allocation_regime": self.allocation_regime.value,
            "compute_optimal_params_at_budget": int(self.compute_optimal_params_at_budget),
            "compute_optimal_tokens_at_budget": int(self.compute_optimal_tokens_at_budget),
            "compute_optimal_tokens_per_param": round(self.compute_optimal_tokens_per_param, 6),
            "confidence_level": round(self.confidence_level, 6),
            "loss_lower_bound": round(self.loss_lower_bound, 6),
            "loss_upper_bound": round(self.loss_upper_bound, 6),
            "overtrain_multiplier": round(self.overtrain_multiplier, 6),
            "predicted_validation_loss": round(self.predicted_validation_loss, 6),
            "target_compute_flops": float(f"{self.target_compute_flops:.12e}"),
            "target_params": int(self.target_params),
            "target_scale_label": self.target_scale_label,
            "target_tokens": int(self.target_tokens),
            "target_tokens_per_param": round(self.target_tokens_per_param, 6),
        }


@dataclass(frozen=True)
class IsoFlopScalingForecast:
    """Artefato F4 congelado contendo o ajuste IsoFLOP e o `ForecastRecord` F1."""

    schema_version: str
    forecast_record: ForecastRecord
    frozen_digest: str
    experiment_id: str
    dependency_root_digest: str
    ladder_scales_m: tuple[int, ...]
    rung_optima: tuple[IsoFlopRungOptimum, ...]
    scaling_law: IsoFlopPowerLawFit
    target_allocation: IsoFlopTargetAllocation
    issued_at: int
    valid_until: int
    frozen: bool = True
    artifact_kind: Literal["forecast"] = ArtifactKind.FORECAST.value
    evidence_class: str = "conditional_forecast_not_evidence"
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    operational_authority_granted: bool = False
    global_agi_validated: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o forecast IsoFLOP congelado (sem o próprio `frozen_digest`)."""
        return {
            "artifact_kind": self.artifact_kind,
            "can_grant_authority": bool(self.can_grant_authority),
            "can_trigger_promotion": bool(self.can_trigger_promotion),
            "counts_as_evidence": bool(self.counts_as_evidence),
            "dependency_root_digest": self.dependency_root_digest,
            "evidence_class": self.evidence_class,
            "experiment_id": self.experiment_id,
            "forecast_record": {
                "confidence_interval": [
                    round(self.forecast_record.confidence_interval[0], 6),
                    round(self.forecast_record.confidence_interval[1], 6),
                ],
                "dependency_root_digest": self.forecast_record.dependency_root_digest,
                "experiment_id": self.forecast_record.experiment_id,
                "forecast_id": self.forecast_record.forecast_id,
                "horizon_label": self.forecast_record.horizon_label,
                "issued_at": int(self.forecast_record.issued_at),
                "kind": self.forecast_record.kind,
                "predicted_metric": self.forecast_record.predicted_metric,
                "predicted_value": round(self.forecast_record.predicted_value, 6),
            },
            "frozen": bool(self.frozen),
            "global_agi_validated": bool(self.global_agi_validated),
            "issued_at": int(self.issued_at),
            "ladder_scales_m": [int(scale) for scale in self.ladder_scales_m],
            "operational_authority_granted": bool(self.operational_authority_granted),
            "rung_optima": [opt.to_canonical_dict() for opt in self.rung_optima],
            "scaling_law": self.scaling_law.to_canonical_dict(),
            "schema_version": self.schema_version,
            "target_allocation": self.target_allocation.to_canonical_dict(),
            "valid_until": int(self.valid_until),
        }


@dataclass(frozen=True)
class IsoFlopGateDecision:
    """Decisão determinística do Gate F4 para liberação condicional de run-alvo."""

    status: IsoFlopGateStatus
    allowed: bool
    experiment_id: str
    dependency_root_digest: str
    target_params: int
    ladder_scales_m: tuple[int, ...]
    forecast_id: str
    frozen_digest: str
    reasons: tuple[str, ...] = ()
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    global_agi_validated: bool = False


def fit_isoflop_rung_optimum(
    rung: IsoFlopRungSpec,
    *,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopRungOptimum:
    """Ajusta a parábola IsoFLOP `L(log N)` de um degrau e retorna seu ótimo."""
    if not isinstance(rung, IsoFlopRungSpec):
        raise IsoFlopScalingError(
            "Degrau IsoFLOP deve ser instância válida de IsoFlopRungSpec.",
            reason="invalid_isoflop_rung_type",
            invariant="F0-I03",
        )
    tol = _require_finite_float(
        compute_consistency_tolerance,
        "compute_consistency_tolerance",
        min_value=0.0,
    )
    canonical = rung.to_canonical_dict()
    scale_m = int(canonical["rung_scale_m"])
    compute_flops = float(rung.compute_flops)

    points = rung.points
    if len(points) < MIN_POINTS_PER_ISOFLOP_RUNG:
        raise IsoFlopScalingError(
            f"Degrau IsoFLOP {scale_m}M exige ao menos {MIN_POINTS_PER_ISOFLOP_RUNG} pontos, "
            f"recebido {len(points)}.",
            reason="insufficient_isoflop_points",
            invariant="F0-I03",
        )

    distinct_params: set[int] = set()
    log_ns: list[float] = []
    losses: list[float] = []
    min_params = min(p.params for p in points)
    max_params = max(p.params for p in points)

    for point in points:
        approx_flops = FLOPS_PER_PARAM_TOKEN * float(point.params) * float(point.tokens)
        rel_err = abs(approx_flops - compute_flops) / compute_flops
        if rel_err > tol:
            raise IsoFlopScalingError(
                f"Ponto (N={point.params}, D={point.tokens}) viola orçamento IsoFLOP do degrau "
                f"{scale_m}M (6ND={approx_flops:.3e} vs C={compute_flops:.3e}, erro={rel_err:.4f}).",
                reason="isoflop_compute_budget_mismatch",
                invariant="F0-I03",
            )
        distinct_params.add(point.params)
        log_ns.append(math.log(float(point.params)))
        losses.append(float(point.validation_loss))

    if len(distinct_params) < MIN_POINTS_PER_ISOFLOP_RUNG:
        raise IsoFlopScalingError(
            f"Degrau IsoFLOP {scale_m}M exige ao menos {MIN_POINTS_PER_ISOFLOP_RUNG} escalas N distintas.",
            reason="insufficient_distinct_param_scales",
            invariant="F0-I03",
        )

    a, b, c, x_bar, r_squared = _fit_centered_quadratic(log_ns, losses)
    if not math.isfinite(a) or a <= _MIN_QUADRATIC_CURVATURE:
        raise IsoFlopScalingError(
            f"Curva IsoFLOP do degrau {scale_m}M não é estritamente convexa (a={a:.6e} <= 0).",
            reason="non_convex_isoflop_curve",
            invariant="F0-I10",
        )

    u_star = -b / (2.0 * a)
    log_n_star = x_bar + u_star
    min_loss = c - (b * b) / (4.0 * a)
    if not math.isfinite(log_n_star) or not math.isfinite(min_loss) or min_loss <= 0.0:
        raise IsoFlopScalingError(
            f"Ótimo IsoFLOP degenerado no degrau {scale_m}M (L*={min_loss!r}).",
            reason="degenerate_isoflop_optimum",
            invariant="F0-I10",
        )

    n_star_float = math.exp(log_n_star)
    lower_bracket = float(min_params) * _OPTIMUM_BRACKET_MIN_FACTOR
    upper_bracket = float(max_params) * _OPTIMUM_BRACKET_MAX_FACTOR
    if n_star_float < lower_bracket or n_star_float > upper_bracket:
        raise IsoFlopScalingError(
            f"Ótimo IsoFLOP N*={n_star_float:.3e} fora da faixa admissível "
            f"[{lower_bracket:.3e}, {upper_bracket:.3e}] no degrau {scale_m}M.",
            reason="isoflop_optimum_out_of_bracket",
            invariant="F0-I10",
        )

    optimal_params = max(1, round(n_star_float))
    optimal_tokens = max(1, round(compute_flops / (FLOPS_PER_PARAM_TOKEN * float(optimal_params))))
    ratio = float(optimal_tokens) / float(optimal_params)

    return IsoFlopRungOptimum(
        rung_scale_m=scale_m,
        compute_flops=compute_flops,
        optimal_params=optimal_params,
        optimal_tokens=optimal_tokens,
        optimal_tokens_per_param=round(ratio, 6),
        min_validation_loss=round(min_loss, 8),
        quadratic_curvature_a=round(a, 8),
        r_squared=round(r_squared, 6),
        point_count=len(points),
    )


def _validate_and_fit_ladder(
    ladder_rungs: Sequence[IsoFlopRungSpec],
    *,
    require_mandatory_ladder: bool,
    compute_consistency_tolerance: float,
) -> tuple[tuple[int, ...], tuple[IsoFlopRungOptimum, ...]]:
    if isinstance(ladder_rungs, (str, bytes)) or not isinstance(ladder_rungs, Sequence):
        raise IsoFlopScalingError(
            "ladder_rungs deve ser uma sequência de IsoFlopRungSpec.",
            reason="invalid_ladder_rungs",
            invariant="F0-I03",
        )
    if not ladder_rungs:
        raise IsoFlopScalingError(
            "Escada IsoFLOP obrigatória (50M -> 200M -> 500M) ausente.",
            reason="missing_required_isoflop_ladder_rungs",
            invariant="F0-I03",
        )

    seen_scales: set[int] = set()
    validated_rungs: list[IsoFlopRungSpec] = []
    for rung in ladder_rungs:
        if not isinstance(rung, IsoFlopRungSpec):
            raise IsoFlopScalingError(
                "Cada degrau de ladder_rungs deve ser instância de IsoFlopRungSpec.",
                reason="invalid_isoflop_rung_type",
                invariant="F0-I03",
            )
        scale_m = _require_positive_int(rung.rung_scale_m, "rung_scale_m")
        if scale_m in seen_scales:
            raise IsoFlopScalingError(
                f"Degrau IsoFLOP duplicado na escada: {scale_m}M.",
                reason="duplicate_isoflop_rung_scale",
                invariant="F0-I03",
            )
        seen_scales.add(scale_m)
        validated_rungs.append(rung)

    if require_mandatory_ladder:
        missing = [scale for scale in REQUIRED_ISOFLOP_LADDER_SCALES_M if scale not in seen_scales]
        if missing:
            missing_str = ", ".join(f"{s}M" for s in missing)
            raise IsoFlopScalingError(
                "Gate F4 bloqueado: escada IsoFLOP obrigatória 50M -> 200M -> 500M incompleta "
                f"(degraus ausentes: {missing_str}).",
                reason="missing_required_isoflop_ladder_rungs",
                invariant="F0-I03",
            )

    validated_rungs.sort(key=lambda r: r.rung_scale_m)
    for prev, curr in zip(validated_rungs, validated_rungs[1:]):
        if curr.compute_flops <= prev.compute_flops:
            raise IsoFlopScalingError(
                f"Compute da escada IsoFLOP deve crescer estritamente entre degraus "
                f"({prev.rung_scale_m}M: {prev.compute_flops:.3e} -> "
                f"{curr.rung_scale_m}M: {curr.compute_flops:.3e}).",
                reason="non_monotonic_ladder_compute",
                invariant="F0-I03",
            )

    optima = tuple(
        fit_isoflop_rung_optimum(
            rung,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )
        for rung in validated_rungs
    )
    scales = tuple(opt.rung_scale_m for opt in optima)
    return scales, optima


def fit_isoflop_scaling_and_emit_forecast(
    *,
    manifest: ExperimentManifest,
    ladder_rungs: Sequence[IsoFlopRungSpec],
    target: IsoFlopTargetSpec,
    forecast_id: str,
    issued_at: int,
    valid_until: int,
    confidence_level: float = DEFAULT_ISOFLOP_CONFIDENCE_LEVEL,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopScalingForecast:
    """Ajusta a escada IsoFLOP `50M -> 200M -> 500M` e emite o `ForecastRecord` F4 congelado."""
    if not isinstance(manifest, ExperimentManifest):
        raise IsoFlopScalingError(
            "ExperimentManifest F1 válido é obrigatório para emitir forecast IsoFLOP.",
            reason="missing_f1_manifest",
            invariant="F0-I03",
        )
    try:
        manifest.validate()
    except ExperimentContractError as exc:
        raise IsoFlopScalingError(
            f"ExperimentManifest F1 inválido: {exc}",
            reason=exc.reason,
            invariant=exc.invariant or "F0-I03",
        ) from exc

    if not isinstance(target, IsoFlopTargetSpec):
        raise IsoFlopScalingError(
            "target deve ser instância válida de IsoFlopTargetSpec.",
            reason="invalid_isoflop_target_spec",
            invariant="F0-I03",
        )
    target_canonical = target.to_canonical_dict()
    target_params = int(target_canonical["target_params"])
    target_label = str(target_canonical["target_scale_label"])

    clean_forecast_id = _require_non_empty_str(forecast_id, "forecast_id")
    issued_ts = _require_non_neg_int(issued_at, "issued_at")
    valid_until_ts = _require_non_neg_int(valid_until, "valid_until")
    if valid_until_ts <= issued_ts:
        raise IsoFlopScalingError(
            "Janela de validade do forecast IsoFLOP inválida (exigido 0 <= issued_at < valid_until).",
            reason="invalid_forecast_validity_window",
            invariant="F0-I08",
        )
    z = _z_multiplier(confidence_level)

    require_ladder = target_params >= TARGET_RUN_LADDER_GATE_MIN_PARAMS
    ladder_scales_m, rung_optima = _validate_and_fit_ladder(
        ladder_rungs,
        require_mandatory_ladder=require_ladder,
        compute_consistency_tolerance=compute_consistency_tolerance,
    )

    computes = [opt.compute_flops for opt in rung_optima]
    opt_params = [float(opt.optimal_params) for opt in rung_optima]
    opt_tokens = [float(opt.optimal_tokens) for opt in rung_optima]
    opt_losses = [float(opt.min_validation_loss) for opt in rung_optima]

    intercept_n, alpha_n, _ = _fit_log_log_ols(computes, opt_params)
    intercept_d, alpha_d, _ = _fit_log_log_ols(computes, opt_tokens)
    intercept_l, slope_l, resid_std_log_l = _fit_log_log_ols(computes, opt_losses)
    alpha_loss = -slope_l

    if alpha_n <= 0.0:
        raise IsoFlopScalingError(
            f"Expoente de parâmetros N*(C) deve ser positivo, obtido alpha_params={alpha_n:.6f}.",
            reason="non_monotonic_param_scaling",
            invariant="F0-I10",
        )
    if alpha_d <= 0.0:
        raise IsoFlopScalingError(
            f"Expoente de tokens D*(C) deve ser positivo, obtido alpha_tokens={alpha_d:.6f}.",
            reason="non_monotonic_token_scaling",
            invariant="F0-I10",
        )
    if alpha_loss <= 0.0:
        raise IsoFlopScalingError(
            f"Curva de perda ótima L*(C) não decresce com compute (alpha_loss={alpha_loss:.6f}).",
            reason="non_improving_loss_scaling",
            invariant="F0-I10",
        )

    coeff_n = math.exp(intercept_n)
    coeff_d = math.exp(intercept_d)
    coeff_loss = math.exp(intercept_l)
    mean_curvature_a = sum(opt.quadratic_curvature_a for opt in rung_optima) / float(
        len(rung_optima)
    )

    scaling_law = IsoFlopPowerLawFit(
        alpha_params=round(alpha_n, 8),
        coeff_params=coeff_n,
        alpha_tokens=round(alpha_d, 8),
        coeff_tokens=coeff_d,
        alpha_loss=round(alpha_loss, 8),
        coeff_loss=coeff_loss,
        residual_std_log_loss=round(resid_std_log_l, 8),
        mean_curvature_a=round(mean_curvature_a, 8),
        rung_count=len(rung_optima),
    )

    # Orçamento compute-ótimo base associado ao tamanho N_target.
    c_base_for_n = math.exp((math.log(float(target_params)) - intercept_n) / alpha_n)
    base_opt_tokens_for_n = max(
        1, round(c_base_for_n / (FLOPS_PER_PARAM_TOKEN * float(target_params)))
    )
    base_ratio_for_n = float(base_opt_tokens_for_n) / float(target_params)

    if target.allocation_regime is AllocationRegime.COMPUTE_OPTIMAL:
        if target.inference_overtrain_multiplier is not None and not math.isclose(
            float(target.inference_overtrain_multiplier), 1.0, rel_tol=1e-6, abs_tol=1e-6
        ):
            raise IsoFlopScalingError(
                "Regime COMPUTE_OPTIMAL não aceita inference_overtrain_multiplier != 1.0.",
                reason="invalid_compute_optimal_overtrain_multiplier",
                invariant="F0-I03",
            )
        target_tokens = base_opt_tokens_for_n
        target_compute = FLOPS_PER_PARAM_TOKEN * float(target_params) * float(target_tokens)
        comp_opt_params = target_params
        comp_opt_tokens = target_tokens
        comp_opt_ratio = float(comp_opt_tokens) / float(comp_opt_params)
        target_ratio = comp_opt_ratio
        overtrain_multiplier = 1.0
    else:
        if target.target_tokens_per_param is not None:
            requested_ratio = float(target.target_tokens_per_param)
            if requested_ratio <= base_ratio_for_n:
                raise IsoFlopScalingError(
                    f"Regime INFERENCE_OPTIMAL exige razão tokens/parâmetro ({requested_ratio:.2f}) "
                    f"estritamente acima da razão compute-ótima ({base_ratio_for_n:.2f}).",
                    reason="inference_optimal_ratio_not_overtrained",
                    invariant="F0-I03",
                )
            target_tokens = max(1, round(float(target_params) * requested_ratio))
        else:
            mult = (
                DEFAULT_INFERENCE_OVERTRAIN_MULTIPLIER
                if target.inference_overtrain_multiplier is None
                else float(target.inference_overtrain_multiplier)
            )
            if mult <= 1.0:
                raise IsoFlopScalingError(
                    f"Regime INFERENCE_OPTIMAL exige inference_overtrain_multiplier > 1.0, "
                    f"recebido {mult!r}.",
                    reason="invalid_inference_overtrain_multiplier",
                    invariant="F0-I03",
                )
            target_tokens = max(1, round(float(target_params) * base_ratio_for_n * mult))

        target_compute = FLOPS_PER_PARAM_TOKEN * float(target_params) * float(target_tokens)
        target_ratio = float(target_tokens) / float(target_params)
        comp_opt_params = max(1, round(coeff_n * (target_compute**alpha_n)))
        comp_opt_tokens = max(
            1, round(target_compute / (FLOPS_PER_PARAM_TOKEN * float(comp_opt_params)))
        )
        comp_opt_ratio = float(comp_opt_tokens) / float(comp_opt_params)
        overtrain_multiplier = target_ratio / comp_opt_ratio

    # Perda prevista no orçamento C_target + penalidade quadrática de desvio do ótimo compute.
    base_predicted_loss = coeff_loss * (target_compute ** (-alpha_loss))
    log_param_deviation = math.log(float(target_params) / float(comp_opt_params))
    overtrain_penalty = mean_curvature_a * (log_param_deviation**2)
    predicted_loss = base_predicted_loss + overtrain_penalty

    # Incerteza explícita crescente com a distância de extrapolação em log(C).
    log_cs = [math.log(c) for c in computes]
    mean_log_c = sum(log_cs) / float(len(log_cs))
    sxx_c = sum((lc - mean_log_c) ** 2 for lc in log_cs)
    target_log_c = math.log(target_compute)
    extrapolation_leverage = math.sqrt(
        1.0 + 1.0 / float(len(log_cs)) + ((target_log_c - mean_log_c) ** 2) / max(sxx_c, 1e-6)
    )
    se_log = max(resid_std_log_l, _MIN_LOG_LOSS_SE) * extrapolation_leverage
    half_width = max(z * predicted_loss * se_log, _MIN_LOSS_HALF_WIDTH)
    lower_bound = round(max(1e-6, predicted_loss - half_width), 6)
    upper_bound = round(predicted_loss + half_width, 6)
    predicted_loss_rounded = round(predicted_loss, 6)

    target_allocation = IsoFlopTargetAllocation(
        allocation_regime=target.allocation_regime,
        target_scale_label=target_label,
        target_params=target_params,
        target_tokens=target_tokens,
        target_tokens_per_param=round(target_ratio, 6),
        target_compute_flops=target_compute,
        compute_optimal_params_at_budget=comp_opt_params,
        compute_optimal_tokens_at_budget=comp_opt_tokens,
        compute_optimal_tokens_per_param=round(comp_opt_ratio, 6),
        overtrain_multiplier=round(overtrain_multiplier, 6),
        predicted_validation_loss=predicted_loss_rounded,
        loss_lower_bound=lower_bound,
        loss_upper_bound=upper_bound,
        confidence_level=round(float(confidence_level), 6),
    )

    dep_root = manifest.dependency_graph().root_digest()
    exp_id = manifest.experiment_id.strip()
    forecast_record = ForecastRecord(
        forecast_id=clean_forecast_id,
        experiment_id=exp_id,
        dependency_root_digest=dep_root,
        predicted_metric="isoflop_validation_loss",
        predicted_value=predicted_loss_rounded,
        confidence_interval=(lower_bound, upper_bound),
        horizon_label=target_label,
        issued_at=issued_ts,
        kind=ArtifactKind.FORECAST.value,
    )

    provisional = IsoFlopScalingForecast(
        schema_version=ISOFLOP_SCALING_FITTER_VERSION,
        forecast_record=forecast_record,
        frozen_digest="",
        experiment_id=exp_id,
        dependency_root_digest=dep_root,
        ladder_scales_m=ladder_scales_m,
        rung_optima=rung_optima,
        scaling_law=scaling_law,
        target_allocation=target_allocation,
        issued_at=issued_ts,
        valid_until=valid_until_ts,
        frozen=True,
    )
    digest = sha256_canonical(provisional.to_canonical_dict())

    return IsoFlopScalingForecast(
        schema_version=provisional.schema_version,
        forecast_record=provisional.forecast_record,
        frozen_digest=digest,
        experiment_id=provisional.experiment_id,
        dependency_root_digest=provisional.dependency_root_digest,
        ladder_scales_m=provisional.ladder_scales_m,
        rung_optima=provisional.rung_optima,
        scaling_law=provisional.scaling_law,
        target_allocation=provisional.target_allocation,
        issued_at=provisional.issued_at,
        valid_until=provisional.valid_until,
        frozen=True,
    )


def verify_isoflop_scaling_forecast(
    forecast: IsoFlopScalingForecast,
    *,
    manifest: ExperimentManifest,
    now: int | None = None,
) -> None:
    """Verifica integridade, digest congelado, validade temporal e acoplamento F1."""
    if not isinstance(forecast, IsoFlopScalingForecast):
        raise IsoFlopScalingError(
            "Forecast IsoFLOP congelado deve ser instância válida de IsoFlopScalingForecast.",
            reason="invalid_isoflop_forecast_type",
            invariant="F0-I08",
        )
    if not isinstance(manifest, ExperimentManifest):
        raise IsoFlopScalingError(
            "ExperimentManifest F1 válido é obrigatório para verificar forecast IsoFLOP.",
            reason="missing_f1_manifest",
            invariant="F0-I03",
        )
    try:
        manifest.validate()
    except ExperimentContractError as exc:
        raise IsoFlopScalingError(
            f"ExperimentManifest F1 inválido: {exc}",
            reason=exc.reason,
            invariant=exc.invariant or "F0-I03",
        ) from exc

    if not forecast.frozen:
        raise IsoFlopScalingError(
            "Forecast IsoFLOP F4 deve estar congelado (frozen=True).",
            reason="isoflop_forecast_not_frozen",
            invariant="F0-I08",
        )
    if (
        forecast.artifact_kind != ArtifactKind.FORECAST.value
        or not isinstance(forecast.forecast_record, ForecastRecord)
        or forecast.forecast_record.kind != ArtifactKind.FORECAST.value
    ):
        raise IsoFlopScalingError(
            "Artefato IsoFLOP F4 deve manter estritamente kind='forecast' (F0-I08).",
            reason="invalid_isoflop_forecast_kind",
            invariant="F0-I08",
        )
    if (
        forecast.counts_as_evidence
        or forecast.can_trigger_promotion
        or forecast.can_grant_authority
        or forecast.operational_authority_granted
        or forecast.global_agi_validated
    ):
        raise IsoFlopScalingError(
            "Forecast IsoFLOP F4 não pode contar como evidência, promoção, autoridade ou AGI.",
            reason="isoflop_forecast_epistemic_violation",
            invariant="F0-I08",
        )

    expected_exp_id = manifest.experiment_id.strip()
    expected_dep_root = manifest.dependency_graph().root_digest()
    if (
        forecast.experiment_id != expected_exp_id
        or forecast.forecast_record.experiment_id != expected_exp_id
        or forecast.dependency_root_digest != expected_dep_root
        or forecast.forecast_record.dependency_root_digest != expected_dep_root
    ):
        raise IsoFlopScalingError(
            "Forecast IsoFLOP F4 invalidado transitivamente: divergência com ExperimentManifest F1 (F0-I06).",
            reason="f1_dependency_transitively_invalidated",
            invariant="F0-I06",
        )

    expected_digest = sha256_canonical(forecast.to_canonical_dict())
    digest_check = verify_exact_digest(
        expected_digest, forecast.frozen_digest, field_name="frozen_digest"
    )
    if not digest_check.passed:
        raise IsoFlopScalingError(
            "Digest SHA-256 congelado do forecast IsoFLOP F4 foi adulterado ou diverge do conteúdo.",
            reason="isoflop_forecast_digest_mismatch",
            invariant="F0-I03",
        )

    if now is not None:
        check_now = _require_non_neg_int(now, "now")
        if check_now < forecast.issued_at or check_now > forecast.valid_until:
            raise IsoFlopScalingError(
                f"Forecast IsoFLOP F4 fora da janela de validade "
                f"[{forecast.issued_at}, {forecast.valid_until}] em now={check_now}.",
                reason="isoflop_forecast_expired_or_not_yet_valid",
                invariant="F0-I05",
            )


def evaluate_isoflop_f4_gate(
    *,
    manifest: ExperimentManifest,
    target: IsoFlopTargetSpec,
    ladder_rungs: Sequence[IsoFlopRungSpec] | None,
    frozen_forecast: IsoFlopScalingForecast | None,
    target_run_started_at: int,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
    empirical_report: IsoFlopEmpiricalRunReport | None = None,
    max_prediction_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
    numeric_tolerance: NumericTolerancePolicy = DEFAULT_ISOFLOP_NUMERIC_TOLERANCE,
) -> IsoFlopGateDecision:
    """Executa o Gate F4 fail-closed exigindo escada `50M -> 200M -> 500M` e forecast congelado."""
    if not isinstance(manifest, ExperimentManifest):
        raise IsoFlopScalingError(
            "Gate F4 exige ExperimentManifest F1 válido.",
            reason="missing_f1_manifest",
            invariant="F0-I03",
        )
    try:
        manifest.validate()
    except ExperimentContractError as exc:
        raise IsoFlopScalingError(
            f"ExperimentManifest F1 inválido no Gate F4: {exc}",
            reason=exc.reason,
            invariant=exc.invariant or "F0-I03",
        ) from exc

    if not isinstance(target, IsoFlopTargetSpec):
        raise IsoFlopScalingError(
            "Gate F4 exige IsoFlopTargetSpec válido.",
            reason="invalid_isoflop_target_spec",
            invariant="F0-I03",
        )
    target_canonical = target.to_canonical_dict()
    target_params = int(target_canonical["target_params"])
    started_ts = _require_non_neg_int(target_run_started_at, "target_run_started_at")

    require_ladder = target_params >= TARGET_RUN_LADDER_GATE_MIN_PARAMS
    validated_ladder_scales_m: tuple[int, ...] | None = None
    if ladder_rungs is not None:
        validated_ladder_scales_m, _optima = _validate_and_fit_ladder(
            ladder_rungs,
            require_mandatory_ladder=require_ladder,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )

    if frozen_forecast is None:
        raise IsoFlopScalingError(
            "Gate F4 bloqueado: ForecastRecord F4 congelado é obrigatório antes do run-alvo.",
            reason="missing_frozen_f4_forecast",
            invariant="F0-I08",
        )

    if frozen_forecast.issued_at > started_ts:
        raise IsoFlopScalingError(
            "Gate F4 bloqueado: ForecastRecord F4 deve ser congelado antes do início do run-alvo "
            f"(issued_at={frozen_forecast.issued_at} > target_run_started_at={started_ts}).",
            reason="post_hoc_isoflop_forecast_rejected",
            invariant="F0-I10",
        )

    verify_isoflop_scaling_forecast(
        frozen_forecast,
        manifest=manifest,
        now=started_ts,
    )

    if require_ladder:
        validate_required_ladder_scales_m(frozen_forecast.ladder_scales_m)

    if (
        validated_ladder_scales_m is not None
        and frozen_forecast.ladder_scales_m != validated_ladder_scales_m
    ):
        raise IsoFlopScalingError(
            f"Gate F4 bloqueado: escada do forecast congelado ({frozen_forecast.ladder_scales_m}) "
            f"diverge da escada validada ({validated_ladder_scales_m}).",
            reason="isoflop_ladder_forecast_mismatch",
            invariant="F0-I03",
        )

    ladder_scales_m = (
        validated_ladder_scales_m
        if validated_ladder_scales_m is not None
        else frozen_forecast.ladder_scales_m
    )

    if (
        frozen_forecast.target_allocation.target_params != target_params
        or frozen_forecast.target_allocation.allocation_regime is not target.allocation_regime
    ):
        raise IsoFlopScalingError(
            "Gate F4 bloqueado: alvo do forecast congelado diverge do run-alvo solicitado.",
            reason="isoflop_target_forecast_mismatch",
            invariant="F0-I03",
        )

    reasons: list[str] = [
        (
            "isoflop_ladder_50m_200m_500m_verified"
            if require_ladder
            else "isoflop_sub_1b_ladder_verified"
        ),
        "frozen_f4_forecast_verified",
    ]
    if empirical_report is not None:
        verify_isoflop_empirical_report(
            empirical_report,
            forecast=frozen_forecast,
            max_prediction_error_pct=max_prediction_error_pct,
            numeric_tolerance=numeric_tolerance,
        )
        reasons.append("isoflop_empirical_prediction_error_verified")
    reasons.append("conditional_forecast_not_demonstrated_evidence")

    return IsoFlopGateDecision(
        status=IsoFlopGateStatus.APPROVED_CONDITIONAL,
        allowed=True,
        experiment_id=manifest.experiment_id.strip(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        target_params=target_params,
        ladder_scales_m=ladder_scales_m,
        forecast_id=frozen_forecast.forecast_record.forecast_id,
        frozen_digest=frozen_forecast.frozen_digest,
        reasons=tuple(reasons),
        counts_as_evidence=False,
        can_trigger_promotion=False,
        can_grant_authority=False,
        global_agi_validated=False,
    )


__all__ = [
    "DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE",
    "DEFAULT_INFERENCE_OVERTRAIN_MULTIPLIER",
    "DEFAULT_ISOFLOP_CONFIDENCE_LEVEL",
    "DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT",
    "FLOPS_PER_PARAM_TOKEN",
    "ISOFLOP_EMPIRICAL_REPORT_VERSION",
    "ISOFLOP_SCALING_FITTER_VERSION",
    "MIN_POINTS_PER_ISOFLOP_RUNG",
    "REQUIRED_ISOFLOP_LADDER_SCALES_M",
    "TARGET_RUN_LADDER_GATE_MIN_PARAMS",
    "AllocationRegime",
    "IsoFlopEmpiricalRunReport",
    "IsoFlopGateDecision",
    "IsoFlopGateStatus",
    "IsoFlopPoint",
    "IsoFlopPowerLawFit",
    "IsoFlopRungOptimum",
    "IsoFlopRungSpec",
    "IsoFlopScalingError",
    "IsoFlopScalingForecast",
    "IsoFlopTargetAllocation",
    "IsoFlopTargetSpec",
    "compute_isoflop_prediction_error_pct",
    "evaluate_isoflop_f4_gate",
    "fit_isoflop_rung_optimum",
    "fit_isoflop_scaling_and_emit_forecast",
    "fit_log_log_loss_curve",
    "validate_required_ladder_scales_m",
    "verify_isoflop_empirical_report",
    "verify_isoflop_scaling_forecast",
]
