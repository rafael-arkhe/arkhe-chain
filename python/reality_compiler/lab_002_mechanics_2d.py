"""Laboratório executável RC-LAB-002: 2D Non-Fixed Material Mechanics & Baseline Benchmark.

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft
Escopo: Benchmark reproduzível ponta-a-ponta para mecânica 2D de materiais não-fixos
comparando modelos especialista vs. unificado contra baselines cinemático e aleatório
sobre holdout selado (`RC-M11`, `RC-I08`, `RC-I10`, `RC-I15`), com rejeição fail-closed
de entradas 3D via `Mechanics2DScopeEnvelope`.
Módulo autocontido usando exclusivamente a biblioteca padrão do Python 3.11+.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from reality_compiler.evaluation_revision import (
    EmpiricalValidityStatus,
    NegativeEvidenceLedger,
    ObservationRecord,
    RealityCompilerEvaluationError,
    ScopeBoundaryError,
    SealedHoldoutVault,
    _canonical_sha256,
    _is_valid_sha256_hex,
    _normalize_float_for_hash,
    _solve_linear_system,
)

RC_LAB_002_ID: str = "RC-LAB-002"
RC_LAB_002_DOMAIN_ID: str = "rc-lab-002-2d-non-fixed-material-mechanics"
DEFAULT_FAILURE_THRESHOLD: float = 0.08
DEFAULT_VERIFICATION_FAILURE_RATE_MAX: float = 0.10
DEFAULT_FALSIFICATION_FAILURE_RATE_MIN: float = 0.50

_ALLOWED_MODEL_ROLES: frozenset[str] = frozenset(
    {
        "specialist",
        "unified",
        "kinematic_baseline",
        "random_baseline",
    }
)
_ALLOWED_BASELINE_KINDS: frozenset[str] = frozenset({"kinematic", "random"})


@dataclass(frozen=True)
class Mechanics2DScopeEnvelope:
    """Envelope dimensional fail-closed para escopo de modelos físicos 2D (RC-M11 / RC-I15)."""

    domain_id: str
    allowed_dimensions: int = 2
    coordinate_axes: tuple[str, ...] = ("x", "y")
    material_regime: str = "non_fixed_2d_mechanics"
    rejects_higher_dimensions: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.domain_id, str) or not self.domain_id.strip():
            raise ScopeBoundaryError(
                "FAIL_CLOSED: domain_id do Mechanics2DScopeEnvelope deve ser string não vazia."
            )
        if (
            isinstance(self.allowed_dimensions, bool)
            or not isinstance(self.allowed_dimensions, int)
            or self.allowed_dimensions <= 0
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: allowed_dimensions deve ser inteiro positivo no Mechanics2DScopeEnvelope."
            )
        if len(self.coordinate_axes) != self.allowed_dimensions or any(
            not isinstance(ax, str) or not ax.strip() for ax in self.coordinate_axes
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: coordinate_axes deve corresponder exatamente a allowed_dimensions."
            )
        if len(set(self.coordinate_axes)) != len(self.coordinate_axes):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: coordinate_axes não pode conter eixos duplicados."
            )
        if not isinstance(self.material_regime, str) or not self.material_regime.strip():
            raise ScopeBoundaryError("FAIL_CLOSED: material_regime deve ser string não vazia.")

    def validate_dimensions(
        self,
        dimensions: int,
        *,
        axes: Sequence[str] | None = None,
        context: str = "",
    ) -> None:
        """Valida dimensionalidade de entrada em modo fail-closed (rejeita 3D em escopo 2D)."""
        ctx_suffix = f" ({context})" if context else ""
        if isinstance(dimensions, bool) or not isinstance(dimensions, int) or dimensions <= 0:
            raise ScopeBoundaryError(
                f"FAIL_CLOSED: dimensionalidade inválida {dimensions!r} para envelope "
                f"'{self.domain_id}'{ctx_suffix}."
            )
        if dimensions != self.allowed_dimensions:
            raise ScopeBoundaryError(
                f"FAIL_CLOSED: escopo dimensional rejeitado (RC-I15/RC-T015){ctx_suffix}: "
                f"recebido {dimensions}D, mas o envelope '{self.domain_id}' permite apenas "
                f"{self.allowed_dimensions}D ({', '.join(self.coordinate_axes)})."
            )
        if axes is not None:
            normalized_axes = tuple(str(ax).strip() for ax in axes)
            if len(normalized_axes) != self.allowed_dimensions or set(normalized_axes) != set(
                self.coordinate_axes
            ):
                raise ScopeBoundaryError(
                    f"FAIL_CLOSED: eixos {normalized_axes!r} violam o envelope dimensional "
                    f"{self.coordinate_axes!r} em '{self.domain_id}'{ctx_suffix}."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o envelope dimensional para dicionário JSON-safe."""
        return {
            "domain_id": self.domain_id,
            "allowed_dimensions": self.allowed_dimensions,
            "coordinate_axes": list(self.coordinate_axes),
            "material_regime": self.material_regime,
            "rejects_higher_dimensions": self.rejects_higher_dimensions,
        }


@dataclass(frozen=True)
class Mechanics2DHoldoutFailureReport:
    """Relatório auditável de taxa de falha em holdout selado para mecânica 2D (RC-M11 / RC-I08)."""

    model_id: str
    model_family: str
    model_role: str
    total_samples: int
    failed_samples: int
    failure_rate: float
    failure_threshold: float
    rmse: float
    mae: float
    max_abs_error: float
    holdout_commitment_sha256: str
    audit_token_hash: str
    status: EmpiricalValidityStatus

    def __post_init__(self) -> None:
        if not isinstance(self.model_id, str) or not self.model_id.strip():
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: model_id deve ser string não vazia em Mechanics2DHoldoutFailureReport."
            )
        if not isinstance(self.model_family, str) or not self.model_family.strip():
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: model_family deve ser string não vazia em Mechanics2DHoldoutFailureReport."
            )
        if self.model_role not in _ALLOWED_MODEL_ROLES:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: model_role inválido {self.model_role!r} em Mechanics2DHoldoutFailureReport."
            )
        if (
            isinstance(self.total_samples, bool)
            or not isinstance(self.total_samples, int)
            or self.total_samples <= 0
        ):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: total_samples deve ser inteiro positivo em Mechanics2DHoldoutFailureReport."
            )
        if (
            isinstance(self.failed_samples, bool)
            or not isinstance(self.failed_samples, int)
            or self.failed_samples < 0
            or self.failed_samples > self.total_samples
        ):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: failed_samples deve estar em [0, total_samples]."
            )
        for field_name, val in (
            ("failure_rate", self.failure_rate),
            ("failure_threshold", self.failure_threshold),
            ("rmse", self.rmse),
            ("mae", self.mae),
            ("max_abs_error", self.max_abs_error),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise RealityCompilerEvaluationError(
                    f"FAIL_CLOSED: campo '{field_name}' deve ser número finito em Mechanics2DHoldoutFailureReport."
                )
        if not (0.0 <= self.failure_rate <= 1.0):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: failure_rate deve estar em [0.0, 1.0]."
            )
        expected_rate = self.failed_samples / self.total_samples
        if abs(self.failure_rate - expected_rate) > 1e-9:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: failure_rate ({self.failure_rate}) inconsistente com "
                f"failed_samples/total_samples ({expected_rate})."
            )
        if self.failure_threshold <= 0.0:
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: failure_threshold deve ser estritamente positivo."
            )
        if self.rmse < 0.0 or self.mae < 0.0 or self.max_abs_error < 0.0:
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: métricas de erro (rmse, mae, max_abs_error) devem ser >= 0."
            )
        if not _is_valid_sha256_hex(self.holdout_commitment_sha256):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: holdout_commitment_sha256 inválido em Mechanics2DHoldoutFailureReport."
            )
        if not _is_valid_sha256_hex(self.audit_token_hash):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: audit_token_hash inválido em Mechanics2DHoldoutFailureReport."
            )
        if not isinstance(self.status, EmpiricalValidityStatus):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: status deve ser EmpiricalValidityStatus em Mechanics2DHoldoutFailureReport."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de taxa de falha em holdout para dicionário JSON-safe."""
        return {
            "model_id": self.model_id,
            "model_family": self.model_family,
            "model_role": self.model_role,
            "total_samples": self.total_samples,
            "failed_samples": self.failed_samples,
            "failure_rate": round(float(self.failure_rate), 6),
            "failure_threshold": round(float(self.failure_threshold), 6),
            "rmse": round(float(self.rmse), 6),
            "mae": round(float(self.mae), 6),
            "max_abs_error": round(float(self.max_abs_error), 6),
            "holdout_commitment_sha256": self.holdout_commitment_sha256,
            "audit_token_hash": self.audit_token_hash,
            "status": self.status.value,
        }


@dataclass(frozen=True)
class Mechanics2DBaselineComparison:
    """Registro auditável de comparação direta entre modelo candidato e baseline em 2D (RC-M11)."""

    candidate_model_id: str
    candidate_role: str
    baseline_model_id: str
    baseline_kind: str
    candidate_rmse: float
    baseline_rmse: float
    candidate_failure_rate: float
    baseline_failure_rate: float
    rmse_reduction_ratio: float
    failure_rate_delta: float
    beats_baseline: bool
    holdout_commitment_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.candidate_model_id, str) or not self.candidate_model_id.strip():
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: candidate_model_id deve ser string não vazia."
            )
        if self.candidate_role not in {"specialist", "unified"}:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: candidate_role inválido {self.candidate_role!r} "
                "(esperado 'specialist' ou 'unified')."
            )
        if not isinstance(self.baseline_model_id, str) or not self.baseline_model_id.strip():
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: baseline_model_id deve ser string não vazia."
            )
        if self.baseline_kind not in _ALLOWED_BASELINE_KINDS:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: baseline_kind inválido {self.baseline_kind!r} "
                "(esperado 'kinematic' ou 'random')."
            )
        for field_name, val in (
            ("candidate_rmse", self.candidate_rmse),
            ("baseline_rmse", self.baseline_rmse),
            ("candidate_failure_rate", self.candidate_failure_rate),
            ("baseline_failure_rate", self.baseline_failure_rate),
            ("rmse_reduction_ratio", self.rmse_reduction_ratio),
            ("failure_rate_delta", self.failure_rate_delta),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise RealityCompilerEvaluationError(
                    f"FAIL_CLOSED: campo '{field_name}' deve ser número finito em Mechanics2DBaselineComparison."
                )
        if self.candidate_rmse < 0.0 or self.baseline_rmse < 0.0:
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: valores de RMSE devem ser >= 0 em Mechanics2DBaselineComparison."
            )
        if not (0.0 <= self.candidate_failure_rate <= 1.0) or not (
            0.0 <= self.baseline_failure_rate <= 1.0
        ):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: taxas de falha devem estar em [0.0, 1.0]."
            )
        expected_beats = (
            self.candidate_rmse < self.baseline_rmse
            and self.candidate_failure_rate <= self.baseline_failure_rate
        )
        if self.beats_baseline != expected_beats:
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: beats_baseline inconsistente com métricas de RMSE e failure_rate."
            )
        if not _is_valid_sha256_hex(self.holdout_commitment_sha256):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: holdout_commitment_sha256 inválido em Mechanics2DBaselineComparison."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a comparação de baseline para dicionário JSON-safe."""
        return {
            "candidate_model_id": self.candidate_model_id,
            "candidate_role": self.candidate_role,
            "baseline_model_id": self.baseline_model_id,
            "baseline_kind": self.baseline_kind,
            "candidate_rmse": round(float(self.candidate_rmse), 6),
            "baseline_rmse": round(float(self.baseline_rmse), 6),
            "candidate_failure_rate": round(float(self.candidate_failure_rate), 6),
            "baseline_failure_rate": round(float(self.baseline_failure_rate), 6),
            "rmse_reduction_ratio": round(float(self.rmse_reduction_ratio), 6),
            "failure_rate_delta": round(float(self.failure_rate_delta), 6),
            "beats_baseline": self.beats_baseline,
            "holdout_commitment_sha256": self.holdout_commitment_sha256,
        }


class MaterialRegime2D(str, Enum):
    """Regimes de materiais não-fixos em dinâmica bidimensional (2D)."""

    ELASTIC_2D = "elastic_2d"
    VISCOELASTIC_2D = "viscoelastic_2d"
    GRANULAR_DAMPED_2D = "granular_damped_2d"


@dataclass(frozen=True)
class MechanicsSample2D:
    """Amostra imutável de transição de estado em mecânica 2D de materiais não-fixos."""

    sample_id: str
    regime: MaterialRegime2D
    position_2d: tuple[float, float]
    velocity_2d: tuple[float, float]
    external_force_2d: tuple[float, float]
    stiffness_k: float
    damping_c: float
    drag_mu: float
    dt: float
    next_position_2d: tuple[float, float]

    def __post_init__(self) -> None:
        envelope = default_2d_scope_envelope()
        envelope.validate_dimensions(len(self.position_2d), context=f"{self.sample_id}:position_2d")
        envelope.validate_dimensions(len(self.velocity_2d), context=f"{self.sample_id}:velocity_2d")
        envelope.validate_dimensions(
            len(self.external_force_2d), context=f"{self.sample_id}:external_force_2d"
        )
        envelope.validate_dimensions(
            len(self.next_position_2d), context=f"{self.sample_id}:next_position_2d"
        )
        for val in (
            *self.position_2d,
            *self.velocity_2d,
            *self.external_force_2d,
            *self.next_position_2d,
            self.stiffness_k,
            self.damping_c,
            self.drag_mu,
            self.dt,
        ):
            if not math.isfinite(val):
                raise RealityCompilerEvaluationError(
                    f"FAIL_CLOSED: valor não finito em MechanicsSample2D '{self.sample_id}'."
                )
        if self.dt <= 0.0:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: dt deve ser positivo em MechanicsSample2D '{self.sample_id}'."
            )

    def to_observation_record(self, index: int) -> ObservationRecord:
        """Serializa a amostra 2D em ObservationRecord canônico para selagem no HoldoutVault."""
        target_norm = math.hypot(self.next_position_2d[0], self.next_position_2d[1])
        payload_digest = hashlib.sha256(
            json.dumps(
                {
                    "sample_id": self.sample_id,
                    "regime": self.regime.value,
                    "pos": [_normalize_float_for_hash(v) for v in self.position_2d],
                    "vel": [_normalize_float_for_hash(v) for v in self.velocity_2d],
                    "force": [_normalize_float_for_hash(v) for v in self.external_force_2d],
                    "next_pos": [_normalize_float_for_hash(v) for v in self.next_position_2d],
                },
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()
        return ObservationRecord(
            record_id=self.sample_id,
            x=float(index),
            y=target_norm,
            metadata=(
                ("regime", self.regime.value),
                ("dimensions", "2"),
                ("sample_sha256", payload_digest),
            ),
        )


@dataclass(frozen=True)
class Rejection3DProbeResult:
    """Resultado do probe negativo confirmando rejeição fail-closed de entradas 3D."""

    attempted_dimensions: int
    attempted_axes: tuple[str, ...]
    rejected_3d: bool
    error_type: str
    error_message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted_dimensions": self.attempted_dimensions,
            "attempted_axes": list(self.attempted_axes),
            "rejected_3d": self.rejected_3d,
            "error_type": self.error_type,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class RcLab002Report:
    """Relatório auditável e reproduzível do laboratório RC-LAB-002."""

    lab_id: str
    seed: int
    dimensional_scope_envelope: Mechanics2DScopeEnvelope
    material_regimes: tuple[MaterialRegime2D, ...]
    train_count: int
    holdout_count: int
    failure_threshold: float
    holdout_commitment_sha256: str
    specialist_report: Mechanics2DHoldoutFailureReport
    unified_report: Mechanics2DHoldoutFailureReport
    kinematic_baseline_report: Mechanics2DHoldoutFailureReport
    random_baseline_report: Mechanics2DHoldoutFailureReport
    baseline_comparisons: tuple[Mechanics2DBaselineComparison, ...]
    specialist_beats_unified: bool
    specialist_vs_unified_rmse_ratio: float
    specialist_vs_unified_failure_rate_delta: float
    rejection_3d_probe: Rejection3DProbeResult
    ledger_head_hash: str
    ledger_length: int
    report_sha256: str

    @property
    def holdout_failure_rates(self) -> dict[str, Mechanics2DHoldoutFailureReport]:
        """Mapa indexado por papel do modelo para os relatórios de taxa de falha em holdout."""
        return {
            "specialist": self.specialist_report,
            "unified": self.unified_report,
            "kinematic_baseline": self.kinematic_baseline_report,
            "random_baseline": self.random_baseline_report,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório completo do RC-LAB-002 para dicionário JSON-safe."""
        return {
            "lab_id": self.lab_id,
            "seed": self.seed,
            "dimensional_scope_envelope": self.dimensional_scope_envelope.to_dict(),
            "material_regimes": [regime.value for regime in self.material_regimes],
            "train_count": self.train_count,
            "holdout_count": self.holdout_count,
            "failure_threshold": round(float(self.failure_threshold), 6),
            "holdout_commitment_sha256": self.holdout_commitment_sha256,
            "holdout_failure_rates": {
                role: rep.to_dict() for role, rep in self.holdout_failure_rates.items()
            },
            "baseline_comparisons": [comp.to_dict() for comp in self.baseline_comparisons],
            "specialist_vs_unified": {
                "specialist_beats_unified": self.specialist_beats_unified,
                "specialist_rmse": round(float(self.specialist_report.rmse), 6),
                "unified_rmse": round(float(self.unified_report.rmse), 6),
                "rmse_reduction_ratio": round(float(self.specialist_vs_unified_rmse_ratio), 6),
                "specialist_failure_rate": round(float(self.specialist_report.failure_rate), 6),
                "unified_failure_rate": round(float(self.unified_report.failure_rate), 6),
                "failure_rate_delta": round(
                    float(self.specialist_vs_unified_failure_rate_delta), 6
                ),
            },
            "rejection_3d_probe": self.rejection_3d_probe.to_dict(),
            "ledger_head_hash": self.ledger_head_hash,
            "ledger_length": self.ledger_length,
            "report_sha256": self.report_sha256,
        }


def default_2d_scope_envelope() -> Mechanics2DScopeEnvelope:
    """Retorna o envelope dimensional canônico 2D do RC-LAB-002."""
    return Mechanics2DScopeEnvelope(
        domain_id=RC_LAB_002_DOMAIN_ID,
        allowed_dimensions=2,
        coordinate_axes=("x", "y"),
        material_regime="non_fixed_2d_mechanics",
        rejects_higher_dimensions=True,
    )


def _generate_synthetic_2d_dataset(
    seed: int,
    *,
    samples_per_regime: int = 40,
    dt: float = 0.25,
    noise_sigma: float = 0.004,
) -> tuple[tuple[MechanicsSample2D, ...], tuple[MechanicsSample2D, ...]]:
    """Gera partições determinísticas de treino e holdout para mecânica 2D de materiais não-fixos."""
    rng = random.Random(seed)
    all_samples: list[MechanicsSample2D] = []
    regimes = (
        MaterialRegime2D.ELASTIC_2D,
        MaterialRegime2D.VISCOELASTIC_2D,
        MaterialRegime2D.GRANULAR_DAMPED_2D,
    )

    sample_counter = 0
    for regime in regimes:
        for _ in range(samples_per_regime):
            px = rng.uniform(-2.0, 2.0)
            py = rng.uniform(-2.0, 2.0)
            vx = rng.uniform(-2.0, 2.0)
            vy = rng.uniform(-2.0, 2.0)
            fx = rng.uniform(-1.5, 1.5)
            fy = rng.uniform(-1.5, 1.5)

            if regime is MaterialRegime2D.ELASTIC_2D:
                k = rng.uniform(3.5, 5.5)
                c = 0.0
                mu = 0.0
                ax = -k * px + fx
                ay = -k * py + fy
            elif regime is MaterialRegime2D.VISCOELASTIC_2D:
                k = rng.uniform(1.5, 3.0)
                c = rng.uniform(2.5, 4.0)
                mu = 0.0
                ax = -k * px - c * vx + fx
                ay = -k * py - c * vy + fy
            else:
                k = 0.0
                c = rng.uniform(0.8, 1.4)
                mu = rng.uniform(1.8, 3.0)
                speed = math.hypot(vx, vy)
                ax = -mu * speed * vx - c * vx + fx
                ay = -mu * speed * vy - c * vy + fy

            half_dt2 = 0.5 * (dt**2)
            nx = px + vx * dt + ax * half_dt2 + rng.gauss(0.0, noise_sigma)
            ny = py + vy * dt + ay * half_dt2 + rng.gauss(0.0, noise_sigma)

            all_samples.append(
                MechanicsSample2D(
                    sample_id=f"rc-lab-002-{regime.value}-{sample_counter:03d}",
                    regime=regime,
                    position_2d=(px, py),
                    velocity_2d=(vx, vy),
                    external_force_2d=(fx, fy),
                    stiffness_k=k,
                    damping_c=c,
                    drag_mu=mu,
                    dt=dt,
                    next_position_2d=(nx, ny),
                )
            )
            sample_counter += 1

    # Particionamento estratificado determinístico por regime (60% treino, 40% holdout).
    train_samples: list[MechanicsSample2D] = []
    holdout_samples: list[MechanicsSample2D] = []
    for regime in regimes:
        bucket = [s for s in all_samples if s.regime is regime]
        indices = list(range(len(bucket)))
        rng.shuffle(indices)
        split_idx = int(len(bucket) * 0.6)
        train_samples.extend(bucket[i] for i in sorted(indices[:split_idx]))
        holdout_samples.extend(bucket[i] for i in sorted(indices[split_idx:]))

    return tuple(train_samples), tuple(holdout_samples)


def _fit_ols_multivariate(
    design_rows: Sequence[Sequence[float]],
    targets: Sequence[float],
    *,
    ridge_eps: float = 1e-9,
) -> tuple[float, ...]:
    """Ajusta regressão linear multivariada por equações normais com regularização mínima."""
    if not design_rows or len(design_rows) != len(targets):
        raise ValueError("Matriz de design vazia ou incompatível com vetor de alvos.")
    dim = len(design_rows[0])
    xtx: list[list[float]] = [[0.0] * dim for _ in range(dim)]
    xty: list[float] = [0.0] * dim
    for row, target in zip(design_rows, targets, strict=True):
        for i in range(dim):
            xty[i] += row[i] * target
            for j in range(dim):
                xtx[i][j] += row[i] * row[j]
    for i in range(dim):
        xtx[i][i] += ridge_eps
    return tuple(_solve_linear_system(xtx, xty))


def _dot(weights: Sequence[float], features: Sequence[float]) -> float:
    return sum(w * f for w, f in zip(weights, features, strict=True))


def _unified_features_axis(sample: MechanicsSample2D, axis: int) -> tuple[float, ...]:
    """Base linear compartilhada usada pelo modelo unificado sem especialização de regime."""
    return (
        1.0,
        sample.position_2d[axis],
        sample.velocity_2d[axis],
        sample.external_force_2d[axis],
    )


def _specialist_features_axis(sample: MechanicsSample2D, axis: int) -> tuple[float, ...]:
    """Base física 2D especializada por regime de material não-fixo."""
    pos = sample.position_2d[axis]
    vel = sample.velocity_2d[axis]
    force = sample.external_force_2d[axis]
    if sample.regime is MaterialRegime2D.ELASTIC_2D:
        return (1.0, pos, vel, sample.stiffness_k * pos, force)
    if sample.regime is MaterialRegime2D.VISCOELASTIC_2D:
        return (1.0, pos, vel, sample.stiffness_k * pos, sample.damping_c * vel, force)
    speed = math.hypot(sample.velocity_2d[0], sample.velocity_2d[1])
    return (1.0, pos, vel, sample.damping_c * vel, sample.drag_mu * speed * vel, force)


def _fit_unified_model(
    train_samples: Sequence[MechanicsSample2D],
) -> Callable[[MechanicsSample2D], tuple[float, float]]:
    """Ajusta um modelo linear 2D único sobre todos os regimes materiais simultaneamente."""
    weights_by_axis: list[tuple[float, ...]] = []
    for axis in (0, 1):
        rows = [_unified_features_axis(s, axis) for s in train_samples]
        targets = [s.next_position_2d[axis] for s in train_samples]
        weights_by_axis.append(_fit_ols_multivariate(rows, targets))

    w_x, w_y = weights_by_axis

    def _predict(sample: MechanicsSample2D) -> tuple[float, float]:
        return (
            _dot(w_x, _unified_features_axis(sample, 0)),
            _dot(w_y, _unified_features_axis(sample, 1)),
        )

    return _predict


def _fit_specialist_model(
    train_samples: Sequence[MechanicsSample2D],
) -> Callable[[MechanicsSample2D], tuple[float, float]]:
    """Ajusta regressores 2D especializados por regime material estritamente no treino."""
    regime_weights: dict[MaterialRegime2D, tuple[tuple[float, ...], tuple[float, ...]]] = {}
    for regime in MaterialRegime2D:
        subset = [s for s in train_samples if s.regime is regime]
        w_x = _fit_ols_multivariate(
            [_specialist_features_axis(s, 0) for s in subset],
            [s.next_position_2d[0] for s in subset],
        )
        w_y = _fit_ols_multivariate(
            [_specialist_features_axis(s, 1) for s in subset],
            [s.next_position_2d[1] for s in subset],
        )
        regime_weights[regime] = (w_x, w_y)

    def _predict(sample: MechanicsSample2D) -> tuple[float, float]:
        w_x, w_y = regime_weights[sample.regime]
        return (
            _dot(w_x, _specialist_features_axis(sample, 0)),
            _dot(w_y, _specialist_features_axis(sample, 1)),
        )

    return _predict


def _make_kinematic_baseline() -> Callable[[MechanicsSample2D], tuple[float, float]]:
    """Baseline cinemático puro sem forças materiais: r(t+dt) = r(t) + v(t)*dt."""

    def _predict(sample: MechanicsSample2D) -> tuple[float, float]:
        return (
            sample.position_2d[0] + sample.velocity_2d[0] * sample.dt,
            sample.position_2d[1] + sample.velocity_2d[1] * sample.dt,
        )

    return _predict


def _make_random_baseline(
    train_samples: Sequence[MechanicsSample2D],
    *,
    seed: int,
) -> Callable[[MechanicsSample2D], tuple[float, float]]:
    """Baseline aleatório determinístico limitado à envoltória espacial do treino."""
    xs = [s.next_position_2d[0] for s in train_samples]
    ys = [s.next_position_2d[1] for s in train_samples]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    rng = random.Random(seed ^ 0x5A5A5A5A)

    def _predict(_sample: MechanicsSample2D) -> tuple[float, float]:
        return (rng.uniform(min_x, max_x), rng.uniform(min_y, max_y))

    return _predict


def _evaluate_model_on_sealed_holdout(
    *,
    model_id: str,
    model_family: str,
    model_role: str,
    predictor: Callable[[MechanicsSample2D], tuple[float, float]],
    holdout_samples: Sequence[MechanicsSample2D],
    vault: SealedHoldoutVault,
    audit_token: str,
    failure_threshold: float,
    ledger: NegativeEvidenceLedger,
    theory_version: int,
) -> Mechanics2DHoldoutFailureReport:
    """Avalia um modelo 2D sobre o holdout selado com abertura auditada e taxa de falha."""
    records, receipt = vault.open_for_evaluation(audit_token)
    if len(records) != len(holdout_samples):
        raise RealityCompilerEvaluationError(
            "FAIL_CLOSED: divergência entre registros selados no cofre e amostras 2D de holdout."
        )

    squared_errors: list[float] = []
    abs_errors: list[float] = []
    failed_samples = 0

    for sample in holdout_samples:
        pred_x, pred_y = predictor(sample)
        if not (math.isfinite(pred_x) and math.isfinite(pred_y)):
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: predição 2D não finita emitida por '{model_id}'."
            )
        err_2d = math.hypot(
            pred_x - sample.next_position_2d[0], pred_y - sample.next_position_2d[1]
        )
        squared_errors.append(err_2d**2)
        abs_errors.append(err_2d)
        if err_2d > failure_threshold:
            failed_samples += 1

    total_samples = len(holdout_samples)
    rmse = math.sqrt(sum(squared_errors) / total_samples)
    mae = sum(abs_errors) / total_samples
    max_abs_error = max(abs_errors)
    failure_rate = failed_samples / total_samples

    if failure_rate <= DEFAULT_VERIFICATION_FAILURE_RATE_MAX:
        status = EmpiricalValidityStatus.VERIFIED_IN_SCOPE
    elif failure_rate >= DEFAULT_FALSIFICATION_FAILURE_RATE_MIN:
        status = EmpiricalValidityStatus.FALSIFIED
        ledger.append_falsification(
            hypothesis_id=model_id,
            theory_version=theory_version,
            reason=(
                f"Taxa de falha em holdout 2D ({failure_rate:.4f}) atingiu ou excedeu o "
                f"limiar de falsificação ({DEFAULT_FALSIFICATION_FAILURE_RATE_MIN:.2f}); "
                f"RMSE={rmse:.6f}."
            ),
            residual_rmse=rmse,
            holdout_commitment_sha256=receipt.commitment_sha256,
        )
    else:
        status = EmpiricalValidityStatus.UNDERDETERMINED

    return Mechanics2DHoldoutFailureReport(
        model_id=model_id,
        model_family=model_family,
        model_role=model_role,
        total_samples=total_samples,
        failed_samples=failed_samples,
        failure_rate=failure_rate,
        failure_threshold=failure_threshold,
        rmse=rmse,
        mae=mae,
        max_abs_error=max_abs_error,
        holdout_commitment_sha256=receipt.commitment_sha256,
        audit_token_hash=receipt.audit_token_hash,
        status=status,
    )


def _compare_candidate_to_baseline(
    candidate: Mechanics2DHoldoutFailureReport,
    baseline: Mechanics2DHoldoutFailureReport,
    *,
    baseline_kind: str,
) -> Mechanics2DBaselineComparison:
    """Constrói Mechanics2DBaselineComparison auditável entre modelo candidato e baseline."""
    rmse_reduction_ratio = (
        (baseline.rmse - candidate.rmse) / baseline.rmse if baseline.rmse > 0.0 else 0.0
    )
    failure_rate_delta = baseline.failure_rate - candidate.failure_rate
    beats_baseline = (
        candidate.rmse < baseline.rmse and candidate.failure_rate <= baseline.failure_rate
    )
    return Mechanics2DBaselineComparison(
        candidate_model_id=candidate.model_id,
        candidate_role=candidate.model_role,
        baseline_model_id=baseline.model_id,
        baseline_kind=baseline_kind,
        candidate_rmse=candidate.rmse,
        baseline_rmse=baseline.rmse,
        candidate_failure_rate=candidate.failure_rate,
        baseline_failure_rate=baseline.failure_rate,
        rmse_reduction_ratio=rmse_reduction_ratio,
        failure_rate_delta=failure_rate_delta,
        beats_baseline=beats_baseline,
        holdout_commitment_sha256=candidate.holdout_commitment_sha256,
    )


def _run_3d_rejection_probe(envelope: Mechanics2DScopeEnvelope) -> Rejection3DProbeResult:
    """Executa probe negativo comprovando rejeição fail-closed de entradas 3D."""
    try:
        envelope.validate_dimensions(3, axes=("x", "y", "z"), context="RC-LAB-002:probe_3d")
    except ScopeBoundaryError as exc:
        return Rejection3DProbeResult(
            attempted_dimensions=3,
            attempted_axes=("x", "y", "z"),
            rejected_3d=True,
            error_type=type(exc).__name__,
            error_message=str(exc),
        )
    raise ScopeBoundaryError(
        "FAIL_CLOSED: probe negativo 3D não foi rejeitado pelo Mechanics2DScopeEnvelope."
    )


def run_rc_lab_002(
    seed: int = 42,
    *,
    dimensions: int = 2,
    failure_threshold: float = DEFAULT_FAILURE_THRESHOLD,
) -> RcLab002Report:
    """Executa ponta-a-ponta o laboratório RC-LAB-002 (2D Non-Fixed Material Mechanics).

    Valida estritamente o envelope dimensional 2D (rejeitando 3D em modo fail-closed),
    gera dados 2D sintéticos determinísticos para 3 regimes de materiais não-fixos,
    sela o holdout no `SealedHoldoutVault` antes do ajuste, compara modelos
    especialista vs. unificado contra baselines cinemático e aleatório e registra
    modelos falsificados no `NegativeEvidenceLedger`.
    """
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise RealityCompilerEvaluationError("FAIL_CLOSED: seed deve ser inteiro em RC-LAB-002.")
    if (
        isinstance(failure_threshold, bool)
        or not isinstance(failure_threshold, (int, float))
        or not math.isfinite(failure_threshold)
        or failure_threshold <= 0.0
    ):
        raise RealityCompilerEvaluationError(
            "FAIL_CLOSED: failure_threshold deve ser número finito positivo em RC-LAB-002."
        )

    envelope = default_2d_scope_envelope()
    # Validação fail-closed imediata do escopo dimensional (rejeita 3D ou qualquer dimensão != 2).
    envelope.validate_dimensions(dimensions, context="run_rc_lab_002")

    train_samples, holdout_samples = _generate_synthetic_2d_dataset(seed)
    holdout_records = tuple(
        sample.to_observation_record(idx) for idx, sample in enumerate(holdout_samples)
    )

    token_specialist = f"rc-lab-002-seed-{seed}-specialist"
    token_unified = f"rc-lab-002-seed-{seed}-unified"
    token_kinematic = f"rc-lab-002-seed-{seed}-kinematic"
    token_random = f"rc-lab-002-seed-{seed}-random"

    # Selagem obrigatória do holdout ANTES do treinamento (RC-I08).
    vault = SealedHoldoutVault(
        holdout_records,
        audit_token=token_specialist,
        vault_id=f"rc-lab-002-vault-seed-{seed}",
    )
    ledger = NegativeEvidenceLedger()

    # Ajuste estrito na partição de treino (sem acesso ao holdout).
    specialist_predictor = _fit_specialist_model(train_samples)
    unified_predictor = _fit_unified_model(train_samples)
    kinematic_predictor = _make_kinematic_baseline()
    random_predictor = _make_random_baseline(train_samples, seed=seed)

    # Transição controlada para avaliação independente em holdout com rotação de token.
    vault.enter_independent_evaluation()

    specialist_report = _evaluate_model_on_sealed_holdout(
        model_id="rc-lab-002-specialist-2d",
        model_family="regime_specialist_ols_2d",
        model_role="specialist",
        predictor=specialist_predictor,
        holdout_samples=holdout_samples,
        vault=vault,
        audit_token=token_specialist,
        failure_threshold=float(failure_threshold),
        ledger=ledger,
        theory_version=1,
    )

    vault.rotate_audit_token(token_unified)
    unified_report = _evaluate_model_on_sealed_holdout(
        model_id="rc-lab-002-unified-2d",
        model_family="shared_linear_ols_2d",
        model_role="unified",
        predictor=unified_predictor,
        holdout_samples=holdout_samples,
        vault=vault,
        audit_token=token_unified,
        failure_threshold=float(failure_threshold),
        ledger=ledger,
        theory_version=2,
    )

    vault.rotate_audit_token(token_kinematic)
    kinematic_report = _evaluate_model_on_sealed_holdout(
        model_id="rc-lab-002-kinematic-baseline-2d",
        model_family="constant_velocity_kinematic_2d",
        model_role="kinematic_baseline",
        predictor=kinematic_predictor,
        holdout_samples=holdout_samples,
        vault=vault,
        audit_token=token_kinematic,
        failure_threshold=float(failure_threshold),
        ledger=ledger,
        theory_version=3,
    )

    vault.rotate_audit_token(token_random)
    random_report = _evaluate_model_on_sealed_holdout(
        model_id="rc-lab-002-random-baseline-2d",
        model_family="uniform_random_2d",
        model_role="random_baseline",
        predictor=random_predictor,
        holdout_samples=holdout_samples,
        vault=vault,
        audit_token=token_random,
        failure_threshold=float(failure_threshold),
        ledger=ledger,
        theory_version=4,
    )

    vault.archive()
    ledger_head_hash = ledger.verify_integrity()

    baseline_comparisons = (
        _compare_candidate_to_baseline(
            specialist_report, kinematic_report, baseline_kind="kinematic"
        ),
        _compare_candidate_to_baseline(specialist_report, random_report, baseline_kind="random"),
        _compare_candidate_to_baseline(unified_report, kinematic_report, baseline_kind="kinematic"),
        _compare_candidate_to_baseline(unified_report, random_report, baseline_kind="random"),
    )

    specialist_beats_unified = (
        specialist_report.rmse < unified_report.rmse
        and specialist_report.failure_rate <= unified_report.failure_rate
    )
    specialist_vs_unified_rmse_ratio = (
        (unified_report.rmse - specialist_report.rmse) / unified_report.rmse
        if unified_report.rmse > 0.0
        else 0.0
    )
    specialist_vs_unified_failure_rate_delta = (
        unified_report.failure_rate - specialist_report.failure_rate
    )

    rejection_3d_probe = _run_3d_rejection_probe(envelope)

    regimes = (
        MaterialRegime2D.ELASTIC_2D,
        MaterialRegime2D.VISCOELASTIC_2D,
        MaterialRegime2D.GRANULAR_DAMPED_2D,
    )
    canonical_payload = {
        "lab_id": RC_LAB_002_ID,
        "seed": seed,
        "dimensional_scope_envelope": envelope.to_dict(),
        "material_regimes": [r.value for r in regimes],
        "train_count": len(train_samples),
        "holdout_count": len(holdout_samples),
        "failure_threshold": _normalize_float_for_hash(float(failure_threshold)),
        "holdout_commitment_sha256": vault.commitment.commitment_sha256,
        "specialist_report": specialist_report.to_dict(),
        "unified_report": unified_report.to_dict(),
        "kinematic_baseline_report": kinematic_report.to_dict(),
        "random_baseline_report": random_report.to_dict(),
        "baseline_comparisons": [c.to_dict() for c in baseline_comparisons],
        "specialist_beats_unified": specialist_beats_unified,
        "rejection_3d_probe": rejection_3d_probe.to_dict(),
        "ledger_head_hash": ledger_head_hash,
        "ledger_length": len(ledger.entries),
    }

    return RcLab002Report(
        lab_id=RC_LAB_002_ID,
        seed=seed,
        dimensional_scope_envelope=envelope,
        material_regimes=regimes,
        train_count=len(train_samples),
        holdout_count=len(holdout_samples),
        failure_threshold=float(failure_threshold),
        holdout_commitment_sha256=vault.commitment.commitment_sha256,
        specialist_report=specialist_report,
        unified_report=unified_report,
        kinematic_baseline_report=kinematic_report,
        random_baseline_report=random_report,
        baseline_comparisons=baseline_comparisons,
        specialist_beats_unified=specialist_beats_unified,
        specialist_vs_unified_rmse_ratio=specialist_vs_unified_rmse_ratio,
        specialist_vs_unified_failure_rate_delta=specialist_vs_unified_failure_rate_delta,
        rejection_3d_probe=rejection_3d_probe,
        ledger_head_hash=ledger_head_hash,
        ledger_length=len(ledger.entries),
        report_sha256=_canonical_sha256(canonical_payload),
    )


__all__ = [
    "DEFAULT_FAILURE_THRESHOLD",
    "RC_LAB_002_DOMAIN_ID",
    "RC_LAB_002_ID",
    "MaterialRegime2D",
    "Mechanics2DBaselineComparison",
    "Mechanics2DHoldoutFailureReport",
    "Mechanics2DScopeEnvelope",
    "MechanicsSample2D",
    "RcLab002Report",
    "Rejection3DProbeResult",
    "default_2d_scope_envelope",
    "run_rc_lab_002",
]
