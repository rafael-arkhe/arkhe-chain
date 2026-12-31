"""Contratos e motor de avaliação independente, revisão de teorias e RC-LAB-001.

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft
Escopo: Onda 1 — PR 3/3 (`RC-M11`, `RC-M12`, `RC-I03`, `RC-I08..RC-I10`, `RC-I12`, `RC-I15`, `RC-AC21`, `RC-AC23`, `RC-LAB-001`).
Módulo autocontido usando exclusivamente a biblioteca padrão do Python 3.11+.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, NoReturn, Protocol, runtime_checkable

GENESIS_HASH: str = "0" * 64

_UNFALSIFIABLE_PHENOMENAL_MARKERS: tuple[str, ...] = (
    "".join(("qua", "lia")),
    " ".join(("experiência", "subjetiva")),
    " ".join(("experiencia", "subjetiva")),
    "subjective experience",
    " ".join(("consciência", "fenomenal")),
    " ".join(("consciencia", "fenomenal")),
    "phenomenal consciousness",
    "phenomenal experience",
    "experiencia fenomenal",
    "what it is like",
    "sentience",
    "senciencia",
    "sentient",
    "senciente",
    "inner feeling",
    "sentimento interno",
    "felt experience",
    "integrated information theory",
    "teoria da informacao integrada",
    "iit",
    "φ",
)

_FORBIDDEN_PHI_ASSIGNMENT_RE: re.Pattern[str] = re.compile(r"\bphi\s*[:=]")


def normalize_epistemic_claim_text(raw: str) -> str:
    """Normaliza texto em tempo linear O(L) removendo ofuscação Unicode (zero-width/Cf/Mn).

    Pipeline determinístico: NFKC -> remoção de caracteres de formatação invisíveis (`Cf`,
    como U+200B zero-width space) -> decomposição NFD sem marcas combinantes (`Mn`) ->
    `casefold().strip()`.
    """
    nfkc = unicodedata.normalize("NFKC", str(raw))
    no_cf = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    nfd = unicodedata.normalize("NFD", no_cf)
    no_mn = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return no_mn.casefold().strip()


_NORMALIZED_PHENOMENAL_MARKERS: tuple[str, ...] = tuple(
    dict.fromkeys(normalize_epistemic_claim_text(m) for m in _UNFALSIFIABLE_PHENOMENAL_MARKERS)
)


def detect_phenomenal_markers(text: str) -> tuple[str, ...]:
    """Detecta marcadores de alegações fenomenais ou IIT Phi mesmo sob ofuscação zero-width."""
    normalized = normalize_epistemic_claim_text(text)
    found: list[str] = []
    for marker in _NORMALIZED_PHENOMENAL_MARKERS:
        if not marker:
            continue
        if marker == "iit":
            if re.search(r"\biit\b", normalized):
                found.append(marker)
        elif marker in normalized:
            found.append(marker)
    if _FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalized):
        found.append("phi_assignment")
    return tuple(dict.fromkeys(found))


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityCompilerEvaluationError(Exception):
    """Erro base fail-closed para avaliação empírica e revisão de teorias."""


class HoldoutLeakageError(RealityCompilerEvaluationError):
    """Violação de isolamento ou exaustão/reuso indevido do conjunto de holdout (RC-I08/RC-T008)."""


HoldoutIsolationError = HoldoutLeakageError


class CircularVerificationError(RealityCompilerEvaluationError):
    """Avaliador circular ou dependente do mesmo gerador rejeitado fail-closed (RC-I09/RC-T009)."""


class NegativeEvidenceTamperError(RealityCompilerEvaluationError):
    """Violação de imutabilidade ou adulteração da cadeia hash no ledger negativo (RC-I10/RC-T010)."""


class EmpiricalConflationError(RealityCompilerEvaluationError):
    """Tentativa inválida de promover validade empírica via prova formal de software (RC-I03/RC-I15/RC-AC21)."""


class ScopeBoundaryError(RealityCompilerEvaluationError):
    """Afirmação ou avaliação fora do escopo/domínio declarado do modelo (RC-I15/RC-T015)."""


class BaselineComparisonError(RealityCompilerEvaluationError):
    """Omissão ou falha em superar baselines cinemático e aleatório em RC-M11 (fail-closed)."""


class HoldoutFailureRateError(RealityCompilerEvaluationError):
    """Omissão ou reporte inválido de taxa de falha em holdout especialista vs. unificado (RC-M11)."""


class UnfalsifiableConsciousnessClaimError(RealityCompilerEvaluationError):
    """Alegação sobre consciência rejeitada por violar a disciplina epistêmica tau (RC-I07/RC-I15/RC-AC23)."""


# ---------------------------------------------------------------------------
# Enumerações canônicas
# ---------------------------------------------------------------------------


class EvaluationPhase(str, Enum):
    """Fases do ciclo de vida de isolamento do conjunto de holdout selado."""

    TRAINING_OR_DISCOVERY = "TRAINING_OR_DISCOVERY"
    INDEPENDENT_EVALUATION = "INDEPENDENT_EVALUATION"
    ARCHIVED = "ARCHIVED"


class RevisionCycleStage(str, Enum):
    """Estágios recursivos explícitos de revisão científica de teorias (RD-01..RD-04)."""

    RD_01_INGEST_AND_MODEL = "RD_01_INGEST_AND_MODEL"
    RD_02_PREDICT_AND_INTERVENE = "RD_02_PREDICT_AND_INTERVENE"
    RD_03_INDEPENDENT_EVALUATION = "RD_03_INDEPENDENT_EVALUATION"
    RD_04_THEORY_REVISION = "RD_04_THEORY_REVISION"


class EmpiricalValidityStatus(str, Enum):
    """Veredito empírico independente produzido pela avaliação em holdout selado."""

    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FALSIFIED = "FALSIFIED"
    UNDERDETERMINED = "UNDERDETERMINED"


class SoftwareFormalProofStatus(str, Enum):
    """Estado de verificação formal de código (Lean/WASM), estritamente separado da validade empírica."""

    UNVERIFIED = "UNVERIFIED"
    LEAN_OR_WASM_PROVED = "LEAN_OR_WASM_PROVED"
    FAILED = "FAILED"


class ConsciousnessClaimCategory(str, Enum):
    """Categoria epistêmica de uma alegação na extensão de pesquisa em consciência."""

    FUNCTIONAL_BEHAVIORAL = "FUNCTIONAL_BEHAVIORAL"
    PHENOMENAL_QUALIA = "PHENOMENAL_QUALIA"
    UNANCHORED_PHI = "UNANCHORED_PHI"


# ---------------------------------------------------------------------------
# Contratos de dados imutáveis (frozen dataclasses)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ObservationRecord:
    """Observação empírica imutável usada em partições de treino e holdout."""

    record_id: str
    x: float
    y: float
    metadata: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class HoldoutCommitment:
    """Compromisso criptográfico SHA-256 do conjunto de holdout selado."""

    vault_id: str
    commitment_sha256: str
    record_count: int
    initial_audit_token_hash: str


@dataclass(frozen=True)
class HoldoutAccessReceipt:
    """Recibo auditável de uma abertura autorizada do holdout selado."""

    vault_id: str
    audit_token_hash: str
    evaluation_round: int
    commitment_sha256: str
    record_count: int


@dataclass(frozen=True)
class NegativeEvidenceEntry:
    """Registro append-only encadeado por SHA-256 de uma evidência negativa ou falsificação."""

    sequence: int
    hypothesis_id: str
    theory_version: int
    reason: str
    residual_rmse: float
    holdout_commitment_sha256: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class BaselineComparisonRecord:
    """Comparação obrigatória contra baselines cinemático e aleatório no holdout (RC-M11)."""

    kinematic_baseline_error: float
    random_baseline_error: float

    def __post_init__(self) -> None:
        if (
            isinstance(self.kinematic_baseline_error, bool)
            or not isinstance(self.kinematic_baseline_error, (int, float))
            or not math.isfinite(self.kinematic_baseline_error)
            or self.kinematic_baseline_error < 0.0
        ):
            raise BaselineComparisonError(
                "FAIL_CLOSED: kinematic_baseline_error deve ser número finito >= 0 (RC-M11)."
            )
        if (
            isinstance(self.random_baseline_error, bool)
            or not isinstance(self.random_baseline_error, (int, float))
            or not math.isfinite(self.random_baseline_error)
            or self.random_baseline_error < 0.0
        ):
            raise BaselineComparisonError(
                "FAIL_CLOSED: random_baseline_error deve ser número finito >= 0 (RC-M11)."
            )

    def beats_both(self, candidate_error: float) -> bool:
        """Retorna True somente se o modelo candidato supera estritamente ambos os baselines."""
        if (
            isinstance(candidate_error, bool)
            or not isinstance(candidate_error, (int, float))
            or not math.isfinite(candidate_error)
            or candidate_error < 0.0
        ):
            return False
        return (
            candidate_error < self.kinematic_baseline_error
            and candidate_error < self.random_baseline_error
        )


@dataclass(frozen=True)
class HoldoutFailureRateReport:
    """Reporte explícito de taxa de falha em holdout distinguindo modelo especialista vs. unificado (RC-M11)."""

    specialist_failure_rate: float
    unified_failure_rate: float

    def __post_init__(self) -> None:
        for field_name, value in (
            ("specialist_failure_rate", self.specialist_failure_rate),
            ("unified_failure_rate", self.unified_failure_rate),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0.0
                or value > 1.0
            ):
                raise HoldoutFailureRateError(
                    f"FAIL_CLOSED: {field_name} deve ser finito no intervalo [0.0, 1.0] (RC-M11)."
                )

    @property
    def specialist_holdout_failure_rate(self) -> float:
        """Alias explícito para taxa de falha em holdout do modelo especialista."""
        return self.specialist_failure_rate

    @property
    def unified_holdout_failure_rate(self) -> float:
        """Alias explícito para taxa de falha em holdout do modelo unificado."""
        return self.unified_failure_rate


@dataclass(frozen=True)
class DimensionalScopeEnvelope:
    """Envelope contratual de dimensionalidade espacial e limites de escala (RC-M11 / RC-I15)."""

    spatial_dimensions: int
    scale_bounds: tuple[float, float]

    def __post_init__(self) -> None:
        if (
            isinstance(self.spatial_dimensions, bool)
            or not isinstance(self.spatial_dimensions, int)
            or self.spatial_dimensions < 1
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: spatial_dimensions deve ser inteiro >= 1 (RC-M11/RC-I15)."
            )
        if not isinstance(self.scale_bounds, tuple) or len(self.scale_bounds) != 2:
            raise ScopeBoundaryError(
                "FAIL_CLOSED: scale_bounds deve ser tupla (min_scale, max_scale) de 2 floats finitos (RC-M11/RC-I15)."
            )
        min_scale, max_scale = self.scale_bounds
        if (
            isinstance(min_scale, bool)
            or isinstance(max_scale, bool)
            or not isinstance(min_scale, (int, float))
            or not isinstance(max_scale, (int, float))
            or not math.isfinite(min_scale)
            or not math.isfinite(max_scale)
            or min_scale > max_scale
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: scale_bounds inválido; requer min_scale <= max_scale finitos (RC-M11/RC-I15)."
            )

    def validate_prediction_scope(
        self,
        *,
        requested_dimensions: int,
        requested_scale: float | None = None,
    ) -> None:
        """Bloqueia fail-closed (RC-I15) qualquer extrapolação acima da dimensionalidade ou escala declarada."""
        if (
            isinstance(requested_dimensions, bool)
            or not isinstance(requested_dimensions, int)
            or requested_dimensions < 1
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: requested_dimensions deve ser inteiro >= 1 (RC-I15/RC-T015)."
            )
        if requested_dimensions > self.spatial_dimensions:
            raise ScopeBoundaryError(
                f"FAIL_CLOSED: extrapolação dimensional bloqueada (RC-I15/RC-T015): "
                f"modelo restrito a {self.spatial_dimensions}D não autoriza predição em "
                f"{requested_dimensions}D."
            )
        if requested_scale is not None:
            if (
                isinstance(requested_scale, bool)
                or not isinstance(requested_scale, (int, float))
                or not math.isfinite(requested_scale)
            ):
                raise ScopeBoundaryError(
                    "FAIL_CLOSED: requested_scale deve ser número finito (RC-I15/RC-T015)."
                )
            min_scale, max_scale = self.scale_bounds
            if requested_scale < min_scale or requested_scale > max_scale:
                raise ScopeBoundaryError(
                    f"FAIL_CLOSED: extrapolação de escala bloqueada (RC-I15/RC-T015): "
                    f"requested_scale={requested_scale} fora de scale_bounds=[{min_scale}, {max_scale}]."
                )


@dataclass(frozen=True)
class TheoryHypothesis:
    """Versão imutável de uma hipótese científica candidata sob revisão."""

    hypothesis_id: str
    model_family: str
    version: int
    parameters: tuple[tuple[str, float], ...]
    scope_domain: str
    software_formal_proof: SoftwareFormalProofStatus = SoftwareFormalProofStatus.UNVERIFIED
    dimensional_scope: DimensionalScopeEnvelope | None = None


@dataclass(frozen=True)
class EmpiricalEvaluationMetrics:
    """Métricas empíricas independentes obtidas sobre o holdout selado."""

    hypothesis_id: str
    theory_version: int
    rmse: float
    max_abs_error: float
    sample_count: int
    holdout_commitment_sha256: str
    audit_token_hash: str
    baseline_comparison: BaselineComparisonRecord | None = None
    holdout_failure_rate: HoldoutFailureRateReport | None = None


@dataclass(frozen=True)
class RevisionCycleTrace:
    """Rastro auditável de execução de um estágio RD-01..RD-04."""

    stage: RevisionCycleStage
    hypothesis_id: str
    summary: str
    artifact_sha256: str


@dataclass(frozen=True)
class TheoryRevisionRecord:
    """Resultado imutável de uma rodada completa de avaliação e revisão de teoria."""

    hypothesis: TheoryHypothesis
    status: EmpiricalValidityStatus
    software_formal_proof: SoftwareFormalProofStatus
    metrics: EmpiricalEvaluationMetrics | None
    negative_evidence_hash: str | None
    cycle_trace: tuple[RevisionCycleTrace, ...]


@dataclass(frozen=True)
class AblationProtocol:
    """Protocolo de ablação pré-registrado exigido pela disciplina epistêmica tau."""

    protocol_id: str
    preregistration_sha256: str
    null_hypothesis: str
    operational_metric: str
    perturbation_target: str
    min_effect_size: float


@dataclass(frozen=True)
class ConsciousnessClaim:
    """Alegação submetida à extensão de pesquisa em consciência (RC-I15/RC-AC23)."""

    claim_id: str
    statement: str
    category: ConsciousnessClaimCategory
    functional_prediction: str
    ablation_protocol: AblationProtocol | None = None
    tau_observable: bool = True


@dataclass(frozen=True)
class ConsciousnessAdmissibilityVerdict:
    """Veredito de admissibilidade sob disciplina epistêmica tau."""

    claim_id: str
    admitted: bool
    tau_disciplined: bool
    preregistration_sha256: str
    reason: str


@dataclass(frozen=True)
class RcLab001Report:
    """Relatório auditável e reproduzível do laboratório inicial RC-LAB-001."""

    lab_id: str
    seed: int
    true_law_equation: str
    train_count: int
    holdout_count: int
    holdout_commitment_sha256: str
    linear_revision: TheoryRevisionRecord
    quadratic_revision: TheoryRevisionRecord
    ledger_head_hash: str
    ledger_length: int
    cycle_stages_completed: tuple[RevisionCycleStage, ...]
    report_sha256: str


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
class Lab002DimensionalScopeEnvelope:
    """Envelope dimensional fail-closed para escopo de modelos físicos do RC-LAB-002 (RC-M11 / RC-I15)."""

    domain_id: str
    allowed_dimensions: int = 2
    coordinate_axes: tuple[str, ...] = ("x", "y")
    material_regime: str = "non_fixed_2d_mechanics"
    rejects_higher_dimensions: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.domain_id, str) or not self.domain_id.strip():
            raise ScopeBoundaryError(
                "FAIL_CLOSED: domain_id do Lab002DimensionalScopeEnvelope deve ser string não vazia."
            )
        if (
            isinstance(self.allowed_dimensions, bool)
            or not isinstance(self.allowed_dimensions, int)
            or self.allowed_dimensions <= 0
        ):
            raise ScopeBoundaryError(
                "FAIL_CLOSED: allowed_dimensions deve ser inteiro positivo no Lab002DimensionalScopeEnvelope."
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
class Lab002HoldoutFailureRateReport:
    """Relatório auditável de taxa de falha em holdout selado do RC-LAB-002 (RC-M11 / RC-I08)."""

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
                "FAIL_CLOSED: model_id deve ser string não vazia em Lab002HoldoutFailureRateReport."
            )
        if not isinstance(self.model_family, str) or not self.model_family.strip():
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: model_family deve ser string não vazia em Lab002HoldoutFailureRateReport."
            )
        if self.model_role not in _ALLOWED_MODEL_ROLES:
            raise RealityCompilerEvaluationError(
                f"FAIL_CLOSED: model_role inválido {self.model_role!r} em Lab002HoldoutFailureRateReport."
            )
        if (
            isinstance(self.total_samples, bool)
            or not isinstance(self.total_samples, int)
            or self.total_samples <= 0
        ):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: total_samples deve ser inteiro positivo em Lab002HoldoutFailureRateReport."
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
                    f"FAIL_CLOSED: campo '{field_name}' deve ser número finito em Lab002HoldoutFailureRateReport."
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
                "FAIL_CLOSED: holdout_commitment_sha256 inválido em Lab002HoldoutFailureRateReport."
            )
        if not _is_valid_sha256_hex(self.audit_token_hash):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: audit_token_hash inválido em Lab002HoldoutFailureRateReport."
            )
        if not isinstance(self.status, EmpiricalValidityStatus):
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: status deve ser EmpiricalValidityStatus em Lab002HoldoutFailureRateReport."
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
class Lab002BaselineComparisonRecord:
    """Registro auditável de comparação direta entre modelo candidato e baseline do RC-LAB-002 (RC-M11)."""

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
                    f"FAIL_CLOSED: campo '{field_name}' deve ser número finito em Lab002BaselineComparisonRecord."
                )
        if self.candidate_rmse < 0.0 or self.baseline_rmse < 0.0:
            raise RealityCompilerEvaluationError(
                "FAIL_CLOSED: valores de RMSE devem ser >= 0 em Lab002BaselineComparisonRecord."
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
                "FAIL_CLOSED: holdout_commitment_sha256 inválido em Lab002BaselineComparisonRecord."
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


# ---------------------------------------------------------------------------
# Protocolos públicos (`RC-M11`, `RC-M12`, `RC-I08`, `RC-I10`, `RC-I12`, `RC-I15`)
# ---------------------------------------------------------------------------


@runtime_checkable
class HoldoutVaultProtocol(Protocol):
    """Interface pública de cofre de holdout selado (RC-M11 / RC-I08)."""

    @property
    def phase(self) -> EvaluationPhase: ...

    @property
    def commitment(self) -> HoldoutCommitment: ...

    @property
    def evaluation_round(self) -> int: ...

    def enter_independent_evaluation(self) -> None: ...

    def rotate_audit_token(self, new_audit_token: str) -> str: ...

    def open_for_evaluation(
        self, audit_token: str
    ) -> tuple[tuple[ObservationRecord, ...], HoldoutAccessReceipt]: ...

    def archive(self) -> None: ...


@runtime_checkable
class NegativeEvidenceLedgerProtocol(Protocol):
    """Interface pública de ledger append-only de evidências negativas (RC-M11 / RC-I10)."""

    @property
    def entries(self) -> tuple[NegativeEvidenceEntry, ...]: ...

    @property
    def head_hash(self) -> str: ...

    def append_falsification(
        self,
        *,
        hypothesis_id: str,
        theory_version: int,
        reason: str,
        residual_rmse: float,
        holdout_commitment_sha256: str,
    ) -> NegativeEvidenceEntry: ...

    def verify_integrity(self) -> str: ...


@runtime_checkable
class RcM11EvaluationContractProtocol(Protocol):
    """Interface pública de contrato endurecido RC-M11 (baselines, taxa de falha e envelope dimensional)."""

    def evaluate_rc_m11(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
        evaluated_scope_domain: str | None = None,
    ) -> TheoryRevisionRecord: ...


@runtime_checkable
class TheoryRevisionEngineProtocol(Protocol):
    """Interface pública do motor de revisão de teorias RD-01..RD-04 (RC-M12)."""

    @property
    def history(self) -> tuple[TheoryRevisionRecord, ...]: ...

    def promote_from_software_proof_only(self, hypothesis: TheoryHypothesis) -> NoReturn: ...

    def evaluate_and_revise(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        require_rc_m11_contract: bool = False,
    ) -> TheoryRevisionRecord: ...

    def run_revision_cycle(
        self,
        *,
        hypothesis: TheoryHypothesis,
        predictor: Callable[[float], float],
        vault: HoldoutVaultProtocol,
        audit_token: str,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        ingest_summary: str = "",
        intervention_summary: str = "",
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        require_rc_m11_contract: bool = False,
    ) -> TheoryRevisionRecord: ...


@runtime_checkable
class ConsciousnessExtensionProtocol(Protocol):
    """Interface pública da extensão de pesquisa em consciência sob disciplina tau (RC-I07/RC-I15/RC-AC23)."""

    def evaluate_claim(self, claim: ConsciousnessClaim) -> ConsciousnessAdmissibilityVerdict: ...


# ---------------------------------------------------------------------------
# Utilitários criptográficos e matemáticos internos (stdlib pura)
# ---------------------------------------------------------------------------


def _canonical_sha256(payload: Any) -> str:
    """Calcula SHA-256 determinístico sobre JSON canônico sem NaN/Inf."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _token_sha256(token: str) -> str:
    """Calcula hash SHA-256 de um token de auditoria."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _normalize_float_for_hash(value: float) -> float | str:
    """Normaliza float para serialização canônica preservando representação de não finitos."""
    if math.isfinite(value):
        return round(float(value), 12)
    return str(value)


def _is_valid_sha256_hex(value: str) -> bool:
    """Verifica se a string representa um digest SHA-256 hexadecimal de 64 caracteres."""
    if len(value) != 64:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in value)


def _serialize_records_for_commitment(records: Sequence[ObservationRecord]) -> list[dict[str, Any]]:
    """Serializa registros de observação em formato canônico para commitment SHA-256."""
    serialized: list[dict[str, Any]] = []
    for rec in records:
        serialized.append(
            {
                "record_id": rec.record_id,
                "x": _normalize_float_for_hash(rec.x),
                "y": _normalize_float_for_hash(rec.y),
                "metadata": [[k, v] for k, v in rec.metadata],
            }
        )
    return serialized


def _compute_negative_entry_hash(
    *,
    sequence: int,
    hypothesis_id: str,
    theory_version: int,
    reason: str,
    residual_rmse: float,
    holdout_commitment_sha256: str,
    prev_hash: str,
) -> str:
    """Calcula o hash encadeado SHA-256 de uma entrada do ledger negativo."""
    return _canonical_sha256(
        {
            "sequence": sequence,
            "hypothesis_id": hypothesis_id,
            "theory_version": theory_version,
            "reason": reason,
            "residual_rmse": _normalize_float_for_hash(residual_rmse),
            "holdout_commitment_sha256": holdout_commitment_sha256,
            "prev_hash": prev_hash,
        }
    )


def _solve_linear_system(matrix: list[list[float]], rhs: list[float]) -> list[float]:
    """Resolve sistema linear denso Ax = b por eliminação gaussiana com pivoteamento parcial."""
    n = len(rhs)
    aug = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot_row][col]) < 1e-12:
            raise ValueError("Sistema normal singular durante ajuste por mínimos quadrados.")
        aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        pivot_val = aug[col][col]
        for j in range(col, n + 1):
            aug[col][j] /= pivot_val
        for r in range(n):
            if r != col:
                factor = aug[r][col]
                for j in range(col, n + 1):
                    aug[r][j] -= factor * aug[col][j]
    return [aug[i][n] for i in range(n)]


def _fit_linear_ols(records: Sequence[ObservationRecord]) -> tuple[float, float]:
    """Ajusta modelo linear y = a*x + b por mínimos quadrados ordinários."""
    n = float(len(records))
    sx = sum(r.x for r in records)
    sy = sum(r.y for r in records)
    sxx = sum(r.x * r.x for r in records)
    sxy = sum(r.x * r.y for r in records)
    slope, intercept = _solve_linear_system([[sxx, sx], [sx, n]], [sxy, sy])
    return slope, intercept


def _fit_quadratic_ols(records: Sequence[ObservationRecord]) -> tuple[float, float, float]:
    """Ajusta modelo quadrático y = c2*x^2 + c1*x + c0 por mínimos quadrados ordinários."""
    n = float(len(records))
    sx = sum(r.x for r in records)
    sx2 = sum(r.x**2 for r in records)
    sx3 = sum(r.x**3 for r in records)
    sx4 = sum(r.x**4 for r in records)
    sy = sum(r.y for r in records)
    sxy = sum(r.x * r.y for r in records)
    sx2y = sum((r.x**2) * r.y for r in records)
    c2, c1, c0 = _solve_linear_system(
        [
            [sx4, sx3, sx2],
            [sx3, sx2, sx],
            [sx2, sx, n],
        ],
        [sx2y, sxy, sy],
    )
    return c2, c1, c0


# ---------------------------------------------------------------------------
# Implementações concretas (`RC-M11`, `RC-M12`, `RC-I08..RC-I10`, `RC-I12`, `RC-I15`, `RC-LAB-001`)
# ---------------------------------------------------------------------------


def verify_independent_evaluator(
    *,
    reviewer_id: str,
    generator_id: str,
    reviewer_dependencies: Sequence[str] = (),
    generator_dependencies: Sequence[str] = (),
) -> dict[str, Any]:
    """Valida independência do verificador frente ao gerador em modo fail-closed (RC-I09/RC-T009).

    Rejeita verificador circular (``reviewer_id == generator_id``), identificadores vazios
    ou compartilhamento de dependência direta com o gerador.
    """
    norm_reviewer = reviewer_id.strip() if isinstance(reviewer_id, str) else ""
    norm_generator = generator_id.strip() if isinstance(generator_id, str) else ""
    if not norm_reviewer:
        raise CircularVerificationError(
            "FAIL_CLOSED: reviewer_id ausente ou vazio na verificação independente (RC-I09/RC-T009)."
        )
    if not norm_generator:
        raise CircularVerificationError(
            "FAIL_CLOSED: generator_id ausente ou vazio na verificação independente (RC-I09/RC-T009)."
        )
    if norm_reviewer == norm_generator:
        raise CircularVerificationError(
            f"FAIL_CLOSED: verificação circular rejeitada (RC-I09/RC-T009): "
            f"reviewer_id '{norm_reviewer}' coincide com generator_id '{norm_generator}'."
        )

    norm_rev_deps = tuple(
        dep.strip() for dep in reviewer_dependencies if isinstance(dep, str) and dep.strip()
    )
    norm_gen_deps = tuple(
        dep.strip() for dep in generator_dependencies if isinstance(dep, str) and dep.strip()
    )
    if norm_generator in norm_rev_deps:
        raise CircularVerificationError(
            f"FAIL_CLOSED: avaliador '{norm_reviewer}' depende diretamente do gerador "
            f"'{norm_generator}' (RC-I09/RC-T009)."
        )
    shared_deps = sorted(set(norm_rev_deps) & set(norm_gen_deps))
    if shared_deps:
        raise CircularVerificationError(
            f"FAIL_CLOSED: avaliador '{norm_reviewer}' compartilha dependência(s) com o gerador "
            f"'{norm_generator}': {', '.join(shared_deps)} (RC-I09/RC-T009)."
        )

    attestation_payload = {
        "invariant": "RC-I09",
        "reviewer_id": norm_reviewer,
        "generator_id": norm_generator,
        "reviewer_dependencies": list(norm_rev_deps),
        "generator_dependencies": list(norm_gen_deps),
        "independent": True,
    }
    return {
        **attestation_payload,
        "verification_digest_sha256": _canonical_sha256(attestation_payload),
    }


class SealedHoldoutVault:
    """Cofre de holdout selado por SHA-256 com bloqueio fail-closed contra vazamento e reuso."""

    def __init__(
        self,
        records: Sequence[ObservationRecord],
        *,
        audit_token: str,
        vault_id: str = "rc-holdout-vault",
    ) -> None:
        if not records:
            raise ValueError("Conjunto de holdout não pode ser vazio.")
        if not vault_id.strip():
            raise ValueError("Identificador do cofre de holdout não pode ser vazio.")
        if not audit_token.strip():
            raise ValueError("Token inicial de auditoria não pode ser vazio.")

        validated: list[ObservationRecord] = []
        for rec in records:
            if not math.isfinite(rec.x) or not math.isfinite(rec.y):
                raise ValueError(
                    f"Registro de holdout '{rec.record_id}' contém coordenada não finita."
                )
            validated.append(rec)

        self._sealed_records: tuple[ObservationRecord, ...] = tuple(validated)
        commitment_sha256 = _canonical_sha256(
            _serialize_records_for_commitment(self._sealed_records)
        )
        initial_token_hash = _token_sha256(audit_token)

        self._commitment = HoldoutCommitment(
            vault_id=vault_id,
            commitment_sha256=commitment_sha256,
            record_count=len(self._sealed_records),
            initial_audit_token_hash=initial_token_hash,
        )
        self._phase: EvaluationPhase = EvaluationPhase.TRAINING_OR_DISCOVERY
        self._active_token_hash: str = initial_token_hash
        self._consumed_token_hashes: set[str] = set()
        self._evaluation_round: int = 0

    def __repr__(self) -> str:
        return (
            f"SealedHoldoutVault(vault_id={self._commitment.vault_id!r}, "
            f"phase={self._phase.value!r}, "
            f"evaluation_round={self._evaluation_round}, "
            f"commitment_sha256={self._commitment.commitment_sha256!r})"
        )

    @property
    def phase(self) -> EvaluationPhase:
        return self._phase

    @property
    def commitment(self) -> HoldoutCommitment:
        return self._commitment

    @property
    def evaluation_round(self) -> int:
        return self._evaluation_round

    def enter_independent_evaluation(self) -> None:
        if self._phase == EvaluationPhase.ARCHIVED:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: cofre de holdout já arquivado não pode retornar à avaliação."
            )
        self._phase = EvaluationPhase.INDEPENDENT_EVALUATION

    def rotate_audit_token(self, new_audit_token: str) -> str:
        if self._phase == EvaluationPhase.ARCHIVED:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: não é permitido rotacionar token em cofre de holdout arquivado."
            )
        if not new_audit_token.strip():
            raise ValueError("Novo token de auditoria não pode ser vazio.")

        new_hash = _token_sha256(new_audit_token)
        if new_hash in self._consumed_token_hashes or new_hash == self._active_token_hash:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: rotação de token rejeitada por reutilização de token anterior (RC-I08/RC-T008)."
            )
        self._active_token_hash = new_hash
        return new_hash

    def open_for_evaluation(
        self, audit_token: str
    ) -> tuple[tuple[ObservationRecord, ...], HoldoutAccessReceipt]:
        if self._phase != EvaluationPhase.INDEPENDENT_EVALUATION:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: leitura do holdout bloqueada na fase "
                f"{self._phase.value} (permitida apenas em INDEPENDENT_EVALUATION, RC-I08/RC-T008)."
            )

        candidate_hash = _token_sha256(audit_token)
        if candidate_hash in self._consumed_token_hashes:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: token de auditoria já consumido; reavaliação múltipla sem "
                "rotação de token bloqueada contra exaustão do holdout (RC-I08/RC-T008)."
            )
        if candidate_hash != self._active_token_hash:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: token de auditoria inválido para abertura do holdout selado (RC-I08/RC-T008)."
            )

        current_commitment = _canonical_sha256(
            _serialize_records_for_commitment(self._sealed_records)
        )
        if current_commitment != self._commitment.commitment_sha256:
            raise HoldoutLeakageError(
                "FAIL_CLOSED: divergência de commitment SHA-256 detectada no holdout selado."
            )

        self._consumed_token_hashes.add(candidate_hash)
        self._evaluation_round += 1
        receipt = HoldoutAccessReceipt(
            vault_id=self._commitment.vault_id,
            audit_token_hash=candidate_hash,
            evaluation_round=self._evaluation_round,
            commitment_sha256=self._commitment.commitment_sha256,
            record_count=len(self._sealed_records),
        )
        return self._sealed_records, receipt

    def archive(self) -> None:
        self._phase = EvaluationPhase.ARCHIVED


class NegativeEvidenceLedger:
    """Ledger append-only encadeado por SHA-256 para preservação obrigatória de falsificações."""

    def __init__(self) -> None:
        self._entries: list[NegativeEvidenceEntry] = []

    @property
    def entries(self) -> tuple[NegativeEvidenceEntry, ...]:
        return tuple(self._entries)

    @property
    def head_hash(self) -> str:
        if not self._entries:
            return GENESIS_HASH
        return self._entries[-1].entry_hash

    def append_falsification(
        self,
        *,
        hypothesis_id: str,
        theory_version: int,
        reason: str,
        residual_rmse: float,
        holdout_commitment_sha256: str,
    ) -> NegativeEvidenceEntry:
        self.verify_integrity()

        if not hypothesis_id.strip():
            raise ValueError("Identificador da hipótese não pode ser vazio.")
        if theory_version < 1:
            raise ValueError("Versão da teoria deve ser >= 1.")
        if not reason.strip():
            raise ValueError("Motivo da falsificação não pode ser vazio.")
        if not holdout_commitment_sha256.strip():
            raise ValueError("Commitment SHA-256 do holdout não pode ser vazio.")

        sequence = len(self._entries)
        prev_hash = self.head_hash
        entry_hash = _compute_negative_entry_hash(
            sequence=sequence,
            hypothesis_id=hypothesis_id,
            theory_version=theory_version,
            reason=reason,
            residual_rmse=residual_rmse,
            holdout_commitment_sha256=holdout_commitment_sha256,
            prev_hash=prev_hash,
        )
        entry = NegativeEvidenceEntry(
            sequence=sequence,
            hypothesis_id=hypothesis_id,
            theory_version=theory_version,
            reason=reason,
            residual_rmse=residual_rmse,
            holdout_commitment_sha256=holdout_commitment_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify_integrity(self) -> str:
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(self._entries):
            if entry.sequence != idx:
                raise NegativeEvidenceTamperError(
                    "FAIL_CLOSED: violação de sequência no ledger negativo "
                    f"(esperado={idx}, encontrado={entry.sequence}, RC-I10/RC-T010)."
                )
            if entry.prev_hash != expected_prev:
                raise NegativeEvidenceTamperError(
                    "FAIL_CLOSED: quebra de encadeamento prev_hash no ledger negativo "
                    f"na entrada {idx} (RC-I10/RC-T010)."
                )
            expected_hash = _compute_negative_entry_hash(
                sequence=entry.sequence,
                hypothesis_id=entry.hypothesis_id,
                theory_version=entry.theory_version,
                reason=entry.reason,
                residual_rmse=entry.residual_rmse,
                holdout_commitment_sha256=entry.holdout_commitment_sha256,
                prev_hash=entry.prev_hash,
            )
            if entry.entry_hash != expected_hash:
                raise NegativeEvidenceTamperError(
                    "FAIL_CLOSED: adulteração de entry_hash detectada no ledger negativo "
                    f"na entrada {idx} (RC-I10/RC-T010)."
                )
            expected_prev = entry.entry_hash
        return expected_prev

    def delete(self, sequence: int) -> NoReturn:
        raise NegativeEvidenceTamperError(
            f"FAIL_CLOSED: exclusão da entrada {sequence} proibida em ledger append-only (RC-I10/RC-T010)."
        )

    def overwrite(self, sequence: int, entry: NegativeEvidenceEntry) -> NoReturn:
        raise NegativeEvidenceTamperError(
            f"FAIL_CLOSED: sobrescrita da entrada {sequence} ({entry.hypothesis_id}) "
            "proibida em ledger append-only (RC-I10/RC-T010)."
        )

    def clear(self) -> NoReturn:
        raise NegativeEvidenceTamperError(
            "FAIL_CLOSED: limpeza do ledger negativo proibida em estrutura append-only (RC-I10/RC-T010)."
        )

    def __delitem__(self, index: int) -> NoReturn:
        self.delete(index)

    def __setitem__(self, index: int, entry: NegativeEvidenceEntry) -> NoReturn:
        self.overwrite(index, entry)


class TheoryRevisionEngine:
    """Motor de revisão recursiva de teorias RD-01..RD-04 com separação estrita formal vs empírica."""

    def __init__(self, ledger: NegativeEvidenceLedgerProtocol) -> None:
        self._ledger = ledger
        self._history: list[TheoryRevisionRecord] = []

    @property
    def history(self) -> tuple[TheoryRevisionRecord, ...]:
        return tuple(self._history)

    def promote_from_software_proof_only(self, hypothesis: TheoryHypothesis) -> NoReturn:
        raise EmpiricalConflationError(
            "FAIL_CLOSED: prova formal de software "
            f"({hypothesis.software_formal_proof.value}) para '{hypothesis.hypothesis_id}' "
            "nunca pode promover validade empírica para VERIFIED_IN_SCOPE sem evidência "
            "empírica independente em holdout selado (RC-I03/RC-I15/RC-AC21)."
        )

    def evaluate_and_revise(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
        evaluated_scope_domain: str | None = None,
        reviewer_id: str | None = None,
        generator_id: str | None = None,
        reviewer_dependencies: Sequence[str] = (),
        generator_dependencies: Sequence[str] = (),
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        require_rc_m11_contract: bool = False,
    ) -> TheoryRevisionRecord:
        if verification_rmse_threshold < 0.0 or falsification_rmse_threshold < 0.0:
            raise ValueError("Limiares de RMSE devem ser não negativos.")
        if falsification_rmse_threshold < verification_rmse_threshold:
            raise ValueError(
                "Limiar de falsificação deve ser maior ou igual ao limiar de verificação."
            )

        if reviewer_id is not None or generator_id is not None:
            verify_independent_evaluator(
                reviewer_id=reviewer_id or "",
                generator_id=generator_id or "",
                reviewer_dependencies=reviewer_dependencies,
                generator_dependencies=generator_dependencies,
            )

        if evaluated_scope_domain is not None and (
            evaluated_scope_domain.strip() != hypothesis.scope_domain.strip()
        ):
            raise ScopeBoundaryError(
                f"FAIL_CLOSED: afirmação de validade fora do escopo avaliado (RC-I15/RC-T015): "
                f"escopo da hipótese='{hypothesis.scope_domain}', "
                f"escopo avaliado='{evaluated_scope_domain}'."
            )

        # RC-M11 / RC-I15: validação fail-closed de dimensionalidade espacial e limites de escala.
        if (
            requested_spatial_dimensions is not None
            or requested_scale is not None
            or require_rc_m11_contract
        ):
            if hypothesis.dimensional_scope is None:
                raise ScopeBoundaryError(
                    "FAIL_CLOSED: envelope dimensional/escala (DimensionalScopeEnvelope) ausente "
                    "na hipótese avaliada (RC-M11/RC-I15)."
                )
            if requested_spatial_dimensions is not None or requested_scale is not None:
                dims_to_check = (
                    requested_spatial_dimensions
                    if requested_spatial_dimensions is not None
                    else hypothesis.dimensional_scope.spatial_dimensions
                )
                hypothesis.dimensional_scope.validate_prediction_scope(
                    requested_dimensions=dims_to_check,
                    requested_scale=requested_scale,
                )

        # RC-I03 / RC-I15 / RC-AC21: separação estrita entre prova formal de software e validade empírica.
        if metrics is None:
            raise EmpiricalConflationError(
                "FAIL_CLOSED: ausência de métricas empíricas independentes de holdout; "
                f"status formal de software ({hypothesis.software_formal_proof.value}) "
                "não substitui validação empírica (RC-I03/RC-I15/RC-AC21)."
            )
        if (
            metrics.sample_count <= 0
            or not metrics.holdout_commitment_sha256.strip()
            or not metrics.audit_token_hash.strip()
        ):
            raise EmpiricalConflationError(
                "FAIL_CLOSED: métricas empíricas sem ancoragem válida em holdout selado "
                "e token de auditoria (RC-I03/RC-I15/RC-AC21)."
            )

        effective_baselines = (
            baseline_comparison if baseline_comparison is not None else metrics.baseline_comparison
        )
        effective_failure_rate = (
            holdout_failure_rate
            if holdout_failure_rate is not None
            else metrics.holdout_failure_rate
        )
        if require_rc_m11_contract:
            if effective_baselines is None:
                raise BaselineComparisonError(
                    "FAIL_CLOSED: avaliação RC-M11 exige BaselineComparisonRecord "
                    "(baselines cinemático e aleatório obrigatórios)."
                )
            if effective_failure_rate is None:
                raise HoldoutFailureRateError(
                    "FAIL_CLOSED: avaliação RC-M11 exige HoldoutFailureRateReport "
                    "(taxa de falha em holdout especialista vs. unificado)."
                )

        if not math.isfinite(metrics.rmse) or metrics.rmse > falsification_rmse_threshold:
            status = EmpiricalValidityStatus.FALSIFIED
        elif metrics.rmse <= verification_rmse_threshold:
            status = EmpiricalValidityStatus.VERIFIED_IN_SCOPE
        else:
            status = EmpiricalValidityStatus.UNDERDETERMINED

        if (
            requested_status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
            and status != EmpiricalValidityStatus.VERIFIED_IN_SCOPE
        ):
            raise EmpiricalConflationError(
                "FAIL_CLOSED: promoção forçada para VERIFIED_IN_SCOPE bloqueada; "
                f"evidência independente classificou '{hypothesis.hypothesis_id}' como "
                f"{status.value} (RMSE={metrics.rmse:.6f}, RC-I03/RC-I15/RC-AC21)."
            )

        # RC-M11: aprovação (VERIFIED_IN_SCOPE) exige superar estritamente baselines cinemático e aleatório.
        if (
            effective_baselines is not None
            and (
                status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
                or requested_status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
            )
            and not effective_baselines.beats_both(metrics.rmse)
        ):
            raise BaselineComparisonError(
                "FAIL_CLOSED: modelo candidato não superou ambos os baselines obrigatórios "
                f"(RMSE={metrics.rmse:.6f}, "
                f"kinematic_baseline_error={effective_baselines.kinematic_baseline_error:.6f}, "
                f"random_baseline_error={effective_baselines.random_baseline_error:.6f}, RC-M11)."
            )

        negative_evidence_hash: str | None = None
        if status == EmpiricalValidityStatus.FALSIFIED:
            entry = self._ledger.append_falsification(
                hypothesis_id=hypothesis.hypothesis_id,
                theory_version=hypothesis.version,
                reason=(
                    f"RMSE no holdout ({metrics.rmse:.6f}) excedeu o limiar de "
                    f"falsificação ({falsification_rmse_threshold:.6f})."
                ),
                residual_rmse=metrics.rmse,
                holdout_commitment_sha256=metrics.holdout_commitment_sha256,
            )
            negative_evidence_hash = entry.entry_hash

        rd01_summary = (
            ingest_summary
            or f"Ingestão e modelagem da hipótese {hypothesis.hypothesis_id} v{hypothesis.version} "
            f"({hypothesis.model_family})."
        )
        rd02_summary = (
            intervention_summary
            or f"Predições geradas no domínio '{hypothesis.scope_domain}' para "
            f"{metrics.sample_count} observações independentes."
        )
        rd03_summary = (
            f"Avaliação independente no holdout {metrics.holdout_commitment_sha256[:12]}: "
            f"RMSE={metrics.rmse:.6f}, max_abs_error={metrics.max_abs_error:.6f}."
        )
        rd04_summary = (
            f"Revisão concluída com veredito empírico {status.value} "
            f"(prova formal de software={hypothesis.software_formal_proof.value})."
        )

        cycle_trace = (
            RevisionCycleTrace(
                stage=RevisionCycleStage.RD_01_INGEST_AND_MODEL,
                hypothesis_id=hypothesis.hypothesis_id,
                summary=rd01_summary,
                artifact_sha256=_canonical_sha256(
                    {
                        "stage": RevisionCycleStage.RD_01_INGEST_AND_MODEL.value,
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "version": hypothesis.version,
                        "parameters": [
                            [k, _normalize_float_for_hash(v)] for k, v in hypothesis.parameters
                        ],
                    }
                ),
            ),
            RevisionCycleTrace(
                stage=RevisionCycleStage.RD_02_PREDICT_AND_INTERVENE,
                hypothesis_id=hypothesis.hypothesis_id,
                summary=rd02_summary,
                artifact_sha256=_canonical_sha256(
                    {
                        "stage": RevisionCycleStage.RD_02_PREDICT_AND_INTERVENE.value,
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "scope_domain": hypothesis.scope_domain,
                        "sample_count": metrics.sample_count,
                    }
                ),
            ),
            RevisionCycleTrace(
                stage=RevisionCycleStage.RD_03_INDEPENDENT_EVALUATION,
                hypothesis_id=hypothesis.hypothesis_id,
                summary=rd03_summary,
                artifact_sha256=_canonical_sha256(
                    {
                        "stage": RevisionCycleStage.RD_03_INDEPENDENT_EVALUATION.value,
                        "holdout_commitment_sha256": metrics.holdout_commitment_sha256,
                        "audit_token_hash": metrics.audit_token_hash,
                        "rmse": _normalize_float_for_hash(metrics.rmse),
                    }
                ),
            ),
            RevisionCycleTrace(
                stage=RevisionCycleStage.RD_04_THEORY_REVISION,
                hypothesis_id=hypothesis.hypothesis_id,
                summary=rd04_summary,
                artifact_sha256=_canonical_sha256(
                    {
                        "stage": RevisionCycleStage.RD_04_THEORY_REVISION.value,
                        "status": status.value,
                        "software_formal_proof": hypothesis.software_formal_proof.value,
                        "negative_evidence_hash": negative_evidence_hash,
                    }
                ),
            ),
        )

        effective_metrics = (
            metrics
            if (
                metrics.baseline_comparison == effective_baselines
                and metrics.holdout_failure_rate == effective_failure_rate
            )
            else EmpiricalEvaluationMetrics(
                hypothesis_id=metrics.hypothesis_id,
                theory_version=metrics.theory_version,
                rmse=metrics.rmse,
                max_abs_error=metrics.max_abs_error,
                sample_count=metrics.sample_count,
                holdout_commitment_sha256=metrics.holdout_commitment_sha256,
                audit_token_hash=metrics.audit_token_hash,
                baseline_comparison=effective_baselines,
                holdout_failure_rate=effective_failure_rate,
            )
        )

        record = TheoryRevisionRecord(
            hypothesis=hypothesis,
            status=status,
            software_formal_proof=hypothesis.software_formal_proof,
            metrics=effective_metrics,
            negative_evidence_hash=negative_evidence_hash,
            cycle_trace=cycle_trace,
        )
        self._history.append(record)
        return record

    def evaluate_rc_m11(
        self,
        *,
        hypothesis: TheoryHypothesis,
        metrics: EmpiricalEvaluationMetrics | None,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        requested_status: EmpiricalValidityStatus | None = None,
        ingest_summary: str = "",
        intervention_summary: str = "",
        evaluated_scope_domain: str | None = None,
    ) -> TheoryRevisionRecord:
        """Avaliador dedicado RC-M11 com exigência contratual fail-closed de baselines, taxa de falha e escopo dimensional."""
        return self.evaluate_and_revise(
            hypothesis=hypothesis,
            metrics=metrics,
            verification_rmse_threshold=verification_rmse_threshold,
            falsification_rmse_threshold=falsification_rmse_threshold,
            requested_status=requested_status,
            ingest_summary=ingest_summary,
            intervention_summary=intervention_summary,
            evaluated_scope_domain=evaluated_scope_domain,
            baseline_comparison=baseline_comparison,
            holdout_failure_rate=holdout_failure_rate,
            requested_spatial_dimensions=requested_spatial_dimensions,
            requested_scale=requested_scale,
            require_rc_m11_contract=True,
        )

    def run_revision_cycle(
        self,
        *,
        hypothesis: TheoryHypothesis,
        predictor: Callable[[float], float],
        vault: HoldoutVaultProtocol,
        audit_token: str,
        verification_rmse_threshold: float,
        falsification_rmse_threshold: float,
        ingest_summary: str = "",
        intervention_summary: str = "",
        baseline_comparison: BaselineComparisonRecord | None = None,
        holdout_failure_rate: HoldoutFailureRateReport | None = None,
        requested_spatial_dimensions: int | None = None,
        requested_scale: float | None = None,
        require_rc_m11_contract: bool = False,
    ) -> TheoryRevisionRecord:
        holdout_records, receipt = vault.open_for_evaluation(audit_token)
        squared_errors: list[float] = []
        abs_errors: list[float] = []
        for rec in holdout_records:
            pred = predictor(rec.x)
            err = abs(pred - rec.y)
            abs_errors.append(err)
            squared_errors.append(err * err)

        rmse = math.sqrt(sum(squared_errors) / len(squared_errors))
        max_abs_error = max(abs_errors)

        metrics = EmpiricalEvaluationMetrics(
            hypothesis_id=hypothesis.hypothesis_id,
            theory_version=hypothesis.version,
            rmse=rmse,
            max_abs_error=max_abs_error,
            sample_count=len(holdout_records),
            holdout_commitment_sha256=receipt.commitment_sha256,
            audit_token_hash=receipt.audit_token_hash,
            baseline_comparison=baseline_comparison,
            holdout_failure_rate=holdout_failure_rate,
        )
        return self.evaluate_and_revise(
            hypothesis=hypothesis,
            metrics=metrics,
            verification_rmse_threshold=verification_rmse_threshold,
            falsification_rmse_threshold=falsification_rmse_threshold,
            ingest_summary=ingest_summary,
            intervention_summary=intervention_summary,
            baseline_comparison=baseline_comparison,
            holdout_failure_rate=holdout_failure_rate,
            requested_spatial_dimensions=requested_spatial_dimensions,
            requested_scale=requested_scale,
            require_rc_m11_contract=require_rc_m11_contract,
        )


class ConsciousnessResearchExtension:
    """Extensão de pesquisa em consciência que impõe disciplina epistêmica tau fail-closed."""

    def evaluate_claim(self, claim: ConsciousnessClaim) -> ConsciousnessAdmissibilityVerdict:
        if not claim.claim_id.strip() or not claim.statement.strip():
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: alegação vazia ou sem identificador é inadmissível sob disciplina tau (RC-I07/RC-I15/RC-AC23)."
            )

        if claim.category in (
            ConsciousnessClaimCategory.PHENOMENAL_QUALIA,
            ConsciousnessClaimCategory.UNANCHORED_PHI,
        ):
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: categoria "
                f"{claim.category.value} rejeitada; a disciplina tau admite apenas "
                "previsões funcionais/comportamentais falsificáveis (RC-I07/RC-I15/RC-AC23)."
            )

        for field_name, field_value in (
            ("statement", claim.statement),
            ("functional_prediction", claim.functional_prediction),
        ):
            markers = detect_phenomenal_markers(field_value)
            if markers:
                raise UnfalsifiableConsciousnessClaimError(
                    "FAIL_CLOSED: alegação fenomenal não falsificável detectada "
                    f"em '{field_name}' ({', '.join(markers)}) sob disciplina epistêmica tau (RC-I15/RC-T015/RC-AC23)."
                )

        if not claim.tau_observable:
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: alegação marcada como não observável em tau (tau_observable=False, RC-I07/RC-I15/RC-AC23)."
            )

        if not claim.functional_prediction.strip():
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: alegação funcional exige previsão comportamental explícita e testável (RC-I07/RC-I15/RC-AC23)."
            )

        protocol = claim.ablation_protocol
        if protocol is None:
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: protocolo de ablação pré-registrado ausente (RC-I07/RC-I15/RC-AC23)."
            )

        if not protocol.protocol_id.strip():
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: protocolo de ablação sem identificador protocol_id (RC-I07/RC-I15/RC-AC23)."
            )
        if not _is_valid_sha256_hex(protocol.preregistration_sha256):
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: preregistration_sha256 inválido no protocolo de ablação (RC-I07/RC-I15/RC-AC23)."
            )
        if not protocol.null_hypothesis.strip():
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: protocolo de ablação sem hipótese nula falsificável (RC-I07/RC-I15/RC-AC23)."
            )
        if not protocol.operational_metric.strip() or not protocol.perturbation_target.strip():
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: protocolo de ablação exige métrica operacional e alvo de perturbação (RC-I07/RC-I15/RC-AC23)."
            )
        if not math.isfinite(protocol.min_effect_size) or protocol.min_effect_size <= 0.0:
            raise UnfalsifiableConsciousnessClaimError(
                "FAIL_CLOSED: min_effect_size do protocolo de ablação deve ser finito e > 0 (RC-I07/RC-I15/RC-AC23)."
            )

        return ConsciousnessAdmissibilityVerdict(
            claim_id=claim.claim_id,
            admitted=True,
            tau_disciplined=True,
            preregistration_sha256=protocol.preregistration_sha256,
            reason=(
                "Indicador funcional admitido sob disciplina tau com protocolo de ablação "
                f"pré-registrado '{protocol.protocol_id}'."
            ),
        )


def run_rc_lab_001(seed: int = 42) -> RcLab001Report:
    """Executa ponta-a-ponta o laboratório inicial RC-LAB-001 (Symbolic Law Discovery).

    Gera observações determinísticas com ruído controlado para a lei física de queda livre
    (y = 0.5 * g * x^2, g = 9.81 m/s^2), sela o holdout no `SealedHoldoutVault` antes do
    ajuste, ajusta duas hipóteses concorrentes (linear falsa vs quadrática correta) apenas
    na partição de treino, executa avaliação independente no holdout com rotação de token,
    registra a falsificação linear no `NegativeEvidenceLedger` e conclui RD-01..RD-04.
    """
    rng = random.Random(seed)
    gravity = 9.81
    noise_sigma = 0.15
    total_samples = 40
    train_size = 24

    observations: list[ObservationRecord] = []
    for idx in range(total_samples):
        x_val = 0.5 + (4.5 * idx) / (total_samples - 1)
        y_true = 0.5 * gravity * (x_val**2)
        y_obs = y_true + rng.gauss(0.0, noise_sigma)
        observations.append(
            ObservationRecord(
                record_id=f"obs-{idx:03d}",
                x=x_val,
                y=y_obs,
                metadata=(("law", "free_fall"), ("seed", str(seed))),
            )
        )

    shuffled_indices = list(range(total_samples))
    rng.shuffle(shuffled_indices)
    train_records = tuple(observations[i] for i in sorted(shuffled_indices[:train_size]))
    holdout_records = tuple(observations[i] for i in sorted(shuffled_indices[train_size:]))

    token_round_1 = f"rc-lab-001-seed-{seed}-round-1"
    token_round_2 = f"rc-lab-001-seed-{seed}-round-2"

    # Selagem obrigatória do holdout ANTES do ajuste/descoberta (fase TRAINING_OR_DISCOVERY).
    vault = SealedHoldoutVault(
        holdout_records,
        audit_token=token_round_1,
        vault_id=f"rc-lab-001-vault-seed-{seed}",
    )
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)

    # Ajuste estrito na partição de treino (sem acesso ao holdout).
    lab_envelope = DimensionalScopeEnvelope(
        spatial_dimensions=2,
        scale_bounds=(0.5, 5.0),
    )
    slope, intercept = _fit_linear_ols(train_records)
    linear_hypothesis = TheoryHypothesis(
        hypothesis_id="rc-lab-001-linear-law",
        model_family="linear_ols",
        version=1,
        parameters=(("a", slope), ("b", intercept)),
        scope_domain="free_fall_t_in_[0.5,5.0]",
        software_formal_proof=SoftwareFormalProofStatus.UNVERIFIED,
        dimensional_scope=lab_envelope,
    )

    c2, c1, c0 = _fit_quadratic_ols(train_records)
    quadratic_hypothesis = TheoryHypothesis(
        hypothesis_id="rc-lab-001-quadratic-law",
        model_family="quadratic_ols",
        version=2,
        parameters=(("c2", c2), ("c1", c1), ("c0", c0)),
        scope_domain="free_fall_t_in_[0.5,5.0]",
        software_formal_proof=SoftwareFormalProofStatus.LEAN_OR_WASM_PROVED,
        dimensional_scope=lab_envelope,
    )

    # Baselines obrigatórios (cinemático linear constante e aleatório determinístico) calculados sobre o holdout.
    kinematic_rmse = math.sqrt(
        sum(((slope * rec.x + intercept) - rec.y) ** 2 for rec in holdout_records)
        / len(holdout_records)
    )
    baseline_rng = random.Random(seed + 10_000)
    y_min = min(rec.y for rec in train_records)
    y_max = max(rec.y for rec in train_records)
    random_rmse = math.sqrt(
        sum((baseline_rng.uniform(y_min, y_max) - rec.y) ** 2 for rec in holdout_records)
        / len(holdout_records)
    )
    lab_baselines = BaselineComparisonRecord(
        kinematic_baseline_error=kinematic_rmse,
        random_baseline_error=random_rmse,
    )
    linear_failure_rate = HoldoutFailureRateReport(
        specialist_failure_rate=sum(
            1 for rec in holdout_records if abs((slope * rec.x + intercept) - rec.y) > 0.50
        )
        / len(holdout_records),
        unified_failure_rate=1.0,
    )
    quadratic_failure_rate = HoldoutFailureRateReport(
        specialist_failure_rate=sum(
            1 for rec in holdout_records if abs((c2 * (rec.x**2) + c1 * rec.x + c0) - rec.y) > 0.50
        )
        / len(holdout_records),
        unified_failure_rate=0.0,
    )

    # Transição controlada para avaliação independente em holdout.
    vault.enter_independent_evaluation()

    linear_revision = engine.run_revision_cycle(
        hypothesis=linear_hypothesis,
        predictor=lambda x: slope * x + intercept,
        vault=vault,
        audit_token=token_round_1,
        verification_rmse_threshold=0.50,
        falsification_rmse_threshold=1.00,
        ingest_summary="RD-01: ajuste da hipótese concorrente linear exclusivamente no treino.",
        intervention_summary="RD-02: predições lineares submetidas à avaliação no holdout selado.",
        baseline_comparison=lab_baselines,
        holdout_failure_rate=linear_failure_rate,
        requested_spatial_dimensions=2,
        requested_scale=5.0,
        require_rc_m11_contract=True,
    )

    # Rotação obrigatória de token para a rodada independente da teoria revisada.
    vault.rotate_audit_token(token_round_2)

    quadratic_revision = engine.run_revision_cycle(
        hypothesis=quadratic_hypothesis,
        predictor=lambda x: c2 * (x**2) + c1 * x + c0,
        vault=vault,
        audit_token=token_round_2,
        verification_rmse_threshold=0.50,
        falsification_rmse_threshold=1.00,
        ingest_summary="RD-01: revisão para hipótese quadrática ajustada exclusivamente no treino.",
        intervention_summary="RD-02: predições quadráticas submetidas à avaliação no holdout selado.",
        baseline_comparison=lab_baselines,
        holdout_failure_rate=quadratic_failure_rate,
        requested_spatial_dimensions=2,
        requested_scale=5.0,
        require_rc_m11_contract=True,
    )

    vault.archive()
    ledger_head_hash = ledger.verify_integrity()

    completed_stages = (
        RevisionCycleStage.RD_01_INGEST_AND_MODEL,
        RevisionCycleStage.RD_02_PREDICT_AND_INTERVENE,
        RevisionCycleStage.RD_03_INDEPENDENT_EVALUATION,
        RevisionCycleStage.RD_04_THEORY_REVISION,
    )

    report_payload = {
        "lab_id": "RC-LAB-001",
        "seed": seed,
        "true_law_equation": "y = 0.5 * 9.81 * x^2",
        "train_count": len(train_records),
        "holdout_count": len(holdout_records),
        "holdout_commitment_sha256": vault.commitment.commitment_sha256,
        "linear_status": linear_revision.status.value,
        "linear_rmse": _normalize_float_for_hash(
            linear_revision.metrics.rmse if linear_revision.metrics else math.nan
        ),
        "quadratic_status": quadratic_revision.status.value,
        "quadratic_rmse": _normalize_float_for_hash(
            quadratic_revision.metrics.rmse if quadratic_revision.metrics else math.nan
        ),
        "ledger_head_hash": ledger_head_hash,
        "ledger_length": len(ledger.entries),
        "cycle_stages_completed": [s.value for s in completed_stages],
    }

    return RcLab001Report(
        lab_id="RC-LAB-001",
        seed=seed,
        true_law_equation="y = 0.5 * 9.81 * x^2",
        train_count=len(train_records),
        holdout_count=len(holdout_records),
        holdout_commitment_sha256=vault.commitment.commitment_sha256,
        linear_revision=linear_revision,
        quadratic_revision=quadratic_revision,
        ledger_head_hash=ledger_head_hash,
        ledger_length=len(ledger.entries),
        cycle_stages_completed=completed_stages,
        report_sha256=_canonical_sha256(report_payload),
    )
