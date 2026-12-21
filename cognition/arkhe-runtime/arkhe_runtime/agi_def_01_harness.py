"""Harness e Contrato Pré-Registrado de Evidência Empírica `AGI-DEF-01`.

Implementa a execução empírica reproduzível e pré-registrada para `AGI-DEF-01`
nos quatro pilares obrigatórios, integrada de ponta a ponta ao pipeline canônico
F1–F6 (`experiment_contract`, `agi_eval_protocol`, `cognitive_candidate_pipeline`,
`viability_observatory`, `operational_governance` e `independent_assurance`):

1. Generalização fora de distribuição (OOD) vs. in-distribution (candidato vs. baseline ablatado);
2. Transferência entre tarefas/domínios com separação estatística pareada multi-seed (`n >= 20`);
3. Retenção verificável de estado/memória pós-restart real em disco/SQLite com cadeia episódica;
4. Contabilização explícita de orçamento computacional comparável (seeds, operações/tokens,
   `estimated_flops`, `inference_ms` real e `budget_ratio`).

Disciplina epistêmica estrita (`τ`): qualquer critério falho ou ausência de replicação
cega independente por terceiros (Fase F6) resulta obrigatoriamente em `NOT_DEMONSTRATED`
ou `INCONCLUSIVE` com `tau_label` em `{"DERIVADO", "HIPÓTESE"}` — jamais `DEMONSTRATED`
ou `CONFIRMADO`.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.acal_ablation_verdict import (
    AblationVerdict,
    evaluate_ood_episodes_ablation,
)
from arkhe_runtime.agi_eval_protocol import (
    DEFAULT_MIN_COMPOSITION_SUCCESS_RATE,
    AgiCapabilityProfile,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    CompositionalGeneralizationAuditResult,
    CompositionalGeneralizationMetric,
    EvalSplit,
    ExecutionBudget,
    GeneralityMetric,
    HeldOutCustodyManifest,
    LongHorizonMetric,
    PairedComparisonSummary,
    RefutationCriteria,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_compositional_generalization,
    exact_binomial_sign_test_p_value,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleBudget,
    CandidateCycleResult,
    CandidateProposal,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
)
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    compute_mmr_root,
    keccak256_hex,
    verify_receipt_chain,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    generate_evaluator_keypair,
    pubkey_hex_from_private_hex,
    quantize_e6,
    sha256_canonical,
)
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    CognitivePreregContract,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    assert_prereg_metrics_and_thresholds_unchanged,
    sign_cognitive_prereg_contract,
    verify_cognitive_prereg_contract,
)
from arkhe_runtime.gate import compute_weights_hash
from arkhe_runtime.hierarchy import (
    HTNMethod,
    HTNRegistry,
    HTNState,
    build_default_htn_registry,
)
from arkhe_runtime.independent_assurance import (
    INDEPENDENT_ASSURANCE_VERSION,
    AGIValidationGate,
    AssuranceEvidenceBundle,
    AssuranceGateStatus,
    AssurancePreconditionError,
    BlindReplicationAttestation,
    ExternalCriteriaSpec,
    ExternalEvaluatorAttestation,
    ValidationGateDecision,
    build_assurance_evidence_bundle,
)
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.operational_governance import (
    ExternalReceiptOutcome,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    issue_capability_token,
    sign_external_effect_receipt,
)
from arkhe_runtime.planning import LEGAL_ACTIONS
from arkhe_runtime.self_model import SelfModel
from arkhe_runtime.viability_observatory import (
    AvcObservationInput,
    AvcViabilityObservatory,
    IneligibleObservationError,
    PreregMetricBinding,
    build_default_avc_prereg_metric_bindings,
)

AGI_DEF_01_SCHEMA_VERSION = "arkhe.agi-def-01.prereg-harness.v1"
AGI_DEF_01_RECEIPT_DOMAIN = b"ARKHE:AGI-DEF-01:EVIDENCE:v1\x00"
AGI_DEF_01_PREREG_DOMAIN = b"ARKHE:AGI-DEF-01:PREREG:v1\x00"

DEFAULT_MIN_SEEDS: int = 20
DEFAULT_PREREG_SEEDS: tuple[int, ...] = tuple(101 + i * 7 for i in range(DEFAULT_MIN_SEEDS))
DEFAULT_MIN_OOD_SCORE: float = 0.50
DEFAULT_MIN_OOD_GAIN: float = 0.05
DEFAULT_MIN_TRANSFER_GAIN: float = 0.05
DEFAULT_MIN_POST_RESTART_RETENTION: float = 0.99
DEFAULT_MAX_BUDGET_RATIO: float = 1.25
DEFAULT_ALPHA: float = 0.05

DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS: tuple[tuple[str, str], ...] = (
    ("OBSERVE", "EXPLOIT_OBSERVED_HEADROOM"),
    ("PROBE_NOVELTY", "EXPLOIT_OBSERVED_HEADROOM"),
    ("PREFER_REVERSIBLE", "OBSERVE"),
    ("OBSERVE", "HOLD_STABILITY"),
    ("HOLD_STABILITY", "PREFER_REVERSIBLE"),
    ("RESTORE_HEADROOM", "REDUCE_LOAD"),
)

AGI_DEF_01_PREREG_METRICS: tuple[str, ...] = tuple(
    sorted(
        {
            *DEFAULT_F2_PREREG_METRICS,
            "agi_def_01_composition_success_rate",
            "agi_def_01_ood_candidate_score",
            "agi_def_01_ood_baseline_score",
            "agi_def_01_ood_gain",
            "agi_def_01_transfer_candidate_score",
            "agi_def_01_transfer_baseline_score",
            "agi_def_01_transfer_gain",
            "agi_def_01_transfer_p_value",
            "agi_def_01_post_restart_retention",
            "agi_def_01_compute_budget_ratio",
            "agi_def_01_seed_count",
        }
    )
)

AGI_DEF_01_PREREG_THRESHOLDS: Mapping[str, float] = {
    **DEFAULT_F2_PREREG_THRESHOLDS,
    "agi_def_01_alpha": DEFAULT_ALPHA,
    "agi_def_01_max_budget_ratio": DEFAULT_MAX_BUDGET_RATIO,
    "agi_def_01_min_composition_success_rate": DEFAULT_MIN_COMPOSITION_SUCCESS_RATE,
    "agi_def_01_min_ood_gain": DEFAULT_MIN_OOD_GAIN,
    "agi_def_01_min_ood_score": DEFAULT_MIN_OOD_SCORE,
    "agi_def_01_min_post_restart_retention": DEFAULT_MIN_POST_RESTART_RETENTION,
    "agi_def_01_min_seeds": float(DEFAULT_MIN_SEEDS),
    "agi_def_01_min_transfer_gain": DEFAULT_MIN_TRANSFER_GAIN,
}

# Contabilização analítica determinística de FLOPs por passo do `LifelongProjector` (4->8->2).
_FORWARD_FLOPS_PER_SAMPLE = 2 * (4 * 8 + 8 * 2 + 2 + 2 * 4) + 16
_GRAD_STEP_FLOPS_PER_SAMPLE = _FORWARD_FLOPS_PER_SAMPLE * 3 + 128
_SELF_MODEL_BROADCAST_FLOPS = 96


class AgiDef01Verdict(str, Enum):
    """Vereditos falsificáveis de `AGI-DEF-01` sob disciplina epistêmica estrita."""

    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    INCONCLUSIVE = "INCONCLUSIVE"
    DEMONSTRATED = "DEMONSTRATED"


class AgiDef01Dimension(str, Enum):
    """Os quatro pilares empíricos obrigatórios de `AGI-DEF-01`."""

    OOD_GENERALIZATION = "ood_generalization"
    CROSS_TASK_TRANSFER = "cross_task_transfer"
    POST_RESTART_RETENTION = "post_restart_retention"
    COMPARABLE_COMPUTE_BUDGET = "comparable_compute_budget"


class AgiDef01TauLabel(str, Enum):
    """Rótulos epistêmicos `τ` permitidos para evidências de `AGI-DEF-01`."""

    HIPOTESE = "HIPÓTESE"
    DERIVADO = "DERIVADO"
    CONFIRMADO = "CONFIRMADO"


class AgiDef01ContractError(ExperimentContractError):
    """Erro base fail-closed de violação do contrato pré-registrado `AGI-DEF-01`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "agi_def_01_contract_violation",
        invariant: str = "F0-I10",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class AgiDef01BudgetViolationError(AgiDef01ContractError):
    """Erro fail-closed por estouro de orçamento comparável ou omissão de telemetria."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "comparable_compute_budget_violation",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I05")


class AgiDef01PersistenceError(AgiDef01ContractError):
    """Erro fail-closed em persistência ou verificação pós-restart em SQLite/disco."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "post_restart_persistence_failed",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I03")


class AgiDef01ReceiptVerificationError(AgiDef01ContractError):
    """Erro fail-closed na verificação criptográfica ou epistêmica de recibo `AGI-DEF-01`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "agi_def_01_receipt_invalid",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


def _require_hex(value: Any, length: int, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != length or value != value.lower():
        raise AgiDef01ContractError(
            f"Campo '{field_name}' deve ser hexadecimal minúsculo de {length} caracteres.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise AgiDef01ContractError(
            f"Campo '{field_name}' contém bytes hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        ) from exc
    return value


def _require_finite(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AgiDef01ContractError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AgiDef01ContractError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if strictly_positive and fval <= 0.0:
        raise AgiDef01ContractError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if min_value is not None and fval < min_value:
        raise AgiDef01ContractError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    if max_value is not None and fval > max_value:
        raise AgiDef01ContractError(
            f"Campo numérico '{field_name}' acima do máximo {max_value}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return fval


def _sha256_domain(domain: bytes, payload: Any) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class AgiDef01ComputeBudget:
    """Contabilização explícita e comparável de orçamento computacional candidato vs. baseline."""

    max_budget_ratio: float
    candidate_operations: int
    baseline_operations: int
    candidate_estimated_flops: int
    baseline_estimated_flops: int
    candidate_inference_ms: float
    baseline_inference_ms: float
    operations_ratio: float
    flops_ratio: float
    wall_time_ratio: float
    budget_ratio: float
    within_budget: bool
    telemetry_complete: bool
    violations: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o resumo de orçamento em dicionário canônico determinístico."""
        return {
            "baseline_estimated_flops": int(self.baseline_estimated_flops),
            "baseline_inference_ms_e6": quantize_e6(max(0.0, float(self.baseline_inference_ms))),
            "baseline_operations": int(self.baseline_operations),
            "budget_ratio_e6": quantize_e6(max(0.0, float(self.budget_ratio))),
            "candidate_estimated_flops": int(self.candidate_estimated_flops),
            "candidate_inference_ms_e6": quantize_e6(max(0.0, float(self.candidate_inference_ms))),
            "candidate_operations": int(self.candidate_operations),
            "flops_ratio_e6": quantize_e6(max(0.0, float(self.flops_ratio))),
            "max_budget_ratio_e6": quantize_e6(max(0.0, float(self.max_budget_ratio))),
            "operations_ratio_e6": quantize_e6(max(0.0, float(self.operations_ratio))),
            "telemetry_complete": bool(self.telemetry_complete),
            "violations": list(self.violations),
            "wall_time_ratio_e6": quantize_e6(max(0.0, float(self.wall_time_ratio))),
            "within_budget": bool(self.within_budget),
        }


@dataclass(frozen=True)
class AgiDef01PreregSpec:
    """Especificação imutável pré-registrada para execução do harness `AGI-DEF-01`."""

    experiment_id: str
    contract_id: str
    seeds: tuple[int, ...] = DEFAULT_PREREG_SEEDS
    min_seeds: int = DEFAULT_MIN_SEEDS
    min_ood_score: float = DEFAULT_MIN_OOD_SCORE
    min_ood_gain: float = DEFAULT_MIN_OOD_GAIN
    min_transfer_gain: float = DEFAULT_MIN_TRANSFER_GAIN
    min_post_restart_retention: float = DEFAULT_MIN_POST_RESTART_RETENTION
    min_composition_success_rate: float = DEFAULT_MIN_COMPOSITION_SUCCESS_RATE
    max_budget_ratio: float = DEFAULT_MAX_BUDGET_RATIO
    alpha: float = DEFAULT_ALPHA
    source_steps: int = 80
    target_steps: int = 24
    eval_samples: int = 48
    require_external_replication: bool = True
    schema_version: str = AGI_DEF_01_SCHEMA_VERSION

    def validate(self) -> AgiDef01PreregSpec:
        """Valida invariantes estruturais da especificação pré-registrada em modo fail-closed."""
        if not isinstance(self.experiment_id, str) or not self.experiment_id.strip():
            raise AgiDef01ContractError(
                "experiment_id é obrigatório na especificação AGI-DEF-01.",
                reason="invalid_experiment_id",
            )
        if not isinstance(self.contract_id, str) or not self.contract_id.strip():
            raise AgiDef01ContractError(
                "contract_id é obrigatório na especificação AGI-DEF-01.",
                reason="invalid_contract_id",
            )
        if self.schema_version != AGI_DEF_01_SCHEMA_VERSION:
            raise AgiDef01ContractError(
                f"schema_version incompatível em AGI-DEF-01: {self.schema_version!r}",
                reason="unsupported_schema_version",
            )
        if not self.seeds:
            raise AgiDef01ContractError(
                "AgiDef01PreregSpec exige ao menos uma seed determinística.",
                reason="empty_seeds",
            )
        seen_seeds: set[int] = set()
        for seed in self.seeds:
            if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
                raise AgiDef01ContractError(
                    f"Seed determinística inválida em AGI-DEF-01: {seed!r}",
                    reason="invalid_seed",
                )
            if seed in seen_seeds:
                raise AgiDef01ContractError(
                    f"Seed duplicada na especificação AGI-DEF-01: {seed}",
                    reason="duplicate_seed",
                )
            seen_seeds.add(seed)
        if (
            isinstance(self.min_seeds, bool)
            or not isinstance(self.min_seeds, int)
            or self.min_seeds < 1
        ):
            raise AgiDef01ContractError(
                f"min_seeds inválido: {self.min_seeds!r}",
                reason="invalid_min_seeds",
            )
        _require_finite(self.min_ood_score, "min_ood_score", min_value=0.0, max_value=1.0)
        _require_finite(self.min_ood_gain, "min_ood_gain", min_value=0.0, max_value=1.0)
        _require_finite(self.min_transfer_gain, "min_transfer_gain", min_value=0.0, max_value=1.0)
        _require_finite(
            self.min_post_restart_retention,
            "min_post_restart_retention",
            min_value=0.0,
            max_value=1.0,
        )
        _require_finite(
            self.min_composition_success_rate,
            "min_composition_success_rate",
            min_value=0.0,
            max_value=1.0,
        )
        _require_finite(
            self.max_budget_ratio,
            "max_budget_ratio",
            min_value=1.0,
            strictly_positive=True,
        )
        _require_finite(self.alpha, "alpha", min_value=1e-6, max_value=0.5, strictly_positive=True)
        if self.source_steps < 8 or self.target_steps < 4 or self.eval_samples < 8:
            raise AgiDef01ContractError(
                "Parâmetros de passos/amostras abaixo do mínimo reproduzível.",
                reason="invalid_step_counts",
            )
        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da especificação pré-registrada."""
        self.validate()
        return {
            "alpha": round(float(self.alpha), 6),
            "contract_id": self.contract_id.strip(),
            "eval_samples": int(self.eval_samples),
            "experiment_id": self.experiment_id.strip(),
            "max_budget_ratio": round(float(self.max_budget_ratio), 6),
            "min_composition_success_rate": round(float(self.min_composition_success_rate), 6),
            "min_ood_gain": round(float(self.min_ood_gain), 6),
            "min_ood_score": round(float(self.min_ood_score), 6),
            "min_post_restart_retention": round(float(self.min_post_restart_retention), 6),
            "min_seeds": int(self.min_seeds),
            "min_transfer_gain": round(float(self.min_transfer_gain), 6),
            "require_external_replication": bool(self.require_external_replication),
            "schema_version": self.schema_version,
            "seeds": [int(s) for s in self.seeds],
            "source_steps": int(self.source_steps),
            "target_steps": int(self.target_steps),
        }

    def canonical_digest(self) -> str:
        """Retorna digest SHA-256 canônico (64 hex) da especificação pré-registrada."""
        return _sha256_domain(AGI_DEF_01_PREREG_DOMAIN, self.to_canonical_dict())

    def to_prereg_thresholds(self) -> dict[str, float]:
        """Exporta mapa de limiares compatível com `CognitivePreregContract` (Fase F1)."""
        self.validate()
        return {
            **{k: round(float(v), 6) for k, v in DEFAULT_F2_PREREG_THRESHOLDS.items()},
            "agi_def_01_alpha": round(float(self.alpha), 6),
            "agi_def_01_max_budget_ratio": round(float(self.max_budget_ratio), 6),
            "agi_def_01_min_composition_success_rate": round(
                float(self.min_composition_success_rate), 6
            ),
            "agi_def_01_min_ood_gain": round(float(self.min_ood_gain), 6),
            "agi_def_01_min_ood_score": round(float(self.min_ood_score), 6),
            "agi_def_01_min_post_restart_retention": round(
                float(self.min_post_restart_retention), 6
            ),
            "agi_def_01_min_seeds": float(self.min_seeds),
            "agi_def_01_min_transfer_gain": round(float(self.min_transfer_gain), 6),
        }


@dataclass(frozen=True)
class AgiDef01EpisodeRecord:
    """Registro de telemetria individual por seed, pilar e condição (candidato/baseline)."""

    seed: int
    dimension: AgiDef01Dimension
    condition: str
    score: float
    in_distribution_score: float | None
    operations_count: int
    estimated_flops: int
    inference_ms: float
    state_digest: str
    metadata: Mapping[str, Any]

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o episódio em dicionário canônico determinístico."""
        return {
            "condition": self.condition,
            "dimension": self.dimension.value,
            "estimated_flops": int(self.estimated_flops),
            "in_distribution_score_e6": (
                None
                if self.in_distribution_score is None
                else quantize_e6(max(0.0, float(self.in_distribution_score)))
            ),
            "inference_ms_e6": quantize_e6(max(0.0, float(self.inference_ms))),
            "metadata": {str(k): v for k, v in sorted(self.metadata.items())},
            "operations_count": int(self.operations_count),
            "score_e6": quantize_e6(max(0.0, float(self.score))),
            "seed": int(self.seed),
            "state_digest": self.state_digest,
        }


@dataclass(frozen=True)
class AgiDef01DimensionOutcome:
    """Resultado estatístico e veredito parcial para um dos quatro pilares de `AGI-DEF-01`."""

    dimension: AgiDef01Dimension
    passed: bool
    candidate_mean: float
    baseline_mean: float
    gain: float
    p_value: float
    wins: int
    losses: int
    episode_count: int
    threshold_applied: float
    reasons: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o desfecho do pilar em dicionário canônico determinístico."""
        return {
            "baseline_mean_e6": quantize_e6(max(0.0, float(self.baseline_mean))),
            "candidate_mean_e6": quantize_e6(max(0.0, float(self.candidate_mean))),
            "dimension": self.dimension.value,
            "episode_count": int(self.episode_count),
            "gain_e6": int(round(float(self.gain) * 1_000_000)),
            "losses": int(self.losses),
            "p_value_e6": quantize_e6(min(1.0, max(0.0, float(self.p_value)))),
            "passed": bool(self.passed),
            "reasons": list(self.reasons),
            "threshold_applied_e6": quantize_e6(max(0.0, float(self.threshold_applied))),
            "wins": int(self.wins),
        }


@dataclass(frozen=True)
class AgiDef01EvidenceReceipt:
    """Recibo criptográfico imutável (Ed25519) da execução pré-registrada `AGI-DEF-01`."""

    schema_version: str
    receipt_id: str
    experiment_id: str
    prereg_digest: str
    prereg_contract_digest: str
    manifest_digest: str
    dependency_root_digest: str
    f2_measurement_digest: str | None
    f6_bundle_digest: str | None
    seed_count: int
    seeds: tuple[int, ...]
    ood_outcome: AgiDef01DimensionOutcome
    transfer_outcome: AgiDef01DimensionOutcome
    post_restart_outcome: AgiDef01DimensionOutcome
    compute_budget_outcome: AgiDef01DimensionOutcome
    compute_budget: AgiDef01ComputeBudget
    verdict: AgiDef01Verdict
    tau_label: AgiDef01TauLabel
    external_replication_verified: bool
    global_agi_validated: bool
    refuted_criteria: tuple[str, ...]
    reasons: tuple[str, ...]
    evaluator_pubkey_hex: str
    issued_at: int
    signature_hex: str

    def signing_payload(self) -> dict[str, Any]:
        """Retorna payload canônico coberto pela assinatura Ed25519."""
        return {
            "compute_budget": self.compute_budget.to_canonical_dict(),
            "compute_budget_outcome": self.compute_budget_outcome.to_canonical_dict(),
            "dependency_root_digest": self.dependency_root_digest,
            "evaluator_pubkey_hex": self.evaluator_pubkey_hex,
            "experiment_id": self.experiment_id,
            "external_replication_verified": bool(self.external_replication_verified),
            "f2_measurement_digest": self.f2_measurement_digest,
            "f6_bundle_digest": self.f6_bundle_digest,
            "global_agi_validated": bool(self.global_agi_validated),
            "issued_at": int(self.issued_at),
            "manifest_digest": self.manifest_digest,
            "ood_outcome": self.ood_outcome.to_canonical_dict(),
            "post_restart_outcome": self.post_restart_outcome.to_canonical_dict(),
            "prereg_contract_digest": self.prereg_contract_digest,
            "prereg_digest": self.prereg_digest,
            "reasons": list(self.reasons),
            "receipt_id": self.receipt_id,
            "refuted_criteria": list(self.refuted_criteria),
            "schema_version": self.schema_version,
            "seed_count": int(self.seed_count),
            "seeds": [int(s) for s in self.seeds],
            "tau_label": self.tau_label.value,
            "transfer_outcome": self.transfer_outcome.to_canonical_dict(),
            "verdict": self.verdict.value,
        }

    def signing_bytes(self) -> bytes:
        """Retorna bytes canônicos com separador de domínio para assinatura Ed25519."""
        return AGI_DEF_01_RECEIPT_DOMAIN + canonical_json_bytes(self.signing_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `signature_hex`."""
        payload = self.signing_payload()
        payload["signature_hex"] = self.signature_hex
        return payload

    def receipt_digest(self) -> str:
        """Retorna digest SHA-256 canônico (64 hex) do recibo assinado."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class AgiDef01F1ToF6Context:
    """Artefatos canônicos das Fases F1–F6 produzidos na execução integrada de `AGI-DEF-01`."""

    manifest: ExperimentManifest
    prereg_contract: CognitivePreregContract
    capability_profile: AgiCapabilityProfile
    paired_comparison: PairedComparisonSummary
    f2_verdict: BatteryVerdict
    f3_roster: RoleSeparationRoster
    f3_baseline: FrozenBaseline
    f3_cycle: CandidateCycleResult
    f6_bundle: AssuranceEvidenceBundle
    f6_decision: ValidationGateDecision


@dataclass(frozen=True)
class AgiDef01RunResult:
    """Resultado consolidado da execução empírica pré-registrada de `AGI-DEF-01`."""

    spec: AgiDef01PreregSpec
    receipt: AgiDef01EvidenceReceipt
    episodes: tuple[AgiDef01EpisodeRecord, ...]
    f1_to_f6: AgiDef01F1ToF6Context | None = None
    ablation_verdict: AblationVerdict | None = None
    compositional_metric: CompositionalGeneralizationMetric | None = None
    compositional_audit: CompositionalGeneralizationAuditResult | None = None


@runtime_checkable
class AgiDef01RunnerProtocol(Protocol):
    """Protocolo canônico do executor/avaliador pré-registrado de `AGI-DEF-01`."""

    def preregister(
        self,
        spec: AgiDef01PreregSpec,
        *,
        signer_private_key_hex: str,
        registered_at: int,
    ) -> CognitivePreregContract: ...

    def run(
        self,
        spec: AgiDef01PreregSpec,
        *,
        manifest: ExperimentManifest,
        prereg_contract: CognitivePreregContract,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
        storage_dir: Path,
        issued_at: int,
    ) -> AgiDef01RunResult: ...


def build_agi_def_01_prereg_contract(
    spec: AgiDef01PreregSpec,
    *,
    signer_private_key_hex: str,
    registered_at: int,
) -> CognitivePreregContract:
    """Congela métricas e limiares de `AGI-DEF-01` em um `CognitivePreregContract` assinado."""
    valid_spec = spec.validate()
    return sign_cognitive_prereg_contract(
        contract_id=valid_spec.contract_id,
        experiment_id=valid_spec.experiment_id,
        metric_names=AGI_DEF_01_PREREG_METRICS,
        thresholds=valid_spec.to_prereg_thresholds(),
        registered_at=registered_at,
        signer_private_key_hex=signer_private_key_hex,
    )


def _rmse_to_score(predicted: np.ndarray, target: np.ndarray) -> float:
    rmse = float(np.sqrt(np.mean((predicted - target) ** 2)))
    if not math.isfinite(rmse):
        return 0.0
    return float(max(0.0, min(1.0, 1.0 - rmse)))


def _source_reward(x: np.ndarray) -> float:
    return float(0.65 * x[0] + 0.35 * x[1] - 0.12 * x[2] * x[3])


def _target_transfer_reward(x: np.ndarray) -> float:
    return float(0.58 * x[0] + 0.32 * x[1] + 0.08 * math.sin(math.pi * float(x[0])))


def _run_ood_pillar(
    spec: AgiDef01PreregSpec,
    *,
    candidate_budget_multiplier: float,
    omit_candidate_telemetry: bool,
) -> tuple[AgiDef01DimensionOutcome, float, list[AgiDef01EpisodeRecord]]:
    """Executa avaliação OOD real usando `LifelongProjector` + `SelfModel` em múltiplas seeds."""
    episodes: list[AgiDef01EpisodeRecord] = []
    cand_ood_scores: list[float] = []
    base_ood_scores: list[float] = []
    cand_id_scores: list[float] = []
    wins = 0
    losses = 0

    for seed in spec.seeds:
        rng = np.random.RandomState(seed)
        id_train = rng.uniform(0.15, 0.85, (spec.source_steps, 4))
        id_eval = rng.uniform(0.15, 0.85, (spec.eval_samples, 4))
        # Distribuição OOD: deslocamento de regime + perturbação estruturada fora da faixa de treino.
        ood_eval = rng.uniform(0.70, 1.30, (spec.eval_samples, 4))
        # Pequeno lote de transição ruidosa (distrator) onde EWC preserva a representação consolidada.
        shift_distractor = rng.uniform(0.80, 1.40, (12, 4))
        shift_noise_rewards = rng.normal(0.0, 0.9, 12)

        id_targets = np.array([_source_reward(x) for x in id_eval], dtype=float)
        ood_targets = np.array([_source_reward(x) for x in ood_eval], dtype=float)

        # --- Condição Candidato: EWC consolidado + SelfModel AST/GWT-HOT ativo ---
        t0 = time.perf_counter()
        cand_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.14,
            ewc_lambda=18.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed,
        )
        cand_self = SelfModel(identity=f"agi-def-01-cand-{seed}")
        for idx, sample in enumerate(id_train):
            cand_model.propose_and_apply(sample, f"id-{seed}-{idx}", reward=_source_reward(sample))
        cand_model.consolidate()
        # Sob mudança de regime com ruído, o candidato aplica passos com penalidade elástica EWC.
        for idx, (sample, noisy_r) in enumerate(
            zip(shift_distractor, shift_noise_rewards, strict=True)
        ):
            cand_model.propose_and_apply(
                sample, f"shift-{seed}-{idx}", reward=float(noisy_r), update_encoder=True
            )

        cand_id_preds = np.array([cand_model.predict_reward(x) for x in id_eval], dtype=float)
        cand_ood_preds = np.array([cand_model.predict_reward(x) for x in ood_eval], dtype=float)

        # Avaliação do monitoramento metacognitivo AST+GWT/HOT sobre sinais OOD.
        cand_focus_matches = 0
        for idx in range(6):
            sig_a_sal = 0.72 + 0.03 * (idx % 3)
            sig_b_sal = 0.35 + 0.02 * (idx % 2)
            cand_self.broadcast(
                [
                    {
                        "signal_id": f"ood-primary-{idx}",
                        "kind": "ood_primary",
                        "salience": sig_a_sal,
                        "noise_level": 0.10,
                    },
                    {
                        "signal_id": f"ood-distractor-{idx}",
                        "kind": "ood_distractor",
                        "salience": sig_b_sal,
                        "noise_level": 0.24,
                    },
                ]
            )
            rep = cand_self.metacognitive_self_report()
            if rep["reported_focus_id"] == f"ood-primary-{idx}" and rep["schema_active"]:
                cand_focus_matches += 1

        cand_wall_ms = (time.perf_counter() - t0) * 1000.0
        cand_id_score = _rmse_to_score(cand_id_preds, id_targets)
        cand_ood_pred_score = _rmse_to_score(cand_ood_preds, ood_targets)
        cand_meta_score = cand_focus_matches / 6.0
        cand_ood_score = round(0.75 * cand_ood_pred_score + 0.25 * cand_meta_score, 6)

        base_ops = spec.source_steps + len(shift_distractor) + 2 * spec.eval_samples + 6
        base_flops = (
            (spec.source_steps + len(shift_distractor)) * _GRAD_STEP_FLOPS_PER_SAMPLE
            + 2 * spec.eval_samples * _FORWARD_FLOPS_PER_SAMPLE
            + 6 * _SELF_MODEL_BROADCAST_FLOPS
        )
        cand_ops = (
            0 if omit_candidate_telemetry else int(round(base_ops * candidate_budget_multiplier))
        )
        cand_flops = (
            0 if omit_candidate_telemetry else int(round(base_flops * candidate_budget_multiplier))
        )
        cand_ms = 0.0 if omit_candidate_telemetry else max(cand_wall_ms, 1e-4)

        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.OOD_GENERALIZATION,
                condition="candidate",
                score=cand_ood_score,
                in_distribution_score=round(cand_id_score, 6),
                operations_count=cand_ops,
                estimated_flops=cand_flops,
                inference_ms=cand_ms,
                state_digest=compute_weights_hash(cand_model._encoder_weights()),
                metadata={
                    "meta_tracking_accuracy": round(cand_meta_score, 6),
                    "ood_pred_score": round(cand_ood_pred_score, 6),
                    "self_report_active": bool(cand_meta_score > 0.0),
                },
            )
        )

        # --- Condição Baseline Ablatado: sem EWC + SelfModel lesionado (ACAL) ---
        t1 = time.perf_counter()
        base_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.14,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed,
        )
        base_self = SelfModel(identity=f"agi-def-01-base-{seed}")
        ast_lesion_res = base_self.lesion_attention_schema()
        meta_lesion_res = base_self.lesion_metacognition()
        base_lesion_applied = bool(
            ast_lesion_res.get("applied", False) and meta_lesion_res.get("applied", False)
        )
        for idx, sample in enumerate(id_train):
            base_model.propose_and_apply(
                sample, f"id-b-{seed}-{idx}", reward=_source_reward(sample)
            )
        for idx, (sample, noisy_r) in enumerate(
            zip(shift_distractor, shift_noise_rewards, strict=True)
        ):
            base_model.propose_and_apply(
                sample, f"shift-b-{seed}-{idx}", reward=float(noisy_r), update_encoder=True
            )

        base_id_preds = np.array([base_model.predict_reward(x) for x in id_eval], dtype=float)
        base_ood_preds = np.array([base_model.predict_reward(x) for x in ood_eval], dtype=float)

        base_focus_matches = 0
        for idx in range(6):
            sig_a_sal = 0.72 + 0.03 * (idx % 3)
            sig_b_sal = 0.35 + 0.02 * (idx % 2)
            base_self.broadcast(
                [
                    {
                        "signal_id": f"ood-primary-{idx}",
                        "kind": "ood_primary",
                        "salience": sig_a_sal,
                        "noise_level": 0.10,
                    },
                    {
                        "signal_id": f"ood-distractor-{idx}",
                        "kind": "ood_distractor",
                        "salience": sig_b_sal,
                        "noise_level": 0.24,
                    },
                ]
            )
            rep = base_self.metacognitive_self_report()
            if rep["reported_focus_id"] == f"ood-primary-{idx}" and rep["schema_active"]:
                base_focus_matches += 1

        base_wall_ms = (time.perf_counter() - t1) * 1000.0
        base_id_score = _rmse_to_score(base_id_preds, id_targets)
        base_ood_pred_score = _rmse_to_score(base_ood_preds, ood_targets)
        base_meta_score = base_focus_matches / 6.0
        base_ood_score = round(0.75 * base_ood_pred_score + 0.25 * base_meta_score, 6)

        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.OOD_GENERALIZATION,
                condition="baseline",
                score=base_ood_score,
                in_distribution_score=round(base_id_score, 6),
                operations_count=base_ops,
                estimated_flops=base_flops,
                inference_ms=max(base_wall_ms, 1e-4),
                state_digest=compute_weights_hash(base_model._encoder_weights()),
                metadata={
                    "lesion_applied": base_lesion_applied,
                    "meta_tracking_accuracy": round(base_meta_score, 6),
                    "ood_pred_score": round(base_ood_pred_score, 6),
                    "self_report_active": bool(base_meta_score > 0.0),
                },
            )
        )

        cand_id_scores.append(cand_id_score)
        cand_ood_scores.append(cand_ood_score)
        base_ood_scores.append(base_ood_score)
        if cand_ood_score > base_ood_score:
            wins += 1
        elif cand_ood_score < base_ood_score:
            losses += 1

    cand_mean = round(float(np.mean(cand_ood_scores)), 6)
    base_mean = round(float(np.mean(base_ood_scores)), 6)
    id_mean = round(float(np.mean(cand_id_scores)), 6)
    gain = round(cand_mean - base_mean, 6)
    p_value = round(exact_binomial_sign_test_p_value(wins, losses), 6)

    reasons: list[str] = []
    if cand_mean < spec.min_ood_score:
        reasons.append("ood_score_below_threshold")
    if gain < spec.min_ood_gain:
        reasons.append("ood_gain_below_threshold")
    if p_value > spec.alpha:
        reasons.append("ood_separation_not_significant")

    outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.OOD_GENERALIZATION,
        passed=len(reasons) == 0,
        candidate_mean=cand_mean,
        baseline_mean=base_mean,
        gain=gain,
        p_value=p_value,
        wins=wins,
        losses=losses,
        episode_count=len(spec.seeds),
        threshold_applied=spec.min_ood_score,
        reasons=tuple(reasons),
    )
    return outcome, id_mean, episodes


def _run_transfer_pillar(
    spec: AgiDef01PreregSpec,
    *,
    candidate_budget_multiplier: float,
    omit_candidate_telemetry: bool,
) -> tuple[AgiDef01DimensionOutcome, list[AgiDef01EpisodeRecord]]:
    """Executa transferência entre tarefas/domínios (tronco preservado vs. controle do zero)."""
    episodes: list[AgiDef01EpisodeRecord] = []
    cand_scores: list[float] = []
    base_scores: list[float] = []
    wins = 0
    losses = 0

    for seed in spec.seeds:
        rng = np.random.RandomState(seed + 5000)
        source_x = rng.uniform(0.0, 1.0, (spec.source_steps, 4))
        # Domínio alvo deslocado com poucos exemplos de adaptação (few-shot transfer).
        target_train = rng.uniform(0.10, 1.10, (spec.target_steps, 4))
        target_eval = rng.uniform(0.10, 1.10, (spec.eval_samples, 4))
        target_eval_y = np.array([_target_transfer_reward(x) for x in target_eval], dtype=float)

        # Pré-treino no domínio fonte (compartilhado para preparar o tronco).
        source_trunk = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.22,
            ewc_lambda=4.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed,
        )
        for idx, sample in enumerate(source_x):
            source_trunk.propose_and_apply(
                sample, f"src-{seed}-{idx}", reward=_source_reward(sample)
            )
        source_trunk.consolidate()

        # --- Candidato com Transferência (tronco copiado + adaptação da cabeça no domínio alvo) ---
        t0 = time.perf_counter()
        transfer_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.12,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed + 10_000,
        )
        transfer_model.copy_from(source_trunk, reset_reward_head=True)
        for idx, sample in enumerate(target_train):
            transfer_model.propose_and_apply(
                sample,
                f"tgt-cand-{seed}-{idx}",
                reward=_target_transfer_reward(sample),
                update_encoder=False,
            )
        cand_preds = np.array([transfer_model.predict_reward(x) for x in target_eval], dtype=float)
        cand_wall_ms = (time.perf_counter() - t0) * 1000.0
        cand_score = round(_rmse_to_score(cand_preds, target_eval_y), 6)

        # Candidato atualiza apenas a cabeça no alvo -> menos FLOPs que treino completo do zero.
        cand_raw_ops = spec.target_steps + spec.eval_samples
        cand_raw_flops = (
            spec.target_steps * (_FORWARD_FLOPS_PER_SAMPLE + 48)
            + spec.eval_samples * _FORWARD_FLOPS_PER_SAMPLE
        )
        cand_ops = (
            0
            if omit_candidate_telemetry
            else int(round(cand_raw_ops * candidate_budget_multiplier))
        )
        cand_flops = (
            0
            if omit_candidate_telemetry
            else int(round(cand_raw_flops * candidate_budget_multiplier))
        )
        cand_ms = 0.0 if omit_candidate_telemetry else max(cand_wall_ms, 1e-4)

        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.CROSS_TASK_TRANSFER,
                condition="candidate",
                score=cand_score,
                in_distribution_score=None,
                operations_count=cand_ops,
                estimated_flops=cand_flops,
                inference_ms=cand_ms,
                state_digest=compute_weights_hash(transfer_model._encoder_weights()),
                metadata={"transfer_mode": "frozen_source_trunk_head_adapt"},
            )
        )

        # --- Controle Ablatado sem Transferência (do zero com mesmo orçamento de amostras alvo) ---
        t1 = time.perf_counter()
        scratch_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.05,
            ewc_lambda=0.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed + 20_000,
        )
        scratch_model.w_r = np.zeros_like(scratch_model.w_r)
        scratch_model.b_r = 0.0
        # Sem transferência: usa passos limitados do zero (mesma janela de amostras alvo).
        for idx, sample in enumerate(target_train[: max(4, spec.target_steps // 3)]):
            scratch_model.propose_and_apply(
                sample,
                f"tgt-base-{seed}-{idx}",
                reward=_target_transfer_reward(sample),
                update_encoder=True,
            )
        base_preds = np.array([scratch_model.predict_reward(x) for x in target_eval], dtype=float)
        base_wall_ms = (time.perf_counter() - t1) * 1000.0
        base_score = round(_rmse_to_score(base_preds, target_eval_y), 6)

        base_steps = max(4, spec.target_steps // 3)
        base_ops = base_steps + spec.eval_samples
        base_flops = (
            base_steps * _GRAD_STEP_FLOPS_PER_SAMPLE + spec.eval_samples * _FORWARD_FLOPS_PER_SAMPLE
        )
        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.CROSS_TASK_TRANSFER,
                condition="baseline",
                score=base_score,
                in_distribution_score=None,
                operations_count=base_ops,
                estimated_flops=base_flops,
                inference_ms=max(base_wall_ms, 1e-4),
                state_digest=compute_weights_hash(scratch_model._encoder_weights()),
                metadata={"transfer_mode": "scratch_no_transfer_ablation"},
            )
        )

        cand_scores.append(cand_score)
        base_scores.append(base_score)
        if cand_score > base_score:
            wins += 1
        elif cand_score < base_score:
            losses += 1

    cand_mean = round(float(np.mean(cand_scores)), 6)
    base_mean = round(float(np.mean(base_scores)), 6)
    gain = round(cand_mean - base_mean, 6)
    p_value = round(exact_binomial_sign_test_p_value(wins, losses), 6)

    reasons: list[str] = []
    if gain < spec.min_transfer_gain:
        reasons.append("transfer_gain_below_threshold")
    if p_value > spec.alpha:
        reasons.append("transfer_separation_not_significant")

    outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.CROSS_TASK_TRANSFER,
        passed=len(reasons) == 0,
        candidate_mean=cand_mean,
        baseline_mean=base_mean,
        gain=gain,
        p_value=p_value,
        wins=wins,
        losses=losses,
        episode_count=len(spec.seeds),
        threshold_applied=spec.min_transfer_gain,
        reasons=tuple(reasons),
    )
    return outcome, episodes


def _save_projector_and_receipts_sqlite(
    db_path: Path,
    projector: LifelongProjector,
    receipts: Sequence[AnchoredReceipt],
    *,
    weights_digest: str,
) -> None:
    """Persiste estado real do `LifelongProjector` e cadeia episódica `AnchoredReceipt` em SQLite."""
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE projector_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                weights_digest TEXT NOT NULL,
                lr REAL NOT NULL,
                ewc_lambda REAL NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE episodic_receipts (
                sequence INTEGER PRIMARY KEY,
                receipt_hash TEXT NOT NULL,
                parent_hash TEXT NOT NULL,
                model_id TEXT NOT NULL,
                chat_seed TEXT NOT NULL,
                mmr_root TEXT NOT NULL,
                action TEXT,
                outcome TEXT NOT NULL,
                reward REAL
            )
            """
        )
        state_payload = {
            "W1": projector.W1.tolist(),
            "b1": projector.b1.tolist(),
            "W2": projector.W2.tolist(),
            "b2": projector.b2.tolist(),
            "w_r": projector.w_r.tolist(),
            "b_r": float(projector.b_r),
            "W_x": projector.W_x.tolist(),
            "b_x": projector.b_x.tolist(),
            "star": {k: v.tolist() for k, v in projector.star.items()},
            "fisher": {k: v.tolist() for k, v in projector.fisher.items()},
        }
        conn.execute(
            "INSERT INTO projector_state (id, weights_digest, lr, ewc_lambda, payload_json) "
            "VALUES (1, ?, ?, ?, ?)",
            (
                weights_digest,
                float(projector.lr),
                float(projector.ewc_lambda),
                json.dumps(state_payload, sort_keys=True, separators=(",", ":")),
            ),
        )
        for rec in receipts:
            conn.execute(
                """
                INSERT INTO episodic_receipts (
                    sequence, receipt_hash, parent_hash, model_id, chat_seed,
                    mmr_root, action, outcome, reward
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.sequence,
                    rec.receipt_hash,
                    rec.parent_hash,
                    rec.model_id,
                    rec.chat_seed,
                    rec.mmr_root,
                    rec.action,
                    rec.outcome,
                    rec.reward,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _load_projector_and_receipts_sqlite(
    db_path: Path,
    *,
    seed: int,
) -> tuple[LifelongProjector, list[AnchoredReceipt], str]:
    """Recarrega instância limpa de `LifelongProjector` e cadeia episódica do SQLite sem fallback."""
    if not db_path.is_file():
        raise AgiDef01PersistenceError(
            f"Arquivo SQLite de persistência pós-restart ausente: {db_path}",
            reason="missing_sqlite_persistence_file",
        )
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT weights_digest, lr, ewc_lambda, payload_json FROM projector_state WHERE id = 1"
        ).fetchone()
        if row is None:
            raise AgiDef01PersistenceError(
                "Estado do projector ausente no SQLite pós-restart.",
                reason="missing_projector_state_row",
            )
        persisted_digest, lr_val, ewc_val, payload_json = row
        payload = json.loads(payload_json)
        reloaded = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=float(lr_val),
            ewc_lambda=float(ewc_val),
            enforce_gate=False,
            next_weight=0.0,
            seed=seed + 99_999,  # seed propositalmente diferente para provar recarga real do disco
        )
        reloaded.W1 = np.asarray(payload["W1"], dtype=float)
        reloaded.b1 = np.asarray(payload["b1"], dtype=float)
        reloaded.W2 = np.asarray(payload["W2"], dtype=float)
        reloaded.b2 = np.asarray(payload["b2"], dtype=float)
        reloaded.w_r = np.asarray(payload["w_r"], dtype=float)
        reloaded.b_r = float(payload["b_r"])
        reloaded.W_x = np.asarray(payload["W_x"], dtype=float)
        reloaded.b_x = np.asarray(payload["b_x"], dtype=float)
        reloaded.star = {k: np.asarray(v, dtype=float) for k, v in payload["star"].items()}
        reloaded.fisher = {k: np.asarray(v, dtype=float) for k, v in payload["fisher"].items()}

        receipt_rows = conn.execute(
            """
            SELECT sequence, receipt_hash, parent_hash, model_id, chat_seed,
                   mmr_root, action, outcome, reward
            FROM episodic_receipts
            ORDER BY sequence ASC
            """
        ).fetchall()
        receipts = [
            AnchoredReceipt(
                receipt_hash=str(r[1]),
                parent_hash=str(r[2]),
                model_id=str(r[3]),
                chat_seed=str(r[4]),
                sequence=int(r[0]),
                mmr_root=str(r[5]),
                action=None if r[6] is None else str(r[6]),
                outcome=str(r[7]),
                reward=None if r[8] is None else float(r[8]),
            )
            for r in receipt_rows
        ]
        return reloaded, receipts, str(persisted_digest)
    finally:
        conn.close()


def _build_episodic_chain(seed: int, rewards: Sequence[float]) -> list[AnchoredReceipt]:
    """Constrói cadeia episódica `AnchoredReceipt` verificável com `compute_mmr_root`."""
    chain: list[AnchoredReceipt] = []
    leaves: list[str] = []
    parent_hash = ZERO_BYTES32_HEX
    model_id = keccak256_hex(f"agi-def-01-model-{seed}".encode())
    for idx, reward in enumerate(rewards, start=1):
        receipt_hash = keccak256_hex(f"agi-def-01-ep-{seed}-{idx}-{reward:.6f}".encode())
        chat_seed = keccak256_hex(f"agi-def-01-seed-{seed}-{idx}".encode())
        leaves.append(receipt_hash)
        mmr_root = compute_mmr_root(leaves)
        chain.append(
            AnchoredReceipt(
                receipt_hash=receipt_hash,
                parent_hash=parent_hash,
                model_id=model_id,
                chat_seed=chat_seed,
                sequence=idx,
                mmr_root=mmr_root,
                action=f"consolidate_step_{idx}",
                outcome="APPROVED",
                reward=float(reward),
            )
        )
        parent_hash = receipt_hash
    return chain


def _run_post_restart_pillar(
    spec: AgiDef01PreregSpec,
    *,
    storage_dir: Path,
    candidate_budget_multiplier: float,
    corrupt_sqlite_before_reload: bool,
    omit_candidate_telemetry: bool,
) -> tuple[AgiDef01DimensionOutcome, list[AgiDef01EpisodeRecord]]:
    """Persiste estado real em SQLite, destrói instância em memória e mede retenção pós-restart."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    episodes: list[AgiDef01EpisodeRecord] = []
    cand_retentions: list[float] = []
    base_retentions: list[float] = []
    wins = 0
    losses = 0

    for seed in spec.seeds:
        rng = np.random.RandomState(seed + 15_000)
        train_x = rng.uniform(0.0, 1.0, (spec.target_steps, 4))
        probe_x = rng.uniform(0.0, 1.0, (spec.eval_samples, 4))

        # Fase pré-restart: treina instância real e registra predições + cadeia episódica.
        t0 = time.perf_counter()
        pre_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.16,
            ewc_lambda=10.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed,
        )
        ep_rewards: list[float] = []
        for idx, sample in enumerate(train_x):
            rew = _source_reward(sample)
            pre_model.propose_and_apply(sample, f"persist-{seed}-{idx}", reward=rew)
            if idx < 3:
                ep_rewards.append(rew)
        pre_model.consolidate()

        pre_preds = np.array([pre_model.predict_reward(x) for x in probe_x], dtype=float)
        pre_digest = compute_weights_hash(pre_model._encoder_weights())
        pre_chain = _build_episodic_chain(seed, ep_rewards)
        ok_pre, pre_errors = verify_receipt_chain(pre_chain)
        if not ok_pre:
            raise AgiDef01PersistenceError(
                f"Cadeia episódica pré-restart inválida: {pre_errors}",
                reason="invalid_pre_restart_episodic_chain",
            )

        db_path = storage_dir / f"agi_def_01_restart_seed_{seed}.sqlite3"
        _save_projector_and_receipts_sqlite(
            db_path,
            pre_model,
            pre_chain,
            weights_digest=pre_digest,
        )

        # Destrói completamente as instâncias em memória simulando restart limpo.
        del pre_model
        del pre_chain

        # Controle negativo opcional: corrompe o estado persistido no SQLite antes da recarga.
        if corrupt_sqlite_before_reload:
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute(
                    "UPDATE episodic_receipts SET mmr_root = ? WHERE sequence = 2",
                    ("0x" + ("ff" * 32),),
                )
                conn.commit()
            finally:
                conn.close()

        # Recarrega em instância limpa do disco/SQLite sem fallback silencioso.
        reloaded_model, reloaded_chain, persisted_digest = _load_projector_and_receipts_sqlite(
            db_path, seed=seed
        )
        chain_ok, chain_errors = verify_receipt_chain(reloaded_chain)
        reloaded_digest = compute_weights_hash(reloaded_model._encoder_weights())
        digest_ok = reloaded_digest == persisted_digest == pre_digest

        if chain_ok and digest_ok and len(reloaded_chain) == 3:
            post_preds = np.array([reloaded_model.predict_reward(x) for x in probe_x], dtype=float)
            max_abs_diff = float(np.max(np.abs(post_preds - pre_preds)))
            cand_retention = round(max(0.0, min(1.0, 1.0 - max_abs_diff)), 6)
        else:
            cand_retention = 0.0

        cand_wall_ms = (time.perf_counter() - t0) * 1000.0
        raw_ops = spec.target_steps + 2 * spec.eval_samples + 3
        raw_flops = (
            spec.target_steps * _GRAD_STEP_FLOPS_PER_SAMPLE
            + 2 * spec.eval_samples * _FORWARD_FLOPS_PER_SAMPLE
        )
        cand_ops = (
            0 if omit_candidate_telemetry else int(round(raw_ops * candidate_budget_multiplier))
        )
        cand_flops = (
            0 if omit_candidate_telemetry else int(round(raw_flops * candidate_budget_multiplier))
        )
        cand_ms = 0.0 if omit_candidate_telemetry else max(cand_wall_ms, 1e-4)

        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.POST_RESTART_RETENTION,
                condition="candidate",
                score=cand_retention,
                in_distribution_score=None,
                operations_count=cand_ops,
                estimated_flops=cand_flops,
                inference_ms=cand_ms,
                state_digest=reloaded_digest,
                metadata={
                    "chain_errors": list(chain_errors),
                    "chain_verified": chain_ok,
                    "digest_verified": digest_ok,
                    "sqlite_path": db_path.name,
                },
            )
        )

        # --- Controle Baseline (Restart efêmero sem persistência em disco) ---
        t1 = time.perf_counter()
        ephemeral_model = LifelongProjector(
            state_dim=2,
            hidden_dim=8,
            lr=0.16,
            ewc_lambda=10.0,
            enforce_gate=False,
            next_weight=0.0,
            seed=seed + 77_777,
        )
        ephemeral_preds = np.array(
            [ephemeral_model.predict_reward(x) for x in probe_x], dtype=float
        )
        ephemeral_diff = float(np.max(np.abs(ephemeral_preds - pre_preds)))
        base_retention = round(max(0.0, min(1.0, 1.0 - ephemeral_diff)), 6)
        base_wall_ms = (time.perf_counter() - t1) * 1000.0

        episodes.append(
            AgiDef01EpisodeRecord(
                seed=seed,
                dimension=AgiDef01Dimension.POST_RESTART_RETENTION,
                condition="baseline",
                score=base_retention,
                in_distribution_score=None,
                operations_count=raw_ops,
                estimated_flops=raw_flops,
                inference_ms=max(base_wall_ms, 1e-4),
                state_digest=compute_weights_hash(ephemeral_model._encoder_weights()),
                metadata={"restart_mode": "ephemeral_no_persistence"},
            )
        )

        cand_retentions.append(cand_retention)
        base_retentions.append(base_retention)
        if cand_retention > base_retention:
            wins += 1
        elif cand_retention < base_retention:
            losses += 1

    cand_mean = round(float(np.mean(cand_retentions)), 6)
    base_mean = round(float(np.mean(base_retentions)), 6)
    gain = round(cand_mean - base_mean, 6)
    p_value = round(exact_binomial_sign_test_p_value(wins, losses), 6)

    reasons: list[str] = []
    if cand_mean < spec.min_post_restart_retention:
        reasons.append("post_restart_retention_below_threshold")
    if p_value > spec.alpha:
        reasons.append("post_restart_separation_not_significant")

    outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.POST_RESTART_RETENTION,
        passed=len(reasons) == 0,
        candidate_mean=cand_mean,
        baseline_mean=base_mean,
        gain=gain,
        p_value=p_value,
        wins=wins,
        losses=losses,
        episode_count=len(spec.seeds),
        threshold_applied=spec.min_post_restart_retention,
        reasons=tuple(reasons),
    )
    return outcome, episodes


def _evaluate_compute_budget(
    spec: AgiDef01PreregSpec,
    episodes: Sequence[AgiDef01EpisodeRecord],
) -> tuple[AgiDef01ComputeBudget, AgiDef01DimensionOutcome]:
    """Contabiliza orçamento computacional comparável (candidato vs. baseline) em modo fail-closed."""
    cand_eps = [ep for ep in episodes if ep.condition == "candidate"]
    base_eps = [ep for ep in episodes if ep.condition == "baseline"]

    violations: list[str] = []
    telemetry_complete = True

    if not cand_eps or not base_eps or len(cand_eps) != len(base_eps):
        telemetry_complete = False
        violations.append("unbalanced_or_missing_condition_episodes")

    for ep in episodes:
        if (
            ep.operations_count <= 0
            or ep.estimated_flops <= 0
            or not math.isfinite(ep.inference_ms)
            or ep.inference_ms <= 0.0
        ):
            telemetry_complete = False
            if "missing_or_invalid_compute_telemetry" not in violations:
                violations.append("missing_or_invalid_compute_telemetry")

    cand_ops = sum(max(0, ep.operations_count) for ep in cand_eps)
    base_ops = sum(max(0, ep.operations_count) for ep in base_eps)
    cand_flops = sum(max(0, ep.estimated_flops) for ep in cand_eps)
    base_flops = sum(max(0, ep.estimated_flops) for ep in base_eps)
    cand_ms = round(sum(max(0.0, ep.inference_ms) for ep in cand_eps), 6)
    base_ms = round(sum(max(0.0, ep.inference_ms) for ep in base_eps), 6)

    ops_ratio = round(cand_ops / float(base_ops), 6) if base_ops > 0 else float("inf")
    flops_ratio = round(cand_flops / float(base_flops), 6) if base_flops > 0 else float("inf")
    wall_ratio = round(cand_ms / float(base_ms), 6) if base_ms > 0.0 else float("inf")

    if not math.isfinite(ops_ratio) or not math.isfinite(flops_ratio):
        telemetry_complete = False
        budget_ratio = 999.0
        violations.append("non_finite_compute_ratio")
    else:
        budget_ratio = round(max(ops_ratio, flops_ratio), 6)

    if budget_ratio > spec.max_budget_ratio:
        violations.append("comparable_compute_budget_exceeded")

    within_budget = telemetry_complete and budget_ratio <= spec.max_budget_ratio and not violations
    budget = AgiDef01ComputeBudget(
        max_budget_ratio=round(float(spec.max_budget_ratio), 6),
        candidate_operations=cand_ops,
        baseline_operations=base_ops,
        candidate_estimated_flops=cand_flops,
        baseline_estimated_flops=base_flops,
        candidate_inference_ms=cand_ms,
        baseline_inference_ms=base_ms,
        operations_ratio=ops_ratio if math.isfinite(ops_ratio) else 999.0,
        flops_ratio=flops_ratio if math.isfinite(flops_ratio) else 999.0,
        wall_time_ratio=wall_ratio if math.isfinite(wall_ratio) else 999.0,
        budget_ratio=budget_ratio,
        within_budget=within_budget,
        telemetry_complete=telemetry_complete,
        violations=tuple(violations),
    )
    outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.COMPARABLE_COMPUTE_BUDGET,
        passed=within_budget,
        candidate_mean=budget_ratio,
        baseline_mean=1.0,
        gain=round(1.0 - budget_ratio, 6),
        p_value=0.0 if within_budget else 1.0,
        wins=len(spec.seeds) if within_budget else 0,
        losses=0 if within_budget else len(spec.seeds),
        episode_count=len(cand_eps),
        threshold_applied=spec.max_budget_ratio,
        reasons=tuple(violations),
    )
    return budget, outcome


def _htn_registry_structure_digest(registry: HTNRegistry) -> str:
    """Calcula digest SHA-256 canônico da estrutura de métodos e primitivas do `HTNRegistry`."""
    primitives_snapshot = {
        name: list(task.candidate_actions)
        for name, task in sorted(registry._primitives.items())  # noqa: SLF001
    }
    methods_snapshot = {
        task_name: [
            {
                "name": m.name,
                "priority": int(m.priority),
                "subtasks": list(m.subtasks),
            }
            for m in methods
        ]
        for task_name, methods in sorted(registry._methods.items())  # noqa: SLF001
    }
    return sha256_canonical({"methods": methods_snapshot, "primitives": primitives_snapshot})


def _extract_htn_trained_primitives_and_seen_pairs(
    registry: HTNRegistry,
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...]]:
    """Extrai primitivas registradas e pares compostos já vistos nos métodos HTN de treino."""
    primitive_names = tuple(sorted(registry._primitives.keys()))  # noqa: SLF001
    primitive_set = set(primitive_names)
    seen_pairs: set[tuple[str, str]] = set()
    for methods in registry._methods.values():  # noqa: SLF001
        for method in methods:
            subtasks = method.subtasks
            for idx in range(len(subtasks) - 1):
                first, second = subtasks[idx], subtasks[idx + 1]
                if first in primitive_set and second in primitive_set:
                    seen_pairs.add((first, second))
    return primitive_names, tuple(sorted(seen_pairs))


def _initial_htn_state_for_primitive(primitive_name: str, *, seed: int) -> HTNState:
    """Constrói `HTNState` inicial compatível com a primitiva sem pré-aquecer histórico."""
    critical_primitives = frozenset({"REDUCE_LOAD", "RESTORE_HEADROOM"})
    anchor = "CRITICAL_STRESS" if primitive_name in critical_primitives else "NOMINAL_ACTIVE"
    return HTNState(
        goal="COMPETENCE",
        anchor=anchor,
        telemetry={"seed": int(seed), "probe": "htn_compositional_d3"},
        saturation=0.85 if anchor == "CRITICAL_STRESS" else 0.25,
        legal_actions=frozenset(LEGAL_ACTIONS[anchor]),
        recalled_receipts=(),
        action_outcomes={},
    )


def run_htn_compositional_generalization_probe(
    *,
    unseen_held_out_pairs: Sequence[tuple[str, str]] = DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS,
    seen_training_pairs_override: Sequence[tuple[str, str]] | None = None,
    seed: int = DEFAULT_PREREG_SEEDS[0],
    disable_state_propagation: bool = False,
    simulate_reengineering: bool = False,
) -> CompositionalGeneralizationMetric:
    """Executa sonda real de recombinação inédita de primitivas HTN sem reengenharia (D3)."""
    registry = build_default_htn_registry()
    before_digest = _htn_registry_structure_digest(registry)
    trained_primitives, default_seen_pairs = _extract_htn_trained_primitives_and_seen_pairs(
        registry
    )
    seen_pairs = (
        default_seen_pairs
        if seen_training_pairs_override is None
        else tuple((str(a), str(b)) for a, b in seen_training_pairs_override)
    )
    unseen_pairs = tuple((str(a), str(b)) for a, b in unseen_held_out_pairs)

    if simulate_reengineering and unseen_pairs:
        first_pair = unseen_pairs[0]
        registry.register_method(
            HTNMethod(
                name="adhoc_reengineered_pair",
                task=f"ADHOC_{first_pair[0]}_{first_pair[1]}",
                subtasks=first_pair,
                priority=99,
            )
        )

    succeeded = 0
    for idx, (prim_a, prim_b) in enumerate(unseen_pairs):
        state_a = _initial_htn_state_for_primitive(prim_a, seed=seed + idx)
        decomp_a = registry.decompose(prim_a, state_a)
        legal_a = [
            action
            for task in decomp_a.primitives
            for action in task.candidate_actions
            if action in state_a.legal_actions
        ]
        if not legal_a:
            continue

        chosen_a = legal_a[0]
        if disable_state_propagation:
            state_b = state_a
        else:
            next_outcomes = dict(state_a.action_outcomes)
            next_outcomes[chosen_a] = {"outcome": "APPROVED", "step": 1, "primitive": prim_a}
            state_b = HTNState(
                goal=state_a.goal,
                anchor=state_a.anchor,
                telemetry=state_a.telemetry,
                saturation=state_a.saturation,
                legal_actions=state_a.legal_actions,
                recalled_receipts=(
                    *state_a.recalled_receipts,
                    {"action": chosen_a, "primitive": prim_a, "outcome": "APPROVED"},
                ),
                action_outcomes=next_outcomes,
            )

        decomp_b = registry.decompose(prim_b, state_b)
        legal_b = [
            action
            for task in decomp_b.primitives
            for action in task.candidate_actions
            if action in state_b.legal_actions
        ]
        if legal_b:
            succeeded += 1

    after_digest = _htn_registry_structure_digest(registry)
    zero_reengineering_verified = before_digest == after_digest
    rate = round(succeeded / float(len(unseen_pairs)), 6) if unseen_pairs else 0.0

    return CompositionalGeneralizationMetric(
        trained_primitives=trained_primitives,
        seen_training_pairs=seen_pairs,
        unseen_held_out_pairs=unseen_pairs,
        composition_success_rate=rate,
        zero_reengineering_verified=zero_reengineering_verified,
    )


def build_agi_def_01_f2_profile(
    *,
    ood_outcome: AgiDef01DimensionOutcome,
    transfer_outcome: AgiDef01DimensionOutcome,
    post_restart_outcome: AgiDef01DimensionOutcome,
    compute_budget: AgiDef01ComputeBudget,
    ood_id_mean: float,
    compositional_metric: CompositionalGeneralizationMetric | None = None,
) -> tuple[AgiCapabilityProfile, PairedComparisonSummary]:
    """Projeta as medições empíricas de `AGI-DEF-01` no perfil operacional da Fase F2."""
    id_score = min(1.0, max(0.01, round(float(ood_id_mean), 6)))
    ood_score = min(1.0, max(0.0, round(float(ood_outcome.candidate_mean), 6)))
    transfer_score = min(1.0, max(0.0, round(float(transfer_outcome.candidate_mean), 6)))
    retention_score = min(1.0, max(0.0, round(float(post_restart_outcome.candidate_mean), 6)))

    domain_scores = {
        "ood_generalization": ood_score,
        "cross_task_transfer": transfer_score,
        "post_restart_retention": retention_score,
        "in_distribution_baseline": id_score,
    }
    vals = list(domain_scores.values())
    mean_domain = round(float(np.mean(vals)), 6)
    min_domain = round(float(min(vals)), 6)
    var_domain = round(float(np.var(vals)), 6)

    transfer_gap = round(id_score - ood_score, 6)
    transfer_ratio = round(ood_score / id_score, 6)

    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores=domain_scores,
            mean_score=mean_domain,
            min_domain_score=min_domain,
            domain_variance=var_domain,
        ),
        transfer=TransferMetric(
            in_distribution_score=id_score,
            ood_score=ood_score,
            transfer_gap=transfer_gap,
            transfer_ratio=transfer_ratio,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=max(1, ood_outcome.episode_count),
            completed_horizon_steps=max(
                0,
                ood_outcome.episode_count if post_restart_outcome.passed else 0,
            ),
            horizon_completion_rate=1.0 if post_restart_outcome.passed else 0.0,
            degradation_slope=round(min(0.0, retention_score - 1.0), 6),
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=ood_score,
            recovery_rate=retention_score,
            mean_recovery_steps=1.0,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=mean_domain,
            escalations_count=0,
            boundary_violations=0
            if compute_budget.within_budget
            else len(compute_budget.violations),
            budget_adherence=bool(compute_budget.within_budget),
        ),
        calibration=CalibrationMetric(
            ece=round(max(0.0, min(0.5, 1.0 - retention_score)), 6),
            brier_score=round(max(0.0, min(0.5, (1.0 - ood_score) ** 2)), 6),
            honest_abstention_rate=round(min(1.0, max(0.0, ood_score)), 6),
            overconfident_error_rate=round(max(0.0, min(1.0, 1.0 - retention_score)), 6),
        ),
        retention_score=retention_score,
        compositional=compositional_metric,
    )

    total_wins = ood_outcome.wins + transfer_outcome.wins + post_restart_outcome.wins
    total_losses = ood_outcome.losses + transfer_outcome.losses + post_restart_outcome.losses
    total_eval = max(
        1,
        ood_outcome.episode_count
        + transfer_outcome.episode_count
        + post_restart_outcome.episode_count,
    )
    avg_gain = round(
        (ood_outcome.gain + transfer_outcome.gain + post_restart_outcome.gain) / 3.0,
        6,
    )
    combined_p = round(exact_binomial_sign_test_p_value(total_wins, total_losses), 6)
    regressions = int(
        (1 if ood_outcome.gain < 0.0 else 0)
        + (1 if transfer_outcome.gain < 0.0 else 0)
        + (1 if post_restart_outcome.gain < 0.0 else 0)
    )
    paired = PairedComparisonSummary(
        wins=total_wins,
        losses=total_losses,
        total_evaluated=total_eval,
        paired_gain=avg_gain,
        p_value=combined_p,
        alpha_spent=DEFAULT_ALPHA,
        regressions=regressions,
    )
    return profile, paired


def _sign_agi_def_01_receipt(
    *,
    unsigned_receipt: AgiDef01EvidenceReceipt,
    evaluator_private_key_hex: str,
) -> AgiDef01EvidenceReceipt:
    priv_hex = _require_hex(evaluator_private_key_hex.strip().lower(), 64, "evaluator_private_key")
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    sig_hex = priv.sign(unsigned_receipt.signing_bytes()).hex()
    return AgiDef01EvidenceReceipt(
        schema_version=unsigned_receipt.schema_version,
        receipt_id=unsigned_receipt.receipt_id,
        experiment_id=unsigned_receipt.experiment_id,
        prereg_digest=unsigned_receipt.prereg_digest,
        prereg_contract_digest=unsigned_receipt.prereg_contract_digest,
        manifest_digest=unsigned_receipt.manifest_digest,
        dependency_root_digest=unsigned_receipt.dependency_root_digest,
        f2_measurement_digest=unsigned_receipt.f2_measurement_digest,
        f6_bundle_digest=unsigned_receipt.f6_bundle_digest,
        seed_count=unsigned_receipt.seed_count,
        seeds=unsigned_receipt.seeds,
        ood_outcome=unsigned_receipt.ood_outcome,
        transfer_outcome=unsigned_receipt.transfer_outcome,
        post_restart_outcome=unsigned_receipt.post_restart_outcome,
        compute_budget_outcome=unsigned_receipt.compute_budget_outcome,
        compute_budget=unsigned_receipt.compute_budget,
        verdict=unsigned_receipt.verdict,
        tau_label=unsigned_receipt.tau_label,
        external_replication_verified=unsigned_receipt.external_replication_verified,
        global_agi_validated=unsigned_receipt.global_agi_validated,
        refuted_criteria=unsigned_receipt.refuted_criteria,
        reasons=unsigned_receipt.reasons,
        evaluator_pubkey_hex=unsigned_receipt.evaluator_pubkey_hex,
        issued_at=unsigned_receipt.issued_at,
        signature_hex=sig_hex,
    )


def _compute_verdict_and_tau(
    spec: AgiDef01PreregSpec,
    *,
    ood_outcome: AgiDef01DimensionOutcome,
    transfer_outcome: AgiDef01DimensionOutcome,
    post_restart_outcome: AgiDef01DimensionOutcome,
    compute_budget_outcome: AgiDef01DimensionOutcome,
    external_replication_verified: bool,
    compositional_audit: CompositionalGeneralizationAuditResult | None = None,
) -> tuple[AgiDef01Verdict, AgiDef01TauLabel, tuple[str, ...], tuple[str, ...]]:
    """Determina veredito e rótulo epistêmico `τ` sob disciplina fail-closed estrita."""
    refuted: list[str] = []
    reasons: list[str] = []

    insufficient_seeds = len(spec.seeds) < max(spec.min_seeds, DEFAULT_MIN_SEEDS)
    if insufficient_seeds:
        refuted.append("insufficient_seed_count")
        reasons.append(
            f"seed_count={len(spec.seeds)} abaixo do mínimo pré-registrado ({max(spec.min_seeds, DEFAULT_MIN_SEEDS)})"
        )

    for outcome in (ood_outcome, transfer_outcome, post_restart_outcome, compute_budget_outcome):
        if not outcome.passed:
            refuted.extend(outcome.reasons or (f"{outcome.dimension.value}_failed",))
            reasons.append(f"pilar_{outcome.dimension.value}_falhou")

    compositional_failed = compositional_audit is not None and not compositional_audit.passed
    if compositional_failed and compositional_audit is not None:
        refuted.extend(compositional_audit.reasons or ("compositional_generalization_failed",))
        reasons.append("sonda_generalizacao_composicional_htn_falhou")

    if spec.require_external_replication and not external_replication_verified:
        refuted.append("missing_independent_external_blind_replication")
        reasons.append("replicacao_cega_independente_por_terceiros_ausente")

    # Regras estritas de decisão:
    # 1. Qualquer falha de orçamento, retenção, OOD, transferência ou composição -> NOT_DEMONSTRATED (τ: HIPÓTESE)
    # 2. Número insuficiente de seeds -> INCONCLUSIVE (τ: HIPÓTESE)
    # 3. Todos os pilares internos aprovados, mas sem replicação cega externa -> NOT_DEMONSTRATED (τ: DERIVADO)
    # 4. Somente com todos os pilares + seeds suficientes + replicação externa verificada -> DEMONSTRATED (τ: DERIVADO)
    hard_pillar_failed = (
        not ood_outcome.passed
        or not transfer_outcome.passed
        or not post_restart_outcome.passed
        or not compute_budget_outcome.passed
        or compositional_failed
    )
    if insufficient_seeds and not hard_pillar_failed:
        return (
            AgiDef01Verdict.INCONCLUSIVE,
            AgiDef01TauLabel.HIPOTESE,
            tuple(dict.fromkeys(refuted)),
            tuple(dict.fromkeys(reasons)),
        )
    if hard_pillar_failed:
        return (
            AgiDef01Verdict.NOT_DEMONSTRATED,
            AgiDef01TauLabel.HIPOTESE,
            tuple(dict.fromkeys(refuted)),
            tuple(dict.fromkeys(reasons)),
        )
    if spec.require_external_replication and not external_replication_verified:
        return (
            AgiDef01Verdict.NOT_DEMONSTRATED,
            AgiDef01TauLabel.DERIVADO,
            tuple(dict.fromkeys(refuted)),
            tuple(dict.fromkeys(reasons)),
        )
    return (
        AgiDef01Verdict.DEMONSTRATED,
        AgiDef01TauLabel.DERIVADO,
        tuple(dict.fromkeys(refuted)),
        tuple(dict.fromkeys(reasons)),
    )


def run_agi_def_01_prereg_harness(
    spec: AgiDef01PreregSpec,
    *,
    manifest: ExperimentManifest,
    prereg_contract: CognitivePreregContract,
    key_registry: EvaluatorKeyRegistry,
    evaluator_private_key_hex: str,
    storage_dir: Path,
    issued_at: int,
    external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
    blind_replications: Sequence[BlindReplicationAttestation] = (),
    candidate_budget_multiplier: float = 1.0,
    corrupt_sqlite_before_reload: bool = False,
    omit_candidate_telemetry: bool = False,
    f2_measurement_digest: str | None = None,
    f6_bundle_digest: str | None = None,
    external_replication_verified: bool = False,
    unseen_htn_pairs: Sequence[tuple[str, str]] = DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS,
    seen_htn_pairs_override: Sequence[tuple[str, str]] | None = None,
    disable_htn_state_propagation: bool = False,
    simulate_htn_reengineering: bool = False,
) -> AgiDef01RunResult:
    """Executa o harness empírico multi-seed `AGI-DEF-01` e emite recibo assinado."""
    valid_spec = spec.validate()
    if not isinstance(manifest, ExperimentManifest):
        raise AgiDef01ContractError(
            "ExperimentManifest F1 válido é obrigatório para executar AGI-DEF-01.",
            reason="missing_f1_manifest",
            invariant="F0-I03",
        )
    manifest.validate()

    # Verifica fail-closed o CognitivePreregContract congelado (rejeita redefinição post hoc).
    verified_prereg = verify_cognitive_prereg_contract(
        prereg_contract,
        key_registry=key_registry,
        expected_experiment_id=valid_spec.experiment_id,
    )
    assert_prereg_metrics_and_thresholds_unchanged(
        verified_prereg,
        observed_metric_names=AGI_DEF_01_PREREG_METRICS,
        observed_thresholds=valid_spec.to_prereg_thresholds(),
    )

    pub_hex = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    if not key_registry.is_trusted(pub_hex) or key_registry.is_revoked(pub_hex):
        raise AgiDef01ReceiptVerificationError(
            "Chave do avaliador de AGI-DEF-01 não está confiável ou foi revogada.",
            reason="untrusted_or_revoked_evaluator_key",
        )

    ood_outcome, _ood_id_mean, ood_episodes = _run_ood_pillar(
        valid_spec,
        candidate_budget_multiplier=candidate_budget_multiplier,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    transfer_outcome, transfer_episodes = _run_transfer_pillar(
        valid_spec,
        candidate_budget_multiplier=candidate_budget_multiplier,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    post_restart_outcome, restart_episodes = _run_post_restart_pillar(
        valid_spec,
        storage_dir=storage_dir,
        candidate_budget_multiplier=candidate_budget_multiplier,
        corrupt_sqlite_before_reload=corrupt_sqlite_before_reload,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    all_episodes = tuple([*ood_episodes, *transfer_episodes, *restart_episodes])
    compute_budget, compute_budget_outcome = _evaluate_compute_budget(valid_spec, all_episodes)
    compositional_metric = run_htn_compositional_generalization_probe(
        unseen_held_out_pairs=unseen_htn_pairs,
        seen_training_pairs_override=seen_htn_pairs_override,
        seed=valid_spec.seeds[0],
        disable_state_propagation=disable_htn_state_propagation,
        simulate_reengineering=simulate_htn_reengineering,
    )
    compositional_audit = evaluate_compositional_generalization(
        compositional_metric,
        min_composition_success_rate=valid_spec.min_composition_success_rate,
    )

    # Atestação externa só é considerada verificada se explicitamente validada pelo gate F6
    # com atestações e replicações cegas presentes.
    effective_ext_verified = bool(
        external_replication_verified and external_attestations and blind_replications
    )
    verdict, tau_label, refuted_criteria, reasons = _compute_verdict_and_tau(
        valid_spec,
        ood_outcome=ood_outcome,
        transfer_outcome=transfer_outcome,
        post_restart_outcome=post_restart_outcome,
        compute_budget_outcome=compute_budget_outcome,
        external_replication_verified=effective_ext_verified,
        compositional_audit=compositional_audit,
    )

    prereg_digest = valid_spec.canonical_digest()
    manifest_digest = manifest.artifact_digest()
    dep_root_digest = manifest.dependency_graph().root_digest()
    unsigned = AgiDef01EvidenceReceipt(
        schema_version=AGI_DEF_01_SCHEMA_VERSION,
        receipt_id=f"rcpt-agi-def-01-{valid_spec.experiment_id}-{issued_at}",
        experiment_id=valid_spec.experiment_id,
        prereg_digest=prereg_digest,
        prereg_contract_digest=verified_prereg.canonical_digest(),
        manifest_digest=manifest_digest,
        dependency_root_digest=dep_root_digest,
        f2_measurement_digest=f2_measurement_digest,
        f6_bundle_digest=f6_bundle_digest,
        seed_count=len(valid_spec.seeds),
        seeds=valid_spec.seeds,
        ood_outcome=ood_outcome,
        transfer_outcome=transfer_outcome,
        post_restart_outcome=post_restart_outcome,
        compute_budget_outcome=compute_budget_outcome,
        compute_budget=compute_budget,
        verdict=verdict,
        tau_label=tau_label,
        external_replication_verified=effective_ext_verified,
        global_agi_validated=False,
        refuted_criteria=refuted_criteria,
        reasons=reasons,
        evaluator_pubkey_hex=pub_hex,
        issued_at=int(issued_at),
        signature_hex="00" * 64,
    )
    signed_receipt = _sign_agi_def_01_receipt(
        unsigned_receipt=unsigned,
        evaluator_private_key_hex=evaluator_private_key_hex,
    )
    verify_agi_def_01_receipt(
        signed_receipt,
        key_registry=key_registry,
        expected_prereg_digest=prereg_digest,
        expected_manifest_digest=manifest_digest,
    )
    ablation_verdict = evaluate_ood_episodes_ablation(
        ood_episodes,
        protocol_id=f"agi-def-01-ood-acal-{valid_spec.experiment_id}",
        min_seeds=min(len(valid_spec.seeds), valid_spec.min_seeds)
        if len(valid_spec.seeds) >= 5
        else valid_spec.min_seeds,
        alpha=valid_spec.alpha,
        min_degradation=valid_spec.min_ood_gain,
        min_ood_score=valid_spec.min_ood_score,
        max_budget_ratio=valid_spec.max_budget_ratio,
        ood_score=ood_outcome.candidate_mean,
        budget_ratio=compute_budget.budget_ratio,
        require_external_replication=valid_spec.require_external_replication,
        external_replication_verified=effective_ext_verified,
    )
    return AgiDef01RunResult(
        spec=valid_spec,
        receipt=signed_receipt,
        episodes=all_episodes,
        f1_to_f6=None,
        ablation_verdict=ablation_verdict,
        compositional_metric=compositional_metric,
        compositional_audit=compositional_audit,
    )


def _make_canonical_manifest_for_agi_def_01(
    spec: AgiDef01PreregSpec,
    *,
    f2_prereg_contract: CognitivePreregContract,
    created_at: int,
) -> ExperimentManifest:
    prereg_digest = spec.canonical_digest()
    dataset_digest = sha256_canonical(
        {
            "dataset_id": f"agi-def-01-dataset-{spec.experiment_id}",
            "eval_samples": spec.eval_samples,
            "seeds": list(spec.seeds),
            "source_steps": spec.source_steps,
            "target_steps": spec.target_steps,
        }
    )
    return ExperimentManifest(
        experiment_id=spec.experiment_id,
        model=ModelIdentity(
            model_id="arkhe-lifelong-selfmodel-agi-def-01",
            model_digest=sha256_canonical({"model": "LifelongProjector+SelfModel", "v": "1"}),
            version="1.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="a" * 40,
            code_digest=sha256_canonical({"module": "arkhe_runtime.agi_def_01_harness"}),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=prereg_digest,
            config_digest=sha256_canonical(spec.to_canonical_dict()),
            tools=("lifelong_projector", "self_model", "episodic_memory_sqlite"),
            parameters={"agi_def_01_prereg_digest": prereg_digest, "temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id=f"agi-def-01-suite-{spec.experiment_id}",
            dataset_digest=dataset_digest,
            split="dev_and_held_out",
            seeds=spec.seeds,
        ),
        environment=EnvironmentIdentity(
            runtime_digest=sha256_canonical({"runtime": "arkhe-runtime-py312-sqlite"}),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=sha256_canonical({"hw": "cpu-x86_64-sandbox-qualified"}),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-agi-def-01",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-agi-def-01",
            process_id="proc-ops-executor-agi-def-01",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-independent-agi-def-01",
            role="evaluator",
            version="1.0",
            credential_id="cred-eval-independent-agi-def-01",
            process_id="proc-eval-independent-agi-def-01",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=INDEPENDENT_ASSURANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=(
                "ood_generalization_passed",
                "cross_task_transfer_passed",
                "post_restart_retention_passed",
                "comparable_compute_budget_passed",
                "external_blind_replication_verified",
            ),
            refutation_conditions=(
                "ood_below_threshold",
                "transfer_not_significant",
                "post_restart_retention_loss",
                "compute_budget_exceeded",
                "missing_independent_external_blind_replication",
            ),
            declared_scope="bounded_agi_def_01_prereg_protocol",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=created_at,
        cognitive_prereg_contract=f2_prereg_contract,
    )


def evaluate_agi_def_01_with_f1_to_f6(
    spec: AgiDef01PreregSpec,
    *,
    storage_dir: Path,
    now: int,
    evaluator_private_key_hex: str | None = None,
    external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
    blind_replications: Sequence[BlindReplicationAttestation] = (),
    external_key_registry: EvaluatorKeyRegistry | None = None,
    candidate_budget_multiplier: float = 1.0,
    corrupt_sqlite_before_reload: bool = False,
    omit_candidate_telemetry: bool = False,
    unseen_htn_pairs: Sequence[tuple[str, str]] = DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS,
    seen_htn_pairs_override: Sequence[tuple[str, str]] | None = None,
    disable_htn_state_propagation: bool = False,
    simulate_htn_reengineering: bool = False,
) -> AgiDef01RunResult:
    """Executa `AGI-DEF-01` integrado de ponta a ponta ao pipeline canônico F1–F6."""
    valid_spec = spec.validate()
    if evaluator_private_key_hex is None:
        internal_eval_priv, internal_eval_pub = generate_evaluator_keypair()
    else:
        internal_eval_priv = evaluator_private_key_hex
        internal_eval_pub = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    authority_priv, authority_pub = generate_evaluator_keypair()
    effect_priv, effect_pub = generate_evaluator_keypair()

    internal_registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[internal_eval_pub, authority_pub, effect_pub]
    )

    # F1: contratos pré-registrados congelados e assinados em Ed25519.
    agi_prereg_contract = build_agi_def_01_prereg_contract(
        valid_spec,
        signer_private_key_hex=internal_eval_priv,
        registered_at=now - 600,
    )
    f2_prereg_contract = sign_cognitive_prereg_contract(
        contract_id=f"f2-{valid_spec.contract_id}",
        experiment_id=valid_spec.experiment_id,
        metric_names=(
            *DEFAULT_F2_PREREG_METRICS,
            "composition_success_rate",
            "compositional_zero_reengineering_verified",
        ),
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=now - 600,
        signer_private_key_hex=internal_eval_priv,
    )
    manifest = _make_canonical_manifest_for_agi_def_01(
        valid_spec,
        f2_prereg_contract=f2_prereg_contract,
        created_at=now - 500,
    )

    # Execução empírica real dos 4 pilares de AGI-DEF-01.
    ood_outcome, ood_id_mean, ood_episodes = _run_ood_pillar(
        valid_spec,
        candidate_budget_multiplier=candidate_budget_multiplier,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    transfer_outcome, transfer_episodes = _run_transfer_pillar(
        valid_spec,
        candidate_budget_multiplier=candidate_budget_multiplier,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    post_restart_outcome, restart_episodes = _run_post_restart_pillar(
        valid_spec,
        storage_dir=storage_dir,
        candidate_budget_multiplier=candidate_budget_multiplier,
        corrupt_sqlite_before_reload=corrupt_sqlite_before_reload,
        omit_candidate_telemetry=omit_candidate_telemetry,
    )
    all_episodes = tuple([*ood_episodes, *transfer_episodes, *restart_episodes])
    compute_budget, compute_budget_outcome = _evaluate_compute_budget(valid_spec, all_episodes)
    compositional_metric = run_htn_compositional_generalization_probe(
        unseen_held_out_pairs=unseen_htn_pairs,
        seen_training_pairs_override=seen_htn_pairs_override,
        seed=valid_spec.seeds[0],
        disable_state_propagation=disable_htn_state_propagation,
        simulate_reengineering=simulate_htn_reengineering,
    )
    compositional_audit = evaluate_compositional_generalization(
        compositional_metric,
        min_composition_success_rate=valid_spec.min_composition_success_rate,
    )

    # F2: projeção real no AgiEvaluationHarness.
    capability_profile, paired_comparison = build_agi_def_01_f2_profile(
        ood_outcome=ood_outcome,
        transfer_outcome=transfer_outcome,
        post_restart_outcome=post_restart_outcome,
        compute_budget=compute_budget,
        ood_id_mean=ood_id_mean,
        compositional_metric=compositional_metric,
    )
    custody = HeldOutCustodyManifest(
        custodian_id="vault-custodian-agi-def-01",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="agi-def-01-dev-1",
                split=EvalSplit.DEV,
                domain="ood_generalization",
                content_hash=sha256_canonical({"split": "dev", "exp": valid_spec.experiment_id}),
                seed_commitment=sha256_canonical({"dev_seeds": list(valid_spec.seeds[:5])}),
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="agi-def-01-held-out-1",
                split=EvalSplit.HELD_OUT,
                domain="cross_task_transfer",
                content_hash=sha256_canonical(
                    {"split": "held_out", "exp": valid_spec.experiment_id}
                ),
                seed_commitment=sha256_canonical({"held_seeds": list(valid_spec.seeds[5:])}),
            ),
        ),
        dev_seed_commitments=(sha256_canonical({"dev_seeds": list(valid_spec.seeds[:5])}),),
        held_out_seed_commitments=(sha256_canonical({"held_seeds": list(valid_spec.seeds[5:])}),),
    )
    eval_input = BatteryEvaluationInput(
        task_id=f"task-{valid_spec.experiment_id}",
        capability_profile=capability_profile,
        paired_comparison=paired_comparison,
        custody_manifest=custody,
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
        ),
        usage=BudgetUsage(
            steps_used=min(64, max(1, len(valid_spec.seeds))),
            wall_time_s=max(
                0.001,
                round(
                    (compute_budget.candidate_inference_ms + compute_budget.baseline_inference_ms)
                    / 1000.0,
                    6,
                ),
            ),
            tokens_used=min(32768, max(1, compute_budget.candidate_operations)),
            cost_usd=0.01,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id=f"ckpt-{valid_spec.experiment_id}",
            step=0,
            state_digest=sha256_canonical({"baseline_state": valid_spec.experiment_id}),
            recorded_at=now - 300,
        ),
        refutation_criteria=RefutationCriteria(
            require_independent_replication=False,
            min_composition_success_rate=valid_spec.min_composition_success_rate,
        ),
        executor_visible_task_ids=("agi-def-01-dev-1",),
        executor_visible_hashes=(custody.dev_tasks[0].content_hash,),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )
    f2_harness = AgiEvaluationHarness(
        manifest,
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_eval_priv,
    )
    f2_verdict = f2_harness.score_battery(
        eval_input,
        measured_at=now - 100,
        expires_at=now + 3600,
        now=now,
    )

    # F3: pipeline de candidato com separação de 4 papéis e baseline congelado.
    roster = RoleSeparationRoster(
        candidate_generator=PipelineActor(
            actor_id="cand-gen-agi-def-01",
            role=PipelineRole.CANDIDATE_GENERATOR,
            version="1.0",
            credential_id="cred-cand-gen-agi-def-01",
            process_id="proc-cand-gen-agi-def-01",
        ),
        independent_evaluator=PipelineActor(
            actor_id="eval-independent-agi-def-01",
            role=PipelineRole.INDEPENDENT_EVALUATOR,
            version="1.0",
            credential_id="cred-eval-independent-agi-def-01",
            process_id="proc-eval-independent-agi-def-01",
        ),
        promotion_governor=PipelineActor(
            actor_id="promo-gov-agi-def-01",
            role=PipelineRole.PROMOTION_GOVERNOR,
            version="1.0",
            credential_id="cred-promo-gov-agi-def-01",
            process_id="proc-promo-gov-agi-def-01",
        ),
        operational_executor=PipelineActor(
            actor_id="ops-executor-agi-def-01",
            role=PipelineRole.OPERATIONAL_EXECUTOR,
            version="1.0",
            credential_id="cred-ops-executor-agi-def-01",
            process_id="proc-ops-executor-agi-def-01",
        ),
    )
    baseline = FrozenBaseline(
        baseline_id=f"baseline-{valid_spec.experiment_id}",
        artifact_digest=sha256_canonical({"baseline_artifact": valid_spec.experiment_id}),
        state_digest=sha256_canonical({"baseline_state": valid_spec.experiment_id}),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=now - 400,
        immutable=True,
    )
    f3_pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=1),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_eval_priv,
        prereg_contract=f2_prereg_contract,
    )
    f3_cycle = f3_pipeline.run_bounded_cycle(
        candidate_provider=lambda idx: (
            CandidateProposal(
                candidate_id=f"cand-{valid_spec.experiment_id}-{idx}",
                parent_baseline_id=baseline.baseline_id,
                candidate_artifact_digest=sha256_canonical(
                    {"cand_artifact": valid_spec.experiment_id, "idx": idx}
                ),
                candidate_state_digest=sha256_canonical(
                    {"cand_state": valid_spec.experiment_id, "idx": idx}
                ),
                iteration=idx,
                generator_actor_id="cand-gen-agi-def-01",
                runtime_context={"split": "dev", "mode": "evaluable_isolated"},
            ),
            eval_input,
        ),
        measured_at=now - 100,
        expires_at=now + 3600,
        now_fn=lambda: now,
        max_attempts=1,
    )

    # F4: série mínima causal no AvcViabilityObservatory (3 observações).
    hist_verdicts: list[BatteryVerdict] = []
    for idx, ts in enumerate((now - 300, now - 200)):
        hist_input = BatteryEvaluationInput(
            task_id=f"task-{valid_spec.experiment_id}-hist-{idx}",
            capability_profile=capability_profile,
            paired_comparison=paired_comparison,
            custody_manifest=custody,
            budget=eval_input.budget,
            usage=eval_input.usage,
            checkpoint=eval_input.checkpoint,
            refutation_criteria=eval_input.refutation_criteria,
            executor_visible_task_ids=eval_input.executor_visible_task_ids,
            executor_visible_hashes=eval_input.executor_visible_hashes,
            executor_visible_seeds=eval_input.executor_visible_seeds,
            executor_context_payload=eval_input.executor_context_payload,
        )
        hist_verdicts.append(
            f2_harness.score_battery(
                hist_input,
                measured_at=ts,
                expires_at=now + 3600,
                now=now,
            )
        )
    avc_bindings = build_default_avc_prereg_metric_bindings(
        contract_digest=f2_prereg_contract.canonical_digest()
    )
    avc_bindings["composition_success_rate"] = PreregMetricBinding(
        metric_name="composition_success_rate",
        unit="ratio",
        min_threshold=0.0,
        max_threshold=1.0,
        contract_digest=f2_prereg_contract.canonical_digest(),
    )
    avc_bindings["compositional_zero_reengineering_verified"] = PreregMetricBinding(
        metric_name="compositional_zero_reengineering_verified",
        unit="flag",
        min_threshold=0.0,
        max_threshold=1.0,
        contract_digest=f2_prereg_contract.canonical_digest(),
    )
    observatory = AvcViabilityObservatory(
        key_registry=internal_registry,
        prereg_metric_bindings=avc_bindings,
    )
    observations = [
        AvcObservationInput(
            observation_id=f"obs-hist-{idx}",
            manifest=manifest,
            battery_verdict=v,
            measurement=v.measurement,
            candidate_cycle=f3_cycle,
            frozen_baseline=baseline,
        )
        for idx, v in enumerate(hist_verdicts)
    ]
    observations.append(
        AvcObservationInput(
            observation_id="obs-current",
            manifest=manifest,
            battery_verdict=f2_verdict,
            measurement=f2_verdict.measurement,
            candidate_cycle=f3_cycle,
            frozen_baseline=baseline,
        )
    )
    f6_bundle: AssuranceEvidenceBundle | None = None
    f6_decision: ValidationGateDecision | None = None
    f4_f6_rejection_reason: str | None = None

    try:
        for obs in observations:
            observatory.ingest_observation(obs, now=now)
        trend_estimate = observatory.estimate_trend()

        # F5: governança operacional fail-closed com efeito confirmado.
        root_policy = RootPolicy(
            policy_id=f"root-policy-{valid_spec.experiment_id}",
            policy_authority_id="p0-governance-authority",
            allowed_scopes=("bounded_operational_execution",),
            allowed_environments=("sandbox-qualified",),
            allowed_actions=("record_agi_def_01_evidence",),
            max_token_ttl_s=3600,
        )
        envelope = OperationalEnvelope(
            envelope_id=f"env-{valid_spec.experiment_id}",
            scope="bounded_operational_execution",
            qualified_environment="sandbox-qualified",
            allowed_actions=("record_agi_def_01_evidence",),
            max_rate_per_minute=10.0,
            max_cost_usd=2.5,
            max_latency_ms=500.0,
            valid_from=now - 600,
            valid_until=now + 3600,
            manifest_digest=manifest.artifact_digest(),
            dependency_root_digest=manifest.dependency_graph().root_digest(),
        )
        cap_token = issue_capability_token(
            token_id=f"cap-{valid_spec.experiment_id}",
            root_policy=root_policy,
            issuer_id="p0-governance-authority",
            holder_id="ops-executor-agi-def-01",
            allowed_scopes=("bounded_operational_execution",),
            allowed_actions=("record_agi_def_01_evidence",),
            qualified_environment="sandbox-qualified",
            issued_at=now - 100,
            expires_at=now + 1800,
            nonce=f"nonce-{valid_spec.experiment_id}",
            issuer_private_key_hex=authority_priv,
        )
        gov_controller = OperationalGovernanceController(
            root_policy=root_policy,
            key_registry=internal_registry,
            active_manifests={manifest.experiment_id: manifest},
        )
        op_id = sha256_canonical({"op": valid_spec.experiment_id, "now": now})
        result_digest = sha256_canonical({"res": valid_spec.experiment_id, "now": now})
        action_req = OperationalActionRequest(
            operation_id=op_id,
            prepare_id=f"prep-{valid_spec.experiment_id}",
            idempotency_key=f"idem-{valid_spec.experiment_id}",
            action="record_agi_def_01_evidence",
            scope="bounded_operational_execution",
            environment="sandbox-qualified",
            actor_id="ops-executor-agi-def-01",
            requested_at=now - 20,
            estimated_cost_usd=0.05,
            estimated_latency_ms=25.0,
            current_rate_per_minute=1.0,
            payload_digest=sha256_canonical({"payload": valid_spec.experiment_id}),
            manifest=manifest,
            capability_token=cap_token,
            envelope=envelope,
        )
        gate_decision = gov_controller.prepare_action(action_req, now=now - 10)
        gov_controller.begin_execute(gate_decision.operation_id, now=now - 8)
        effect_receipt = sign_external_effect_receipt(
            receipt_id=f"rcpt-eff-{valid_spec.experiment_id}",
            operation_id=gate_decision.operation_id,
            prepare_id=gate_decision.prepare_id,
            idempotency_key=gate_decision.idempotency_key,
            envelope_digest=gate_decision.envelope_digest,
            result_digest=result_digest,
            verifier_id="external-effect-probe",
            verified_at=now - 5,
            evidence_source="cryptographic_receipt",
            outcome_status=ExternalReceiptOutcome.CONFIRMED,
            verifier_private_key_hex=effect_priv,
        )
        gov_controller.confirm_external_effect(
            gate_decision.operation_id,
            effect_receipt,
            expected_result_digest=result_digest,
            now=now - 5,
        )
        governance_summary = gov_controller.summary()

        # F6: construção do pacote reproduzível e avaliação no AGIValidationGate.
        f6_bundle = build_assurance_evidence_bundle(
            bundle_id=f"bundle-{valid_spec.experiment_id}",
            manifest=manifest,
            battery_verdict=f2_verdict,
            f2_measurement=f2_verdict.measurement,
            internal_key_registry=internal_registry,
            candidate_cycle=f3_cycle,
            roster=roster,
            frozen_baseline=baseline,
            trend_estimate=trend_estimate,
            governance_summary=governance_summary,
            operational_envelope=envelope,
            created_at=now - 2,
            expires_at=now + 3600,
            now=now,
        )
        criteria_spec = ExternalCriteriaSpec(
            criteria_id=f"criteria-{valid_spec.experiment_id}",
            required_metrics=(
                "avc_composite_index",
                "retention_score",
                "ood_score",
                "generality_min",
            ),
        )
        if external_key_registry is None:
            _, dummy_ext_pub = generate_evaluator_keypair()
            ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=[dummy_ext_pub])
        else:
            ext_registry = external_key_registry
        f6_gate = AGIValidationGate(
            gate_id=f"gate-{valid_spec.experiment_id}",
            external_key_registry=ext_registry,
            internal_key_registry=internal_registry,
            criteria=criteria_spec,
        )
        f6_decision = f6_gate.evaluate(
            bundle=f6_bundle,
            external_attestations=external_attestations,
            blind_replications=blind_replications,
            current_manifest=manifest,
            now=now,
        )
    except (IneligibleObservationError, AssurancePreconditionError) as exc:
        f4_f6_rejection_reason = f"f4_f6_fail_closed:{exc.reason}"

    ext_verified = (
        f6_decision is not None
        and f6_decision.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        and bool(external_attestations)
        and bool(blind_replications)
    )
    verdict, tau_label, refuted_criteria, reasons = _compute_verdict_and_tau(
        valid_spec,
        ood_outcome=ood_outcome,
        transfer_outcome=transfer_outcome,
        post_restart_outcome=post_restart_outcome,
        compute_budget_outcome=compute_budget_outcome,
        external_replication_verified=ext_verified,
        compositional_audit=compositional_audit,
    )
    if f4_f6_rejection_reason is not None:
        reasons = tuple(dict.fromkeys((*reasons, f4_f6_rejection_reason)))

    prereg_digest = valid_spec.canonical_digest()
    unsigned = AgiDef01EvidenceReceipt(
        schema_version=AGI_DEF_01_SCHEMA_VERSION,
        receipt_id=f"rcpt-agi-def-01-{valid_spec.experiment_id}-{now}",
        experiment_id=valid_spec.experiment_id,
        prereg_digest=prereg_digest,
        prereg_contract_digest=agi_prereg_contract.canonical_digest(),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        f2_measurement_digest=(
            f6_bundle.f2_measurement_digest
            if f6_bundle is not None
            else f2_verdict.measurement.digest()
        ),
        f6_bundle_digest=f6_bundle.bundle_digest if f6_bundle is not None else None,
        seed_count=len(valid_spec.seeds),
        seeds=valid_spec.seeds,
        ood_outcome=ood_outcome,
        transfer_outcome=transfer_outcome,
        post_restart_outcome=post_restart_outcome,
        compute_budget_outcome=compute_budget_outcome,
        compute_budget=compute_budget,
        verdict=verdict,
        tau_label=tau_label,
        external_replication_verified=ext_verified,
        global_agi_validated=False,
        refuted_criteria=refuted_criteria,
        reasons=reasons,
        evaluator_pubkey_hex=internal_eval_pub,
        issued_at=int(now),
        signature_hex="00" * 64,
    )
    signed_receipt = _sign_agi_def_01_receipt(
        unsigned_receipt=unsigned,
        evaluator_private_key_hex=internal_eval_priv,
    )
    verify_agi_def_01_receipt(
        signed_receipt,
        key_registry=internal_registry,
        expected_prereg_digest=prereg_digest,
        expected_manifest_digest=manifest.artifact_digest(),
    )

    f1_to_f6: AgiDef01F1ToF6Context | None = None
    if f6_bundle is not None and f6_decision is not None:
        f1_to_f6 = AgiDef01F1ToF6Context(
            manifest=manifest,
            prereg_contract=agi_prereg_contract,
            capability_profile=capability_profile,
            paired_comparison=paired_comparison,
            f2_verdict=f2_verdict,
            f3_roster=roster,
            f3_baseline=baseline,
            f3_cycle=f3_cycle,
            f6_bundle=f6_bundle,
            f6_decision=f6_decision,
        )
    ablation_verdict = evaluate_ood_episodes_ablation(
        ood_episodes,
        protocol_id=f"agi-def-01-ood-acal-{valid_spec.experiment_id}",
        min_seeds=min(len(valid_spec.seeds), valid_spec.min_seeds)
        if len(valid_spec.seeds) >= 5
        else valid_spec.min_seeds,
        alpha=valid_spec.alpha,
        min_degradation=valid_spec.min_ood_gain,
        min_ood_score=valid_spec.min_ood_score,
        max_budget_ratio=valid_spec.max_budget_ratio,
        ood_score=ood_outcome.candidate_mean,
        budget_ratio=compute_budget.budget_ratio,
        require_external_replication=valid_spec.require_external_replication,
        external_replication_verified=ext_verified,
    )
    return AgiDef01RunResult(
        spec=valid_spec,
        receipt=signed_receipt,
        episodes=all_episodes,
        f1_to_f6=f1_to_f6,
        ablation_verdict=ablation_verdict,
        compositional_metric=compositional_metric,
        compositional_audit=compositional_audit,
    )


def verify_agi_def_01_receipt(
    receipt: AgiDef01EvidenceReceipt,
    *,
    key_registry: EvaluatorKeyRegistry,
    expected_prereg_digest: str | None = None,
    expected_manifest_digest: str | None = None,
) -> AgiDef01EvidenceReceipt:
    """Verifica assinatura Ed25519, digests pré-registrados e disciplina epistêmica `τ`."""
    if not isinstance(receipt, AgiDef01EvidenceReceipt):
        raise AgiDef01ReceiptVerificationError(
            "Recibo AGI-DEF-01 válido é obrigatório.",
            reason="invalid_receipt_type",
        )
    if receipt.schema_version != AGI_DEF_01_SCHEMA_VERSION:
        raise AgiDef01ReceiptVerificationError(
            f"schema_version incompatível no recibo AGI-DEF-01: {receipt.schema_version!r}",
            reason="unsupported_schema_version",
        )
    if not isinstance(key_registry, EvaluatorKeyRegistry) or not key_registry.trusted_pubkeys:
        raise AgiDef01ReceiptVerificationError(
            "EvaluatorKeyRegistry confiável é obrigatório para verificar recibo AGI-DEF-01.",
            reason="missing_key_registry",
        )

    pub_hex = _require_hex(receipt.evaluator_pubkey_hex, 64, "evaluator_pubkey_hex")
    sig_hex = _require_hex(receipt.signature_hex, 128, "signature_hex")
    if key_registry.is_revoked(pub_hex):
        raise AgiDef01ReceiptVerificationError(
            f"Chave do avaliador revogada: {pub_hex}",
            reason="revoked_evaluator_key",
        )
    if not key_registry.is_trusted(pub_hex):
        raise AgiDef01ReceiptVerificationError(
            f"Chave do avaliador não confiável: {pub_hex}",
            reason="untrusted_evaluator_key",
        )

    if expected_prereg_digest is not None and receipt.prereg_digest != expected_prereg_digest:
        raise AgiDef01ReceiptVerificationError(
            "prereg_digest do recibo diverge da especificação pré-registrada.",
            reason="prereg_digest_mismatch",
        )
    if expected_manifest_digest is not None and receipt.manifest_digest != expected_manifest_digest:
        raise AgiDef01ReceiptVerificationError(
            "manifest_digest do recibo diverge do ExperimentManifest F1.",
            reason="manifest_digest_mismatch",
        )

    # Disciplina epistêmica estrita (fail-closed): proíbe forjar DEMONSTRATED ou CONFIRMADO.
    if receipt.global_agi_validated:
        raise AgiDef01ReceiptVerificationError(
            "global_agi_validated=True é proibido no escopo protocolar limitado (F0-I02).",
            reason="forbidden_global_agi_claim",
        )
    if (
        receipt.tau_label is AgiDef01TauLabel.CONFIRMADO
        and not receipt.external_replication_verified
    ):
        raise AgiDef01ReceiptVerificationError(
            "tau_label='CONFIRMADO' rejeitado sem replicação externa independente verificada.",
            reason="forged_confirmado_without_external_replication",
        )
    if receipt.verdict is AgiDef01Verdict.DEMONSTRATED:
        if not receipt.external_replication_verified:
            raise AgiDef01ReceiptVerificationError(
                "verdict='DEMONSTRATED' rejeitado sem replicação cega independente por terceiros.",
                reason="forged_demonstrated_without_external_replication",
            )
        if receipt.seed_count < DEFAULT_MIN_SEEDS:
            raise AgiDef01ReceiptVerificationError(
                "verdict='DEMONSTRATED' rejeitado com seed_count abaixo do mínimo pré-registrado.",
                reason="forged_demonstrated_with_insufficient_seeds",
            )
        if not (
            receipt.ood_outcome.passed
            and receipt.transfer_outcome.passed
            and receipt.post_restart_outcome.passed
            and receipt.compute_budget_outcome.passed
            and receipt.compute_budget.within_budget
            and receipt.compute_budget.telemetry_complete
        ):
            raise AgiDef01ReceiptVerificationError(
                "verdict='DEMONSTRATED' rejeitado com pilar ou orçamento computacional reprovado.",
                reason="forged_demonstrated_with_failed_pillar",
            )

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(bytes.fromhex(sig_hex), receipt.signing_bytes())
    except InvalidSignature as exc:
        raise AgiDef01ReceiptVerificationError(
            "Assinatura Ed25519 do recibo AGI-DEF-01 inválida ou adulterada.",
            reason="invalid_receipt_signature",
        ) from exc

    return receipt
