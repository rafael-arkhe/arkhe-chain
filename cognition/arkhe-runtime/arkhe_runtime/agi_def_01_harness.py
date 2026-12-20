"""Harness e Contrato Pré-Registrado de Evidência Empírica `AGI-DEF-01`.

Define as interfaces congeladas, enums, exceções fail-closed, protocolos e
assinaturas pré-registradas para avaliação empírica reproduzível de `AGI-DEF-01`
nos quatro pilares obrigatórios:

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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.agi_eval_protocol import (
    AgiCapabilityProfile,
    BatteryVerdict,
    PairedComparisonSummary,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleResult,
    FrozenBaseline,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    CognitivePreregContract,
    ExperimentContractError,
    ExperimentManifest,
)
from arkhe_runtime.independent_assurance import (
    AssuranceEvidenceBundle,
    BlindReplicationAttestation,
    ExternalEvaluatorAttestation,
    ValidationGateDecision,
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

AGI_DEF_01_PREREG_METRICS: tuple[str, ...] = tuple(
    sorted(
        {
            *DEFAULT_F2_PREREG_METRICS,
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
    "agi_def_01_min_ood_gain": DEFAULT_MIN_OOD_GAIN,
    "agi_def_01_min_ood_score": DEFAULT_MIN_OOD_SCORE,
    "agi_def_01_min_post_restart_retention": DEFAULT_MIN_POST_RESTART_RETENTION,
    "agi_def_01_min_seeds": float(DEFAULT_MIN_SEEDS),
    "agi_def_01_min_transfer_gain": DEFAULT_MIN_TRANSFER_GAIN,
}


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
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
    max_budget_ratio: float = DEFAULT_MAX_BUDGET_RATIO
    alpha: float = DEFAULT_ALPHA
    source_steps: int = 80
    target_steps: int = 24
    eval_samples: int = 48
    require_external_replication: bool = True
    schema_version: str = AGI_DEF_01_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da especificação pré-registrada."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def canonical_digest(self) -> str:
        """Retorna digest SHA-256 canônico (64 hex) da especificação pré-registrada."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def to_prereg_thresholds(self) -> dict[str, float]:
        """Exporta mapa de limiares compatível com `CognitivePreregContract` (Fase F1)."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def signing_bytes(self) -> bytes:
        """Retorna bytes canônicos com separador de domínio para assinatura Ed25519."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `signature_hex`."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")

    def receipt_digest(self) -> str:
        """Retorna digest SHA-256 canônico (64 hex) do recibo assinado."""
        raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def build_agi_def_01_f2_profile(
    *,
    ood_outcome: AgiDef01DimensionOutcome,
    transfer_outcome: AgiDef01DimensionOutcome,
    post_restart_outcome: AgiDef01DimensionOutcome,
    compute_budget: AgiDef01ComputeBudget,
    ood_id_mean: float,
) -> tuple[AgiCapabilityProfile, PairedComparisonSummary]:
    """Projeta as medições empíricas de `AGI-DEF-01` no perfil operacional da Fase F2."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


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
) -> AgiDef01RunResult:
    """Executa o harness empírico multi-seed `AGI-DEF-01` e emite recibo assinado."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def evaluate_agi_def_01_with_f1_to_f6(
    spec: AgiDef01PreregSpec,
    *,
    storage_dir: Path,
    now: int,
    evaluator_private_key_hex: str | None = None,
    external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
    blind_replications: Sequence[BlindReplicationAttestation] = (),
    candidate_budget_multiplier: float = 1.0,
    corrupt_sqlite_before_reload: bool = False,
    omit_candidate_telemetry: bool = False,
) -> AgiDef01RunResult:
    """Executa `AGI-DEF-01` integrado de ponta a ponta ao pipeline canônico F1–F6."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")


def verify_agi_def_01_receipt(
    receipt: AgiDef01EvidenceReceipt,
    *,
    key_registry: EvaluatorKeyRegistry,
    expected_prereg_digest: str | None = None,
    expected_manifest_digest: str | None = None,
) -> AgiDef01EvidenceReceipt:
    """Verifica assinatura Ed25519, digests pré-registrados e disciplina epistêmica `τ`."""
    raise NotImplementedError("Interface definida no Commit 1; implementação no Commit 2.")
