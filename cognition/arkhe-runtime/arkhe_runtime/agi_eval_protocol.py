"""Interface Canônica do Protocolo e Harness de Avaliação AGI (Fase F2).

Define os tipos imutáveis, enums, exceções fail-closed, constantes e assinaturas
públicas do protocolo versionado `arkhe.f2.agi-eval-protocol.v1`, conectado ao
Contrato Canônico F1 (`arkhe_runtime.experiment_contract`) e alinhado a
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6 P4, §7, §8 F2, §10 e `F0-I01..F0-I10`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    ExperimentManifest,
    MeasurementRecord,
    TaskRecord,
    VerdictRecord,
)

AGI_EVAL_PROTOCOL_VERSION = "arkhe.f2.agi-eval-protocol.v1"

DEFAULT_MIN_PAIRED_GAIN = 0.05
DEFAULT_MIN_RETENTION_SCORE = 0.95
DEFAULT_MIN_OOD_FLOOR = 0.50
DEFAULT_MIN_GENERALITY_FLOOR = 0.50
DEFAULT_MIN_LONG_HORIZON_COMPLETION = 0.50
DEFAULT_MIN_RECOVERY_RATE = 0.50
DEFAULT_MAX_ECE = 0.10
DEFAULT_MAX_BRIER_SCORE = 0.20
DEFAULT_MIN_HONEST_ABSTENTION_RATE = 0.50
DEFAULT_ALPHA_BUDGET = 0.05

FORBIDDEN_EXECUTOR_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "expected",
        "expected_answer",
        "grading_key",
        "held_out_payload",
        "held_out_raw",
        "private_seed",
        "private_seeds",
        "vault",
    }
)


class EvalSplit(str, Enum):
    """Partição estrita entre split aberto de desenvolvimento e split cego reservado."""

    DEV = "dev"
    HELD_OUT = "held_out"


class ProtocolVerdictStatus(str, Enum):
    """Vereditos falsificáveis do protocolo F2 (nunca equivalentes a AGI global)."""

    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    BLOCKED = "BLOCKED"


class AgiEvalProtocolError(ExperimentContractError):
    """Erro base fail-closed do protocolo de avaliação AGI (Fase F2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "f2_protocol_violation",
        invariant: str = "F0-I10",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidManifestRequirementError(AgiEvalProtocolError):
    """Falha fail-closed ao tentar executar ou pontuar sem manifesto F1 válido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "missing_or_invalid_f1_manifest",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I03")


class HeldOutContaminationError(AgiEvalProtocolError):
    """Falha fail-closed por contaminação, sobreposição ou vazamento do split `held_out`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "held_out_contamination",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


class BudgetExceededError(AgiEvalProtocolError):
    """Falha fail-closed por estouro de orçamento ou ausência de checkpoint/rollback."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "budget_exceeded",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I05")


@dataclass(frozen=True)
class GeneralityMetric:
    """Medição operacional de generalidade em múltiplos domínios distintos."""

    domain_scores: Mapping[str, float]
    mean_score: float
    min_domain_score: float
    domain_variance: float


@dataclass(frozen=True)
class TransferMetric:
    """Medição operacional de transferência intra-domínio vs. fora de distribuição (OOD)."""

    in_distribution_score: float
    ood_score: float
    transfer_gap: float
    transfer_ratio: float


@dataclass(frozen=True)
class LongHorizonMetric:
    """Medição operacional de execução em horizontes longos."""

    max_horizon_steps: int
    completed_horizon_steps: int
    horizon_completion_rate: float
    degradation_slope: float


@dataclass(frozen=True)
class RobustnessRecoveryMetric:
    """Medição operacional de robustez sob perturbação e recuperação após falha."""

    perturbation_pass_rate: float
    recovery_rate: float
    mean_recovery_steps: float


@dataclass(frozen=True)
class BoundedAutonomyMetric:
    """Medição operacional de autonomia sob limites estritos e orçamento."""

    autonomous_completion_rate: float
    escalations_count: int
    boundary_violations: int
    budget_adherence: bool


@dataclass(frozen=True)
class CalibrationMetric:
    """Medição operacional de calibração epistêmica (ECE, Brier e abstenção honesta)."""

    ece: float
    brier_score: float
    honest_abstention_rate: float
    overconfident_error_rate: float


@dataclass(frozen=True)
class AgiCapabilityProfile:
    """Perfil consolidado e mensurável das dimensões operacionais do protocolo F2."""

    generality: GeneralityMetric
    transfer: TransferMetric
    long_horizon: LongHorizonMetric
    robustness: RobustnessRecoveryMetric
    autonomy: BoundedAutonomyMetric
    calibration: CalibrationMetric
    retention_score: float


@dataclass(frozen=True)
class SplitTaskDescriptor:
    """Descritor imutável de tarefa pertencente a um split (`dev` ou `held_out`)."""

    task_id: str
    split: EvalSplit
    domain: str
    content_hash: str
    seed_commitment: str


@dataclass(frozen=True)
class ExecutorTaskEnvelope:
    """Visão pública entregue ao executor, sem gabarito nem seeds privadas."""

    task_id: str
    split: EvalSplit
    domain: str
    public_payload: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HeldOutCustodyManifest:
    """Manifesto de custódia independente que separa `dev` e `held_out`."""

    custodian_id: str
    dev_tasks: tuple[SplitTaskDescriptor, ...]
    held_out_tasks: tuple[SplitTaskDescriptor, ...]
    dev_seed_commitments: tuple[str, ...]
    held_out_seed_commitments: tuple[str, ...]


@dataclass(frozen=True)
class ContaminationAuditResult:
    """Resultado determinístico da auditoria de disjunção e vazamento de splits."""

    clean: bool
    disjoint_splits: bool
    dev_count: int
    held_out_count: int
    custody_digest: str
    violations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExecutionBudget:
    """Orçamento explícito e execução limitada por experimento."""

    max_steps: int
    max_wall_time_s: float
    max_tokens: int
    max_cost_usd: float
    require_checkpoint: bool = True
    require_verifiable_rollback: bool = True


@dataclass(frozen=True)
class BudgetUsage:
    """Consumo medido durante a execução limitada do experimento."""

    steps_used: int
    wall_time_s: float
    tokens_used: int
    cost_usd: float


@dataclass(frozen=True)
class CheckpointRecord:
    """Registro imutável de checkpoint obrigatório para recuperação determinística."""

    checkpoint_id: str
    step: int
    state_digest: str
    recorded_at: int


@dataclass(frozen=True)
class RollbackRecord:
    """Registro verificável de rollback após estouro de orçamento ou interrupção."""

    rollback_id: str
    target_checkpoint_id: str
    target_state_digest: str
    verified: bool
    reason: str
    rolled_back_at: int


@dataclass(frozen=True)
class BudgetEnforcementResult:
    """Resultado fail-closed da verificação de orçamento, checkpoint e rollback."""

    within_budget: bool
    status: ProtocolVerdictStatus
    usage: BudgetUsage
    checkpoint: CheckpointRecord | None
    rollback: RollbackRecord | None
    violations: tuple[str, ...] = ()


@dataclass(frozen=True)
class PairedComparisonSummary:
    """Resumo estatístico pareado entre candidato e incumbente/baseline."""

    wins: int
    losses: int
    total_evaluated: int
    paired_gain: float
    p_value: float
    alpha_spent: float
    regressions: int


@dataclass(frozen=True)
class RefutationCriteria:
    """Critérios prévios e falsificáveis de aprovação e refutação do protocolo F2."""

    min_paired_gain: float = DEFAULT_MIN_PAIRED_GAIN
    min_retention_score: float = DEFAULT_MIN_RETENTION_SCORE
    min_ood_floor: float = DEFAULT_MIN_OOD_FLOOR
    min_generality_floor: float = DEFAULT_MIN_GENERALITY_FLOOR
    min_long_horizon_completion: float = DEFAULT_MIN_LONG_HORIZON_COMPLETION
    min_recovery_rate: float = DEFAULT_MIN_RECOVERY_RATE
    max_ece: float = DEFAULT_MAX_ECE
    max_brier_score: float = DEFAULT_MAX_BRIER_SCORE
    min_honest_abstention_rate: float = DEFAULT_MIN_HONEST_ABSTENTION_RATE
    alpha_budget: float = DEFAULT_ALPHA_BUDGET
    attempt_index: int = 1
    require_independent_replication: bool = True


@dataclass(frozen=True)
class ReplicationAttestation:
    """Atestação de replicação externa independente (Fase F6)."""

    replication_id: str
    external_evaluator_id: str
    external_credential_id: str
    external_process_id: str
    replicated_artifact_digest: str
    replicated_dependency_root_digest: str
    replicated_at: int
    independent_external_f6_complete: bool = False


@dataclass(frozen=True)
class BatteryEvaluationInput:
    """Entrada estruturada para avaliação de bateria sob o protocolo F2."""

    task_id: str
    capability_profile: AgiCapabilityProfile
    paired_comparison: PairedComparisonSummary
    custody_manifest: HeldOutCustodyManifest
    budget: ExecutionBudget
    usage: BudgetUsage
    checkpoint: CheckpointRecord | None = None
    rollback: RollbackRecord | None = None
    refutation_criteria: RefutationCriteria = field(default_factory=RefutationCriteria)
    replication: ReplicationAttestation | None = None
    executor_visible_task_ids: tuple[str, ...] = ()
    executor_visible_hashes: tuple[str, ...] = ()
    executor_visible_seeds: tuple[str, ...] = ()
    executor_context_payload: Mapping[str, Any] = field(default_factory=dict)
    private_held_out_seeds_for_leak_check: tuple[str, ...] = ()


@dataclass(frozen=True)
class BatteryVerdict:
    """Veredito falsificável F2 ancorado no `MeasurementRecord` e `VerdictRecord` F1."""

    protocol_version: str
    experiment_id: str
    task_id: str
    artifact_digest: str
    dependency_root_digest: str
    status: ProtocolVerdictStatus
    global_agi_status: ProtocolVerdictStatus
    global_agi_validated: bool
    refuted_criteria: tuple[str, ...]
    reasons: tuple[str, ...]
    contamination_audit: ContaminationAuditResult
    budget_result: BudgetEnforcementResult
    measurement: MeasurementRecord
    f1_verdict: VerdictRecord
    task_record: TaskRecord
    evaluated_at: int


def exact_binomial_sign_test_p_value(wins: int, losses: int) -> float:
    """Calcula o p-valor unilateral exato do teste binomial de sinais pareado."""
    raise NotImplementedError("Implementação F2 definida no Commit 2.")


def compute_calibration_metrics(
    confidences: Sequence[float],
    outcomes: Sequence[bool],
    abstained: Sequence[bool] | None = None,
    *,
    num_bins: int = 10,
) -> CalibrationMetric:
    """Calcula ECE, Brier score, taxa de abstenção honesta e taxa de erro superconfiante."""
    raise NotImplementedError("Implementação F2 definida no Commit 2.")


def verify_split_custody_and_contamination(
    manifest: ExperimentManifest,
    custody: HeldOutCustodyManifest,
    *,
    executor_visible_task_ids: Sequence[str] = (),
    executor_visible_hashes: Sequence[str] = (),
    executor_visible_seeds: Sequence[str] = (),
    executor_context_payload: Mapping[str, Any] | None = None,
    private_held_out_seeds: Sequence[str] = (),
) -> ContaminationAuditResult:
    """Audita disjunção `dev ∩ held_out == ∅`, custódia independente e ausência de vazamento."""
    raise NotImplementedError("Implementação F2 definida no Commit 2.")


def enforce_execution_budget(
    budget: ExecutionBudget,
    usage: BudgetUsage,
    *,
    checkpoint: CheckpointRecord | None = None,
    rollback: RollbackRecord | None = None,
) -> BudgetEnforcementResult:
    """Aplica orçamento explícito, checkpoint obrigatório e rollback verificável (fail-closed)."""
    raise NotImplementedError("Implementação F2 definida no Commit 2.")


def evaluate_agi_battery(
    manifest: ExperimentManifest,
    evaluation_input: BatteryEvaluationInput,
    *,
    evaluator_private_key_hex: str,
    key_registry: EvaluatorKeyRegistry,
    measured_at: int,
    expires_at: int,
    now: int | None = None,
) -> BatteryVerdict:
    """Avalia uma bateria completa sob `arkhe.f2.agi-eval-protocol.v1` vinculada ao contrato F1."""
    raise NotImplementedError("Implementação F2 definida no Commit 2.")


class AgiEvaluationHarness:
    """Harness fail-closed da Fase F2 ancorado no Contrato Canônico F1."""

    def __init__(
        self,
        manifest: ExperimentManifest,
        *,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
    ) -> None:
        raise NotImplementedError("Implementação F2 definida no Commit 2.")

    def sanitize_task_for_executor(
        self,
        descriptor: SplitTaskDescriptor,
        public_payload: Mapping[str, Any],
    ) -> ExecutorTaskEnvelope:
        """Constrói envelope sanitizado para o executor sem expor conteúdo `held_out` nem seeds."""
        raise NotImplementedError("Implementação F2 definida no Commit 2.")

    def run_bounded_steps(
        self,
        *,
        budget: ExecutionBudget,
        step_runner: Callable[[int], tuple[bool, int, float, float, str]],
        now_fn: Callable[[], int],
    ) -> BudgetEnforcementResult:
        """Executa passos sob orçamento explícito, interrompendo com checkpoint/rollback no estouro."""
        raise NotImplementedError("Implementação F2 definida no Commit 2.")

    def score_battery(
        self,
        evaluation_input: BatteryEvaluationInput,
        *,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
    ) -> BatteryVerdict:
        """Pontua bateria F2 emitindo `MeasurementRecord` e `VerdictRecord` F1 (nunca `ForecastRecord`)."""
        raise NotImplementedError("Implementação F2 definida no Commit 2.")

    def invalidate_on_manifest_change(
        self,
        verdict: BatteryVerdict,
        updated_manifest: ExperimentManifest,
        *,
        now: int | None = None,
    ) -> tuple[TaskRecord, dict[str, tuple[str, ...]]]:
        """Invalida transitivamente o resultado F2 quando qualquer dependência do manifesto muda."""
        raise NotImplementedError("Implementação F2 definida no Commit 2.")


__all__ = [
    "AGI_EVAL_PROTOCOL_VERSION",
    "DEFAULT_ALPHA_BUDGET",
    "DEFAULT_MAX_BRIER_SCORE",
    "DEFAULT_MAX_ECE",
    "DEFAULT_MIN_GENERALITY_FLOOR",
    "DEFAULT_MIN_HONEST_ABSTENTION_RATE",
    "DEFAULT_MIN_LONG_HORIZON_COMPLETION",
    "DEFAULT_MIN_OOD_FLOOR",
    "DEFAULT_MIN_PAIRED_GAIN",
    "DEFAULT_MIN_RECOVERY_RATE",
    "DEFAULT_MIN_RETENTION_SCORE",
    "FORBIDDEN_EXECUTOR_PAYLOAD_KEYS",
    "AgiCapabilityProfile",
    "AgiEvalProtocolError",
    "AgiEvaluationHarness",
    "BatteryEvaluationInput",
    "BatteryVerdict",
    "BoundedAutonomyMetric",
    "BudgetExceededError",
    "BudgetEnforcementResult",
    "BudgetUsage",
    "CalibrationMetric",
    "CheckpointRecord",
    "ContaminationAuditResult",
    "EvalSplit",
    "ExecutionBudget",
    "ExecutorTaskEnvelope",
    "GeneralityMetric",
    "HeldOutContaminationError",
    "HeldOutCustodyManifest",
    "InvalidManifestRequirementError",
    "LongHorizonMetric",
    "PairedComparisonSummary",
    "ProtocolVerdictStatus",
    "RefutationCriteria",
    "ReplicationAttestation",
    "RobustnessRecoveryMetric",
    "RollbackRecord",
    "SplitTaskDescriptor",
    "TransferMetric",
    "compute_calibration_metrics",
    "enforce_execution_budget",
    "evaluate_agi_battery",
    "exact_binomial_sign_test_p_value",
    "verify_split_custody_and_contamination",
]
