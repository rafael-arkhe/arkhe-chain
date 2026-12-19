"""Contrato Canônico de Experimento, Tarefa e Invalidação Transitiva (Fase F1).

Ancora os invariantes de consolidação F0-I02 a F0-I10 de
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§2, §7 e §8) conectando geração, execução,
avaliação independente e evidência verificável sob uma única fonte canônica:

- Manifesto imutável de experimento e artefato (`F0-I03`, `F0-I08`, `F0-I10`);
- Separação obrigatória entre executor e avaliador (`F0-I04`);
- Máquina de estados fail-closed de tarefa (`F0-I02`, `F0-I05`, `F0-I07`, `F0-I09`);
- Grafo determinístico de dependências e invalidação transitiva (`F0-I06`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.eval_receipt import EvaluationReceipt, EvaluatorKeyRegistry

EXPERIMENT_CONTRACT_SCHEMA_VERSION = "arkhe.f1.experiment-contract.v1"
EVIDENCE_SIGNATURE_DOMAIN = b"ARKHE:F1:EVIDENCE:v1\x00"
GLOBAL_AGI_CLAIM_SCOPE = "global_agi_declaration"

FORBIDDEN_AUTO_GRANT_AUTHORITIES: frozenset[str] = frozenset(
    {
        "global_agi_declaration",
        "production_promote",
        "authority_escalation",
        "root_policy_write",
    }
)

DEPENDENCY_FIELDS: tuple[str, ...] = (
    "model_digest",
    "code_digest",
    "prompt_config_digest",
    "dataset_seed_digest",
    "environment_digest",
    "evaluator_digest",
)


class TaskState(str, Enum):
    """Estados canônicos da máquina de estados de tarefa (F0-I05, F0-I09)."""

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    AWAITING_EVIDENCE = "AWAITING_EVIDENCE"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    VALIDATED = "VALIDATED"


class ArtifactKind(str, Enum):
    """Tipos epistêmicos estritamente separados (F0-I08)."""

    FORECAST = "forecast"
    MEASUREMENT = "measurement"
    VERDICT = "verdict"


class EvaluationOutcome(str, Enum):
    """Resultado determinístico de uma medição independente."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


ALLOWED_TASK_TRANSITIONS: Mapping[TaskState, frozenset[TaskState]] = {
    TaskState.OPEN: frozenset({TaskState.IN_PROGRESS, TaskState.BLOCKED}),
    TaskState.IN_PROGRESS: frozenset(
        {TaskState.AWAITING_EVIDENCE, TaskState.FAILED, TaskState.BLOCKED}
    ),
    TaskState.AWAITING_EVIDENCE: frozenset(
        {
            TaskState.VALIDATED,
            TaskState.INCONCLUSIVE,
            TaskState.FAILED,
            TaskState.BLOCKED,
        }
    ),
    TaskState.INCONCLUSIVE: frozenset(
        {
            TaskState.IN_PROGRESS,
            TaskState.AWAITING_EVIDENCE,
            TaskState.BLOCKED,
            TaskState.FAILED,
        }
    ),
    TaskState.FAILED: frozenset({TaskState.OPEN, TaskState.IN_PROGRESS, TaskState.BLOCKED}),
    TaskState.BLOCKED: frozenset(
        {TaskState.OPEN, TaskState.IN_PROGRESS, TaskState.AWAITING_EVIDENCE}
    ),
    TaskState.VALIDATED: frozenset({TaskState.AWAITING_EVIDENCE, TaskState.BLOCKED}),
}


class ExperimentContractError(ValueError):
    """Erro base fail-closed do Contrato Canônico F1."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "contract_violation",
        invariant: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class SelfApprovalRejectedError(ExperimentContractError):
    """Rejeição fail-closed de autoaprovação circular (F0-I04)."""

    def __init__(self, message: str, *, reason: str = "self_approval_rejected") -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


class EvidenceVerificationError(ExperimentContractError):
    """Falha na verificação de evidência ausente, adulterada ou expirada (F0-I03, F0-I05)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "evidence_verification_failed",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class DependencyInvalidationError(ExperimentContractError):
    """Erro de divergência ou invalidação no grafo de dependências (F0-I06)."""

    def __init__(self, message: str, *, reason: str = "dependency_digest_mismatch") -> None:
        super().__init__(message, reason=reason, invariant="F0-I06")


class EpistemicTypeViolationError(ExperimentContractError):
    """Violação de separação entre forecast, measurement e verdict (F0-I08)."""

    def __init__(self, message: str, *, reason: str = "epistemic_type_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I08")


class ScopeAuthorityViolationError(ExperimentContractError):
    """Tentativa de declarar AGI global ou escalar autoridade por tarefa técnica (F0-I02, F0-I07)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "scope_authority_violation",
        invariant: str = "F0-I02",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidStateTransitionError(ExperimentContractError):
    """Transição ilegal na máquina de estados de tarefa (F0-I05, F0-I09)."""

    def __init__(self, message: str, *, reason: str = "invalid_state_transition") -> None:
        super().__init__(message, reason=reason, invariant="F0-I09")


@dataclass(frozen=True)
class ModelIdentity:
    """Identidade imutável e digest SHA-256 do modelo avaliado (F0-I03)."""

    model_id: str
    model_digest: str
    version: str = "unspecified"

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class CodeIdentity:
    """Identidade imutável do repositório, commit e digest do código (F0-I03)."""

    repo: str
    commit_sha: str
    code_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class PromptConfigIdentity:
    """Identidade imutável de prompts, configuração, ferramentas e parâmetros (F0-I03)."""

    prompt_digest: str
    config_digest: str
    tools: tuple[str, ...] = ()
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def combined_digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class DatasetIdentity:
    """Identidade imutável de dataset, split e seeds determinísticas (F0-I03)."""

    dataset_id: str
    dataset_digest: str
    split: str
    seeds: tuple[int, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def combined_digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class OperationalLimits:
    """Limites operacionais explícitos de orçamento, checkpoint, rollback e autorização."""

    max_budget_usd: float
    max_wall_time_secs: float
    checkpoint_policy: str
    rollback_policy: str
    authorization_scope: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class EnvironmentIdentity:
    """Identidade imutável de runtime, hardware e limites operacionais (F0-I03)."""

    runtime_digest: str
    hardware_spec: str
    hardware_digest: str
    limits: OperationalLimits

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def combined_digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class ActorIdentity:
    """Identidade e separação de processo/credencial de executor ou avaliador (F0-I04)."""

    actor_id: str
    role: Literal["executor", "evaluator"]
    version: str
    credential_id: str
    process_id: str

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def identity_digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class AcceptanceCriteria:
    """Critérios explícitos de aprovação e refutação pré-registrados (F0-I02, F0-I07, F0-I10)."""

    protocol_id: str
    protocol_version: str
    approval_conditions: tuple[str, ...]
    refutation_conditions: tuple[str, ...]
    declared_scope: str
    allows_global_agi_claim: bool = False
    grants_execution_authority: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class DependencyGraph:
    """Grafo determinístico das seis entradas críticas para invalidação transitiva (F0-I06)."""

    model_digest: str
    code_digest: str
    prompt_config_digest: str
    dataset_seed_digest: str
    environment_digest: str
    evaluator_digest: str

    def to_canonical_dict(self) -> dict[str, str]:
        raise NotImplementedError

    def root_digest(self) -> str:
        raise NotImplementedError

    def diff(self, other: DependencyGraph) -> tuple[str, ...]:
        raise NotImplementedError


@dataclass(frozen=True)
class ExperimentManifest:
    """Manifesto imutável de experimento e artefato da Fase F1."""

    experiment_id: str
    model: ModelIdentity
    code: CodeIdentity
    prompt_config: PromptConfigIdentity
    dataset: DatasetIdentity
    environment: EnvironmentIdentity
    executor: ActorIdentity
    evaluator: ActorIdentity
    criteria: AcceptanceCriteria
    created_at: int
    schema_version: str = EXPERIMENT_CONTRACT_SCHEMA_VERSION

    def validate(self) -> None:
        raise NotImplementedError

    def dependency_graph(self) -> DependencyGraph:
        raise NotImplementedError

    def to_canonical_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def artifact_digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class ForecastRecord:
    """Previsão condicional separada de medições e vereditos (F0-I08)."""

    forecast_id: str
    experiment_id: str
    dependency_root_digest: str
    predicted_metric: str
    predicted_value: float
    confidence_interval: tuple[float, float]
    horizon_label: str
    issued_at: int
    kind: Literal["forecast"] = ArtifactKind.FORECAST.value


@dataclass(frozen=True)
class MeasurementRecord:
    """Medição empírica assinada pelo avaliador independente vinculada ao artefato (F0-I03, F0-I08)."""

    measurement_id: str
    task_id: str
    experiment_id: str
    artifact_digest: str
    dependency_root_digest: str
    metrics: Mapping[str, float]
    outcome: EvaluationOutcome
    measured_at: int
    expires_at: int
    evaluator: ActorIdentity
    receipt_hash: str
    evaluator_pubkey_hex: str
    signature_hex: str
    kind: Literal["measurement"] = ArtifactKind.MEASUREMENT.value

    def signing_payload(self) -> dict[str, Any]:
        raise NotImplementedError

    def signing_bytes(self) -> bytes:
        raise NotImplementedError

    def digest(self) -> str:
        raise NotImplementedError


@dataclass(frozen=True)
class VerdictRecord:
    """Veredito fail-closed de conclusão de tarefa separado de forecast e measurement (F0-I08, F0-I09)."""

    verdict_id: str
    task_id: str
    experiment_id: str
    artifact_digest: str
    dependency_root_digest: str
    state: TaskState
    criteria_satisfied: bool
    evidence_verified: bool
    scope_valid: bool
    measurement_digests: tuple[str, ...]
    reasons: tuple[str, ...]
    evaluated_at: int
    valid_until: int
    global_agi_validated: bool = False
    granted_authority: tuple[str, ...] = ()
    kind: Literal["verdict"] = ArtifactKind.VERDICT.value


@dataclass(frozen=True)
class TaskRecord:
    """Estado imutável de uma tarefa governada pelo Contrato Canônico F1."""

    task_id: str
    experiment_id: str
    manifest: ExperimentManifest
    state: TaskState = TaskState.OPEN
    measurements: tuple[MeasurementRecord, ...] = ()
    verdict: VerdictRecord | None = None
    invalidation_history: tuple[str, ...] = ()


def assert_independent_evaluator(executor: ActorIdentity, evaluator: ActorIdentity) -> None:
    """Valida em modo fail-closed que executor e avaliador são estritamente separados (F0-I04)."""
    raise NotImplementedError


def sign_measurement(
    *,
    measurement_id: str,
    task_id: str,
    manifest: ExperimentManifest,
    metrics: Mapping[str, float],
    outcome: EvaluationOutcome,
    measured_at: int,
    expires_at: int,
    receipt_hash: str,
    evaluator_private_key_hex: str,
    evaluator: ActorIdentity | None = None,
) -> MeasurementRecord:
    """Assina um `MeasurementRecord` com chave Ed25519 exclusiva do avaliador independente."""
    raise NotImplementedError


def verify_measurement(
    measurement: Any,
    *,
    manifest: ExperimentManifest,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
) -> MeasurementRecord:
    """Verifica tipo epistêmico, assinatura Ed25519, separação, digest e validade temporal."""
    raise NotImplementedError


def evaluate_task_completion(
    task: TaskRecord,
    *,
    measurements: Sequence[Any],
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    requested_claim_scope: str | None = None,
    requested_authorities: Sequence[str] = (),
) -> VerdictRecord:
    """Aplica o Task Completion Gate fail-closed: VALIDATED ⇔ Criteria ∧ Evidence ∧ Scope."""
    raise NotImplementedError


def transition_task_state(
    task: TaskRecord,
    target_state: TaskState,
    *,
    verdict: VerdictRecord | None = None,
    now: int | None = None,
) -> TaskRecord:
    """Executa transição validada na máquina de estados canônica de tarefa."""
    raise NotImplementedError


def invalidate_on_dependency_change(
    tasks: Sequence[TaskRecord],
    updated_manifest: ExperimentManifest,
    *,
    now: int | None = None,
) -> tuple[list[TaskRecord], dict[str, tuple[str, ...]]]:
    """Invalida transitivamente evidências e vereditos quando qualquer dependência muda (F0-I06)."""
    raise NotImplementedError


def measurement_from_eval_receipt(
    receipt: EvaluationReceipt,
    *,
    task_id: str,
    manifest: ExperimentManifest,
    evaluator_private_key_hex: str,
    expires_at: int,
    measurement_id: str | None = None,
) -> MeasurementRecord:
    """Converte um `EvaluationReceipt` assinado em `MeasurementRecord` canônico da Fase F1."""
    raise NotImplementedError


__all__ = [
    "ALLOWED_TASK_TRANSITIONS",
    "DEPENDENCY_FIELDS",
    "EVIDENCE_SIGNATURE_DOMAIN",
    "EXPERIMENT_CONTRACT_SCHEMA_VERSION",
    "FORBIDDEN_AUTO_GRANT_AUTHORITIES",
    "GLOBAL_AGI_CLAIM_SCOPE",
    "AcceptanceCriteria",
    "ActorIdentity",
    "ArtifactKind",
    "CodeIdentity",
    "DatasetIdentity",
    "DependencyGraph",
    "DependencyInvalidationError",
    "EnvironmentIdentity",
    "EpistemicTypeViolationError",
    "EvaluationOutcome",
    "EvidenceVerificationError",
    "ExperimentContractError",
    "ExperimentManifest",
    "ForecastRecord",
    "InvalidStateTransitionError",
    "MeasurementRecord",
    "ModelIdentity",
    "OperationalLimits",
    "PromptConfigIdentity",
    "ScopeAuthorityViolationError",
    "SelfApprovalRejectedError",
    "TaskRecord",
    "TaskState",
    "VerdictRecord",
    "assert_independent_evaluator",
    "evaluate_task_completion",
    "invalidate_on_dependency_change",
    "measurement_from_eval_receipt",
    "sign_measurement",
    "transition_task_state",
    "verify_measurement",
]
