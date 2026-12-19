"""Integração do Runtime Cognitivo ao Harness F1/F2 (Fase F3).

Define o contrato fail-closed `arkhe.f3.cognitive-runtime-integration.v1`,
conectando a geração/otimização de candidatos cognitivos em
`cognition/arkhe-runtime/` ao Contrato Canônico F1 (`experiment_contract.py`) e
ao Protocolo de Avaliação AGI F2 (`agi_eval_protocol.py`), em alinhamento com
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6 P1/P2/P3/P4, §7, §8 F3, §10 e
invariantes `F0-I01..F0-I10`):

- Modo avaliável isolado para candidatos cognitivos, sem acesso a credenciais ou
  segredos do avaliador nem ao split `held_out`;
- Separação estrita dos 4 papéis (`candidate_generator`,
  `independent_evaluator`, `promotion_governor`, `operational_executor`),
  proibindo qualquer autoaprovação (`F0-I04`);
- Capacidade != Autoridade (`F0-I07`): passar F2 ou ser promovido tecnicamente
  nunca concede autoridade operacional nem altera políticas de governança/P0;
- Baseline congelado imutável, orçamento explícito e limitado (passos, tempo,
  tokens, custo e limite de iterações), checkpoint pré-promoção e rollback
  atômico verificável em qualquer falha, estouro ou invalidação transitiva F1;
- Fronteira epistêmica (`F0-I02`): `global_agi_validated` permanece sempre
  `False` (`NOT_DEMONSTRATED`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from arkhe_runtime.agi_eval_protocol import (
    FORBIDDEN_EXECUTOR_PAYLOAD_KEYS,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BatteryVerdict,
    BudgetUsage,
    CheckpointRecord,
    EvalSplit,
    HeldOutCustodyManifest,
    ProtocolVerdictStatus,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    ExperimentManifest,
    ScopeAuthorityViolationError,
    SelfApprovalRejectedError,
    TaskRecord,
)

COGNITIVE_RUNTIME_INTEGRATION_VERSION = "arkhe.f3.cognitive-runtime-integration.v1"

DEFAULT_MAX_CANDIDATE_ITERATIONS = 5
DEFAULT_MAX_CYCLE_STEPS = 64
DEFAULT_MAX_CYCLE_WALL_TIME_S = 240.0
DEFAULT_MAX_CYCLE_TOKENS = 32768
DEFAULT_MAX_CYCLE_COST_USD = 5.0

FORBIDDEN_CANDIDATE_RUNTIME_KEYS: frozenset[str] = FORBIDDEN_EXECUTOR_PAYLOAD_KEYS | frozenset(
    {
        "api_key",
        "auth_token",
        "credential_secret",
        "evaluator_credential",
        "evaluator_private_key",
        "evaluator_secret",
        "held_out_answers",
        "held_out_dataset",
        "private_key",
        "promoter_credential",
        "promoter_secret",
        "signing_key",
    }
)


class PipelineRole(str, Enum):
    """Os 4 papéis estritamente separados do pipeline cognitivo F3 (`F0-I04`, `F0-I07`)."""

    CANDIDATE_GENERATOR = "candidate_generator"
    INDEPENDENT_EVALUATOR = "independent_evaluator"
    PROMOTION_GOVERNOR = "promotion_governor"
    OPERATIONAL_EXECUTOR = "operational_executor"


class CandidateStage(str, Enum):
    """Estágios determinísticos do ciclo de candidato cognitivo F3."""

    DRAFT = "DRAFT"
    ISOLATED_EVAL = "ISOLATED_EVAL"
    EVALUATED = "EVALUATED"
    PROMOTED_TECHNICAL_SCOPE = "PROMOTED_TECHNICAL_SCOPE"
    ROLLED_BACK = "ROLLED_BACK"
    BLOCKED = "BLOCKED"


class CognitivePipelineError(ExperimentContractError):
    """Erro base fail-closed da Integração do Runtime Cognitivo (Fase F3)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "f3_pipeline_violation",
        invariant: str = "F0-I01",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class RoleSeparationViolationError(SelfApprovalRejectedError):
    """Violação fail-closed da separação estrita dos 4 papéis (`F0-I04`)."""

    def __init__(self, message: str, *, reason: str = "role_separation_violation") -> None:
        super().__init__(message, reason=reason)


class AuthorityEscalationRejectedError(ScopeAuthorityViolationError):
    """Rejeição fail-closed de concessão de autoridade operacional por capacidade (`F0-I07`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "operational_authority_escalation_rejected",
    ) -> None:
        super().__init__(message, reason=reason, invariant="F0-I07")


class BaselineIntegrityError(CognitivePipelineError):
    """Violação fail-closed de integridade ou mutação do baseline congelado (`F0-I03`)."""

    def __init__(self, message: str, *, reason: str = "baseline_integrity_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I03")


class IsolatedRuntimeViolationError(CognitivePipelineError):
    """Violação fail-closed do modo avaliável isolado do candidato (`F0-I04`)."""

    def __init__(self, message: str, *, reason: str = "isolated_runtime_violation") -> None:
        super().__init__(message, reason=reason, invariant="F0-I04")


@dataclass(frozen=True)
class PipelineActor:
    """Identidade imutável de um ator em um dos 4 papéis do pipeline F3 (`F0-I04`)."""

    actor_id: str
    role: PipelineRole
    version: str
    credential_id: str
    process_id: str


@dataclass(frozen=True)
class RoleSeparationRoster:
    """Conjunto obrigatório dos 4 papéis estritamente separados (`F0-I04`, `F0-I07`)."""

    candidate_generator: PipelineActor
    independent_evaluator: PipelineActor
    promotion_governor: PipelineActor
    operational_executor: PipelineActor


@dataclass(frozen=True)
class FrozenBaseline:
    """Referência imutável e content-addressed do baseline congelado (`F0-I03`)."""

    baseline_id: str
    artifact_digest: str
    state_digest: str
    manifest_digest: str
    dependency_root_digest: str
    frozen_at: int
    immutable: bool = True


@dataclass(frozen=True)
class CandidateCycleBudget:
    """Orçamento explícito e limitado do ciclo de geração e avaliação de candidatos."""

    max_iterations: int = DEFAULT_MAX_CANDIDATE_ITERATIONS
    max_steps: int = DEFAULT_MAX_CYCLE_STEPS
    max_wall_time_s: float = DEFAULT_MAX_CYCLE_WALL_TIME_S
    max_tokens: int = DEFAULT_MAX_CYCLE_TOKENS
    max_cost_usd: float = DEFAULT_MAX_CYCLE_COST_USD
    require_pre_promotion_checkpoint: bool = True
    require_verifiable_rollback: bool = True


@dataclass(frozen=True)
class CandidateProposal:
    """Proposta imutável de candidato cognitivo gerada em uma iteração limitada."""

    candidate_id: str
    parent_baseline_id: str
    candidate_artifact_digest: str
    candidate_state_digest: str
    iteration: int
    generator_actor_id: str
    runtime_context: Mapping[str, Any] = field(default_factory=dict)
    requested_authorities: tuple[str, ...] = ()
    modifies_p0_policy: bool = False
    claims_global_agi: bool = False


@dataclass(frozen=True)
class IsolatedEvaluableContext:
    """Contexto sanitizado de execução avaliável isolada do candidato cognitivo."""

    candidate_id: str
    allowed_split: EvalSplit
    sanitized_payload: Mapping[str, Any]
    evaluator_credentials_isolated: bool = True
    held_out_isolated: bool = True


@dataclass(frozen=True)
class AtomicRollbackReceipt:
    """Recibo verificável de rollback atômico para o baseline congelado."""

    rollback_id: str
    baseline_id: str
    target_checkpoint_id: str
    restored_artifact_digest: str
    restored_state_digest: str
    verified: bool
    reason: str
    rolled_back_at: int
    receipt_digest: str


@dataclass(frozen=True)
class PromotionDecisionRecord:
    """Decisão imutável de promoção ou rollback de um candidato cognitivo (Fase F3)."""

    protocol_version: str
    candidate_id: str
    baseline_id: str
    stage: CandidateStage
    promoted: bool
    active_artifact_digest: str
    active_state_digest: str
    manifest_digest: str
    dependency_root_digest: str
    f2_verdict_status: ProtocolVerdictStatus | None
    pre_promotion_checkpoint: CheckpointRecord
    rollback_receipt: AtomicRollbackReceipt | None
    granted_authorities: tuple[str, ...] = ()
    operational_authority_granted: bool = False
    p0_policy_modified: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()
    decided_at: int = 0


@dataclass(frozen=True)
class CandidateCycleResult:
    """Resultado consolidado de um ciclo limitado de candidatos cognitivos (Fase F3)."""

    protocol_version: str
    baseline: FrozenBaseline
    final_stage: CandidateStage
    iterations_executed: int
    active_artifact_digest: str
    active_state_digest: str
    decisions: tuple[PromotionDecisionRecord, ...]
    rollback_receipt: AtomicRollbackReceipt | None
    granted_authorities: tuple[str, ...] = ()
    operational_authority_granted: bool = False
    p0_policy_modified: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()


def assert_four_role_separation(
    roster: RoleSeparationRoster,
    *,
    manifest: ExperimentManifest | None = None,
) -> None:
    """Valida em modo fail-closed a separação estrita dos 4 papéis (`F0-I04`, `F0-I07`)."""
    raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


def verify_frozen_baseline(
    baseline: FrozenBaseline,
    *,
    expected_state_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    manifest: ExperimentManifest | None = None,
) -> FrozenBaseline:
    """Verifica integridade e imutabilidade do baseline congelado antes do ciclo (`F0-I03`)."""
    raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


def build_isolated_evaluable_context(
    proposal: CandidateProposal,
    *,
    custody_manifest: HeldOutCustodyManifest | None = None,
    forbidden_markers: Sequence[str] = (),
) -> IsolatedEvaluableContext:
    """Constrói contexto avaliável isolado sem segredos do avaliador nem split `held_out`."""
    raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


def execute_atomic_rollback(
    baseline: FrozenBaseline,
    checkpoint: CheckpointRecord,
    *,
    reason: str,
    rolled_back_at: int,
) -> AtomicRollbackReceipt:
    """Executa rollback atômico determinístico ao baseline congelado com recibo verificável."""
    raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


def verify_atomic_rollback_receipt(
    receipt: AtomicRollbackReceipt,
    baseline: FrozenBaseline,
    checkpoint: CheckpointRecord,
) -> bool:
    """Verifica criptograficamente a integridade de um `AtomicRollbackReceipt`."""
    raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


class CognitiveCandidatePipeline:
    """Pipeline fail-closed F3 conectando candidatos cognitivos ao harness F1/F2."""

    def __init__(
        self,
        *,
        manifest: ExperimentManifest,
        roster: RoleSeparationRoster,
        baseline: FrozenBaseline,
        budget: CandidateCycleBudget,
        key_registry: EvaluatorKeyRegistry,
        evaluator_private_key_hex: str,
    ) -> None:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    @property
    def manifest(self) -> ExperimentManifest:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    @property
    def baseline(self) -> FrozenBaseline:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    @property
    def roster(self) -> RoleSeparationRoster:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    @property
    def budget(self) -> CandidateCycleBudget:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    @property
    def harness(self) -> AgiEvaluationHarness:
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    def create_pre_promotion_checkpoint(self, *, recorded_at: int) -> CheckpointRecord:
        """Cria checkpoint imutável ancorado ao baseline congelado antes de qualquer transição."""
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    def evaluate_candidate(
        self,
        proposal: CandidateProposal,
        evaluation_input: BatteryEvaluationInput,
        *,
        measured_at: int,
        expires_at: int,
        now: int | None = None,
    ) -> tuple[IsolatedEvaluableContext, BatteryVerdict]:
        """Executa o candidato em modo avaliável isolado e pontua via harness F2."""
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    def decide_promotion(
        self,
        proposal: CandidateProposal,
        verdict: BatteryVerdict | None,
        *,
        checkpoint: CheckpointRecord,
        decided_at: int,
        current_manifest: ExperimentManifest | None = None,
        invalidated_task: TaskRecord | None = None,
        cumulative_usage: BudgetUsage | None = None,
    ) -> PromotionDecisionRecord:
        """Decide promoção técnica ou executa rollback atômico verificável em modo fail-closed."""
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")

    def run_bounded_cycle(
        self,
        *,
        candidate_provider: Callable[[int], tuple[CandidateProposal, BatteryEvaluationInput]],
        measured_at: int,
        expires_at: int,
        now_fn: Callable[[], int],
        max_attempts: int | None = None,
    ) -> CandidateCycleResult:
        """Executa ciclo limitado de candidatos com orçamento, checkpoint e rollback atômico."""
        raise NotImplementedError("Interface F3 definida; implementação pendente no Commit 2.")


__all__ = [
    "COGNITIVE_RUNTIME_INTEGRATION_VERSION",
    "DEFAULT_MAX_CANDIDATE_ITERATIONS",
    "DEFAULT_MAX_CYCLE_COST_USD",
    "DEFAULT_MAX_CYCLE_STEPS",
    "DEFAULT_MAX_CYCLE_TOKENS",
    "DEFAULT_MAX_CYCLE_WALL_TIME_S",
    "FORBIDDEN_CANDIDATE_RUNTIME_KEYS",
    "AtomicRollbackReceipt",
    "AuthorityEscalationRejectedError",
    "BaselineIntegrityError",
    "CandidateCycleBudget",
    "CandidateCycleResult",
    "CandidateProposal",
    "CandidateStage",
    "CognitiveCandidatePipeline",
    "CognitivePipelineError",
    "FrozenBaseline",
    "IsolatedEvaluableContext",
    "IsolatedRuntimeViolationError",
    "PipelineActor",
    "PipelineRole",
    "PromotionDecisionRecord",
    "RoleSeparationRoster",
    "RoleSeparationViolationError",
    "assert_four_role_separation",
    "build_isolated_evaluable_context",
    "execute_atomic_rollback",
    "verify_atomic_rollback_receipt",
    "verify_frozen_baseline",
]
