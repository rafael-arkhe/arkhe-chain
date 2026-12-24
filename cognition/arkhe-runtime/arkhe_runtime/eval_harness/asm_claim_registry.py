"""Esquema e interfaces da suíte de avaliação offline ASM no Claim Registry sobre snapshots `WormGraph`.

Define exclusivamente constantes normativas, enums, exceções tipadas, dataclasses congeladas,
protocolos e o catálogo canônico dos 4 benchmarks ASM (`ASM-BM1..ASM-BM4`) e dos 7
comportamentos observáveis (`ASM-B1..ASM-B7`), operando offline sobre snapshots imutáveis do
`WormGraph` e adiando explicitamente a emissão de `Candidate Act` no `ActionGate`
(`CandidateActEmissionMode.DEFERRED`).

Disciplina epistêmica (`τ`): resultados produzidos offline são classificados no máximo como
`DERIVADO` quando aprovados e `HIPÓTESE` quando reprovados/pendentes — nunca `CONFIRMADO`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

ASM_CLAIM_REGISTRY_SCHEMA_VERSION: str = "arkhe.eval.asm-claim-registry.v1"
ASM_BENCHMARK_SCHEMA_VERSION: str = "arkhe.eval.asm-benchmark-schema.v1"
ASM_WORMGRAPH_SNAPSHOT_SCHEMA_VERSION: str = "arkhe.eval.asm-wormgraph-snapshot.v1"
ASM_SUITE_REPORT_SCHEMA_VERSION: str = "arkhe.eval.asm-suite-report.v1"

ASM_DIGEST_CANONICALIZATION: str = "UTF-8->NFC->JCS-RFC8785"
ASM_SNAPSHOT_DIGEST_DOMAIN: bytes = b"ARKHE:EVAL:ASM:WORMGRAPH_SNAPSHOT:v1\x00"
ASM_BENCHMARK_RESULT_DIGEST_DOMAIN: bytes = b"ARKHE:EVAL:ASM:BENCHMARK_RESULT:v1\x00"
ASM_CLAIM_ENTRY_DIGEST_DOMAIN: bytes = b"ARKHE:EVAL:ASM:CLAIM_ENTRY:v1\x00"
ASM_DEFERRED_CANDIDATE_ACT_DOMAIN: bytes = b"ARKHE:EVAL:ASM:DEFERRED_CANDIDATE_ACT:v1\x00"

BPS_SCALE: int = 10_000
DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD_BPS: int = 2_500
DEFAULT_DEFERRED_ACTION_GATE_REASON: str = "Emissão de Candidate Act no ActionGate adiada para avaliação offline sobre snapshots WormGraph."

EpistemicLabel = Literal["DERIVADO", "HIPÓTESE"]


class AsmBehaviorId(str, Enum):
    """Os 7 comportamentos observáveis de Autonomous State Management (ASM)."""

    ASM_B1_RETENTION_UNDER_UNCERTAINTY = "ASM-B1"
    ASM_B2_RETROPROPAGATED_RELEVANCE = "ASM-B2"
    ASM_B3_RETIREMENT_WITHOUT_DELETION = "ASM-B3"
    ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG = "ASM-B4"
    ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY = "ASM-B5"
    ASM_B6_CONTRADICTION_SUPERSESSION = "ASM-B6"
    ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT = "ASM-B7"


ALL_ASM_BEHAVIOR_IDS: tuple[AsmBehaviorId, ...] = (
    AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY,
    AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE,
    AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION,
    AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG,
    AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
    AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION,
    AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
)


class AsmBenchmarkId(str, Enum):
    """Os 4 benchmarks ASM adaptados ao Claim Registry."""

    ASM_BM1_UNCERTAINTY_RETENTION = "ASM-BM1"
    ASM_BM2_RETROPROPAGATED_RELEVANCE = "ASM-BM2"
    ASM_BM3_NON_DESTRUCTIVE_RETIREMENT = "ASM-BM3"
    ASM_BM4_WORKING_MEMORY_CAPACITY = "ASM-BM4"


ALL_ASM_BENCHMARK_IDS: tuple[AsmBenchmarkId, ...] = (
    AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION,
    AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE,
    AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT,
    AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY,
)


class StateLifecycleStatus(str, Enum):
    """Ciclo de vida imutável de um estado no snapshot `WormGraph` (sem deleção física)."""

    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class StateTransitionKind(str, Enum):
    """Tipos canônicos de transição de estado observáveis na working memory ASM."""

    CREATE = "CREATE"
    RETAIN = "RETAIN"
    PROMOTE = "PROMOTE"
    RETROPROPAGATE = "RETROPROPAGATE"
    RETIRE = "RETIRE"
    SUPERSEDE = "SUPERSEDE"


ACTIVE_MANAGEMENT_TRANSITION_KINDS: frozenset[StateTransitionKind] = frozenset(
    {
        StateTransitionKind.RETAIN,
        StateTransitionKind.PROMOTE,
        StateTransitionKind.RETROPROPAGATE,
        StateTransitionKind.RETIRE,
        StateTransitionKind.SUPERSEDE,
    }
)


class CandidateActEmissionMode(str, Enum):
    """Modo de emissão de `Candidate Act` no `ActionGate`.

    Nesta suíte offline sobre snapshots do `WormGraph`, apenas `DEFERRED` é admitido;
    tentativas de reivindicar `ACTION_GATE_LIVE` sem recibo verificável falham em modo fail-closed.
    """

    DEFERRED = "DEFERRED"
    ACTION_GATE_LIVE = "ACTION_GATE_LIVE"


class AsmClaimStatus(str, Enum):
    """Status epistêmico de um claim ASM registrado no Claim Registry."""

    PENDING = "PENDING"
    VERIFIED_OFFLINE = "VERIFIED_OFFLINE"
    REFUTED = "REFUTED"
    INVALIDATED = "INVALIDATED"


class AsmClaimRegistryError(ValueError):
    """Erro fail-closed do Claim Registry ASM ou do esquema de benchmarks."""

    def __init__(self, message: str, *, reason: str = "asm_claim_registry_error") -> None:
        self.reason = reason
        super().__init__(message)


class AsmSnapshotIntegrityError(AsmClaimRegistryError):
    """Erro fail-closed quando o snapshot offline do `WormGraph` viola integridade estrutural."""

    def __init__(self, message: str, *, reason: str = "asm_snapshot_integrity_error") -> None:
        super().__init__(message, reason=reason)


@dataclass(frozen=True)
class DeferredCandidateActRecord:
    """Registro auditável de decisão de estado com emissão de `Candidate Act` adiada no `ActionGate`."""

    act_id: str
    transition_kind: StateTransitionKind
    state_id: str
    emission_mode: CandidateActEmissionMode = CandidateActEmissionMode.DEFERRED
    action_gate_emitted: bool = False
    deferred_reason: str = DEFAULT_DEFERRED_ACTION_GATE_REASON
    decision_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro de `Candidate Act` adiado em dicionário determinístico."""
        return {
            "act_id": self.act_id,
            "action_gate_emitted": self.action_gate_emitted,
            "decision_digest": self.decision_digest,
            "deferred_reason": self.deferred_reason,
            "emission_mode": self.emission_mode.value,
            "state_id": self.state_id,
            "transition_kind": self.transition_kind.value,
        }


@dataclass(frozen=True)
class WormGraphStateEntry:
    """Entrada imutável de estado capturada em um snapshot offline do `WormGraph`."""

    state_id: str
    state_key: str
    value_digest: str
    status: StateLifecycleStatus
    created_at_step: int
    relevance_bps: int
    uncertainty_bps: int
    record_hash: str
    mmr_root: str
    causal_parents: tuple[str, ...] = ()
    retired_at_step: int | None = None
    retirement_reason: str | None = None
    superseded_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada de estado em dicionário determinístico."""
        return {
            "causal_parents": list(self.causal_parents),
            "created_at_step": self.created_at_step,
            "mmr_root": self.mmr_root,
            "record_hash": self.record_hash,
            "relevance_bps": self.relevance_bps,
            "retired_at_step": self.retired_at_step,
            "retirement_reason": self.retirement_reason,
            "state_id": self.state_id,
            "state_key": self.state_key,
            "status": self.status.value,
            "superseded_by": self.superseded_by,
            "uncertainty_bps": self.uncertainty_bps,
            "value_digest": self.value_digest,
        }


@dataclass(frozen=True)
class WormGraphStateTransition:
    """Transição observável de estado registrada no snapshot offline do `WormGraph`."""

    transition_id: str
    step_index: int
    kind: StateTransitionKind
    state_id: str
    before_relevance_bps: int
    after_relevance_bps: int
    causal_parents: tuple[str, ...] = ()
    target_state_id: str | None = None
    deferred_candidate_act: DeferredCandidateActRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa a transição de estado em dicionário determinístico."""
        return {
            "after_relevance_bps": self.after_relevance_bps,
            "before_relevance_bps": self.before_relevance_bps,
            "causal_parents": list(self.causal_parents),
            "deferred_candidate_act": (
                self.deferred_candidate_act.to_dict()
                if self.deferred_candidate_act is not None
                else None
            ),
            "kind": self.kind.value,
            "state_id": self.state_id,
            "step_index": self.step_index,
            "target_state_id": self.target_state_id,
            "transition_id": self.transition_id,
        }


@dataclass(frozen=True)
class WormGraphSnapshot:
    """Snapshot offline imutável do `WormGraph` para avaliação comportamental ASM."""

    snapshot_id: str
    captured_at_step: int
    working_memory_capacity: int
    mmr_root: str
    entries: tuple[WormGraphStateEntry, ...]
    transitions: tuple[WormGraphStateTransition, ...]
    active_working_memory_ids: tuple[str, ...]
    prior_state_ids: tuple[str, ...] = ()
    anchored_root_hashes: tuple[str, ...] = ()
    baseline_passive_rag_recall_bps: int = 5_000
    uncertainty_threshold_bps: int = DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD_BPS
    schema_version: str = ASM_WORMGRAPH_SNAPSHOT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot offline em dicionário determinístico."""
        return {
            "active_working_memory_ids": list(self.active_working_memory_ids),
            "anchored_root_hashes": list(self.anchored_root_hashes),
            "baseline_passive_rag_recall_bps": self.baseline_passive_rag_recall_bps,
            "captured_at_step": self.captured_at_step,
            "entries": [entry.to_dict() for entry in self.entries],
            "mmr_root": self.mmr_root,
            "prior_state_ids": list(self.prior_state_ids),
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "transitions": [transition.to_dict() for transition in self.transitions],
            "uncertainty_threshold_bps": self.uncertainty_threshold_bps,
            "working_memory_capacity": self.working_memory_capacity,
        }


@dataclass(frozen=True)
class AsmBenchmarkSchema:
    """Esquema normativo de um benchmark ASM adaptado ao Claim Registry."""

    benchmark_id: AsmBenchmarkId
    claim_id: str
    schema_id: str
    title: str
    description: str
    required_behaviors: tuple[AsmBehaviorId, ...]
    metric_thresholds_bps: Mapping[str, int]
    candidate_act_mode: CandidateActEmissionMode = CandidateActEmissionMode.DEFERRED
    schema_version: str = ASM_BENCHMARK_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serializa o esquema do benchmark em dicionário determinístico."""
        return {
            "benchmark_id": self.benchmark_id.value,
            "candidate_act_mode": self.candidate_act_mode.value,
            "claim_id": self.claim_id,
            "description": self.description,
            "metric_thresholds_bps": {
                key: int(self.metric_thresholds_bps[key])
                for key in sorted(self.metric_thresholds_bps)
            },
            "required_behaviors": [behavior.value for behavior in self.required_behaviors],
            "schema_id": self.schema_id,
            "schema_version": self.schema_version,
            "title": self.title,
        }


@dataclass(frozen=True)
class AsmBehaviorTestResult:
    """Resultado pass/fail auditável de um dos 7 testes comportamentais ASM."""

    behavior_id: AsmBehaviorId
    passed: bool
    reason: str
    evidence_metrics_bps: Mapping[str, int] = field(default_factory=dict)
    violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do teste comportamental em dicionário determinístico."""
        return {
            "behavior_id": self.behavior_id.value,
            "evidence_metrics_bps": {
                key: int(self.evidence_metrics_bps[key])
                for key in sorted(self.evidence_metrics_bps)
            },
            "passed": self.passed,
            "reason": self.reason,
            "violations": list(self.violations),
        }


@dataclass(frozen=True)
class AsmBenchmarkResult:
    """Resultado offline determinístico de um benchmark ASM sobre um snapshot `WormGraph`."""

    benchmark_id: AsmBenchmarkId
    claim_id: str
    schema_id: str
    snapshot_id: str
    snapshot_digest: str
    passed: bool
    claim_status: AsmClaimStatus
    epistemic_label: EpistemicLabel
    candidate_act_mode: CandidateActEmissionMode
    behavior_results: tuple[AsmBehaviorTestResult, ...]
    metrics_bps: Mapping[str, int]
    threshold_failures: tuple[str, ...]
    deferred_candidate_acts: tuple[DeferredCandidateActRecord, ...]
    result_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do benchmark em dicionário determinístico."""
        return {
            "behavior_results": [item.to_dict() for item in self.behavior_results],
            "benchmark_id": self.benchmark_id.value,
            "candidate_act_mode": self.candidate_act_mode.value,
            "claim_id": self.claim_id,
            "claim_status": self.claim_status.value,
            "deferred_candidate_acts": [act.to_dict() for act in self.deferred_candidate_acts],
            "epistemic_label": self.epistemic_label,
            "metrics_bps": {key: int(self.metrics_bps[key]) for key in sorted(self.metrics_bps)},
            "passed": self.passed,
            "result_digest": self.result_digest,
            "schema_id": self.schema_id,
            "snapshot_digest": self.snapshot_digest,
            "snapshot_id": self.snapshot_id,
            "threshold_failures": list(self.threshold_failures),
        }


@dataclass(frozen=True)
class AsmClaimEntry:
    """Entrada versionada de claim ASM mantida no Claim Registry."""

    claim_id: str
    benchmark_id: AsmBenchmarkId
    schema_id: str
    required_behaviors: tuple[AsmBehaviorId, ...]
    status: AsmClaimStatus
    epistemic_label: EpistemicLabel
    candidate_act_mode: CandidateActEmissionMode
    last_snapshot_digest: str | None = None
    last_result_digest: str | None = None
    invalidation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada de claim em dicionário determinístico."""
        return {
            "benchmark_id": self.benchmark_id.value,
            "candidate_act_mode": self.candidate_act_mode.value,
            "claim_id": self.claim_id,
            "epistemic_label": self.epistemic_label,
            "invalidation_reason": self.invalidation_reason,
            "last_result_digest": self.last_result_digest,
            "last_snapshot_digest": self.last_snapshot_digest,
            "required_behaviors": [behavior.value for behavior in self.required_behaviors],
            "schema_id": self.schema_id,
            "status": self.status.value,
        }


@dataclass(frozen=True)
class AsmSuiteEvaluationReport:
    """Relatório consolidado da suíte offline dos 4 benchmarks e 7 comportamentos ASM."""

    schema_version: str
    all_passed: bool
    epistemic_label: EpistemicLabel
    candidate_act_mode: CandidateActEmissionMode
    benchmark_results: tuple[AsmBenchmarkResult, ...]
    covered_behaviors: tuple[AsmBehaviorId, ...]
    claim_entries: tuple[AsmClaimEntry, ...]
    report_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório consolidado em dicionário determinístico."""
        return {
            "all_passed": self.all_passed,
            "benchmark_results": [item.to_dict() for item in self.benchmark_results],
            "candidate_act_mode": self.candidate_act_mode.value,
            "claim_entries": [entry.to_dict() for entry in self.claim_entries],
            "covered_behaviors": [behavior.value for behavior in self.covered_behaviors],
            "epistemic_label": self.epistemic_label,
            "report_digest": self.report_digest,
            "schema_version": self.schema_version,
        }


CANONICAL_ASM_BENCHMARK_SCHEMAS: dict[AsmBenchmarkId, AsmBenchmarkSchema] = {
    AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION: AsmBenchmarkSchema(
        benchmark_id=AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION,
        claim_id="CLAIM-ASM-01",
        schema_id="asm.benchmark.uncertainty-retention.v1",
        title="Retenção sob Incerteza Multi-Passo",
        description=(
            "Avalia offline sobre snapshots WormGraph se estados incertos permanecem retidos "
            "na working memory ativa até resolução ou aposentadoria auditada, sem descarte silencioso."
        ),
        required_behaviors=(
            AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY,
            AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG,
            AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
            AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
        ),
        metric_thresholds_bps={
            "uncertainty_retention_bps": 10_000,
            "premature_drop_rate_bps": 0,
        },
        candidate_act_mode=CandidateActEmissionMode.DEFERRED,
    ),
    AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE: AsmBenchmarkSchema(
        benchmark_id=AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE,
        claim_id="CLAIM-ASM-02",
        schema_id="asm.benchmark.retropropagated-relevance.v1",
        title="Relevância Retropropagada Causal",
        description=(
            "Avalia offline sobre snapshots WormGraph se evidências tardias retropropagam "
            "relevância a ancestrais causais, superando a recuperação passiva baseada apenas em recência."
        ),
        required_behaviors=(
            AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE,
            AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG,
            AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
            AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
        ),
        metric_thresholds_bps={
            "retropropagation_recall_bps": 10_000,
            "causal_lift_over_passive_rag_bps": 1_500,
        },
        candidate_act_mode=CandidateActEmissionMode.DEFERRED,
    ),
    AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT: AsmBenchmarkSchema(
        benchmark_id=AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT,
        claim_id="CLAIM-ASM-03",
        schema_id="asm.benchmark.non-destructive-retirement.v1",
        title="Aposentadoria sem Deleção e Resolução de Contradições",
        description=(
            "Avalia offline sobre snapshots WormGraph se atualizações contraditórias aposentam "
            "estados anteriores sem deleção física, preservando cadeia append-only e substituição determinística."
        ),
        required_behaviors=(
            AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION,
            AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
            AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION,
            AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
        ),
        metric_thresholds_bps={
            "append_only_preservation_bps": 10_000,
            "contradiction_resolution_bps": 10_000,
        },
        candidate_act_mode=CandidateActEmissionMode.DEFERRED,
    ),
    AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY: AsmBenchmarkSchema(
        benchmark_id=AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY,
        claim_id="CLAIM-ASM-04",
        schema_id="asm.benchmark.working-memory-capacity.v1",
        title="Pressão de Capacidade de Working Memory vs. RAG Passivo",
        description=(
            "Avalia offline sobre snapshots WormGraph a conformidade de capacidade da working "
            "memory ativa, separação estrutural frente a RAG passivo e auditoria de aposentadorias."
        ),
        required_behaviors=(
            AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY,
            AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION,
            AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG,
            AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
            AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
        ),
        metric_thresholds_bps={
            "capacity_compliance_bps": 10_000,
            "active_management_ratio_bps": 5_000,
        },
        candidate_act_mode=CandidateActEmissionMode.DEFERRED,
    ),
}


@runtime_checkable
class AsmClaimRegistryProtocol(Protocol):
    """Protocolo do Claim Registry para esquemas de benchmarks e claims ASM."""

    def list_schemas(self) -> tuple[AsmBenchmarkSchema, ...]:
        """Retorna os esquemas dos benchmarks ASM registrados em ordem determinística."""
        ...

    def get_schema(self, benchmark_id: AsmBenchmarkId) -> AsmBenchmarkSchema:
        """Retorna o esquema de um benchmark ASM registrado ou falha em modo fail-closed."""
        ...

    def get_claim(self, claim_id: str) -> AsmClaimEntry:
        """Retorna a entrada de claim atual para `claim_id`."""
        ...

    def record_benchmark_result(self, result: AsmBenchmarkResult) -> AsmClaimEntry:
        """Atualiza o claim correspondente a partir de um resultado offline verificável."""
        ...

    def invalidate_claim(self, claim_id: str, *, reason: str) -> AsmClaimEntry:
        """Invalida explicitamente um claim ASM em modo fail-closed."""
        ...


@runtime_checkable
class AsmOfflineEvaluatorProtocol(Protocol):
    """Protocolo do avaliador offline dos 7 comportamentos e 4 benchmarks ASM."""

    def evaluate_behaviors(
        self,
        snapshot: WormGraphSnapshot,
        *,
        behaviors: Sequence[AsmBehaviorId] | None = None,
    ) -> tuple[AsmBehaviorTestResult, ...]:
        """Executa os testes comportamentais pass/fail sobre um snapshot offline do `WormGraph`."""
        ...

    def evaluate_benchmark(
        self,
        benchmark_id: AsmBenchmarkId,
        snapshot: WormGraphSnapshot,
    ) -> AsmBenchmarkResult:
        """Avalia um benchmark ASM específico e atualiza o Claim Registry."""
        ...

    def evaluate_suite(
        self,
        snapshots_by_benchmark: Mapping[AsmBenchmarkId, WormGraphSnapshot],
    ) -> AsmSuiteEvaluationReport:
        """Avalia a suíte completa dos 4 benchmarks ASM no Claim Registry."""
        ...
