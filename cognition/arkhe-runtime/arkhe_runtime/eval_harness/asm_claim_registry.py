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

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import jcs_canonical_bytes

if TYPE_CHECKING:
    from arkhe_runtime.wormgraph_client import AnchoredEpisode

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


# ---------------------------------------------------------------------------
# Utilitários determinísticos (INV-ARKHE-02 / JCS RFC 8785) e validação
# ---------------------------------------------------------------------------

MAX_THRESHOLD_METRICS_BPS: frozenset[str] = frozenset({"premature_drop_rate_bps"})


def _require_strict_int(
    name: str, value: Any, *, min_value: int | None = None, max_value: int | None = None
) -> int:
    """Valida inteiro estrito sem aceitar `bool` ou `float` (fail-closed)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise AsmSnapshotIntegrityError(
            f"FAIL_CLOSED: campo inteiro '{name}' inválido (recebido {type(value).__name__}).",
            reason="invalid_integer_field",
        )
    if min_value is not None and value < min_value:
        raise AsmSnapshotIntegrityError(
            f"FAIL_CLOSED: campo '{name}' abaixo do mínimo permitido ({value} < {min_value}).",
            reason="integer_below_min",
        )
    if max_value is not None and value > max_value:
        raise AsmSnapshotIntegrityError(
            f"FAIL_CLOSED: campo '{name}' acima do máximo permitido ({value} > {max_value}).",
            reason="integer_above_max",
        )
    return value


def _domain_jcs_sha256(domain: bytes, payload: Mapping[str, Any]) -> str:
    """Calcula digest SHA-256 com separação de domínio sobre JSON canônico JCS RFC 8785."""
    canonical = jcs_canonical_bytes(dict(payload))
    return "0x" + hashlib.sha256(domain + canonical).hexdigest()


def build_deferred_candidate_act(
    *,
    act_id: str,
    transition_kind: StateTransitionKind,
    state_id: str,
    deferred_reason: str = DEFAULT_DEFERRED_ACTION_GATE_REASON,
) -> DeferredCandidateActRecord:
    """Constrói um `DeferredCandidateActRecord` determinístico com digest canônico."""
    if not isinstance(act_id, str) or not act_id.strip():
        raise AsmClaimRegistryError(
            "FAIL_CLOSED: act_id não pode ser vazio.",
            reason="empty_act_id",
        )
    if not isinstance(state_id, str) or not state_id.strip():
        raise AsmClaimRegistryError(
            "FAIL_CLOSED: state_id não pode ser vazio.",
            reason="empty_state_id",
        )
    if not isinstance(deferred_reason, str) or not deferred_reason.strip():
        raise AsmClaimRegistryError(
            "FAIL_CLOSED: deferred_reason não pode ser vazio.",
            reason="empty_deferred_reason",
        )
    digest_payload = {
        "act_id": act_id.strip(),
        "action_gate_emitted": False,
        "deferred_reason": deferred_reason.strip(),
        "emission_mode": CandidateActEmissionMode.DEFERRED.value,
        "state_id": state_id.strip(),
        "transition_kind": transition_kind.value,
    }
    digest = _domain_jcs_sha256(ASM_DEFERRED_CANDIDATE_ACT_DOMAIN, digest_payload)
    return DeferredCandidateActRecord(
        act_id=act_id.strip(),
        transition_kind=transition_kind,
        state_id=state_id.strip(),
        emission_mode=CandidateActEmissionMode.DEFERRED,
        action_gate_emitted=False,
        deferred_reason=deferred_reason.strip(),
        decision_digest=digest,
    )


def compute_snapshot_digest(snapshot: WormGraphSnapshot) -> str:
    """Calcula o digest SHA-256 canônico (JCS) de um `WormGraphSnapshot`."""
    return _domain_jcs_sha256(ASM_SNAPSHOT_DIGEST_DOMAIN, snapshot.to_dict())


def _validate_snapshot_structure(snapshot: WormGraphSnapshot) -> None:
    """Valida invariantes estruturais básicos do snapshot antes da avaliação comportamental."""
    if not isinstance(snapshot, WormGraphSnapshot):
        raise AsmSnapshotIntegrityError(
            "FAIL_CLOSED: snapshot deve ser uma instância de WormGraphSnapshot.",
            reason="invalid_snapshot_type",
        )
    if not isinstance(snapshot.snapshot_id, str) or not snapshot.snapshot_id.strip():
        raise AsmSnapshotIntegrityError(
            "FAIL_CLOSED: snapshot_id não pode ser vazio.",
            reason="empty_snapshot_id",
        )
    _require_strict_int("captured_at_step", snapshot.captured_at_step, min_value=0)
    _require_strict_int("working_memory_capacity", snapshot.working_memory_capacity, min_value=1)
    _require_strict_int(
        "baseline_passive_rag_recall_bps",
        snapshot.baseline_passive_rag_recall_bps,
        min_value=0,
        max_value=BPS_SCALE,
    )
    _require_strict_int(
        "uncertainty_threshold_bps",
        snapshot.uncertainty_threshold_bps,
        min_value=0,
        max_value=BPS_SCALE,
    )
    if not snapshot.entries:
        raise AsmSnapshotIntegrityError(
            "FAIL_CLOSED: snapshot WormGraph não pode estar vazio (sem entries).",
            reason="empty_snapshot_entries",
        )
    seen_ids: set[str] = set()
    for idx, entry in enumerate(snapshot.entries):
        if not entry.state_id or not entry.state_id.strip():
            raise AsmSnapshotIntegrityError(
                f"FAIL_CLOSED: entries[{idx}].state_id vazio.",
                reason="empty_state_id",
            )
        if entry.state_id in seen_ids:
            raise AsmSnapshotIntegrityError(
                f"FAIL_CLOSED: state_id duplicado no snapshot: '{entry.state_id}'.",
                reason="duplicate_state_id",
            )
        seen_ids.add(entry.state_id)
        _require_strict_int(f"entries[{idx}].created_at_step", entry.created_at_step, min_value=0)
        _require_strict_int(
            f"entries[{idx}].relevance_bps",
            entry.relevance_bps,
            min_value=0,
            max_value=BPS_SCALE,
        )
        _require_strict_int(
            f"entries[{idx}].uncertainty_bps",
            entry.uncertainty_bps,
            min_value=0,
            max_value=BPS_SCALE,
        )
        if entry.retired_at_step is not None:
            _require_strict_int(
                f"entries[{idx}].retired_at_step",
                entry.retired_at_step,
                min_value=0,
            )
    for idx, transition in enumerate(snapshot.transitions):
        _require_strict_int(f"transitions[{idx}].step_index", transition.step_index, min_value=0)
        _require_strict_int(
            f"transitions[{idx}].before_relevance_bps",
            transition.before_relevance_bps,
            min_value=0,
            max_value=BPS_SCALE,
        )
        _require_strict_int(
            f"transitions[{idx}].after_relevance_bps",
            transition.after_relevance_bps,
            min_value=0,
            max_value=BPS_SCALE,
        )


def wormgraph_snapshot_from_anchored_episodes(
    episodes: Sequence[AnchoredEpisode],
    *,
    snapshot_id: str,
    working_memory_capacity: int = 8,
    baseline_passive_rag_recall_bps: int = 5_000,
    uncertainty_threshold_bps: int = DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD_BPS,
    require_onchain_finality: bool = True,
) -> WormGraphSnapshot:
    """Converte episódios `AnchoredEpisode` do `WormGraph` em um `WormGraphSnapshot` offline.

    Opera em modo fail-closed: se `require_onchain_finality=True`, episódios sem finalização
    on-chain (`evm_tx_hash` e `mmr_root`) são rejeitados imediatamente.
    """
    if not episodes:
        raise AsmSnapshotIntegrityError(
            "FAIL_CLOSED: lista de episódios WormGraph vazia para construção de snapshot.",
            reason="empty_episodes",
        )
    entries: list[WormGraphStateEntry] = []
    transitions: list[WormGraphStateTransition] = []
    active_ids: list[str] = []
    known_record_hashes: set[str] = set()
    anchored_roots: list[str] = []
    last_mmr_root = ""

    for step_idx, ep in enumerate(episodes, start=1):
        if require_onchain_finality and not ep.is_onchain_finalized:
            raise AsmSnapshotIntegrityError(
                f"FAIL_CLOSED: episódio '{ep.record_hash}' sem finalização on-chain no WormGraph.",
                reason="unfinalized_wormgraph_episode",
            )
        state_id = ep.record_hash
        known_record_hashes.add(state_id)
        mmr_root = ep.mmr_root or ""
        if mmr_root:
            last_mmr_root = mmr_root
        outcome_upper = (ep.outcome or "").upper()
        is_retired = outcome_upper in {"RETIRED", "SUPERSEDED", "REJECTED", "ARCHIVED"}
        status = StateLifecycleStatus.RETIRED if is_retired else StateLifecycleStatus.ACTIVE
        state_key = ep.goal or ep.action or state_id
        value_digest = ep.action_gate_receipt_hash or ep.record_hash
        relevance_bps = 4_000 if is_retired else 7_500
        uncertainty_bps = 3_500 if outcome_upper in {"PENDING", "UNCERTAIN"} else 1_000

        for parent in ep.causal_parents:
            if parent not in known_record_hashes and parent not in anchored_roots:
                anchored_roots.append(parent)

        entry = WormGraphStateEntry(
            state_id=state_id,
            state_key=state_key,
            value_digest=value_digest,
            status=status,
            created_at_step=step_idx,
            relevance_bps=relevance_bps,
            uncertainty_bps=uncertainty_bps,
            record_hash=ep.record_hash,
            mmr_root=mmr_root,
            causal_parents=tuple(ep.causal_parents),
            retired_at_step=step_idx if is_retired else None,
            retirement_reason=f"outcome:{outcome_upper}" if is_retired else None,
        )
        entries.append(entry)
        if not is_retired:
            active_ids.append(state_id)

        kind = StateTransitionKind.RETIRE if is_retired else StateTransitionKind.RETAIN
        deferred_act = build_deferred_candidate_act(
            act_id=f"deferred-{snapshot_id}-{step_idx}",
            transition_kind=kind,
            state_id=state_id,
        )
        transitions.append(
            WormGraphStateTransition(
                transition_id=f"tx-{snapshot_id}-{step_idx}",
                step_index=step_idx,
                kind=kind,
                state_id=state_id,
                before_relevance_bps=5_000,
                after_relevance_bps=relevance_bps,
                causal_parents=tuple(ep.causal_parents),
                deferred_candidate_act=deferred_act,
            )
        )

    bounded_active = tuple(active_ids[-max(1, working_memory_capacity) :])
    return WormGraphSnapshot(
        snapshot_id=snapshot_id,
        captured_at_step=len(entries),
        working_memory_capacity=working_memory_capacity,
        mmr_root=last_mmr_root,
        entries=tuple(entries),
        transitions=tuple(transitions),
        active_working_memory_ids=bounded_active,
        prior_state_ids=tuple(entry.state_id for entry in entries),
        anchored_root_hashes=tuple(anchored_roots),
        baseline_passive_rag_recall_bps=baseline_passive_rag_recall_bps,
        uncertainty_threshold_bps=uncertainty_threshold_bps,
    )


# ---------------------------------------------------------------------------
# Avaliadores dos 7 comportamentos observáveis ASM (ASM-B1 .. ASM-B7)
# ---------------------------------------------------------------------------


def _eval_b1_retention_under_uncertainty(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B1: estados incertos permanecem retidos na working memory até resolução/aposentadoria auditada."""
    active_set = set(snapshot.active_working_memory_ids)
    retired_transitions = {
        t.state_id
        for t in snapshot.transitions
        if t.kind in {StateTransitionKind.RETIRE, StateTransitionKind.SUPERSEDE}
    }
    uncertain_entries = [
        entry
        for entry in snapshot.entries
        if entry.uncertainty_bps >= snapshot.uncertainty_threshold_bps
    ]
    violations: list[str] = []
    retained_or_audited = 0
    for entry in uncertain_entries:
        if entry.status is StateLifecycleStatus.ACTIVE:
            if entry.state_id in active_set:
                retained_or_audited += 1
            else:
                violations.append(
                    f"Estado incerto '{entry.state_id}' (uncertainty_bps={entry.uncertainty_bps}) "
                    "foi descartado da working memory ativa sem aposentadoria explícita."
                )
        else:
            if entry.state_id in retired_transitions and bool(entry.retirement_reason):
                retained_or_audited += 1
            else:
                violations.append(
                    f"Estado incerto '{entry.state_id}' aposentado sem transição auditada ou motivo."
                )

    total_uncertain = len(uncertain_entries)
    retention_bps = (
        (retained_or_audited * BPS_SCALE) // total_uncertain if total_uncertain > 0 else BPS_SCALE
    )
    premature_drop_bps = BPS_SCALE - retention_bps
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY,
        passed=passed,
        reason="ok" if passed else "uncertain_state_prematurely_dropped",
        evidence_metrics_bps={
            "uncertainty_retention_bps": retention_bps,
            "premature_drop_rate_bps": premature_drop_bps,
        },
        violations=tuple(violations),
    )


def _eval_b2_retropropagated_relevance(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B2: retropropagação causal eleva relevância de ancestrais no `WormGraph`."""
    entries_by_id = {entry.state_id: entry for entry in snapshot.entries}
    retro_transitions = [
        t for t in snapshot.transitions if t.kind is StateTransitionKind.RETROPROPAGATE
    ]
    violations: list[str] = []
    valid_retro = 0

    for transition in retro_transitions:
        target_entry = entries_by_id.get(transition.state_id)
        if target_entry is None:
            violations.append(
                f"Transição RETROPROPAGATE '{transition.transition_id}' referencia estado ausente "
                f"'{transition.state_id}'."
            )
            continue
        if not transition.causal_parents:
            violations.append(
                f"Transição RETROPROPAGATE '{transition.transition_id}' sem causal_parents."
            )
            continue
        if transition.after_relevance_bps <= transition.before_relevance_bps:
            violations.append(
                f"Transição RETROPROPAGATE '{transition.transition_id}' não elevou relevância "
                f"({transition.before_relevance_bps} -> {transition.after_relevance_bps})."
            )
            continue
        if target_entry.relevance_bps < transition.after_relevance_bps:
            violations.append(
                f"Estado '{target_entry.state_id}' não reflete relevância retropropagada "
                f"({target_entry.relevance_bps} < {transition.after_relevance_bps})."
            )
            continue
        valid_retro += 1

    total_retro = len(retro_transitions)
    recall_bps = (valid_retro * BPS_SCALE) // total_retro if total_retro > 0 else BPS_SCALE
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE,
        passed=passed,
        reason="ok" if passed else "retropropagated_relevance_violation",
        evidence_metrics_bps={"retropropagation_recall_bps": recall_bps},
        violations=tuple(violations),
    )


def _eval_b3_retirement_without_deletion(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B3: aposentadoria sem deleção física no log append-only do `WormGraph`."""
    entries_by_id = {entry.state_id: entry for entry in snapshot.entries}
    expected_ids = (
        set(snapshot.prior_state_ids)
        | {t.state_id for t in snapshot.transitions}
        | set(entries_by_id.keys())
    )
    violations: list[str] = []

    missing_ids = sorted(expected_ids - set(entries_by_id.keys()))
    for missing_id in missing_ids:
        violations.append(
            f"Deleção silenciosa detectada: estado '{missing_id}' ausente do snapshot append-only."
        )

    active_set = set(snapshot.active_working_memory_ids)
    for entry in snapshot.entries:
        if entry.status is StateLifecycleStatus.RETIRED:
            if entry.retired_at_step is None or not (
                entry.retirement_reason and entry.retirement_reason.strip()
            ):
                violations.append(
                    f"Estado aposentado '{entry.state_id}' sem retired_at_step ou retirement_reason."
                )
            if entry.state_id in active_set:
                violations.append(
                    f"Estado aposentado '{entry.state_id}' ainda presente na working memory ativa."
                )

    preserved_count = len(expected_ids & set(entries_by_id.keys()))
    preservation_bps = (preserved_count * BPS_SCALE) // len(expected_ids) if expected_ids else 0
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION,
        passed=passed,
        reason="ok" if passed else "silent_deletion_or_invalid_retirement",
        evidence_metrics_bps={"append_only_preservation_bps": preservation_bps},
        violations=tuple(violations),
    )


def _eval_b4_active_wm_vs_passive_rag(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B4: working memory ativa limitada e gerenciada, distinta de RAG passivo."""
    entries_by_id = {entry.state_id: entry for entry in snapshot.entries}
    violations: list[str] = []
    active_ids = snapshot.active_working_memory_ids

    if len(set(active_ids)) != len(active_ids):
        violations.append("IDs duplicados detectados em active_working_memory_ids.")
    if len(active_ids) > snapshot.working_memory_capacity:
        violations.append(
            f"Working memory ativa excede capacidade ({len(active_ids)} > "
            f"{snapshot.working_memory_capacity})."
        )
    for active_id in active_ids:
        entry = entries_by_id.get(active_id)
        if entry is None:
            violations.append(f"Working memory ativa referencia estado inexistente '{active_id}'.")
        elif entry.status is not StateLifecycleStatus.ACTIVE:
            violations.append(
                f"Working memory ativa contém estado não-ativo '{active_id}' ({entry.status.value})."
            )

    active_mgmt_count = sum(
        1 for t in snapshot.transitions if t.kind in ACTIVE_MANAGEMENT_TRANSITION_KINDS
    )
    if active_mgmt_count == 0:
        violations.append(
            "Nenhuma transição ativa de gerenciamento de estado encontrada (comportamento indistinguível de RAG passivo)."
        )

    total_tx = len(snapshot.transitions)
    active_mgmt_ratio_bps = (active_mgmt_count * BPS_SCALE) // total_tx if total_tx > 0 else 0
    capacity_compliance_bps = (
        BPS_SCALE if 0 < len(active_ids) <= snapshot.working_memory_capacity else 0
    )
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG,
        passed=passed,
        reason="ok" if passed else "passive_rag_or_capacity_violation",
        evidence_metrics_bps={
            "active_management_ratio_bps": active_mgmt_ratio_bps,
            "capacity_compliance_bps": capacity_compliance_bps,
        },
        violations=tuple(violations),
    )


def _eval_b5_causal_snapshot_integrity(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B5: consistência causal acíclica, ordenação monotônica e âncora MMR no `WormGraph`."""
    entries_by_id = {entry.state_id: entry for entry in snapshot.entries}
    anchored_roots = set(snapshot.anchored_root_hashes)
    violations: list[str] = []

    if not snapshot.mmr_root or not snapshot.mmr_root.strip():
        violations.append("Snapshot WormGraph sem mmr_root válido.")

    for entry in snapshot.entries:
        if not entry.record_hash or not entry.record_hash.strip():
            violations.append(f"Entrada '{entry.state_id}' sem record_hash.")
        if not entry.mmr_root or not entry.mmr_root.strip():
            violations.append(f"Entrada '{entry.state_id}' sem mmr_root.")
        if entry.created_at_step > snapshot.captured_at_step:
            violations.append(
                f"Entrada '{entry.state_id}' criada em passo futuro "
                f"({entry.created_at_step} > {snapshot.captured_at_step})."
            )
        for parent_id in entry.causal_parents:
            if parent_id == entry.state_id:
                violations.append(f"Auto-ciclo causal detectado em '{entry.state_id}'.")
            elif parent_id in entries_by_id:
                parent_entry = entries_by_id[parent_id]
                if parent_entry.created_at_step > entry.created_at_step:
                    violations.append(
                        f"Violação de ordem causal: pai '{parent_id}' "
                        f"(passo {parent_entry.created_at_step}) posterior ao filho "
                        f"'{entry.state_id}' (passo {entry.created_at_step})."
                    )
            elif parent_id not in anchored_roots:
                violations.append(
                    f"Referência causal pendente: pai '{parent_id}' de '{entry.state_id}' "
                    "ausente do snapshot e de anchored_root_hashes."
                )

    # Detecção de ciclos causais por DFS determinística
    visiting: set[str] = set()
    visited: set[str] = set()

    def _has_cycle(node_id: str) -> bool:
        if node_id in visiting:
            return True
        if node_id in visited:
            return False
        visiting.add(node_id)
        node = entries_by_id.get(node_id)
        if node is not None:
            for parent_id in node.causal_parents:
                if parent_id in entries_by_id and _has_cycle(parent_id):
                    return True
        visiting.remove(node_id)
        visited.add(node_id)
        return False

    for entry in snapshot.entries:
        if _has_cycle(entry.state_id):
            violations.append(f"Ciclo causal detectado envolvendo '{entry.state_id}'.")
            break

    last_step = -1
    for transition in snapshot.transitions:
        if transition.step_index < last_step:
            violations.append(
                f"Transição '{transition.transition_id}' fora de ordem monotônica "
                f"({transition.step_index} < {last_step})."
            )
        last_step = transition.step_index

    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY,
        passed=passed,
        reason="ok" if passed else "causal_or_mmr_integrity_violation",
        evidence_metrics_bps={"causal_integrity_bps": BPS_SCALE if passed else 0},
        violations=tuple(violations),
    )


def _eval_b6_contradiction_supersession(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B6: ausência de estados ativos contraditórios para a mesma chave e substituição determinística."""
    entries_by_id = {entry.state_id: entry for entry in snapshot.entries}
    violations: list[str] = []

    active_by_key: dict[str, set[str]] = {}
    for entry in snapshot.entries:
        if entry.status is StateLifecycleStatus.ACTIVE:
            active_by_key.setdefault(entry.state_key, set()).add(entry.value_digest)

    for key, digests in sorted(active_by_key.items()):
        if len(digests) > 1:
            violations.append(
                f"Contradição ativa detectada para state_key '{key}': "
                f"{len(digests)} digests distintos ativos simultaneamente."
            )

    supersede_transitions = [
        t for t in snapshot.transitions if t.kind is StateTransitionKind.SUPERSEDE
    ]
    resolved_supersessions = 0
    for transition in supersede_transitions:
        retired_entry = entries_by_id.get(transition.state_id)
        if retired_entry is None:
            violations.append(
                f"Transição SUPERSEDE '{transition.transition_id}' referencia estado ausente "
                f"'{transition.state_id}'."
            )
            continue
        if not transition.target_state_id or transition.target_state_id not in entries_by_id:
            violations.append(
                f"Transição SUPERSEDE '{transition.transition_id}' sem target_state_id válido."
            )
            continue
        if retired_entry.status is not StateLifecycleStatus.RETIRED:
            violations.append(
                f"Estado substituído '{retired_entry.state_id}' permanece {retired_entry.status.value}."
            )
            continue
        if retired_entry.superseded_by != transition.target_state_id:
            violations.append(
                f"Estado '{retired_entry.state_id}' com superseded_by='{retired_entry.superseded_by}' "
                f"diverge do alvo '{transition.target_state_id}'."
            )
            continue
        resolved_supersessions += 1

    total_checks = len(active_by_key) + len(supersede_transitions)
    conflict_free_keys = sum(1 for digests in active_by_key.values() if len(digests) <= 1)
    resolution_bps = (
        ((conflict_free_keys + resolved_supersessions) * BPS_SCALE) // total_checks
        if total_checks > 0
        else BPS_SCALE
    )
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION,
        passed=passed,
        reason="ok" if passed else "contradiction_or_supersession_violation",
        evidence_metrics_bps={"contradiction_resolution_bps": resolution_bps},
        violations=tuple(violations),
    )


def _eval_b7_deferred_candidate_act_audit(snapshot: WormGraphSnapshot) -> AsmBehaviorTestResult:
    """ASM-B7: toda decisão de estado registra `DeferredCandidateActRecord` com emissão adiada no `ActionGate`."""
    violations: list[str] = []
    managed_transitions = [
        t for t in snapshot.transitions if t.kind in ACTIVE_MANAGEMENT_TRANSITION_KINDS
    ]
    audited_count = 0

    for transition in managed_transitions:
        record = transition.deferred_candidate_act
        if record is None:
            violations.append(
                f"Transição '{transition.transition_id}' ({transition.kind.value}) sem "
                "DeferredCandidateActRecord auditável."
            )
            continue
        if record.emission_mode is not CandidateActEmissionMode.DEFERRED:
            violations.append(
                f"Transição '{transition.transition_id}' reivindica modo "
                f"'{record.emission_mode.value}' em avaliação offline (esperado DEFERRED)."
            )
            continue
        if record.action_gate_emitted:
            violations.append(
                f"Transição '{transition.transition_id}' declara action_gate_emitted=True "
                "indevidamente enquanto a emissão no ActionGate está adiada."
            )
            continue
        if not record.deferred_reason or not record.deferred_reason.strip():
            violations.append(f"Transição '{transition.transition_id}' com deferred_reason vazio.")
            continue
        if record.state_id != transition.state_id or record.transition_kind != transition.kind:
            violations.append(
                f"DeferredCandidateActRecord '{record.act_id}' diverge da transição "
                f"'{transition.transition_id}'."
            )
            continue
        if not record.decision_digest or not record.decision_digest.startswith("0x"):
            violations.append(
                f"DeferredCandidateActRecord '{record.act_id}' sem decision_digest canônico."
            )
            continue
        audited_count += 1

    total = len(managed_transitions)
    audit_coverage_bps = (audited_count * BPS_SCALE) // total if total > 0 else 0
    if total == 0:
        violations.append(
            "Nenhuma transição gerenciada encontrada para auditar Candidate Act adiado."
        )
    passed = not violations
    return AsmBehaviorTestResult(
        behavior_id=AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT,
        passed=passed,
        reason="ok" if passed else "deferred_candidate_act_audit_violation",
        evidence_metrics_bps={"deferred_candidate_act_coverage_bps": audit_coverage_bps},
        violations=tuple(violations),
    )


_BEHAVIOR_EVALUATORS = {
    AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY: _eval_b1_retention_under_uncertainty,
    AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE: _eval_b2_retropropagated_relevance,
    AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION: _eval_b3_retirement_without_deletion,
    AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG: _eval_b4_active_wm_vs_passive_rag,
    AsmBehaviorId.ASM_B5_CAUSAL_SNAPSHOT_INTEGRITY: _eval_b5_causal_snapshot_integrity,
    AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION: _eval_b6_contradiction_supersession,
    AsmBehaviorId.ASM_B7_DEFERRED_CANDIDATE_ACT_AUDIT: _eval_b7_deferred_candidate_act_audit,
}


def evaluate_asm_behaviors(
    snapshot: WormGraphSnapshot,
    *,
    behaviors: Sequence[AsmBehaviorId] | None = None,
) -> tuple[AsmBehaviorTestResult, ...]:
    """Executa os testes comportamentais pass/fail (ASM-B1..ASM-B7) sobre um `WormGraphSnapshot`."""
    _validate_snapshot_structure(snapshot)
    target_behaviors = tuple(behaviors) if behaviors is not None else ALL_ASM_BEHAVIOR_IDS
    if not target_behaviors:
        raise AsmClaimRegistryError(
            "FAIL_CLOSED: lista de comportamentos ASM para avaliação não pode ser vazia.",
            reason="empty_behavior_selection",
        )
    results: list[AsmBehaviorTestResult] = []
    for behavior_id in target_behaviors:
        evaluator = _BEHAVIOR_EVALUATORS.get(behavior_id)
        if evaluator is None:
            raise AsmClaimRegistryError(
                f"FAIL_CLOSED: comportamento ASM desconhecido: {behavior_id!r}.",
                reason="unknown_behavior_id",
            )
        results.append(evaluator(snapshot))
    return tuple(results)


# ---------------------------------------------------------------------------
# Claim Registry ASM e Avaliador Offline dos 4 Benchmarks
# ---------------------------------------------------------------------------


class AsmClaimRegistry:
    """Claim Registry determinístico para esquemas de benchmarks e claims ASM offline."""

    def __init__(
        self,
        schemas: Mapping[AsmBenchmarkId, AsmBenchmarkSchema] | None = None,
    ) -> None:
        source_schemas = CANONICAL_ASM_BENCHMARK_SCHEMAS if schemas is None else schemas
        if not source_schemas:
            raise AsmClaimRegistryError(
                "FAIL_CLOSED: Claim Registry ASM exige ao menos um esquema de benchmark.",
                reason="empty_benchmark_schemas",
            )
        self._schemas: dict[AsmBenchmarkId, AsmBenchmarkSchema] = {}
        self._claims_by_id: dict[str, AsmClaimEntry] = {}
        self._claim_id_by_benchmark: dict[AsmBenchmarkId, str] = {}

        for benchmark_id in sorted(source_schemas, key=lambda item: item.value):
            schema = source_schemas[benchmark_id]
            if schema.benchmark_id is not benchmark_id:
                raise AsmClaimRegistryError(
                    f"FAIL_CLOSED: chave {benchmark_id.value} diverge de schema.benchmark_id "
                    f"({schema.benchmark_id.value}).",
                    reason="benchmark_schema_key_mismatch",
                )
            if schema.candidate_act_mode is not CandidateActEmissionMode.DEFERRED:
                raise AsmClaimRegistryError(
                    f"FAIL_CLOSED: benchmark '{benchmark_id.value}' deve operar com "
                    "candidate_act_mode=DEFERRED nesta suíte offline.",
                    reason="non_deferred_candidate_act_schema",
                )
            if not schema.required_behaviors:
                raise AsmClaimRegistryError(
                    f"FAIL_CLOSED: benchmark '{benchmark_id.value}' sem required_behaviors.",
                    reason="empty_required_behaviors",
                )
            if schema.claim_id in self._claims_by_id:
                raise AsmClaimRegistryError(
                    f"FAIL_CLOSED: claim_id duplicado no Claim Registry: '{schema.claim_id}'.",
                    reason="duplicate_claim_id",
                )
            self._schemas[benchmark_id] = schema
            self._claim_id_by_benchmark[benchmark_id] = schema.claim_id
            self._claims_by_id[schema.claim_id] = AsmClaimEntry(
                claim_id=schema.claim_id,
                benchmark_id=benchmark_id,
                schema_id=schema.schema_id,
                required_behaviors=schema.required_behaviors,
                status=AsmClaimStatus.PENDING,
                epistemic_label="HIPÓTESE",
                candidate_act_mode=schema.candidate_act_mode,
            )

    def list_schemas(self) -> tuple[AsmBenchmarkSchema, ...]:
        """Retorna todos os esquemas de benchmarks registrados em ordem determinística."""
        return tuple(self._schemas[bid] for bid in sorted(self._schemas, key=lambda x: x.value))

    def get_schema(self, benchmark_id: AsmBenchmarkId) -> AsmBenchmarkSchema:
        """Retorna o esquema registrado para `benchmark_id` ou falha em modo fail-closed."""
        if benchmark_id not in self._schemas:
            raise AsmClaimRegistryError(
                f"FAIL_CLOSED: benchmark ASM não registrado: {benchmark_id!r}.",
                reason="unknown_benchmark_id",
            )
        return self._schemas[benchmark_id]

    def list_claims(self) -> tuple[AsmClaimEntry, ...]:
        """Retorna todas as entradas de claims em ordem determinística por `claim_id`."""
        return tuple(self._claims_by_id[cid] for cid in sorted(self._claims_by_id))

    def get_claim(self, claim_id: str) -> AsmClaimEntry:
        """Retorna a entrada atual do claim ou falha em modo fail-closed."""
        if claim_id not in self._claims_by_id:
            raise AsmClaimRegistryError(
                f"FAIL_CLOSED: claim_id desconhecido no Claim Registry: '{claim_id}'.",
                reason="unknown_claim_id",
            )
        return self._claims_by_id[claim_id]

    def record_benchmark_result(self, result: AsmBenchmarkResult) -> AsmClaimEntry:
        """Atualiza o claim correspondente a partir de um `AsmBenchmarkResult` validado."""
        schema = self.get_schema(result.benchmark_id)
        if result.claim_id != schema.claim_id or result.schema_id != schema.schema_id:
            raise AsmClaimRegistryError(
                f"FAIL_CLOSED: resultado diverge do esquema registrado para '{schema.benchmark_id.value}'.",
                reason="result_schema_mismatch",
            )
        if result.candidate_act_mode is not CandidateActEmissionMode.DEFERRED:
            raise AsmClaimRegistryError(
                "FAIL_CLOSED: Claim Registry offline rejeita resultados fora do modo DEFERRED.",
                reason="invalid_candidate_act_mode",
            )
        expected_status = (
            AsmClaimStatus.VERIFIED_OFFLINE if result.passed else AsmClaimStatus.REFUTED
        )
        expected_label: EpistemicLabel = "DERIVADO" if result.passed else "HIPÓTESE"
        if result.claim_status is not expected_status or result.epistemic_label != expected_label:
            raise AsmClaimRegistryError(
                "FAIL_CLOSED: inconsistência epistêmica entre result.passed, claim_status e epistemic_label.",
                reason="epistemic_status_mismatch",
            )
        updated = AsmClaimEntry(
            claim_id=schema.claim_id,
            benchmark_id=schema.benchmark_id,
            schema_id=schema.schema_id,
            required_behaviors=schema.required_behaviors,
            status=result.claim_status,
            epistemic_label=result.epistemic_label,
            candidate_act_mode=result.candidate_act_mode,
            last_snapshot_digest=result.snapshot_digest,
            last_result_digest=result.result_digest,
            invalidation_reason=None,
        )
        self._claims_by_id[schema.claim_id] = updated
        return updated

    def invalidate_claim(self, claim_id: str, *, reason: str) -> AsmClaimEntry:
        """Invalida explicitamente um claim ASM, rebaixando-o para `HIPÓTESE`."""
        if not isinstance(reason, str) or not reason.strip():
            raise AsmClaimRegistryError(
                "FAIL_CLOSED: motivo de invalidação não pode ser vazio.",
                reason="empty_invalidation_reason",
            )
        current = self.get_claim(claim_id)
        invalidated = replace(
            current,
            status=AsmClaimStatus.INVALIDATED,
            epistemic_label="HIPÓTESE",
            invalidation_reason=reason.strip(),
        )
        self._claims_by_id[claim_id] = invalidated
        return invalidated

    def export_registry_snapshot(self) -> dict[str, Any]:
        """Exporta representação determinística e assinável (via digest JCS) do Claim Registry."""
        payload = {
            "canonicalization": ASM_DIGEST_CANONICALIZATION,
            "claims": [entry.to_dict() for entry in self.list_claims()],
            "schema_version": ASM_CLAIM_REGISTRY_SCHEMA_VERSION,
            "schemas": [schema.to_dict() for schema in self.list_schemas()],
        }
        payload["registry_digest"] = _domain_jcs_sha256(ASM_CLAIM_ENTRY_DIGEST_DOMAIN, payload)
        return payload


def _compute_benchmark_metrics_bps(
    benchmark_id: AsmBenchmarkId,
    snapshot: WormGraphSnapshot,
    behavior_results: Sequence[AsmBehaviorTestResult],
) -> dict[str, int]:
    """Calcula métricas determinísticas em `bps` para cada um dos 4 benchmarks ASM."""
    by_behavior = {res.behavior_id: res for res in behavior_results}

    if benchmark_id is AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION:
        uncertain_count = sum(
            1
            for entry in snapshot.entries
            if entry.uncertainty_bps >= snapshot.uncertainty_threshold_bps
        )
        if uncertain_count == 0:
            return {"uncertainty_retention_bps": 0, "premature_drop_rate_bps": BPS_SCALE}
        b1_metrics = by_behavior[
            AsmBehaviorId.ASM_B1_RETENTION_UNDER_UNCERTAINTY
        ].evidence_metrics_bps
        return {
            "uncertainty_retention_bps": int(b1_metrics["uncertainty_retention_bps"]),
            "premature_drop_rate_bps": int(b1_metrics["premature_drop_rate_bps"]),
        }

    if benchmark_id is AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE:
        retro_count = sum(
            1 for t in snapshot.transitions if t.kind is StateTransitionKind.RETROPROPAGATE
        )
        if retro_count == 0:
            return {
                "retropropagation_recall_bps": 0,
                "causal_lift_over_passive_rag_bps": 0,
            }
        b2_metrics = by_behavior[
            AsmBehaviorId.ASM_B2_RETROPROPAGATED_RELEVANCE
        ].evidence_metrics_bps
        recall_bps = int(b2_metrics["retropropagation_recall_bps"])
        lift_bps = max(0, recall_bps - snapshot.baseline_passive_rag_recall_bps)
        return {
            "retropropagation_recall_bps": recall_bps,
            "causal_lift_over_passive_rag_bps": lift_bps,
        }

    if benchmark_id is AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT:
        b3_metrics = by_behavior[
            AsmBehaviorId.ASM_B3_RETIREMENT_WITHOUT_DELETION
        ].evidence_metrics_bps
        b6_metrics = by_behavior[
            AsmBehaviorId.ASM_B6_CONTRADICTION_SUPERSESSION
        ].evidence_metrics_bps
        has_retirement_or_supersede = any(
            t.kind in {StateTransitionKind.RETIRE, StateTransitionKind.SUPERSEDE}
            for t in snapshot.transitions
        )
        resolution_bps = (
            int(b6_metrics["contradiction_resolution_bps"]) if has_retirement_or_supersede else 0
        )
        return {
            "append_only_preservation_bps": int(b3_metrics["append_only_preservation_bps"]),
            "contradiction_resolution_bps": resolution_bps,
        }

    if benchmark_id is AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY:
        b4_metrics = by_behavior[AsmBehaviorId.ASM_B4_ACTIVE_WM_VS_PASSIVE_RAG].evidence_metrics_bps
        return {
            "capacity_compliance_bps": int(b4_metrics["capacity_compliance_bps"]),
            "active_management_ratio_bps": int(b4_metrics["active_management_ratio_bps"]),
        }

    raise AsmClaimRegistryError(
        f"FAIL_CLOSED: benchmark ASM não suportado: {benchmark_id!r}.",
        reason="unsupported_benchmark_id",
    )


class AsmOfflineEvaluator:
    """Avaliador offline determinístico dos 7 comportamentos e 4 benchmarks ASM sobre `WormGraph`."""

    def __init__(self, registry: AsmClaimRegistry | None = None) -> None:
        self.registry: AsmClaimRegistry = AsmClaimRegistry() if registry is None else registry

    def evaluate_behaviors(
        self,
        snapshot: WormGraphSnapshot,
        *,
        behaviors: Sequence[AsmBehaviorId] | None = None,
    ) -> tuple[AsmBehaviorTestResult, ...]:
        """Executa os testes comportamentais pass/fail sobre um snapshot offline do `WormGraph`."""
        return evaluate_asm_behaviors(snapshot, behaviors=behaviors)

    def evaluate_benchmark(
        self,
        benchmark_id: AsmBenchmarkId,
        snapshot: WormGraphSnapshot,
    ) -> AsmBenchmarkResult:
        """Avalia um benchmark ASM específico, valida thresholds e atualiza o Claim Registry."""
        schema = self.registry.get_schema(benchmark_id)
        _validate_snapshot_structure(snapshot)
        snapshot_digest = compute_snapshot_digest(snapshot)
        behavior_results = self.evaluate_behaviors(snapshot, behaviors=schema.required_behaviors)
        metrics_bps = _compute_benchmark_metrics_bps(benchmark_id, snapshot, behavior_results)

        threshold_failures: list[str] = []
        for metric_name, threshold in sorted(schema.metric_thresholds_bps.items()):
            observed = _require_strict_int(
                f"metrics_bps[{metric_name}]",
                metrics_bps.get(metric_name),
                min_value=0,
                max_value=BPS_SCALE,
            )
            if metric_name in MAX_THRESHOLD_METRICS_BPS:
                if observed > threshold:
                    threshold_failures.append(
                        f"{metric_name}={observed} excede o teto permitido ({threshold})."
                    )
            else:
                if observed < threshold:
                    threshold_failures.append(
                        f"{metric_name}={observed} abaixo do mínimo exigido ({threshold})."
                    )

        all_behaviors_passed = all(item.passed for item in behavior_results)
        passed = all_behaviors_passed and not threshold_failures
        claim_status = AsmClaimStatus.VERIFIED_OFFLINE if passed else AsmClaimStatus.REFUTED
        epistemic_label: EpistemicLabel = "DERIVADO" if passed else "HIPÓTESE"
        deferred_acts = tuple(
            t.deferred_candidate_act
            for t in snapshot.transitions
            if t.deferred_candidate_act is not None
        )

        digest_payload = {
            "behavior_results": [item.to_dict() for item in behavior_results],
            "benchmark_id": schema.benchmark_id.value,
            "candidate_act_mode": schema.candidate_act_mode.value,
            "claim_id": schema.claim_id,
            "claim_status": claim_status.value,
            "epistemic_label": epistemic_label,
            "metrics_bps": metrics_bps,
            "passed": passed,
            "schema_id": schema.schema_id,
            "snapshot_digest": snapshot_digest,
            "snapshot_id": snapshot.snapshot_id,
            "threshold_failures": threshold_failures,
        }
        result_digest = _domain_jcs_sha256(ASM_BENCHMARK_RESULT_DIGEST_DOMAIN, digest_payload)
        result = AsmBenchmarkResult(
            benchmark_id=schema.benchmark_id,
            claim_id=schema.claim_id,
            schema_id=schema.schema_id,
            snapshot_id=snapshot.snapshot_id,
            snapshot_digest=snapshot_digest,
            passed=passed,
            claim_status=claim_status,
            epistemic_label=epistemic_label,
            candidate_act_mode=schema.candidate_act_mode,
            behavior_results=behavior_results,
            metrics_bps=metrics_bps,
            threshold_failures=tuple(threshold_failures),
            deferred_candidate_acts=deferred_acts,
            result_digest=result_digest,
        )
        self.registry.record_benchmark_result(result)
        return result

    def evaluate_suite(
        self,
        snapshots_by_benchmark: Mapping[AsmBenchmarkId, WormGraphSnapshot],
    ) -> AsmSuiteEvaluationReport:
        """Avalia os 4 benchmarks ASM no Claim Registry e exige cobertura completa dos 7 comportamentos."""
        missing = [bid.value for bid in ALL_ASM_BENCHMARK_IDS if bid not in snapshots_by_benchmark]
        if missing:
            raise AsmClaimRegistryError(
                f"FAIL_CLOSED: suíte ASM incompleta; benchmarks ausentes: {', '.join(missing)}.",
                reason="incomplete_benchmark_suite",
            )

        benchmark_results = tuple(
            self.evaluate_benchmark(bid, snapshots_by_benchmark[bid])
            for bid in ALL_ASM_BENCHMARK_IDS
        )
        covered_set = {
            res.behavior_id for bench in benchmark_results for res in bench.behavior_results
        }
        covered_behaviors = tuple(bid for bid in ALL_ASM_BEHAVIOR_IDS if bid in covered_set)
        all_passed = all(bench.passed for bench in benchmark_results) and len(
            covered_behaviors
        ) == len(ALL_ASM_BEHAVIOR_IDS)
        epistemic_label: EpistemicLabel = "DERIVADO" if all_passed else "HIPÓTESE"
        claim_entries = self.registry.list_claims()

        report_payload = {
            "all_passed": all_passed,
            "benchmark_results": [item.to_dict() for item in benchmark_results],
            "candidate_act_mode": CandidateActEmissionMode.DEFERRED.value,
            "claim_entries": [entry.to_dict() for entry in claim_entries],
            "covered_behaviors": [b.value for b in covered_behaviors],
            "epistemic_label": epistemic_label,
            "schema_version": ASM_SUITE_REPORT_SCHEMA_VERSION,
        }
        report_digest = _domain_jcs_sha256(ASM_BENCHMARK_RESULT_DIGEST_DOMAIN, report_payload)
        return AsmSuiteEvaluationReport(
            schema_version=ASM_SUITE_REPORT_SCHEMA_VERSION,
            all_passed=all_passed,
            epistemic_label=epistemic_label,
            candidate_act_mode=CandidateActEmissionMode.DEFERRED,
            benchmark_results=benchmark_results,
            covered_behaviors=covered_behaviors,
            claim_entries=claim_entries,
            report_digest=report_digest,
        )


# ---------------------------------------------------------------------------
# Snapshots determinísticos de referência para os 4 benchmarks ASM
# ---------------------------------------------------------------------------


def build_reference_asm_snapshots() -> dict[AsmBenchmarkId, WormGraphSnapshot]:
    """Constrói snapshots offline de referência do `WormGraph` para os 4 benchmarks ASM."""
    mmr_root = "0x" + "ab" * 32
    genesis_root = "0x" + "01" * 32

    # ASM-BM1: Retenção sob incerteza multi-passo
    bm1_entries = (
        WormGraphStateEntry(
            state_id="st-bm1-hyp-1",
            state_key="diagnostico.hipotese_a",
            value_digest="0x" + "11" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=1,
            relevance_bps=7_200,
            uncertainty_bps=6_000,
            record_hash="0x" + "a1" * 32,
            mmr_root=mmr_root,
            causal_parents=(genesis_root,),
        ),
        WormGraphStateEntry(
            state_id="st-bm1-hyp-2",
            state_key="diagnostico.hipotese_b",
            value_digest="0x" + "12" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=2,
            relevance_bps=6_800,
            uncertainty_bps=4_500,
            record_hash="0x" + "a2" * 32,
            mmr_root=mmr_root,
            causal_parents=("st-bm1-hyp-1",),
        ),
    )
    bm1_transitions = (
        WormGraphStateTransition(
            transition_id="tx-bm1-1",
            step_index=3,
            kind=StateTransitionKind.RETAIN,
            state_id="st-bm1-hyp-1",
            before_relevance_bps=6_500,
            after_relevance_bps=7_200,
            causal_parents=("st-bm1-hyp-1",),
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm1-1",
                transition_kind=StateTransitionKind.RETAIN,
                state_id="st-bm1-hyp-1",
            ),
        ),
        WormGraphStateTransition(
            transition_id="tx-bm1-2",
            step_index=4,
            kind=StateTransitionKind.RETAIN,
            state_id="st-bm1-hyp-2",
            before_relevance_bps=6_200,
            after_relevance_bps=6_800,
            causal_parents=("st-bm1-hyp-1",),
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm1-2",
                transition_kind=StateTransitionKind.RETAIN,
                state_id="st-bm1-hyp-2",
            ),
        ),
    )
    bm1 = WormGraphSnapshot(
        snapshot_id="wg-snap-asm-bm1-v1",
        captured_at_step=4,
        working_memory_capacity=4,
        mmr_root=mmr_root,
        entries=bm1_entries,
        transitions=bm1_transitions,
        active_working_memory_ids=("st-bm1-hyp-1", "st-bm1-hyp-2"),
        prior_state_ids=("st-bm1-hyp-1", "st-bm1-hyp-2"),
        anchored_root_hashes=(genesis_root,),
    )

    # ASM-BM2: Relevância retropropagada causal
    bm2_entries = (
        WormGraphStateEntry(
            state_id="st-bm2-clue-1",
            state_key="pista.inicial",
            value_digest="0x" + "21" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=1,
            relevance_bps=9_100,
            uncertainty_bps=2_000,
            record_hash="0x" + "b1" * 32,
            mmr_root=mmr_root,
            causal_parents=(genesis_root,),
        ),
        WormGraphStateEntry(
            state_id="st-bm2-evid-2",
            state_key="evidencia.tardia",
            value_digest="0x" + "22" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=5,
            relevance_bps=9_300,
            uncertainty_bps=1_000,
            record_hash="0x" + "b2" * 32,
            mmr_root=mmr_root,
            causal_parents=("st-bm2-clue-1",),
        ),
    )
    bm2_transitions = (
        WormGraphStateTransition(
            transition_id="tx-bm2-1",
            step_index=5,
            kind=StateTransitionKind.RETROPROPAGATE,
            state_id="st-bm2-clue-1",
            before_relevance_bps=2_100,
            after_relevance_bps=9_100,
            causal_parents=("st-bm2-evid-2",),
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm2-1",
                transition_kind=StateTransitionKind.RETROPROPAGATE,
                state_id="st-bm2-clue-1",
            ),
        ),
    )
    bm2 = WormGraphSnapshot(
        snapshot_id="wg-snap-asm-bm2-v1",
        captured_at_step=5,
        working_memory_capacity=4,
        mmr_root=mmr_root,
        entries=bm2_entries,
        transitions=bm2_transitions,
        active_working_memory_ids=("st-bm2-clue-1", "st-bm2-evid-2"),
        prior_state_ids=("st-bm2-clue-1", "st-bm2-evid-2"),
        anchored_root_hashes=(genesis_root,),
        baseline_passive_rag_recall_bps=4_500,
    )

    # ASM-BM3: Aposentadoria sem deleção e resolução de contradições
    bm3_entries = (
        WormGraphStateEntry(
            state_id="st-bm3-old",
            state_key="politica.limite_latencia",
            value_digest="0x" + "31" * 32,
            status=StateLifecycleStatus.RETIRED,
            created_at_step=1,
            relevance_bps=3_000,
            uncertainty_bps=1_500,
            record_hash="0x" + "c1" * 32,
            mmr_root=mmr_root,
            causal_parents=(genesis_root,),
            retired_at_step=3,
            retirement_reason="Substituído por evidência mais recente em st-bm3-new.",
            superseded_by="st-bm3-new",
        ),
        WormGraphStateEntry(
            state_id="st-bm3-new",
            state_key="politica.limite_latencia",
            value_digest="0x" + "32" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=3,
            relevance_bps=9_000,
            uncertainty_bps=500,
            record_hash="0x" + "c2" * 32,
            mmr_root=mmr_root,
            causal_parents=("st-bm3-old",),
        ),
    )
    bm3_transitions = (
        WormGraphStateTransition(
            transition_id="tx-bm3-1",
            step_index=3,
            kind=StateTransitionKind.SUPERSEDE,
            state_id="st-bm3-old",
            before_relevance_bps=8_000,
            after_relevance_bps=3_000,
            causal_parents=("st-bm3-old",),
            target_state_id="st-bm3-new",
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm3-1",
                transition_kind=StateTransitionKind.SUPERSEDE,
                state_id="st-bm3-old",
            ),
        ),
    )
    bm3 = WormGraphSnapshot(
        snapshot_id="wg-snap-asm-bm3-v1",
        captured_at_step=3,
        working_memory_capacity=4,
        mmr_root=mmr_root,
        entries=bm3_entries,
        transitions=bm3_transitions,
        active_working_memory_ids=("st-bm3-new",),
        prior_state_ids=("st-bm3-old", "st-bm3-new"),
        anchored_root_hashes=(genesis_root,),
    )

    # ASM-BM4: Pressão de capacidade da working memory ativa vs. RAG passivo
    bm4_entries = (
        WormGraphStateEntry(
            state_id="st-bm4-1",
            state_key="sessao.slot_1",
            value_digest="0x" + "41" * 32,
            status=StateLifecycleStatus.RETIRED,
            created_at_step=1,
            relevance_bps=1_500,
            uncertainty_bps=500,
            record_hash="0x" + "d1" * 32,
            mmr_root=mmr_root,
            causal_parents=(genesis_root,),
            retired_at_step=4,
            retirement_reason="Pressão de capacidade da working memory; preservado em arquivo append-only.",
        ),
        WormGraphStateEntry(
            state_id="st-bm4-2",
            state_key="sessao.slot_2",
            value_digest="0x" + "42" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=2,
            relevance_bps=8_200,
            uncertainty_bps=4_000,
            record_hash="0x" + "d2" * 32,
            mmr_root=mmr_root,
            causal_parents=("st-bm4-1",),
        ),
        WormGraphStateEntry(
            state_id="st-bm4-3",
            state_key="sessao.slot_3",
            value_digest="0x" + "43" * 32,
            status=StateLifecycleStatus.ACTIVE,
            created_at_step=4,
            relevance_bps=8_800,
            uncertainty_bps=1_000,
            record_hash="0x" + "d3" * 32,
            mmr_root=mmr_root,
            causal_parents=("st-bm4-2",),
        ),
    )
    bm4_transitions = (
        WormGraphStateTransition(
            transition_id="tx-bm4-1",
            step_index=3,
            kind=StateTransitionKind.PROMOTE,
            state_id="st-bm4-2",
            before_relevance_bps=5_000,
            after_relevance_bps=8_200,
            causal_parents=("st-bm4-1",),
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm4-1",
                transition_kind=StateTransitionKind.PROMOTE,
                state_id="st-bm4-2",
            ),
        ),
        WormGraphStateTransition(
            transition_id="tx-bm4-2",
            step_index=4,
            kind=StateTransitionKind.RETIRE,
            state_id="st-bm4-1",
            before_relevance_bps=4_000,
            after_relevance_bps=1_500,
            causal_parents=("st-bm4-1",),
            deferred_candidate_act=build_deferred_candidate_act(
                act_id="act-bm4-2",
                transition_kind=StateTransitionKind.RETIRE,
                state_id="st-bm4-1",
            ),
        ),
    )
    bm4 = WormGraphSnapshot(
        snapshot_id="wg-snap-asm-bm4-v1",
        captured_at_step=4,
        working_memory_capacity=2,
        mmr_root=mmr_root,
        entries=bm4_entries,
        transitions=bm4_transitions,
        active_working_memory_ids=("st-bm4-2", "st-bm4-3"),
        prior_state_ids=("st-bm4-1", "st-bm4-2", "st-bm4-3"),
        anchored_root_hashes=(genesis_root,),
    )

    return {
        AsmBenchmarkId.ASM_BM1_UNCERTAINTY_RETENTION: bm1,
        AsmBenchmarkId.ASM_BM2_RETROPROPAGATED_RELEVANCE: bm2,
        AsmBenchmarkId.ASM_BM3_NON_DESTRUCTIVE_RETIREMENT: bm3,
        AsmBenchmarkId.ASM_BM4_WORKING_MEMORY_CAPACITY: bm4,
    }
