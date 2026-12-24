"""Autonomous State Management (ASM) acoplado ao `WormGraph` (L3) e ao `ActionGate`.

Define o contrato fail-closed de *working memory* em tempo real (distinta de RAG passivo),
cobrindo:
- Retenção sob incerteza epistêmica (`ASM-B1`);
- Relevância retropropagada ao longo do DAG causal no `WormGraph` L3 (`ASM-B2`);
- Aposentadoria sem deleção física preservando histórico e proveniência (`ASM-B3`);
- Emissão obrigatória de `StateCandidateAct` com recibo verificável no `ActionGate`
  para toda decisão de estado (`ASM-B4`);
- Preservação de conflitos e supersessão causal auditável (`ASM-B5`);
- Evicção governada de janela ativa respeitando estados incertos retidos (`ASM-B6`);
- Replay determinístico auditável sob canonicalização `UTF-8 -> NFC -> RFC 8785 JCS` (`ASM-B7`).

Inclui ainda a adaptação dos 4 benchmarks de ASM (`ASM-BM1..ASM-BM4`) ao
`AsmClaimRegistry` com disciplina epistêmica fail-closed.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)

ASM_SCHEMA_VERSION = "arkhe.asm.state-management.v1"
ASM_CLAIM_REGISTRY_VERSION = "arkhe.asm.claim-registry.v1"
ASM_CANDIDATE_ACT_DOMAIN = "ARKHE:ASM:STATE_CANDIDATE_ACT:v1"

DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD: float = 0.40
DEFAULT_RETROPROPAGATION_DECAY: float = 0.70
DEFAULT_MAX_ACTIVE_STATES: int = 8

REASON_REJECTED_ASM_MISSING_CANDIDATE_ACT = "REJECTED_ASM_MISSING_CANDIDATE_ACT"
REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT = "REJECTED_ASM_INVALID_CANDIDATE_ACT"
REASON_REJECTED_ASM_ACTION_GATE_VETO = "REJECTED_ASM_ACTION_GATE_VETO"
REASON_REJECTED_ASM_UNCERTAIN_STATE_PROTECTED = "REJECTED_ASM_UNCERTAIN_STATE_PROTECTED"
REASON_REJECTED_ASM_DELETION_FORBIDDEN = "REJECTED_ASM_DELETION_FORBIDDEN"
REASON_REJECTED_ASM_CAPACITY_ALL_UNCERTAIN = "REJECTED_ASM_CAPACITY_ALL_UNCERTAIN"
REASON_REJECTED_ASM_UNKNOWN_STATE = "REJECTED_ASM_UNKNOWN_STATE"
REASON_REJECTED_ASM_REPLAY_MISMATCH = "REJECTED_ASM_REPLAY_MISMATCH"


class AsmError(ValueError):
    """Erro determinístico fail-closed do módulo Autonomous State Management (ASM)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
        invariant: str = "ASM-B4",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.invariant = invariant


class AsmBehavioralInvariant(str, Enum):
    """Os 7 invariantes comportamentais observáveis do ASM (`ASM-B1..ASM-B7`)."""

    RETENTION_UNDER_UNCERTAINTY = "ASM-B1"
    RETROPROPAGATED_RELEVANCE = "ASM-B2"
    NON_DELETIVE_RETIREMENT = "ASM-B3"
    CANDIDATE_ACT_RECEIPT_REQUIRED = "ASM-B4"
    CONFLICT_PRESERVATION_AND_SUPERSESSION = "ASM-B5"
    ACTIVE_WORKING_SET_BOUNDED_EVICTION = "ASM-B6"
    DETERMINISTIC_AUDIT_REPLAY = "ASM-B7"


ASM_BEHAVIORAL_INVARIANTS: tuple[AsmBehavioralInvariant, ...] = (
    AsmBehavioralInvariant.RETENTION_UNDER_UNCERTAINTY,
    AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE,
    AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT,
    AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED,
    AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION,
    AsmBehavioralInvariant.ACTIVE_WORKING_SET_BOUNDED_EVICTION,
    AsmBehavioralInvariant.DETERMINISTIC_AUDIT_REPLAY,
)


class AsmDecisionKind(str, Enum):
    """Tipos canônicos de decisão de estado submetidos via `StateCandidateAct`."""

    ADMIT = "ADMIT"
    RETAIN_UNCERTAIN = "RETAIN_UNCERTAIN"
    RETROPROPAGATE_RELEVANCE = "RETROPROPAGATE_RELEVANCE"
    RETIRE = "RETIRE"
    SUPERSEDE = "SUPERSEDE"
    CONSOLIDATE = "CONSOLIDATE"


class AsmStateStatus(str, Enum):
    """Ciclo de vida append-only de um estado na *working memory* do ASM."""

    ACTIVE = "ACTIVE"
    UNCERTAIN_HELD = "UNCERTAIN_HELD"
    RETIRED = "RETIRED"
    SUPERSEDED = "SUPERSEDED"


class AsmBenchmarkId(str, Enum):
    """Identificadores canônicos dos 4 benchmarks de ASM adaptados ao Claim Registry."""

    UNCERTAINTY_RETENTION_UNDER_BUDGET = "ASM-BM1"
    DELAYED_CAUSAL_RETROPROPAGATION = "ASM-BM2"
    NON_DELETIVE_RETIREMENT_AUDIT = "ASM-BM3"
    DETERMINISTIC_REPLAY_AND_VETO = "ASM-BM4"


ASM_BENCHMARK_IDS: tuple[AsmBenchmarkId, ...] = (
    AsmBenchmarkId.UNCERTAINTY_RETENTION_UNDER_BUDGET,
    AsmBenchmarkId.DELAYED_CAUSAL_RETROPROPAGATION,
    AsmBenchmarkId.NON_DELETIVE_RETIREMENT_AUDIT,
    AsmBenchmarkId.DETERMINISTIC_REPLAY_AND_VETO,
)


def _require_non_empty_text(value: Any, *, field_name: str, invariant: str = "ASM-B4") -> str:
    if not isinstance(value, str) or not value.strip():
        raise AsmError(
            f"Campo obrigatório '{field_name}' deve ser texto não vazio.",
            reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
            invariant=invariant,
        )
    return value.strip()


def _require_unit_float(value: Any, *, field_name: str, invariant: str = "ASM-B1") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AsmError(
            f"Campo '{field_name}' deve ser numérico finito em [0.0, 1.0].",
            reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
            invariant=invariant,
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise AsmError(
            f"Campo '{field_name}' fora do intervalo fechado [0.0, 1.0]: {numeric!r}.",
            reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
            invariant=invariant,
        )
    return round(numeric, 6)


def _canonical_sha256(payload: Any, *, invariant: str = "ASM-B7") -> str:
    try:
        return sha256_jcs_canonical(payload)
    except ExperimentContractError as exc:
        raise AsmError(
            f"Canonicalização JCS rejeitada em modo fail-closed: {exc}",
            reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
            invariant=invariant,
        ) from exc


@dataclass(frozen=True)
class StateCandidateAct:
    """Ato candidato (`Candidate Act`) emitido para toda decisão de estado ASM no `ActionGate`."""

    act_id: str
    decision_kind: AsmDecisionKind
    state_id: str
    goal: str
    anchor_state: str
    step_index: int
    uncertainty: float
    relevance: float
    rationale: str
    causal_parents: tuple[str, ...] = ()
    prior_state_digest: str | None = None
    proposed_state_digest: str = ""
    candidate_act_digest: str = ""

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "domain": ASM_CANDIDATE_ACT_DOMAIN,
            "schema_version": ASM_SCHEMA_VERSION,
            "act_id": self.act_id,
            "decision_kind": self.decision_kind.value,
            "state_id": self.state_id,
            "goal": self.goal,
            "anchor_state": self.anchor_state,
            "step_index": int(self.step_index),
            "uncertainty": round(float(self.uncertainty), 6),
            "relevance": round(float(self.relevance), 6),
            "rationale": self.rationale,
            "causal_parents": list(self.causal_parents),
            "prior_state_digest": self.prior_state_digest,
            "proposed_state_digest": self.proposed_state_digest,
        }

    def compute_digest(self) -> str:
        return _canonical_sha256(self.to_canonical_payload(), invariant="ASM-B7")

    def validate(self) -> None:
        _require_non_empty_text(self.act_id, field_name="act_id")
        if not isinstance(self.decision_kind, AsmDecisionKind):
            raise AsmError(
                f"decision_kind inválido: {self.decision_kind!r}.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )
        _require_non_empty_text(self.state_id, field_name="state_id")
        _require_non_empty_text(self.goal, field_name="goal")
        _require_non_empty_text(self.anchor_state, field_name="anchor_state")
        _require_non_empty_text(self.rationale, field_name="rationale")
        if (
            isinstance(self.step_index, bool)
            or not isinstance(self.step_index, int)
            or self.step_index < 0
        ):
            raise AsmError(
                f"step_index deve ser inteiro >= 0, recebido {self.step_index!r}.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )
        _require_unit_float(self.uncertainty, field_name="uncertainty", invariant="ASM-B1")
        _require_unit_float(self.relevance, field_name="relevance", invariant="ASM-B2")
        _require_non_empty_text(self.proposed_state_digest, field_name="proposed_state_digest")
        expected = self.compute_digest()
        if not self.candidate_act_digest or self.candidate_act_digest != expected:
            raise AsmError(
                "candidate_act_digest ausente ou divergente do payload canônico do StateCandidateAct.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )

    @classmethod
    def build(
        cls,
        *,
        act_id: str,
        decision_kind: AsmDecisionKind,
        state_id: str,
        goal: str,
        anchor_state: str,
        step_index: int,
        uncertainty: float,
        relevance: float,
        rationale: str,
        causal_parents: Sequence[str] = (),
        prior_state_digest: str | None = None,
        proposed_state_digest: str,
    ) -> StateCandidateAct:
        draft = cls(
            act_id=_require_non_empty_text(act_id, field_name="act_id"),
            decision_kind=decision_kind,
            state_id=_require_non_empty_text(state_id, field_name="state_id"),
            goal=_require_non_empty_text(goal, field_name="goal"),
            anchor_state=_require_non_empty_text(anchor_state, field_name="anchor_state"),
            step_index=int(step_index),
            uncertainty=_require_unit_float(uncertainty, field_name="uncertainty"),
            relevance=_require_unit_float(relevance, field_name="relevance"),
            rationale=_require_non_empty_text(rationale, field_name="rationale"),
            causal_parents=tuple(str(p) for p in causal_parents),
            prior_state_digest=prior_state_digest,
            proposed_state_digest=_require_non_empty_text(
                proposed_state_digest, field_name="proposed_state_digest"
            ),
            candidate_act_digest="",
        )
        finalized = cls(
            act_id=draft.act_id,
            decision_kind=draft.decision_kind,
            state_id=draft.state_id,
            goal=draft.goal,
            anchor_state=draft.anchor_state,
            step_index=draft.step_index,
            uncertainty=draft.uncertainty,
            relevance=draft.relevance,
            rationale=draft.rationale,
            causal_parents=draft.causal_parents,
            prior_state_digest=draft.prior_state_digest,
            proposed_state_digest=draft.proposed_state_digest,
            candidate_act_digest=draft.compute_digest(),
        )
        finalized.validate()
        return finalized


@dataclass(frozen=True)
class AsmStateEntry:
    """Entrada imutável de estado gerenciada pelo ASM na *working memory* e no `WormGraph` L3."""

    state_id: str
    content: str
    goal: str
    anchor_state: str
    status: AsmStateStatus
    uncertainty: float
    relevance: float
    created_step: int
    last_updated_step: int
    causal_parents: tuple[str, ...] = ()
    last_receipt_hash: str = ""
    retirement_receipt_hash: str | None = None
    superseded_by: str | None = None
    conflict_notes: tuple[str, ...] = ()
    state_digest: str = ""

    @property
    def is_active(self) -> bool:
        return self.status in (AsmStateStatus.ACTIVE, AsmStateStatus.UNCERTAIN_HELD)

    @property
    def is_uncertain_held(self) -> bool:
        return self.status == AsmStateStatus.UNCERTAIN_HELD

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": ASM_SCHEMA_VERSION,
            "state_id": self.state_id,
            "content": self.content,
            "goal": self.goal,
            "anchor_state": self.anchor_state,
            "status": self.status.value,
            "uncertainty": round(float(self.uncertainty), 6),
            "relevance": round(float(self.relevance), 6),
            "created_step": int(self.created_step),
            "last_updated_step": int(self.last_updated_step),
            "causal_parents": list(self.causal_parents),
            "last_receipt_hash": self.last_receipt_hash,
            "retirement_receipt_hash": self.retirement_receipt_hash,
            "superseded_by": self.superseded_by,
            "conflict_notes": list(self.conflict_notes),
        }

    def compute_digest(self) -> str:
        return _canonical_sha256(self.to_canonical_payload(), invariant="ASM-B7")


@dataclass(frozen=True)
class AsmTransitionReceipt:
    """Recibo verificável de uma decisão de estado ASM ancorada no `ActionGate` e no `WormGraph` L3."""

    candidate_act: StateCandidateAct
    action_gate_receipt_hash: str
    wormgraph_record_hash: str
    mmr_root: str
    evm_tx_hash: str
    resulting_status: AsmStateStatus
    state_entry: AsmStateEntry
    invariant_checks: Mapping[str, bool] = field(default_factory=dict)


@dataclass(frozen=True)
class AsmBenchmarkResult:
    """Resultado determinístico pass/fail de um dos 4 benchmarks de ASM (`ASM-BM1..ASM-BM4`)."""

    benchmark_id: AsmBenchmarkId
    name: str
    passed: bool
    invariants_covered: tuple[AsmBehavioralInvariant, ...]
    metrics: Mapping[str, float]
    receipt_count: int
    evidence_digest: str
    rationale: str


@dataclass(frozen=True)
class AsmClaimRegistryEntry:
    """Registro de claim verificável de benchmark ASM no Claim Registry."""

    claim_id: str
    benchmark_id: AsmBenchmarkId
    claim_statement: str
    epistemic_state: str
    passed: bool
    invariants_verified: tuple[str, ...]
    metrics: Mapping[str, float]
    evidence_digest: str
    schema_version: str = ASM_CLAIM_REGISTRY_VERSION
    entry_digest: str = ""

    def compute_digest(self) -> str:
        return _canonical_sha256(
            {
                "schema_version": self.schema_version,
                "claim_id": self.claim_id,
                "benchmark_id": self.benchmark_id.value,
                "claim_statement": self.claim_statement,
                "epistemic_state": self.epistemic_state,
                "passed": bool(self.passed),
                "invariants_verified": list(self.invariants_verified),
                "metrics": {k: round(float(v), 6) for k, v in sorted(self.metrics.items())},
                "evidence_digest": self.evidence_digest,
            },
            invariant="ASM-B7",
        )


@runtime_checkable
class AsmStateManager(Protocol):
    """Interface canônica de Autonomous State Management (ASM) acoplada ao `WormGraph` L3 e `ActionGate`."""

    def admit_state(
        self,
        *,
        state_id: str,
        content: str,
        goal: str,
        anchor_state: str,
        uncertainty: float,
        relevance: float,
        causal_parents: Sequence[str] = (),
        rationale: str = "admissão de estado na working memory",
    ) -> AsmTransitionReceipt: ...

    def retropropagate_relevance(
        self,
        *,
        source_state_id: str,
        relevance_delta: float,
        goal: str,
        anchor_state: str,
        rationale: str = "retropropagação causal de relevância",
    ) -> tuple[AsmTransitionReceipt, ...]: ...

    def retire_state(
        self,
        *,
        state_id: str,
        goal: str,
        anchor_state: str,
        rationale: str,
        allow_uncertain_override: bool = False,
    ) -> AsmTransitionReceipt: ...

    def supersede_state(
        self,
        *,
        prior_state_id: str,
        new_state_id: str,
        new_content: str,
        goal: str,
        anchor_state: str,
        uncertainty: float,
        relevance: float,
        rationale: str,
    ) -> AsmTransitionReceipt: ...

    def record_conflict(
        self,
        *,
        state_id: str,
        conflict_note: str,
        uncertainty_bump: float,
        goal: str,
        anchor_state: str,
    ) -> AsmTransitionReceipt: ...

    def active_working_memory(self) -> tuple[AsmStateEntry, ...]: ...

    def get_state(self, state_id: str) -> AsmStateEntry | None: ...

    def historical_states(self) -> tuple[AsmStateEntry, ...]: ...

    def verify_invariants(self) -> dict[AsmBehavioralInvariant, bool]: ...

    def replay_verify(self) -> bool: ...


class WormGraphAsmStateManager:
    """Implementação canônica de `AsmStateManager` acoplada ao `WormGraph` (L3) e `ActionGate`."""

    def __init__(
        self,
        *,
        action_gate: Any,
        wormgraph: Any,
        max_active_states: int = DEFAULT_MAX_ACTIVE_STATES,
        uncertainty_retention_threshold: float = DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD,
        retropropagation_decay: float = DEFAULT_RETROPROPAGATION_DECAY,
    ) -> None:
        self.action_gate = action_gate
        self.wormgraph = wormgraph
        self.max_active_states = max(1, int(max_active_states))
        self.uncertainty_retention_threshold = _require_unit_float(
            uncertainty_retention_threshold,
            field_name="uncertainty_retention_threshold",
            invariant="ASM-B1",
        )
        self.retropropagation_decay = _require_unit_float(
            retropropagation_decay,
            field_name="retropropagation_decay",
            invariant="ASM-B2",
        )

    def admit_state(
        self,
        *,
        state_id: str,
        content: str,
        goal: str,
        anchor_state: str,
        uncertainty: float,
        relevance: float,
        causal_parents: Sequence[str] = (),
        rationale: str = "admissão de estado na working memory",
    ) -> AsmTransitionReceipt:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def retropropagate_relevance(
        self,
        *,
        source_state_id: str,
        relevance_delta: float,
        goal: str,
        anchor_state: str,
        rationale: str = "retropropagação causal de relevância",
    ) -> tuple[AsmTransitionReceipt, ...]:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def retire_state(
        self,
        *,
        state_id: str,
        goal: str,
        anchor_state: str,
        rationale: str,
        allow_uncertain_override: bool = False,
    ) -> AsmTransitionReceipt:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def supersede_state(
        self,
        *,
        prior_state_id: str,
        new_state_id: str,
        new_content: str,
        goal: str,
        anchor_state: str,
        uncertainty: float,
        relevance: float,
        rationale: str,
    ) -> AsmTransitionReceipt:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def record_conflict(
        self,
        *,
        state_id: str,
        conflict_note: str,
        uncertainty_bump: float,
        goal: str,
        anchor_state: str,
    ) -> AsmTransitionReceipt:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def delete_state(self, state_id: str) -> None:
        raise AsmError(
            f"Deleção física do estado '{state_id}' é proibida (ASM-B3: aposentadoria sem deleção).",
            reason_code=REASON_REJECTED_ASM_DELETION_FORBIDDEN,
            invariant=AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT.value,
        )

    def active_working_memory(self) -> tuple[AsmStateEntry, ...]:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def get_state(self, state_id: str) -> AsmStateEntry | None:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def historical_states(self) -> tuple[AsmStateEntry, ...]:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def verify_invariants(self) -> dict[AsmBehavioralInvariant, bool]:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")

    def replay_verify(self) -> bool:
        raise NotImplementedError("ASM ainda não implementado (Commit 1: contrato).")


class AsmClaimRegistry:
    """Claim Registry determinístico para os 4 benchmarks de ASM (`ASM-BM1..ASM-BM4`)."""

    def __init__(self) -> None:
        self._entries: dict[str, AsmClaimRegistryEntry] = {}

    def register_benchmark_result(
        self,
        result: AsmBenchmarkResult,
        *,
        claim_statement: str,
    ) -> AsmClaimRegistryEntry:
        raise NotImplementedError("AsmClaimRegistry ainda não implementado (Commit 1: contrato).")

    def entries(self) -> tuple[AsmClaimRegistryEntry, ...]:
        raise NotImplementedError("AsmClaimRegistry ainda não implementado (Commit 1: contrato).")

    def verify_integrity(self) -> bool:
        raise NotImplementedError("AsmClaimRegistry ainda não implementado (Commit 1: contrato).")


def run_asm_benchmarks(
    *,
    registry: AsmClaimRegistry | None = None,
) -> tuple[tuple[AsmBenchmarkResult, ...], AsmClaimRegistry]:
    """Executa os 4 benchmarks determinísticos de ASM e registra os resultados no Claim Registry."""
    raise NotImplementedError("run_asm_benchmarks ainda não implementado (Commit 1: contrato).")


__all__ = [
    "ASM_BEHAVIORAL_INVARIANTS",
    "ASM_BENCHMARK_IDS",
    "ASM_CANDIDATE_ACT_DOMAIN",
    "ASM_CLAIM_REGISTRY_VERSION",
    "ASM_SCHEMA_VERSION",
    "DEFAULT_MAX_ACTIVE_STATES",
    "DEFAULT_RETROPROPAGATION_DECAY",
    "DEFAULT_UNCERTAINTY_RETENTION_THRESHOLD",
    "REASON_REJECTED_ASM_ACTION_GATE_VETO",
    "REASON_REJECTED_ASM_CAPACITY_ALL_UNCERTAIN",
    "REASON_REJECTED_ASM_DELETION_FORBIDDEN",
    "REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT",
    "REASON_REJECTED_ASM_MISSING_CANDIDATE_ACT",
    "REASON_REJECTED_ASM_REPLAY_MISMATCH",
    "REASON_REJECTED_ASM_UNCERTAIN_STATE_PROTECTED",
    "REASON_REJECTED_ASM_UNKNOWN_STATE",
    "AsmBehavioralInvariant",
    "AsmBenchmarkId",
    "AsmBenchmarkResult",
    "AsmClaimRegistry",
    "AsmClaimRegistryEntry",
    "AsmDecisionKind",
    "AsmError",
    "AsmStateEntry",
    "AsmStateManager",
    "AsmStateStatus",
    "AsmTransitionReceipt",
    "StateCandidateAct",
    "WormGraphAsmStateManager",
    "run_asm_benchmarks",
]
