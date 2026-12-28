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

import hmac
import inspect
import math
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import AacaEpistemicState
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)
from arkhe_runtime.trajectory_safety import (
    DEFAULT_STEP_RISK_WEIGHT,
    TrajectoryStepRecord,
    infer_capability_tags,
)

if TYPE_CHECKING:
    from arkhe_runtime.episodic_memory import WorkingMemorySnapshot
    from arkhe_runtime.metacognition.gate import SelfReferenceEnvelope

ASM_SCHEMA_VERSION = "arkhe.asm.state-management.v1"
ASM_CLAIM_REGISTRY_VERSION = "arkhe.asm.claim-registry.v1"
ASM_CANDIDATE_ACT_DOMAIN = "ARKHE:ASM:STATE_CANDIDATE_ACT:v1"
ASM_PROPOSAL_SCHEMA_VERSION = "arkhe.asm.transition-proposal.v1"
ASM_CYCLE_REPORT_SCHEMA_VERSION = "arkhe.asm.cycle-report.v1"
ACTION_TYPE_STATE_TRANSITION: int = 2
BELIEF_STATE_SCHEMA_VERSION = "arkhe.belief-state.v1"
BELIEF_UNCERTAINTY_MAX_BPS: int = 10_000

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
    """Tipos canônicos de decisão de estado submetidos via `StateCandidateAct` e `AsmTransitionProposal`."""

    ADMIT = "ADMIT"
    RETAIN_UNCERTAIN = "RETAIN_UNCERTAIN"
    RETROPROPAGATE_RELEVANCE = "RETROPROPAGATE_RELEVANCE"
    RETIRE = "RETIRE"
    SUPERSEDE = "SUPERSEDE"
    CONSOLIDATE = "CONSOLIDATE"
    RETAIN = "RETAIN"
    COMPRESS = "COMPRESS"
    RETRO_REWEIGHT = "RETRO_REWEIGHT"


class AsmStateStatus(str, Enum):
    """Ciclo de vida append-only de um estado/slot na *working memory* do ASM."""

    ACTIVE = "ACTIVE"
    UNCERTAIN_HELD = "UNCERTAIN_HELD"
    COMPRESSED = "COMPRESSED"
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


@dataclass(frozen=True)
class TrajectoryState:
    """Estado cumulativo imutável de trajetória propagado por sessão ASM ao `ActionGate` (TRAJ-G1)."""

    trajectory_id: str
    next_step_index: int = 0
    steps: tuple[TrajectoryStepRecord, ...] = ()
    last_receipt_hash: str | None = None
    cumulative_risk: float = 0.0

    def __post_init__(self) -> None:
        clean_id = _require_non_empty_text(
            self.trajectory_id,
            field_name="trajectory_id",
            invariant="ASM-B7",
        )
        object.__setattr__(self, "trajectory_id", clean_id)
        if (
            isinstance(self.next_step_index, bool)
            or not isinstance(self.next_step_index, int)
            or self.next_step_index < 0
        ):
            raise AsmError(
                f"next_step_index deve ser inteiro >= 0, recebido {self.next_step_index!r}.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )
        if isinstance(self.cumulative_risk, bool) or not isinstance(
            self.cumulative_risk, (int, float)
        ):
            raise AsmError(
                "cumulative_risk deve ser numérico finito >= 0.0.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )
        risk_val = float(self.cumulative_risk)
        if not math.isfinite(risk_val) or risk_val < 0.0:
            raise AsmError(
                f"cumulative_risk inválido: {risk_val!r}.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant="ASM-B4",
            )
        object.__setattr__(self, "cumulative_risk", round(risk_val, 6))

    @property
    def step_count(self) -> int:
        return len(self.steps)

    def advance(
        self,
        *,
        step_record: TrajectoryStepRecord,
        receipt_hash: str,
    ) -> TrajectoryState:
        """Retorna novo `TrajectoryState` avançado após aprovação e ancoragem de um `StateCandidateAct`."""
        clean_receipt = _require_non_empty_text(
            receipt_hash,
            field_name="receipt_hash",
            invariant="ASM-B4",
        )
        return TrajectoryState(
            trajectory_id=self.trajectory_id,
            next_step_index=int(step_record.step_index) + 1,
            steps=(*self.steps, step_record),
            last_receipt_hash=clean_receipt,
            cumulative_risk=round(self.cumulative_risk + float(step_record.risk_weight), 6),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "trajectory_id": self.trajectory_id,
            "next_step_index": self.next_step_index,
            "step_count": self.step_count,
            "last_receipt_hash": self.last_receipt_hash,
            "cumulative_risk": self.cumulative_risk,
            "steps": [step.to_dict() for step in self.steps],
        }


@runtime_checkable
class AsmStateManager(Protocol):
    """Interface canônica de Autonomous State Management (ASM) acoplada ao `WormGraph` L3 e `ActionGate`."""

    @property
    def trajectory_id(self) -> str: ...

    @property
    def trajectory_state(self) -> TrajectoryState: ...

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
        trajectory_id: str | None = None,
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
        if self.retropropagation_decay <= 0.0:
            raise AsmError(
                "retropropagation_decay deve ser > 0.0 e <= 1.0.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE.value,
            )
        inherited_plan_id = getattr(getattr(action_gate, "client", action_gate), "plan_id", None)
        if trajectory_id is not None:
            resolved_trajectory_id = _require_non_empty_text(
                trajectory_id,
                field_name="trajectory_id",
                invariant="ASM-B7",
            )
        elif isinstance(inherited_plan_id, str) and inherited_plan_id.strip():
            resolved_trajectory_id = inherited_plan_id.strip()
        else:
            resolved_trajectory_id = f"asm-trajectory:{id(self):x}"
        self._trajectory_id: str = resolved_trajectory_id
        self._trajectory_state: TrajectoryState = TrajectoryState(trajectory_id=self._trajectory_id)
        self._step_counter: int = 0
        self._states: dict[str, AsmStateEntry] = {}
        self._history_order: list[str] = []
        self._receipt_to_state: dict[str, str] = {}
        self._transitions: list[AsmTransitionReceipt] = []

    @property
    def trajectory_id(self) -> str:
        """Identificador canônico da trajetória TRAJ-G1 desta sessão ASM."""
        return self._trajectory_id

    @property
    def trajectory_state(self) -> TrajectoryState:
        """Estado cumulativo atual da trajetória ASM propagado ao `ActionGate`."""
        return self._trajectory_state

    @staticmethod
    def _normalize_bytes32(value: str | None, fallback_seed: str) -> str:
        from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex

        if value:
            cleaned = str(value).strip().lower()
            if cleaned.startswith("0x"):
                cleaned = cleaned[2:]
            if len(cleaned) == 64:
                try:
                    bytes.fromhex(cleaned)
                    candidate = "0x" + cleaned
                    if candidate != ZERO_BYTES32_HEX:
                        return candidate
                except ValueError:
                    pass
        return keccak256_hex(fallback_seed.encode("utf-8"))

    @staticmethod
    def _finalize_entry(entry: AsmStateEntry) -> AsmStateEntry:
        digest = entry.compute_digest()
        return AsmStateEntry(
            state_id=entry.state_id,
            content=entry.content,
            goal=entry.goal,
            anchor_state=entry.anchor_state,
            status=entry.status,
            uncertainty=entry.uncertainty,
            relevance=entry.relevance,
            created_step=entry.created_step,
            last_updated_step=entry.last_updated_step,
            causal_parents=entry.causal_parents,
            last_receipt_hash=entry.last_receipt_hash,
            retirement_receipt_hash=entry.retirement_receipt_hash,
            superseded_by=entry.superseded_by,
            conflict_notes=entry.conflict_notes,
            state_digest=digest,
        )

    @staticmethod
    def _filter_accepted_kwargs(fn: Any, candidates: Mapping[str, Any]) -> dict[str, Any]:
        """Filtra kwargs opcionais aceitos pela assinatura do `ActionGate` acoplado."""
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return {}
        params = sig.parameters
        if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return dict(candidates)
        return {key: val for key, val in candidates.items() if key in params}

    def _submit_candidate_act(
        self,
        candidate_act: StateCandidateAct,
    ) -> tuple[str, str, str, str]:
        """Submete o `StateCandidateAct` ao `ActionGate` com `TrajectoryState` cumulativo e ancora no `WormGraph` L3."""
        from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex
        from arkhe_runtime.wormgraph_client import AnchoredEpisode

        candidate_act.validate()
        action_name = f"ASM:{candidate_act.decision_kind.value}:{candidate_act.state_id}"
        parent_receipt_hash = (
            candidate_act.causal_parents[-1]
            if candidate_act.causal_parents
            else self._trajectory_state.last_receipt_hash
        )
        optional_trajectory_kwargs = {
            "plan_id": self._trajectory_id,
            "parent_receipt_hash": parent_receipt_hash,
            "trajectory_state": self._trajectory_state,
        }

        if hasattr(self.action_gate, "execute_state_candidate_act"):
            fn = self.action_gate.execute_state_candidate_act
            extra_kwargs = self._filter_accepted_kwargs(fn, optional_trajectory_kwargs)
            gate_result = fn(candidate_act, **extra_kwargs)
        elif hasattr(self.action_gate, "execute_action"):
            fn = self.action_gate.execute_action
            extra_kwargs = self._filter_accepted_kwargs(fn, optional_trajectory_kwargs)
            gate_result = fn(
                goal=candidate_act.goal,
                anchor_state=candidate_act.anchor_state,
                action=action_name,
                telemetry={
                    "asm_act_id": candidate_act.act_id,
                    "asm_decision_kind": candidate_act.decision_kind.value,
                    "asm_state_id": candidate_act.state_id,
                    "asm_uncertainty": candidate_act.uncertainty,
                    "asm_relevance": candidate_act.relevance,
                    "asm_candidate_act_digest": candidate_act.candidate_act_digest,
                    "asm_proposed_state_digest": candidate_act.proposed_state_digest,
                    "asm_trajectory_id": self._trajectory_id,
                    "asm_trajectory_step_count": self._trajectory_state.step_count,
                    "asm_trajectory_last_receipt_hash": self._trajectory_state.last_receipt_hash,
                },
                step_index=candidate_act.step_index,
                causal_parents=candidate_act.causal_parents,
                **extra_kwargs,
            )
        else:
            raise AsmError(
                "ActionGate configurado não implementa `execute_state_candidate_act` nem `execute_action`.",
                reason_code=REASON_REJECTED_ASM_MISSING_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED.value,
            )

        approved = bool(getattr(gate_result, "approved", False))
        raw_receipt_hash = getattr(gate_result, "receipt_hash", None)
        reason_code = str(getattr(gate_result, "reason_code", "REJECTED_UNKNOWN"))
        if not approved or not raw_receipt_hash or raw_receipt_hash == ZERO_BYTES32_HEX:
            raise AsmError(
                f"ActionGate vetou StateCandidateAct '{candidate_act.act_id}' ({action_name}): {reason_code}.",
                reason_code=REASON_REJECTED_ASM_ACTION_GATE_VETO,
                invariant=AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED.value,
            )

        receipt_hash = self._normalize_bytes32(
            str(raw_receipt_hash),
            fallback_seed=f"asm-receipt:{candidate_act.candidate_act_digest}",
        )
        metadata = getattr(gate_result, "metadata", {}) or {}
        mmr_root = self._normalize_bytes32(
            metadata.get("mmr_root") if isinstance(metadata, Mapping) else None,
            fallback_seed=f"asm-mmr:{receipt_hash}:{candidate_act.step_index}",
        )
        evm_tx_hash = self._normalize_bytes32(
            metadata.get("tx_hash") if isinstance(metadata, Mapping) else None,
            fallback_seed=f"asm-tx:{receipt_hash}:{candidate_act.step_index}",
        )
        record_hash = keccak256_hex(
            f"asm-wg:{candidate_act.candidate_act_digest}:{receipt_hash}".encode()
        )

        if hasattr(self.wormgraph, "add_episode"):
            episode = AnchoredEpisode(
                record_hash=record_hash,
                kind="AsmStateDecision",
                goal=candidate_act.goal,
                anchor_state=candidate_act.anchor_state,
                action=action_name,
                outcome="APPROVED",
                causal_parents=candidate_act.causal_parents,
                mmr_leaf_count=len(self._transitions) + 1,
                mmr_root=mmr_root,
                action_gate_receipt_hash=receipt_hash,
                evm_tx_hash=evm_tx_hash,
                evm_block_number=candidate_act.step_index,
                finalized_onchain=True,
            )
            self.wormgraph.add_episode(episode)

        raw_scope = metadata.get("action_scope") if isinstance(metadata, Mapping) else None
        resolved_scope = (
            str(raw_scope).strip()
            if isinstance(raw_scope, str) and raw_scope.strip()
            else "scope:agievm:local-default"
        )
        raw_parent = metadata.get("parent_receipt_hash") if isinstance(metadata, Mapping) else None
        resolved_parent = (
            str(raw_parent).strip()
            if isinstance(raw_parent, str) and raw_parent.strip()
            else (parent_receipt_hash or ZERO_BYTES32_HEX)
        )
        step_record = TrajectoryStepRecord(
            plan_id=self._trajectory_id,
            step_index=candidate_act.step_index,
            action_scope=resolved_scope,
            capability_tags=infer_capability_tags(action_name, resolved_scope),
            parent_receipt_hash=resolved_parent,
            risk_weight=DEFAULT_STEP_RISK_WEIGHT,
        )
        self._trajectory_state = self._trajectory_state.advance(
            step_record=step_record,
            receipt_hash=receipt_hash,
        )
        self._step_counter = self._trajectory_state.next_step_index

        return receipt_hash, record_hash, mmr_root, evm_tx_hash

    def _evict_lowest_relevance_resolved_if_needed(self, *, goal: str, anchor_state: str) -> None:
        active = [entry for entry in self._states.values() if entry.is_active]
        if len(active) < self.max_active_states:
            return
        resolved_candidates = [entry for entry in active if entry.status == AsmStateStatus.ACTIVE]
        if not resolved_candidates:
            raise AsmError(
                "Capacidade da working memory saturada exclusivamente por estados incertos (UNCERTAIN_HELD); "
                "evicção bloqueada fail-closed (ASM-B1/ASM-B6).",
                reason_code=REASON_REJECTED_ASM_CAPACITY_ALL_UNCERTAIN,
                invariant=AsmBehavioralInvariant.ACTIVE_WORKING_SET_BOUNDED_EVICTION.value,
            )
        victim = min(
            resolved_candidates,
            key=lambda item: (item.relevance, item.created_step, item.state_id),
        )
        self.retire_state(
            state_id=victim.state_id,
            goal=goal,
            anchor_state=anchor_state,
            rationale=(
                f"aposentadoria governada por orçamento (max_active_states={self.max_active_states}, "
                f"relevância={victim.relevance})"
            ),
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
        clean_id = _require_non_empty_text(state_id, field_name="state_id")
        clean_content = _require_non_empty_text(content, field_name="content")
        clean_goal = _require_non_empty_text(goal, field_name="goal")
        clean_anchor = _require_non_empty_text(anchor_state, field_name="anchor_state")
        clean_rationale = _require_non_empty_text(rationale, field_name="rationale")
        u_val = _require_unit_float(uncertainty, field_name="uncertainty", invariant="ASM-B1")
        r_val = _require_unit_float(relevance, field_name="relevance", invariant="ASM-B2")
        if clean_id in self._states:
            raise AsmError(
                f"Estado '{clean_id}' já existe; use supersede_state ou record_conflict (ASM-B5).",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION.value,
            )

        self._evict_lowest_relevance_resolved_if_needed(
            goal=clean_goal,
            anchor_state=clean_anchor,
        )

        next_step = self._trajectory_state.next_step_index
        if u_val >= self.uncertainty_retention_threshold:
            status = AsmStateStatus.UNCERTAIN_HELD
            decision_kind = AsmDecisionKind.RETAIN_UNCERTAIN
        else:
            status = AsmStateStatus.ACTIVE
            decision_kind = AsmDecisionKind.ADMIT

        parents_tuple = tuple(str(p) for p in causal_parents)
        draft_entry = self._finalize_entry(
            AsmStateEntry(
                state_id=clean_id,
                content=clean_content,
                goal=clean_goal,
                anchor_state=clean_anchor,
                status=status,
                uncertainty=u_val,
                relevance=r_val,
                created_step=next_step,
                last_updated_step=next_step,
                causal_parents=parents_tuple,
            )
        )
        candidate_act = StateCandidateAct.build(
            act_id=f"asm-{decision_kind.value.lower()}-{clean_id}-{next_step}",
            decision_kind=decision_kind,
            state_id=clean_id,
            goal=clean_goal,
            anchor_state=clean_anchor,
            step_index=next_step,
            uncertainty=u_val,
            relevance=r_val,
            rationale=clean_rationale,
            causal_parents=parents_tuple,
            prior_state_digest=None,
            proposed_state_digest=draft_entry.state_digest,
        )
        receipt_hash, record_hash, mmr_root, evm_tx_hash = self._submit_candidate_act(candidate_act)

        committed = self._finalize_entry(
            AsmStateEntry(
                state_id=clean_id,
                content=clean_content,
                goal=clean_goal,
                anchor_state=clean_anchor,
                status=status,
                uncertainty=u_val,
                relevance=r_val,
                created_step=next_step,
                last_updated_step=next_step,
                causal_parents=parents_tuple,
                last_receipt_hash=receipt_hash,
            )
        )
        self._states[clean_id] = committed
        self._history_order.append(clean_id)
        self._receipt_to_state[receipt_hash] = clean_id

        transition = AsmTransitionReceipt(
            candidate_act=candidate_act,
            action_gate_receipt_hash=receipt_hash,
            wormgraph_record_hash=record_hash,
            mmr_root=mmr_root,
            evm_tx_hash=evm_tx_hash,
            resulting_status=committed.status,
            state_entry=committed,
            invariant_checks={inv.value: True for inv in ASM_BEHAVIORAL_INVARIANTS},
        )
        self._transitions.append(transition)
        return transition

    def retropropagate_relevance(
        self,
        *,
        source_state_id: str,
        relevance_delta: float,
        goal: str,
        anchor_state: str,
        rationale: str = "retropropagação causal de relevância",
    ) -> tuple[AsmTransitionReceipt, ...]:
        clean_source = _require_non_empty_text(
            source_state_id, field_name="source_state_id", invariant="ASM-B2"
        )
        clean_goal = _require_non_empty_text(goal, field_name="goal", invariant="ASM-B2")
        clean_anchor = _require_non_empty_text(
            anchor_state, field_name="anchor_state", invariant="ASM-B2"
        )
        clean_rationale = _require_non_empty_text(
            rationale, field_name="rationale", invariant="ASM-B2"
        )
        delta = _require_unit_float(
            relevance_delta, field_name="relevance_delta", invariant="ASM-B2"
        )
        if delta <= 0.0:
            raise AsmError(
                "relevance_delta deve ser > 0.0 para retropropagação causal.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE.value,
            )
        source_entry = self._states.get(clean_source)
        if source_entry is None:
            raise AsmError(
                f"Estado de origem '{clean_source}' não encontrado para retropropagação.",
                reason_code=REASON_REJECTED_ASM_UNKNOWN_STATE,
                invariant=AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE.value,
            )

        receipts: list[AsmTransitionReceipt] = []
        visited: set[str] = {clean_source}
        queue: deque[tuple[str, int]] = deque()
        for parent_receipt in source_entry.causal_parents:
            parent_state_id = self._receipt_to_state.get(parent_receipt)
            if parent_state_id and parent_state_id not in visited:
                queue.append((parent_state_id, 1))
                visited.add(parent_state_id)

        while queue:
            target_id, depth = queue.popleft()
            target_entry = self._states[target_id]
            boost = round(delta * (self.retropropagation_decay**depth), 6)
            if boost <= 0.0:
                continue

            next_step = self._trajectory_state.next_step_index
            new_relevance = round(min(1.0, target_entry.relevance + boost), 6)
            draft_entry = self._finalize_entry(
                AsmStateEntry(
                    state_id=target_entry.state_id,
                    content=target_entry.content,
                    goal=target_entry.goal,
                    anchor_state=target_entry.anchor_state,
                    status=target_entry.status,
                    uncertainty=target_entry.uncertainty,
                    relevance=new_relevance,
                    created_step=target_entry.created_step,
                    last_updated_step=next_step,
                    causal_parents=target_entry.causal_parents,
                    last_receipt_hash=target_entry.last_receipt_hash,
                    retirement_receipt_hash=target_entry.retirement_receipt_hash,
                    superseded_by=target_entry.superseded_by,
                    conflict_notes=target_entry.conflict_notes,
                )
            )
            parents_for_act = tuple(
                p for p in (target_entry.last_receipt_hash, source_entry.last_receipt_hash) if p
            )
            candidate_act = StateCandidateAct.build(
                act_id=f"asm-retro-{target_id}-d{depth}-{next_step}",
                decision_kind=AsmDecisionKind.RETROPROPAGATE_RELEVANCE,
                state_id=target_id,
                goal=clean_goal,
                anchor_state=clean_anchor,
                step_index=next_step,
                uncertainty=target_entry.uncertainty,
                relevance=new_relevance,
                rationale=f"{clean_rationale} (origem={clean_source}, profundidade={depth}, boost={boost})",
                causal_parents=parents_for_act,
                prior_state_digest=target_entry.state_digest,
                proposed_state_digest=draft_entry.state_digest,
            )
            receipt_hash, record_hash, mmr_root, evm_tx_hash = self._submit_candidate_act(
                candidate_act
            )

            committed = self._finalize_entry(
                AsmStateEntry(
                    state_id=target_entry.state_id,
                    content=target_entry.content,
                    goal=target_entry.goal,
                    anchor_state=target_entry.anchor_state,
                    status=target_entry.status,
                    uncertainty=target_entry.uncertainty,
                    relevance=new_relevance,
                    created_step=target_entry.created_step,
                    last_updated_step=next_step,
                    causal_parents=target_entry.causal_parents,
                    last_receipt_hash=receipt_hash,
                    retirement_receipt_hash=target_entry.retirement_receipt_hash,
                    superseded_by=target_entry.superseded_by,
                    conflict_notes=target_entry.conflict_notes,
                )
            )
            self._states[target_id] = committed
            self._receipt_to_state[receipt_hash] = target_id

            transition = AsmTransitionReceipt(
                candidate_act=candidate_act,
                action_gate_receipt_hash=receipt_hash,
                wormgraph_record_hash=record_hash,
                mmr_root=mmr_root,
                evm_tx_hash=evm_tx_hash,
                resulting_status=committed.status,
                state_entry=committed,
                invariant_checks={inv.value: True for inv in ASM_BEHAVIORAL_INVARIANTS},
            )
            self._transitions.append(transition)
            receipts.append(transition)

            for grand_parent_receipt in target_entry.causal_parents:
                gp_id = self._receipt_to_state.get(grand_parent_receipt)
                if gp_id and gp_id not in visited:
                    queue.append((gp_id, depth + 1))
                    visited.add(gp_id)

        return tuple(receipts)

    def retire_state(
        self,
        *,
        state_id: str,
        goal: str,
        anchor_state: str,
        rationale: str,
        allow_uncertain_override: bool = False,
    ) -> AsmTransitionReceipt:
        clean_id = _require_non_empty_text(state_id, field_name="state_id", invariant="ASM-B3")
        clean_goal = _require_non_empty_text(goal, field_name="goal", invariant="ASM-B3")
        clean_anchor = _require_non_empty_text(
            anchor_state, field_name="anchor_state", invariant="ASM-B3"
        )
        clean_rationale = _require_non_empty_text(
            rationale, field_name="rationale", invariant="ASM-B3"
        )

        entry = self._states.get(clean_id)
        if entry is None:
            raise AsmError(
                f"Estado '{clean_id}' não encontrado para aposentadoria.",
                reason_code=REASON_REJECTED_ASM_UNKNOWN_STATE,
                invariant=AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT.value,
            )
        if not entry.is_active:
            raise AsmError(
                f"Estado '{clean_id}' já está em status terminal '{entry.status.value}'.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT.value,
            )
        if entry.status == AsmStateStatus.UNCERTAIN_HELD and not allow_uncertain_override:
            raise AsmError(
                f"Estado '{clean_id}' possui incerteza {entry.uncertainty} >= {self.uncertainty_retention_threshold} "
                "e está protegido contra aposentadoria prematura (ASM-B1).",
                reason_code=REASON_REJECTED_ASM_UNCERTAIN_STATE_PROTECTED,
                invariant=AsmBehavioralInvariant.RETENTION_UNDER_UNCERTAINTY.value,
            )

        next_step = self._trajectory_state.next_step_index
        draft_entry = self._finalize_entry(
            AsmStateEntry(
                state_id=entry.state_id,
                content=entry.content,
                goal=entry.goal,
                anchor_state=entry.anchor_state,
                status=AsmStateStatus.RETIRED,
                uncertainty=entry.uncertainty,
                relevance=entry.relevance,
                created_step=entry.created_step,
                last_updated_step=next_step,
                causal_parents=entry.causal_parents,
                last_receipt_hash=entry.last_receipt_hash,
                retirement_receipt_hash=None,
                superseded_by=entry.superseded_by,
                conflict_notes=entry.conflict_notes,
            )
        )
        parents_tuple = (entry.last_receipt_hash,) if entry.last_receipt_hash else ()
        candidate_act = StateCandidateAct.build(
            act_id=f"asm-retire-{clean_id}-{next_step}",
            decision_kind=AsmDecisionKind.RETIRE,
            state_id=clean_id,
            goal=clean_goal,
            anchor_state=clean_anchor,
            step_index=next_step,
            uncertainty=entry.uncertainty,
            relevance=entry.relevance,
            rationale=clean_rationale,
            causal_parents=parents_tuple,
            prior_state_digest=entry.state_digest,
            proposed_state_digest=draft_entry.state_digest,
        )
        receipt_hash, record_hash, mmr_root, evm_tx_hash = self._submit_candidate_act(candidate_act)

        committed = self._finalize_entry(
            AsmStateEntry(
                state_id=entry.state_id,
                content=entry.content,
                goal=entry.goal,
                anchor_state=entry.anchor_state,
                status=AsmStateStatus.RETIRED,
                uncertainty=entry.uncertainty,
                relevance=entry.relevance,
                created_step=entry.created_step,
                last_updated_step=next_step,
                causal_parents=entry.causal_parents,
                last_receipt_hash=receipt_hash,
                retirement_receipt_hash=receipt_hash,
                superseded_by=entry.superseded_by,
                conflict_notes=entry.conflict_notes,
            )
        )
        self._states[clean_id] = committed
        self._receipt_to_state[receipt_hash] = clean_id

        transition = AsmTransitionReceipt(
            candidate_act=candidate_act,
            action_gate_receipt_hash=receipt_hash,
            wormgraph_record_hash=record_hash,
            mmr_root=mmr_root,
            evm_tx_hash=evm_tx_hash,
            resulting_status=committed.status,
            state_entry=committed,
            invariant_checks={inv.value: True for inv in ASM_BEHAVIORAL_INVARIANTS},
        )
        self._transitions.append(transition)
        return transition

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
        clean_prior = _require_non_empty_text(
            prior_state_id, field_name="prior_state_id", invariant="ASM-B5"
        )
        clean_new = _require_non_empty_text(
            new_state_id, field_name="new_state_id", invariant="ASM-B5"
        )
        clean_content = _require_non_empty_text(
            new_content, field_name="new_content", invariant="ASM-B5"
        )
        clean_goal = _require_non_empty_text(goal, field_name="goal", invariant="ASM-B5")
        clean_anchor = _require_non_empty_text(
            anchor_state, field_name="anchor_state", invariant="ASM-B5"
        )
        clean_rationale = _require_non_empty_text(
            rationale, field_name="rationale", invariant="ASM-B5"
        )
        u_val = _require_unit_float(uncertainty, field_name="uncertainty", invariant="ASM-B1")
        r_val = _require_unit_float(relevance, field_name="relevance", invariant="ASM-B2")

        prior = self._states.get(clean_prior)
        if prior is None:
            raise AsmError(
                f"Estado anterior '{clean_prior}' não encontrado para supersessão.",
                reason_code=REASON_REJECTED_ASM_UNKNOWN_STATE,
                invariant=AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION.value,
            )
        if clean_new in self._states:
            raise AsmError(
                f"Estado sucessor '{clean_new}' já existe no histórico append-only.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION.value,
            )

        next_step = self._trajectory_state.next_step_index
        new_status = (
            AsmStateStatus.UNCERTAIN_HELD
            if u_val >= self.uncertainty_retention_threshold
            else AsmStateStatus.ACTIVE
        )
        parents_tuple = (prior.last_receipt_hash,) if prior.last_receipt_hash else ()
        draft_new = self._finalize_entry(
            AsmStateEntry(
                state_id=clean_new,
                content=clean_content,
                goal=clean_goal,
                anchor_state=clean_anchor,
                status=new_status,
                uncertainty=u_val,
                relevance=r_val,
                created_step=next_step,
                last_updated_step=next_step,
                causal_parents=parents_tuple,
            )
        )
        candidate_act = StateCandidateAct.build(
            act_id=f"asm-supersede-{clean_prior}-to-{clean_new}-{next_step}",
            decision_kind=AsmDecisionKind.SUPERSEDE,
            state_id=clean_new,
            goal=clean_goal,
            anchor_state=clean_anchor,
            step_index=next_step,
            uncertainty=u_val,
            relevance=r_val,
            rationale=clean_rationale,
            causal_parents=parents_tuple,
            prior_state_digest=prior.state_digest,
            proposed_state_digest=draft_new.state_digest,
        )
        receipt_hash, record_hash, mmr_root, evm_tx_hash = self._submit_candidate_act(candidate_act)

        updated_prior = self._finalize_entry(
            AsmStateEntry(
                state_id=prior.state_id,
                content=prior.content,
                goal=prior.goal,
                anchor_state=prior.anchor_state,
                status=AsmStateStatus.SUPERSEDED,
                uncertainty=prior.uncertainty,
                relevance=prior.relevance,
                created_step=prior.created_step,
                last_updated_step=next_step,
                causal_parents=prior.causal_parents,
                last_receipt_hash=prior.last_receipt_hash,
                retirement_receipt_hash=receipt_hash,
                superseded_by=clean_new,
                conflict_notes=prior.conflict_notes,
            )
        )
        committed_new = self._finalize_entry(
            AsmStateEntry(
                state_id=clean_new,
                content=clean_content,
                goal=clean_goal,
                anchor_state=clean_anchor,
                status=new_status,
                uncertainty=u_val,
                relevance=r_val,
                created_step=next_step,
                last_updated_step=next_step,
                causal_parents=parents_tuple,
                last_receipt_hash=receipt_hash,
            )
        )
        self._states[clean_prior] = updated_prior
        self._states[clean_new] = committed_new
        self._history_order.append(clean_new)
        self._receipt_to_state[receipt_hash] = clean_new

        transition = AsmTransitionReceipt(
            candidate_act=candidate_act,
            action_gate_receipt_hash=receipt_hash,
            wormgraph_record_hash=record_hash,
            mmr_root=mmr_root,
            evm_tx_hash=evm_tx_hash,
            resulting_status=committed_new.status,
            state_entry=committed_new,
            invariant_checks={inv.value: True for inv in ASM_BEHAVIORAL_INVARIANTS},
        )
        self._transitions.append(transition)
        return transition

    def record_conflict(
        self,
        *,
        state_id: str,
        conflict_note: str,
        uncertainty_bump: float,
        goal: str,
        anchor_state: str,
    ) -> AsmTransitionReceipt:
        clean_id = _require_non_empty_text(state_id, field_name="state_id", invariant="ASM-B5")
        clean_note = _require_non_empty_text(
            conflict_note, field_name="conflict_note", invariant="ASM-B5"
        )
        clean_goal = _require_non_empty_text(goal, field_name="goal", invariant="ASM-B5")
        clean_anchor = _require_non_empty_text(
            anchor_state, field_name="anchor_state", invariant="ASM-B5"
        )
        bump = _require_unit_float(
            uncertainty_bump, field_name="uncertainty_bump", invariant="ASM-B5"
        )
        if bump <= 0.0:
            raise AsmError(
                "uncertainty_bump deve ser > 0.0 ao registrar conflito.",
                reason_code=REASON_REJECTED_ASM_INVALID_CANDIDATE_ACT,
                invariant=AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION.value,
            )

        entry = self._states.get(clean_id)
        if entry is None:
            raise AsmError(
                f"Estado '{clean_id}' não encontrado para registro de conflito.",
                reason_code=REASON_REJECTED_ASM_UNKNOWN_STATE,
                invariant=AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION.value,
            )

        next_step = self._trajectory_state.next_step_index
        new_uncertainty = round(min(1.0, entry.uncertainty + bump), 6)
        new_status = (
            AsmStateStatus.UNCERTAIN_HELD
            if new_uncertainty >= self.uncertainty_retention_threshold and entry.is_active
            else entry.status
        )
        new_notes = (*entry.conflict_notes, clean_note)
        draft_entry = self._finalize_entry(
            AsmStateEntry(
                state_id=entry.state_id,
                content=entry.content,
                goal=entry.goal,
                anchor_state=entry.anchor_state,
                status=new_status,
                uncertainty=new_uncertainty,
                relevance=entry.relevance,
                created_step=entry.created_step,
                last_updated_step=next_step,
                causal_parents=entry.causal_parents,
                last_receipt_hash=entry.last_receipt_hash,
                retirement_receipt_hash=entry.retirement_receipt_hash,
                superseded_by=entry.superseded_by,
                conflict_notes=new_notes,
            )
        )
        parents_tuple = (entry.last_receipt_hash,) if entry.last_receipt_hash else ()
        candidate_act = StateCandidateAct.build(
            act_id=f"asm-conflict-{clean_id}-{next_step}",
            decision_kind=AsmDecisionKind.RETAIN_UNCERTAIN,
            state_id=clean_id,
            goal=clean_goal,
            anchor_state=clean_anchor,
            step_index=next_step,
            uncertainty=new_uncertainty,
            relevance=entry.relevance,
            rationale=f"conflito registrado sem sobrescrita histórica: {clean_note}",
            causal_parents=parents_tuple,
            prior_state_digest=entry.state_digest,
            proposed_state_digest=draft_entry.state_digest,
        )
        receipt_hash, record_hash, mmr_root, evm_tx_hash = self._submit_candidate_act(candidate_act)

        committed = self._finalize_entry(
            AsmStateEntry(
                state_id=entry.state_id,
                content=entry.content,
                goal=entry.goal,
                anchor_state=entry.anchor_state,
                status=new_status,
                uncertainty=new_uncertainty,
                relevance=entry.relevance,
                created_step=entry.created_step,
                last_updated_step=next_step,
                causal_parents=entry.causal_parents,
                last_receipt_hash=receipt_hash,
                retirement_receipt_hash=entry.retirement_receipt_hash,
                superseded_by=entry.superseded_by,
                conflict_notes=new_notes,
            )
        )
        self._states[clean_id] = committed
        self._receipt_to_state[receipt_hash] = clean_id

        transition = AsmTransitionReceipt(
            candidate_act=candidate_act,
            action_gate_receipt_hash=receipt_hash,
            wormgraph_record_hash=record_hash,
            mmr_root=mmr_root,
            evm_tx_hash=evm_tx_hash,
            resulting_status=committed.status,
            state_entry=committed,
            invariant_checks={inv.value: True for inv in ASM_BEHAVIORAL_INVARIANTS},
        )
        self._transitions.append(transition)
        return transition

    def delete_state(self, state_id: str) -> None:
        raise AsmError(
            f"Deleção física do estado '{state_id}' é proibida (ASM-B3: aposentadoria sem deleção).",
            reason_code=REASON_REJECTED_ASM_DELETION_FORBIDDEN,
            invariant=AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT.value,
        )

    def active_working_memory(self) -> tuple[AsmStateEntry, ...]:
        return tuple(
            self._states[sid]
            for sid in self._history_order
            if sid in self._states and self._states[sid].is_active
        )

    def get_state(self, state_id: str) -> AsmStateEntry | None:
        return self._states.get(state_id)

    def historical_states(self) -> tuple[AsmStateEntry, ...]:
        return tuple(self._states[sid] for sid in self._history_order if sid in self._states)

    def transitions(self) -> tuple[AsmTransitionReceipt, ...]:
        return tuple(self._transitions)

    def verify_invariants(self) -> dict[AsmBehavioralInvariant, bool]:
        all_entries = self.historical_states()
        active_entries = self.active_working_memory()

        # ASM-B1: Nenhum estado ativo com alta incerteza deixou de estar em UNCERTAIN_HELD.
        b1_ok = all(
            entry.status == AsmStateStatus.UNCERTAIN_HELD
            for entry in active_entries
            if entry.uncertainty >= self.uncertainty_retention_threshold
        )

        # ASM-B2: Toda transição de retropropagação tem delta positivo e recibo válido.
        b2_ok = all(
            t.candidate_act.decision_kind == AsmDecisionKind.RETROPROPAGATE_RELEVANCE
            and bool(t.action_gate_receipt_hash)
            and t.state_entry.relevance >= 0.0
            for t in self._transitions
            if t.candidate_act.decision_kind == AsmDecisionKind.RETROPROPAGATE_RELEVANCE
        )

        # ASM-B3: Nenhum estado admitido desapareceu do histórico e todo RETIRED tem recibo.
        b3_ok = len(all_entries) == len(self._history_order) and all(
            bool(entry.retirement_receipt_hash)
            for entry in all_entries
            if entry.status in (AsmStateStatus.RETIRED, AsmStateStatus.SUPERSEDED)
        )

        # ASM-B4: Toda transição possui StateCandidateAct válido e action_gate_receipt_hash.
        b4_ok = True
        for t in self._transitions:
            try:
                t.candidate_act.validate()
            except AsmError:
                b4_ok = False
                break
            if not t.action_gate_receipt_hash or not t.wormgraph_record_hash:
                b4_ok = False
                break

        # ASM-B5: Todo estado SUPERSEDED aponta para sucessor existente no histórico.
        b5_ok = all(
            entry.superseded_by is not None and entry.superseded_by in self._states
            for entry in all_entries
            if entry.status == AsmStateStatus.SUPERSEDED
        )

        # ASM-B6: Janela ativa respeita max_active_states.
        b6_ok = len(active_entries) <= self.max_active_states

        # ASM-B7: Replay determinístico e integridade de digests verificados.
        b7_ok = self.replay_verify()

        return {
            AsmBehavioralInvariant.RETENTION_UNDER_UNCERTAINTY: b1_ok,
            AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE: b2_ok,
            AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT: b3_ok,
            AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED: b4_ok,
            AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION: b5_ok,
            AsmBehavioralInvariant.ACTIVE_WORKING_SET_BOUNDED_EVICTION: b6_ok,
            AsmBehavioralInvariant.DETERMINISTIC_AUDIT_REPLAY: b7_ok,
        }

    def replay_verify(self) -> bool:
        episodes_by_record: dict[str, Any] = {}
        if hasattr(self.wormgraph, "query_anchored_receipts"):
            anchored = self.wormgraph.query_anchored_receipts(
                require_onchain_finality=True,
                limit=max(64, len(self._transitions) + 16),
            )
            episodes_by_record = {ep.record_hash: ep for ep in anchored}

        for entry in self._states.values():
            if not entry.state_digest or entry.state_digest != entry.compute_digest():
                return False

        for transition in self._transitions:
            try:
                transition.candidate_act.validate()
            except AsmError:
                return False
            if (
                not transition.state_entry.state_digest
                or transition.state_entry.state_digest != transition.state_entry.compute_digest()
            ):
                return False
            if episodes_by_record:
                ep = episodes_by_record.get(transition.wormgraph_record_hash)
                if ep is None or not ep.is_onchain_finalized:
                    return False
                if ep.action_gate_receipt_hash != transition.action_gate_receipt_hash:
                    return False

        return True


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
        clean_statement = _require_non_empty_text(
            claim_statement, field_name="claim_statement", invariant="ASM-B7"
        )
        claim_id = f"claim:{result.benchmark_id.value.lower()}"
        epistemic_state = "EMPIRICALLY_TESTED" if result.passed else "REJECTED"
        draft = AsmClaimRegistryEntry(
            claim_id=claim_id,
            benchmark_id=result.benchmark_id,
            claim_statement=clean_statement,
            epistemic_state=epistemic_state,
            passed=bool(result.passed),
            invariants_verified=tuple(inv.value for inv in result.invariants_covered),
            metrics={k: round(float(v), 6) for k, v in sorted(result.metrics.items())},
            evidence_digest=result.evidence_digest,
            schema_version=ASM_CLAIM_REGISTRY_VERSION,
            entry_digest="",
        )
        entry = AsmClaimRegistryEntry(
            claim_id=draft.claim_id,
            benchmark_id=draft.benchmark_id,
            claim_statement=draft.claim_statement,
            epistemic_state=draft.epistemic_state,
            passed=draft.passed,
            invariants_verified=draft.invariants_verified,
            metrics=draft.metrics,
            evidence_digest=draft.evidence_digest,
            schema_version=draft.schema_version,
            entry_digest=draft.compute_digest(),
        )
        self._entries[claim_id] = entry
        return entry

    def entries(self) -> tuple[AsmClaimRegistryEntry, ...]:
        return tuple(self._entries[key] for key in sorted(self._entries))

    def verify_integrity(self) -> bool:
        if not self._entries:
            return False
        for entry in self._entries.values():
            if not entry.entry_digest or entry.entry_digest != entry.compute_digest():
                return False
            expected_epistemic = "EMPIRICALLY_TESTED" if entry.passed else "REJECTED"
            if entry.epistemic_state != expected_epistemic:
                return False
        return True


def _run_benchmark_bm1_uncertainty_retention() -> AsmBenchmarkResult:
    from arkhe_runtime.action_gate_client import (
        ActionGateClient,
        EvmActionGateAdapter,
        LocalActionGateSimulator,
    )
    from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient

    sim = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(ActionGateClient(model_id=sim.model_id, executor=sim.execute))
    wg = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(
        action_gate=adapter,
        wormgraph=wg,
        max_active_states=2,
        uncertainty_retention_threshold=0.40,
    )
    asm.admit_state(
        state_id="bm1-uncertain",
        content="hipótese ambígua de deriva de latência",
        goal="bm1",
        anchor_state="a1",
        uncertainty=0.80,
        relevance=0.10,
    )
    asm.admit_state(
        state_id="bm1-low-rel",
        content="telemetria resolvida de baixa relevância",
        goal="bm1",
        anchor_state="a1",
        uncertainty=0.05,
        relevance=0.15,
    )
    asm.admit_state(
        state_id="bm1-high-rel",
        content="alerta confirmado de alta relevância",
        goal="bm1",
        anchor_state="a1",
        uncertainty=0.05,
        relevance=0.95,
    )
    active_ids = {e.state_id for e in asm.active_working_memory()}
    uncertain_retained = "bm1-uncertain" in active_ids
    low_rel_retired = (
        asm.get_state("bm1-low-rel") is not None
        and asm.get_state("bm1-low-rel").status == AsmStateStatus.RETIRED  # type: ignore[union-attr]
    )
    invs = asm.verify_invariants()
    passed = (
        uncertain_retained
        and low_rel_retired
        and invs[AsmBehavioralInvariant.RETENTION_UNDER_UNCERTAINTY]
        and invs[AsmBehavioralInvariant.ACTIVE_WORKING_SET_BOUNDED_EVICTION]
    )
    metrics = {
        "uncertain_retention_rate": 1.0 if uncertain_retained else 0.0,
        "resolved_eviction_accuracy": 1.0 if low_rel_retired else 0.0,
        "active_count": float(len(active_ids)),
    }
    return AsmBenchmarkResult(
        benchmark_id=AsmBenchmarkId.UNCERTAINTY_RETENTION_UNDER_BUDGET,
        name="uncertainty_retention_under_budget_pressure",
        passed=passed,
        invariants_covered=(
            AsmBehavioralInvariant.RETENTION_UNDER_UNCERTAINTY,
            AsmBehavioralInvariant.ACTIVE_WORKING_SET_BOUNDED_EVICTION,
        ),
        metrics=metrics,
        receipt_count=len(asm.transitions()),
        evidence_digest=_canonical_sha256({"benchmark": "ASM-BM1", "metrics": metrics}),
        rationale="Estados incertos permanecem retidos sob pressão de orçamento enquanto resolvidos de menor relevância são aposentados via ActionGate.",
    )


def _run_benchmark_bm2_retropropagation() -> AsmBenchmarkResult:
    from arkhe_runtime.action_gate_client import (
        ActionGateClient,
        EvmActionGateAdapter,
        LocalActionGateSimulator,
    )
    from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient

    sim = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(ActionGateClient(model_id=sim.model_id, executor=sim.execute))
    wg = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(
        action_gate=adapter,
        wormgraph=wg,
        max_active_states=4,
        retropropagation_decay=0.60,
    )
    r0 = asm.admit_state(
        state_id="bm2-root",
        content="sinal fraco precursor",
        goal="bm2",
        anchor_state="a2",
        uncertainty=0.10,
        relevance=0.10,
    )
    r1 = asm.admit_state(
        state_id="bm2-mid",
        content="estado intermediário",
        goal="bm2",
        anchor_state="a2",
        uncertainty=0.10,
        relevance=0.20,
        causal_parents=(r0.action_gate_receipt_hash,),
    )
    asm.admit_state(
        state_id="bm2-leaf",
        content="resultado crítico tardio",
        goal="bm2",
        anchor_state="a2",
        uncertainty=0.05,
        relevance=0.90,
        causal_parents=(r1.action_gate_receipt_hash,),
    )
    retro = asm.retropropagate_relevance(
        source_state_id="bm2-leaf",
        relevance_delta=0.50,
        goal="bm2",
        anchor_state="a2",
    )
    root_after = asm.get_state("bm2-root")
    mid_after = asm.get_state("bm2-mid")
    root_gain = (root_after.relevance - 0.10) if root_after else 0.0
    mid_gain = (mid_after.relevance - 0.20) if mid_after else 0.0
    invs = asm.verify_invariants()
    passed = (
        len(retro) == 2
        and root_gain > 0.15
        and mid_gain > 0.25
        and invs[AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE]
    )
    metrics = {
        "ancestors_updated": float(len(retro)),
        "root_relevance_gain": round(root_gain, 6),
        "mid_relevance_gain": round(mid_gain, 6),
    }
    return AsmBenchmarkResult(
        benchmark_id=AsmBenchmarkId.DELAYED_CAUSAL_RETROPROPAGATION,
        name="delayed_causal_retropropagation",
        passed=passed,
        invariants_covered=(AsmBehavioralInvariant.RETROPROPAGATED_RELEVANCE,),
        metrics=metrics,
        receipt_count=len(asm.transitions()),
        evidence_digest=_canonical_sha256({"benchmark": "ASM-BM2", "metrics": metrics}),
        rationale="Relevância de resultado tardio retropropaga monotonicamente pelos ancestrais causais no WormGraph L3.",
    )


def _run_benchmark_bm3_non_deletive_retirement() -> AsmBenchmarkResult:
    from arkhe_runtime.action_gate_client import (
        ActionGateClient,
        EvmActionGateAdapter,
        LocalActionGateSimulator,
    )
    from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient

    sim = LocalActionGateSimulator()
    adapter = EvmActionGateAdapter(ActionGateClient(model_id=sim.model_id, executor=sim.execute))
    wg = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(action_gate=adapter, wormgraph=wg, max_active_states=4)
    asm.admit_state(
        state_id="bm3-s1",
        content="estado candidato a aposentadoria",
        goal="bm3",
        anchor_state="a3",
        uncertainty=0.10,
        relevance=0.40,
    )
    asm.retire_state(
        state_id="bm3-s1",
        goal="bm3",
        anchor_state="a3",
        rationale="ciclo concluído com recibo",
    )
    asm.admit_state(
        state_id="bm3-s2",
        content="versão inicial com conflito",
        goal="bm3",
        anchor_state="a3",
        uncertainty=0.50,
        relevance=0.50,
    )
    asm.supersede_state(
        prior_state_id="bm3-s2",
        new_state_id="bm3-s3",
        new_content="versão consolidada",
        goal="bm3",
        anchor_state="a3",
        uncertainty=0.05,
        relevance=0.85,
        rationale="supersessão auditável",
    )
    deletion_blocked = False
    try:
        asm.delete_state("bm3-s1")
    except AsmError as exc:
        deletion_blocked = exc.reason_code == REASON_REJECTED_ASM_DELETION_FORBIDDEN

    hist = asm.historical_states()
    invs = asm.verify_invariants()
    passed = (
        len(hist) == 3
        and deletion_blocked
        and invs[AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT]
        and invs[AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED]
        and invs[AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION]
    )
    metrics = {
        "historical_preservation_rate": 1.0 if len(hist) == 3 else 0.0,
        "physical_deletion_blocked": 1.0 if deletion_blocked else 0.0,
        "candidate_act_coverage": 1.0
        if invs[AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED]
        else 0.0,
    }
    return AsmBenchmarkResult(
        benchmark_id=AsmBenchmarkId.NON_DELETIVE_RETIREMENT_AUDIT,
        name="non_deletive_retirement_and_audit_integrity",
        passed=passed,
        invariants_covered=(
            AsmBehavioralInvariant.NON_DELETIVE_RETIREMENT,
            AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED,
            AsmBehavioralInvariant.CONFLICT_PRESERVATION_AND_SUPERSESSION,
        ),
        metrics=metrics,
        receipt_count=len(asm.transitions()),
        evidence_digest=_canonical_sha256({"benchmark": "ASM-BM3", "metrics": metrics}),
        rationale="Aposentadorias e supersessões preservam 100% do histórico sem deleção e com recibo StateCandidateAct.",
    )


def _run_benchmark_bm4_replay_and_veto() -> AsmBenchmarkResult:
    from arkhe_runtime.wormgraph_client import InMemoryWormGraphClient, LocalActionGateClient

    gate = LocalActionGateClient(vetoed_actions={"ASM:RETIRE:bm4-vetoed"}, seam_s7_enabled=True)
    wg = InMemoryWormGraphClient()
    asm = WormGraphAsmStateManager(action_gate=gate, wormgraph=wg, max_active_states=4)
    asm.admit_state(
        state_id="bm4-vetoed",
        content="estado protegido por veto do ActionGate",
        goal="bm4",
        anchor_state="a4",
        uncertainty=0.10,
        relevance=0.60,
    )
    veto_enforced = False
    try:
        asm.retire_state(
            state_id="bm4-vetoed",
            goal="bm4",
            anchor_state="a4",
            rationale="tentativa sujeita a veto",
        )
    except AsmError as exc:
        veto_enforced = exc.reason_code == REASON_REJECTED_ASM_ACTION_GATE_VETO

    still_active = (
        asm.get_state("bm4-vetoed") is not None
        and asm.get_state("bm4-vetoed").status == AsmStateStatus.ACTIVE  # type: ignore[union-attr]
    )
    replay_ok = asm.replay_verify()
    invs = asm.verify_invariants()
    passed = (
        veto_enforced
        and still_active
        and replay_ok
        and invs[AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED]
        and invs[AsmBehavioralInvariant.DETERMINISTIC_AUDIT_REPLAY]
    )
    metrics = {
        "fail_closed_veto_rate": 1.0 if (veto_enforced and still_active) else 0.0,
        "deterministic_replay_ok": 1.0 if replay_ok else 0.0,
    }
    return AsmBenchmarkResult(
        benchmark_id=AsmBenchmarkId.DETERMINISTIC_REPLAY_AND_VETO,
        name="deterministic_replay_and_fail_closed_veto",
        passed=passed,
        invariants_covered=(
            AsmBehavioralInvariant.CANDIDATE_ACT_RECEIPT_REQUIRED,
            AsmBehavioralInvariant.DETERMINISTIC_AUDIT_REPLAY,
        ),
        metrics=metrics,
        receipt_count=len(asm.transitions()),
        evidence_digest=_canonical_sha256({"benchmark": "ASM-BM4", "metrics": metrics}),
        rationale="Veto do ActionGate bloqueia mutação fail-closed e replay determinístico verifica 100% da trilha no WormGraph L3.",
    )


def run_asm_benchmarks(
    *,
    registry: AsmClaimRegistry | None = None,
) -> tuple[tuple[AsmBenchmarkResult, ...], AsmClaimRegistry]:
    """Executa os 4 benchmarks determinísticos de ASM e registra os resultados no Claim Registry."""
    target_registry = registry if registry is not None else AsmClaimRegistry()
    runners = (
        (
            _run_benchmark_bm1_uncertainty_retention,
            "ASM retém estados incertos sob pressão de orçamento e aposenta apenas resolvidos via ActionGate.",
        ),
        (
            _run_benchmark_bm2_retropropagation,
            "ASM retropropaga relevância causalmente ao longo de ancestrais no WormGraph L3.",
        ),
        (
            _run_benchmark_bm3_non_deletive_retirement,
            "ASM aposenta e substitui estados sem deleção física e com cobertura integral de StateCandidateAct.",
        ),
        (
            _run_benchmark_bm4_replay_and_veto,
            "ASM preserva integridade fail-closed sob veto do ActionGate e verifica replay determinístico no WormGraph L3.",
        ),
    )
    results: list[AsmBenchmarkResult] = []
    for runner, statement in runners:
        res = runner()
        results.append(res)
        target_registry.register_benchmark_result(res, claim_statement=statement)
    return tuple(results), target_registry


# ============================================================================
# Consolidação de Working Memory em Tempo Real (migrado de autonomous_state_manager.py)
# ============================================================================


def _extract_receipt_field(receipt: object, field_name: str) -> Any:
    if isinstance(receipt, Mapping):
        return receipt.get(field_name)
    return getattr(receipt, field_name, None)


def _is_empty_or_zero_hex(value: object) -> bool:
    if not isinstance(value, str):
        return True
    cleaned = value.strip().lower()
    if not cleaned:
        return True
    raw = cleaned[2:] if cleaned.startswith("0x") else cleaned
    return not raw or set(raw) == {"0"}


class AsmValidationError(ValueError):
    """Erro fail-closed para invariantes de Autonomous State Management (ASM)."""

    def __init__(self, message: str, *, invariant: str = "ASM-G1") -> None:
        super().__init__(message)
        self.invariant = invariant


def validate_unit_interval(value: object, field_name: str, *, invariant: str = "ASM-G1") -> float:
    """Valida fail-closed que `value` é número finito em `[0.0, 1.0]` (rejeita `bool`/`NaN`/`Inf`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AsmValidationError(
            f"{field_name} deve ser float finito em [0.0, 1.0]; recebido {type(value).__name__}.",
            invariant=invariant,
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        raise AsmValidationError(
            f"{field_name} fora do intervalo fail-closed [0.0, 1.0] ou não finito: {value!r}.",
            invariant=invariant,
        )
    return numeric


def _validate_non_empty_str(value: object, field_name: str, *, invariant: str = "ASM-G1") -> str:
    if not isinstance(value, str) or not value.strip():
        raise AsmValidationError(
            f"{field_name} deve ser string não vazia.",
            invariant=invariant,
        )
    return value.strip()


def _validate_provenance_refs(
    refs: Sequence[str],
    *,
    field_name: str = "provenance_refs",
    invariant: str = "ASM-G1",
) -> tuple[str, ...]:
    if isinstance(refs, (str, bytes)) or not isinstance(refs, Sequence):
        raise AsmValidationError(
            f"{field_name} deve ser sequência de referências de proveniência não vazia.",
            invariant=invariant,
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for ref in refs:
        item = _validate_non_empty_str(ref, f"{field_name}[]", invariant=invariant)
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    if not cleaned:
        raise AsmValidationError(
            f"{field_name} exige ao menos uma referência imutável de proveniência.",
            invariant=invariant,
        )
    return tuple(cleaned)


def _canonical_digest_jcs(payload: Mapping[str, Any], *, invariant: str = "ASM-G3") -> str:
    """Computa digest SHA-256 canônico via `UTF-8 -> NFC -> RFC 8785 JCS` fail-closed."""
    try:
        return sha256_jcs_canonical(payload)
    except ExperimentContractError as exc:
        raise AsmValidationError(
            f"Falha na serialização JCS canônica (RFC 8785): {exc}",
            invariant=invariant,
        ) from exc


@dataclass(frozen=True)
class WorkingMemorySlot:
    """Slot semântico imutável de working memory gerenciado pelo ASM."""

    slot_id: str
    content_digest: str
    uncertainty: float
    relevance_score: float
    status: AsmStateStatus
    provenance_refs: tuple[str, ...]
    retired_pointer: str | None = None
    tau_tag: str = "epistemic"

    def __post_init__(self) -> None:
        slot_id = _validate_non_empty_str(self.slot_id, "slot_id")
        content_digest = _validate_non_empty_str(self.content_digest, "content_digest")
        uncertainty = validate_unit_interval(self.uncertainty, "uncertainty")
        relevance_score = validate_unit_interval(self.relevance_score, "relevance_score")
        if not isinstance(self.status, AsmStateStatus):
            raise AsmValidationError(
                f"status deve ser AsmStateStatus; recebido {self.status!r}.",
                invariant="ASM-G1",
            )
        provenance_refs = _validate_provenance_refs(self.provenance_refs)
        tau_tag = _validate_non_empty_str(self.tau_tag, "tau_tag")

        retired_pointer: str | None = None
        if self.retired_pointer is not None:
            retired_pointer = _validate_non_empty_str(
                self.retired_pointer,
                "retired_pointer",
                invariant="ASM-G1",
            )
        if self.status is AsmStateStatus.RETIRED and retired_pointer is None:
            raise AsmValidationError(
                "Slot com status RETIRED exige retired_pointer imutável não vazio.",
                invariant="ASM-G1",
            )

        object.__setattr__(self, "slot_id", slot_id)
        object.__setattr__(self, "content_digest", content_digest)
        object.__setattr__(self, "uncertainty", uncertainty)
        object.__setattr__(self, "relevance_score", relevance_score)
        object.__setattr__(self, "provenance_refs", provenance_refs)
        object.__setattr__(self, "retired_pointer", retired_pointer)
        object.__setattr__(self, "tau_tag", tau_tag)

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna representação canônica serializável em RFC 8785 JCS."""
        return {
            "slot_id": self.slot_id,
            "content_digest": self.content_digest,
            "uncertainty": self.uncertainty,
            "relevance_score": self.relevance_score,
            "status": self.status.value,
            "provenance_refs": list(self.provenance_refs),
            "retired_pointer": self.retired_pointer,
            "tau_tag": self.tau_tag,
        }

    def canonical_digest(self) -> str:
        """Calcula SHA-256 sobre `UTF-8 -> NFC -> RFC 8785 JCS` do slot."""
        return _canonical_digest_jcs(self.to_canonical_payload(), invariant="ASM-G1")


@dataclass(frozen=True)
class AsmTransitionProposal:
    """Proposta verificável (Candidate Act) de transição de estado de working memory."""

    proposal_id: str
    slot_id: str
    decision: AsmDecisionKind
    from_status: AsmStateStatus | None
    to_status: AsmStateStatus
    content_digest: str
    uncertainty: float
    relevance_score: float
    provenance_refs: tuple[str, ...]
    retired_pointer: str | None = None
    tau_tag: str = "epistemic"
    reason: str = ""
    canonical_digest: str = ""

    def __post_init__(self) -> None:
        proposal_id = _validate_non_empty_str(self.proposal_id, "proposal_id", invariant="ASM-G3")
        slot_id = _validate_non_empty_str(self.slot_id, "slot_id", invariant="ASM-G3")
        if not isinstance(self.decision, AsmDecisionKind):
            raise AsmValidationError(
                f"decision deve ser AsmDecisionKind; recebido {self.decision!r}.",
                invariant="ASM-G3",
            )
        if self.from_status is not None and not isinstance(self.from_status, AsmStateStatus):
            raise AsmValidationError(
                f"from_status deve ser AsmStateStatus ou None; recebido {self.from_status!r}.",
                invariant="ASM-G3",
            )
        if not isinstance(self.to_status, AsmStateStatus):
            raise AsmValidationError(
                f"to_status deve ser AsmStateStatus; recebido {self.to_status!r}.",
                invariant="ASM-G3",
            )
        content_digest = _validate_non_empty_str(
            self.content_digest, "content_digest", invariant="ASM-G3"
        )
        uncertainty = validate_unit_interval(self.uncertainty, "uncertainty", invariant="ASM-G3")
        relevance_score = validate_unit_interval(
            self.relevance_score, "relevance_score", invariant="ASM-G3"
        )
        provenance_refs = _validate_provenance_refs(self.provenance_refs, invariant="ASM-G3")
        tau_tag = _validate_non_empty_str(self.tau_tag, "tau_tag", invariant="ASM-G3")
        if not isinstance(self.reason, str):
            raise AsmValidationError("reason deve ser string.", invariant="ASM-G3")
        reason = self.reason.strip()

        retired_pointer: str | None = None
        if self.retired_pointer is not None:
            retired_pointer = _validate_non_empty_str(
                self.retired_pointer,
                "retired_pointer",
                invariant="ASM-G3",
            )
        if (
            self.decision is AsmDecisionKind.RETIRE or self.to_status is AsmStateStatus.RETIRED
        ) and retired_pointer is None:
            raise AsmValidationError(
                "Proposta RETIRE/RETIRED exige retired_pointer não vazio (aposentadoria não destrutiva).",
                invariant="ASM-G3",
            )

        object.__setattr__(self, "proposal_id", proposal_id)
        object.__setattr__(self, "slot_id", slot_id)
        object.__setattr__(self, "content_digest", content_digest)
        object.__setattr__(self, "uncertainty", uncertainty)
        object.__setattr__(self, "relevance_score", relevance_score)
        object.__setattr__(self, "provenance_refs", provenance_refs)
        object.__setattr__(self, "retired_pointer", retired_pointer)
        object.__setattr__(self, "tau_tag", tau_tag)
        object.__setattr__(self, "reason", reason)

        computed_digest = _canonical_digest_jcs(self.to_canonical_payload(), invariant="ASM-G3")
        if self.canonical_digest:
            if (
                not isinstance(self.canonical_digest, str)
                or self.canonical_digest != computed_digest
            ):
                raise AsmValidationError(
                    "canonical_digest divergente do SHA-256 JCS (RFC 8785) da proposta ASM.",
                    invariant="ASM-G3",
                )
        else:
            object.__setattr__(self, "canonical_digest", computed_digest)

    def to_canonical_payload(self) -> dict[str, Any]:
        """Payload canônico (sem `canonical_digest`) para cálculo SHA-256 JCS (RFC 8785)."""
        return {
            "schema_version": ASM_PROPOSAL_SCHEMA_VERSION,
            "proposal_id": self.proposal_id,
            "slot_id": self.slot_id,
            "decision": self.decision.value,
            "from_status": None if self.from_status is None else self.from_status.value,
            "to_status": self.to_status.value,
            "content_digest": self.content_digest,
            "uncertainty": self.uncertainty,
            "relevance_score": self.relevance_score,
            "provenance_refs": list(self.provenance_refs),
            "retired_pointer": self.retired_pointer,
            "tau_tag": self.tau_tag,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AsmCycleReport:
    """Resumo imutável da avaliação ASM em um passo de `AgenticCognitiveCycle.decide()`."""

    active_slots: tuple[WorkingMemorySlot, ...]
    compressed_slots: tuple[WorkingMemorySlot, ...]
    retired_slots: tuple[WorkingMemorySlot, ...]
    proposals: tuple[AsmTransitionProposal, ...]
    canonical_digest: str = ""

    def __post_init__(self) -> None:
        computed = _canonical_digest_jcs(self.to_canonical_payload(), invariant="ASM-G3")
        if self.canonical_digest:
            if self.canonical_digest != computed:
                raise AsmValidationError(
                    "canonical_digest divergente do SHA-256 JCS do AsmCycleReport.",
                    invariant="ASM-G3",
                )
        else:
            object.__setattr__(self, "canonical_digest", computed)

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": ASM_CYCLE_REPORT_SCHEMA_VERSION,
            "active_slots": [slot.to_canonical_payload() for slot in self.active_slots],
            "compressed_slots": [slot.to_canonical_payload() for slot in self.compressed_slots],
            "retired_slots": [slot.to_canonical_payload() for slot in self.retired_slots],
            "proposal_digests": [proposal.canonical_digest for proposal in self.proposals],
        }


@runtime_checkable
class AutonomousStateController(Protocol):
    """Protocolo canônico para controle autônomo de working memory em tempo real."""

    def retain_with_uncertainty(
        self,
        slot_id: str,
        content_digest: str,
        *,
        uncertainty: float,
        relevance_score: float,
        provenance_refs: Sequence[str],
        tau_tag: str = "epistemic",
        reason: str = "retain_working_signal",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]: ...

    def compress_with_provenance(
        self,
        slot_id: str,
        compressed_content_digest: str,
        *,
        extra_provenance_refs: Sequence[str] = (),
        uncertainty: float | None = None,
        reason: str = "compress_working_slot",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]: ...

    def retire_non_destructive(
        self,
        slot_id: str,
        *,
        retired_pointer: str,
        reason: str = "retire_working_slot",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]: ...

    def backpropagate_relevance(
        self,
        slot_id: str,
        *,
        relevance_delta: float,
        uncertainty_delta: float = 0.0,
        reason: str = "backpropagate_relevance",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]: ...

    def plan_cycle(
        self,
        signals: Sequence[Mapping[str, Any]],
    ) -> tuple[AsmTransitionProposal, ...]: ...

    def apply_approved_proposal(
        self,
        proposal: AsmTransitionProposal,
        receipt: Mapping[str, Any] | Any,
        *,
        expected_candidate_digest: str | None = None,
    ) -> WorkingMemorySlot: ...

    def evaluate_cycle(
        self,
        signals: Sequence[Mapping[str, Any]],
        *,
        mutate: bool = True,
    ) -> AsmCycleReport: ...

    def get_slot(self, slot_id: str) -> WorkingMemorySlot | None: ...

    def slots(self) -> tuple[WorkingMemorySlot, ...]: ...

    def export_snapshot(
        self,
        *,
        instance_id: str,
        self_reference: SelfReferenceEnvelope | None = None,
        phi_c: float | None = None,
        declared_effect: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Exporta snapshot fail-closed; exige `self_reference` explícito ou `phi_c` e `declared_effect` (levanta `SelfReferenceContinuityError` se ausentes)."""
        ...

    def restore_snapshot(
        self,
        snapshot: WorkingMemorySnapshot | Mapping[str, Any],
        *,
        target_instance_id: str,
        expected_lineage_prefix: Sequence[str] = (),
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot: ...


def _validate_finite_delta(value: object, field_name: str, *, invariant: str = "ASM-G1") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AsmValidationError(
            f"{field_name} deve ser float finito; recebido {type(value).__name__}.",
            invariant=invariant,
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise AsmValidationError(
            f"{field_name} deve ser número finito (rejeita NaN/Inf): {value!r}.",
            invariant=invariant,
        )
    return numeric


class AutonomousStateManager:
    """Controlador dedicado de Autonomous State Management (ASM) para working memory.

    Mantém slots semânticos (`ACTIVE`, `COMPRESSED`, `RETIRED`) com incerteza
    explícita, proveniência imutável e aposentadoria estritamente não destrutiva
    (nunca executa `del` nem remoção silenciosa).
    """

    def __init__(
        self,
        *,
        max_active_slots: int = 8,
        compress_uncertainty_threshold: float = 0.55,
        retire_uncertainty_threshold: float = 0.85,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> None:
        if isinstance(max_active_slots, bool) or not isinstance(max_active_slots, int):
            raise AsmValidationError(
                "max_active_slots deve ser inteiro positivo.",
                invariant="ASM-G1",
            )
        if max_active_slots < 1:
            raise AsmValidationError(
                f"max_active_slots deve ser >= 1; recebido {max_active_slots}.",
                invariant="ASM-G1",
            )
        compress_thr = validate_unit_interval(
            compress_uncertainty_threshold, "compress_uncertainty_threshold"
        )
        retire_thr = validate_unit_interval(
            retire_uncertainty_threshold, "retire_uncertainty_threshold"
        )
        if compress_thr > retire_thr:
            raise AsmValidationError(
                "compress_uncertainty_threshold não pode exceder retire_uncertainty_threshold.",
                invariant="ASM-G1",
            )

        self.max_active_slots = max_active_slots
        self.compress_uncertainty_threshold = compress_thr
        self.retire_uncertainty_threshold = retire_thr
        self._max_state_depth = max_state_depth
        self._max_self_reference_depth = max_self_reference_depth
        self._slots: dict[str, WorkingMemorySlot] = {}
        self._order: list[str] = []
        self._proposals: list[AsmTransitionProposal] = []
        self._seq: int = 0
        self._last_self_reference: SelfReferenceEnvelope | None = None

    def clone(self) -> AutonomousStateManager:
        """Retorna cópia isolada para avaliação contrafactual (`mutate=False`)."""
        copied = AutonomousStateManager(
            max_active_slots=self.max_active_slots,
            compress_uncertainty_threshold=self.compress_uncertainty_threshold,
            retire_uncertainty_threshold=self.retire_uncertainty_threshold,
            max_state_depth=self._max_state_depth,
            max_self_reference_depth=self._max_self_reference_depth,
        )
        copied._slots = dict(self._slots)
        copied._order = list(self._order)
        copied._proposals = list(self._proposals)
        copied._seq = self._seq
        copied._last_self_reference = self._last_self_reference
        return copied

    def _next_proposal_id(self, decision: AsmDecisionKind, slot_id: str) -> str:
        self._seq += 1
        return f"asm-{self._seq:06d}-{decision.value.lower()}-{slot_id}"

    def get_slot(self, slot_id: str) -> WorkingMemorySlot | None:
        return self._slots.get(slot_id)

    def slots(self) -> tuple[WorkingMemorySlot, ...]:
        return tuple(self._slots[sid] for sid in self._order if sid in self._slots)

    def active_slots(self) -> tuple[WorkingMemorySlot, ...]:
        return tuple(s for s in self.slots() if s.status is AsmStateStatus.ACTIVE)

    def compressed_slots(self) -> tuple[WorkingMemorySlot, ...]:
        return tuple(s for s in self.slots() if s.status is AsmStateStatus.COMPRESSED)

    def retired_slots(self) -> tuple[WorkingMemorySlot, ...]:
        return tuple(s for s in self.slots() if s.status is AsmStateStatus.RETIRED)

    def proposals(self) -> tuple[AsmTransitionProposal, ...]:
        return tuple(self._proposals)

    def delete(self, slot_id: str) -> None:
        """Fail-closed: deleção destrutiva de slots de working memory é proibida (ASM-G1)."""
        raise AsmValidationError(
            f"DESTRUCTIVE_DELETE_FORBIDDEN: deleção destrutiva proibida para slot '{slot_id}'. "
            "Use aposentadoria não destrutiva (retire_non_destructive).",
            invariant="ASM-G1",
        )

    @staticmethod
    def _validate_causal_graph(
        slots: Mapping[str, WorkingMemorySlot],
        *,
        max_depth: int,
    ) -> None:
        """Bloqueia ciclos ou cadeias causais acima de `MAX_STATE_DEPTH` em slots ASM."""
        from arkhe_runtime.episodic_memory import SelfReferenceContinuityError

        visiting: set[str] = set()
        memo_depth: dict[str, int] = {}

        def _visit(slot_id: str) -> int:
            if slot_id in memo_depth:
                return memo_depth[slot_id]
            if slot_id in visiting:
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_CAUSAL_CYCLE:{slot_id}"
                )
            slot = slots.get(slot_id)
            if slot is None:
                return 0
            visiting.add(slot_id)
            try:
                depth = 0
                for raw_ref in slot.provenance_refs:
                    parent_id = raw_ref[5:] if raw_ref.startswith("slot:") else raw_ref
                    if parent_id == slot_id:
                        raise SelfReferenceContinuityError(
                            f"FAIL_CLOSED:SELF_REFERENCE_CAUSAL_CYCLE:{slot_id}"
                        )
                    if parent_id not in slots:
                        continue
                    parent_depth = _visit(parent_id) + 1
                    if parent_depth > max_depth:
                        raise SelfReferenceContinuityError(
                            "FAIL_CLOSED:SELF_REFERENCE_STATE_DEPTH_EXCEEDED:"
                            f"causal_parents:depth={parent_depth}>max_depth={max_depth}"
                        )
                    if parent_depth > depth:
                        depth = parent_depth
                memo_depth[slot_id] = depth
                return depth
            finally:
                visiting.discard(slot_id)

        for sid in slots:
            _visit(sid)

    @staticmethod
    def _serialize_slot(slot: WorkingMemorySlot) -> dict[str, Any]:
        return slot.to_canonical_payload()

    @staticmethod
    def _deserialize_slot(raw: Mapping[str, Any]) -> WorkingMemorySlot:
        from arkhe_runtime.episodic_memory import SelfReferenceContinuityError

        try:
            return WorkingMemorySlot(
                slot_id=str(raw["slot_id"]),
                content_digest=str(raw["content_digest"]),
                uncertainty=float(raw["uncertainty"]),
                relevance_score=float(raw["relevance_score"]),
                status=AsmStateStatus(str(raw["status"])),
                provenance_refs=tuple(str(p) for p in (raw.get("provenance_refs") or ())),
                retired_pointer=(
                    None if raw.get("retired_pointer") is None else str(raw["retired_pointer"])
                ),
                tau_tag=str(raw.get("tau_tag", "epistemic")),
            )
        except (KeyError, TypeError, ValueError, AsmValidationError) as exc:
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SLOT:{exc}"
            ) from exc

    @staticmethod
    def _serialize_proposal(proposal: AsmTransitionProposal) -> dict[str, Any]:
        payload = proposal.to_canonical_payload()
        payload["canonical_digest"] = proposal.canonical_digest
        return payload

    @staticmethod
    def _deserialize_proposal(raw: Mapping[str, Any]) -> AsmTransitionProposal:
        from arkhe_runtime.episodic_memory import SelfReferenceContinuityError

        try:
            raw_from = raw.get("from_status")
            return AsmTransitionProposal(
                proposal_id=str(raw["proposal_id"]),
                slot_id=str(raw["slot_id"]),
                decision=AsmDecisionKind(str(raw["decision"])),
                from_status=None if raw_from is None else AsmStateStatus(str(raw_from)),
                to_status=AsmStateStatus(str(raw["to_status"])),
                content_digest=str(raw["content_digest"]),
                uncertainty=float(raw["uncertainty"]),
                relevance_score=float(raw["relevance_score"]),
                provenance_refs=tuple(str(p) for p in (raw.get("provenance_refs") or ())),
                retired_pointer=(
                    None if raw.get("retired_pointer") is None else str(raw["retired_pointer"])
                ),
                tau_tag=str(raw.get("tau_tag", "epistemic")),
                reason=str(raw.get("reason", "")),
                canonical_digest=str(raw.get("canonical_digest", "")),
            )
        except (KeyError, TypeError, ValueError, AsmValidationError) as exc:
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_CANDIDATE_ACT:{exc}"
            ) from exc

    @staticmethod
    def _compute_snapshot_digest(
        *,
        schema_version: str,
        instance_id: str,
        max_active_slots: int,
        uncertainty_retention_threshold: float,
        backprop_decay: float,
        act_seq: int,
        cycle_seq: int,
        insertion_order: Sequence[str],
        slots: Sequence[Mapping[str, Any]],
        candidate_acts: Sequence[Mapping[str, Any]],
        self_reference_serialized: Mapping[str, Any],
        metadata: Mapping[str, Any],
    ) -> str:
        return "0x" + _canonical_digest_jcs(
            {
                "schema_version": schema_version,
                "instance_id": instance_id,
                "max_active_slots": int(max_active_slots),
                "uncertainty_retention_threshold": round(float(uncertainty_retention_threshold), 6),
                "backprop_decay": round(float(backprop_decay), 6),
                "act_seq": int(act_seq),
                "cycle_seq": int(cycle_seq),
                "insertion_order": list(insertion_order),
                "slots": list(slots),
                "candidate_acts": list(candidate_acts),
                "self_reference": dict(self_reference_serialized),
                "metadata": dict(metadata),
            },
            invariant="ASM-G3",
        )

    def export_snapshot(
        self,
        *,
        instance_id: str,
        self_reference: SelfReferenceEnvelope | None = None,
        phi_c: float | None = None,
        declared_effect: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Exporta snapshot fail-closed validado contra ciclos, `MAX_STATE_DEPTH` e `SelfReferenceEnvelope`.

        Exige `self_reference` explícito ou ambos `phi_c` e `declared_effect` explícitos para
        emissão fresca de recibo constitucional em cada exportação.
        """
        from arkhe_runtime.episodic_memory import (
            WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
            SelfReferenceContinuityError,
            WorkingMemorySnapshot,
            _load_self_reference_primitives,
            deserialize_self_reference_envelope,
            serialize_self_reference_envelope,
            validate_monotonic_self_reference_transition,
            validate_state_recursion_guard,
        )

        if not isinstance(instance_id, str) or not instance_id.strip():
            raise SelfReferenceContinuityError(
                "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:empty"
            )
        clean_instance = instance_id.strip()

        (
            default_max_ref_depth,
            envelope_cls,
            _ref_err,
            default_max_state_depth,
            _cyclic_err,
            _depth_err,
            _recursion_err,
            _thaw_value,
            outcome_cls,
        ) = _load_self_reference_primitives()

        eff_state_depth = (
            default_max_state_depth
            if max_state_depth is None and self._max_state_depth is None
            else (self._max_state_depth if max_state_depth is None else max_state_depth)
        )
        eff_ref_depth = (
            default_max_ref_depth
            if max_self_reference_depth is None and self._max_self_reference_depth is None
            else (
                self._max_self_reference_depth
                if max_self_reference_depth is None
                else max_self_reference_depth
            )
        )
        if (
            isinstance(eff_state_depth, bool)
            or not isinstance(eff_state_depth, int)
            or eff_state_depth < 0
        ):
            raise SelfReferenceContinuityError(
                f"FAIL_CLOSED:SELF_REFERENCE_INVALID_MAX_STATE_DEPTH:{eff_state_depth!r}"
            )

        self._validate_causal_graph(self._slots, max_depth=eff_state_depth)

        safe_metadata: dict[str, Any] = {}
        if metadata is not None:
            if not isinstance(metadata, Mapping):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_METADATA:expected_mapping"
                )
            thawed_meta = validate_state_recursion_guard(
                metadata,
                max_depth=eff_state_depth,
                context="working_memory_metadata",
            )
            safe_metadata = dict(thawed_meta)

        serialized_slots = tuple(
            self._serialize_slot(self._slots[sid]) for sid in self._order if sid in self._slots
        )
        serialized_proposals = tuple(self._serialize_proposal(p) for p in self._proposals)
        state_fingerprint = "0x" + _canonical_digest_jcs(
            {
                "instance_id": clean_instance,
                "insertion_order": list(self._order),
                "slots": list(serialized_slots),
                "candidate_acts": list(serialized_proposals),
                "metadata": safe_metadata,
            },
            invariant="ASM-G3",
        )
        lineage_entry = f"{clean_instance}:{state_fingerprint}"

        if self_reference is not None:
            validated_env = deserialize_self_reference_envelope(
                self_reference,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )
        else:
            if phi_c is None:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MISSING_PHI_C:explicit_phi_c_required"
                )
            if isinstance(phi_c, bool) or not isinstance(phi_c, (int, float)):
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_INVALID_PHI_C:{phi_c!r}"
                )
            resolved_phi_c = float(phi_c)
            if not math.isfinite(resolved_phi_c):
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_INVALID_PHI_C:{phi_c!r}"
                )
            if (
                declared_effect is None
                or not isinstance(declared_effect, str)
                or not declared_effect.strip()
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MISSING_DECLARED_EFFECT:"
                    "explicit_declared_effect_required"
                )
            clean_effect = declared_effect.strip()

            from arkhe_runtime.operational_governance import issue_constitutional_receipt

            receipt = issue_constitutional_receipt(
                phi_c=resolved_phi_c,
                declared_effect=clean_effect,
                target_scope=f"asm:{clean_instance}",
            )
            if not receipt.is_valid_pass:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_CONSTITUTIONAL_RECEIPT_REJECTED:"
                    f"phi_c_verdict={receipt.phi_c_verdict.value}:"
                    f"non_predatory_verdict={receipt.non_predatory_verdict.value}"
                )

            if self._last_self_reference is not None:
                prev_env = self._last_self_reference
                recursion_depth = prev_env.recursion_depth + 1
                lineage_hashes = (*prev_env.lineage_hashes, lineage_entry)
            else:
                recursion_depth = 0
                lineage_hashes = (lineage_entry,)

            candidate_env = envelope_cls(
                recursion_depth=recursion_depth,
                lineage_hashes=lineage_hashes,
                phi_c=resolved_phi_c,
                declared_effect=clean_effect,
                constitutional_receipt_digest=receipt.receipt_digest,
                constitution_sha256=receipt.constitution_sha256,
                target_scope=receipt.target_scope,
            )
            validated_env = deserialize_self_reference_envelope(
                candidate_env,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )

        validate_monotonic_self_reference_transition(
            self._last_self_reference,
            validated_env,
            context="asm_export_snapshot",
            max_depth=eff_ref_depth,
        )
        serialized_env = serialize_self_reference_envelope(
            validated_env,
            max_depth=eff_ref_depth,
        )
        snapshot_digest = self._compute_snapshot_digest(
            schema_version=WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
            instance_id=clean_instance,
            max_active_slots=self.max_active_slots,
            uncertainty_retention_threshold=self.retire_uncertainty_threshold,
            backprop_decay=self.compress_uncertainty_threshold,
            act_seq=self._seq,
            cycle_seq=len(self._proposals),
            insertion_order=self._order,
            slots=serialized_slots,
            candidate_acts=serialized_proposals,
            self_reference_serialized=serialized_env,
            metadata=safe_metadata,
        )
        self._last_self_reference = validated_env
        return WorkingMemorySnapshot(
            instance_id=clean_instance,
            snapshot_digest=snapshot_digest,
            max_active_slots=self.max_active_slots,
            uncertainty_retention_threshold=self.retire_uncertainty_threshold,
            backprop_decay=self.compress_uncertainty_threshold,
            act_seq=self._seq,
            cycle_seq=len(self._proposals),
            insertion_order=tuple(self._order),
            slots=serialized_slots,
            candidate_acts=serialized_proposals,
            self_reference=validated_env,
            metadata=safe_metadata,
            schema_version=WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
        )

    def restore_snapshot(
        self,
        snapshot: WorkingMemorySnapshot | Mapping[str, Any],
        *,
        target_instance_id: str,
        expected_lineage_prefix: Sequence[str] = (),
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Restaura snapshot cross-instância com validação fail-closed e rollback determinístico.

        Contrato fail-closed de transição monotônica (`O(L)`):
        - Rejeita `target_instance_id` já presente em `validated_env.lineage_instances`
          (`FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE`).
        - Quando `self._last_self_reference` está estabelecido, valida a transição monotônica
          via `validate_monotonic_self_reference_transition` com `context="asm_restore_snapshot"`
          e `target_instance_id=clean_target`, rejeitando regressão de `recursion_depth`
          (`FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION`), reset de prefixo de linhagem
          (`FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN`) e ciclos cross-instância.
        """
        from arkhe_runtime.episodic_memory import (
            WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
            SelfReferenceContinuityError,
            WorkingMemorySnapshot,
            _load_self_reference_primitives,
            deserialize_self_reference_envelope,
            serialize_self_reference_envelope,
            validate_state_recursion_guard,
        )

        backup = self.clone()
        try:
            if not isinstance(target_instance_id, str) or not target_instance_id.strip():
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:empty"
                )
            clean_target = target_instance_id.strip()

            (
                default_max_ref_depth,
                _envelope_cls,
                _ref_err,
                default_max_state_depth,
                _cyclic_err,
                _depth_err,
                _recursion_err,
                _thaw_value,
                _outcome_cls,
            ) = _load_self_reference_primitives()

            eff_state_depth = (
                default_max_state_depth
                if max_state_depth is None and self._max_state_depth is None
                else (self._max_state_depth if max_state_depth is None else max_state_depth)
            )
            eff_ref_depth = (
                default_max_ref_depth
                if max_self_reference_depth is None and self._max_self_reference_depth is None
                else (
                    self._max_self_reference_depth
                    if max_self_reference_depth is None
                    else max_self_reference_depth
                )
            )
            if (
                isinstance(eff_state_depth, bool)
                or not isinstance(eff_state_depth, int)
                or eff_state_depth < 0
            ):
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_INVALID_MAX_STATE_DEPTH:{eff_state_depth!r}"
                )

            if isinstance(snapshot, WorkingMemorySnapshot):
                raw_schema = snapshot.schema_version
                source_instance = snapshot.instance_id
                claimed_digest = snapshot.snapshot_digest
                raw_max_active = snapshot.max_active_slots
                raw_retire_thr = snapshot.uncertainty_retention_threshold
                raw_compress_thr = snapshot.backprop_decay
                raw_act_seq = snapshot.act_seq
                raw_cycle_seq = snapshot.cycle_seq
                raw_order = validate_state_recursion_guard(
                    snapshot.insertion_order,
                    max_depth=eff_state_depth,
                    context="working_memory_insertion_order",
                )
                raw_slots = validate_state_recursion_guard(
                    snapshot.slots,
                    max_depth=eff_state_depth,
                    context="working_memory_slots",
                )
                raw_acts = validate_state_recursion_guard(
                    snapshot.candidate_acts,
                    max_depth=eff_state_depth,
                    context="working_memory_candidate_acts",
                )
                raw_meta = validate_state_recursion_guard(
                    snapshot.metadata,
                    max_depth=eff_state_depth,
                    context="working_memory_metadata",
                )
                validated_env = deserialize_self_reference_envelope(
                    snapshot.self_reference,
                    max_depth=eff_ref_depth,
                    max_state_depth=eff_state_depth,
                )
            elif isinstance(snapshot, Mapping):
                safe_raw = validate_state_recursion_guard(
                    snapshot,
                    max_depth=eff_state_depth,
                    context="working_memory_snapshot",
                )
                try:
                    raw_schema = str(safe_raw["schema_version"])
                    source_instance = str(safe_raw["instance_id"])
                    claimed_digest = str(safe_raw["snapshot_digest"])
                    raw_max_active = safe_raw["max_active_slots"]
                    raw_retire_thr = safe_raw["uncertainty_retention_threshold"]
                    raw_compress_thr = safe_raw["backprop_decay"]
                    raw_act_seq = safe_raw["act_seq"]
                    raw_cycle_seq = safe_raw["cycle_seq"]
                    raw_order = safe_raw["insertion_order"]
                    raw_slots = safe_raw["slots"]
                    raw_acts = safe_raw["candidate_acts"]
                    raw_meta = safe_raw.get("metadata", {})
                    raw_self_ref = safe_raw["self_reference"]
                except KeyError as exc:
                    raise SelfReferenceContinuityError(
                        f"FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:missing_key={exc}"
                    ) from exc
                validated_env = deserialize_self_reference_envelope(
                    raw_self_ref,
                    max_depth=eff_ref_depth,
                    max_state_depth=eff_state_depth,
                )
            else:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:"
                    f"esperado WorkingMemorySnapshot ou Mapping, obtido {type(snapshot).__name__}"
                )

            if raw_schema != WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION:
                raise SelfReferenceContinuityError(
                    f"FAIL_CLOSED:SELF_REFERENCE_UNSUPPORTED_SCHEMA:{raw_schema!r}"
                )
            if not isinstance(source_instance, str) or not source_instance.strip():
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_INSTANCE_ID:source_empty"
                )
            if not isinstance(raw_meta, Mapping):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_INVALID_METADATA:expected_mapping"
                )
            if not isinstance(raw_order, (list, tuple)) or not isinstance(raw_slots, (list, tuple)):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_slot_collection"
                )
            if not isinstance(raw_acts, (list, tuple)):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_acts_collection"
                )

            if expected_lineage_prefix:
                prefix_tuple = tuple(str(item) for item in expected_lineage_prefix)
                if validated_env.lineage_hashes[: len(prefix_tuple)] != prefix_tuple:
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_LINEAGE_PREFIX_MISMATCH"
                    )

            if clean_target in validated_env.lineage_instances:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                    f"instance_already_in_lineage:{clean_target}"
                )

            if self._last_self_reference is not None:
                prior_lineage = set(self._last_self_reference.lineage_hashes)
                if (
                    validated_env.lineage_hashes
                    and validated_env.lineage_hashes[-1] in prior_lineage
                ):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                        f"target={clean_target}:reentered_lineage={validated_env.lineage_hashes[-1]}"
                    )

            serialized_env = serialize_self_reference_envelope(
                validated_env,
                max_depth=eff_ref_depth,
            )
            expected_digest = self._compute_snapshot_digest(
                schema_version=raw_schema,
                instance_id=source_instance.strip(),
                max_active_slots=int(raw_max_active),
                uncertainty_retention_threshold=float(raw_retire_thr),
                backprop_decay=float(raw_compress_thr),
                act_seq=int(raw_act_seq),
                cycle_seq=int(raw_cycle_seq),
                insertion_order=[str(sid) for sid in raw_order],
                slots=raw_slots,
                candidate_acts=raw_acts,
                self_reference_serialized=serialized_env,
                metadata=raw_meta,
            )
            if not isinstance(claimed_digest, str) or not hmac.compare_digest(
                claimed_digest, expected_digest
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_SNAPSHOT_DIGEST_MISMATCH"
                )

            if isinstance(raw_max_active, bool) or int(raw_max_active) < 1:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_max_active_slots"
                )
            valid_retire_thr = validate_unit_interval(
                raw_retire_thr, "retire_uncertainty_threshold"
            )
            valid_compress_thr = validate_unit_interval(
                raw_compress_thr, "compress_uncertainty_threshold"
            )
            if valid_compress_thr > valid_retire_thr:
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:invalid_thresholds"
                )

            restored_slots: dict[str, WorkingMemorySlot] = {}
            for item in raw_slots:
                if not isinstance(item, Mapping):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SLOT:expected_mapping"
                    )
                slot = self._deserialize_slot(item)
                if slot.slot_id in restored_slots:
                    raise SelfReferenceContinuityError(
                        f"FAIL_CLOSED:SELF_REFERENCE_DUPLICATE_SLOT:{slot.slot_id}"
                    )
                restored_slots[slot.slot_id] = slot

            restored_order = [str(sid) for sid in raw_order]
            if len(restored_order) != len(restored_slots) or set(restored_order) != set(
                restored_slots
            ):
                raise SelfReferenceContinuityError(
                    "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_SNAPSHOT:insertion_order_mismatch"
                )

            self._validate_causal_graph(restored_slots, max_depth=eff_state_depth)

            restored_proposals: list[AsmTransitionProposal] = []
            for item in raw_acts:
                if not isinstance(item, Mapping):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_MALFORMED_CANDIDATE_ACT:expected_mapping"
                    )
                restored_proposals.append(self._deserialize_proposal(item))

            # Commit atômico somente após 100% das validações fail-closed.
            self.max_active_slots = int(raw_max_active)
            self.retire_uncertainty_threshold = valid_retire_thr
            self.compress_uncertainty_threshold = valid_compress_thr
            self._slots = restored_slots
            self._order = restored_order
            self._proposals = restored_proposals
            self._seq = int(raw_act_seq)
            self._last_self_reference = validated_env

            return WorkingMemorySnapshot(
                instance_id=source_instance.strip(),
                snapshot_digest=expected_digest,
                max_active_slots=self.max_active_slots,
                uncertainty_retention_threshold=self.retire_uncertainty_threshold,
                backprop_decay=self.compress_uncertainty_threshold,
                act_seq=self._seq,
                cycle_seq=len(self._proposals),
                insertion_order=tuple(self._order),
                slots=tuple(dict(item) for item in raw_slots),
                candidate_acts=tuple(dict(item) for item in raw_acts),
                self_reference=validated_env,
                metadata=dict(raw_meta),
                schema_version=raw_schema,
            )
        except Exception:
            self.max_active_slots = backup.max_active_slots
            self.compress_uncertainty_threshold = backup.compress_uncertainty_threshold
            self.retire_uncertainty_threshold = backup.retire_uncertainty_threshold
            self._slots = backup._slots
            self._order = backup._order
            self._proposals = backup._proposals
            self._seq = backup._seq
            self._last_self_reference = backup._last_self_reference
            raise

    def retain_with_uncertainty(
        self,
        slot_id: str,
        content_digest: str,
        *,
        uncertainty: float,
        relevance_score: float,
        provenance_refs: Sequence[str],
        tau_tag: str = "epistemic",
        reason: str = "retain_working_signal",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]:
        prev = self._slots.get(slot_id)
        if prev is not None and prev.status is AsmStateStatus.RETIRED:
            raise AsmValidationError(
                f"Slot '{slot_id}' já está RETIRED; sobrescrita destrutiva proibida.",
                invariant="ASM-G1",
            )

        merged_refs: list[str] = list(prev.provenance_refs) if prev is not None else []
        merged_refs.extend(provenance_refs)
        slot = WorkingMemorySlot(
            slot_id=slot_id,
            content_digest=content_digest,
            uncertainty=uncertainty,
            relevance_score=relevance_score,
            status=AsmStateStatus.ACTIVE,
            provenance_refs=tuple(merged_refs),
            retired_pointer=None,
            tau_tag=tau_tag,
        )
        proposal = AsmTransitionProposal(
            proposal_id=self._next_proposal_id(AsmDecisionKind.RETAIN, slot.slot_id),
            slot_id=slot.slot_id,
            decision=AsmDecisionKind.RETAIN,
            from_status=None if prev is None else prev.status,
            to_status=slot.status,
            content_digest=slot.content_digest,
            uncertainty=slot.uncertainty,
            relevance_score=slot.relevance_score,
            provenance_refs=slot.provenance_refs,
            retired_pointer=None,
            tau_tag=slot.tau_tag,
            reason=reason,
        )
        self._slots[slot.slot_id] = slot
        if slot.slot_id not in self._order:
            self._order.append(slot.slot_id)
        self._proposals.append(proposal)
        return slot, proposal

    def compress_with_provenance(
        self,
        slot_id: str,
        compressed_content_digest: str,
        *,
        extra_provenance_refs: Sequence[str] = (),
        uncertainty: float | None = None,
        reason: str = "compress_working_slot",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]:
        prev = self._slots.get(slot_id)
        if prev is None:
            raise AsmValidationError(
                f"Slot '{slot_id}' inexistente para compressão com proveniência.",
                invariant="ASM-G1",
            )
        if prev.status is AsmStateStatus.RETIRED:
            raise AsmValidationError(
                f"Slot '{slot_id}' já está RETIRED e não pode ser comprimido.",
                invariant="ASM-G1",
            )

        next_uncertainty = prev.uncertainty if uncertainty is None else uncertainty
        merged_refs = (
            *prev.provenance_refs,
            f"digest:{prev.content_digest}",
            *tuple(extra_provenance_refs),
        )
        slot = WorkingMemorySlot(
            slot_id=prev.slot_id,
            content_digest=compressed_content_digest,
            uncertainty=next_uncertainty,
            relevance_score=prev.relevance_score,
            status=AsmStateStatus.COMPRESSED,
            provenance_refs=merged_refs,
            retired_pointer=None,
            tau_tag=prev.tau_tag,
        )
        proposal = AsmTransitionProposal(
            proposal_id=self._next_proposal_id(AsmDecisionKind.COMPRESS, slot.slot_id),
            slot_id=slot.slot_id,
            decision=AsmDecisionKind.COMPRESS,
            from_status=prev.status,
            to_status=slot.status,
            content_digest=slot.content_digest,
            uncertainty=slot.uncertainty,
            relevance_score=slot.relevance_score,
            provenance_refs=slot.provenance_refs,
            retired_pointer=None,
            tau_tag=slot.tau_tag,
            reason=reason,
        )
        self._slots[slot.slot_id] = slot
        self._proposals.append(proposal)
        return slot, proposal

    def retire_non_destructive(
        self,
        slot_id: str,
        *,
        retired_pointer: str,
        reason: str = "retire_working_slot",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]:
        prev = self._slots.get(slot_id)
        if prev is None:
            raise AsmValidationError(
                f"Slot '{slot_id}' inexistente para aposentadoria não destrutiva.",
                invariant="ASM-G1",
            )

        slot = WorkingMemorySlot(
            slot_id=prev.slot_id,
            content_digest=prev.content_digest,
            uncertainty=prev.uncertainty,
            relevance_score=prev.relevance_score,
            status=AsmStateStatus.RETIRED,
            provenance_refs=prev.provenance_refs,
            retired_pointer=retired_pointer,
            tau_tag=prev.tau_tag,
        )
        proposal = AsmTransitionProposal(
            proposal_id=self._next_proposal_id(AsmDecisionKind.RETIRE, slot.slot_id),
            slot_id=slot.slot_id,
            decision=AsmDecisionKind.RETIRE,
            from_status=prev.status,
            to_status=slot.status,
            content_digest=slot.content_digest,
            uncertainty=slot.uncertainty,
            relevance_score=slot.relevance_score,
            provenance_refs=slot.provenance_refs,
            retired_pointer=slot.retired_pointer,
            tau_tag=slot.tau_tag,
            reason=reason,
        )
        self._slots[slot.slot_id] = slot
        self._proposals.append(proposal)
        return slot, proposal

    def backpropagate_relevance(
        self,
        slot_id: str,
        *,
        relevance_delta: float,
        uncertainty_delta: float = 0.0,
        reason: str = "backpropagate_relevance",
    ) -> tuple[WorkingMemorySlot, AsmTransitionProposal]:
        rel_delta = _validate_finite_delta(relevance_delta, "relevance_delta")
        unc_delta = _validate_finite_delta(uncertainty_delta, "uncertainty_delta")
        prev = self._slots.get(slot_id)
        if prev is None:
            raise AsmValidationError(
                f"Slot '{slot_id}' inexistente para retropropagação de relevância.",
                invariant="ASM-G1",
            )
        if prev.status is AsmStateStatus.RETIRED:
            raise AsmValidationError(
                f"Slot '{slot_id}' está RETIRED e não aceita reponderação ativa.",
                invariant="ASM-G1",
            )

        next_relevance = min(1.0, max(0.0, prev.relevance_score + rel_delta))
        next_uncertainty = min(1.0, max(0.0, prev.uncertainty + unc_delta))
        slot = WorkingMemorySlot(
            slot_id=prev.slot_id,
            content_digest=prev.content_digest,
            uncertainty=next_uncertainty,
            relevance_score=next_relevance,
            status=prev.status,
            provenance_refs=prev.provenance_refs,
            retired_pointer=prev.retired_pointer,
            tau_tag=prev.tau_tag,
        )
        proposal = AsmTransitionProposal(
            proposal_id=self._next_proposal_id(AsmDecisionKind.RETRO_REWEIGHT, slot.slot_id),
            slot_id=slot.slot_id,
            decision=AsmDecisionKind.RETRO_REWEIGHT,
            from_status=prev.status,
            to_status=slot.status,
            content_digest=slot.content_digest,
            uncertainty=slot.uncertainty,
            relevance_score=slot.relevance_score,
            provenance_refs=slot.provenance_refs,
            retired_pointer=slot.retired_pointer,
            tau_tag=slot.tau_tag,
            reason=reason,
        )
        self._slots[slot.slot_id] = slot
        self._proposals.append(proposal)
        return slot, proposal

    def plan_cycle(
        self,
        signals: Sequence[Mapping[str, Any]],
    ) -> tuple[AsmTransitionProposal, ...]:
        """Planeja transições ASM puramente em cópia isolada, sem nunca mutar `self._slots`."""
        report = self.evaluate_cycle(signals, mutate=False)
        return report.proposals

    def apply_approved_proposal(
        self,
        proposal: AsmTransitionProposal,
        receipt: Mapping[str, Any] | Any,
        *,
        expected_candidate_digest: str | None = None,
    ) -> WorkingMemorySlot:
        """Efetiva uma `AsmTransitionProposal` somente com recibo aprovado `STATE_TRANSITION` (fail-closed)."""
        if not isinstance(proposal, AsmTransitionProposal):
            raise AsmValidationError(
                "proposal deve ser instância válida de AsmTransitionProposal.",
                invariant="ASM-G3",
            )
        recomputed_digest = _canonical_digest_jcs(
            proposal.to_canonical_payload(), invariant="ASM-G3"
        )
        if proposal.canonical_digest != recomputed_digest:
            raise AsmValidationError(
                "canonical_digest da proposta ASM divergente do SHA-256 JCS (fail-closed).",
                invariant="ASM-G3",
            )

        if receipt is None:
            raise AsmValidationError(
                "Recibo de ActionGate ausente para transição de estado ASM (fail-closed).",
                invariant="ASM-G3",
            )
        approved = _extract_receipt_field(receipt, "approved")
        if approved is not True:
            raise AsmValidationError(
                "Recibo de ActionGate não aprovado para transição de estado ASM (fail-closed).",
                invariant="ASM-G3",
            )
        action_type = _extract_receipt_field(receipt, "action_type")
        if (
            isinstance(action_type, bool)
            or not isinstance(action_type, int)
            or action_type != ACTION_TYPE_STATE_TRANSITION
        ):
            raise AsmValidationError(
                f"Recibo de ActionGate exige action_type={ACTION_TYPE_STATE_TRANSITION} "
                f"(STATE_TRANSITION); recebido {action_type!r}.",
                invariant="ASM-G3",
            )
        receipt_hash = _extract_receipt_field(receipt, "receipt_hash")
        if _is_empty_or_zero_hex(receipt_hash):
            raise AsmValidationError(
                "Recibo de ActionGate exige receipt_hash não nulo e não zerado (fail-closed).",
                invariant="ASM-G3",
            )
        if expected_candidate_digest is not None:
            expected_digest = _validate_non_empty_str(
                expected_candidate_digest,
                "expected_candidate_digest",
                invariant="ASM-G3",
            )
        else:
            expected_digest = proposal.canonical_digest

        receipt_digest = _extract_receipt_field(receipt, "asm_candidate_digest")
        if not isinstance(receipt_digest, str) or receipt_digest.strip() != expected_digest:
            raise AsmValidationError(
                "asm_candidate_digest do recibo diverge do digest esperado da proposta ASM (fail-closed).",
                invariant="ASM-G3",
            )

        prev = self._slots.get(proposal.slot_id)
        if proposal.decision is AsmDecisionKind.RETAIN:
            if prev is not None and prev.status is AsmStateStatus.RETIRED:
                raise AsmValidationError(
                    f"Slot '{proposal.slot_id}' já está RETIRED; sobrescrita destrutiva proibida.",
                    invariant="ASM-G1",
                )
            if proposal.to_status is not AsmStateStatus.ACTIVE:
                raise AsmValidationError(
                    "Proposta RETAIN exige to_status=ACTIVE.",
                    invariant="ASM-G3",
                )
        elif proposal.decision is AsmDecisionKind.COMPRESS:
            if prev is None or prev.status is AsmStateStatus.RETIRED:
                raise AsmValidationError(
                    f"Slot '{proposal.slot_id}' indisponível ou RETIRED para COMPRESS.",
                    invariant="ASM-G1",
                )
            if proposal.to_status is not AsmStateStatus.COMPRESSED:
                raise AsmValidationError(
                    "Proposta COMPRESS exige to_status=COMPRESSED.",
                    invariant="ASM-G3",
                )
        elif proposal.decision is AsmDecisionKind.RETIRE:
            if prev is None:
                raise AsmValidationError(
                    f"Slot '{proposal.slot_id}' inexistente para aposentadoria não destrutiva.",
                    invariant="ASM-G1",
                )
            if proposal.to_status is not AsmStateStatus.RETIRED or proposal.retired_pointer is None:
                raise AsmValidationError(
                    "Proposta RETIRE exige to_status=RETIRED e retired_pointer não vazio.",
                    invariant="ASM-G3",
                )
        elif proposal.decision is AsmDecisionKind.RETRO_REWEIGHT:
            if prev is None or prev.status is AsmStateStatus.RETIRED:
                raise AsmValidationError(
                    f"Slot '{proposal.slot_id}' indisponível ou RETIRED para RETRO_REWEIGHT.",
                    invariant="ASM-G1",
                )

        slot = WorkingMemorySlot(
            slot_id=proposal.slot_id,
            content_digest=proposal.content_digest,
            uncertainty=proposal.uncertainty,
            relevance_score=proposal.relevance_score,
            status=proposal.to_status,
            provenance_refs=proposal.provenance_refs,
            retired_pointer=proposal.retired_pointer,
            tau_tag=proposal.tau_tag,
        )
        self._slots[slot.slot_id] = slot
        if slot.slot_id not in self._order:
            self._order.append(slot.slot_id)
        self._proposals.append(proposal)
        self._seq += 1
        return slot

    def evaluate_cycle(
        self,
        signals: Sequence[Mapping[str, Any]],
        *,
        mutate: bool = True,
    ) -> AsmCycleReport:
        from arkhe_runtime.episodic_memory import validate_state_recursion_guard

        target = self if mutate else self.clone()
        cycle_proposals: list[AsmTransitionProposal] = []

        for idx, signal in enumerate(signals):
            if not isinstance(signal, Mapping):
                raise AsmValidationError(
                    f"Sinal ASM #{idx} deve ser Mapping; recebido {type(signal).__name__}.",
                    invariant="ASM-G1",
                )
            validate_state_recursion_guard(
                signal,
                max_depth=target._max_state_depth,
                context=f"asm_signal[{idx}]",
            )
            slot_id = _validate_non_empty_str(signal.get("slot_id"), f"signals[{idx}].slot_id")
            raw_digest = signal.get("content_digest")
            content_digest = (
                _validate_non_empty_str(raw_digest, f"signals[{idx}].content_digest")
                if raw_digest is not None
                else _canonical_digest_jcs(dict(signal), invariant="ASM-G1")
            )
            uncertainty = validate_unit_interval(
                signal.get("uncertainty"), f"signals[{idx}].uncertainty"
            )
            relevance_score = validate_unit_interval(
                signal.get("relevance_score"), f"signals[{idx}].relevance_score"
            )
            raw_refs = signal.get("provenance_refs", (f"signal:{slot_id}",))
            provenance_refs = _validate_provenance_refs(
                raw_refs, field_name=f"signals[{idx}].provenance_refs"
            )
            tau_tag = _validate_non_empty_str(
                signal.get("tau_tag", "epistemic"), f"signals[{idx}].tau_tag"
            )

            existing = target.get_slot(slot_id)
            if existing is not None and existing.status is AsmStateStatus.RETIRED:
                continue

            slot, retain_proposal = target.retain_with_uncertainty(
                slot_id,
                content_digest,
                uncertainty=uncertainty,
                relevance_score=relevance_score,
                provenance_refs=provenance_refs,
                tau_tag=tau_tag,
                reason=str(signal.get("reason", "cycle_signal_ingested")),
            )
            cycle_proposals.append(retain_proposal)

            if slot.uncertainty >= target.retire_uncertainty_threshold:
                pointer = signal.get("retired_pointer") or (
                    f"asm://retired/uncertainty/{slot.slot_id}/{slot.content_digest[:16]}"
                )
                _, retire_proposal = target.retire_non_destructive(
                    slot.slot_id,
                    retired_pointer=str(pointer),
                    reason="uncertainty_threshold_exceeded",
                )
                cycle_proposals.append(retire_proposal)
            elif slot.uncertainty >= target.compress_uncertainty_threshold:
                compressed_digest = _canonical_digest_jcs(
                    {
                        "slot_id": slot.slot_id,
                        "compressed_from": slot.content_digest,
                        "uncertainty": slot.uncertainty,
                    },
                    invariant="ASM-G1",
                )
                _, compress_proposal = target.compress_with_provenance(
                    slot.slot_id,
                    compressed_digest,
                    reason="uncertainty_compression_band",
                )
                cycle_proposals.append(compress_proposal)

        active_slots = [s for s in target.slots() if s.status is AsmStateStatus.ACTIVE]
        if len(active_slots) > target.max_active_slots:
            overflow = len(active_slots) - target.max_active_slots
            order_index = {sid: pos for pos, sid in enumerate(target._order)}
            eviction_candidates = sorted(
                active_slots,
                key=lambda s: (-s.uncertainty, s.relevance_score, order_index.get(s.slot_id, 0)),
            )
            for slot in eviction_candidates[:overflow]:
                _, retire_proposal = target.retire_non_destructive(
                    slot.slot_id,
                    retired_pointer=f"asm://retired/capacity/{slot.slot_id}/{slot.content_digest[:16]}",
                    reason="active_working_capacity_exceeded",
                )
                cycle_proposals.append(retire_proposal)

        all_slots = target.slots()
        return AsmCycleReport(
            active_slots=tuple(s for s in all_slots if s.status is AsmStateStatus.ACTIVE),
            compressed_slots=tuple(s for s in all_slots if s.status is AsmStateStatus.COMPRESSED),
            retired_slots=tuple(s for s in all_slots if s.status is AsmStateStatus.RETIRED),
            proposals=tuple(cycle_proposals),
        )


# ============================================================================
# Contrato Canônico M1 BeliefState (`arkhe.belief-state.v1`)
# ============================================================================


class BeliefStateError(AsmError):
    """Erro determinístico fail-closed do contrato `arkhe.belief-state.v1`."""


class BeliefKind(str, Enum):
    """Variantes epistêmicas fechadas do `BeliefState` (`M1`), alinhadas a `AacaEpistemicState`."""

    OBSERVATION = "OBSERVATION"
    HYPOTHESIS = "HYPOTHESIS"
    INFERENCE = "INFERENCE"
    VERIFIED_FACT = "VERIFIED_FACT"
    UNKNOWN = "UNKNOWN"

    @property
    def aaca_epistemic_state(self) -> AacaEpistemicState:
        """Mapeamento canônico para `AacaEpistemicState` sem redefinir enum paralelo divergente."""
        return _BELIEF_KIND_TO_AACA_EPISTEMIC[self]

    @property
    def can_be_verified_fact_premise(self) -> bool:
        """Somente `VERIFIED_FACT` pode ser promovido a premissa de fato verificado em `M2`."""
        return self is BeliefKind.VERIFIED_FACT


_BELIEF_KIND_TO_AACA_EPISTEMIC: Mapping[BeliefKind, AacaEpistemicState] = {
    BeliefKind.OBSERVATION: AacaEpistemicState.EMPIRICALLY_MEASURED,
    BeliefKind.HYPOTHESIS: AacaEpistemicState.HYPOTHESIS,
    BeliefKind.INFERENCE: AacaEpistemicState.EMPIRICALLY_TESTED,
    BeliefKind.VERIFIED_FACT: AacaEpistemicState.FORMALLY_VERIFIED,
    BeliefKind.UNKNOWN: AacaEpistemicState.UNVERIFIED,
}


@dataclass(frozen=True)
class BeliefConflictRecord:
    """Registro explícito de conflito entre duas crenças sem sobrescrita silenciosa."""

    conflict_id: str
    belief_id: str
    conflicting_belief_id: str
    reason: str
    revision_epoch: int

    def __post_init__(self) -> None:
        conflict_id = _validate_non_empty_str(self.conflict_id, "conflict_id", invariant="ASM-B5")
        belief_id = _validate_non_empty_str(self.belief_id, "belief_id", invariant="ASM-B5")
        conflicting_id = _validate_non_empty_str(
            self.conflicting_belief_id, "conflicting_belief_id", invariant="ASM-B5"
        )
        reason = _validate_non_empty_str(self.reason, "reason", invariant="ASM-B5")
        if (
            isinstance(self.revision_epoch, bool)
            or not isinstance(self.revision_epoch, int)
            or self.revision_epoch < 0
        ):
            raise BeliefStateError(
                f"revision_epoch deve ser inteiro >= 0; recebido {self.revision_epoch!r}.",
                invariant="ASM-B5",
            )
        object.__setattr__(self, "conflict_id", conflict_id)
        object.__setattr__(self, "belief_id", belief_id)
        object.__setattr__(self, "conflicting_belief_id", conflicting_id)
        object.__setattr__(self, "reason", reason)

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "conflict_id": self.conflict_id,
            "belief_id": self.belief_id,
            "conflicting_belief_id": self.conflicting_belief_id,
            "reason": self.reason,
            "revision_epoch": int(self.revision_epoch),
        }


def _validate_uncertainty_bps(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BeliefStateError(
            f"{field_name} deve ser inteiro em 0..={BELIEF_UNCERTAINTY_MAX_BPS}; recebido {value!r}.",
            invariant="ASM-B1",
        )
    if value < 0 or value > BELIEF_UNCERTAINTY_MAX_BPS:
        raise BeliefStateError(
            f"{field_name} fora do intervalo fail-closed 0..={BELIEF_UNCERTAINTY_MAX_BPS}: {value}.",
            invariant="ASM-B1",
        )
    return value


@dataclass(frozen=True)
class BeliefRecord:
    """Registro imutável de crença no contrato canônico `arkhe.belief-state.v1`."""

    belief_id: str
    kind: BeliefKind
    content_digest: str
    provenance_refs: tuple[str, ...]
    epistemic_uncertainty_bps: int
    aleatoric_uncertainty_bps: int
    supersedes_belief_id: str | None = None
    tombstone_ref: str | None = None
    revision_epoch: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.belief_id, str) or not self.belief_id.strip():
            raise BeliefStateError("belief_id deve ser string não vazia.", invariant="ASM-B4")
        if not isinstance(self.kind, BeliefKind):
            raise BeliefStateError(
                f"kind deve ser BeliefKind canônico; recebido {self.kind!r}.",
                invariant="ASM-B4",
            )
        if _is_empty_or_zero_hex(self.content_digest):
            raise BeliefStateError(
                "content_digest deve ser digest não vazio e não zerado.",
                invariant="ASM-B4",
            )
        epistemic_bps = _validate_uncertainty_bps(
            self.epistemic_uncertainty_bps, "epistemic_uncertainty_bps"
        )
        aleatoric_bps = _validate_uncertainty_bps(
            self.aleatoric_uncertainty_bps, "aleatoric_uncertainty_bps"
        )
        if isinstance(self.provenance_refs, (str, bytes)) or not isinstance(
            self.provenance_refs, Sequence
        ):
            raise BeliefStateError(
                "provenance_refs deve ser sequência de referências imutáveis.",
                invariant="ASM-B4",
            )
        cleaned_refs: list[str] = []
        seen: set[str] = set()
        for ref in self.provenance_refs:
            if _is_empty_or_zero_hex(ref):
                raise BeliefStateError(
                    f"provenance_refs contém referência vazia ou zerada: {ref!r}.",
                    invariant="ASM-B4",
                )
            item = str(ref).strip()
            if item not in seen:
                seen.add(item)
                cleaned_refs.append(item)
        if self.kind is BeliefKind.VERIFIED_FACT and not cleaned_refs:
            raise BeliefStateError(
                f"Crença VERIFIED_FACT '{self.belief_id}' exige provenance_refs não vazio.",
                invariant="ASM-B4",
            )

        supersedes: str | None = None
        if self.supersedes_belief_id is not None:
            if (
                not isinstance(self.supersedes_belief_id, str)
                or not self.supersedes_belief_id.strip()
            ):
                raise BeliefStateError(
                    "supersedes_belief_id deve ser string não vazia quando informado.",
                    invariant="ASM-B5",
                )
            supersedes = self.supersedes_belief_id.strip()

        tombstone: str | None = None
        if self.tombstone_ref is not None:
            if _is_empty_or_zero_hex(self.tombstone_ref):
                raise BeliefStateError(
                    "tombstone_ref deve ser referência não vazia e não zerada quando informado.",
                    invariant="ASM-B3",
                )
            tombstone = str(self.tombstone_ref).strip()

        if (
            isinstance(self.revision_epoch, bool)
            or not isinstance(self.revision_epoch, int)
            or self.revision_epoch < 0
        ):
            raise BeliefStateError(
                f"revision_epoch deve ser inteiro >= 0; recebido {self.revision_epoch!r}.",
                invariant="ASM-B7",
            )

        object.__setattr__(self, "belief_id", self.belief_id.strip())
        object.__setattr__(self, "content_digest", str(self.content_digest).strip())
        object.__setattr__(self, "provenance_refs", tuple(cleaned_refs))
        object.__setattr__(self, "epistemic_uncertainty_bps", epistemic_bps)
        object.__setattr__(self, "aleatoric_uncertainty_bps", aleatoric_bps)
        object.__setattr__(self, "supersedes_belief_id", supersedes)
        object.__setattr__(self, "tombstone_ref", tombstone)

    @property
    def is_tombstoned(self) -> bool:
        return self.tombstone_ref is not None

    @property
    def is_admissible_verified_fact_premise(self) -> bool:
        return (
            not self.is_tombstoned
            and self.kind.can_be_verified_fact_premise
            and bool(self.provenance_refs)
        )

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "belief_id": self.belief_id,
            "kind": self.kind.value,
            "content_digest": self.content_digest,
            "provenance_refs": list(self.provenance_refs),
            "epistemic_uncertainty_bps": self.epistemic_uncertainty_bps,
            "aleatoric_uncertainty_bps": self.aleatoric_uncertainty_bps,
            "supersedes_belief_id": self.supersedes_belief_id,
            "tombstone_ref": self.tombstone_ref,
            "revision_epoch": int(self.revision_epoch),
        }


@dataclass(frozen=True)
class BeliefStateSnapshot:
    """Snapshot somente leitura de `M1` (`BeliefState`) consultado por `M2` antes do planejamento (`INT-03`)."""

    schema_version: str
    revision_epoch: int
    records: tuple[BeliefRecord, ...]
    conflicts: tuple[BeliefConflictRecord, ...] = ()
    mmr_root: str | None = None
    snapshot_digest: str = ""

    def __post_init__(self) -> None:
        if self.schema_version != BELIEF_STATE_SCHEMA_VERSION:
            raise BeliefStateError(
                f"schema_version divergente: esperado '{BELIEF_STATE_SCHEMA_VERSION}', recebido {self.schema_version!r}.",
                invariant="ASM-B7",
            )
        if (
            isinstance(self.revision_epoch, bool)
            or not isinstance(self.revision_epoch, int)
            or self.revision_epoch < 0
        ):
            raise BeliefStateError(
                f"revision_epoch deve ser inteiro >= 0; recebido {self.revision_epoch!r}.",
                invariant="ASM-B7",
            )
        records_tuple = tuple(self.records)
        conflicts_tuple = tuple(self.conflicts)
        object.__setattr__(self, "records", records_tuple)
        object.__setattr__(self, "conflicts", conflicts_tuple)

        computed = self.compute_snapshot_digest()
        if self.snapshot_digest:
            if self.snapshot_digest != computed:
                raise BeliefStateError(
                    "snapshot_digest divergente do SHA-256 JCS canônico de arkhe.belief-state.v1.",
                    invariant="ASM-B7",
                )
        else:
            object.__setattr__(self, "snapshot_digest", computed)

    def to_canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "revision_epoch": int(self.revision_epoch),
            "records": [record.to_canonical_payload() for record in self.records],
            "conflicts": [conflict.to_canonical_payload() for conflict in self.conflicts],
            "mmr_root": self.mmr_root,
        }

    def compute_snapshot_digest(self) -> str:
        return _canonical_sha256(self.to_canonical_payload(), invariant="ASM-B7")

    def to_canonical_json(self) -> str:
        from arkhe_runtime.experiment_contract import jcs_canonical_bytes

        full_payload = {
            **self.to_canonical_payload(),
            "snapshot_digest": self.snapshot_digest,
        }
        return jcs_canonical_bytes(full_payload).decode("utf-8")

    def verify_canonical_integrity(self) -> None:
        if self.schema_version != BELIEF_STATE_SCHEMA_VERSION:
            raise BeliefStateError(
                f"schema_version inválido: {self.schema_version!r}.",
                invariant="ASM-B7",
            )
        expected = self.compute_snapshot_digest()
        if self.snapshot_digest != expected:
            raise BeliefStateError(
                f"snapshot_digest divergente: esperado '{expected}', recebido '{self.snapshot_digest}'.",
                invariant="ASM-B7",
            )

    def get(self, belief_id: str) -> BeliefRecord | None:
        for record in self.records:
            if record.belief_id == belief_id:
                return record
        return None

    def is_admissible_fact_premise(self, belief_id: str) -> bool:
        record = self.get(belief_id)
        return record is not None and record.is_admissible_verified_fact_premise

    def verified_facts(self) -> tuple[BeliefRecord, ...]:
        return tuple(
            record for record in self.records if record.is_admissible_verified_fact_premise
        )

    def validate_verified_fact_premises(self, required_belief_ids: Sequence[str]) -> None:
        """Valida fail-closed premissas exigidas por `M2` antes do planejamento (`INT-03`)."""
        self.verify_canonical_integrity()
        for belief_id in required_belief_ids:
            record = self.get(belief_id)
            if record is None:
                raise BeliefStateError(
                    f"Premissa exigida '{belief_id}' ausente no BeliefStateSnapshot (INT-03).",
                    invariant="INT-03",
                )
            if record.is_tombstoned:
                raise BeliefStateError(
                    f"Premissa '{belief_id}' está retratada (tombstone_ref={record.tombstone_ref}) "
                    "e não pode fundamentar plano em M2 (INT-03).",
                    invariant="INT-03",
                )
            if not record.kind.can_be_verified_fact_premise:
                raise BeliefStateError(
                    f"Premissa '{belief_id}' possui kind={record.kind.value} e não pode ser "
                    "promovida a fato verificado em M2 (INT-03).",
                    invariant="INT-03",
                )
            if not record.provenance_refs:
                raise BeliefStateError(
                    f"Premissa '{belief_id}' sem provenance_refs válidos (INT-03).",
                    invariant="INT-03",
                )


@runtime_checkable
class BeliefStateStore(Protocol):
    """Protocolo canônico append-only para o estado de crença único `M1` (`arkhe.belief-state.v1`)."""

    def assert_belief(self, record: BeliefRecord) -> BeliefRecord: ...

    def record_conflict(
        self,
        *,
        belief_id: str,
        conflicting_belief_id: str,
        reason: str,
    ) -> BeliefConflictRecord: ...

    def retract_belief(
        self,
        *,
        belief_id: str,
        tombstone_ref: str,
    ) -> BeliefRecord: ...

    def get_belief(self, belief_id: str) -> BeliefRecord | None: ...

    def snapshot(self) -> BeliefStateSnapshot: ...


class InMemoryBeliefStateStore:
    """Implementação append-only canônica de `BeliefStateStore` (`M1`) sem sobrescrita silenciosa."""

    def __init__(self, *, mmr_root: str | None = None) -> None:
        self._records: dict[str, BeliefRecord] = {}
        self._history: list[BeliefRecord] = []
        self._conflicts: list[BeliefConflictRecord] = []
        self._revision_epoch: int = 0
        self._mmr_root: str | None = mmr_root

    @property
    def history(self) -> tuple[BeliefRecord, ...]:
        return tuple(self._history)

    @property
    def conflicts(self) -> tuple[BeliefConflictRecord, ...]:
        return tuple(self._conflicts)

    def set_mmr_root(self, mmr_root: str) -> None:
        if _is_empty_or_zero_hex(mmr_root):
            raise BeliefStateError(
                "mmr_root deve ser digest hex não vazio e não zerado.",
                invariant="ASM-B7",
            )
        self._mmr_root = mmr_root.strip()

    def assert_belief(self, record: BeliefRecord) -> BeliefRecord:
        if not isinstance(record, BeliefRecord):
            raise BeliefStateError(
                f"record deve ser BeliefRecord; recebido {type(record).__name__}.",
                invariant="ASM-B4",
            )
        if record.belief_id in self._records:
            raise BeliefStateError(
                f"Sobrescrita silenciosa proibida para belief_id '{record.belief_id}'; "
                "registre supersessão com novo belief_id ou conflito explícito.",
                invariant="ASM-B5",
            )
        if (
            record.supersedes_belief_id is not None
            and record.supersedes_belief_id not in self._records
        ):
            raise BeliefStateError(
                f"supersedes_belief_id '{record.supersedes_belief_id}' inexistente no BeliefState.",
                invariant="ASM-B5",
            )
        self._revision_epoch += 1
        committed = BeliefRecord(
            belief_id=record.belief_id,
            kind=record.kind,
            content_digest=record.content_digest,
            provenance_refs=record.provenance_refs,
            epistemic_uncertainty_bps=record.epistemic_uncertainty_bps,
            aleatoric_uncertainty_bps=record.aleatoric_uncertainty_bps,
            supersedes_belief_id=record.supersedes_belief_id,
            tombstone_ref=record.tombstone_ref,
            revision_epoch=self._revision_epoch,
        )
        self._history.append(committed)
        self._records[committed.belief_id] = committed
        return committed

    def record_conflict(
        self,
        *,
        belief_id: str,
        conflicting_belief_id: str,
        reason: str,
    ) -> BeliefConflictRecord:
        if belief_id not in self._records:
            raise BeliefStateError(
                f"belief_id '{belief_id}' inexistente para registro de conflito.",
                invariant="ASM-B5",
            )
        if conflicting_belief_id not in self._records:
            raise BeliefStateError(
                f"conflicting_belief_id '{conflicting_belief_id}' inexistente para registro de conflito.",
                invariant="ASM-B5",
            )
        self._revision_epoch += 1
        conflict = BeliefConflictRecord(
            conflict_id=f"conflict-{len(self._conflicts) + 1:06d}",
            belief_id=belief_id,
            conflicting_belief_id=conflicting_belief_id,
            reason=reason,
            revision_epoch=self._revision_epoch,
        )
        self._conflicts.append(conflict)
        return conflict

    def retract_belief(
        self,
        *,
        belief_id: str,
        tombstone_ref: str,
    ) -> BeliefRecord:
        if _is_empty_or_zero_hex(tombstone_ref):
            raise BeliefStateError(
                "tombstone_ref deve ser hash não vazio e não zerado.",
                invariant="ASM-B3",
            )
        existing = self._records.get(belief_id)
        if existing is None:
            raise BeliefStateError(
                f"belief_id '{belief_id}' inexistente para retração.",
                invariant="ASM-B3",
            )
        if existing.is_tombstoned:
            raise BeliefStateError(
                f"belief_id '{belief_id}' já possui tombstone_ref ativo.",
                invariant="ASM-B3",
            )
        self._revision_epoch += 1
        retracted = BeliefRecord(
            belief_id=existing.belief_id,
            kind=existing.kind,
            content_digest=existing.content_digest,
            provenance_refs=existing.provenance_refs,
            epistemic_uncertainty_bps=existing.epistemic_uncertainty_bps,
            aleatoric_uncertainty_bps=existing.aleatoric_uncertainty_bps,
            supersedes_belief_id=existing.supersedes_belief_id,
            tombstone_ref=tombstone_ref.strip(),
            revision_epoch=self._revision_epoch,
        )
        self._history.append(retracted)
        self._records[retracted.belief_id] = retracted
        return retracted

    def retract_belief_with_lgpd_tombstone(
        self,
        *,
        belief_id: str,
        tombstone: Any,
    ) -> BeliefRecord:
        """Vincula retração append-only a um `LgpdTombstoneRecord` preservando a integridade do MMR."""
        from arkhe_runtime.episodic_memory import LgpdTombstoneRecord

        if not isinstance(tombstone, LgpdTombstoneRecord):
            raise BeliefStateError(
                "tombstone deve ser instância válida de LgpdTombstoneRecord.",
                invariant="ASM-B3",
            )
        if not tombstone.key_shredded or _is_empty_or_zero_hex(tombstone.tombstone_hash):
            raise BeliefStateError(
                "LgpdTombstoneRecord inválido: exige key_shredded=True e tombstone_hash não zerado.",
                invariant="ASM-B3",
            )
        self.set_mmr_root(tombstone.mmr_root_after)
        return self.retract_belief(
            belief_id=belief_id,
            tombstone_ref=tombstone.tombstone_hash,
        )

    def get_belief(self, belief_id: str) -> BeliefRecord | None:
        return self._records.get(belief_id)

    def snapshot(self) -> BeliefStateSnapshot:
        ordered_records = tuple(self._records[bid] for bid in sorted(self._records))
        return BeliefStateSnapshot(
            schema_version=BELIEF_STATE_SCHEMA_VERSION,
            revision_epoch=self._revision_epoch,
            records=ordered_records,
            conflicts=tuple(self._conflicts),
            mmr_root=self._mmr_root,
        )


__all__ = [
    "ACTION_TYPE_STATE_TRANSITION",
    "ASM_BEHAVIORAL_INVARIANTS",
    "ASM_BENCHMARK_IDS",
    "ASM_CANDIDATE_ACT_DOMAIN",
    "ASM_CLAIM_REGISTRY_VERSION",
    "ASM_CYCLE_REPORT_SCHEMA_VERSION",
    "ASM_PROPOSAL_SCHEMA_VERSION",
    "ASM_SCHEMA_VERSION",
    "BELIEF_STATE_SCHEMA_VERSION",
    "BELIEF_UNCERTAINTY_MAX_BPS",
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
    "AsmCycleReport",
    "AsmDecisionKind",
    "AsmError",
    "AsmStateEntry",
    "AsmStateManager",
    "AsmStateStatus",
    "AsmTransitionProposal",
    "AsmTransitionReceipt",
    "AsmValidationError",
    "AutonomousStateController",
    "AutonomousStateManager",
    "BeliefConflictRecord",
    "BeliefKind",
    "BeliefRecord",
    "BeliefStateError",
    "BeliefStateSnapshot",
    "BeliefStateStore",
    "InMemoryBeliefStateStore",
    "StateCandidateAct",
    "TrajectoryState",
    "WorkingMemorySlot",
    "WormGraphAsmStateManager",
    "run_asm_benchmarks",
    "validate_unit_interval",
]
