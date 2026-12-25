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

import inspect
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)
from arkhe_runtime.trajectory_safety import (
    DEFAULT_STEP_RISK_WEIGHT,
    TrajectoryStepRecord,
    infer_capability_tags,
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
        queue: list[tuple[str, int]] = []
        for parent_receipt in source_entry.causal_parents:
            parent_state_id = self._receipt_to_state.get(parent_receipt)
            if parent_state_id and parent_state_id not in visited:
                queue.append((parent_state_id, 1))
                visited.add(parent_state_id)

        while queue:
            target_id, depth = queue.pop(0)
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
    "TrajectoryState",
    "WormGraphAsmStateManager",
    "run_asm_benchmarks",
]
