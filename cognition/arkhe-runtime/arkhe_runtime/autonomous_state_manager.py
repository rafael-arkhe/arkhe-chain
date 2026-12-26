"""Contratos e interfaces para Autonomous State Management (ASM) de working memory.

Este módulo define a fronteira canônica de **working memory em tempo real**,
estritamente separada de:
- RAG passivo (`cognition/arkhe-rag`), voltado à recuperação sob demanda em corpora externos;
- Ancoragem/tombstones episódicos (`episodic_memory.py`);
- Ciclo de vida físico de KV cache Softspace² (`softspace2_kv_lifecycle.py`, `SS-I5..SS-I7`).

Toda proposta de transição de estado (`AsmTransitionProposal`) é serializada de
forma determinística sob a disciplina `UTF-8 -> NFC -> RFC 8785 JCS` delegada a
`arkhe_runtime.experiment_contract.sha256_jcs_canonical`, com validação fail-closed
para `uncertainty` e `relevance_score` em `[0.0, 1.0]` (rejeitando `NaN`/`Inf`).
"""

from __future__ import annotations

import hmac
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)

if TYPE_CHECKING:
    from arkhe_runtime.episodic_memory import WorkingMemorySnapshot
    from arkhe_runtime.metacognition.gate import SelfReferenceEnvelope

ASM_PROPOSAL_SCHEMA_VERSION = "arkhe.asm.transition-proposal.v1"
ASM_CYCLE_REPORT_SCHEMA_VERSION = "arkhe.asm.cycle-report.v1"
ACTION_TYPE_STATE_TRANSITION: int = 2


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


class AsmStateStatus(str, Enum):
    """Ciclo de vida semântico de um slot de working memory (sem deleção destrutiva)."""

    ACTIVE = "ACTIVE"
    COMPRESSED = "COMPRESSED"
    RETIRED = "RETIRED"


class AsmDecisionKind(str, Enum):
    """Decisão explícita emitida pelo controlador ASM durante o ciclo cognitivo."""

    RETAIN = "RETAIN"
    COMPRESS = "COMPRESS"
    RETIRE = "RETIRE"
    RETRO_REWEIGHT = "RETRO_REWEIGHT"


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
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot: ...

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
        metadata: Mapping[str, Any] | None = None,
        max_state_depth: int | None = None,
        max_self_reference_depth: int | None = None,
    ) -> WorkingMemorySnapshot:
        """Exporta snapshot fail-closed validado contra ciclos, `MAX_STATE_DEPTH` e `SelfReferenceEnvelope`."""
        from arkhe_runtime.episodic_memory import (
            WORKING_MEMORY_SNAPSHOT_SCHEMA_VERSION,
            SelfReferenceContinuityError,
            WorkingMemorySnapshot,
            _load_self_reference_primitives,
            deserialize_self_reference_envelope,
            serialize_self_reference_envelope,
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
        elif self._last_self_reference is not None:
            prev_env = self._last_self_reference
            candidate_env = envelope_cls(
                recursion_depth=prev_env.recursion_depth + 1,
                lineage_hashes=(*prev_env.lineage_hashes, lineage_entry),
                non_predatory_verdict=prev_env.non_predatory_verdict,
            )
            validated_env = deserialize_self_reference_envelope(
                candidate_env,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
            )
        else:
            root_env = envelope_cls(
                recursion_depth=0,
                lineage_hashes=(lineage_entry,),
                non_predatory_verdict=outcome_cls.PASS,
            )
            validated_env = deserialize_self_reference_envelope(
                root_env,
                max_depth=eff_ref_depth,
                max_state_depth=eff_state_depth,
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
        """Restaura snapshot cross-instância com validação fail-closed e rollback determinístico."""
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
                if any(
                    entry.startswith(f"{clean_target}:") for entry in validated_env.lineage_hashes
                ):
                    raise SelfReferenceContinuityError(
                        "FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:"
                        f"instance_already_in_lineage:{clean_target}"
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
        # Preserva o slot aposentado no mapa com ponteiro imutável — nunca usa `del`/`pop`.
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
        # Nunca executa `del`/`pop`; preserva histórico imutável de slots aposentados.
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

        # Enforce max_active_slots capacity via non-destructive retirement (never delete).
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
