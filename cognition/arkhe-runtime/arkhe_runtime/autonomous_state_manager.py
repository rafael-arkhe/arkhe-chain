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
        self._slots: dict[str, WorkingMemorySlot] = {}
        self._order: list[str] = []
        self._proposals: list[AsmTransitionProposal] = []
        self._seq: int = 0

    def clone(self) -> AutonomousStateManager:
        """Retorna cópia isolada para avaliação contrafactual (`mutate=False`)."""
        copied = AutonomousStateManager(
            max_active_slots=self.max_active_slots,
            compress_uncertainty_threshold=self.compress_uncertainty_threshold,
            retire_uncertainty_threshold=self.retire_uncertainty_threshold,
        )
        copied._slots = dict(self._slots)
        copied._order = list(self._order)
        copied._proposals = list(self._proposals)
        copied._seq = self._seq
        return copied

    def _next_proposal_id(self, decision: AsmDecisionKind, slot_id: str) -> str:
        self._seq += 1
        return f"asm-{self._seq:06d}-{decision.value.lower()}-{slot_id}"

    def get_slot(self, slot_id: str) -> WorkingMemorySlot | None:
        return self._slots.get(slot_id)

    def slots(self) -> tuple[WorkingMemorySlot, ...]:
        return tuple(self._slots[sid] for sid in self._order if sid in self._slots)

    def proposals(self) -> tuple[AsmTransitionProposal, ...]:
        return tuple(self._proposals)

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
        target = self if mutate else self.clone()
        cycle_proposals: list[AsmTransitionProposal] = []

        for idx, signal in enumerate(signals):
            if not isinstance(signal, Mapping):
                raise AsmValidationError(
                    f"Sinal ASM #{idx} deve ser Mapping; recebido {type(signal).__name__}.",
                    invariant="ASM-G1",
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
