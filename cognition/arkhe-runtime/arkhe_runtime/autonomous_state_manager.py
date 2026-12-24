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
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)

ASM_PROPOSAL_SCHEMA_VERSION = "arkhe.asm.transition-proposal.v1"
ASM_CYCLE_REPORT_SCHEMA_VERSION = "arkhe.asm.cycle-report.v1"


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

    def evaluate_cycle(
        self,
        signals: Sequence[Mapping[str, Any]],
        *,
        mutate: bool = True,
    ) -> AsmCycleReport: ...

    def get_slot(self, slot_id: str) -> WorkingMemorySlot | None: ...

    def slots(self) -> tuple[WorkingMemorySlot, ...]: ...
