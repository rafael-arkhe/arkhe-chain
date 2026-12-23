"""Contratos de interface dos Seams Operacionais AACA (S5 e S6).

Define os tipos imutáveis e protocolos fail-closed que acoplam o grafo AACA
(algoritmos `A1–A23`, gates `A-G0..A-G8` e `epistemic_state` derivado de artefato)
aos contratos operacionais canônicos já existentes em `rafael-arkhe/arkhe-chain`:

- **Seam S5 (`D -> E`):** vincula `AacaCompetenceReceiptRef` ao `ActionGate` e aos
  níveis canônicos de contenção `L0–L5`, bloqueando em modo fail-closed qualquer
  execução sem recibo válido ou com `derived_epistemic_state` insuficiente;
- **Seam S6 (`E -> B`):** propaga `algorithm_card_digest` e `gate_verdicts_digest`
  no `Effect Ledger v1` (`arkhe.effect-ledger.v1`) e define o protocolo de
  reconciliação pós-efeito (`Compensate` / `RECONCILIATION_REQUIRED` + `HOLD`)
  diante de divergência de digest ou invalidação do cartão algorítmico.

Este módulo declara exclusivamente os contratos de fronteira (sem criar runtime
paralelo de `ActionGate`, contenção ou `Effect Ledger`).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

AACA_OPERATIONAL_SEAMS_VERSION = "arkhe.aaca.operational-seams.v1"
AACA_RECEIPT_REF_DOMAIN = b"ARKHE:AACA:COMPETENCE_RECEIPT_REF:v1\x00"

REASON_REJECTED_NO_ADMISSION = "REJECTED_NO_ADMISSION"
REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE = "REJECTED_INSUFFICIENT_EPISTEMIC_STATE"
REASON_REJECTED_ALGORITHM_MISMATCH = "REJECTED_ALGORITHM_MISMATCH"
REASON_REJECTED_UNRECONCILED_FAILURE = "REJECTED_UNRECONCILED_FAILURE"

ContainmentLevel = Literal["L0", "L1", "L2", "L3", "L4", "L5"]

CANONICAL_CONTAINMENT_LEVELS: tuple[ContainmentLevel, ...] = (
    "L0",
    "L1",
    "L2",
    "L3",
    "L4",
    "L5",
)

CONTAINMENT_LEVEL_ORDER: Mapping[ContainmentLevel, int] = {
    "L0": 0,
    "L1": 1,
    "L2": 2,
    "L3": 3,
    "L4": 4,
    "L5": 5,
}

_ZERO_SHA256_HEX = "0" * 64
_AACA_ALGORITHM_ID_RE = re.compile(r"^A(?:[1-9]|1[0-9]|2[0-3])$")
_AACA_GATE_ID_RE = re.compile(r"^A-G[0-8]$")


class AacaOperationalSeamError(ValueError):
    """Erro determinístico fail-closed de validação dos contratos AACA S5/S6."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_REJECTED_NO_ADMISSION,
        invariant: str = "AACA-S5",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class AacaEpistemicState(str, Enum):
    """Estado epistêmico derivado de artefato na Arquitetura AACA (invariante AACA-I9)."""

    UNVERIFIED = "UNVERIFIED"
    EMPIRICALLY_TESTED = "EMPIRICALLY_TESTED"
    EMPIRICALLY_CALIBRATED = "EMPIRICALLY_CALIBRATED"
    BOUNDED_VERIFIED = "BOUNDED_VERIFIED"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"

    @property
    def rank(self) -> int:
        """Retorna a ordem estrita de força epistêmica (`0..4`)."""
        return _EPISTEMIC_STATE_RANK[self]

    @classmethod
    def parse(cls, value: AacaEpistemicState | str) -> AacaEpistemicState:
        """Normaliza `AacaEpistemicState` em modo estritamente fail-closed."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            normalized = value.strip().upper()
            if normalized in _EPISTEMIC_STATE_BY_NAME:
                return _EPISTEMIC_STATE_BY_NAME[normalized]
        raise AacaOperationalSeamError(
            f"Estado epistêmico AACA inválido: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-I9",
        )


_EPISTEMIC_STATE_RANK: Mapping[AacaEpistemicState, int] = {
    AacaEpistemicState.UNVERIFIED: 0,
    AacaEpistemicState.EMPIRICALLY_TESTED: 1,
    AacaEpistemicState.EMPIRICALLY_CALIBRATED: 2,
    AacaEpistemicState.BOUNDED_VERIFIED: 3,
    AacaEpistemicState.FORMALLY_VERIFIED: 4,
}

_EPISTEMIC_STATE_BY_NAME: Mapping[str, AacaEpistemicState] = {
    state.value: state for state in AacaEpistemicState
}

MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL: Mapping[ContainmentLevel, AacaEpistemicState] = {
    "L0": AacaEpistemicState.EMPIRICALLY_TESTED,
    "L1": AacaEpistemicState.EMPIRICALLY_TESTED,
    "L2": AacaEpistemicState.EMPIRICALLY_CALIBRATED,
    "L3": AacaEpistemicState.BOUNDED_VERIFIED,
    "L4": AacaEpistemicState.FORMALLY_VERIFIED,
    "L5": AacaEpistemicState.FORMALLY_VERIFIED,
}


def validate_containment_level(
    value: Any, *, field_name: str = "containment_level"
) -> ContainmentLevel:
    """Valida e normaliza um nível canônico de contenção `L0–L5` em modo fail-closed."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' deve ser nível canônico L0–L5, recebido {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if normalized not in CONTAINMENT_LEVEL_ORDER:
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' inválido ({value!r}); esperado um de {CANONICAL_CONTAINMENT_LEVELS}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized  # type: ignore[return-value]


def validate_aaca_digest_hex(
    value: Any,
    *,
    field_name: str,
    invariant: str = "AACA-S5",
) -> str:
    """Valida um digest SHA-256 de 64 hexadecimais minúsculos e não zerado."""
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' deve conter exatamente 64 hexadecimais minúsculos.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        ) from exc
    if value == _ZERO_SHA256_HEX:
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' não pode ser o digest zerado ({_ZERO_SHA256_HEX}).",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        )
    return value


def validate_aaca_algorithm_id(value: Any, *, field_name: str = "algorithm_id") -> str:
    """Valida um identificador canônico de algoritmo AACA (`A1`..`A23`)."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' deve ser string no intervalo A1..A23: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if not _AACA_ALGORITHM_ID_RE.match(normalized):
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' inválido ({value!r}); esperado A1..A23.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized


def validate_aaca_gate_id(value: Any, *, field_name: str = "gate_id") -> str:
    """Valida um identificador canônico de gate AACA (`A-G0`..`A-G8`)."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' deve ser string no intervalo A-G0..A-G8: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if not _AACA_GATE_ID_RE.match(normalized):
        raise AacaOperationalSeamError(
            f"Campo '{field_name}' inválido ({value!r}); esperado A-G0..A-G8.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized


def max_containment_level(*levels: ContainmentLevel | None) -> ContainmentLevel:
    """Retorna o nível de contenção mais estrito (`L0..L5`) entre os níveis informados."""
    valid = [validate_containment_level(lvl) for lvl in levels if lvl is not None]
    if not valid:
        raise AacaOperationalSeamError(
            "Ao menos um nível de contenção L0–L5 deve ser informado.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return max(valid, key=lambda lvl: CONTAINMENT_LEVEL_ORDER[lvl])


def epistemic_state_satisfies_containment(
    derived_epistemic_state: AacaEpistemicState | str,
    containment_level: ContainmentLevel,
) -> bool:
    """Verifica se o `epistemic_state` derivado satisfaz o piso mínimo do nível `L0–L5`."""
    state = AacaEpistemicState.parse(derived_epistemic_state)
    level = validate_containment_level(containment_level)
    minimum = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[level]
    return state.rank >= minimum.rank


@dataclass(frozen=True)
class AacaCompetenceReceiptRef:
    """Referência imutável de recibo de competência algorítmica AACA para Seams S5 e S6.

    Transporta os digests canônicos do `AlgorithmCard` e dos vereditos de gate
    (`A-G0..A-G8`), o `derived_epistemic_state` derivado de artefato e o nível de
    contenção operacional `L0–L5` exigido antes da autorização no `ActionGate`.
    """

    algorithm_card_digest: str
    gate_verdicts_digest: str
    derived_epistemic_state: AacaEpistemicState
    required_containment_level: ContainmentLevel
    algorithm_id: str | None = None
    gate_id: str | None = None
    signed_finality_receipt_digest: str | None = None

    def __post_init__(self) -> None:
        card_digest = validate_aaca_digest_hex(
            self.algorithm_card_digest,
            field_name="algorithm_card_digest",
        )
        verdicts_digest = validate_aaca_digest_hex(
            self.gate_verdicts_digest,
            field_name="gate_verdicts_digest",
        )
        parsed_state = AacaEpistemicState.parse(self.derived_epistemic_state)
        parsed_level = validate_containment_level(
            self.required_containment_level,
            field_name="required_containment_level",
        )
        parsed_algo = (
            validate_aaca_algorithm_id(self.algorithm_id, field_name="algorithm_id")
            if self.algorithm_id is not None
            else None
        )
        parsed_gate = (
            validate_aaca_gate_id(self.gate_id, field_name="gate_id")
            if self.gate_id is not None
            else None
        )
        parsed_finality = (
            validate_aaca_digest_hex(
                self.signed_finality_receipt_digest,
                field_name="signed_finality_receipt_digest",
            )
            if self.signed_finality_receipt_digest is not None
            else None
        )
        object.__setattr__(self, "algorithm_card_digest", card_digest)
        object.__setattr__(self, "gate_verdicts_digest", verdicts_digest)
        object.__setattr__(self, "derived_epistemic_state", parsed_state)
        object.__setattr__(self, "required_containment_level", parsed_level)
        object.__setattr__(self, "algorithm_id", parsed_algo)
        object.__setattr__(self, "gate_id", parsed_gate)
        object.__setattr__(self, "signed_finality_receipt_digest", parsed_finality)

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna representação dicionário determinística do recibo AACA."""
        payload: dict[str, Any] = {
            "algorithm_card_digest": self.algorithm_card_digest,
            "derived_epistemic_state": self.derived_epistemic_state.value,
            "gate_verdicts_digest": self.gate_verdicts_digest,
            "required_containment_level": self.required_containment_level,
        }
        if self.algorithm_id is not None:
            payload["algorithm_id"] = self.algorithm_id
        if self.gate_id is not None:
            payload["gate_id"] = self.gate_id
        if self.signed_finality_receipt_digest is not None:
            payload["signed_finality_receipt_digest"] = self.signed_finality_receipt_digest
        return payload

    def receipt_ref_digest(self) -> str:
        """Calcula o digest SHA-256 canônico desta referência de recibo AACA."""
        encoded = json.dumps(
            self.canonical_payload(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return hashlib.sha256(AACA_RECEIPT_REF_DOMAIN + encoded).hexdigest()

    def satisfies_containment_level(self, requested_level: ContainmentLevel) -> bool:
        """Verifica se o estado epistêmico derivado cobre tanto o nível do recibo quanto o solicitado."""
        effective_level = max_containment_level(self.required_containment_level, requested_level)
        return epistemic_state_satisfies_containment(self.derived_epistemic_state, effective_level)


@dataclass(frozen=True)
class SeamS5BindingVerdict:
    """Veredito determinístico fail-closed emitido pelo protocolo `SeamS5ActionGateBinder`."""

    admitted: bool
    reason_code: str
    effective_containment_level: ContainmentLevel
    minimum_required_epistemic_state: AacaEpistemicState
    derived_epistemic_state: AacaEpistemicState | None
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    receipt_ref_digest: str | None = None


class SeamS6ReconciliationStatus(str, Enum):
    """Resultado determinístico da reconciliação pós-efeito do Seam S6 (`E -> B`)."""

    RECONCILED = "RECONCILED"
    DIGEST_DIVERGENCE = "DIGEST_DIVERGENCE"
    CARD_INVALIDATED = "CARD_INVALIDATED"
    MISSING_RECEIPT = "MISSING_RECEIPT"


@dataclass(frozen=True)
class SeamS6ReconciliationRecord:
    """Registro auditável da reconciliação pós-efeito no Seam S6 (`Effect Ledger v1`)."""

    operation_id: str
    status: SeamS6ReconciliationStatus
    reconciled: bool
    requires_hold: bool
    recommended_ledger_state: Literal["Commit", "Compensate", "RECONCILIATION_REQUIRED"]
    reason: str
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    observed_algorithm_card_digest: str | None = None
    observed_gate_verdicts_digest: str | None = None


@runtime_checkable
class SeamS5ActionGateBinder(Protocol):
    """Protocolo do Seam S5 (`D -> E`) que vincula `AacaCompetenceReceiptRef` ao `ActionGate`."""

    def bind_action_gate(
        self,
        receipt_ref: AacaCompetenceReceiptRef | None,
        *,
        requested_containment_level: ContainmentLevel,
        algorithm_id: str | None = None,
    ) -> SeamS5BindingVerdict:
        """Valida em modo fail-closed se o recibo AACA autoriza execução sob o nível `L0–L5`."""
        ...


@runtime_checkable
class SeamS6EffectLedgerReconciler(Protocol):
    """Protocolo do Seam S6 (`E -> B`) para reconciliação pós-efeito no `Effect Ledger v1`."""

    def reconcile_effect(
        self,
        *,
        operation_id: str,
        expected_receipt_ref: AacaCompetenceReceiptRef | None,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        algorithm_card_invalidated: bool = False,
        invalidated_card_digests: frozenset[str] = frozenset(),
        compensate_on_divergence: bool = False,
    ) -> SeamS6ReconciliationRecord:
        """Detecta divergência de digests ou invalidação do cartão algorítmico pós-efeito."""
        ...
