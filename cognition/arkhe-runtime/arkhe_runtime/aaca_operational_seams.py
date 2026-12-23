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
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.aaca_gates import (
    AacaEpistemicState as GateAacaEpistemicState,
)
from arkhe_runtime.aaca_gates import (
    EpistemicStateDerivation,
)

AACA_OPERATIONAL_SEAMS_VERSION = "arkhe.aaca.operational-seams.v1"
AACA_RECEIPT_REF_DOMAIN = b"ARKHE:AACA:COMPETENCE_RECEIPT_REF:v1\x00"

REASON_REJECTED_NO_ADMISSION = "REJECTED_NO_ADMISSION"
REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE = "REJECTED_INSUFFICIENT_EPISTEMIC_STATE"
REASON_REJECTED_ALGORITHM_MISMATCH = "REJECTED_ALGORITHM_MISMATCH"
REASON_REJECTED_CONTAINMENT_L5_ABSORBING = "REJECTED_CONTAINMENT_L5_ABSORBING"
REASON_REJECTED_MISSING_FINALITY_RECEIPT = "REJECTED_MISSING_FINALITY_RECEIPT"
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

GATE_TO_OPERATIONAL_EPISTEMIC_STATE: Mapping[GateAacaEpistemicState, AacaEpistemicState] = (
    MappingProxyType(
        {
            GateAacaEpistemicState.HYPOTHESIS: AacaEpistemicState.UNVERIFIED,
            GateAacaEpistemicState.EMPIRICALLY_TESTED: AacaEpistemicState.EMPIRICALLY_TESTED,
            GateAacaEpistemicState.CALIBRATED_UNDER_SHIFT: (
                AacaEpistemicState.EMPIRICALLY_CALIBRATED
            ),
            GateAacaEpistemicState.FORMALLY_VERIFIED: AacaEpistemicState.FORMALLY_VERIFIED,
            GateAacaEpistemicState.PRODUCTION_CONTAINED: AacaEpistemicState.FORMALLY_VERIFIED,
        }
    )
)

_GATE_EPISTEMIC_STATE_BY_NAME: Mapping[str, GateAacaEpistemicState] = MappingProxyType(
    {state.value: state for state in GateAacaEpistemicState}
)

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
    """Verifica se o `epistemic_state` derivado satisfaz o piso mínimo do nível `L0–L5`.

    `L5` é absorvente (paridade com `episodic_memory.py`): nenhum estado epistêmico
    habilita execução autônoma sob `L5`.
    """
    state = AacaEpistemicState.parse(derived_epistemic_state)
    level = validate_containment_level(containment_level)
    if level == "L5":
        return False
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

    @classmethod
    def from_s4_derivation(
        cls,
        derivation: EpistemicStateDerivation,
        *,
        algorithm_card_digest: str,
        required_containment_level: ContainmentLevel,
        gate_verdicts_digest: str | None = None,
        algorithm_id: str | None = None,
        gate_id: str | None = None,
        signed_finality_receipt_digest: str | None = None,
        bridge: EpistemicStateBridgeProtocol | None = None,
    ) -> AacaCompetenceReceiptRef:
        """Constrói `AacaCompetenceReceiptRef` a partir de `EpistemicStateDerivation` (Seam S4 -> S5)."""
        active_bridge = _resolve_epistemic_state_bridge(bridge)
        translated_state = active_bridge.translate_derivation(derivation)
        verdicts_digest = (
            gate_verdicts_digest
            if gate_verdicts_digest is not None
            else derivation.derivation_digest
        )
        return cls(
            algorithm_card_digest=algorithm_card_digest,
            gate_verdicts_digest=verdicts_digest,
            derived_epistemic_state=translated_state,
            required_containment_level=required_containment_level,
            algorithm_id=algorithm_id,
            gate_id=gate_id,
            signed_finality_receipt_digest=signed_finality_receipt_digest,
        )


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
    MISSING_OBSERVED_DIGESTS = "MISSING_OBSERVED_DIGESTS"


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
class EpistemicStateBridgeProtocol(Protocol):
    """Protocolo adaptador fail-closed do Seam S4 -> S5 para tradução de `epistemic_state`.

    Traduz estados derivados no plano de gates (`aaca_gates.AacaEpistemicState`) para o
    vocabulário operacional consumido pelo Seam S5 (`aaca_operational_seams.AacaEpistemicState`),
    rejeitando em modo fail-closed qualquer estado desconhecido, não mapeado ou fora do contrato.
    """

    def translate(
        self,
        source_state: GateAacaEpistemicState | AacaEpistemicState | str,
    ) -> AacaEpistemicState:
        """Traduz `source_state` para `aaca_operational_seams.AacaEpistemicState` em modo fail-closed."""
        ...

    def translate_derivation(
        self,
        derivation: EpistemicStateDerivation,
    ) -> AacaEpistemicState:
        """Traduz o estado derivado de um `EpistemicStateDerivation` (Seam S4) em modo fail-closed."""
        ...


@runtime_checkable
class SeamS5ActionGateBinder(Protocol):
    """Protocolo fail-closed do Seam S5 (`D -> E`) que vincula `AacaCompetenceReceiptRef` ao `ActionGate`."""

    def bind_action_gate(
        self,
        receipt_ref: AacaCompetenceReceiptRef | None,
        *,
        requested_containment_level: ContainmentLevel,
        algorithm_id: str | None = None,
        require_signed_finality_receipt: bool = False,
    ) -> SeamS5BindingVerdict:
        """Valida em modo fail-closed se o recibo AACA autoriza execução sob o nível `L0–L5`.

        Contrato fail-closed:
        - `L5` é absorvente: nunca admite execução autônoma, rejeitando com
          `REASON_REJECTED_CONTAINMENT_L5_ABSORBING`.
        - Quando `algorithm_id` é solicitado pelo chamador, exige correspondência exata
          (`receipt_ref.algorithm_id == algorithm_id`), rejeitando com
          `REASON_REJECTED_ALGORITHM_MISMATCH` inclusive quando `receipt_ref.algorithm_id is None`.
        - Para contenção efetiva `>= L2`, `require_signed_finality_receipt=True` ou
          `derived_epistemic_state` em `(BOUNDED_VERIFIED, FORMALLY_VERIFIED)`, exige
          `signed_finality_receipt_digest` presente, válido em SHA-256 e não zerado
          (rejeitando com `REASON_REJECTED_MISSING_FINALITY_RECEIPT`).
        """
        ...


@runtime_checkable
class SeamS6EffectLedgerReconciler(Protocol):
    """Protocolo fail-closed do Seam S6 (`E -> B`) para reconciliação pós-efeito no `Effect Ledger v1`."""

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
        """Verifica divergência de digests, ausência de digests observados ou invalidação pós-efeito.

        Contrato fail-closed:
        - Exige ambos `observed_algorithm_card_digest` e `observed_gate_verdicts_digest`
          fornecidos (não-`None`) e coincidentes para emitir `RECONCILED` / `Commit`.
        - Quando qualquer digest observado está ausente (`None`), emite
          `SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS` com `reconciled=False`,
          `requires_hold=True` e `recommended_ledger_state` igual a `Compensate` ou
          `RECONCILIATION_REQUIRED`.
        """
        ...


class DefaultEpistemicStateBridge:
    """Implementação canônica fail-closed do protocolo `EpistemicStateBridgeProtocol`.

    Mapeia explicitamente todos os estados de `aaca_gates.AacaEpistemicState` para
    `aaca_operational_seams.AacaEpistemicState` sem promover níveis epistêmicos e
    rejeitando qualquer valor não mapeado ou de enum incompatível.
    """

    def translate(
        self,
        source_state: GateAacaEpistemicState | AacaEpistemicState | str,
    ) -> AacaEpistemicState:
        """Traduz `source_state` para `aaca_operational_seams.AacaEpistemicState` em modo fail-closed."""
        if isinstance(source_state, GateAacaEpistemicState):
            mapped = GATE_TO_OPERATIONAL_EPISTEMIC_STATE.get(source_state)
            if mapped is not None:
                return mapped
            raise AacaOperationalSeamError(
                f"Estado epistêmico de gate AACA não mapeado: {source_state!r}.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        if isinstance(source_state, AacaEpistemicState):
            return source_state
        if isinstance(source_state, Enum):
            raise AacaOperationalSeamError(
                "Enum epistêmico incompatível com a ponte S4 -> S5: "
                f"{type(source_state).__name__}.{source_state.name}.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        if isinstance(source_state, str):
            normalized = source_state.strip().upper()
            if normalized in _GATE_EPISTEMIC_STATE_BY_NAME:
                return GATE_TO_OPERATIONAL_EPISTEMIC_STATE[
                    _GATE_EPISTEMIC_STATE_BY_NAME[normalized]
                ]
            if normalized in _EPISTEMIC_STATE_BY_NAME:
                return _EPISTEMIC_STATE_BY_NAME[normalized]
        raise AacaOperationalSeamError(
            f"Estado epistêmico AACA inválido ou não mapeado na ponte S4 -> S5: {source_state!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-I9",
        )

    def translate_derivation(
        self,
        derivation: EpistemicStateDerivation,
    ) -> AacaEpistemicState:
        """Traduz `EpistemicStateDerivation` (Seam S4) para `AacaEpistemicState` operacional."""
        if not isinstance(derivation, EpistemicStateDerivation):
            raise AacaOperationalSeamError(
                "derivation deve ser instância válida de EpistemicStateDerivation (Seam S4).",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        if not isinstance(derivation.epistemic_state, GateAacaEpistemicState):
            raise AacaOperationalSeamError(
                "derivation.epistemic_state deve ser instância de aaca_gates.AacaEpistemicState.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        if (
            derivation.transitively_invalidated
            and derivation.epistemic_state is not GateAacaEpistemicState.HYPOTHESIS
        ):
            raise AacaOperationalSeamError(
                "Derivação S4 marcada como transitively_invalidated não pode manter estado "
                f"elevado ({derivation.epistemic_state.value}).",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        return self.translate(derivation.epistemic_state)


def _resolve_epistemic_state_bridge(
    bridge: EpistemicStateBridgeProtocol | None,
) -> EpistemicStateBridgeProtocol:
    if bridge is None:
        return DefaultEpistemicStateBridge()
    if not isinstance(bridge, EpistemicStateBridgeProtocol):
        raise AacaOperationalSeamError(
            "bridge deve implementar o protocolo EpistemicStateBridgeProtocol.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-I9",
        )
    return bridge


def bridge_gate_epistemic_state(
    source_state: GateAacaEpistemicState | AacaEpistemicState | str,
    *,
    bridge: EpistemicStateBridgeProtocol | None = None,
) -> AacaEpistemicState:
    """Traduz `aaca_gates.AacaEpistemicState` para `aaca_operational_seams.AacaEpistemicState`."""
    return _resolve_epistemic_state_bridge(bridge).translate(source_state)


class DefaultSeamS5ActionGateBinder:
    """Implementação canônica fail-closed do protocolo `SeamS5ActionGateBinder`."""

    def bind_action_gate(
        self,
        receipt_ref: AacaCompetenceReceiptRef | None,
        *,
        requested_containment_level: ContainmentLevel,
        algorithm_id: str | None = None,
        require_signed_finality_receipt: bool = False,
    ) -> SeamS5BindingVerdict:
        """Valida recibo AACA e suficiência de `derived_epistemic_state` para `L0–L5`."""
        req_level = validate_containment_level(
            requested_containment_level,
            field_name="requested_containment_level",
        )
        req_algo = (
            validate_aaca_algorithm_id(algorithm_id, field_name="algorithm_id")
            if algorithm_id is not None
            else None
        )
        min_for_req = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[req_level]

        if not isinstance(receipt_ref, AacaCompetenceReceiptRef):
            return SeamS5BindingVerdict(
                admitted=False,
                reason_code=(
                    REASON_REJECTED_CONTAINMENT_L5_ABSORBING
                    if req_level == "L5"
                    else REASON_REJECTED_NO_ADMISSION
                ),
                effective_containment_level=req_level,
                minimum_required_epistemic_state=min_for_req,
                derived_epistemic_state=None,
            )

        effective_level = max_containment_level(
            req_level,
            receipt_ref.required_containment_level,
        )
        min_required = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[effective_level]
        ref_digest = receipt_ref.receipt_ref_digest()

        # L5 é absorvente (semântica canônica de episodic_memory.py): nunca admite execução autônoma.
        if effective_level == "L5":
            return SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_CONTAINMENT_L5_ABSORBING,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=receipt_ref.derived_epistemic_state,
                algorithm_card_digest=receipt_ref.algorithm_card_digest,
                gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )
        if req_algo is not None and receipt_ref.algorithm_id != req_algo:
            return SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_ALGORITHM_MISMATCH,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=receipt_ref.derived_epistemic_state,
                algorithm_card_digest=receipt_ref.algorithm_card_digest,
                gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )

        if not receipt_ref.satisfies_containment_level(req_level):
            return SeamS5BindingVerdict(
                admitted=False,
                reason_code=REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
                effective_containment_level=effective_level,
                minimum_required_epistemic_state=min_required,
                derived_epistemic_state=receipt_ref.derived_epistemic_state,
                algorithm_card_digest=receipt_ref.algorithm_card_digest,
                gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
                receipt_ref_digest=ref_digest,
            )

        requires_finality = (
            require_signed_finality_receipt
            or CONTAINMENT_LEVEL_ORDER[effective_level] >= CONTAINMENT_LEVEL_ORDER["L2"]
            or receipt_ref.derived_epistemic_state
            in (
                AacaEpistemicState.BOUNDED_VERIFIED,
                AacaEpistemicState.FORMALLY_VERIFIED,
            )
        )
        if requires_finality:
            finality_digest = receipt_ref.signed_finality_receipt_digest
            if finality_digest is None:
                return SeamS5BindingVerdict(
                    admitted=False,
                    reason_code=REASON_REJECTED_MISSING_FINALITY_RECEIPT,
                    effective_containment_level=effective_level,
                    minimum_required_epistemic_state=min_required,
                    derived_epistemic_state=receipt_ref.derived_epistemic_state,
                    algorithm_card_digest=receipt_ref.algorithm_card_digest,
                    gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
                    receipt_ref_digest=ref_digest,
                )
            try:
                validate_aaca_digest_hex(
                    finality_digest,
                    field_name="signed_finality_receipt_digest",
                    invariant="AACA-S5",
                )
            except AacaOperationalSeamError:
                return SeamS5BindingVerdict(
                    admitted=False,
                    reason_code=REASON_REJECTED_MISSING_FINALITY_RECEIPT,
                    effective_containment_level=effective_level,
                    minimum_required_epistemic_state=min_required,
                    derived_epistemic_state=receipt_ref.derived_epistemic_state,
                    algorithm_card_digest=receipt_ref.algorithm_card_digest,
                    gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
                    receipt_ref_digest=ref_digest,
                )

        return SeamS5BindingVerdict(
            admitted=True,
            reason_code="ADMITTED_AACA_SEAM_S5",
            effective_containment_level=effective_level,
            minimum_required_epistemic_state=min_required,
            derived_epistemic_state=receipt_ref.derived_epistemic_state,
            algorithm_card_digest=receipt_ref.algorithm_card_digest,
            gate_verdicts_digest=receipt_ref.gate_verdicts_digest,
            receipt_ref_digest=ref_digest,
        )


class DefaultSeamS6EffectLedgerReconciler:
    """Implementação canônica fail-closed do protocolo `SeamS6EffectLedgerReconciler`."""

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
        """Verifica integridade pós-efeito do cartão algorítmico e vereditos de gate."""
        fallback_state: Literal["Compensate", "RECONCILIATION_REQUIRED"] = (
            "Compensate" if compensate_on_divergence else "RECONCILIATION_REQUIRED"
        )

        if not isinstance(expected_receipt_ref, AacaCompetenceReceiptRef):
            return SeamS6ReconciliationRecord(
                operation_id=operation_id,
                status=SeamS6ReconciliationStatus.MISSING_RECEIPT,
                reconciled=False,
                requires_hold=True,
                recommended_ledger_state=fallback_state,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:missing_aaca_receipt_ref",
                observed_algorithm_card_digest=observed_algorithm_card_digest,
                observed_gate_verdicts_digest=observed_gate_verdicts_digest,
            )

        expected_card = expected_receipt_ref.algorithm_card_digest
        expected_verdicts = expected_receipt_ref.gate_verdicts_digest

        normalized_invalidated = frozenset(
            d.strip().lower() for d in invalidated_card_digests if isinstance(d, str)
        )
        if algorithm_card_invalidated or expected_card in normalized_invalidated:
            return SeamS6ReconciliationRecord(
                operation_id=operation_id,
                status=SeamS6ReconciliationStatus.CARD_INVALIDATED,
                reconciled=False,
                requires_hold=True,
                recommended_ledger_state=fallback_state,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:algorithm_card_invalidated",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=observed_algorithm_card_digest,
                observed_gate_verdicts_digest=observed_gate_verdicts_digest,
            )

        card_non_str = observed_algorithm_card_digest is not None and not isinstance(
            observed_algorithm_card_digest, str
        )
        verdicts_non_str = observed_gate_verdicts_digest is not None and not isinstance(
            observed_gate_verdicts_digest, str
        )
        obs_card = (
            observed_algorithm_card_digest.strip().lower()
            if isinstance(observed_algorithm_card_digest, str)
            and observed_algorithm_card_digest.strip()
            else None
        )
        obs_verdicts = (
            observed_gate_verdicts_digest.strip().lower()
            if isinstance(observed_gate_verdicts_digest, str)
            and observed_gate_verdicts_digest.strip()
            else None
        )

        card_diverged = card_non_str or (obs_card is not None and obs_card != expected_card)
        verdicts_diverged = verdicts_non_str or (
            obs_verdicts is not None and obs_verdicts != expected_verdicts
        )
        if card_diverged or verdicts_diverged:
            parts: list[str] = []
            if card_diverged:
                parts.append("algorithm_card_digest_mismatch")
            if verdicts_diverged:
                parts.append("gate_verdicts_digest_mismatch")
            return SeamS6ReconciliationRecord(
                operation_id=operation_id,
                status=SeamS6ReconciliationStatus.DIGEST_DIVERGENCE,
                reconciled=False,
                requires_hold=True,
                recommended_ledger_state=fallback_state,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{','.join(parts)}",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=obs_card,
                observed_gate_verdicts_digest=obs_verdicts,
            )

        if obs_card is None or obs_verdicts is None:
            missing_parts: list[str] = []
            if obs_card is None:
                missing_parts.append("missing_observed_algorithm_card_digest")
            if obs_verdicts is None:
                missing_parts.append("missing_observed_gate_verdicts_digest")
            return SeamS6ReconciliationRecord(
                operation_id=operation_id,
                status=SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS,
                reconciled=False,
                requires_hold=True,
                recommended_ledger_state=fallback_state,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{','.join(missing_parts)}",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=obs_card,
                observed_gate_verdicts_digest=obs_verdicts,
            )

        return SeamS6ReconciliationRecord(
            operation_id=operation_id,
            status=SeamS6ReconciliationStatus.RECONCILED,
            reconciled=True,
            requires_hold=False,
            recommended_ledger_state="Commit",
            reason="aaca_seam_s6_reconciled",
            algorithm_card_digest=expected_card,
            gate_verdicts_digest=expected_verdicts,
            observed_algorithm_card_digest=obs_card,
            observed_gate_verdicts_digest=obs_verdicts,
        )
