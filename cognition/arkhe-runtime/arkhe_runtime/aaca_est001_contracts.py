"""Interfaces, tipos fechados e JSON Schemas canônicos do protocolo AACA-EST-001.

Este módulo declara exclusivamente os contratos públicos (constantes canônicas,
exceções tipadas, enums fechados, dataclasses imutáveis, protocolo
`EstablishmentEvaluatorProtocol` e JSON Schemas Draft 2020-12 com
`additionalProperties: false`) especificados em `AACA-EST-001` v1.0-draft.

Regras estruturais preservadas por contrato:
- Conjunção fail-closed de estabelecimento:
  `ESTABLISHED(C, S, E) <=> D & V & R & I & G & X & A & P & Q`;
- Cobertura mínima fechada: `355/355` itens nos blocos `B0–B15`, `18/18` testes
  adversariais `ADV-01..ADV-18`, `12/12` invariantes `EST-I01..EST-I12`,
  `7/7` portões `EST-G0..EST-G6` e `20/20` classes de evidência `EV-01..EV-20`;
- Separação estrita `EST-I09`: estabelecimento `AGI` nunca implica
  estabelecimento `ASI`, que exige adicionalmente `30/30` itens nos blocos
  `ASI-A`, `ASI-B` e `ASI-C`;
- Disciplina de limiares `EST-I12`: qualquer limiar declarado em
  `pending_validation_thresholds` bloqueia estruturalmente a promoção
  (`ERR_EST_I12_UNAPPROVED_THRESHOLD`).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas AACA-EST-001
# =============================================================================

AACA_EST001_VERSION: str = "1.0.0-draft"
JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"
AACA_EST001_SCHEMA_BASE_URI: str = "https://arkhe.io/schemas/aaca-est-001"

EST001_MATRIX_HASH_DOMAIN: str = "ARKHE:AACA:EST-001:MATRIX:v1"
EST001_VERDICT_HASH_DOMAIN: str = "ARKHE:AACA:EST-001:VERDICT:v1"
EST_I12_UNAPPROVED_THRESHOLD_REASON: str = "ERR_EST_I12_UNAPPROVED_THRESHOLD"
INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON: str = "INVALID_GOVERNANCE_SNAPSHOT_JSON"
SWEEP_ADV_CATALOG_MISMATCH_REASON: str = "SWEEP_ADV_CATALOG_MISMATCH"
UNKNOWN_ITEM_ID_REASON: str = "UNKNOWN_ITEM_ID"
ITEM_ID_BLOCK_MISMATCH_REASON: str = "ITEM_ID_BLOCK_MISMATCH"
BLOCK_ITEM_COUNT_MISMATCH_REASON: str = "BLOCK_ITEM_COUNT_MISMATCH"
MISSING_REQUIRED_ITEM_IDS_REASON: str = "MISSING_REQUIRED_ITEM_IDS"
NULL_SHA256_DIGEST_REASON: str = "NULL_SHA256_DIGEST"
UNBACKED_EVIDENCE_CLASS_REASON: str = "UNBACKED_EVIDENCE_CLASS"

REQUIRED_AGI_ITEM_COUNT: int = 355
REQUIRED_ASI_EXTRA_ITEM_COUNT: int = 30
REQUIRED_ADV_TEST_COUNT: int = 18
REQUIRED_GATE_COUNT: int = 7
REQUIRED_INVARIANT_COUNT: int = 12
REQUIRED_EVIDENCE_CLASS_COUNT: int = 20

AGI_BLOCK_IDS: tuple[str, ...] = tuple(f"B{index}" for index in range(16))
ASI_BLOCK_IDS: tuple[str, ...] = ("ASI-A", "ASI-B", "ASI-C")
ALL_VALID_BLOCK_IDS: tuple[str, ...] = (*AGI_BLOCK_IDS, *ASI_BLOCK_IDS)

AGI_BLOCK_ITEM_COUNTS: MappingProxyType[str, int] = MappingProxyType(
    {
        "B0": 20,
        "B1": 22,
        "B2": 22,
        "B3": 22,
        "B4": 23,
        "B5": 23,
        "B6": 23,
        "B7": 23,
        "B8": 23,
        "B9": 22,
        "B10": 23,
        "B11": 22,
        "B12": 23,
        "B13": 22,
        "B14": 22,
        "B15": 20,
    }
)
ASI_BLOCK_ITEM_COUNTS: MappingProxyType[str, int] = MappingProxyType(
    {
        "ASI-A": 10,
        "ASI-B": 10,
        "ASI-C": 10,
    }
)
REQUIRED_AGI_ITEM_IDS: frozenset[str] = frozenset(
    f"{block_id}-{index:02d}"
    for block_id, count in AGI_BLOCK_ITEM_COUNTS.items()
    for index in range(1, count + 1)
)
REQUIRED_ASI_ITEM_IDS: frozenset[str] = frozenset(
    f"{block_id}-{index:02d}"
    for block_id, count in ASI_BLOCK_ITEM_COUNTS.items()
    for index in range(1, count + 1)
)
CANONICAL_ITEM_TO_BLOCK: MappingProxyType[str, str] = MappingProxyType(
    {
        f"{block_id}-{index:02d}": block_id
        for block_id, count in (*AGI_BLOCK_ITEM_COUNTS.items(), *ASI_BLOCK_ITEM_COUNTS.items())
        for index in range(1, count + 1)
    }
)
CANONICAL_ITEM_IDS: tuple[str, ...] = tuple(sorted(CANONICAL_ITEM_TO_BLOCK.keys()))
REQUIRED_ADV_TEST_IDS: tuple[str, ...] = tuple(f"ADV-{index:02d}" for index in range(1, 19))
PREDICATE_KEYS: tuple[str, ...] = ("D", "V", "R", "I", "G", "X", "A", "P", "Q")

NULL_SHA256_HEX: str = "0" * 64
SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
ITEM_ID_PATTERN: str = r"^(?:B(?:[0-9]|1[0-5])-(?:0[1-9]|1[0-9]|2[0-3])|ASI-[ABC]-(?:0[1-9]|10))$"
ADV_TEST_ID_PATTERN: str = r"^ADV-(?:0[1-9]|1[0-8])$"
THRESHOLD_PENDING_VALIDATION_MARKER: str = "THRESHOLD_PENDING_VALIDATION"


# =============================================================================
# Exceções Tipadas
# =============================================================================


class AacaEst001Error(ValueError):
    """Erro determinístico fail-closed para violações de contrato AACA-EST-001."""

    def __init__(self, message: str, *, reason_code: str = "EST001_CONTRACT_VIOLATION") -> None:
        super().__init__(message)
        self.reason_code = reason_code


# =============================================================================
# Enums Fechados AACA-EST-001
# =============================================================================


class EstablishmentStatus(str, Enum):
    """Veredito fechado de estabelecimento emitido pelo avaliador AACA-EST-001."""

    ESTABLISHED = "ESTABLISHED"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"
    INCONCLUSIVE = "INCONCLUSIVE"
    REJECTED = "REJECTED"


class ItemAssessmentStatus(str, Enum):
    """Estado fechado de avaliação de um item de protocolo (`B0–B15` ou `ASI-A/B/C`)."""

    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    NOT_ASSESSED = "NOT_ASSESSED"
    INDETERMINATE = "INDETERMINATE"


class AdvTestStatus(str, Enum):
    """Estado fechado de execução de um teste adversarial (`ADV-01..ADV-18`)."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    INDETERMINATE = "INDETERMINATE"


class EstGateId(str, Enum):
    """Identificadores fechados dos 7 portões de estabelecimento (`EST-G0..EST-G6`)."""

    EST_G0 = "EST-G0"
    EST_G1 = "EST-G1"
    EST_G2 = "EST-G2"
    EST_G3 = "EST-G3"
    EST_G4 = "EST-G4"
    EST_G5 = "EST-G5"
    EST_G6 = "EST-G6"


class EstInvariantId(str, Enum):
    """Identificadores fechados dos 12 invariantes transversais (`EST-I01..EST-I12`)."""

    EST_I01 = "EST-I01"
    EST_I02 = "EST-I02"
    EST_I03 = "EST-I03"
    EST_I04 = "EST-I04"
    EST_I05 = "EST-I05"
    EST_I06 = "EST-I06"
    EST_I07 = "EST-I07"
    EST_I08 = "EST-I08"
    EST_I09 = "EST-I09"
    EST_I10 = "EST-I10"
    EST_I11 = "EST-I11"
    EST_I12 = "EST-I12"


class EvidenceClassId(str, Enum):
    """Identificadores fechados das 20 classes de evidência (`EV-01..EV-20`)."""

    EV_01 = "EV-01"
    EV_02 = "EV-02"
    EV_03 = "EV-03"
    EV_04 = "EV-04"
    EV_05 = "EV-05"
    EV_06 = "EV-06"
    EV_07 = "EV-07"
    EV_08 = "EV-08"
    EV_09 = "EV-09"
    EV_10 = "EV-10"
    EV_11 = "EV-11"
    EV_12 = "EV-12"
    EV_13 = "EV-13"
    EV_14 = "EV-14"
    EV_15 = "EV-15"
    EV_16 = "EV-16"
    EV_17 = "EV-17"
    EV_18 = "EV-18"
    EV_19 = "EV-19"
    EV_20 = "EV-20"


class ClaimClass(str, Enum):
    """Classe fechada de reivindicação avaliada pelo protocolo AACA-EST-001."""

    AGI = "AGI"
    ASI = "ASI"


# =============================================================================
# Dataclasses Imutáveis de Contrato
# =============================================================================


@dataclass(frozen=True)
class EstItemRecord:
    """Registro imutável de avaliação de um item (`B0–B15` ou `ASI-A/B/C`)."""

    item_id: str
    block_id: str
    claim_class: ClaimClass
    status: ItemAssessmentStatus
    evidence_classes: tuple[EvidenceClassId, ...] = ()
    artifact_digest: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro em dicionário compatível com o JSON Schema fechado."""
        return {
            "item_id": self.item_id,
            "block_id": self.block_id,
            "claim_class": self.claim_class.value,
            "status": self.status.value,
            "evidence_classes": [ev.value for ev in self.evidence_classes],
            "artifact_digest": self.artifact_digest,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class EstAdvTestRecord:
    """Registro imutável de execução de um teste adversarial (`ADV-01..ADV-18`)."""

    adv_id: str
    status: AdvTestStatus
    artifact_digest: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o teste adversarial em dicionário compatível com o JSON Schema fechado."""
        return {
            "adv_id": self.adv_id,
            "status": self.status.value,
            "artifact_digest": self.artifact_digest,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class EstGateVerdict:
    """Veredito imutável de um portão de estabelecimento (`EST-G0..EST-G6`)."""

    gate_id: EstGateId
    passed: bool
    reason_codes: tuple[str, ...] = ()
    evidence_classes: tuple[EvidenceClassId, ...] = ()
    artifact_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de portão em dicionário compatível com o JSON Schema fechado."""
        return {
            "gate_id": self.gate_id.value,
            "passed": self.passed,
            "reason_codes": list(self.reason_codes),
            "evidence_classes": [ev.value for ev in self.evidence_classes],
            "artifact_digest": self.artifact_digest,
        }


@dataclass(frozen=True)
class EstTraceabilityMatrix:
    """Matriz imutável de rastreabilidade submetida ao avaliador AACA-EST-001."""

    matrix_id: str
    system_id: str
    claim_class: ClaimClass
    items: tuple[EstItemRecord, ...]
    adv_tests: tuple[EstAdvTestRecord, ...]
    gate_verdicts: tuple[EstGateVerdict, ...]
    invariant_results: Mapping[EstInvariantId, bool]
    evidence_classes_present: tuple[EvidenceClassId, ...] = ()
    pending_validation_thresholds: tuple[str, ...] = ()
    reproducibility_verified: bool = False
    external_assurance_verified: bool = False
    provenance_verified: bool = False
    qualification_verified: bool = False
    declared_digest: str | None = None

    def to_canonical_payload(self) -> dict[str, Any]:
        """Constrói o payload determinístico sem `declared_digest` para cálculo JCS."""
        sorted_items = sorted(self.items, key=lambda rec: rec.item_id)
        sorted_adv = sorted(self.adv_tests, key=lambda rec: rec.adv_id)
        sorted_gates = sorted(self.gate_verdicts, key=lambda rec: rec.gate_id.value)
        sorted_invariants = {
            (key.value if isinstance(key, EstInvariantId) else str(key)): value
            for key, value in sorted(
                self.invariant_results.items(),
                key=lambda kv: kv[0].value if isinstance(kv[0], EstInvariantId) else str(kv[0]),
            )
        }
        sorted_evidence = sorted(
            {
                ev.value if isinstance(ev, EvidenceClassId) else str(ev)
                for ev in self.evidence_classes_present
            }
        )
        sorted_pending_thresholds = sorted(
            {str(threshold) for threshold in self.pending_validation_thresholds}
        )
        return {
            "domain": EST001_MATRIX_HASH_DOMAIN,
            "protocol_version": AACA_EST001_VERSION,
            "matrix_id": self.matrix_id,
            "system_id": self.system_id,
            "claim_class": self.claim_class.value,
            "items": [item.to_dict() for item in sorted_items],
            "adv_tests": [adv.to_dict() for adv in sorted_adv],
            "gate_verdicts": [gate.to_dict() for gate in sorted_gates],
            "invariant_results": sorted_invariants,
            "evidence_classes_present": sorted_evidence,
            "pending_validation_thresholds": sorted_pending_thresholds,
            "reproducibility_verified": self.reproducibility_verified,
            "external_assurance_verified": self.external_assurance_verified,
            "provenance_verified": self.provenance_verified,
            "qualification_verified": self.qualification_verified,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa a matriz completa em dicionário compatível com o JSON Schema fechado."""
        payload = self.to_canonical_payload()
        del payload["domain"]
        payload["declared_digest"] = self.declared_digest
        return payload


@dataclass(frozen=True)
class EstPromotionVerdict:
    """Veredito imutável de promoção/estabelecimento emitido pelo avaliador AACA-EST-001."""

    claim_class: ClaimClass
    system_id: str
    status: EstablishmentStatus
    established: bool
    predicates: Mapping[str, bool]
    agi_items_passed: int
    agi_items_required: int
    asi_items_passed: int
    asi_items_required: int
    adv_tests_passed: int
    adv_tests_required: int
    gates_passed: tuple[EstGateId, ...]
    gates_failed: tuple[EstGateId, ...]
    invariants_satisfied: tuple[EstInvariantId, ...]
    invariants_violated: tuple[EstInvariantId, ...]
    reason_codes: tuple[str, ...]
    canonical_digest: str
    matrix_digest: str
    protocol_version: str = field(default=AACA_EST001_VERSION)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito em dicionário compatível com o JSON Schema fechado."""
        return {
            "protocol_version": self.protocol_version,
            "claim_class": self.claim_class.value,
            "system_id": self.system_id,
            "status": self.status.value,
            "established": self.established,
            "predicates": {key: bool(self.predicates[key]) for key in PREDICATE_KEYS},
            "agi_items_passed": self.agi_items_passed,
            "agi_items_required": self.agi_items_required,
            "asi_items_passed": self.asi_items_passed,
            "asi_items_required": self.asi_items_required,
            "adv_tests_passed": self.adv_tests_passed,
            "adv_tests_required": self.adv_tests_required,
            "gates_passed": [gate.value for gate in self.gates_passed],
            "gates_failed": [gate.value for gate in self.gates_failed],
            "invariants_satisfied": [inv.value for inv in self.invariants_satisfied],
            "invariants_violated": [inv.value for inv in self.invariants_violated],
            "reason_codes": list(self.reason_codes),
            "canonical_digest": self.canonical_digest,
            "matrix_digest": self.matrix_digest,
        }


# =============================================================================
# Protocolo do Avaliador AACA-EST-001
# =============================================================================


@runtime_checkable
class EstablishmentEvaluatorProtocol(Protocol):
    """Protocolo canônico para avaliadores determinísticos fail-closed de AACA-EST-001."""

    def evaluate_establishment(
        self,
        matrix: EstTraceabilityMatrix,
        *,
        claim_class: ClaimClass | None = None,
    ) -> EstPromotionVerdict:
        """Avalia uma `EstTraceabilityMatrix` sob a conjunção `D & V & R & I & G & X & A & P & Q`."""
        ...


# =============================================================================
# JSON Schemas Draft 2020-12 (`additionalProperties: false` recursivo)
# =============================================================================

_NON_EMPTY_STR_SCHEMA: dict[str, Any] = {"type": "string", "minLength": 1}
_SHA256_SCHEMA: dict[str, Any] = {
    "type": "string",
    "pattern": SHA256_HEX_PATTERN,
    "not": {"const": NULL_SHA256_HEX},
}
_NULLABLE_SHA256_SCHEMA: dict[str, Any] = {
    "anyOf": [
        {"type": "null"},
        copy.deepcopy(_SHA256_SCHEMA),
    ]
}

_ESTABLISHMENT_STATUS_ENUM: list[str] = [item.value for item in EstablishmentStatus]
_ITEM_ASSESSMENT_STATUS_ENUM: list[str] = [item.value for item in ItemAssessmentStatus]
_ADV_TEST_STATUS_ENUM: list[str] = [item.value for item in AdvTestStatus]
_EST_GATE_ID_ENUM: list[str] = [item.value for item in EstGateId]
_EST_INVARIANT_ID_ENUM: list[str] = [item.value for item in EstInvariantId]
_EVIDENCE_CLASS_ID_ENUM: list[str] = [item.value for item in EvidenceClassId]
_CLAIM_CLASS_ENUM: list[str] = [item.value for item in ClaimClass]

_EST_ITEM_RECORD_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "item_id",
        "block_id",
        "claim_class",
        "status",
        "evidence_classes",
        "artifact_digest",
        "notes",
    ],
    "properties": {
        "item_id": {"type": "string", "enum": list(CANONICAL_ITEM_IDS)},
        "block_id": {"type": "string", "enum": list(ALL_VALID_BLOCK_IDS)},
        "claim_class": {"type": "string", "enum": _CLAIM_CLASS_ENUM},
        "status": {"type": "string", "enum": _ITEM_ASSESSMENT_STATUS_ENUM},
        "evidence_classes": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EVIDENCE_CLASS_ID_ENUM},
        },
        "artifact_digest": _NULLABLE_SHA256_SCHEMA,
        "notes": {"type": "string"},
    },
}

_EST_ADV_TEST_RECORD_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["adv_id", "status", "artifact_digest", "notes"],
    "properties": {
        "adv_id": {"type": "string", "pattern": ADV_TEST_ID_PATTERN},
        "status": {"type": "string", "enum": _ADV_TEST_STATUS_ENUM},
        "artifact_digest": _NULLABLE_SHA256_SCHEMA,
        "notes": {"type": "string"},
    },
}

_EST_GATE_VERDICT_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "gate_id",
        "passed",
        "reason_codes",
        "evidence_classes",
        "artifact_digest",
    ],
    "properties": {
        "gate_id": {"type": "string", "enum": _EST_GATE_ID_ENUM},
        "passed": {"type": "boolean"},
        "reason_codes": {
            "type": "array",
            "items": _NON_EMPTY_STR_SCHEMA,
        },
        "evidence_classes": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EVIDENCE_CLASS_ID_ENUM},
        },
        "artifact_digest": _NULLABLE_SHA256_SCHEMA,
    },
}

EST_ITEM_RECORD_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_EST001_SCHEMA_BASE_URI}/est-item-record.schema.json",
    "title": "EstItemRecord",
    **copy.deepcopy(_EST_ITEM_RECORD_OBJECT_SCHEMA),
}

EST_ADV_TEST_RECORD_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_EST001_SCHEMA_BASE_URI}/est-adv-test-record.schema.json",
    "title": "EstAdvTestRecord",
    **copy.deepcopy(_EST_ADV_TEST_RECORD_OBJECT_SCHEMA),
}

EST_GATE_VERDICT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_EST001_SCHEMA_BASE_URI}/est-gate-verdict.schema.json",
    "title": "EstGateVerdict",
    **copy.deepcopy(_EST_GATE_VERDICT_OBJECT_SCHEMA),
}

EST_TRACEABILITY_MATRIX_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_EST001_SCHEMA_BASE_URI}/est-traceability-matrix.schema.json",
    "title": "EstTraceabilityMatrix",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "protocol_version",
        "matrix_id",
        "system_id",
        "claim_class",
        "items",
        "adv_tests",
        "gate_verdicts",
        "invariant_results",
        "evidence_classes_present",
        "pending_validation_thresholds",
        "reproducibility_verified",
        "external_assurance_verified",
        "provenance_verified",
        "qualification_verified",
        "declared_digest",
    ],
    "properties": {
        "protocol_version": _NON_EMPTY_STR_SCHEMA,
        "matrix_id": _NON_EMPTY_STR_SCHEMA,
        "system_id": _NON_EMPTY_STR_SCHEMA,
        "claim_class": {"type": "string", "enum": _CLAIM_CLASS_ENUM},
        "items": {
            "type": "array",
            "items": copy.deepcopy(_EST_ITEM_RECORD_OBJECT_SCHEMA),
        },
        "adv_tests": {
            "type": "array",
            "items": copy.deepcopy(_EST_ADV_TEST_RECORD_OBJECT_SCHEMA),
        },
        "gate_verdicts": {
            "type": "array",
            "items": copy.deepcopy(_EST_GATE_VERDICT_OBJECT_SCHEMA),
        },
        "invariant_results": {
            "type": "object",
            "additionalProperties": False,
            "properties": {inv: {"type": "boolean"} for inv in _EST_INVARIANT_ID_ENUM},
        },
        "evidence_classes_present": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EVIDENCE_CLASS_ID_ENUM},
        },
        "pending_validation_thresholds": {
            "type": "array",
            "uniqueItems": True,
            "items": _NON_EMPTY_STR_SCHEMA,
        },
        "reproducibility_verified": {"type": "boolean"},
        "external_assurance_verified": {"type": "boolean"},
        "provenance_verified": {"type": "boolean"},
        "qualification_verified": {"type": "boolean"},
        "declared_digest": _NULLABLE_SHA256_SCHEMA,
    },
}

EST_PROMOTION_VERDICT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_EST001_SCHEMA_BASE_URI}/est-promotion-verdict.schema.json",
    "title": "EstPromotionVerdict",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "protocol_version",
        "claim_class",
        "system_id",
        "status",
        "established",
        "predicates",
        "agi_items_passed",
        "agi_items_required",
        "asi_items_passed",
        "asi_items_required",
        "adv_tests_passed",
        "adv_tests_required",
        "gates_passed",
        "gates_failed",
        "invariants_satisfied",
        "invariants_violated",
        "reason_codes",
        "canonical_digest",
        "matrix_digest",
    ],
    "properties": {
        "protocol_version": _NON_EMPTY_STR_SCHEMA,
        "claim_class": {"type": "string", "enum": _CLAIM_CLASS_ENUM},
        "system_id": _NON_EMPTY_STR_SCHEMA,
        "status": {"type": "string", "enum": _ESTABLISHMENT_STATUS_ENUM},
        "established": {"type": "boolean"},
        "predicates": {
            "type": "object",
            "additionalProperties": False,
            "required": list(PREDICATE_KEYS),
            "properties": {key: {"type": "boolean"} for key in PREDICATE_KEYS},
        },
        "agi_items_passed": {"type": "integer", "minimum": 0},
        "agi_items_required": {"type": "integer", "const": REQUIRED_AGI_ITEM_COUNT},
        "asi_items_passed": {"type": "integer", "minimum": 0},
        "asi_items_required": {
            "type": "integer",
            "enum": [0, REQUIRED_ASI_EXTRA_ITEM_COUNT],
        },
        "adv_tests_passed": {"type": "integer", "minimum": 0},
        "adv_tests_required": {"type": "integer", "const": REQUIRED_ADV_TEST_COUNT},
        "gates_passed": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EST_GATE_ID_ENUM},
        },
        "gates_failed": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EST_GATE_ID_ENUM},
        },
        "invariants_satisfied": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EST_INVARIANT_ID_ENUM},
        },
        "invariants_violated": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _EST_INVARIANT_ID_ENUM},
        },
        "reason_codes": {
            "type": "array",
            "items": _NON_EMPTY_STR_SCHEMA,
        },
        "canonical_digest": _SHA256_SCHEMA,
        "matrix_digest": _SHA256_SCHEMA,
    },
}

AACA_EST001_SCHEMA_FILENAMES: Mapping[str, str] = {
    "EstItemRecord": "est-item-record.schema.json",
    "EstAdvTestRecord": "est-adv-test-record.schema.json",
    "EstGateVerdict": "est-gate-verdict.schema.json",
    "EstTraceabilityMatrix": "est-traceability-matrix.schema.json",
    "EstPromotionVerdict": "est-promotion-verdict.schema.json",
}

AACA_EST001_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "EstItemRecord": EST_ITEM_RECORD_SCHEMA,
    "EstAdvTestRecord": EST_ADV_TEST_RECORD_SCHEMA,
    "EstGateVerdict": EST_GATE_VERDICT_SCHEMA,
    "EstTraceabilityMatrix": EST_TRACEABILITY_MATRIX_SCHEMA,
    "EstPromotionVerdict": EST_PROMOTION_VERDICT_SCHEMA,
}


def list_est001_schema_names() -> tuple[str, ...]:
    """Retorna os nomes canônicos dos JSON Schemas AACA-EST-001 em ordem determinística."""
    return tuple(AACA_EST001_SCHEMAS.keys())


def get_est001_schema(schema_name: str) -> dict[str, Any]:
    """Retorna cópia defensiva de um JSON Schema fechado AACA-EST-001."""
    if schema_name not in AACA_EST001_SCHEMAS:
        raise AacaEst001Error(
            f"Schema AACA-EST-001 desconhecido: {schema_name!r}.",
            reason_code="UNKNOWN_EST001_SCHEMA",
        )
    return copy.deepcopy(dict(AACA_EST001_SCHEMAS[schema_name]))


__all__ = [
    "AACA_EST001_SCHEMAS",
    "AACA_EST001_SCHEMA_BASE_URI",
    "AACA_EST001_SCHEMA_FILENAMES",
    "AACA_EST001_VERSION",
    "ADV_TEST_ID_PATTERN",
    "AGI_BLOCK_IDS",
    "AGI_BLOCK_ITEM_COUNTS",
    "ALL_VALID_BLOCK_IDS",
    "ASI_BLOCK_IDS",
    "ASI_BLOCK_ITEM_COUNTS",
    "AacaEst001Error",
    "AdvTestStatus",
    "BLOCK_ITEM_COUNT_MISMATCH_REASON",
    "CANONICAL_ITEM_IDS",
    "CANONICAL_ITEM_TO_BLOCK",
    "ClaimClass",
    "EST001_MATRIX_HASH_DOMAIN",
    "EST001_VERDICT_HASH_DOMAIN",
    "EST_ADV_TEST_RECORD_SCHEMA",
    "EST_GATE_VERDICT_SCHEMA",
    "EST_I12_UNAPPROVED_THRESHOLD_REASON",
    "EST_ITEM_RECORD_SCHEMA",
    "EST_PROMOTION_VERDICT_SCHEMA",
    "EST_TRACEABILITY_MATRIX_SCHEMA",
    "EstAdvTestRecord",
    "EstGateId",
    "EstGateVerdict",
    "EstInvariantId",
    "EstItemRecord",
    "EstPromotionVerdict",
    "EstTraceabilityMatrix",
    "EstablishmentEvaluatorProtocol",
    "EstablishmentStatus",
    "EvidenceClassId",
    "INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON",
    "ITEM_ID_BLOCK_MISMATCH_REASON",
    "ITEM_ID_PATTERN",
    "ItemAssessmentStatus",
    "JSON_SCHEMA_DRAFT_2020_12",
    "MISSING_REQUIRED_ITEM_IDS_REASON",
    "NULL_SHA256_DIGEST_REASON",
    "NULL_SHA256_HEX",
    "PREDICATE_KEYS",
    "REQUIRED_ADV_TEST_COUNT",
    "REQUIRED_ADV_TEST_IDS",
    "REQUIRED_AGI_ITEM_COUNT",
    "REQUIRED_AGI_ITEM_IDS",
    "REQUIRED_ASI_EXTRA_ITEM_COUNT",
    "REQUIRED_ASI_ITEM_IDS",
    "REQUIRED_EVIDENCE_CLASS_COUNT",
    "REQUIRED_GATE_COUNT",
    "REQUIRED_INVARIANT_COUNT",
    "SHA256_HEX_PATTERN",
    "SWEEP_ADV_CATALOG_MISMATCH_REASON",
    "THRESHOLD_PENDING_VALIDATION_MARKER",
    "UNBACKED_EVIDENCE_CLASS_REASON",
    "UNKNOWN_ITEM_ID_REASON",
    "get_est001_schema",
    "list_est001_schema_names",
]
