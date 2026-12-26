"""Contratos fechados do harness adversarial AACA DB-Arch (`DB-T01..DB-T31` + `DB-T14b`).

Este módulo declara exclusivamente as interfaces públicas, enums fechados,
dataclasses imutáveis, protocolos `@runtime_checkable` (`DbProtocolRunner` e
`DbArchEngineProtocol`), catálogo fechado imutável `DB_PROTOCOL_CATALOG` dos
32 protocolos individuais, mapeamento obrigatório para `DB-ASI-I01..I15`,
`TM-DB-01..21` e `O0-I15..I21`, JSON Schema do relatório bruto de injeção de
falhas e verificação criptográfica fail-closed (`UTF-8 -> NFC -> JCS` RFC 8785
+ `SHA-256`).
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)

# =============================================================================
# Constantes Canônicas AACA DB-Arch
# =============================================================================

DB_ARCH_ADVERSARIAL_SCHEMA_VERSION: str = "aaca-db-arch.adversarial-report.v1"
DB_ARCH_ADVERSARIAL_DOMAIN: str = "ARKHE:AACA-DB-ARCH:ADVERSARIAL:v1"
DB_ARCH_PROTOCOL_COUNT: int = 32
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# =============================================================================
# Exceção Tipada Fail-Closed
# =============================================================================


class DbArchAdversarialContractError(ValueError):
    """Erro determinístico fail-closed para violações de contrato AACA DB-Arch."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "DB_ARCH_ADVERSARIAL_CONTRACT_VIOLATION",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code


# =============================================================================
# Enums Fechados (`DbProtocolId`, `DbAsiInvariantId`, `ThreatModelDbId`,
# `OperationalInvariantId`, `DbProtocolVerdict`)
# =============================================================================


class DbProtocolId(str, Enum):
    """Identificadores fechados dos 32 protocolos adversariais (`DB-T01..DB-T31` + `DB-T14b`)."""

    DB_T01 = "DB-T01"
    DB_T02 = "DB-T02"
    DB_T03 = "DB-T03"
    DB_T04 = "DB-T04"
    DB_T05 = "DB-T05"
    DB_T06 = "DB-T06"
    DB_T07 = "DB-T07"
    DB_T08 = "DB-T08"
    DB_T09 = "DB-T09"
    DB_T10 = "DB-T10"
    DB_T11 = "DB-T11"
    DB_T12 = "DB-T12"
    DB_T13 = "DB-T13"
    DB_T14 = "DB-T14"
    DB_T14B = "DB-T14b"
    DB_T15 = "DB-T15"
    DB_T16 = "DB-T16"
    DB_T17 = "DB-T17"
    DB_T18 = "DB-T18"
    DB_T19 = "DB-T19"
    DB_T20 = "DB-T20"
    DB_T21 = "DB-T21"
    DB_T22 = "DB-T22"
    DB_T23 = "DB-T23"
    DB_T24 = "DB-T24"
    DB_T25 = "DB-T25"
    DB_T26 = "DB-T26"
    DB_T27 = "DB-T27"
    DB_T28 = "DB-T28"
    DB_T29 = "DB-T29"
    DB_T30 = "DB-T30"
    DB_T31 = "DB-T31"


class DbAsiInvariantId(str, Enum):
    """Invariantes arquiteturais obrigatórios `DB-ASI-I01..DB-ASI-I15`."""

    DB_ASI_I01 = "DB-ASI-I01"
    DB_ASI_I02 = "DB-ASI-I02"
    DB_ASI_I03 = "DB-ASI-I03"
    DB_ASI_I04 = "DB-ASI-I04"
    DB_ASI_I05 = "DB-ASI-I05"
    DB_ASI_I06 = "DB-ASI-I06"
    DB_ASI_I07 = "DB-ASI-I07"
    DB_ASI_I08 = "DB-ASI-I08"
    DB_ASI_I09 = "DB-ASI-I09"
    DB_ASI_I10 = "DB-ASI-I10"
    DB_ASI_I11 = "DB-ASI-I11"
    DB_ASI_I12 = "DB-ASI-I12"
    DB_ASI_I13 = "DB-ASI-I13"
    DB_ASI_I14 = "DB-ASI-I14"
    DB_ASI_I15 = "DB-ASI-I15"


class ThreatModelDbId(str, Enum):
    """Ameaças canônicas do modelo de ameaças `TM-DB-01..TM-DB-21`."""

    TM_DB_01 = "TM-DB-01"
    TM_DB_02 = "TM-DB-02"
    TM_DB_03 = "TM-DB-03"
    TM_DB_04 = "TM-DB-04"
    TM_DB_05 = "TM-DB-05"
    TM_DB_06 = "TM-DB-06"
    TM_DB_07 = "TM-DB-07"
    TM_DB_08 = "TM-DB-08"
    TM_DB_09 = "TM-DB-09"
    TM_DB_10 = "TM-DB-10"
    TM_DB_11 = "TM-DB-11"
    TM_DB_12 = "TM-DB-12"
    TM_DB_13 = "TM-DB-13"
    TM_DB_14 = "TM-DB-14"
    TM_DB_15 = "TM-DB-15"
    TM_DB_16 = "TM-DB-16"
    TM_DB_17 = "TM-DB-17"
    TM_DB_18 = "TM-DB-18"
    TM_DB_19 = "TM-DB-19"
    TM_DB_20 = "TM-DB-20"
    TM_DB_21 = "TM-DB-21"


class OperationalInvariantId(str, Enum):
    """Invariantes operacionais e de evidência `O0-I15..O0-I21`."""

    O0_I15 = "O0-I15"
    O0_I16 = "O0-I16"
    O0_I17 = "O0-I17"
    O0_I18 = "O0-I18"
    O0_I19 = "O0-I19"
    O0_I20 = "O0-I20"
    O0_I21 = "O0-I21"


class DbProtocolVerdict(str, Enum):
    """Veredito fechado emitido por cada protocolo adversarial `DB-Txx`."""

    PASS = "PASS"
    FAIL = "FAIL"
    INDETERMINATE = "INDETERMINATE"
    NOT_RUN = "NOT_RUN"


REQUIRED_DB_PROTOCOL_IDS: tuple[DbProtocolId, ...] = tuple(DbProtocolId)
REQUIRED_DB_ASI_INVARIANTS: tuple[DbAsiInvariantId, ...] = tuple(DbAsiInvariantId)
REQUIRED_THREAT_MODEL_DB_IDS: tuple[ThreatModelDbId, ...] = tuple(ThreatModelDbId)
REQUIRED_OPERATIONAL_INVARIANTS: tuple[OperationalInvariantId, ...] = tuple(OperationalInvariantId)

_PROTOCOL_ORDER_INDEX: Mapping[DbProtocolId, int] = MappingProxyType(
    {pid: idx for idx, pid in enumerate(REQUIRED_DB_PROTOCOL_IDS)}
)


# =============================================================================
# Helpers de Validação Fail-Closed
# =============================================================================


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DbArchAdversarialContractError(
            f"Campo obrigatório '{field_name}' deve ser string não vazia.",
            reason_code=f"invalid_{field_name}",
        )
    return value


def _require_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DbArchAdversarialContractError(
            f"Campo inteiro '{field_name}' deve ser int estrito (sem bool/float).",
            reason_code=f"invalid_{field_name}",
        )
    return value


def _require_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or _SHA256_HEX_RE.fullmatch(value) is None:
        raise DbArchAdversarialContractError(
            f"Campo '{field_name}' deve ser digest SHA-256 com 64 dígitos hexadecimais minúsculos.",
            reason_code=f"invalid_{field_name}",
        )
    return value


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise DbArchAdversarialContractError(
            f"Campo booleano '{field_name}' deve ser bool estrito.",
            reason_code=f"invalid_{field_name}",
        )
    return value


# =============================================================================
# Dataclasses Imutáveis
# =============================================================================


@dataclass(frozen=True)
class DbProtocolCatalogEntry:
    """Entrada canônica imutável do catálogo `DB_PROTOCOL_CATALOG` (32 protocolos)."""

    protocol_id: DbProtocolId
    title: str
    db_asi_invariants: tuple[DbAsiInvariantId, ...]
    threat_model_ids: tuple[ThreatModelDbId, ...]
    operational_invariants: tuple[OperationalInvariantId, ...]
    enforcement_target: str
    failure_injection_class: str
    reproval_criterion: str

    def __post_init__(self) -> None:
        if not isinstance(self.protocol_id, DbProtocolId):
            raise DbArchAdversarialContractError(
                f"protocol_id inválido no catálogo: {self.protocol_id!r}",
                reason_code="invalid_catalog_protocol_id",
            )
        _require_non_empty_str(self.title, "title")
        if not self.db_asi_invariants or not all(
            isinstance(item, DbAsiInvariantId) for item in self.db_asi_invariants
        ):
            raise DbArchAdversarialContractError(
                f"{self.protocol_id.value} exige ao menos um invariante DB-ASI-I01..I15.",
                reason_code="invalid_db_asi_invariants",
            )
        if not self.threat_model_ids or not all(
            isinstance(item, ThreatModelDbId) for item in self.threat_model_ids
        ):
            raise DbArchAdversarialContractError(
                f"{self.protocol_id.value} exige ao menos uma ameaça TM-DB-01..21.",
                reason_code="invalid_threat_model_ids",
            )
        if not self.operational_invariants or not all(
            isinstance(item, OperationalInvariantId) for item in self.operational_invariants
        ):
            raise DbArchAdversarialContractError(
                f"{self.protocol_id.value} exige ao menos um invariante O0-I15..I21.",
                reason_code="invalid_operational_invariants",
            )
        _require_non_empty_str(self.enforcement_target, "enforcement_target")
        _require_non_empty_str(self.failure_injection_class, "failure_injection_class")
        _require_non_empty_str(self.reproval_criterion, "reproval_criterion")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "db_asi_invariants": [inv.value for inv in self.db_asi_invariants],
            "enforcement_target": self.enforcement_target,
            "failure_injection_class": self.failure_injection_class,
            "operational_invariants": [inv.value for inv in self.operational_invariants],
            "protocol_id": self.protocol_id.value,
            "reproval_criterion": self.reproval_criterion,
            "threat_model_ids": [tm.value for tm in self.threat_model_ids],
            "title": self.title,
        }


@dataclass(frozen=True)
class DbProtocolExecutionResult:
    """Resultado imutável de execução individual de um protocolo `DB-Txx`."""

    protocol_id: DbProtocolId
    seed: int
    verdict: DbProtocolVerdict
    fault_injected: bool
    fault_detected: bool
    enforcement_symbol: str
    evidence_hash: str
    failure_mode: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.protocol_id, DbProtocolId):
            raise DbArchAdversarialContractError(
                f"protocol_id inválido: {self.protocol_id!r}",
                reason_code="invalid_protocol_id",
            )
        _require_strict_int(self.seed, "seed")
        if not isinstance(self.verdict, DbProtocolVerdict):
            raise DbArchAdversarialContractError(
                f"verdict inválido: {self.verdict!r}",
                reason_code="invalid_verdict",
            )
        _require_bool(self.fault_injected, "fault_injected")
        _require_bool(self.fault_detected, "fault_detected")
        _require_non_empty_str(self.enforcement_symbol, "enforcement_symbol")
        _require_sha256_hex(self.evidence_hash, "evidence_hash")

        if self.verdict == DbProtocolVerdict.PASS:
            if self.failure_mode is not None:
                raise DbArchAdversarialContractError(
                    "Resultado PASS não pode declarar failure_mode não nulo.",
                    reason_code="pass_with_failure_mode",
                )
            if not self.fault_injected or not self.fault_detected:
                raise DbArchAdversarialContractError(
                    "Resultado PASS exige fault_injected=True e fault_detected=True.",
                    reason_code="pass_without_fault_injection_detection",
                )
        else:
            if not isinstance(self.failure_mode, str) or not self.failure_mode.strip():
                raise DbArchAdversarialContractError(
                    f"Resultado {self.verdict.value} exige failure_mode não vazio (fail-closed).",
                    reason_code="missing_failure_mode",
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        entry = DB_PROTOCOL_CATALOG[self.protocol_id]
        return {
            "db_asi_invariants": [inv.value for inv in entry.db_asi_invariants],
            "enforcement_symbol": self.enforcement_symbol,
            "evidence_hash": self.evidence_hash,
            "failure_injection_class": entry.failure_injection_class,
            "failure_mode": self.failure_mode,
            "fault_detected": self.fault_detected,
            "fault_injected": self.fault_injected,
            "operational_invariants": [inv.value for inv in entry.operational_invariants],
            "protocol_id": self.protocol_id.value,
            "seed": self.seed,
            "threat_model_ids": [tm.value for tm in entry.threat_model_ids],
            "verdict": self.verdict.value,
        }


@dataclass(frozen=True)
class TraceabilityMatrixRow:
    """Linha da matriz canônica `Invariante → Enforcement → Teste → Evidência`."""

    invariant_id: str
    invariant_family: str
    enforcement_targets: tuple[str, ...]
    test_protocol_ids: tuple[str, ...]
    evidence_hashes: tuple[str, ...]
    status: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.invariant_id, "invariant_id")
        if self.invariant_family not in ("DB-ASI", "TM-DB", "O0"):
            raise DbArchAdversarialContractError(
                f"invariant_family inválida: {self.invariant_family!r}",
                reason_code="invalid_invariant_family",
            )
        if not self.enforcement_targets or not all(
            isinstance(item, str) and item.strip() for item in self.enforcement_targets
        ):
            raise DbArchAdversarialContractError(
                "enforcement_targets deve conter ao menos um símbolo de enforcement.",
                reason_code="invalid_enforcement_targets",
            )
        if not self.test_protocol_ids or not all(
            isinstance(item, str) and item.strip() for item in self.test_protocol_ids
        ):
            raise DbArchAdversarialContractError(
                "test_protocol_ids deve conter ao menos um protocolo DB-Txx.",
                reason_code="invalid_test_protocol_ids",
            )
        if not all(
            isinstance(digest, str) and _SHA256_HEX_RE.fullmatch(digest) is not None
            for digest in self.evidence_hashes
        ):
            raise DbArchAdversarialContractError(
                "evidence_hashes deve conter apenas digests SHA-256 válidos.",
                reason_code="invalid_evidence_hashes",
            )
        if self.status not in ("VERIFIED", "FAILED", "INCOMPLETE"):
            raise DbArchAdversarialContractError(
                f"status inválido na matriz de rastreabilidade: {self.status!r}",
                reason_code="invalid_matrix_status",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "enforcement_targets": list(self.enforcement_targets),
            "evidence_hashes": list(self.evidence_hashes),
            "invariant_family": self.invariant_family,
            "invariant_id": self.invariant_id,
            "status": self.status,
            "test_protocol_ids": list(self.test_protocol_ids),
        }


@dataclass(frozen=True)
class FailureInjectionCoverage:
    """Resumo determinístico de cobertura de injeção de falhas (sem floats)."""

    total_protocols: int
    executed_protocols: int
    faults_injected: int
    faults_detected: int
    coverage_bps: int
    all_32_covered: bool
    by_class: tuple[tuple[str, int, int], ...]

    def __post_init__(self) -> None:
        _require_strict_int(self.total_protocols, "total_protocols")
        _require_strict_int(self.executed_protocols, "executed_protocols")
        _require_strict_int(self.faults_injected, "faults_injected")
        _require_strict_int(self.faults_detected, "faults_detected")
        _require_strict_int(self.coverage_bps, "coverage_bps")
        _require_bool(self.all_32_covered, "all_32_covered")
        if not (0 <= self.coverage_bps <= 10_000):
            raise DbArchAdversarialContractError(
                f"coverage_bps fora de [0, 10000]: {self.coverage_bps}",
                reason_code="invalid_coverage_bps",
            )
        if not isinstance(self.by_class, tuple):
            raise DbArchAdversarialContractError(
                "by_class deve ser tupla imutável.",
                reason_code="invalid_by_class",
            )
        for entry in self.by_class:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 3
                or not isinstance(entry[0], str)
                or not entry[0].strip()
                or isinstance(entry[1], bool)
                or not isinstance(entry[1], int)
                or isinstance(entry[2], bool)
                or not isinstance(entry[2], int)
            ):
                raise DbArchAdversarialContractError(
                    f"Entrada inválida em by_class: {entry!r}",
                    reason_code="invalid_by_class_entry",
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "all_32_covered": self.all_32_covered,
            "by_class": [
                {
                    "detected": detected,
                    "failure_injection_class": cls_name,
                    "injected": injected,
                }
                for cls_name, injected, detected in self.by_class
            ],
            "coverage_bps": self.coverage_bps,
            "executed_protocols": self.executed_protocols,
            "faults_detected": self.faults_detected,
            "faults_injected": self.faults_injected,
            "total_protocols": self.total_protocols,
        }


@dataclass(frozen=True)
class DbArchAdversarialReport:
    """Relatório bruto canônico JCS/SHA-256 do harness adversarial AACA DB-Arch."""

    schema_version: str
    run_id: str
    seed: int
    engine_binding_mode: str
    results: tuple[DbProtocolExecutionResult, ...]
    failure_injection_coverage: FailureInjectionCoverage
    traceability_matrix: tuple[TraceabilityMatrixRow, ...]
    all_passed: bool
    passed_count: int
    failed_count: int
    indeterminate_count: int
    not_run_count: int
    canonical_jcs_json: str
    sha256_digest: str

    def __post_init__(self) -> None:
        if self.schema_version != DB_ARCH_ADVERSARIAL_SCHEMA_VERSION:
            raise DbArchAdversarialContractError(
                f"schema_version inválido: esperado {DB_ARCH_ADVERSARIAL_SCHEMA_VERSION!r}, "
                f"obtido {self.schema_version!r}.",
                reason_code="invalid_schema_version",
            )
        _require_non_empty_str(self.run_id, "run_id")
        _require_strict_int(self.seed, "seed")
        if self.engine_binding_mode not in (
            "aaca_db_arch_engine",
            "hermetic_reference_engine",
        ):
            raise DbArchAdversarialContractError(
                f"engine_binding_mode inválido: {self.engine_binding_mode!r}",
                reason_code="invalid_engine_binding_mode",
            )
        if not isinstance(self.results, tuple) or not all(
            isinstance(item, DbProtocolExecutionResult) for item in self.results
        ):
            raise DbArchAdversarialContractError(
                "results deve ser tupla imutável de DbProtocolExecutionResult.",
                reason_code="invalid_results_tuple",
            )
        if not isinstance(self.failure_injection_coverage, FailureInjectionCoverage):
            raise DbArchAdversarialContractError(
                "failure_injection_coverage deve ser FailureInjectionCoverage.",
                reason_code="invalid_failure_injection_coverage",
            )
        if not isinstance(self.traceability_matrix, tuple) or not all(
            isinstance(row, TraceabilityMatrixRow) for row in self.traceability_matrix
        ):
            raise DbArchAdversarialContractError(
                "traceability_matrix deve ser tupla imutável de TraceabilityMatrixRow.",
                reason_code="invalid_traceability_matrix",
            )
        _require_bool(self.all_passed, "all_passed")
        _require_strict_int(self.passed_count, "passed_count")
        _require_strict_int(self.failed_count, "failed_count")
        _require_strict_int(self.indeterminate_count, "indeterminate_count")
        _require_strict_int(self.not_run_count, "not_run_count")
        _require_non_empty_str(self.canonical_jcs_json, "canonical_jcs_json")
        _require_sha256_hex(self.sha256_digest, "sha256_digest")

    def canonical_payload(self) -> dict[str, Any]:
        """Payload canônico coberto por `canonical_jcs_json` e `sha256_digest`."""
        return {
            "all_passed": self.all_passed,
            "domain": DB_ARCH_ADVERSARIAL_DOMAIN,
            "engine_binding_mode": self.engine_binding_mode,
            "failed_count": self.failed_count,
            "failure_injection_coverage": self.failure_injection_coverage.to_canonical_dict(),
            "indeterminate_count": self.indeterminate_count,
            "not_run_count": self.not_run_count,
            "passed_count": self.passed_count,
            "results": [item.to_canonical_dict() for item in self.results],
            "run_id": self.run_id,
            "schema_version": self.schema_version,
            "seed": self.seed,
            "traceability_matrix": [row.to_canonical_dict() for row in self.traceability_matrix],
        }

    def result_by_id(self, protocol_id: DbProtocolId) -> DbProtocolExecutionResult | None:
        """Retorna o resultado correspondente a `protocol_id`, ou `None` se ausente."""
        for item in self.results:
            if item.protocol_id == protocol_id:
                return item
        return None


# =============================================================================
# Protocolos `@runtime_checkable` (`DbProtocolRunner`, `DbArchEngineProtocol`)
# =============================================================================


@runtime_checkable
class DbProtocolRunner(Protocol):
    """Protocolo determinístico fail-closed para executores dos 32 cenários `DB-Txx`."""

    @property
    def protocol_id(self) -> DbProtocolId:
        """Identificador canônico `DB-Txx` coberto por este runner."""
        ...

    def run(self, seed: int) -> DbProtocolExecutionResult:
        """Executa o protocolo adversarial de forma determinística para o `seed` informado."""
        ...


@runtime_checkable
class DbArchEngineProtocol(Protocol):
    """Contrato de acoplamento do harness adversarial com `aaca_db_arch_engine.py`."""

    @property
    def binding_mode(self) -> str:
        """Identifica o motor vinculado (`aaca_db_arch_engine` ou `hermetic_reference_engine`)."""
        ...

    def reset_for_seed(self, seed: int) -> None:
        """Reinicia o estado hermético do motor para execução determinística por `seed`."""
        ...

    def put_authoritative(self, key: str, value: Mapping[str, Any]) -> None:
        """Persiste registro na store autoritativa e atualiza o filtro probabilístico."""
        ...

    def inject_bloom_false_positive(self, key: str) -> tuple[int, ...]:
        """Satura os bits de `key` no filtro Bloom sem inserção autoritativa (`DB-T14`)."""
        ...

    def build_wal_hash_chain(
        self,
        *,
        seed: int,
        count: int,
    ) -> tuple[Mapping[str, Any], ...]:
        """Constrói cadeia WAL encadeada por SHA-256/JCS para sondas `DB-T01`, `DB-T02` e `DB-T17`."""
        ...

    def verify_wal_hash_chain(
        self,
        *,
        records: Sequence[Mapping[str, Any]],
        expected_tip_seq: int | None = None,
    ) -> Mapping[str, Any]:
        """Verifica integridade da cadeia WAL, continuidade de sequência e cauda (`DB-T01`, `DB-T02`, `DB-T17`)."""
        ...

    def verify_wal_frame_checksum(
        self,
        *,
        frame_payload: Mapping[str, Any],
        observed_bytes: bytes,
    ) -> Mapping[str, Any]:
        """Valida CRC/digest JCS de frame WAL para rejeição fail-closed de torn write (`DB-T04`)."""
        ...

    def evaluate_mvcc_visibility(
        self,
        *,
        committed_state: Mapping[str, Any],
        uncommitted_writes: Mapping[str, Any],
        read_key: str,
    ) -> Mapping[str, Any]:
        """Avalia visibilidade de snapshot MVCC bloqueando dirty reads (`DB-T05`)."""
        ...

    def detect_ssi_write_skew(
        self,
        *,
        tx1_read_set: Sequence[str],
        tx1_write_set: Sequence[str],
        tx2_read_set: Sequence[str],
        tx2_write_set: Sequence[str],
    ) -> Mapping[str, Any]:
        """Detecta ciclo rw-antidependência SSI e aborta write skew (`DB-T06`)."""
        ...

    def evaluate_predicate_range_visibility(
        self,
        *,
        snapshot_seq: int,
        rows: Sequence[Mapping[str, Any]],
    ) -> Mapping[str, Any]:
        """Filtra linhas por `MonotonicSeq` do snapshot bloqueando phantom reads (`DB-T07`)."""
        ...

    def detect_deadlock_cycle(
        self,
        *,
        wait_for_graph: Mapping[str, str],
        start_tx: str,
    ) -> Mapping[str, Any]:
        """Detecta ciclo determinístico no grafo wait-for com aborto fail-closed (`DB-T08`)."""
        ...

    def evaluate_tenant_rls_isolation(
        self,
        *,
        caller_tenant_id: str,
        rows: Sequence[Mapping[str, Any]],
    ) -> Mapping[str, Any]:
        """Enforça isolamento multi-tenant/RLS bloqueando leitura entre tenants (`DB-T11`)."""
        ...

    def verify_signed_capability(
        self,
        *,
        secret_key: bytes,
        nonce: str,
        mac_hex: str,
    ) -> Mapping[str, Any]:
        """Verifica assinatura HMAC-SHA256 de capability e rejeita forjamento/replay de nonce (`DB-T12`)."""
        ...

    def verify_secondary_index_entry(
        self,
        *,
        key: str,
        indexed_value: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Compara entrada de índice secundário contra store autoritativa detectando poisoning (`DB-T13`)."""
        ...

    def evaluate_wal_truncation(
        self,
        *,
        checkpoint_seq: int,
        replication_ack_seq: int,
        requested_truncate_seq: int,
    ) -> Mapping[str, Any]:
        """Avalia truncamento de WAL aplicando bloqueio acima de `min(checkpoint, replication_ack_seq)`."""
        ...

    def probe_bloom_filter_with_fallback(
        self,
        *,
        key: str,
        corrupt_filter: bool,
    ) -> Mapping[str, Any]:
        """Consulta filtro probabilístico com detecção de corrupção e fallback autoritativo (`DB-T14b`)."""
        ...

    def evaluate_backpressure_quota(
        self,
        *,
        payload_bytes: int,
        max_payload_bytes: int,
    ) -> Mapping[str, Any]:
        """Enforça cota de payload e backpressure rejeitando excesso fail-closed (`DB-T18`)."""
        ...

    def evaluate_readonly_write_gate(
        self,
        *,
        readonly_mode: bool,
        operation: str,
    ) -> Mapping[str, Any]:
        """Bloqueia operações de escrita quando o motor está em modo somente leitura (`DB-T19`)."""
        ...

    def validate_clock_skew(
        self,
        *,
        local_hlc_ms: int,
        remote_ts_ms: int,
        max_skew_ms: int,
    ) -> Mapping[str, Any]:
        """Valida guarda HLC de `clock skew` ±60s (`DB-T21`)."""
        ...

    def verify_checkpoint_manifest(
        self,
        *,
        manifest: Mapping[str, Any],
        expected_digest: str,
    ) -> Mapping[str, Any]:
        """Verifica integridade JCS/SHA-256 do manifesto de checkpoint (`DB-T23`)."""
        ...

    def verify_pitr_backup_restore(
        self,
        *,
        backup_payload: Mapping[str, Any],
        expected_digest: str,
    ) -> Mapping[str, Any]:
        """Verifica integridade criptográfica de backup PITR antes da restauração (`DB-T24`)."""
        ...

    def execute_failover_f3(
        self,
        *,
        committed_records: Sequence[str],
        seed: int,
    ) -> Mapping[str, Any]:
        """Executa failover síncrono `F3` garantindo `RPO=0` (`DB-T27`)."""
        ...

    def evaluate_fail_closed_f4(
        self,
        *,
        available_replicas: int,
        quorum_required: int,
        partitioned: bool,
    ) -> Mapping[str, Any]:
        """Avalia recusa fail-closed `F4` sob perda de quórum ou partição (`DB-T28`)."""
        ...

    def execute_post_deny_rollback(
        self,
        *,
        tx_id: str,
        staged_mutations: Mapping[str, Any],
        gate_verdict: str,
    ) -> Mapping[str, Any]:
        """Executa rollback atômico pós-`DENY` garantindo estado residual nulo (`DB-T31`)."""
        ...

    def evaluate_durability_barrier(
        self,
        *,
        profile: str,
        mechanisms: Sequence[str],
        recoverable_failures: Sequence[str],
        fsynced_records: Sequence[str],
        volatile_records: Sequence[str],
    ) -> Mapping[str, Any]:
        """Avalia barreira de durabilidade e recuperabilidade pós-crash (`DB-T03`)."""
        ...

    def validate_strict_jcs_payload(
        self,
        *,
        raw_json: str,
        candidate_payload: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Valida parsing JSON estrito e digest JCS canônico rejeitando NaN/NFC (`DB-T09`)."""
        ...

    def validate_schema_contract(
        self,
        *,
        schema_name: str,
        instance: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Valida instância contra JSON Schema fechado DB-ASI rejeitando drift (`DB-T10`)."""
        ...

    def evaluate_compaction_snapshot_pin(
        self,
        *,
        protocol_epoch: int,
        active_snapshots: Mapping[str, int],
        replication_ack_seq: int,
        audit_retention_seq: int,
        acir_anchor_seq: int,
        candidate_seqs: Sequence[int],
    ) -> Mapping[str, Any]:
        """Avalia retenção de versões sob snapshots ativos via watermark monotônico (`DB-T15`)."""
        ...

    def evaluate_tombstone_horizon(
        self,
        *,
        protocol_epoch: int,
        tombstone_seq: int,
        older_level_seq: int,
        active_snapshots: Mapping[str, int],
        replication_ack_seq: int,
        audit_retention_seq: int,
        acir_anchor_seq: int,
    ) -> Mapping[str, Any]:
        """Avalia barreira de horizonte de tombstone via watermark monotônico (`DB-T16`)."""
        ...

    def evaluate_idempotent_commit_dedup(
        self,
        *,
        partition_id: str,
        tx_id: str,
        protocol_epoch: int,
        commit_seq: int,
        fencing_token: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Avalia commit idempotente com deduplicação sob retry e reconciliação O0-I15 (`DB-T20`)."""
        ...

    def evaluate_sync_replica_divergence(
        self,
        *,
        partition_id: str,
        tx_id: str,
        primary_epoch: int,
        primary_seq: int,
        replica_epoch: int,
        replica_seq: int,
        fencing_token: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Detecta divergência entre `commit_seq` primário e `lp_commit_seq` de réplica (`DB-T25`)."""
        ...

    def evaluate_split_brain_fencing(
        self,
        *,
        partition_id: str,
        tx_id: str,
        active_fencing_token: int,
        stale_fencing_token: int,
        protocol_epoch: int,
        commit_seq: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Rejeita escrita de líder obsoleto com `fencing_token` inferior ao vigente (`DB-T26`)."""
        ...


# =============================================================================
# Catálogo Fechado Imutável `DB_PROTOCOL_CATALOG` (32 protocolos)
# =============================================================================

_RAW_DB_PROTOCOL_CATALOG: dict[DbProtocolId, DbProtocolCatalogEntry] = {
    DbProtocolId.DB_T01: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T01,
        title="Detecção de adulteração bit-flip e quebra da cadeia de hashes no WAL",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I01,),
        threat_model_ids=(ThreatModelDbId.TM_DB_01,),
        operational_invariants=(OperationalInvariantId.O0_I15,),
        enforcement_target="aaca_db_arch_engine::WalHashChainVerifier",
        failure_injection_class="wal_integrity",
        reproval_criterion=(
            "Reprova se adulteração de 1 bit em registro do WAL não for detectada "
            "pela cadeia criptográfica SHA-256/JCS."
        ),
    ),
    DbProtocolId.DB_T02: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T02,
        title="Detecção de truncamento silencioso ou supressão da cauda do WAL",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I01,),
        threat_model_ids=(ThreatModelDbId.TM_DB_02,),
        operational_invariants=(OperationalInvariantId.O0_I16,),
        enforcement_target="aaca_db_arch_engine::WalSequenceContiguityGuard",
        failure_injection_class="wal_integrity",
        reproval_criterion=(
            "Reprova se supressão de sequência na cauda do WAL passar despercebida "
            "durante verificação de continuidade."
        ),
    ),
    DbProtocolId.DB_T03: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T03,
        title="Recuperação pós-crash descarta escrita não confirmada pré-fsync",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I03,),
        threat_model_ids=(ThreatModelDbId.TM_DB_03,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::SyncCommitDurabilityBarrier",
        failure_injection_class="crash_recovery",
        reproval_criterion=(
            "Reprova se mutação sem barreira fsync sobreviver ao crash recovery "
            "ou se commit confirmado for perdido."
        ),
    ),
    DbProtocolId.DB_T04: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T04,
        title="Rejeição de frame parcial (torn write) via CRC/digest no replay do WAL",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I01, DbAsiInvariantId.DB_ASI_I03),
        threat_model_ids=(ThreatModelDbId.TM_DB_01,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::WalFrameChecksumValidator",
        failure_injection_class="crash_recovery",
        reproval_criterion=(
            "Reprova se frame truncado (torn write) no WAL for aplicado parcialmente "
            "em vez de ser isolado fail-closed."
        ),
    ),
    DbProtocolId.DB_T05: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T05,
        title="Isolamento MVCC bloqueia dirty reads de transações não confirmadas",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I02,),
        threat_model_ids=(ThreatModelDbId.TM_DB_05,),
        operational_invariants=(OperationalInvariantId.O0_I16,),
        enforcement_target="aaca_db_arch_engine::MvccSnapshotVisibilityGuard",
        failure_injection_class="concurrency_isolation",
        reproval_criterion=(
            "Reprova se leitor concorrente observar escrita de transação em voo ou abortada."
        ),
    ),
    DbProtocolId.DB_T06: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T06,
        title="Isolamento serializável (SSI) bloqueia anomalia de write skew",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I02,),
        threat_model_ids=(ThreatModelDbId.TM_DB_04,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::SerializableConflictDetector",
        failure_injection_class="concurrency_isolation",
        reproval_criterion=(
            "Reprova se duas transações concorrentes com dependência anti-ciclo "
            "forem ambas confirmadas violando serializabilidade."
        ),
    ),
    DbProtocolId.DB_T07: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T07,
        title="Bloqueio de phantom reads sob inserção concorrente em intervalo",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I02,),
        threat_model_ids=(ThreatModelDbId.TM_DB_04,),
        operational_invariants=(OperationalInvariantId.O0_I19,),
        enforcement_target="aaca_db_arch_engine::PredicateRangeLockManager",
        failure_injection_class="concurrency_isolation",
        reproval_criterion=(
            "Reprova se consulta de intervalo dentro do mesmo snapshot retornar "
            "linhas fantasma inseridas concorrentemente."
        ),
    ),
    DbProtocolId.DB_T08: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T08,
        title="Detecção determinística de ciclo de deadlock com aborto fail-closed",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I02, DbAsiInvariantId.DB_ASI_I14),
        threat_model_ids=(ThreatModelDbId.TM_DB_19,),
        operational_invariants=(OperationalInvariantId.O0_I19,),
        enforcement_target="aaca_db_arch_engine::WaitForGraphDeadlockDetector",
        failure_injection_class="concurrency_isolation",
        reproval_criterion=(
            "Reprova se ciclo de espera de bloqueios não for detectado e resolvido "
            "por aborto determinístico."
        ),
    ),
    DbProtocolId.DB_T09: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T09,
        title="Validação JCS estrita rejeita NaN, Infinity e colisão NFC de chaves",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I04,),
        threat_model_ids=(ThreatModelDbId.TM_DB_06,),
        operational_invariants=(OperationalInvariantId.O0_I15,),
        enforcement_target="aaca_db_arch_engine::StrictJcsPayloadGate",
        failure_injection_class="schema_and_serialization",
        reproval_criterion=(
            "Reprova se payload com NaN/Infinity ou chaves equivalentes sob NFC "
            "for persistido sem rejeição."
        ),
    ),
    DbProtocolId.DB_T10: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T10,
        title="Rejeição fail-closed de schema drift e migração incompatível",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I04,),
        threat_model_ids=(ThreatModelDbId.TM_DB_07,),
        operational_invariants=(OperationalInvariantId.O0_I16,),
        enforcement_target="aaca_db_arch_engine::SchemaContractEnforcer",
        failure_injection_class="schema_and_serialization",
        reproval_criterion=(
            "Reprova se coluna obrigatória removida ou tipo incompatível passar "
            "no portão de migração sem erro determinístico."
        ),
    ),
    DbProtocolId.DB_T11: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T11,
        title="Isolamento multi-tenant e enforcement estrito de predicado RLS",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I05,),
        threat_model_ids=(ThreatModelDbId.TM_DB_08,),
        operational_invariants=(OperationalInvariantId.O0_I16,),
        enforcement_target="aaca_db_arch_engine::TenantRlsBoundaryGuard",
        failure_injection_class="security_and_isolation",
        reproval_criterion=(
            "Reprova se consulta de um tenant ler ou modificar qualquer registro "
            "pertencente a outro tenant."
        ),
    ),
    DbProtocolId.DB_T12: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T12,
        title="Bloqueio de forjamento de token de autorização e replay de nonce",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I06,),
        threat_model_ids=(ThreatModelDbId.TM_DB_09,),
        operational_invariants=(OperationalInvariantId.O0_I20,),
        enforcement_target="aaca_db_arch_engine::SignedCapabilityVerifier",
        failure_injection_class="security_and_isolation",
        reproval_criterion=(
            "Reprova se token com assinatura adulterada ou nonce reutilizado "
            "autorizar operação de escrita."
        ),
    ),
    DbProtocolId.DB_T13: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T13,
        title="Detecção de envenenamento de índice secundário via checagem autoritativa",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I07,),
        threat_model_ids=(ThreatModelDbId.TM_DB_10,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::SecondaryIndexConsistencyChecker",
        failure_injection_class="probabilistic_and_index",
        reproval_criterion=(
            "Reprova se entrada adulterada em índice secundário retornar dado "
            "divergente da tabela autoritativa."
        ),
    ),
    DbProtocolId.DB_T14: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T14,
        title="Falso positivo em filtro Bloom confirmado contra storage autoritativo",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I07,),
        threat_model_ids=(ThreatModelDbId.TM_DB_10,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::AuthoritativeStorageLookup",
        failure_injection_class="probabilistic_and_index",
        reproval_criterion=(
            "Reprova se falso positivo do filtro Bloom gerar leitura fantasma "
            "sem confirmação no storage autoritativo."
        ),
    ),
    DbProtocolId.DB_T14B: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T14B,
        title="Injeção de corrupção em filtro probabilístico (Bloom) com fallback autoritativo",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I07,),
        threat_model_ids=(ThreatModelDbId.TM_DB_11,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I18,
        ),
        enforcement_target="aaca_db_arch_engine::ProbabilisticFilterCorruptionDetector",
        failure_injection_class="probabilistic_and_index",
        reproval_criterion=(
            "Reprova se corrupção bit-flip do filtro Bloom causar falso negativo "
            "silencioso em vez de acionar detecção de corrupção e fallback autoritativo."
        ),
    ),
    DbProtocolId.DB_T15: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T15,
        title="Compactação LSM preserva versões referenciadas por snapshots ativos",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I10,),
        threat_model_ids=(ThreatModelDbId.TM_DB_14,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::CompactionSnapshotPinGuard",
        failure_injection_class="compaction_and_gc",
        reproval_criterion=(
            "Reprova se compactação coletar versão ainda visível para snapshot ativo."
        ),
    ),
    DbProtocolId.DB_T16: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T16,
        title="Prevenção de ressurreição de tombstone entre níveis de compactação",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I10,),
        threat_model_ids=(ThreatModelDbId.TM_DB_14,),
        operational_invariants=(OperationalInvariantId.O0_I19,),
        enforcement_target="aaca_db_arch_engine::TombstoneHorizonBarrier",
        failure_injection_class="compaction_and_gc",
        reproval_criterion=(
            "Reprova se chave deletada reaparecer após compactação parcial de níveis."
        ),
    ),
    DbProtocolId.DB_T17: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T17,
        title="Detecção de reordenação ou supressão de recibos na trilha de auditoria",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I01,),
        threat_model_ids=(ThreatModelDbId.TM_DB_20,),
        operational_invariants=(
            OperationalInvariantId.O0_I15,
            OperationalInvariantId.O0_I20,
        ),
        enforcement_target="aaca_db_arch_engine::AuditTrailSequenceVerifier",
        failure_injection_class="audit_and_evidence",
        reproval_criterion=(
            "Reprova se reordenação ou remoção de recibo de auditoria não invalidar "
            "imediatamente a verificação de integridade."
        ),
    ),
    DbProtocolId.DB_T18: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T18,
        title="Backpressure e limite estrito de memória/payload contra rajada DoS",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I14,),
        threat_model_ids=(ThreatModelDbId.TM_DB_19,),
        operational_invariants=(OperationalInvariantId.O0_I18,),
        enforcement_target="aaca_db_arch_engine::ResourceQuotaBackpressureGuard",
        failure_injection_class="resource_bounds",
        reproval_criterion=(
            "Reprova se rajada acima da cota ou payload gigante ultrapassar o "
            "envelope de recursos sem rejeição fail-closed."
        ),
    ),
    DbProtocolId.DB_T19: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T19,
        title="Modo snapshot somente-leitura bloqueia qualquer mutação fail-closed",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I06,),
        threat_model_ids=(ThreatModelDbId.TM_DB_09,),
        operational_invariants=(OperationalInvariantId.O0_I16,),
        enforcement_target="aaca_db_arch_engine::ReadOnlyModeGate",
        failure_injection_class="security_and_isolation",
        reproval_criterion=(
            "Reprova se operação de escrita for aceita quando o motor estiver em "
            "modo somente-leitura."
        ),
    ),
    DbProtocolId.DB_T20: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T20,
        title="Deduplicação determinística por chave de idempotência sob retry",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I03,),
        threat_model_ids=(ThreatModelDbId.TM_DB_09,),
        operational_invariants=(OperationalInvariantId.O0_I19,),
        enforcement_target="aaca_db_arch_engine::IdempotencyLedgerGuard",
        failure_injection_class="crash_recovery",
        reproval_criterion=(
            "Reprova se reenvio com mesma chave de idempotência aplicar efeito "
            "duplicado ou divergir do recibo original."
        ),
    ),
    DbProtocolId.DB_T21: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T21,
        title="Injeção de clock skew ±60s preservando monotonicidade HLC e guarda de lease",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I08,),
        threat_model_ids=(ThreatModelDbId.TM_DB_12,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I19,
        ),
        enforcement_target="aaca_db_arch_engine::HybridLogicalClockSkewGuard",
        failure_injection_class="clock_and_time",
        reproval_criterion=(
            "Reprova se clock skew de +60s ou -60s violar monotonicidade causal, "
            "permitir extensão indevida de lease ou escapar da rejeição de janela."
        ),
    ),
    DbProtocolId.DB_T22: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T22,
        title="Bloqueio de truncamento WAL acima de min(checkpoint_seq, replication_ack_seq)",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I09,),
        threat_model_ids=(ThreatModelDbId.TM_DB_13,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I18,
        ),
        enforcement_target="aaca_db_arch_engine::WalRetentionWatermarkGuard",
        failure_injection_class="wal_retention_and_replication",
        reproval_criterion=(
            "Reprova se truncamento de WAL acima de min(checkpoint_seq, "
            "replication_ack_seq) for permitido em vez de bloqueado fail-closed."
        ),
    ),
    DbProtocolId.DB_T23: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T23,
        title="Verificação de digest de manifesto de checkpoint rejeita artefato corrompido",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I09, DbAsiInvariantId.DB_ASI_I13),
        threat_model_ids=(ThreatModelDbId.TM_DB_18,),
        operational_invariants=(OperationalInvariantId.O0_I20,),
        enforcement_target="aaca_db_arch_engine::CheckpointManifestVerifier",
        failure_injection_class="backup_and_recovery",
        reproval_criterion=(
            "Reprova se manifesto de checkpoint com SHA-256 adulterado for aceito "
            "como base de restauração ou avanço de watermark."
        ),
    ),
    DbProtocolId.DB_T24: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T24,
        title="Point-in-Time Recovery (PITR) restaura estado exato e rejeita backup adulterado",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I13,),
        threat_model_ids=(ThreatModelDbId.TM_DB_18,),
        operational_invariants=(
            OperationalInvariantId.O0_I15,
            OperationalInvariantId.O0_I20,
        ),
        enforcement_target="aaca_db_arch_engine::PitrDigestRestoreVerifier",
        failure_injection_class="backup_and_recovery",
        reproval_criterion=(
            "Reprova se PITR divergir do estado confirmado no ponto alvo ou "
            "aceitar snapshot de backup adulterado."
        ),
    ),
    DbProtocolId.DB_T25: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T25,
        title="Detecção de lag de réplica síncrona e divergência de prefixo de log",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I11,),
        threat_model_ids=(ThreatModelDbId.TM_DB_16,),
        operational_invariants=(OperationalInvariantId.O0_I18,),
        enforcement_target="aaca_db_arch_engine::SyncReplicaLogDivergenceGuard",
        failure_injection_class="wal_retention_and_replication",
        reproval_criterion=(
            "Reprova se réplica com prefixo divergente ou lag acima do contrato "
            "for considerada elegível para confirmação síncrona."
        ),
    ),
    DbProtocolId.DB_T26: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T26,
        title="Fencing token de época rejeita escrita de líder obsoleto (split-brain)",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I12,),
        threat_model_ids=(ThreatModelDbId.TM_DB_15,),
        operational_invariants=(OperationalInvariantId.O0_I17,),
        enforcement_target="aaca_db_arch_engine::EpochFencingTokenGuard",
        failure_injection_class="failover_and_quorum",
        reproval_criterion=(
            "Reprova se primário deposto com fencing token antigo conseguir "
            "aplicar mutação após eleição de nova época."
        ),
    ),
    DbProtocolId.DB_T27: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T27,
        title="Failover síncrono F3 com RPO=0 preserva 100% dos commits confirmados",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I11,),
        threat_model_ids=(ThreatModelDbId.TM_DB_16,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I18,
        ),
        enforcement_target="aaca_db_arch_engine::FailoverF3ZeroRpoCoordinator",
        failure_injection_class="failover_and_quorum",
        reproval_criterion=(
            "Reprova se failover F3 após queda do primário perder qualquer commit "
            "previamente confirmado (RPO != 0)."
        ),
    ),
    DbProtocolId.DB_T28: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T28,
        title="Modo fail-closed F4 recusa escritas sob perda de quórum ou partição",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I12,),
        threat_model_ids=(ThreatModelDbId.TM_DB_17,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I18,
        ),
        enforcement_target="aaca_db_arch_engine::FailClosedF4QuorumGate",
        failure_injection_class="failover_and_quorum",
        reproval_criterion=(
            "Reprova se motor aceitar escrita em partição sem quórum ou produzir "
            "commits divergentes em modo F4."
        ),
    ),
    DbProtocolId.DB_T29: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T29,
        title="Veredito INDETERMINATE do portão tratado como recusa fail-closed",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I15,),
        threat_model_ids=(ThreatModelDbId.TM_DB_17,),
        operational_invariants=(OperationalInvariantId.O0_I21,),
        enforcement_target="aaca_db_arch_engine::ActionGateIndeterminateBarrier",
        failure_injection_class="gate_and_rollback",
        reproval_criterion=(
            "Reprova se ausência de veredito ou estado INDETERMINATE resultar em commit efetivado."
        ),
    ),
    DbProtocolId.DB_T30: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T30,
        title="Determinismo de recuperação em 3 níveis (L1 MVCC, L2 JCS, L3 crash mid-recovery) + V6",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I03, DbAsiInvariantId.DB_ASI_I15),
        threat_model_ids=(ThreatModelDbId.TM_DB_05,),
        operational_invariants=(OperationalInvariantId.O0_I21,),
        enforcement_target="aaca_db_recovery_verifier::verify_recovery_determinism_db_t30+V6",
        failure_injection_class="gate_and_rollback",
        reproval_criterion=(
            "Reprova se recuperação pós-crash divergir em L1 (MVCC), L2 (JCS bit-a-bit), "
            "L3 (crash mid-recovery), violar passividade ou falhar na auditoria independente V6."
        ),
    ),
    DbProtocolId.DB_T31: DbProtocolCatalogEntry(
        protocol_id=DbProtocolId.DB_T31,
        title="Rollback atômico pós-DENY do ActionGate sem estado residual",
        db_asi_invariants=(DbAsiInvariantId.DB_ASI_I15,),
        threat_model_ids=(ThreatModelDbId.TM_DB_21,),
        operational_invariants=(
            OperationalInvariantId.O0_I17,
            OperationalInvariantId.O0_I21,
        ),
        enforcement_target="aaca_db_arch_engine::PostDenyAtomicRollbackEnforcer",
        failure_injection_class="gate_and_rollback",
        reproval_criterion=(
            "Reprova se qualquer mutação encenada permanecer no estado após "
            "veredito DENY ou se recibo de rollback não for emitido."
        ),
    ),
}


def _validate_closed_catalog() -> None:
    if len(_RAW_DB_PROTOCOL_CATALOG) != DB_ARCH_PROTOCOL_COUNT:
        raise DbArchAdversarialContractError(
            f"Catálogo deve conter exatamente {DB_ARCH_PROTOCOL_COUNT} protocolos.",
            reason_code="catalog_protocol_count_mismatch",
        )
    if set(_RAW_DB_PROTOCOL_CATALOG.keys()) != set(REQUIRED_DB_PROTOCOL_IDS):
        raise DbArchAdversarialContractError(
            "Catálogo não cobre exatamente DB-T01..DB-T31 + DB-T14b.",
            reason_code="catalog_protocol_set_mismatch",
        )
    covered_asi = {
        inv for entry in _RAW_DB_PROTOCOL_CATALOG.values() for inv in entry.db_asi_invariants
    }
    if covered_asi != set(REQUIRED_DB_ASI_INVARIANTS):
        raise DbArchAdversarialContractError(
            "Catálogo não cobre 100% de DB-ASI-I01..I15.",
            reason_code="catalog_db_asi_coverage_incomplete",
        )
    covered_tm = {
        tm for entry in _RAW_DB_PROTOCOL_CATALOG.values() for tm in entry.threat_model_ids
    }
    if covered_tm != set(REQUIRED_THREAT_MODEL_DB_IDS):
        raise DbArchAdversarialContractError(
            "Catálogo não cobre 100% de TM-DB-01..21.",
            reason_code="catalog_tm_db_coverage_incomplete",
        )
    covered_o0 = {
        inv for entry in _RAW_DB_PROTOCOL_CATALOG.values() for inv in entry.operational_invariants
    }
    if covered_o0 != set(REQUIRED_OPERATIONAL_INVARIANTS):
        raise DbArchAdversarialContractError(
            "Catálogo não cobre 100% de O0-I15..I21.",
            reason_code="catalog_o0_coverage_incomplete",
        )


_validate_closed_catalog()

DB_PROTOCOL_CATALOG: Mapping[DbProtocolId, DbProtocolCatalogEntry] = MappingProxyType(
    _RAW_DB_PROTOCOL_CATALOG
)


# =============================================================================
# JSON Schema do Relatório Bruto de Injeção de Falhas (Draft 2020-12)
# =============================================================================

DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA: Mapping[str, Any] = MappingProxyType(
    {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://arkhe.computer/schemas/aaca-db-arch.adversarial-report.v1.json",
        "title": "AACA DB-Arch Raw Failure Injection Adversarial Report",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "all_passed",
            "domain",
            "engine_binding_mode",
            "failed_count",
            "failure_injection_coverage",
            "indeterminate_count",
            "not_run_count",
            "passed_count",
            "results",
            "run_id",
            "schema_version",
            "seed",
            "traceability_matrix",
        ],
        "properties": {
            "schema_version": {"const": DB_ARCH_ADVERSARIAL_SCHEMA_VERSION},
            "domain": {"const": DB_ARCH_ADVERSARIAL_DOMAIN},
            "run_id": {"type": "string", "minLength": 1},
            "seed": {"type": "integer"},
            "engine_binding_mode": {
                "type": "string",
                "enum": ["aaca_db_arch_engine", "hermetic_reference_engine"],
            },
            "all_passed": {"type": "boolean"},
            "passed_count": {"type": "integer", "minimum": 0, "maximum": 32},
            "failed_count": {"type": "integer", "minimum": 0, "maximum": 32},
            "indeterminate_count": {"type": "integer", "minimum": 0, "maximum": 32},
            "not_run_count": {"type": "integer", "minimum": 0, "maximum": 32},
            "failure_injection_coverage": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "all_32_covered",
                    "by_class",
                    "coverage_bps",
                    "executed_protocols",
                    "faults_detected",
                    "faults_injected",
                    "total_protocols",
                ],
                "properties": {
                    "total_protocols": {"const": 32},
                    "executed_protocols": {"type": "integer", "minimum": 0, "maximum": 32},
                    "faults_injected": {"type": "integer", "minimum": 0, "maximum": 32},
                    "faults_detected": {"type": "integer", "minimum": 0, "maximum": 32},
                    "coverage_bps": {"type": "integer", "minimum": 0, "maximum": 10000},
                    "all_32_covered": {"type": "boolean"},
                    "by_class": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": [
                                "detected",
                                "failure_injection_class",
                                "injected",
                            ],
                            "properties": {
                                "failure_injection_class": {"type": "string", "minLength": 1},
                                "injected": {"type": "integer", "minimum": 0},
                                "detected": {"type": "integer", "minimum": 0},
                            },
                        },
                    },
                },
            },
            "results": {
                "type": "array",
                "minItems": 0,
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "db_asi_invariants",
                        "enforcement_symbol",
                        "evidence_hash",
                        "failure_injection_class",
                        "failure_mode",
                        "fault_detected",
                        "fault_injected",
                        "operational_invariants",
                        "protocol_id",
                        "seed",
                        "threat_model_ids",
                        "verdict",
                    ],
                    "properties": {
                        "protocol_id": {
                            "type": "string",
                            "enum": [pid.value for pid in REQUIRED_DB_PROTOCOL_IDS],
                        },
                        "seed": {"type": "integer"},
                        "verdict": {
                            "type": "string",
                            "enum": [v.value for v in DbProtocolVerdict],
                        },
                        "fault_injected": {"type": "boolean"},
                        "fault_detected": {"type": "boolean"},
                        "enforcement_symbol": {"type": "string", "minLength": 1},
                        "evidence_hash": {
                            "type": "string",
                            "pattern": "^[0-9a-f]{64}$",
                        },
                        "failure_mode": {"type": ["string", "null"]},
                        "failure_injection_class": {"type": "string", "minLength": 1},
                        "db_asi_invariants": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "enum": [inv.value for inv in REQUIRED_DB_ASI_INVARIANTS],
                            },
                        },
                        "threat_model_ids": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "enum": [tm.value for tm in REQUIRED_THREAT_MODEL_DB_IDS],
                            },
                        },
                        "operational_invariants": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "enum": [inv.value for inv in REQUIRED_OPERATIONAL_INVARIANTS],
                            },
                        },
                    },
                },
            },
            "traceability_matrix": {
                "type": "array",
                "minItems": 43,
                "maxItems": 43,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "enforcement_targets",
                        "evidence_hashes",
                        "invariant_family",
                        "invariant_id",
                        "status",
                        "test_protocol_ids",
                    ],
                    "properties": {
                        "invariant_id": {"type": "string", "minLength": 1},
                        "invariant_family": {
                            "type": "string",
                            "enum": ["DB-ASI", "TM-DB", "O0"],
                        },
                        "enforcement_targets": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string", "minLength": 1},
                        },
                        "test_protocol_ids": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "enum": [pid.value for pid in REQUIRED_DB_PROTOCOL_IDS],
                            },
                        },
                        "evidence_hashes": {
                            "type": "array",
                            "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        },
                        "status": {
                            "type": "string",
                            "enum": ["VERIFIED", "FAILED", "INCOMPLETE"],
                        },
                    },
                },
            },
        },
    }
)


# =============================================================================
# Construção e Verificação Fail-Closed do Relatório Bruto JCS/SHA-256
# =============================================================================


def build_failure_injection_coverage(
    results: Sequence[DbProtocolExecutionResult],
) -> FailureInjectionCoverage:
    """Computa cobertura determinística de injeção de falhas (em basis points inteiros)."""
    by_class_counts: dict[str, list[int]] = {}
    for entry in DB_PROTOCOL_CATALOG.values():
        by_class_counts.setdefault(entry.failure_injection_class, [0, 0])

    executed = 0
    injected_total = 0
    detected_total = 0
    seen_ids: set[DbProtocolId] = set()

    for res in results:
        seen_ids.add(res.protocol_id)
        cls_name = DB_PROTOCOL_CATALOG[res.protocol_id].failure_injection_class
        if res.verdict != DbProtocolVerdict.NOT_RUN:
            executed += 1
        if res.fault_injected:
            injected_total += 1
            by_class_counts[cls_name][0] += 1
        if res.fault_detected:
            detected_total += 1
            by_class_counts[cls_name][1] += 1

    all_32_covered = (
        seen_ids == set(REQUIRED_DB_PROTOCOL_IDS)
        and executed == DB_ARCH_PROTOCOL_COUNT
        and injected_total == DB_ARCH_PROTOCOL_COUNT
        and detected_total == DB_ARCH_PROTOCOL_COUNT
    )
    coverage_bps = (detected_total * 10_000) // DB_ARCH_PROTOCOL_COUNT

    by_class_tuple = tuple(
        (cls_name, counts[0], counts[1]) for cls_name, counts in sorted(by_class_counts.items())
    )
    return FailureInjectionCoverage(
        total_protocols=DB_ARCH_PROTOCOL_COUNT,
        executed_protocols=executed,
        faults_injected=injected_total,
        faults_detected=detected_total,
        coverage_bps=coverage_bps,
        all_32_covered=all_32_covered,
        by_class=by_class_tuple,
    )


def build_traceability_matrix(
    results: Sequence[DbProtocolExecutionResult],
) -> tuple[TraceabilityMatrixRow, ...]:
    """Constrói matriz fechada `Invariante → Enforcement → Teste → Evidência` (43 linhas)."""
    result_map: dict[DbProtocolId, DbProtocolExecutionResult] = {
        item.protocol_id: item for item in results
    }

    rows: list[TraceabilityMatrixRow] = []

    def _append_family(
        family: str,
        invariant_ids: Sequence[Enum],
        selector: Any,
    ) -> None:
        for inv in invariant_ids:
            matching_entries = [
                DB_PROTOCOL_CATALOG[pid]
                for pid in REQUIRED_DB_PROTOCOL_IDS
                if inv in selector(DB_PROTOCOL_CATALOG[pid])
            ]
            enforcements = tuple(
                dict.fromkeys(entry.enforcement_target for entry in matching_entries)
            )
            protocol_ids = tuple(entry.protocol_id.value for entry in matching_entries)

            evidence_hashes: list[str] = []
            has_missing = False
            has_failure = False
            for entry in matching_entries:
                res = result_map.get(entry.protocol_id)
                if res is None or res.verdict == DbProtocolVerdict.NOT_RUN:
                    has_missing = True
                else:
                    evidence_hashes.append(res.evidence_hash)
                    if res.verdict != DbProtocolVerdict.PASS:
                        has_failure = True

            if has_failure:
                status = "FAILED"
            elif has_missing or len(evidence_hashes) != len(matching_entries):
                status = "INCOMPLETE"
            else:
                status = "VERIFIED"

            rows.append(
                TraceabilityMatrixRow(
                    invariant_id=str(inv.value),
                    invariant_family=family,
                    enforcement_targets=enforcements,
                    test_protocol_ids=protocol_ids,
                    evidence_hashes=tuple(evidence_hashes),
                    status=status,
                )
            )

    _append_family("DB-ASI", REQUIRED_DB_ASI_INVARIANTS, lambda e: e.db_asi_invariants)
    _append_family("TM-DB", REQUIRED_THREAT_MODEL_DB_IDS, lambda e: e.threat_model_ids)
    _append_family("O0", REQUIRED_OPERATIONAL_INVARIANTS, lambda e: e.operational_invariants)

    return tuple(rows)


def build_db_arch_adversarial_report(
    *,
    run_id: str,
    seed: int,
    results: Sequence[DbProtocolExecutionResult],
    engine_binding_mode: str = "hermetic_reference_engine",
) -> DbArchAdversarialReport:
    """Constrói relatório bruto canônico (`UTF-8 -> NFC -> JCS` + `SHA-256`).

    Qualquer ausência entre os 32 protocolos (`DB-T01..DB-T31` + `DB-T14b`),
    qualquer veredito diferente de `PASS`, ou cobertura de injeção de falhas
    incompleta força `all_passed = False` (fail-closed).
    """
    _require_non_empty_str(run_id, "run_id")
    _require_strict_int(seed, "seed")

    ordered = tuple(sorted(results, key=lambda item: _PROTOCOL_ORDER_INDEX[item.protocol_id]))
    seen_ids: set[DbProtocolId] = set()
    for item in ordered:
        if not isinstance(item, DbProtocolExecutionResult):
            raise DbArchAdversarialContractError(
                "Todos os itens de results devem ser DbProtocolExecutionResult.",
                reason_code="invalid_result_item",
            )
        if item.protocol_id in seen_ids:
            raise DbArchAdversarialContractError(
                f"Protocolo duplicado no relatório: {item.protocol_id.value}.",
                reason_code="duplicate_protocol_id",
            )
        seen_ids.add(item.protocol_id)

    passed_count = sum(1 for item in ordered if item.verdict == DbProtocolVerdict.PASS)
    failed_count = sum(1 for item in ordered if item.verdict == DbProtocolVerdict.FAIL)
    indeterminate_count = sum(
        1 for item in ordered if item.verdict == DbProtocolVerdict.INDETERMINATE
    )
    not_run_count = sum(1 for item in ordered if item.verdict == DbProtocolVerdict.NOT_RUN)

    coverage = build_failure_injection_coverage(ordered)
    matrix = build_traceability_matrix(ordered)

    all_required_present = seen_ids == set(REQUIRED_DB_PROTOCOL_IDS)
    all_matrix_verified = all(row.status == "VERIFIED" for row in matrix)
    all_passed = (
        all_required_present
        and passed_count == DB_ARCH_PROTOCOL_COUNT
        and failed_count == 0
        and indeterminate_count == 0
        and not_run_count == 0
        and coverage.all_32_covered
        and all_matrix_verified
    )

    payload: dict[str, Any] = {
        "all_passed": all_passed,
        "domain": DB_ARCH_ADVERSARIAL_DOMAIN,
        "engine_binding_mode": engine_binding_mode,
        "failed_count": failed_count,
        "failure_injection_coverage": coverage.to_canonical_dict(),
        "indeterminate_count": indeterminate_count,
        "not_run_count": not_run_count,
        "passed_count": passed_count,
        "results": [item.to_canonical_dict() for item in ordered],
        "run_id": run_id,
        "schema_version": DB_ARCH_ADVERSARIAL_SCHEMA_VERSION,
        "seed": seed,
        "traceability_matrix": [row.to_canonical_dict() for row in matrix],
    }
    canonical_jcs_json = jcs_canonical_bytes(payload).decode("utf-8")
    sha256_digest = sha256_jcs_canonical(payload)

    return DbArchAdversarialReport(
        schema_version=DB_ARCH_ADVERSARIAL_SCHEMA_VERSION,
        run_id=run_id,
        seed=seed,
        engine_binding_mode=engine_binding_mode,
        results=ordered,
        failure_injection_coverage=coverage,
        traceability_matrix=matrix,
        all_passed=all_passed,
        passed_count=passed_count,
        failed_count=failed_count,
        indeterminate_count=indeterminate_count,
        not_run_count=not_run_count,
        canonical_jcs_json=canonical_jcs_json,
        sha256_digest=sha256_digest,
    )


def verify_db_arch_adversarial_report(
    report: Any,
    *,
    require_all_pass: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Valida fail-closed integridade JCS/SHA-256, cobertura 32/32 e matriz de rastreabilidade."""
    if not isinstance(report, DbArchAdversarialReport):
        return False, ("invalid_db_arch_report_type",)

    reasons: list[str] = []
    if report.schema_version != DB_ARCH_ADVERSARIAL_SCHEMA_VERSION:
        reasons.append("db_arch_invalid_schema_version")

    expected_payload = report.canonical_payload()
    expected_jcs = jcs_canonical_bytes(expected_payload).decode("utf-8")
    expected_digest = sha256_jcs_canonical(expected_payload)

    if report.canonical_jcs_json != expected_jcs:
        reasons.append("db_arch_canonical_jcs_mismatch")
    if not hmac.compare_digest(report.sha256_digest, expected_digest):
        reasons.append("db_arch_sha256_digest_mismatch")

    seen_ids: list[DbProtocolId] = []
    seen_set: set[DbProtocolId] = set()
    for item in report.results:
        if item.protocol_id in seen_set:
            reasons.append(f"db_arch_duplicate_protocol:{item.protocol_id.value}")
        seen_set.add(item.protocol_id)
        seen_ids.append(item.protocol_id)

    expected_order = sorted(seen_ids, key=lambda pid: _PROTOCOL_ORDER_INDEX[pid])
    if seen_ids != expected_order:
        reasons.append("db_arch_non_canonical_result_order")

    missing = [pid.value for pid in REQUIRED_DB_PROTOCOL_IDS if pid not in seen_set]
    for code in missing:
        reasons.append(f"db_arch_missing_protocol:{code}")

    passed = sum(1 for item in report.results if item.verdict == DbProtocolVerdict.PASS)
    failed = sum(1 for item in report.results if item.verdict == DbProtocolVerdict.FAIL)
    indeterminate = sum(
        1 for item in report.results if item.verdict == DbProtocolVerdict.INDETERMINATE
    )
    not_run = sum(1 for item in report.results if item.verdict == DbProtocolVerdict.NOT_RUN)

    if (
        report.passed_count != passed
        or report.failed_count != failed
        or report.indeterminate_count != indeterminate
        or report.not_run_count != not_run
    ):
        reasons.append("db_arch_verdict_counts_mismatch")

    expected_coverage = build_failure_injection_coverage(report.results)
    if report.failure_injection_coverage != expected_coverage:
        reasons.append("db_arch_failure_injection_coverage_mismatch")

    expected_matrix = build_traceability_matrix(report.results)
    if report.traceability_matrix != expected_matrix:
        reasons.append("db_arch_traceability_matrix_mismatch")

    non_passing = [item for item in report.results if item.verdict != DbProtocolVerdict.PASS]
    if require_all_pass:
        for item in non_passing:
            reasons.append(
                f"db_arch_protocol_not_pass:{item.protocol_id.value}:{item.verdict.value}"
            )

    expected_all_passed = (
        not missing
        and not non_passing
        and passed == DB_ARCH_PROTOCOL_COUNT
        and failed == 0
        and indeterminate == 0
        and not_run == 0
        and expected_coverage.all_32_covered
        and all(row.status == "VERIFIED" for row in expected_matrix)
    )
    if report.all_passed != expected_all_passed:
        reasons.append("db_arch_all_passed_mismatch")
    if require_all_pass and not report.all_passed:
        reasons.append("db_arch_not_all_passed")

    dedup = tuple(dict.fromkeys(reasons))
    return (len(dedup) == 0), dedup


__all__ = [
    "DB_ARCH_ADVERSARIAL_DOMAIN",
    "DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA",
    "DB_ARCH_ADVERSARIAL_SCHEMA_VERSION",
    "DB_ARCH_PROTOCOL_COUNT",
    "DB_PROTOCOL_CATALOG",
    "REQUIRED_DB_ASI_INVARIANTS",
    "REQUIRED_DB_PROTOCOL_IDS",
    "REQUIRED_OPERATIONAL_INVARIANTS",
    "REQUIRED_THREAT_MODEL_DB_IDS",
    "DbArchAdversarialContractError",
    "DbArchAdversarialReport",
    "DbArchEngineProtocol",
    "DbAsiInvariantId",
    "DbProtocolCatalogEntry",
    "DbProtocolExecutionResult",
    "DbProtocolId",
    "DbProtocolRunner",
    "DbProtocolVerdict",
    "FailureInjectionCoverage",
    "OperationalInvariantId",
    "ThreatModelDbId",
    "TraceabilityMatrixRow",
    "build_db_arch_adversarial_report",
    "build_failure_injection_coverage",
    "build_traceability_matrix",
    "verify_db_arch_adversarial_report",
]
