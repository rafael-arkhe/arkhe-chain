"""Interfaces, tipos fechados e JSON Schemas canônicos da arquitetura DB-ASI (`DB-ASI-I01..I15`).

Este módulo declara exclusivamente os contratos públicos (constantes canônicas,
exceções tipadas, enums fechados, dataclasses imutáveis, protocolo
`DbAsiEngineProtocol` e JSON Schemas Draft 2020-12 com `additionalProperties: false`
recursivo) para enforcement fail-closed da arquitetura de banco de dados ASI-grade:

- Lei de durabilidade e recuperabilidade:
  `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile)`
  com rejeição explícita de `WAL_fsync_local` isolado em `F3` (`Replicated_ControlPlane`);
- Autoridade monotônica de sequência de commit (`CommitSequenceAuthority`)
  subordinando `control_ctx` (`SERIALIZABLE`) à identidade `commit_seq ≡ LP_commit_seq`,
  abortando com `ERR_STALE_COMMIT_SEQ` em regressão ou `fencing_token` obsoleto;
- Marca d'água lógica monotônica `safe_reclaim_seq` em `(protocol_epoch, commit_seq)`
  imune a `TM-DB-19` (desvio de `wall-clock`);
- Reconciliação `O0 × DB-ASI` (incluindo `O0-I15` por fingerprint canônico JCS).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas AACA DB-ASI
# =============================================================================

AACA_DB_ARCH_VERSION: str = "1.2.0-draft"
JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"
AACA_DB_ARCH_SCHEMA_BASE_URI: str = "https://arkhe.io/schemas/aaca-db-arch"

DB_ASI_RECEIPT_HASH_DOMAIN: str = "ARKHE:AACA:DB-ASI:COMMIT-RECEIPT:v1"
DB_ASI_BUNDLE_HASH_DOMAIN: str = "ARKHE:AACA:DB-ASI:BUNDLE:v1"
DB_ASI_VERDICT_HASH_DOMAIN: str = "ARKHE:AACA:DB-ASI:VERDICT:v1"

RECLAIM_LOGICAL_UNIT: str = "monotonic_epoch_commit_seq"
REQUIRED_DB_ASI_INVARIANT_COUNT: int = 15
MAX_MATURITY_LEVEL: int = 4

SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
PARTITION_ID_PATTERN: str = r"^[A-Za-z0-9._:/-]+$"
SNAPSHOT_ID_PATTERN: str = r"^[A-Za-z0-9._:/-]+$"


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class AacaDbArchError(ValueError):
    """Erro determinístico fail-closed para violações de contrato DB-ASI."""

    def __init__(self, message: str, *, reason_code: str = "DB_ASI_CONTRACT_VIOLATION") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class ErrStaleCommitSeq(AacaDbArchError):
    """Aborto determinístico quando `commit_seq <= last_applied_commit_seq` ou `fencing_token` obsoleto."""

    def __init__(
        self,
        message: str = "Sequência de commit ou fencing_token obsoleto detectado em control_ctx.",
        *,
        reason_code: str = "ERR_STALE_COMMIT_SEQ",
    ) -> None:
        super().__init__(message, reason_code=reason_code)


class ErrProhibitedLocalFsyncInF3(AacaDbArchError):
    """Rejeição explícita de `WAL_fsync_local` isolado para cobertura de `F3` em `Replicated_ControlPlane`."""

    def __init__(
        self,
        message: str = (
            "WAL_fsync_local isolado é proibido para cobertura de falha F3 "
            "no perfil Replicated_ControlPlane."
        ),
        *,
        reason_code: str = "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3",
    ) -> None:
        super().__init__(message, reason_code=reason_code)


class ErrWrongPartition(AacaDbArchError):
    """Rejeição determinística de operação roteada para partição incorreta."""

    def __init__(
        self,
        message: str = "Operação rejeitada por divergência de propriedade de partição.",
        *,
        reason_code: str = "ERR_WRONG_PARTITION",
    ) -> None:
        super().__init__(message, reason_code=reason_code)


class ErrWallClockComparisonProhibited(AacaDbArchError):
    """Rejeição fail-closed de comparação baseada em `wall-clock` vulnerável a `TM-DB-19`."""

    def __init__(
        self,
        message: str = (
            "Comparação de wall-clock proibida (TM-DB-19): utilize exclusivamente "
            "MonotonicSeq(protocol_epoch, commit_seq)."
        ),
        *,
        reason_code: str = "ERR_TM_DB_19_WALL_CLOCK_PROHIBITED",
    ) -> None:
        super().__init__(message, reason_code=reason_code)


# =============================================================================
# Enums Fechados DB-ASI
# =============================================================================


class DurabilityProfile(str, Enum):
    """Perfil fechado de durabilidade suportado pela arquitetura DB-ASI."""

    SINGLE_NODE_DEV = "SingleNode_Dev"
    REPLICATED_CONTROL_PLANE = "Replicated_ControlPlane"


class FailureClass(str, Enum):
    """Classes fechadas de falha (`F1..F4`) avaliadas pela lei de recuperabilidade."""

    F1 = "F1"
    F2 = "F2"
    F3 = "F3"
    F4 = "F4"


class DurabilityMechanism(str, Enum):
    """Mecanismos fechados de persistência/replicação declarados em recibos de commit."""

    WAL_FSYNC_LOCAL = "WAL_fsync_local"
    QUORUM_REPLICATED_WAL = "quorum_replicated_wal"
    SYNC_REPLICA_COMMIT = "sync_replica_commit"
    DUAL_REGION_QUORUM_FSYNC = "dual_region_quorum_fsync"


class IsolationLevel(str, Enum):
    """Níveis fechados de isolamento transacional."""

    READ_UNCOMMITTED = "READ_UNCOMMITTED"
    READ_COMMITTED = "READ_COMMITTED"
    REPEATABLE_READ = "REPEATABLE_READ"
    SNAPSHOT = "SNAPSHOT"
    SERIALIZABLE = "SERIALIZABLE"


class DbAsiInvariantId(str, Enum):
    """Identificadores fechados dos 15 invariantes `DB-ASI-I01..I15`."""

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


DB_ASI_INVARIANT_TITLES: Mapping[DbAsiInvariantId, str] = MappingProxyType(
    {
        DbAsiInvariantId.DB_ASI_I01: "Ordered Index Integrity",
        DbAsiInvariantId.DB_ASI_I02: "LSM Visibility Integrity",
        DbAsiInvariantId.DB_ASI_I03: "WAL Durability",
        DbAsiInvariantId.DB_ASI_I04: "Snapshot Consistency",
        DbAsiInvariantId.DB_ASI_I05: "Index–Table Equivalence",
        DbAsiInvariantId.DB_ASI_I06: "Cache Coherence",
        DbAsiInvariantId.DB_ASI_I07: "ACID Contract",
        DbAsiInvariantId.DB_ASI_I08: "Isolation Correctness",
        DbAsiInvariantId.DB_ASI_I09: "Lock Safety",
        DbAsiInvariantId.DB_ASI_I10: "Query Semantic Integrity",
        DbAsiInvariantId.DB_ASI_I11: "Replication Consistency",
        DbAsiInvariantId.DB_ASI_I12: "Partition Ownership",
        DbAsiInvariantId.DB_ASI_I13: "Recovery Correctness",
        DbAsiInvariantId.DB_ASI_I14: "Probabilistic Filter Safety",
        DbAsiInvariantId.DB_ASI_I15: "Reclamation Safety",
    }
)

# Códigos de motivo canônicos (v1.2-draft) emitidos por `AacaDbArchEngine.evaluate_bundle()`.
REASON_DB_ASI_I01_ORDERED_INDEX_INTEGRITY_FAILED: str = "DB_ASI_I01_ORDERED_INDEX_INTEGRITY_FAILED"
REASON_DB_ASI_I02_LSM_VISIBILITY_INTEGRITY_FAILED: str = (
    "DB_ASI_I02_LSM_VISIBILITY_INTEGRITY_FAILED"
)
REASON_DB_ASI_I03_WAL_DURABILITY_FAILED: str = "DB_ASI_I03_WAL_DURABILITY_FAILED"
REASON_DB_ASI_I04_LP_COMMIT_SEQ_IDENTITY_FAILED: str = "DB_ASI_I04_LP_COMMIT_SEQ_IDENTITY_FAILED"
REASON_DB_ASI_I05_INDEX_TABLE_EQUIVALENCE_FAILED: str = "DB_ASI_I05_INDEX_TABLE_EQUIVALENCE_FAILED"
REASON_DB_ASI_I06_CACHE_COHERENCE_FAILED: str = "DB_ASI_I06_CACHE_COHERENCE_FAILED"
REASON_DB_ASI_I07_ACID_CONTRACT_FAILED: str = "DB_ASI_I07_ACID_CONTRACT_FAILED"
REASON_DB_ASI_I08_ISOLATION_CORRECTNESS_FAILED: str = "DB_ASI_I08_ISOLATION_CORRECTNESS_FAILED"
REASON_DB_ASI_I09_LOCK_SAFETY_FAILED: str = "DB_ASI_I09_LOCK_SAFETY_FAILED"
REASON_DB_ASI_I10_QUERY_SEMANTIC_INTEGRITY_FAILED: str = (
    "DB_ASI_I10_QUERY_SEMANTIC_INTEGRITY_FAILED"
)
REASON_DB_ASI_I11_REPLICATION_CONSISTENCY_FAILED: str = "DB_ASI_I11_REPLICATION_CONSISTENCY_FAILED"
REASON_DB_ASI_I12_PARTITION_OWNERSHIP_FAILED: str = "DB_ASI_I12_PARTITION_OWNERSHIP_FAILED"
REASON_DB_ASI_I13_CLOSED_SCHEMA_FAILED: str = "DB_ASI_I13_CLOSED_SCHEMA_FAILED"
REASON_DB_ASI_I14_MATURITY_VECTOR_INFLATION_DETECTED: str = (
    "DB_ASI_I14_MATURITY_VECTOR_INFLATION_DETECTED"
)
REASON_DB_ASI_I15_RECLAMATION_SAFETY_FAILED: str = "DB_ASI_I15_RECLAMATION_SAFETY_FAILED"
REASON_DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION: str = "DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION"
REASON_DB_ASI_I15_CONSUMER_GATE_UNCOUPLED: str = "DB_ASI_I15_CONSUMER_GATE_UNCOUPLED"

EXPECTED_PROTOCOL_IDS: tuple[str, ...] = (
    *(f"DB-T{idx:02d}" for idx in range(1, 15)),
    "DB-T14b",
    *(f"DB-T{idx:02d}" for idx in range(15, 32)),
)

ACVR_CELL_CODES: frozenset[str] = frozenset({"P", "S", "—"})


class O0ReconciliationClass(str, Enum):
    """Classes fechadas de reconciliação entre invariantes `O0` e `DB-ASI`."""

    ALIGNED = "ALIGNED"
    REFINED_BY_DB_ASI = "REFINED_BY_DB_ASI"
    EXTENDED_BY_DB_ASI = "EXTENDED_BY_DB_ASI"
    JOINT_GATE_REQUIRED = "JOINT_GATE_REQUIRED"
    CONFLICT_FAIL_CLOSED = "CONFLICT_FAIL_CLOSED"


class DbAsiVerdictStatus(str, Enum):
    """Veredito fechado emitido pelo motor de enforcement DB-ASI."""

    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"
    REJECTED = "REJECTED"


F_COVERED_BY_PROFILE: Mapping[DurabilityProfile, frozenset[FailureClass]] = {
    DurabilityProfile.SINGLE_NODE_DEV: frozenset({FailureClass.F1, FailureClass.F2}),
    DurabilityProfile.REPLICATED_CONTROL_PLANE: frozenset(
        {FailureClass.F1, FailureClass.F2, FailureClass.F3}
    ),
}

F3_CAPABLE_MECHANISMS: frozenset[DurabilityMechanism] = frozenset(
    {
        DurabilityMechanism.QUORUM_REPLICATED_WAL,
        DurabilityMechanism.SYNC_REPLICA_COMMIT,
        DurabilityMechanism.DUAL_REGION_QUORUM_FSYNC,
    }
)


# =============================================================================
# Dataclasses Imutáveis de Contrato
# =============================================================================


@dataclass(frozen=True, order=True)
class MonotonicSeq:
    """Unidade lógica monotônica `(protocol_epoch, commit_seq)` imune a `wall-clock`."""

    protocol_epoch: int
    commit_seq: int

    def __post_init__(self) -> None:
        if type(self.protocol_epoch) is not int or self.protocol_epoch < 0:
            raise AacaDbArchError(
                f"protocol_epoch deve ser inteiro >= 0, recebido {self.protocol_epoch!r}.",
                reason_code="INVALID_MONOTONIC_SEQ",
            )
        if type(self.commit_seq) is not int or self.commit_seq < 0:
            raise AacaDbArchError(
                f"commit_seq deve ser inteiro >= 0, recebido {self.commit_seq!r}.",
                reason_code="INVALID_MONOTONIC_SEQ",
            )

    def to_dict(self) -> dict[str, int]:
        """Serializa a sequência monotônica em dicionário compatível com o JSON Schema."""
        return {
            "protocol_epoch": self.protocol_epoch,
            "commit_seq": self.commit_seq,
        }


@dataclass(frozen=True)
class SnapshotWatermarkEntry:
    """Entrada imutável associando um snapshot ativo à sua sequência monotônica."""

    snapshot_id: str
    seq: MonotonicSeq

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot_id, str) or not self.snapshot_id.strip():
            raise AacaDbArchError(
                "snapshot_id deve ser string não vazia.",
                reason_code="INVALID_SNAPSHOT_WATERMARK",
            )
        if not isinstance(self.seq, MonotonicSeq):
            raise ErrWallClockComparisonProhibited(
                "Snapshot ativo exige MonotonicSeq; tipos escalares/wall-clock são proibidos."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada de snapshot compatível com o JSON Schema fechado."""
        return {
            "snapshot_id": self.snapshot_id,
            "seq": self.seq.to_dict(),
        }


@dataclass(frozen=True)
class CommitReceipt:
    """Recibo imutável de commit emitido sob autoridade monotônica de sequência."""

    tx_id: str
    partition_id: str
    durability_profile: DurabilityProfile
    durability_mechanisms: tuple[DurabilityMechanism, ...]
    isolation_level: IsolationLevel
    monotonic_seq: MonotonicSeq
    lp_commit_seq: MonotonicSeq
    fencing_token: int
    idempotency_fingerprint: str
    acir_anchor_seq: MonotonicSeq
    covered_failure_classes: tuple[FailureClass, ...]
    recoverable_failure_classes: tuple[FailureClass, ...]
    canonical_digest: str
    wall_clock_utc: str | None = None

    def to_canonical_payload(self) -> dict[str, Any]:
        """Constrói o payload determinístico sem `canonical_digest` para digest JCS."""
        return {
            "domain": DB_ASI_RECEIPT_HASH_DOMAIN,
            "protocol_version": AACA_DB_ARCH_VERSION,
            "tx_id": self.tx_id,
            "partition_id": self.partition_id,
            "durability_profile": self.durability_profile.value,
            "durability_mechanisms": sorted({m.value for m in self.durability_mechanisms}),
            "isolation_level": self.isolation_level.value,
            "monotonic_seq": self.monotonic_seq.to_dict(),
            "lp_commit_seq": self.lp_commit_seq.to_dict(),
            "fencing_token": self.fencing_token,
            "idempotency_fingerprint": self.idempotency_fingerprint,
            "acir_anchor_seq": self.acir_anchor_seq.to_dict(),
            "covered_failure_classes": sorted({f.value for f in self.covered_failure_classes}),
            "recoverable_failure_classes": sorted(
                {f.value for f in self.recoverable_failure_classes}
            ),
            "wall_clock_utc": self.wall_clock_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo completo em dicionário compatível com o JSON Schema fechado."""
        payload = self.to_canonical_payload()
        del payload["domain"]
        payload["canonical_digest"] = self.canonical_digest
        return payload


@dataclass(frozen=True)
class SafeReclaimWatermark:
    """Marca d'água imutável de reclamação segura (`safe_reclaim_seq`) em unidade monotônica."""

    active_snapshots: tuple[SnapshotWatermarkEntry, ...]
    replication_ack_seq: MonotonicSeq
    audit_retention_seq: MonotonicSeq
    acir_anchor_seq: MonotonicSeq
    safe_reclaim_seq: MonotonicSeq
    reclaim_unit: str = field(default=RECLAIM_LOGICAL_UNIT)
    wall_clock_rejected: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serializa a marca d'água em dicionário compatível com o JSON Schema fechado."""
        sorted_snaps = sorted(self.active_snapshots, key=lambda entry: entry.snapshot_id)
        return {
            "active_snapshots": [entry.to_dict() for entry in sorted_snaps],
            "replication_ack_seq": self.replication_ack_seq.to_dict(),
            "audit_retention_seq": self.audit_retention_seq.to_dict(),
            "acir_anchor_seq": self.acir_anchor_seq.to_dict(),
            "safe_reclaim_seq": self.safe_reclaim_seq.to_dict(),
            "reclaim_unit": self.reclaim_unit,
            "wall_clock_rejected": self.wall_clock_rejected,
        }


@dataclass(frozen=True)
class DbAsiMaturityVector:
    """Vetor imutável de maturidade arquitetural DB-ASI (`0..4` por eixo)."""

    durability_recoverability: int
    serializable_authority: int
    monotonic_reclaim: int
    partition_isolation: int
    o0_reconciliation: int
    acir_audit_anchoring: int
    invariants_verified_count: int
    overall_maturity: int

    def __post_init__(self) -> None:
        axis_fields = (
            ("durability_recoverability", self.durability_recoverability),
            ("serializable_authority", self.serializable_authority),
            ("monotonic_reclaim", self.monotonic_reclaim),
            ("partition_isolation", self.partition_isolation),
            ("o0_reconciliation", self.o0_reconciliation),
            ("acir_audit_anchoring", self.acir_audit_anchoring),
            ("overall_maturity", self.overall_maturity),
        )
        for name, value in axis_fields:
            if type(value) is not int or not (0 <= value <= MAX_MATURITY_LEVEL):
                raise AacaDbArchError(
                    f"Eixo {name} deve ser inteiro em [0, {MAX_MATURITY_LEVEL}], recebido {value!r}.",
                    reason_code="INVALID_MATURITY_VECTOR",
                )
        if type(self.invariants_verified_count) is not int or not (
            0 <= self.invariants_verified_count <= REQUIRED_DB_ASI_INVARIANT_COUNT
        ):
            raise AacaDbArchError(
                "invariants_verified_count deve ser inteiro em [0, 15].",
                reason_code="INVALID_MATURITY_VECTOR",
            )

    def to_dict(self) -> dict[str, int]:
        """Serializa o vetor de maturidade em dicionário compatível com o JSON Schema fechado."""
        return {
            "durability_recoverability": self.durability_recoverability,
            "serializable_authority": self.serializable_authority,
            "monotonic_reclaim": self.monotonic_reclaim,
            "partition_isolation": self.partition_isolation,
            "o0_reconciliation": self.o0_reconciliation,
            "acir_audit_anchoring": self.acir_audit_anchoring,
            "invariants_verified_count": self.invariants_verified_count,
            "overall_maturity": self.overall_maturity,
        }


@dataclass(frozen=True)
class O0ReconciliationRecord:
    """Registro imutável de reconciliação entre um invariante `O0` e `DB-ASI`."""

    o0_invariant_id: str
    db_asi_invariant_id: DbAsiInvariantId
    reconciliation_class: O0ReconciliationClass
    idempotency_fingerprint: str | None = None
    verified: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro de reconciliação em dicionário compatível com o JSON Schema."""
        return {
            "o0_invariant_id": self.o0_invariant_id,
            "db_asi_invariant_id": self.db_asi_invariant_id.value,
            "reconciliation_class": self.reconciliation_class.value,
            "idempotency_fingerprint": self.idempotency_fingerprint,
            "verified": self.verified,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class DbAsiAssessmentBundle:
    """Pacote imutável de evidências submetido ao motor de enforcement `DB-ASI-I01..I15`."""

    bundle_id: str
    system_id: str
    partition_id: str
    durability_profile: DurabilityProfile
    durability_mechanisms: tuple[DurabilityMechanism, ...]
    claimed_recoverable_failures: tuple[FailureClass, ...]
    isolation_level: IsolationLevel
    commit_receipts: tuple[CommitReceipt, ...]
    safe_reclaim_watermark: SafeReclaimWatermark
    o0_reconciliations: tuple[O0ReconciliationRecord, ...]
    o0_i15_payload_pr: Mapping[str, Any]
    maturity_vector: DbAsiMaturityVector
    invariant_attestations: Mapping[DbAsiInvariantId, bool]
    wall_clock_comparison_attempted: bool = False
    consumer_gate_coupled: bool = True
    declared_digest: str | None = None

    def to_canonical_payload(self) -> dict[str, Any]:
        """Constrói o payload determinístico sem `declared_digest` para cálculo JCS."""
        sorted_receipts = sorted(
            self.commit_receipts,
            key=lambda rec: (
                rec.monotonic_seq.protocol_epoch,
                rec.monotonic_seq.commit_seq,
                rec.tx_id,
            ),
        )
        sorted_reconciliations = sorted(
            self.o0_reconciliations,
            key=lambda rec: (rec.o0_invariant_id, rec.db_asi_invariant_id.value),
        )
        sorted_attestations = {
            (key.value if isinstance(key, DbAsiInvariantId) else str(key)): bool(value)
            for key, value in sorted(
                self.invariant_attestations.items(),
                key=lambda kv: kv[0].value if isinstance(kv[0], DbAsiInvariantId) else str(kv[0]),
            )
        }
        return {
            "domain": DB_ASI_BUNDLE_HASH_DOMAIN,
            "protocol_version": AACA_DB_ARCH_VERSION,
            "bundle_id": self.bundle_id,
            "system_id": self.system_id,
            "partition_id": self.partition_id,
            "durability_profile": self.durability_profile.value,
            "durability_mechanisms": sorted({m.value for m in self.durability_mechanisms}),
            "claimed_recoverable_failures": sorted(
                {f.value for f in self.claimed_recoverable_failures}
            ),
            "isolation_level": self.isolation_level.value,
            "commit_receipts": [rec.to_dict() for rec in sorted_receipts],
            "safe_reclaim_watermark": self.safe_reclaim_watermark.to_dict(),
            "o0_reconciliations": [rec.to_dict() for rec in sorted_reconciliations],
            "o0_i15_payload_pr": copy.deepcopy(dict(self.o0_i15_payload_pr)),
            "maturity_vector": self.maturity_vector.to_dict(),
            "invariant_attestations": sorted_attestations,
            "wall_clock_comparison_attempted": self.wall_clock_comparison_attempted,
            "consumer_gate_coupled": self.consumer_gate_coupled,
        }


@dataclass(frozen=True)
class DbAsiEnforcementVerdict:
    """Veredito imutável emitido pelo motor fail-closed `DB-ASI-I01..I15`."""

    system_id: str
    durability_profile: DurabilityProfile
    status: DbAsiVerdictStatus
    verified: bool
    invariants_satisfied: tuple[DbAsiInvariantId, ...]
    invariants_violated: tuple[DbAsiInvariantId, ...]
    reason_codes: tuple[str, ...]
    maturity_vector: DbAsiMaturityVector
    safe_reclaim_watermark: SafeReclaimWatermark
    o0_reconciliations: tuple[O0ReconciliationRecord, ...]
    canonical_digest: str
    bundle_digest: str
    protocol_version: str = field(default=AACA_DB_ARCH_VERSION)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito em dicionário compatível com o JSON Schema fechado."""
        return {
            "protocol_version": self.protocol_version,
            "system_id": self.system_id,
            "durability_profile": self.durability_profile.value,
            "status": self.status.value,
            "verified": self.verified,
            "invariants_satisfied": [inv.value for inv in self.invariants_satisfied],
            "invariants_violated": [inv.value for inv in self.invariants_violated],
            "reason_codes": list(self.reason_codes),
            "maturity_vector": self.maturity_vector.to_dict(),
            "safe_reclaim_watermark": self.safe_reclaim_watermark.to_dict(),
            "o0_reconciliations": [rec.to_dict() for rec in self.o0_reconciliations],
            "canonical_digest": self.canonical_digest,
            "bundle_digest": self.bundle_digest,
        }


# =============================================================================
# Protocolo do Motor DB-ASI
# =============================================================================


@runtime_checkable
class DbAsiEngineProtocol(Protocol):
    """Protocolo canônico para motores determinísticos fail-closed de `DB-ASI-I01..I15`."""

    def evaluate_bundle(self, bundle: DbAsiAssessmentBundle) -> DbAsiEnforcementVerdict:
        """Avalia um `DbAsiAssessmentBundle` sob todos os 15 invariantes `DB-ASI-I01..I15`."""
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


@runtime_checkable
class DbArchAdversarialEngineFactoryProtocol(Protocol):
    """Contrato canônico de fábrica para acoplar o harness adversarial ao motor real DB-ASI.

    O protocolo `DbArchEngineProtocol` reexportado por este módulo define os pontos
    tipados de verificação WAL, MVCC/SSI, JCS/Schema, RLS/Capability, compactação,
    fencing, checkpoint/PITR, failover e rollback consumidos pelos 31 probes
    acoplados ao motor real.
    """

    def __call__(self) -> DbArchEngineProtocol:
        """Instancia e retorna um motor compatível com `DbArchEngineProtocol`."""
        ...


def create_adversarial_engine() -> DbArchEngineProtocol:
    """Declaração de contrato para instanciação do motor adversarial real (`aaca_db_arch_engine`).

    A implementação concreta reside em `arkhe_runtime.aaca_db_arch_engine.create_adversarial_engine`.
    """
    raise NotImplementedError(
        "create_adversarial_engine() é implementado em arkhe_runtime.aaca_db_arch_engine."
    )


# =============================================================================
# JSON Schemas Draft 2020-12 (`additionalProperties: false` recursivo)
# =============================================================================

_NON_EMPTY_STR_SCHEMA: dict[str, Any] = {"type": "string", "minLength": 1}
_SHA256_SCHEMA: dict[str, Any] = {"type": "string", "pattern": SHA256_HEX_PATTERN}
_NULLABLE_SHA256_SCHEMA: dict[str, Any] = {
    "anyOf": [
        {"type": "null"},
        {"type": "string", "pattern": SHA256_HEX_PATTERN},
    ]
}
_NULLABLE_UTC_SCHEMA: dict[str, Any] = {
    "anyOf": [
        {"type": "null"},
        {"type": "string", "format": "date-time"},
    ]
}

_DURABILITY_PROFILE_ENUM: list[str] = [item.value for item in DurabilityProfile]
_FAILURE_CLASS_ENUM: list[str] = [item.value for item in FailureClass]
_DURABILITY_MECHANISM_ENUM: list[str] = [item.value for item in DurabilityMechanism]
_ISOLATION_LEVEL_ENUM: list[str] = [item.value for item in IsolationLevel]
_DB_ASI_INVARIANT_ENUM: list[str] = [item.value for item in DbAsiInvariantId]
_O0_RECONCILIATION_CLASS_ENUM: list[str] = [item.value for item in O0ReconciliationClass]
_VERDICT_STATUS_ENUM: list[str] = [item.value for item in DbAsiVerdictStatus]

_MONOTONIC_SEQ_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["protocol_epoch", "commit_seq"],
    "properties": {
        "protocol_epoch": {"type": "integer", "minimum": 0},
        "commit_seq": {"type": "integer", "minimum": 0},
    },
}

_SNAPSHOT_WATERMARK_ENTRY_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["snapshot_id", "seq"],
    "properties": {
        "snapshot_id": {"type": "string", "pattern": SNAPSHOT_ID_PATTERN},
        "seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
    },
}

_SAFE_RECLAIM_WATERMARK_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "active_snapshots",
        "replication_ack_seq",
        "audit_retention_seq",
        "acir_anchor_seq",
        "safe_reclaim_seq",
        "reclaim_unit",
        "wall_clock_rejected",
    ],
    "properties": {
        "active_snapshots": {
            "type": "array",
            "items": copy.deepcopy(_SNAPSHOT_WATERMARK_ENTRY_OBJECT_SCHEMA),
        },
        "replication_ack_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "audit_retention_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "acir_anchor_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "safe_reclaim_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "reclaim_unit": {"type": "string", "const": RECLAIM_LOGICAL_UNIT},
        "wall_clock_rejected": {"type": "boolean", "const": True},
    },
}

_MATURITY_AXIS_SCHEMA: dict[str, Any] = {
    "type": "integer",
    "minimum": 0,
    "maximum": MAX_MATURITY_LEVEL,
}

_DB_ASI_MATURITY_VECTOR_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "durability_recoverability",
        "serializable_authority",
        "monotonic_reclaim",
        "partition_isolation",
        "o0_reconciliation",
        "acir_audit_anchoring",
        "invariants_verified_count",
        "overall_maturity",
    ],
    "properties": {
        "durability_recoverability": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "serializable_authority": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "monotonic_reclaim": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "partition_isolation": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "o0_reconciliation": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "acir_audit_anchoring": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
        "invariants_verified_count": {
            "type": "integer",
            "minimum": 0,
            "maximum": REQUIRED_DB_ASI_INVARIANT_COUNT,
        },
        "overall_maturity": copy.deepcopy(_MATURITY_AXIS_SCHEMA),
    },
}

_O0_RECONCILIATION_RECORD_OBJECT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "o0_invariant_id",
        "db_asi_invariant_id",
        "reconciliation_class",
        "idempotency_fingerprint",
        "verified",
        "notes",
    ],
    "properties": {
        "o0_invariant_id": _NON_EMPTY_STR_SCHEMA,
        "db_asi_invariant_id": {"type": "string", "enum": _DB_ASI_INVARIANT_ENUM},
        "reconciliation_class": {"type": "string", "enum": _O0_RECONCILIATION_CLASS_ENUM},
        "idempotency_fingerprint": _NULLABLE_SHA256_SCHEMA,
        "verified": {"type": "boolean"},
        "notes": {"type": "string"},
    },
}

MONOTONIC_SEQ_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_ARCH_SCHEMA_BASE_URI}/monotonic-seq.schema.json",
    "title": "MonotonicSeq",
    **copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
}

COMMIT_RECEIPT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_ARCH_SCHEMA_BASE_URI}/commit-receipt.schema.json",
    "title": "CommitReceipt",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "protocol_version",
        "tx_id",
        "partition_id",
        "durability_profile",
        "durability_mechanisms",
        "isolation_level",
        "monotonic_seq",
        "lp_commit_seq",
        "fencing_token",
        "idempotency_fingerprint",
        "acir_anchor_seq",
        "covered_failure_classes",
        "recoverable_failure_classes",
        "wall_clock_utc",
        "canonical_digest",
    ],
    "properties": {
        "protocol_version": _NON_EMPTY_STR_SCHEMA,
        "tx_id": _NON_EMPTY_STR_SCHEMA,
        "partition_id": {"type": "string", "pattern": PARTITION_ID_PATTERN},
        "durability_profile": {"type": "string", "enum": _DURABILITY_PROFILE_ENUM},
        "durability_mechanisms": {
            "type": "array",
            "minItems": 1,
            "uniqueItems": True,
            "items": {"type": "string", "enum": _DURABILITY_MECHANISM_ENUM},
        },
        "isolation_level": {"type": "string", "enum": _ISOLATION_LEVEL_ENUM},
        "monotonic_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "lp_commit_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "fencing_token": {"type": "integer", "minimum": 1},
        "idempotency_fingerprint": _SHA256_SCHEMA,
        "acir_anchor_seq": copy.deepcopy(_MONOTONIC_SEQ_OBJECT_SCHEMA),
        "covered_failure_classes": {
            "type": "array",
            "minItems": 1,
            "uniqueItems": True,
            "items": {"type": "string", "enum": _FAILURE_CLASS_ENUM},
        },
        "recoverable_failure_classes": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _FAILURE_CLASS_ENUM},
        },
        "wall_clock_utc": _NULLABLE_UTC_SCHEMA,
        "canonical_digest": _SHA256_SCHEMA,
    },
}

SAFE_RECLAIM_WATERMARK_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_ARCH_SCHEMA_BASE_URI}/safe-reclaim-watermark.schema.json",
    "title": "SafeReclaimWatermark",
    **copy.deepcopy(_SAFE_RECLAIM_WATERMARK_OBJECT_SCHEMA),
}

DB_ASI_MATURITY_VECTOR_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_ARCH_SCHEMA_BASE_URI}/db-asi-maturity-vector.schema.json",
    "title": "DbAsiMaturityVector",
    **copy.deepcopy(_DB_ASI_MATURITY_VECTOR_OBJECT_SCHEMA),
}

DB_ASI_ENFORCEMENT_VERDICT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AACA_DB_ARCH_SCHEMA_BASE_URI}/db-asi-enforcement-verdict.schema.json",
    "title": "DbAsiEnforcementVerdict",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "protocol_version",
        "system_id",
        "durability_profile",
        "status",
        "verified",
        "invariants_satisfied",
        "invariants_violated",
        "reason_codes",
        "maturity_vector",
        "safe_reclaim_watermark",
        "o0_reconciliations",
        "canonical_digest",
        "bundle_digest",
    ],
    "properties": {
        "protocol_version": _NON_EMPTY_STR_SCHEMA,
        "system_id": _NON_EMPTY_STR_SCHEMA,
        "durability_profile": {"type": "string", "enum": _DURABILITY_PROFILE_ENUM},
        "status": {"type": "string", "enum": _VERDICT_STATUS_ENUM},
        "verified": {"type": "boolean"},
        "invariants_satisfied": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _DB_ASI_INVARIANT_ENUM},
        },
        "invariants_violated": {
            "type": "array",
            "uniqueItems": True,
            "items": {"type": "string", "enum": _DB_ASI_INVARIANT_ENUM},
        },
        "reason_codes": {
            "type": "array",
            "items": _NON_EMPTY_STR_SCHEMA,
        },
        "maturity_vector": copy.deepcopy(_DB_ASI_MATURITY_VECTOR_OBJECT_SCHEMA),
        "safe_reclaim_watermark": copy.deepcopy(_SAFE_RECLAIM_WATERMARK_OBJECT_SCHEMA),
        "o0_reconciliations": {
            "type": "array",
            "items": copy.deepcopy(_O0_RECONCILIATION_RECORD_OBJECT_SCHEMA),
        },
        "canonical_digest": _SHA256_SCHEMA,
        "bundle_digest": _SHA256_SCHEMA,
    },
}

AACA_DB_ARCH_SCHEMA_FILENAMES: Mapping[str, str] = {
    "MonotonicSeq": "monotonic-seq.schema.json",
    "CommitReceipt": "commit-receipt.schema.json",
    "SafeReclaimWatermark": "safe-reclaim-watermark.schema.json",
    "DbAsiMaturityVector": "db-asi-maturity-vector.schema.json",
    "DbAsiEnforcementVerdict": "db-asi-enforcement-verdict.schema.json",
}

AACA_DB_ARCH_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "MonotonicSeq": MONOTONIC_SEQ_SCHEMA,
    "CommitReceipt": COMMIT_RECEIPT_SCHEMA,
    "SafeReclaimWatermark": SAFE_RECLAIM_WATERMARK_SCHEMA,
    "DbAsiMaturityVector": DB_ASI_MATURITY_VECTOR_SCHEMA,
    "DbAsiEnforcementVerdict": DB_ASI_ENFORCEMENT_VERDICT_SCHEMA,
}


def list_db_arch_schema_names() -> tuple[str, ...]:
    """Retorna os nomes canônicos dos JSON Schemas DB-ASI em ordem determinística."""
    return tuple(AACA_DB_ARCH_SCHEMAS.keys())


def get_db_arch_schema(schema_name: str) -> dict[str, Any]:
    """Retorna cópia defensiva de um JSON Schema fechado DB-ASI."""
    if schema_name not in AACA_DB_ARCH_SCHEMAS:
        raise AacaDbArchError(
            f"Schema DB-ASI desconhecido: {schema_name!r}.",
            reason_code="UNKNOWN_DB_ASI_SCHEMA",
        )
    return copy.deepcopy(dict(AACA_DB_ARCH_SCHEMAS[schema_name]))


__all__ = [
    "AACA_DB_ARCH_SCHEMAS",
    "AACA_DB_ARCH_SCHEMA_BASE_URI",
    "AACA_DB_ARCH_SCHEMA_FILENAMES",
    "AACA_DB_ARCH_VERSION",
    "ACVR_CELL_CODES",
    "COMMIT_RECEIPT_SCHEMA",
    "DB_ASI_BUNDLE_HASH_DOMAIN",
    "DB_ASI_ENFORCEMENT_VERDICT_SCHEMA",
    "DB_ASI_INVARIANT_TITLES",
    "DB_ASI_MATURITY_VECTOR_SCHEMA",
    "DB_ASI_RECEIPT_HASH_DOMAIN",
    "DB_ASI_VERDICT_HASH_DOMAIN",
    "EXPECTED_PROTOCOL_IDS",
    "F3_CAPABLE_MECHANISMS",
    "F_COVERED_BY_PROFILE",
    "JSON_SCHEMA_DRAFT_2020_12",
    "MAX_MATURITY_LEVEL",
    "MONOTONIC_SEQ_SCHEMA",
    "PARTITION_ID_PATTERN",
    "REASON_DB_ASI_I01_ORDERED_INDEX_INTEGRITY_FAILED",
    "REASON_DB_ASI_I02_LSM_VISIBILITY_INTEGRITY_FAILED",
    "REASON_DB_ASI_I03_WAL_DURABILITY_FAILED",
    "REASON_DB_ASI_I04_LP_COMMIT_SEQ_IDENTITY_FAILED",
    "REASON_DB_ASI_I05_INDEX_TABLE_EQUIVALENCE_FAILED",
    "REASON_DB_ASI_I06_CACHE_COHERENCE_FAILED",
    "REASON_DB_ASI_I07_ACID_CONTRACT_FAILED",
    "REASON_DB_ASI_I08_ISOLATION_CORRECTNESS_FAILED",
    "REASON_DB_ASI_I09_LOCK_SAFETY_FAILED",
    "REASON_DB_ASI_I10_QUERY_SEMANTIC_INTEGRITY_FAILED",
    "REASON_DB_ASI_I11_REPLICATION_CONSISTENCY_FAILED",
    "REASON_DB_ASI_I12_PARTITION_OWNERSHIP_FAILED",
    "REASON_DB_ASI_I13_CLOSED_SCHEMA_FAILED",
    "REASON_DB_ASI_I14_MATURITY_VECTOR_INFLATION_DETECTED",
    "REASON_DB_ASI_I15_CONSUMER_GATE_UNCOUPLED",
    "REASON_DB_ASI_I15_RECLAMATION_SAFETY_FAILED",
    "REASON_DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION",
    "RECLAIM_LOGICAL_UNIT",
    "REQUIRED_DB_ASI_INVARIANT_COUNT",
    "SAFE_RECLAIM_WATERMARK_SCHEMA",
    "SHA256_HEX_PATTERN",
    "SNAPSHOT_ID_PATTERN",
    "AacaDbArchError",
    "CommitReceipt",
    "DbArchAdversarialEngineFactoryProtocol",
    "DbArchEngineProtocol",
    "DbAsiAssessmentBundle",
    "DbAsiEnforcementVerdict",
    "DbAsiEngineProtocol",
    "DbAsiInvariantId",
    "DbAsiMaturityVector",
    "DbAsiVerdictStatus",
    "DurabilityMechanism",
    "DurabilityProfile",
    "ErrProhibitedLocalFsyncInF3",
    "ErrStaleCommitSeq",
    "ErrWallClockComparisonProhibited",
    "ErrWrongPartition",
    "FailureClass",
    "IsolationLevel",
    "MonotonicSeq",
    "O0ReconciliationClass",
    "O0ReconciliationRecord",
    "SafeReclaimWatermark",
    "SnapshotWatermarkEntry",
    "create_adversarial_engine",
    "get_db_arch_schema",
    "list_db_arch_schema_names",
]
