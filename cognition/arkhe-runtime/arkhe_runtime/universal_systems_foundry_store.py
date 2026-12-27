"""Contratos e implementação do Artifact Store Imutável da USF (`AC` / `USF-I05`).

Este módulo define os contratos fechados de armazenamento endereçado por conteúdo
(`sha256:` sobre `RAW_BYTES`, `UTF8_NFC_TEXT` ou `UTF8_NFC_RFC8785_JCS`),
verificação criptográfica de integridade em toda leitura, rejeição fail-closed
de mutação de 1 byte e propagação automática de invalidação de evidências (`EVC`)
e estado de ciclo de vida (`LC`: `VERIFIED`/`HOMOLOGATED -> IMPLEMENTED`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas (`USF-I05` / `USF-CANON-1`)
# =============================================================================

SHA256_DIGEST_PREFIX: str = "sha256:"
JSON_SAFE_INT_MIN: int = -((1 << 53) - 1)
JSON_SAFE_INT_MAX: int = (1 << 53) - 1
UTF8_BOM_STR: str = "\ufeff"
UTF8_BOM_BYTES: bytes = b"\xef\xbb\xbf"


# =============================================================================
# Enums Fechados (`AC`, `EVC`, `LC`)
# =============================================================================


class CanonicalizationMode(str, Enum):
    """Modos canônicos fechados para cálculo de digest `sha256:`."""

    RAW_BYTES = "RAW_BYTES"
    UTF8_NFC_TEXT = "UTF8_NFC_TEXT"
    UTF8_NFC_RFC8785_JCS = "UTF8_NFC_RFC8785_JCS"


class EvidenceStatus(str, Enum):
    """Estados fechados do Evidence Contract (`EVC`)."""

    NOT_RUN = "NOT_RUN"
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    INVALIDATED = "INVALIDATED"
    REVOKED = "REVOKED"


class LifecycleState(str, Enum):
    """Estados fechados do Lifecycle Contract (`LC`)."""

    DRAFT = "DRAFT"
    SPECIFIED = "SPECIFIED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFICATION_PENDING = "VERIFICATION_PENDING"
    VERIFIED = "VERIFIED"
    HOMOLOGATED = "HOMOLOGATED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    QUARANTINED = "QUARANTINED"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class UsfStoreError(ValueError):
    """Erro determinístico fail-closed do Artifact Store da USF."""

    def __init__(self, message: str, *, error_code: str = "ERR_USF_STORE") -> None:
        super().__init__(message)
        self.error_code = error_code


class CanonicalizationError(UsfStoreError):
    """Erro lançado quando a entrada viola regras de canonicalização (`USF-CANON-1`)."""

    def __init__(self, message: str, *, error_code: str = "ERR_CANONICALIZATION_FAILED") -> None:
        super().__init__(message, error_code=error_code)


class ArtifactIntegrityError(UsfStoreError):
    """Erro lançado quando o digest verificado diverge do digest esperado (`USF-I05`)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ARTIFACT_INTEGRITY_FAILURE",
        artifact_id: str | None = None,
        expected_digest: str | None = None,
        actual_digest: str | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.artifact_id = artifact_id
        self.expected_digest = expected_digest
        self.actual_digest = actual_digest


class ArtifactImmutabilityError(UsfStoreError):
    """Erro lançado ao tentar sobrescrever um artefato imutável existente (`USF-I03`/`USF-I05`)."""

    def __init__(self, message: str, *, error_code: str = "ERR_ARTIFACT_IMMUTABLE") -> None:
        super().__init__(message, error_code=error_code)


class LifecycleViolationError(UsfStoreError):
    """Erro lançado quando uma transição de ciclo de vida viola o contrato `LC`/`EVC`."""

    def __init__(self, message: str, *, error_code: str = "ERR_LIFECYCLE_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


# =============================================================================
# Contratos Imutáveis (`AC`, `EVC`, `LC`, Relatórios e Eventos)
# =============================================================================


@dataclass(frozen=True)
class ArtifactContract:
    """Artifact Contract (`AC`) imutável e endereçado por conteúdo (`USF-I05`)."""

    artifact_id: str
    component_id: str
    artifact_type: str
    canonicalization_mode: CanonicalizationMode
    content_digest: str
    size_bytes: int
    origin_ref: str
    build_process: str
    build_environment: str
    dependencies: tuple[str, ...] = ()
    retention_policy: str = "RETAIN_AUDIT"
    signature: str | None = None
    created_at: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EvidenceRecord:
    """Evidence Contract (`EVC`) vinculado ao digest exato do artefato examinado."""

    evidence_id: str
    subject_ref: str
    artifact_id: str
    artifact_digest: str
    claim: str
    method: str
    environment: str
    executor_identity: str
    inputs_digest: str
    outputs_digest: str
    timestamp: str
    result: EvidenceStatus
    limitations: tuple[str, ...] = ()
    independent_verifier: str | None = None
    signature: str | None = None
    parent_evidence: str | None = None
    invalidation_reason: str | None = None


@dataclass(frozen=True)
class ComponentLifecycleRecord:
    """Estado de ciclo de vida (`LC`) de um componente vinculado a um artefato."""

    component_id: str
    artifact_id: str
    artifact_digest: str
    state: LifecycleState
    evidence_ids: tuple[str, ...] = ()
    history: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerificationReport:
    """Resultado verificável da checagem de integridade de um artefato."""

    artifact_id: str
    expected_digest: str
    computed_digest: str
    verified: bool
    canonicalization_mode: CanonicalizationMode
    size_bytes: int


@dataclass(frozen=True)
class StoreAuditEvent:
    """Evento de auditoria imutável emitido pelo Artifact Store (`USF-I13`)."""

    event_id: str
    event_type: str
    subject_ref: str
    detail: str
    timestamp: str
    payload_digest: str
    previous_event_digest: str | None = None


@dataclass(frozen=True)
class InvalidationReport:
    """Relatório da propagação automática de invalidação de `EVC` e `LC`."""

    component_id: str
    reason: str
    invalidated_evidence_ids: tuple[str, ...]
    previous_lifecycle_state: LifecycleState | None
    new_lifecycle_state: LifecycleState | None
    audit_events: tuple[StoreAuditEvent, ...]


# =============================================================================
# Protocolo Público do Artifact Store (`AC` / `USF-I05`)
# =============================================================================


@runtime_checkable
class ArtifactStoreProtocol(Protocol):
    """Interface contratual do Artifact Store Imutável da USF."""

    def put_artifact(
        self,
        *,
        artifact_id: str,
        component_id: str,
        artifact_type: str,
        content: bytes | str | Any,
        canonicalization_mode: CanonicalizationMode,
        origin_ref: str,
        build_process: str,
        build_environment: str,
        dependencies: tuple[str, ...] = (),
        retention_policy: str = "RETAIN_AUDIT",
        signature: str | None = None,
        expected_digest: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> tuple[ArtifactContract, InvalidationReport | None]: ...

    def get_artifact(
        self,
        artifact_id: str,
        *,
        expected_digest: str | None = None,
    ) -> tuple[ArtifactContract, bytes]: ...

    def verify_artifact(
        self,
        artifact_id: str,
        *,
        expected_digest: str | None = None,
    ) -> VerificationReport: ...

    def register_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord: ...

    def set_component_lifecycle(
        self,
        *,
        component_id: str,
        artifact_id: str,
        state: LifecycleState,
        evidence_ids: tuple[str, ...] = (),
    ) -> ComponentLifecycleRecord: ...

    def propagate_invalidation(
        self,
        component_id: str,
        *,
        reason: str,
        exclude_digest: str | None = None,
    ) -> InvalidationReport: ...
