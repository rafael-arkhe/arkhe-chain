"""Contratos e implementação do Artifact Store Imutável da USF (`AC` / `USF-I05`).

Este módulo define os contratos fechados de armazenamento endereçado por conteúdo
(`sha256:` sobre `RAW_BYTES`, `UTF8_NFC_TEXT` ou `UTF8_NFC_RFC8785_JCS`),
verificação criptográfica de integridade em toda leitura, rejeição fail-closed
de mutação de 1 byte e propagação automática de invalidação de evidências (`EVC`)
e estado de ciclo de vida (`LC`: `VERIFIED`/`HOMOLOGATED -> IMPLEMENTED`).
"""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from types import MappingProxyType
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


# =============================================================================
# Canonicalização Determinística e Digest `sha256:` (`USF-CANON-1`)
# =============================================================================


def _utc_now_rfc3339() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_nfc_string(value: str) -> None:
    if UTF8_BOM_STR in value and value.startswith(UTF8_BOM_STR):
        raise CanonicalizationError(
            "BOM UTF-8 é proibido em entradas canônicas da USF.",
            error_code="ERR_UTF8_BOM_FORBIDDEN",
        )
    if not unicodedata.is_normalized("NFC", value):
        raise CanonicalizationError(
            "String fora da forma normal Unicode NFC (normalização silenciosa é proibida).",
            error_code="ERR_NON_NFC_UNICODE",
        )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise CanonicalizationError(
                f"Chave JSON duplicada detectada: {key!r}.",
                error_code="ERR_DUPLICATE_JSON_KEY",
            )
        result[key] = val
    return result


def _jcs_serialize_value(value: Any) -> str:
    """Serializa valor JSON segundo RFC 8785 (JCS) + validações estritas `USF-CANON-1`."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < JSON_SAFE_INT_MIN or value > JSON_SAFE_INT_MAX:
            raise CanonicalizationError(
                f"Inteiro fora do intervalo seguro interoperável JSON: {value}.",
                error_code="ERR_UNSAFE_JSON_INTEGER",
            )
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(
                "Valores NaN ou Infinity são proibidos em canonicalização JCS.",
                error_code="ERR_NON_FINITE_FLOAT",
            )
        if value == 0.0:
            return "0"
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        _validate_nfc_string(value)
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_serialize_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        entries: list[tuple[bytes, str, Any]] = []
        for raw_key, item_val in value.items():
            if not isinstance(raw_key, str):
                raise CanonicalizationError(
                    f"Chave de objeto JSON deve ser string, recebido: {type(raw_key).__name__}.",
                    error_code="ERR_NON_STRING_JSON_KEY",
                )
            _validate_nfc_string(raw_key)
            # RFC 8785 §3.2.3: ordenação lexicográfica por unidades de código UTF-16.
            entries.append((raw_key.encode("utf-16-be"), raw_key, item_val))
        entries.sort(key=lambda entry: entry[0])
        serialized_pairs = [
            f"{json.dumps(key, ensure_ascii=False)}:{_jcs_serialize_value(item_val)}"
            for _, key, item_val in entries
        ]
        return "{" + ",".join(serialized_pairs) + "}"
    raise CanonicalizationError(
        f"Tipo não suportado para canonicalização JCS: {type(value).__name__}.",
        error_code="ERR_UNSUPPORTED_JCS_TYPE",
    )


def canonicalize_content(content: bytes | str | Any, mode: CanonicalizationMode) -> bytes:
    """Canonicaliza `content` para bytes determinísticos segundo o modo fechado."""
    if not isinstance(mode, CanonicalizationMode):
        raise CanonicalizationError(
            f"Modo de canonicalização desconhecido: {mode!r}.",
            error_code="ERR_UNKNOWN_CANONICALIZATION_MODE",
        )

    if mode is CanonicalizationMode.RAW_BYTES:
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise CanonicalizationError(
                "Modo RAW_BYTES exige bytes, bytearray ou memoryview.",
                error_code="ERR_INVALID_RAW_BYTES",
            )
        return bytes(content)

    if mode is CanonicalizationMode.UTF8_NFC_TEXT:
        if isinstance(content, (bytes, bytearray, memoryview)):
            raw = bytes(content)
            if raw.startswith(UTF8_BOM_BYTES):
                raise CanonicalizationError(
                    "BOM UTF-8 é proibido em UTF8_NFC_TEXT.",
                    error_code="ERR_UTF8_BOM_FORBIDDEN",
                )
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CanonicalizationError(
                    f"Bytes inválidos em UTF-8: {exc}.",
                    error_code="ERR_INVALID_UTF8",
                ) from exc
        elif isinstance(content, str):
            text = content
        else:
            raise CanonicalizationError(
                "Modo UTF8_NFC_TEXT exige str ou bytes UTF-8.",
                error_code="ERR_INVALID_TEXT_INPUT",
            )
        _validate_nfc_string(text)
        return text.encode("utf-8")

    # CanonicalizationMode.UTF8_NFC_RFC8785_JCS
    parsed: Any
    if isinstance(content, (bytes, bytearray, memoryview)):
        raw = bytes(content)
        if raw.startswith(UTF8_BOM_BYTES):
            raise CanonicalizationError(
                "BOM UTF-8 é proibido em UTF8_NFC_RFC8785_JCS.",
                error_code="ERR_UTF8_BOM_FORBIDDEN",
            )
        try:
            text_json = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError(
                f"JSON em bytes inválidos UTF-8: {exc}.",
                error_code="ERR_INVALID_UTF8",
            ) from exc
        try:
            parsed = json.loads(text_json, object_pairs_hook=_reject_duplicate_json_keys)
        except CanonicalizationError:
            raise
        except json.JSONDecodeError as exc:
            raise CanonicalizationError(
                f"JSON inválido para canonicalização JCS: {exc}.",
                error_code="ERR_INVALID_JSON",
            ) from exc
    elif isinstance(content, str):
        if content.startswith(UTF8_BOM_STR):
            raise CanonicalizationError(
                "BOM UTF-8 é proibido em UTF8_NFC_RFC8785_JCS.",
                error_code="ERR_UTF8_BOM_FORBIDDEN",
            )
        try:
            parsed = json.loads(content, object_pairs_hook=_reject_duplicate_json_keys)
        except CanonicalizationError:
            raise
        except json.JSONDecodeError as exc:
            raise CanonicalizationError(
                f"JSON inválido para canonicalização JCS: {exc}.",
                error_code="ERR_INVALID_JSON",
            ) from exc
    else:
        parsed = content

    serialized = _jcs_serialize_value(parsed)
    return serialized.encode("utf-8")


def compute_content_digest(content: bytes | str | Any, mode: CanonicalizationMode) -> str:
    """Calcula o digest canônico `sha256:<hex>` sobre os bytes canonicalizados."""
    canonical_bytes = canonicalize_content(content, mode)
    return f"{SHA256_DIGEST_PREFIX}{hashlib.sha256(canonical_bytes).hexdigest()}"


def _sha256_bytes_digest(raw_bytes: bytes) -> str:
    return f"{SHA256_DIGEST_PREFIX}{hashlib.sha256(raw_bytes).hexdigest()}"


# =============================================================================
# Implementação do Artifact Store Imutável (`AC` / `USF-I05`)
# =============================================================================


class ImmutableArtifactStore:
    """Artifact Store endereçado por conteúdo com verificação em leitura e invalidação `EVC`/`LC`."""

    def __init__(self, *, storage_dir: Path | None = None) -> None:
        self._storage_dir = Path(storage_dir) if storage_dir is not None else None
        if self._storage_dir is not None:
            self._storage_dir.mkdir(parents=True, exist_ok=True)
        self._blobs: dict[str, bytes] = {}
        self._artifacts: dict[str, ArtifactContract] = {}
        self._component_latest_artifact: dict[str, str] = {}
        self._quarantined_artifacts: set[str] = set()
        self._evidences: dict[str, EvidenceRecord] = {}
        self._lifecycles: dict[str, ComponentLifecycleRecord] = {}
        self._audit_events: list[StoreAuditEvent] = []
        self._event_seq: int = 0

    @property
    def audit_events(self) -> tuple[StoreAuditEvent, ...]:
        """Retorna cópia imutável da trilha de eventos de auditoria."""
        return tuple(self._audit_events)

    def _emit_audit_event(
        self,
        *,
        event_type: str,
        subject_ref: str,
        detail: str,
    ) -> StoreAuditEvent:
        self._event_seq += 1
        previous_digest = self._audit_events[-1].payload_digest if self._audit_events else None
        timestamp = _utc_now_rfc3339()
        payload = {
            "seq": self._event_seq,
            "event_type": event_type,
            "subject_ref": subject_ref,
            "detail": detail,
            "timestamp": timestamp,
            "previous_event_digest": previous_digest,
        }
        payload_digest = compute_content_digest(payload, CanonicalizationMode.UTF8_NFC_RFC8785_JCS)
        event = StoreAuditEvent(
            event_id=f"usf-store-evt-{self._event_seq:06d}",
            event_type=event_type,
            subject_ref=subject_ref,
            detail=detail,
            timestamp=timestamp,
            payload_digest=payload_digest,
            previous_event_digest=previous_digest,
        )
        self._audit_events.append(event)
        return event

    def _blob_path(self, digest: str) -> Path | None:
        if self._storage_dir is None:
            return None
        digest_hex = digest.removeprefix(SHA256_DIGEST_PREFIX)
        return self._storage_dir / f"{digest_hex}.blob"

    def _write_blob(self, digest: str, payload: bytes) -> None:
        blob_path = self._blob_path(digest)
        if blob_path is not None:
            if not blob_path.exists():
                blob_path.write_bytes(payload)
        else:
            self._blobs.setdefault(digest, payload)

    def _read_raw_blob(self, digest: str) -> bytes:
        blob_path = self._blob_path(digest)
        if blob_path is not None:
            if not blob_path.exists():
                raise ArtifactIntegrityError(
                    f"Blob de conteúdo ausente para digest {digest}.",
                    error_code="ARTIFACT_INTEGRITY_FAILURE",
                    expected_digest=digest,
                )
            return blob_path.read_bytes()
        if digest not in self._blobs:
            raise ArtifactIntegrityError(
                f"Blob de conteúdo ausente em memória para digest {digest}.",
                error_code="ARTIFACT_INTEGRITY_FAILURE",
                expected_digest=digest,
            )
        return self._blobs[digest]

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
    ) -> tuple[ArtifactContract, InvalidationReport | None]:
        """Registra um artefato imutável endereçado por conteúdo (`USF-I05`)."""
        if not artifact_id or not artifact_id.strip():
            raise UsfStoreError("artifact_id obrigatório e não vazio.", error_code="INVALID_INPUT")
        if not component_id or not component_id.strip():
            raise UsfStoreError("component_id obrigatório e não vazio.", error_code="INVALID_INPUT")
        if not origin_ref or not build_process or not build_environment:
            raise UsfStoreError(
                "Campos de proveniência (origin_ref, build_process, build_environment) são obrigatórios.",
                error_code="ERR_MISSING_PROVENANCE",
            )

        canonical_bytes = canonicalize_content(content, canonicalization_mode)
        digest = _sha256_bytes_digest(canonical_bytes)

        if expected_digest is not None and expected_digest != digest:
            raise ArtifactIntegrityError(
                f"Digest calculado ({digest}) diverge do esperado ({expected_digest}).",
                error_code="ARTIFACT_INTEGRITY_FAILURE",
                artifact_id=artifact_id,
                expected_digest=expected_digest,
                actual_digest=digest,
            )

        existing = self._artifacts.get(artifact_id)
        if existing is not None:
            if existing.content_digest != digest or existing.component_id != component_id:
                raise ArtifactImmutabilityError(
                    f"Artefato imutável '{artifact_id}' já existe com digest/componente distinto.",
                    error_code="ERR_ARTIFACT_IMMUTABLE",
                )
            return existing, None

        self._write_blob(digest, canonical_bytes)
        frozen_meta: Mapping[str, Any] = MappingProxyType(dict(metadata or {}))
        contract = ArtifactContract(
            artifact_id=artifact_id,
            component_id=component_id,
            artifact_type=artifact_type,
            canonicalization_mode=canonicalization_mode,
            content_digest=digest,
            size_bytes=len(canonical_bytes),
            origin_ref=origin_ref,
            build_process=build_process,
            build_environment=build_environment,
            dependencies=tuple(dependencies),
            retention_policy=retention_policy,
            signature=signature,
            created_at=_utc_now_rfc3339(),
            metadata=frozen_meta,
        )
        self._artifacts[artifact_id] = contract
        previous_artifact_id = self._component_latest_artifact.get(component_id)
        self._component_latest_artifact[component_id] = artifact_id
        self._emit_audit_event(
            event_type="ARTIFACT_REGISTERED",
            subject_ref=artifact_id,
            detail=f"component={component_id} digest={digest} mode={canonicalization_mode.value}",
        )

        invalidation: InvalidationReport | None = None
        if previous_artifact_id is not None:
            previous_contract = self._artifacts[previous_artifact_id]
            if previous_contract.content_digest != digest:
                invalidation = self.propagate_invalidation(
                    component_id,
                    reason=(
                        f"Novo artefato '{artifact_id}' ({digest}) substituiu "
                        f"'{previous_artifact_id}' ({previous_contract.content_digest})."
                    ),
                    exclude_digest=digest,
                    new_artifact_id=artifact_id,
                    new_artifact_digest=digest,
                )

        return contract, invalidation

    def get_artifact(
        self,
        artifact_id: str,
        *,
        expected_digest: str | None = None,
    ) -> tuple[ArtifactContract, bytes]:
        """Lê um artefato verificando integralmente seu digest `sha256:` (`USF-I05`)."""
        contract = self._artifacts.get(artifact_id)
        if contract is None:
            raise UsfStoreError(
                f"Artefato '{artifact_id}' não encontrado no Artifact Store.",
                error_code="ERR_ARTIFACT_NOT_FOUND",
            )

        raw_bytes = self._read_raw_blob(contract.content_digest)
        computed_digest = _sha256_bytes_digest(raw_bytes)
        target_digest = expected_digest or contract.content_digest

        if computed_digest != contract.content_digest or computed_digest != target_digest:
            self._quarantined_artifacts.add(artifact_id)
            self._emit_audit_event(
                event_type="ARTIFACT_INTEGRITY_FAILURE",
                subject_ref=artifact_id,
                detail=f"expected={target_digest} actual={computed_digest}",
            )
            self.propagate_invalidation(
                contract.component_id,
                reason=(
                    f"Falha de integridade detectada na leitura de '{artifact_id}': "
                    f"esperado={target_digest}, observado={computed_digest}."
                ),
            )
            raise ArtifactIntegrityError(
                f"Adulteração detectada no artefato '{artifact_id}': "
                f"digest esperado {target_digest}, observado {computed_digest}.",
                error_code="ARTIFACT_INTEGRITY_FAILURE",
                artifact_id=artifact_id,
                expected_digest=target_digest,
                actual_digest=computed_digest,
            )

        return contract, raw_bytes

    def verify_artifact(
        self,
        artifact_id: str,
        *,
        expected_digest: str | None = None,
    ) -> VerificationReport:
        """Verifica explicitamente a integridade de um artefato armazenado."""
        contract, raw_bytes = self.get_artifact(artifact_id, expected_digest=expected_digest)
        computed_digest = _sha256_bytes_digest(raw_bytes)
        return VerificationReport(
            artifact_id=artifact_id,
            expected_digest=expected_digest or contract.content_digest,
            computed_digest=computed_digest,
            verified=True,
            canonicalization_mode=contract.canonicalization_mode,
            size_bytes=len(raw_bytes),
        )

    def get_artifact_contract(self, artifact_id: str) -> ArtifactContract:
        """Consulta apenas os metadados do `ArtifactContract` registrado."""
        contract = self._artifacts.get(artifact_id)
        if contract is None:
            raise UsfStoreError(
                f"Artefato '{artifact_id}' não encontrado.",
                error_code="ERR_ARTIFACT_NOT_FOUND",
            )
        return contract

    def is_quarantined(self, artifact_id: str) -> bool:
        """Indica se um artefato foi colocado em quarentena por falha de integridade."""
        return artifact_id in self._quarantined_artifacts

    def register_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord:
        """Registra um `EvidenceRecord` (`EVC`) validando vínculo com o digest do artefato."""
        if evidence.evidence_id in self._evidences:
            raise UsfStoreError(
                f"evidence_id '{evidence.evidence_id}' já existe e não pode ser reutilizado.",
                error_code="ERR_EVIDENCE_ID_REUSE",
            )
        contract = self._artifacts.get(evidence.artifact_id)
        if contract is None:
            raise UsfStoreError(
                f"Artefato '{evidence.artifact_id}' não registrado para evidência '{evidence.evidence_id}'.",
                error_code="ERR_ARTIFACT_NOT_FOUND",
            )
        if contract.content_digest != evidence.artifact_digest:
            raise ArtifactIntegrityError(
                f"Evidência '{evidence.evidence_id}' vinculada a digest divergente "
                f"({evidence.artifact_digest} != {contract.content_digest}).",
                error_code="EVIDENCE_INVALID",
                artifact_id=evidence.artifact_id,
                expected_digest=contract.content_digest,
                actual_digest=evidence.artifact_digest,
            )
        # Garante que o artefato ainda está íntegro antes de aceitar evidência.
        self.verify_artifact(evidence.artifact_id, expected_digest=evidence.artifact_digest)

        self._evidences[evidence.evidence_id] = evidence
        self._emit_audit_event(
            event_type="EVIDENCE_CREATED",
            subject_ref=evidence.evidence_id,
            detail=(
                f"component={evidence.subject_ref} artifact={evidence.artifact_id} "
                f"result={evidence.result.value}"
            ),
        )
        return evidence

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        """Retorna um registro histórico ou ativo de evidência (`EVC`)."""
        record = self._evidences.get(evidence_id)
        if record is None:
            raise UsfStoreError(
                f"Evidência '{evidence_id}' não encontrada.",
                error_code="ERR_EVIDENCE_NOT_FOUND",
            )
        return record

    def set_component_lifecycle(
        self,
        *,
        component_id: str,
        artifact_id: str,
        state: LifecycleState,
        evidence_ids: tuple[str, ...] = (),
    ) -> ComponentLifecycleRecord:
        """Atualiza o estado de ciclo de vida (`LC`) validando evidências vinculadas."""
        contract = self._artifacts.get(artifact_id)
        if contract is None or contract.component_id != component_id:
            raise LifecycleViolationError(
                f"Artefato '{artifact_id}' não corresponde ao componente '{component_id}'."
            )

        if state in {LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED}:
            if not evidence_ids:
                raise LifecycleViolationError(
                    f"Promoção para {state.value} exige evidência PASS vinculada ao artefato."
                )
            for ev_id in evidence_ids:
                ev = self._evidences.get(ev_id)
                if ev is None:
                    raise LifecycleViolationError(f"Evidência '{ev_id}' não encontrada.")
                if ev.result is not EvidenceStatus.PASS:
                    raise LifecycleViolationError(
                        f"Evidência '{ev_id}' possui estado {ev.result.value} (exigido PASS)."
                    )
                if ev.artifact_digest != contract.content_digest:
                    raise LifecycleViolationError(
                        f"Evidência '{ev_id}' não corresponde ao digest atual do artefato."
                    )
                if state is LifecycleState.HOMOLOGATED:
                    if (
                        not ev.independent_verifier
                        or ev.independent_verifier == ev.executor_identity
                    ):
                        raise LifecycleViolationError(
                            f"HOMOLOGATED exige independent_verifier distinto de executor_identity em '{ev_id}'."
                        )

        prev = self._lifecycles.get(component_id)
        prev_label = prev.state.value if prev is not None else "NONE"
        history = (prev.history if prev is not None else ()) + (f"{prev_label}->{state.value}",)
        record = ComponentLifecycleRecord(
            component_id=component_id,
            artifact_id=artifact_id,
            artifact_digest=contract.content_digest,
            state=state,
            evidence_ids=tuple(evidence_ids),
            history=history,
        )
        self._lifecycles[component_id] = record
        self._emit_audit_event(
            event_type="LIFECYCLE_TRANSITION",
            subject_ref=component_id,
            detail=f"{prev_label}->{state.value} artifact={artifact_id}",
        )
        return record

    def get_component_lifecycle(self, component_id: str) -> ComponentLifecycleRecord | None:
        """Consulta o estado de ciclo de vida (`LC`) atual de um componente."""
        return self._lifecycles.get(component_id)

    def propagate_invalidation(
        self,
        component_id: str,
        *,
        reason: str,
        exclude_digest: str | None = None,
        new_artifact_id: str | None = None,
        new_artifact_digest: str | None = None,
    ) -> InvalidationReport:
        """Propaga invalidação automática de `EVC` e rebaixamento `LC` (`VERIFIED`/`HOMOLOGATED -> IMPLEMENTED`)."""
        emitted: list[StoreAuditEvent] = []
        invalidated_ids: list[str] = []

        for ev_id, ev in list(self._evidences.items()):
            if ev.subject_ref != component_id:
                continue
            if exclude_digest is not None and ev.artifact_digest == exclude_digest:
                continue
            if ev.result in {EvidenceStatus.PASS, EvidenceStatus.INCONCLUSIVE}:
                self._evidences[ev_id] = replace(
                    ev,
                    result=EvidenceStatus.INVALIDATED,
                    invalidation_reason=reason,
                )
                invalidated_ids.append(ev_id)
                emitted.append(
                    self._emit_audit_event(
                        event_type="EVIDENCE_INVALIDATED",
                        subject_ref=ev_id,
                        detail=f"component={component_id} reason={reason}",
                    )
                )

        prev_lc = self._lifecycles.get(component_id)
        previous_state = prev_lc.state if prev_lc is not None else None
        new_state = previous_state

        if prev_lc is not None and prev_lc.state in {
            LifecycleState.VERIFIED,
            LifecycleState.HOMOLOGATED,
        }:
            new_state = LifecycleState.IMPLEMENTED
            updated_lc = ComponentLifecycleRecord(
                component_id=component_id,
                artifact_id=new_artifact_id or prev_lc.artifact_id,
                artifact_digest=new_artifact_digest or prev_lc.artifact_digest,
                state=LifecycleState.IMPLEMENTED,
                evidence_ids=(),
                history=prev_lc.history
                + (f"{prev_lc.state.value}->{LifecycleState.IMPLEMENTED.value}",),
            )
            self._lifecycles[component_id] = updated_lc
            emitted.append(
                self._emit_audit_event(
                    event_type="LIFECYCLE_DOWNGRADED",
                    subject_ref=component_id,
                    detail=f"{prev_lc.state.value}->IMPLEMENTED reason={reason}",
                )
            )

        return InvalidationReport(
            component_id=component_id,
            reason=reason,
            invalidated_evidence_ids=tuple(invalidated_ids),
            previous_lifecycle_state=previous_state,
            new_lifecycle_state=new_state,
            audit_events=tuple(emitted),
        )
