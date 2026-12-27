"""Núcleo consolidado F2–F4 da Universal Systems Foundry (USF v0.1).

Consolida em um único módulo auditável os quatro subsistemas centrais das
fases F2–F4 da USF:

- **Plano P6 (Orquestração e Artefatos):**
  - `ArtifactStore` (armazenamento imutável endereçado por conteúdo + Data Plane
    em blocos conforme ADR-XCF-003);
  - `BuildOrchestratorDag` (resolução determinística de DAG de build + perfil
    formal de bootstrap `USF-BOOTSTRAP-PROFILE-v0.1` conforme ADR-XCF-004 e
    ADR-XCF-009).
- **Plano T / P1–P5 (Confiança, Política e Execução):**
  - `PolicyEngine` (separação de papéis `USF-FND-003`, revogação fail-closed,
    delegação limitada, privilégio mínimo e decisões UCC-P assinadas);
  - `ExecutionBroker` (envelope `USF-RPC/1`, anti-replay por nonce, jornal
    durável de idempotência ADR-XCF-005, separação Host–Target e separação
    ortogonal entre `ExecutionLifecycleState` e `ExecutionObservationState`
    conforme ADR-XCF-002).

Aviso arquitetural (trade-off registrado): a consolidação física em um único
arquivo reduz o número de PRs para F2–F4, mas preserva fronteiras lógicas
estritas via `Protocol` entre os planos `P6` e `T`, aplicando o axioma
fundacional da USF (`Declared != Authorized != Verified`) em modo fail-closed.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
import unicodedata
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.experiment_contract import jcs_canonical_bytes

# =============================================================================
# 0. Constantes Normativas, Catálogo Canônico, Erros e USF-CANON-1
# =============================================================================

USF_CORE_SCHEMA_VERSION = "0.1"
USF_CANON_PROFILE = "USF-CANON-1"
USF_RPC_PROTOCOL_VERSION = 1

SAFE_INT_MAX = (1 << 53) - 1
SAFE_INT_MIN = -SAFE_INT_MAX

# Limites normativos do Control Plane USF-RPC/1 (seção 3.8)
MAX_RPC_ENVELOPE_BYTES = 1024 * 1024  # 1 MiB
MAX_RPC_REQUEST_PAYLOAD_BYTES = 768 * 1024  # 768 KiB
MAX_RPC_RESPONSE_PAYLOAD_BYTES = 1024 * 1024  # 1 MiB
MAX_RPC_MESSAGE_TTL_SECONDS = 30
MAX_RPC_CLOCK_SKEW_SECONDS = 5
MAX_IN_FLIGHT_PER_PRINCIPAL = 16
MAX_IN_FLIGHT_PER_SERVICE = 256
MIN_DEDUP_RETENTION_SECONDS = 24 * 3600  # 24 horas
MAX_DELEGATION_DEPTH_V01 = 1

# Catálogo canônico de exatamente 25 laboratórios (USF-LAB-CATALOG-v0.1)
CANONICAL_LAB_CATALOG: frozenset[str] = frozenset(
    {
        # Família A — Core Computational Substrate (4)
        "USF-CORE-001",
        "USF-CORE-002",
        "USF-CORE-003",
        "USF-CORE-004",
        # Família B — Systems Layer (5)
        "USF-SYS-001",
        "USF-SYS-002",
        "USF-SYS-003",
        "USF-SYS-004",
        "USF-SYS-005",
        # Família C — Execution Foundation (4)
        "USF-EXEC-001",
        "USF-EXEC-002",
        "USF-EXEC-003",
        "USF-EXEC-004",
        # Família D — Language & Toolchain (5)
        "USF-TOOL-001",
        "USF-TOOL-002",
        "USF-TOOL-003",
        "USF-TOOL-004",
        "USF-TOOL-005",
        # Família E — Applications (4)
        "USF-APP-001",
        "USF-APP-002",
        "USF-APP-003",
        "USF-APP-004",
        # Família F — Foundry Services (3)
        "USF-FND-001",
        "USF-FND-002",
        "USF-FND-003",
    }
)

REGISTERED_RPC_OPERATIONS: frozenset[str] = frozenset(
    {
        "rpc.component.register",
        "rpc.component.validate",
        "rpc.policy.evaluate",
        "rpc.policy.revoke",
        "rpc.artifact.submit",
        "rpc.artifact.resolve",
        "rpc.artifact.transfer.begin",
        "rpc.artifact.transfer.chunk",
        "rpc.artifact.transfer.commit",
        "rpc.artifact.transfer.abort",
        "rpc.artifact.transfer.status",
        "rpc.build.create",
        "rpc.build.status",
        "rpc.execution.create",
        "rpc.execution.status",
        "rpc.execution.cancel",
        "rpc.evidence.submit",
        "rpc.evidence.verify",
        "rpc.identity.resolve",
        "rpc.trust.status",
        "rpc.event.subscribe",
        "rpc.audit.query",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PRINCIPAL_URI_RE = re.compile(
    r"^usf://(?P<domain>root|control|execution|verification|project/[a-zA-Z0-9._-]+)"
    r"/(?P<ptype>[A-Z_]+)/(?P<pid>[a-zA-Z0-9._:-]+)$"
)


class UsfErrorCode(StrEnum):
    """Códigos de erro normativos da USF-RPC/1 e do núcleo USF."""

    RPC_INVALID_MESSAGE = "RPC_INVALID_MESSAGE"
    RPC_AUTHENTICATION_FAILED = "RPC_AUTHENTICATION_FAILED"
    RPC_AUTHORIZATION_DENIED = "RPC_AUTHORIZATION_DENIED"
    RPC_POLICY_EXPIRED = "RPC_POLICY_EXPIRED"
    RPC_POLICY_REVOKED = "RPC_POLICY_REVOKED"
    RPC_REPLAY_DETECTED = "RPC_REPLAY_DETECTED"
    RPC_IDEMPOTENCY_CONFLICT = "RPC_IDEMPOTENCY_CONFLICT"
    RPC_RESOURCE_LIMIT = "RPC_RESOURCE_LIMIT"
    RPC_TIMEOUT = "RPC_TIMEOUT"
    RPC_VERSION_UNSUPPORTED = "RPC_VERSION_UNSUPPORTED"
    RPC_DEPENDENCY_UNAVAILABLE = "RPC_DEPENDENCY_UNAVAILABLE"
    RPC_INTEGRITY_FAILURE = "RPC_INTEGRITY_FAILURE"
    RPC_EXECUTION_UNKNOWN = "RPC_EXECUTION_UNKNOWN"
    RPC_INTERNAL_ERROR = "RPC_INTERNAL_ERROR"


class UsfCoreError(Exception):
    """Exceção base fail-closed para violações de contrato na USF."""

    def __init__(
        self,
        message: str,
        *,
        error_code: UsfErrorCode = UsfErrorCode.RPC_INTERNAL_ERROR,
        invariant: str = "USF-FAIL-CLOSED",
    ) -> None:
        super().__init__(f"FAIL_CLOSED: [{error_code.value}] ({invariant}) {message}")
        self.error_code = error_code
        self.invariant = invariant
        self.detail = message


class UsfCanonicalizationError(UsfCoreError):
    """Violação das regras de entrada ou serialização de `USF-CANON-1`."""


class UsfArtifactError(UsfCoreError):
    """Violação de integridade, escopo ou protocolo no `ArtifactStore` (P6)."""


class UsfBuildDagError(UsfCoreError):
    """Violação de grafo de dependências, ciclo ou bootstrap no `BuildOrchestratorDag` (P6)."""


class UsfPolicyError(UsfCoreError):
    """Violação de confiança, revogação, delegação ou privilégio no `PolicyEngine` (T)."""


class UsfExecutionError(UsfCoreError):
    """Violação de protocolo RPC, idempotência, limites ou estado no `ExecutionBroker`."""


def _validate_usf_canon_value(value: Any, *, allow_float: bool = False) -> None:
    """Valida recursivamente as regras obrigatórias de entrada de `USF-CANON-1`.

    Rejeita fail-closed (sem normalização silenciosa):
    - strings que não estejam em Unicode NFC (ADR-XCF-010 regra 3);
    - floats em campos sensíveis (e NaN/Inf sempre);
    - inteiros fora do intervalo seguro interoperável `[-(2^53-1), 2^53-1]`;
    - tipos não suportados.
    """
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < SAFE_INT_MIN or value > SAFE_INT_MAX:
            raise UsfCanonicalizationError(
                f"Inteiro fora do intervalo seguro USF-CANON-1: {value}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-010",
            )
        return
    if isinstance(value, float):
        if not allow_float or not math.isfinite(value):
            raise UsfCanonicalizationError(
                f"Número de ponto flutuante proibido em campo USF-CANON-1: {value!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-010",
            )
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise UsfCanonicalizationError(
                "String UTF-8 inválida rejeitada por USF-CANON-1",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-010",
            ) from exc
        if unicodedata.normalize("NFC", value) != value:
            raise UsfCanonicalizationError(
                "String fora de Unicode NFC rejeitada sem normalização silenciosa",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-010",
            )
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_usf_canon_value(item, allow_float=allow_float)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise UsfCanonicalizationError(
                    f"Chave de objeto deve ser str em USF-CANON-1, obtido {type(key).__name__}",
                    error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                    invariant="ADR-XCF-010",
                )
            _validate_usf_canon_value(key, allow_float=False)
            _validate_usf_canon_value(item, allow_float=allow_float)
        return
    raise UsfCanonicalizationError(
        f"Tipo não suportado em USF-CANON-1: {type(value).__name__}",
        error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
        invariant="ADR-XCF-010",
    )


def parse_usf_canon_json(raw: str, *, allow_float: bool = False) -> Any:
    """Desserializa JSON estrito rejeitando chaves duplicadas, NaN/Inf e strings não-NFC."""
    if not isinstance(raw, str):
        raise UsfCanonicalizationError(
            "Entrada JSON para USF-CANON-1 deve ser str",
            error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
            invariant="ADR-XCF-010",
        )

    def _reject_constant(token: str) -> Any:
        raise UsfCanonicalizationError(
            f"Constante JSON não finita proibida: {token!r}",
            error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
            invariant="ADR-XCF-010",
        )

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, val in pairs:
            if key in result:
                raise UsfCanonicalizationError(
                    f"Chave JSON duplicada proibida em USF-CANON-1: {key!r}",
                    error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                    invariant="ADR-XCF-010",
                )
            result[key] = val
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_constant,
            object_pairs_hook=_no_dup_pairs,
        )
    except UsfCanonicalizationError:
        raise
    except json.JSONDecodeError as exc:
        raise UsfCanonicalizationError(
            f"JSON inválido em USF-CANON-1: {exc}",
            error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
            invariant="ADR-XCF-010",
        ) from exc

    _validate_usf_canon_value(parsed, allow_float=allow_float)
    return parsed


def usf_canon_bytes(payload: Mapping[str, Any], *, allow_float: bool = False) -> bytes:
    """Serializa uma projeção semântica validada em bytes UTF-8 canônicos `USF-CANON-1`."""
    if not isinstance(payload, Mapping):
        raise UsfCanonicalizationError(
            "Projeção semântica USF-CANON-1 deve ser um mapeamento",
            error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
            invariant="ADR-XCF-010",
        )
    _validate_usf_canon_value(payload, allow_float=allow_float)
    return jcs_canonical_bytes(dict(payload))


def usf_canon_sha256(payload: Mapping[str, Any], *, allow_float: bool = False) -> str:
    """Calcula `SHA256(UTF8(JCS(P)))` sob o perfil `USF-CANON-1`."""
    return hashlib.sha256(usf_canon_bytes(payload, allow_float=allow_float)).hexdigest()


def _require_hex64(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise UsfCoreError(
            f"Campo '{field_name}' deve ser um digest SHA-256 hex minúsculo de 64 caracteres",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="XCI-04",
        )
    return value


def _now_epoch(clock: Callable[[], float] | None = None) -> float:
    return float(clock()) if clock is not None else time.time()


def _utc_rfc3339(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# =============================================================================
# Criptografia com Separação de Domínio (Ed25519 — ADR-XCF-010)
# =============================================================================


@dataclass(frozen=True)
class DomainSignature:
    """Assinatura Ed25519 vinculada a contexto de domínio e digest canônico."""

    algorithm: str
    key_id: str
    object_class: str
    purpose: str
    digest_sha256: str
    signature_hex: str

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "object_class": self.object_class,
            "purpose": self.purpose,
            "digest_sha256": self.digest_sha256,
            "signature_hex": self.signature_hex,
        }


class UsfSigningKey:
    """Chave de assinatura Ed25519 com separação explícita de domínio USF."""

    def __init__(self, key_id: str, private_key: Ed25519PrivateKey | None = None) -> None:
        if not key_id or not isinstance(key_id, str):
            raise UsfCoreError(
                "key_id obrigatório para chave de assinatura USF",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="XCI-02",
            )
        self.key_id = key_id
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    @property
    def public_key_hex(self) -> str:
        raw = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()

    @staticmethod
    def signing_input(object_class: str, purpose: str, digest_sha256: str) -> bytes:
        _require_hex64(digest_sha256, "digest_sha256")
        if not object_class or not purpose:
            raise UsfCoreError(
                "object_class e purpose são obrigatórios para contexto de assinatura",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="ADR-XCF-010",
            )
        context = f"usf:v{USF_CORE_SCHEMA_VERSION}:{USF_CANON_PROFILE}:{object_class}:{purpose}:"
        return context.encode("utf-8") + digest_sha256.encode("ascii")

    def sign_digest(
        self,
        *,
        object_class: str,
        purpose: str,
        digest_sha256: str,
    ) -> DomainSignature:
        msg = self.signing_input(object_class, purpose, digest_sha256)
        sig = self._private_key.sign(msg)
        return DomainSignature(
            algorithm="Ed25519",
            key_id=self.key_id,
            object_class=object_class,
            purpose=purpose,
            digest_sha256=digest_sha256,
            signature_hex=sig.hex(),
        )


def verify_domain_signature(
    *,
    signature: DomainSignature,
    public_key: Ed25519PublicKey,
    expected_object_class: str,
    expected_purpose: str,
    expected_digest_sha256: str,
) -> None:
    """Verifica assinatura Ed25519 com separação de domínio; falha fechado em qualquer desvio."""
    if signature.algorithm != "Ed25519":
        raise UsfCoreError(
            f"Algoritmo de assinatura não suportado: {signature.algorithm!r}",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="ADR-XCF-010",
        )
    if signature.object_class != expected_object_class or signature.purpose != expected_purpose:
        raise UsfCoreError(
            "Contexto de domínio da assinatura incompatível com a classe do objeto "
            f"(esperado {expected_object_class}/{expected_purpose}, "
            f"obtido {signature.object_class}/{signature.purpose})",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="XCT-CANON-010",
        )
    if signature.digest_sha256 != expected_digest_sha256:
        raise UsfCoreError(
            "Digest da assinatura diverge do digest canônico do objeto",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="XCI-04",
        )
    try:
        raw_sig = bytes.fromhex(signature.signature_hex)
    except ValueError as exc:
        raise UsfCoreError(
            "Assinatura hexadecimal malformada",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="XCI-04",
        ) from exc
    msg = UsfSigningKey.signing_input(
        expected_object_class,
        expected_purpose,
        expected_digest_sha256,
    )
    try:
        public_key.verify(raw_sig, msg)
    except InvalidSignature as exc:
        raise UsfCoreError(
            "Assinatura criptográfica Ed25519 inválida",
            error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
            invariant="XCI-04",
        ) from exc


# =============================================================================
# 1. Identidade, Principals, UCC-D / UCC-P / UCC-E e Dependências
# =============================================================================


class PrincipalType(StrEnum):
    """Tipos normativos de principals na USF (seção 2.2)."""

    HUMAN_USER = "HUMAN_USER"
    COMPONENT = "COMPONENT"
    SERVICE = "SERVICE"
    EXECUTOR = "EXECUTOR"
    VERIFIER = "VERIFIER"
    POLICY_AUTHORITY = "POLICY_AUTHORITY"
    TRUST_ADMINISTRATOR = "TRUST_ADMINISTRATOR"
    AUDITOR = "AUDITOR"


class PrincipalStatus(StrEnum):
    """Estados normativos de ciclo de vida de credencial/principal (seção 2.8)."""

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"


class Fnd003Subsystem(StrEnum):
    """Subdivisão normativa de `USF-FND-003` (ADR-XCF-008)."""

    SECURITY_CONTROL = "SECURITY-CONTROL"
    POLICY_EVALUATION = "POLICY-EVALUATION"
    OBSERVABILITY = "OBSERVABILITY"


class DependencyType(StrEnum):
    """Quatro tipos fechados de dependência na USF (ADR-XCF-009)."""

    BUILD_DEPENDENCY = "BUILD_DEPENDENCY"
    RUNTIME_DEPENDENCY = "RUNTIME_DEPENDENCY"
    DEVELOPMENT_DEPENDENCY = "DEVELOPMENT_DEPENDENCY"
    VERIFICATION_DEPENDENCY = "VERIFICATION_DEPENDENCY"


class ExecutionMode(StrEnum):
    """Modalidades normativas Host–Target (seção 3.11)."""

    NATIVE = "NATIVE"
    CROSS_BUILD = "CROSS_BUILD"
    EMULATED = "EMULATED"
    VIRTUALIZED = "VIRTUALIZED"
    CONTAINERIZED = "CONTAINERIZED"
    PHYSICAL_TARGET = "PHYSICAL_TARGET"


class EvidenceResult(StrEnum):
    """Resultados tipados de evidência UCC-E (seção 4.3)."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_RUN = "NOT_RUN"
    BLOCKED = "BLOCKED"
    INVALID = "INVALID"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class PrincipalIdentity:
    """Identidade autenticável de principal com vínculo ADR-XCF-001."""

    principal_uri: str
    trust_domain: str
    principal_type: PrincipalType
    principal_id: str
    public_key: Ed25519PublicKey
    key_id: str
    status: PrincipalStatus = PrincipalStatus.ACTIVE
    valid_from: float = 0.0
    valid_until: float = float("inf")
    bound_component_id: str | None = None
    purpose: str = "operational"
    subsystem: Fnd003Subsystem | None = None
    capabilities_ceiling: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        match = _PRINCIPAL_URI_RE.fullmatch(self.principal_uri)
        if not match:
            raise UsfCoreError(
                f"URI de principal inválida: {self.principal_uri!r}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="ADR-XCF-001",
            )
        expected_domain = f"usf://{match.group('domain')}"
        if self.trust_domain != expected_domain:
            raise UsfCoreError(
                f"trust_domain divergente da URI: {self.trust_domain!r} != {expected_domain!r}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="ADR-XCF-001",
            )
        if match.group("ptype") != self.principal_type.value:
            raise UsfCoreError(
                "principal_type divergente da URI do principal",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="ADR-XCF-001",
            )
        if match.group("pid") != self.principal_id:
            raise UsfCoreError(
                "principal_id divergente da URI do principal",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="ADR-XCF-001",
            )
        # ADR-XCF-001: todo principal COMPONENT deve referenciar um component_id canônico
        if self.principal_type is PrincipalType.COMPONENT:
            if not self.bound_component_id:
                raise UsfCoreError(
                    "Principal do tipo COMPONENT exige bound_component_id explícito",
                    error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                    invariant="XCT-ID-003",
                )
            if self.bound_component_id not in CANONICAL_LAB_CATALOG:
                raise UsfCoreError(
                    f"component_id inexistente no catálogo canônico: {self.bound_component_id!r}",
                    error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                    invariant="XCT-ID-001",
                )
            if self.principal_id != self.bound_component_id:
                raise UsfCoreError(
                    "Para principal COMPONENT, principal_id deve ser igual ao component_id",
                    error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                    invariant="ADR-XCF-001",
                )


@dataclass(frozen=True)
class DependencyEdge:
    """Aresta canônica de dependência conforme ADR-XCF-009."""

    source_component_id: str
    target_component_id: str
    dependency_type: DependencyType
    version_constraint: str
    required_capabilities: tuple[str, ...] = ()
    failure_behavior: str = "FAIL_CLOSED"
    bootstrap_exception_reference: str | None = None
    optional: bool = False

    def __post_init__(self) -> None:
        if self.source_component_id not in CANONICAL_LAB_CATALOG:
            raise UsfBuildDagError(
                f"Componente de origem inexistente no catálogo: {self.source_component_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCT-DEP-001",
            )
        if self.target_component_id not in CANONICAL_LAB_CATALOG:
            raise UsfBuildDagError(
                f"Componente de destino inexistente no catálogo: {self.target_component_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCT-DEP-001",
            )
        if not self.version_constraint or not self.version_constraint.strip():
            raise UsfBuildDagError(
                "Dependência sem version_constraint explícito é inválida",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCT-DEP-002",
            )
        if not self.failure_behavior or not self.failure_behavior.strip():
            raise UsfBuildDagError(
                "Dependência exige failure_behavior explícito",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-009",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "bootstrap_exception_reference": self.bootstrap_exception_reference,
            "dependency_type": self.dependency_type.value,
            "failure_behavior": self.failure_behavior,
            "optional": self.optional,
            "required_capabilities": list(self.required_capabilities),
            "source_component_id": self.source_component_id,
            "target_component_id": self.target_component_id,
            "version_constraint": self.version_constraint,
        }


@dataclass(frozen=True)
class ResourceLimits:
    """Os 11 limites obrigatórios de execução conforme seção 3.9 da USF-RPC/1."""

    cpu_ms: int
    memory_mb: int
    max_processes: int
    max_threads: int
    storage_mb: int
    network_policy: str
    max_duration_seconds: int
    io_max_bytes: int
    max_output_bytes: int
    filesystem_permissions: str
    accessible_devices: tuple[str, ...]

    def validate_enforceable(self, *, enforceable_controls: frozenset[str] | None = None) -> None:
        """Valida que todos os 11 limites obrigatórios estão definidos e imponíveis."""
        numeric_fields = {
            "cpu_ms": self.cpu_ms,
            "memory_mb": self.memory_mb,
            "max_processes": self.max_processes,
            "max_threads": self.max_threads,
            "storage_mb": self.storage_mb,
            "max_duration_seconds": self.max_duration_seconds,
            "io_max_bytes": self.io_max_bytes,
            "max_output_bytes": self.max_output_bytes,
        }
        for name, val in numeric_fields.items():
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                raise UsfCoreError(
                    f"Limite obrigatório '{name}' inválido ou não positivo: {val!r}",
                    error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                    invariant="XCI-05",
                )
        if not self.network_policy or not self.network_policy.strip():
            raise UsfCoreError(
                "Limite obrigatório 'network_policy' ausente",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="XCI-05",
            )
        if not self.filesystem_permissions or not self.filesystem_permissions.strip():
            raise UsfCoreError(
                "Limite obrigatório 'filesystem_permissions' ausente",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="XCI-05",
            )
        if enforceable_controls is not None:
            required_controls = {
                "cpu",
                "memory",
                "processes",
                "threads",
                "storage",
                "network",
                "duration",
                "io",
                "output_size",
                "filesystem",
                "devices",
            }
            missing = required_controls - enforceable_controls
            if missing:
                raise UsfCoreError(
                    f"Runtime não consegue impor limites obrigatórios: {sorted(missing)}",
                    error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                    invariant="XCI-05",
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "accessible_devices": list(self.accessible_devices),
            "cpu_ms": self.cpu_ms,
            "filesystem_permissions": self.filesystem_permissions,
            "io_max_bytes": self.io_max_bytes,
            "max_duration_seconds": self.max_duration_seconds,
            "max_output_bytes": self.max_output_bytes,
            "max_processes": self.max_processes,
            "max_threads": self.max_threads,
            "memory_mb": self.memory_mb,
            "network_policy": self.network_policy,
            "storage_mb": self.storage_mb,
        }


@dataclass(frozen=True)
class ComponentDeclaration:
    """Declaração versionada UCC-D — entrada de avaliação, nunca fonte de autoridade."""

    component_id: str
    component_version: str
    declaration_id: str
    maintainer_principal: str
    execution_model: str
    capabilities_declared: tuple[str, ...]
    declared_permissions: tuple[str, ...]
    dependencies: tuple[DependencyEdge, ...]
    resource_requirements: ResourceLimits
    created_at: str
    declaration_digest: str = ""
    contract_version: str = USF_CORE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.component_id not in CANONICAL_LAB_CATALOG:
            raise UsfCoreError(
                f"component_id '{self.component_id}' fora do catálogo canônico de 25 laboratórios",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCI-01",
            )
        if self.contract_version != USF_CORE_SCHEMA_VERSION:
            raise UsfCoreError(
                f"Versão de contrato UCC não suportada: {self.contract_version!r}",
                error_code=UsfErrorCode.RPC_VERSION_UNSUPPORTED,
                invariant="I8",
            )
        self.resource_requirements.validate_enforceable()
        computed = self.compute_digest()
        if not self.declaration_digest:
            object.__setattr__(self, "declaration_digest", computed)
        elif self.declaration_digest != computed:
            raise UsfCoreError(
                "declaration_digest inconsistente com o conteúdo canônico USF-CANON-1",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCI-04",
            )

    def semantic_projection(self) -> dict[str, Any]:
        return {
            "capabilities_declared": list(self.capabilities_declared),
            "component_id": self.component_id,
            "component_version": self.component_version,
            "contract_version": self.contract_version,
            "created_at": self.created_at,
            "declaration_id": self.declaration_id,
            "declared_permissions": list(self.declared_permissions),
            "dependencies": [dep.to_canonical_dict() for dep in self.dependencies],
            "execution_model": self.execution_model,
            "maintainer_principal": self.maintainer_principal,
            "resource_requirements": self.resource_requirements.to_canonical_dict(),
        }

    def compute_digest(self) -> str:
        return usf_canon_sha256(self.semantic_projection())


# =============================================================================
# 2. Plano P6 — Artifact Store + Data Plane em Blocos (ADR-XCF-003)
# =============================================================================


class TransferStatus(StrEnum):
    """Estados da sessão de transferência no Data Plane."""

    OPEN = "OPEN"
    COMMITTED = "COMMITTED"
    ABORTED = "ABORTED"
    EXPIRED = "EXPIRED"


@dataclass(frozen=True)
class TransferProfile:
    """Limites explícitos do Data Plane de artefatos (ADR-XCF-003)."""

    profile_id: str
    max_artifact_bytes: int = 16 * 1024 * 1024  # 16 MiB
    chunk_size_limit: int = 256 * 1024  # 256 KiB
    max_concurrent_transfers: int = 8
    session_ttl_seconds: int = 300


@dataclass(frozen=True)
class ArtifactRecord:
    """Metadados imutáveis e assinados de um artefato publicado no `ArtifactStore`."""

    artifact_id: str
    project_id: str
    component_id: str
    component_version: str
    media_type: str
    size_bytes: int
    sha256_digest: str
    build_manifest_digest: str
    builder_principal: str
    created_at: str
    signature: DomainSignature | None = None

    def descriptor_projection(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "build_manifest_digest": self.build_manifest_digest,
            "builder_principal": self.builder_principal,
            "component_id": self.component_id,
            "component_version": self.component_version,
            "created_at": self.created_at,
            "digest_algorithm": "SHA-256",
            "media_type": self.media_type,
            "project_id": self.project_id,
            "schema_version": "1",
            "sha256_digest": self.sha256_digest,
            "size_bytes": self.size_bytes,
        }


@dataclass
class _TransferSession:
    transfer_id: str
    artifact_id: str
    project_id: str
    component_id: str
    component_version: str
    media_type: str
    expected_digest: str
    expected_size: int
    chunk_size_limit: int
    total_chunks: int
    authorization_reference: str
    builder_principal: str
    build_manifest_digest: str
    expires_at: float
    status: TransferStatus = TransferStatus.OPEN
    chunks: dict[int, bytes] = field(default_factory=dict)


@runtime_checkable
class ArtifactStoreProtocol(Protocol):
    """Fronteira de protocolo do Plano P6 para o `ArtifactStore`."""

    def begin_transfer(
        self,
        *,
        transfer_id: str,
        project_id: str,
        component_id: str,
        component_version: str,
        media_type: str,
        expected_digest: str,
        expected_size: int,
        total_chunks: int,
        authorization_reference: str,
        builder_principal: str,
        build_manifest_digest: str,
    ) -> str: ...

    def upload_chunk(
        self,
        *,
        transfer_id: str,
        chunk_index: int,
        chunk_data: bytes,
        chunk_digest: str,
        authorization_reference: str,
    ) -> TransferStatus: ...

    def commit_transfer(
        self,
        *,
        transfer_id: str,
        authorization_reference: str,
        signing_key: UsfSigningKey | None = None,
    ) -> ArtifactRecord: ...

    def abort_transfer(self, *, transfer_id: str, reason: str) -> TransferStatus: ...

    def get_transfer_status(self, transfer_id: str) -> TransferStatus: ...

    def resolve_artifact(self, artifact_id: str) -> tuple[ArtifactRecord, bytes]: ...


class ArtifactStore:
    """Armazenamento imutável endereçado por conteúdo com Data Plane controlado (P6).

    Implementa ADR-XCF-003 (`XCT-ARTIFACT-001..008`):
    - nenhuma publicação ocorre antes da validação integral de tamanho e SHA-256;
    - bloco duplicado idêntico é idempotente; bloco duplicado divergente aborta;
    - artefatos publicados são imutáveis e reverificados na leitura.
    """

    def __init__(
        self,
        *,
        transfer_profile: TransferProfile | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._profile = transfer_profile or TransferProfile(profile_id="usf-data-plane-v0.1")
        self._clock = clock
        self._sessions: dict[str, _TransferSession] = {}
        self._records: dict[str, ArtifactRecord] = {}
        self._blobs: dict[str, bytearray] = {}

    @staticmethod
    def make_artifact_id(project_id: str, sha256_digest: str) -> str:
        _require_hex64(sha256_digest, "sha256_digest")
        if not project_id or not project_id.strip():
            raise UsfArtifactError(
                "project_id obrigatório para identificar artefato",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        return f"usf://project/{project_id}/artifact/sha256:{sha256_digest}"

    def _active_session_count(self) -> int:
        return sum(1 for s in self._sessions.values() if s.status is TransferStatus.OPEN)

    def _get_open_session(self, transfer_id: str, authorization_reference: str) -> _TransferSession:
        session = self._sessions.get(transfer_id)
        if session is None:
            raise UsfArtifactError(
                f"Sessão de transferência desconhecida: {transfer_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        if session.authorization_reference != authorization_reference:
            raise UsfArtifactError(
                "Escopo ou referência de autorização divergente da sessão de transferência",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="ADR-XCF-003",
            )
        now = _now_epoch(self._clock)
        if now > session.expires_at:
            session.status = TransferStatus.EXPIRED
            raise UsfArtifactError(
                f"Sessão de transferência expirada: {transfer_id!r}",
                error_code=UsfErrorCode.RPC_TIMEOUT,
                invariant="XCT-ARTIFACT-006",
            )
        if session.status is not TransferStatus.OPEN:
            raise UsfArtifactError(
                f"Sessão {transfer_id!r} não está aberta (estado={session.status.value})",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        return session

    def begin_transfer(
        self,
        *,
        transfer_id: str,
        project_id: str,
        component_id: str,
        component_version: str,
        media_type: str,
        expected_digest: str,
        expected_size: int,
        total_chunks: int,
        authorization_reference: str,
        builder_principal: str,
        build_manifest_digest: str,
    ) -> str:
        if not authorization_reference or not authorization_reference.strip():
            raise UsfArtifactError(
                "Data Plane exige authorization_reference explícita",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="ADR-XCF-003",
            )
        if component_id not in CANONICAL_LAB_CATALOG:
            raise UsfArtifactError(
                f"component_id fora do catálogo canônico: {component_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCI-01",
            )
        _require_hex64(expected_digest, "expected_digest")
        _require_hex64(build_manifest_digest, "build_manifest_digest")
        if expected_size < 0 or total_chunks <= 0:
            raise UsfArtifactError(
                "expected_size deve ser >= 0 e total_chunks deve ser > 0",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        if expected_size > self._profile.max_artifact_bytes:
            raise UsfArtifactError(
                f"Artefato excede o limite do perfil ({expected_size} > {self._profile.max_artifact_bytes})",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="XCT-ARTIFACT-007",
            )
        if transfer_id in self._sessions:
            raise UsfArtifactError(
                f"transfer_id duplicado: {transfer_id!r}",
                error_code=UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT,
                invariant="ADR-XCF-003",
            )
        if self._active_session_count() >= self._profile.max_concurrent_transfers:
            raise UsfArtifactError(
                "Limite de transferências simultâneas do Data Plane excedido",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="ADR-XCF-003",
            )
        artifact_id = self.make_artifact_id(project_id, expected_digest)
        if artifact_id in self._records:
            raise UsfArtifactError(
                f"Artefato já publicado é imutável: {artifact_id!r}",
                error_code=UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT,
                invariant="ADR-XCF-003",
            )
        now = _now_epoch(self._clock)
        self._sessions[transfer_id] = _TransferSession(
            transfer_id=transfer_id,
            artifact_id=artifact_id,
            project_id=project_id,
            component_id=component_id,
            component_version=component_version,
            media_type=media_type,
            expected_digest=expected_digest,
            expected_size=expected_size,
            chunk_size_limit=self._profile.chunk_size_limit,
            total_chunks=total_chunks,
            authorization_reference=authorization_reference,
            builder_principal=builder_principal,
            build_manifest_digest=build_manifest_digest,
            expires_at=now + self._profile.session_ttl_seconds,
        )
        return artifact_id

    def upload_chunk(
        self,
        *,
        transfer_id: str,
        chunk_index: int,
        chunk_data: bytes,
        chunk_digest: str,
        authorization_reference: str,
    ) -> TransferStatus:
        session = self._get_open_session(transfer_id, authorization_reference)
        if chunk_index < 0 or chunk_index >= session.total_chunks:
            raise UsfArtifactError(
                f"chunk_index fora do intervalo autorizado: {chunk_index}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        if len(chunk_data) > session.chunk_size_limit:
            raise UsfArtifactError(
                f"Bloco excede chunk_size_limit ({len(chunk_data)} > {session.chunk_size_limit})",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="XCT-ARTIFACT-007",
            )
        _require_hex64(chunk_digest, "chunk_digest")
        computed = hashlib.sha256(chunk_data).hexdigest()
        if computed != chunk_digest:
            session.status = TransferStatus.ABORTED
            raise UsfArtifactError(
                "Digest do bloco diverge do conteúdo recebido",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCI-04",
            )
        if chunk_index in session.chunks:
            if session.chunks[chunk_index] == chunk_data:
                # XCT-ARTIFACT-003: bloco duplicado com conteúdo idêntico é idempotente
                return session.status
            # XCT-ARTIFACT-004: bloco duplicado divergente aborta a transferência
            session.status = TransferStatus.ABORTED
            raise UsfArtifactError(
                f"Bloco duplicado divergente no índice {chunk_index}; transferência abortada",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCT-ARTIFACT-004",
            )
        session.chunks[chunk_index] = bytes(chunk_data)
        return session.status

    def commit_transfer(
        self,
        *,
        transfer_id: str,
        authorization_reference: str,
        signing_key: UsfSigningKey | None = None,
    ) -> ArtifactRecord:
        session = self._get_open_session(transfer_id, authorization_reference)
        missing = [idx for idx in range(session.total_chunks) if idx not in session.chunks]
        if missing:
            raise UsfArtifactError(
                f"Commit negado: blocos ausentes {missing}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCT-ARTIFACT-005",
            )
        assembled = b"".join(session.chunks[idx] for idx in range(session.total_chunks))
        if len(assembled) != session.expected_size:
            session.status = TransferStatus.ABORTED
            raise UsfArtifactError(
                f"Tamanho final divergente ({len(assembled)} != {session.expected_size})",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCT-ARTIFACT-001",
            )
        actual_digest = hashlib.sha256(assembled).hexdigest()
        if actual_digest != session.expected_digest:
            session.status = TransferStatus.ABORTED
            raise UsfArtifactError(
                "Digest final SHA-256 diverge do expected_digest declarado",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCT-ARTIFACT-002",
            )
        if session.artifact_id in self._records:
            raise UsfArtifactError(
                f"Artefato já publicado é imutável: {session.artifact_id!r}",
                error_code=UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT,
                invariant="ADR-XCF-003",
            )
        now = _now_epoch(self._clock)
        record = ArtifactRecord(
            artifact_id=session.artifact_id,
            project_id=session.project_id,
            component_id=session.component_id,
            component_version=session.component_version,
            media_type=session.media_type,
            size_bytes=len(assembled),
            sha256_digest=actual_digest,
            build_manifest_digest=session.build_manifest_digest,
            builder_principal=session.builder_principal,
            created_at=_utc_rfc3339(now),
        )
        if signing_key is not None:
            desc_digest = usf_canon_sha256(record.descriptor_projection())
            sig = signing_key.sign_digest(
                object_class="ARTIFACT_DESCRIPTOR",
                purpose="publish",
                digest_sha256=desc_digest,
            )
            record = ArtifactRecord(
                artifact_id=record.artifact_id,
                project_id=record.project_id,
                component_id=record.component_id,
                component_version=record.component_version,
                media_type=record.media_type,
                size_bytes=record.size_bytes,
                sha256_digest=record.sha256_digest,
                build_manifest_digest=record.build_manifest_digest,
                builder_principal=record.builder_principal,
                created_at=record.created_at,
                signature=sig,
            )
        self._blobs[record.artifact_id] = bytearray(assembled)
        self._records[record.artifact_id] = record
        session.status = TransferStatus.COMMITTED
        return record

    def abort_transfer(self, *, transfer_id: str, reason: str) -> TransferStatus:
        session = self._sessions.get(transfer_id)
        if session is None:
            raise UsfArtifactError(
                f"Sessão desconhecida para abortar: {transfer_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        if session.status is TransferStatus.COMMITTED:
            raise UsfArtifactError(
                "Não é possível abortar transferência já confirmada",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        session.status = TransferStatus.ABORTED
        session.chunks.clear()
        return session.status

    def get_transfer_status(self, transfer_id: str) -> TransferStatus:
        session = self._sessions.get(transfer_id)
        if session is None:
            raise UsfArtifactError(
                f"Sessão desconhecida: {transfer_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-003",
            )
        if session.status is TransferStatus.OPEN and _now_epoch(self._clock) > session.expires_at:
            session.status = TransferStatus.EXPIRED
        return session.status

    def resolve_artifact(self, artifact_id: str) -> tuple[ArtifactRecord, bytes]:
        record = self._records.get(artifact_id)
        blob = self._blobs.get(artifact_id)
        if record is None or blob is None:
            raise UsfArtifactError(
                f"Artefato não encontrado: {artifact_id!r}",
                error_code=UsfErrorCode.RPC_DEPENDENCY_UNAVAILABLE,
                invariant="XCI-04",
            )
        raw = bytes(blob)
        # XCT-ARTIFACT-008: detectar adulteração pós-commit fail-closed
        if len(raw) != record.size_bytes or hashlib.sha256(raw).hexdigest() != record.sha256_digest:
            raise UsfArtifactError(
                f"Falha de integridade pós-commit detectada no artefato {artifact_id!r}",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCT-ARTIFACT-008",
            )
        return record, raw

    def put_verified_artifact(
        self,
        *,
        transfer_id: str,
        project_id: str,
        component_id: str,
        component_version: str,
        media_type: str,
        content: bytes,
        authorization_reference: str,
        builder_principal: str,
        build_manifest_digest: str,
        signing_key: UsfSigningKey | None = None,
    ) -> ArtifactRecord:
        """Atalho auditável sobre o Data Plane em blocos para publicação completa."""
        expected_digest = hashlib.sha256(content).hexdigest()
        chunk_limit = self._profile.chunk_size_limit
        chunks = [content[i : i + chunk_limit] for i in range(0, len(content), chunk_limit)] or [
            b""
        ]
        self.begin_transfer(
            transfer_id=transfer_id,
            project_id=project_id,
            component_id=component_id,
            component_version=component_version,
            media_type=media_type,
            expected_digest=expected_digest,
            expected_size=len(content),
            total_chunks=len(chunks),
            authorization_reference=authorization_reference,
            builder_principal=builder_principal,
            build_manifest_digest=build_manifest_digest,
        )
        for idx, chunk in enumerate(chunks):
            self.upload_chunk(
                transfer_id=transfer_id,
                chunk_index=idx,
                chunk_data=chunk,
                chunk_digest=hashlib.sha256(chunk).hexdigest(),
                authorization_reference=authorization_reference,
            )
        return self.commit_transfer(
            transfer_id=transfer_id,
            authorization_reference=authorization_reference,
            signing_key=signing_key,
        )


# =============================================================================
# 3. Plano P6 — Build Orchestrator DAG + Bootstrap Profile (ADR-XCF-004/009)
# =============================================================================


@dataclass(frozen=True)
class BootstrapProfile:
    """Perfil formal de bootstrap `USF-BOOTSTRAP-PROFILE-v0.1` (ADR-XCF-004)."""

    bootstrap_profile_id: str
    version: str
    trust_domain: str
    issuing_authority: str
    participating_components: frozenset[str]
    allowed_edges: frozenset[tuple[str, str]]
    phase_order: tuple[str, ...]
    trusted_input_digests: Mapping[str, str]
    valid_from: float
    valid_until: float
    revoked: bool = False
    signature: DomainSignature | None = None

    def semantic_projection(self) -> dict[str, Any]:
        return {
            "allowed_edges": sorted([src, dst] for src, dst in self.allowed_edges),
            "bootstrap_profile_id": self.bootstrap_profile_id,
            "issuing_authority": self.issuing_authority,
            "participating_components": sorted(self.participating_components),
            "phase_order": list(self.phase_order),
            "trust_domain": self.trust_domain,
            "trusted_input_digests": {
                k: self.trusted_input_digests[k] for k in sorted(self.trusted_input_digests)
            },
            "valid_from": int(self.valid_from),
            "valid_until": int(self.valid_until),
            "version": self.version,
        }

    def compute_digest(self) -> str:
        return usf_canon_sha256(self.semantic_projection())


@dataclass(frozen=True)
class BuildRecord:
    """Registro reproduzível de build com vínculo ao grafo efetivo (I2, ADR-XCF-009)."""

    build_id: str
    component_id: str
    component_version: str
    declaration_digest: str
    effective_dependency_graph_digest: str
    artifact_id: str
    artifact_sha256: str
    bootstrap_profile_id: str | None
    started_at: str
    finished_at: str
    status: str


@runtime_checkable
class BuildOrchestratorProtocol(Protocol):
    """Fronteira de protocolo do Plano P6 para o `BuildOrchestratorDag`."""

    def register_component(self, declaration: ComponentDeclaration) -> None: ...

    def plan_build_order(
        self,
        *,
        bootstrap_profile: BootstrapProfile | None = None,
        authority_public_key: Ed25519PublicKey | None = None,
    ) -> list[str]: ...

    def execute_build_dag(
        self,
        *,
        project_id: str,
        builder_principal: str,
        authorization_reference: str,
        build_fn: Callable[[ComponentDeclaration, dict[str, ArtifactRecord]], bytes],
        bootstrap_profile: BootstrapProfile | None = None,
        authority_public_key: Ed25519PublicKey | None = None,
        signing_key: UsfSigningKey | None = None,
    ) -> list[BuildRecord]: ...


class BuildOrchestratorDag:
    """Orquestrador determinístico de DAG de build com governança de bootstrap (P6)."""

    def __init__(
        self,
        *,
        artifact_store: ArtifactStoreProtocol,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._artifact_store = artifact_store
        self._clock = clock
        self._declarations: dict[str, ComponentDeclaration] = {}
        self._build_records: list[BuildRecord] = []

    def register_component(self, declaration: ComponentDeclaration) -> None:
        if declaration.component_id in self._declarations:
            raise UsfBuildDagError(
                f"Registro duplicado de component_id proibido: {declaration.component_id!r}",
                error_code=UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT,
                invariant="XCT-ID-002",
            )
        for edge in declaration.dependencies:
            if edge.source_component_id != declaration.component_id:
                raise UsfBuildDagError(
                    "source_component_id da aresta deve coincidir com o componente declarado",
                    error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                    invariant="ADR-XCF-009",
                )
        self._declarations[declaration.component_id] = declaration

    def validate_runtime_usage(self, component_id: str, target_component_id: str) -> None:
        """Impede conversão silenciosa de `DEVELOPMENT_DEPENDENCY` em runtime (`XCT-DEP-003`)."""
        decl = self._declarations.get(component_id)
        if decl is None:
            raise UsfBuildDagError(
                f"Componente não registrado: {component_id!r}",
                error_code=UsfErrorCode.RPC_DEPENDENCY_UNAVAILABLE,
                invariant="XCT-DEP-001",
            )
        runtime_targets = {
            e.target_component_id
            for e in decl.dependencies
            if e.dependency_type is DependencyType.RUNTIME_DEPENDENCY
        }
        dev_targets = {
            e.target_component_id
            for e in decl.dependencies
            if e.dependency_type is DependencyType.DEVELOPMENT_DEPENDENCY
        }
        if target_component_id in dev_targets and target_component_id not in runtime_targets:
            raise UsfBuildDagError(
                f"Dependência DEVELOPMENT ({target_component_id}) não pode ser usada em RUNTIME",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCT-DEP-003",
            )
        if target_component_id not in runtime_targets:
            raise UsfBuildDagError(
                f"Dependência RUNTIME não declarada: {target_component_id!r}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="ADR-XCF-009",
            )

    def _validate_bootstrap_profile(
        self,
        profile: BootstrapProfile,
        authority_public_key: Ed25519PublicKey | None,
        build_edges: list[tuple[str, str]],
    ) -> None:
        now = _now_epoch(self._clock)
        if profile.revoked:
            raise UsfBuildDagError(
                f"BootstrapProfile revogado: {profile.bootstrap_profile_id!r}",
                error_code=UsfErrorCode.RPC_POLICY_REVOKED,
                invariant="NEG-017-C",
            )
        if now < profile.valid_from or now > profile.valid_until:
            raise UsfBuildDagError(
                f"BootstrapProfile expirado ou ainda não vigente: {profile.bootstrap_profile_id!r}",
                error_code=UsfErrorCode.RPC_POLICY_EXPIRED,
                invariant="NEG-017-C",
            )
        if profile.signature is None or authority_public_key is None:
            raise UsfBuildDagError(
                "BootstrapProfile exige assinatura válida verificada contra chave de autoridade",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="ADR-XCF-004",
            )
        verify_domain_signature(
            signature=profile.signature,
            public_key=authority_public_key,
            expected_object_class="BOOTSTRAP_PROFILE",
            expected_purpose="authorize_cycle",
            expected_digest_sha256=profile.compute_digest(),
        )
        # Grafo fechado (NEG-017-D): nenhuma dependência externa não declarada
        registered = set(self._declarations.keys())
        if not registered.issubset(profile.participating_components):
            undeclared = sorted(registered - profile.participating_components)
            raise UsfBuildDagError(
                f"Componentes fora do BootstrapProfile fechado: {undeclared}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="NEG-017-D",
            )
        for edge in build_edges:
            if edge not in profile.allowed_edges:
                raise UsfBuildDagError(
                    f"Aresta de build {edge} fora do grafo autorizado pelo BootstrapProfile",
                    error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                    invariant="NEG-017-B",
                )
        if not set(registered).issubset(set(profile.phase_order)):
            raise UsfBuildDagError(
                "phase_order do BootstrapProfile não cobre todos os componentes registrados",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-004",
            )

    def plan_build_order(
        self,
        *,
        bootstrap_profile: BootstrapProfile | None = None,
        authority_public_key: Ed25519PublicKey | None = None,
    ) -> list[str]:
        """Resolve ordem determinística de build ou valida ciclo sob `BootstrapProfile`."""
        nodes = sorted(self._declarations.keys())
        in_degree: dict[str, int] = {cid: 0 for cid in nodes}
        dependents: dict[str, list[str]] = {cid: [] for cid in nodes}
        build_edges: list[tuple[str, str]] = []

        for cid in nodes:
            decl = self._declarations[cid]
            for edge in decl.dependencies:
                if edge.dependency_type is not DependencyType.BUILD_DEPENDENCY:
                    continue
                target = edge.target_component_id
                if target not in self._declarations:
                    if edge.optional:
                        continue
                    raise UsfBuildDagError(
                        f"Dependência de build obrigatória ausente: {target!r} (falha={edge.failure_behavior})",
                        error_code=UsfErrorCode.RPC_DEPENDENCY_UNAVAILABLE,
                        invariant="XCT-DEP-005",
                    )
                build_edges.append((cid, target))
                dependents[target].append(cid)
                in_degree[cid] += 1

        # Algoritmo de Kahn com desempate lexicográfico (reprodutibilidade I2)
        ready = deque(sorted(cid for cid, deg in in_degree.items() if deg == 0))
        order: list[str] = []
        while ready:
            current = ready.popleft()
            order.append(current)
            for nxt in sorted(dependents[current]):
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    ready.append(nxt)
            ready = deque(sorted(ready))

        if len(order) == len(nodes):
            return order

        # Ciclo detectado em BUILD_DEPENDENCY
        if bootstrap_profile is None:
            raise UsfBuildDagError(
                "Ciclo de build detectado sem BootstrapProfile formal aprovado",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="NEG-017-A",
            )
        self._validate_bootstrap_profile(bootstrap_profile, authority_public_key, build_edges)
        return [cid for cid in bootstrap_profile.phase_order if cid in self._declarations]

    def execute_build_dag(
        self,
        *,
        project_id: str,
        builder_principal: str,
        authorization_reference: str,
        build_fn: Callable[[ComponentDeclaration, dict[str, ArtifactRecord]], bytes],
        bootstrap_profile: BootstrapProfile | None = None,
        authority_public_key: Ed25519PublicKey | None = None,
        signing_key: UsfSigningKey | None = None,
    ) -> list[BuildRecord]:
        """Executa o DAG de build em ordem determinística e publica artefatos verificados."""
        order = self.plan_build_order(
            bootstrap_profile=bootstrap_profile,
            authority_public_key=authority_public_key,
        )
        effective_graph = {
            "bootstrap_profile_id": (
                bootstrap_profile.bootstrap_profile_id if bootstrap_profile is not None else None
            ),
            "order": order,
            "edges": [
                edge.to_canonical_dict()
                for cid in order
                for edge in self._declarations[cid].dependencies
                if edge.dependency_type is DependencyType.BUILD_DEPENDENCY
            ],
        }
        graph_digest = usf_canon_sha256(effective_graph)
        built_artifacts: dict[str, ArtifactRecord] = {}
        records: list[BuildRecord] = []

        for idx, cid in enumerate(order):
            decl = self._declarations[cid]
            started = _utc_rfc3339(_now_epoch(self._clock))
            artifact_bytes = build_fn(decl, dict(built_artifacts))
            if not isinstance(artifact_bytes, bytes):
                raise UsfBuildDagError(
                    f"build_fn para {cid} deve retornar bytes",
                    error_code=UsfErrorCode.RPC_INTERNAL_ERROR,
                    invariant="I2",
                )
            manifest_digest = usf_canon_sha256(
                {
                    "component_id": decl.component_id,
                    "component_version": decl.component_version,
                    "declaration_digest": decl.declaration_digest,
                    "effective_dependency_graph_digest": graph_digest,
                }
            )
            transfer_id = f"build-{project_id}-{cid}-{idx}-{manifest_digest[:12]}"
            artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()
            chunk_limit = 256 * 1024
            chunks = [
                artifact_bytes[i : i + chunk_limit]
                for i in range(0, len(artifact_bytes), chunk_limit)
            ] or [b""]
            self._artifact_store.begin_transfer(
                transfer_id=transfer_id,
                project_id=project_id,
                component_id=decl.component_id,
                component_version=decl.component_version,
                media_type="application/octet-stream",
                expected_digest=artifact_digest,
                expected_size=len(artifact_bytes),
                total_chunks=len(chunks),
                authorization_reference=authorization_reference,
                builder_principal=builder_principal,
                build_manifest_digest=manifest_digest,
            )
            for cidx, chunk in enumerate(chunks):
                self._artifact_store.upload_chunk(
                    transfer_id=transfer_id,
                    chunk_index=cidx,
                    chunk_data=chunk,
                    chunk_digest=hashlib.sha256(chunk).hexdigest(),
                    authorization_reference=authorization_reference,
                )
            art_record = self._artifact_store.commit_transfer(
                transfer_id=transfer_id,
                authorization_reference=authorization_reference,
                signing_key=signing_key,
            )
            built_artifacts[cid] = art_record
            finished = _utc_rfc3339(_now_epoch(self._clock))
            build_rec = BuildRecord(
                build_id=f"bld-{manifest_digest[:16]}",
                component_id=decl.component_id,
                component_version=decl.component_version,
                declaration_digest=decl.declaration_digest,
                effective_dependency_graph_digest=graph_digest,
                artifact_id=art_record.artifact_id,
                artifact_sha256=art_record.sha256_digest,
                bootstrap_profile_id=(
                    bootstrap_profile.bootstrap_profile_id if bootstrap_profile else None
                ),
                started_at=started,
                finished_at=finished,
                status="BUILT",
            )
            records.append(build_rec)
            self._build_records.append(build_rec)

        return records

    @property
    def build_records(self) -> tuple[BuildRecord, ...]:
        return tuple(self._build_records)


# =============================================================================
# 4. Plano T (P1) — Policy Engine (Trust, Revogação, Delegação e UCC-P)
# =============================================================================


class PolicyDecisionKind(StrEnum):
    """Decisões normativas de política UCC-P (seção 3.3)."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    CONDITIONAL_ALLOW = "CONDITIONAL_ALLOW"


class RevocationReason(StrEnum):
    """Motivos tipados de revogação (seção 2.8)."""

    KEY_COMPROMISE = "KEY_COMPROMISE"
    PRINCIPAL_COMPROMISE = "PRINCIPAL_COMPROMISE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    AUTHORITY_WITHDRAWAL = "AUTHORITY_WITHDRAWAL"
    IDENTITY_ERROR = "IDENTITY_ERROR"
    CRYPTOGRAPHIC_DEPRECATION = "CRYPTOGRAPHIC_DEPRECATION"
    ADMINISTRATIVE_RETIREMENT = "ADMINISTRATIVE_RETIREMENT"


@dataclass(frozen=True)
class RevocationRecord:
    """Registro append-only de revogação (seção 5.5)."""

    target_id: str
    revoking_authority: str
    reason: RevocationReason
    revoked_at: str
    effect_on_active: str = "TERMINATE"


class RevocationRegistry:
    """Registro consultável e fail-closed de revogações (TRUST-004, TRUST-010)."""

    def __init__(self) -> None:
        self._records: dict[str, RevocationRecord] = {}
        self.available: bool = True

    def revoke(self, record: RevocationRecord) -> None:
        self._records[record.target_id] = record

    def assert_not_revoked(self, target_id: str, *, error_code: UsfErrorCode) -> None:
        if not self.available:
            raise UsfPolicyError(
                "Serviço obrigatório de revogação indisponível; operação bloqueada fail-closed",
                error_code=UsfErrorCode.RPC_DEPENDENCY_UNAVAILABLE,
                invariant="TRUST-010",
            )
        rec = self._records.get(target_id)
        if rec is not None:
            raise UsfPolicyError(
                f"Objeto revogado ({target_id!r}, motivo={rec.reason.value})",
                error_code=error_code,
                invariant="TRUST-004",
            )


@dataclass(frozen=True)
class DelegationGrant:
    """Concessão explícita e limitada de delegação (seção 2.7)."""

    grant_id: str
    delegator_uri: str
    delegate_uri: str
    capabilities: frozenset[str]
    resource_scope: tuple[str, ...]
    valid_from: float
    valid_until: float
    max_delegation_depth: int
    revocable: bool
    policy_reference: str
    signature: DomainSignature

    def semantic_projection(self) -> dict[str, Any]:
        return {
            "capabilities": sorted(self.capabilities),
            "delegate_uri": self.delegate_uri,
            "delegator_uri": self.delegator_uri,
            "grant_id": self.grant_id,
            "max_delegation_depth": self.max_delegation_depth,
            "policy_reference": self.policy_reference,
            "resource_scope": list(self.resource_scope),
            "revocable": self.revocable,
            "valid_from": int(self.valid_from),
            "valid_until": int(self.valid_until),
        }

    def compute_digest(self) -> str:
        return usf_canon_sha256(self.semantic_projection())


@dataclass(frozen=True)
class PolicyDecision:
    """Decisão UCC-P explícita, assinada e vinculada à declaração avaliada."""

    policy_id: str
    policy_version: str
    subject_component_id: str
    subject_declaration_digest: str
    decision: PolicyDecisionKind
    decision_authority: str
    decision_timestamp: str
    valid_from: float
    valid_until: float
    execution_principal: str
    allowed_capabilities: frozenset[str]
    resource_limits: ResourceLimits
    host_target_binding: ExecutionMode
    policy_conditions: tuple[str, ...] = ()
    satisfied_conditions: frozenset[str] = field(default_factory=frozenset)
    policy_digest: str = ""
    authority_signature: DomainSignature | None = None

    def semantic_projection(self) -> dict[str, Any]:
        return {
            "allowed_capabilities": sorted(self.allowed_capabilities),
            "decision": self.decision.value,
            "decision_authority": self.decision_authority,
            "decision_timestamp": self.decision_timestamp,
            "execution_principal": self.execution_principal,
            "host_target_binding": self.host_target_binding.value,
            "policy_conditions": list(self.policy_conditions),
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "resource_limits": self.resource_limits.to_canonical_dict(),
            "subject_component_id": self.subject_component_id,
            "subject_declaration_digest": self.subject_declaration_digest,
            "valid_from": int(self.valid_from),
            "valid_until": int(self.valid_until),
        }

    def compute_digest(self) -> str:
        return usf_canon_sha256(self.semantic_projection())


@runtime_checkable
class PolicyEngineProtocol(Protocol):
    """Fronteira de protocolo do Plano T (`P1`) para o `PolicyEngine`."""

    def register_principal(self, principal: PrincipalIdentity) -> None: ...

    def register_trust_root(self, *, actor_uri: str, root_id: str, key_hex: str) -> None: ...

    def evaluate_declaration(
        self,
        *,
        policy_id: str,
        declaration: ComponentDeclaration,
        authority_uri: str,
        authority_signing_key: UsfSigningKey,
        execution_principal_uri: str,
        requested_capabilities: frozenset[str],
        effective_limits: ResourceLimits,
        host_target_binding: ExecutionMode,
        ttl_seconds: int = 3600,
        conditions: tuple[str, ...] = (),
        satisfied_conditions: frozenset[str] = frozenset(),
        delegation_grant: DelegationGrant | None = None,
    ) -> PolicyDecision: ...

    def verify_policy_for_execution(
        self,
        *,
        policy: PolicyDecision,
        sender_uri: str,
        component_id: str,
        required_capabilities: frozenset[str],
        execution_mode: ExecutionMode,
    ) -> None: ...


class PolicyEngine:
    """Motor de política e confiança fail-closed do Plano T (`USF-FND-003`)."""

    def __init__(
        self,
        *,
        revocation_registry: RevocationRegistry | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.revocation_registry = revocation_registry or RevocationRegistry()
        self._clock = clock
        self._principals: dict[str, PrincipalIdentity] = {}
        self._trust_roots: dict[str, str] = {}
        self._federated_domains: set[tuple[str, str]] = set()
        self._policies: dict[str, PolicyDecision] = {}

    def register_principal(self, principal: PrincipalIdentity) -> None:
        self._principals[principal.principal_uri] = principal

    def get_principal(self, principal_uri: str) -> PrincipalIdentity:
        principal = self._principals.get(principal_uri)
        if principal is None:
            raise UsfPolicyError(
                f"Principal desconhecido: {principal_uri!r}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="TRUST-001",
            )
        return principal

    def federate_domains(self, source_domain: str, target_domain: str) -> None:
        """Declara federação explícita entre dois trust domains (seção 2.3)."""
        self._federated_domains.add((source_domain, target_domain))

    def assert_principal_active(
        self,
        principal_uri: str,
        *,
        expected_trust_domain: str | None = None,
    ) -> PrincipalIdentity:
        principal = self.get_principal(principal_uri)
        now = _now_epoch(self._clock)
        if principal.status is not PrincipalStatus.ACTIVE:
            raise UsfPolicyError(
                f"Principal não está ativo (estado={principal.status.value}): {principal_uri!r}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="XCT-ID-006",
            )
        if now < principal.valid_from or now > principal.valid_until:
            raise UsfPolicyError(
                f"Credencial expirada ou fora da janela de validade: {principal_uri!r}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="TRUST-002",
            )
        self.revocation_registry.assert_not_revoked(
            principal.principal_uri,
            error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
        )
        self.revocation_registry.assert_not_revoked(
            principal.key_id,
            error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
        )
        if (
            expected_trust_domain is not None
            and principal.trust_domain != expected_trust_domain
            and (principal.trust_domain, expected_trust_domain) not in self._federated_domains
        ):
            raise UsfPolicyError(
                f"Domínio de confiança não federado: {principal.trust_domain} -> {expected_trust_domain}",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="XCT-ID-004",
            )
        return principal

    def register_trust_root(self, *, actor_uri: str, root_id: str, key_hex: str) -> None:
        """Apenas `TRUST_ADMINISTRATOR` pode alterar trust roots (TRUST-007, TRUST-008, XCT-FND-002)."""
        actor = self.assert_principal_active(actor_uri)
        if actor.subsystem is Fnd003Subsystem.OBSERVABILITY:
            raise UsfPolicyError(
                "OBSERVABILITY não pode alterar trust roots",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCT-FND-001",
            )
        if actor.principal_type is not PrincipalType.TRUST_ADMINISTRATOR:
            raise UsfPolicyError(
                f"Papel {actor.principal_type.value} não tem autoridade para alterar trust roots",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="TRUST-008",
            )
        self._trust_roots[root_id] = key_hex

    def validate_delegation(self, grant: DelegationGrant, *, depth: int = 1) -> None:
        """Valida delegação limitada conforme seção 2.7 (`TRUST-005`, `TRUST-006`)."""
        if (
            depth > MAX_DELEGATION_DEPTH_V01
            or grant.max_delegation_depth > MAX_DELEGATION_DEPTH_V01
        ):
            raise UsfPolicyError(
                "Subdelegação ou profundidade acima de 1 proibida no perfil v0.1",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="TRUST-006",
            )
        delegator = self.assert_principal_active(grant.delegator_uri)
        self.assert_principal_active(grant.delegate_uri)
        now = _now_epoch(self._clock)
        if now < grant.valid_from or now > grant.valid_until:
            raise UsfPolicyError(
                f"DelegationGrant expirado: {grant.grant_id!r}",
                error_code=UsfErrorCode.RPC_POLICY_EXPIRED,
                invariant="TRUST-002",
            )
        self.revocation_registry.assert_not_revoked(
            grant.grant_id,
            error_code=UsfErrorCode.RPC_POLICY_REVOKED,
        )
        verify_domain_signature(
            signature=grant.signature,
            public_key=delegator.public_key,
            expected_object_class="DELEGATION_GRANT",
            expected_purpose="delegate_authority",
            expected_digest_sha256=grant.compute_digest(),
        )
        # Authority(delegate) <= Authority(delegator)
        if not grant.capabilities.issubset(delegator.capabilities_ceiling):
            excess = sorted(grant.capabilities - delegator.capabilities_ceiling)
            raise UsfPolicyError(
                f"Delegação excede autoridade do delegador: {excess}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="TRUST-005",
            )

    def evaluate_declaration(
        self,
        *,
        policy_id: str,
        declaration: ComponentDeclaration,
        authority_uri: str,
        authority_signing_key: UsfSigningKey,
        execution_principal_uri: str,
        requested_capabilities: frozenset[str],
        effective_limits: ResourceLimits,
        host_target_binding: ExecutionMode,
        ttl_seconds: int = 3600,
        conditions: tuple[str, ...] = (),
        satisfied_conditions: frozenset[str] = frozenset(),
        delegation_grant: DelegationGrant | None = None,
    ) -> PolicyDecision:
        """Avalia UCC-D e emite decisão UCC-P assinada sob privilégio mínimo."""
        authority = self.assert_principal_active(authority_uri)
        if authority.subsystem is Fnd003Subsystem.OBSERVABILITY:
            raise UsfPolicyError(
                "Subsistema OBSERVABILITY não pode emitir ou assinar políticas",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCT-FND-001",
            )
        if authority.principal_type is not PrincipalType.POLICY_AUTHORITY:
            raise UsfPolicyError(
                f"Principal {authority.principal_type.value} não é POLICY_AUTHORITY",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCI-02",
            )
        if authority_signing_key.key_id != authority.key_id:
            raise UsfPolicyError(
                "Chave de assinatura não corresponde ao key_id da POLICY_AUTHORITY",
                error_code=UsfErrorCode.RPC_AUTHENTICATION_FAILED,
                invariant="XCI-02",
            )
        self.assert_principal_active(execution_principal_uri)
        effective_limits.validate_enforceable()

        if ttl_seconds <= 0 or ttl_seconds > 24 * 3600:
            raise UsfPolicyError(
                f"Validade de política fora do limite normativo (1..86400s): {ttl_seconds}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="USF-TRUST-2.6",
            )

        if delegation_grant is not None:
            self.validate_delegation(delegation_grant)
            authority_ceiling = delegation_grant.capabilities
        else:
            authority_ceiling = authority.capabilities_ceiling

        declared_caps = frozenset(declaration.capabilities_declared)
        # Privilégio mínimo (seção 3.4.1): P_effective <= P_requested e P_effective <= P_ceiling
        if not requested_capabilities.issubset(declared_caps):
            undeclared = sorted(requested_capabilities - declared_caps)
            raise UsfPolicyError(
                f"Política não pode conceder capabilities não declaradas no UCC-D: {undeclared}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="I4",
            )
        if not requested_capabilities.issubset(authority_ceiling):
            excess = sorted(requested_capabilities - authority_ceiling)
            raise UsfPolicyError(
                f"Política excede o teto de autoridade (authority ceiling): {excess}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="I4",
            )

        now = _now_epoch(self._clock)
        kind = PolicyDecisionKind.CONDITIONAL_ALLOW if conditions else PolicyDecisionKind.ALLOW
        draft = PolicyDecision(
            policy_id=policy_id,
            policy_version="1",
            subject_component_id=declaration.component_id,
            subject_declaration_digest=declaration.declaration_digest,
            decision=kind,
            decision_authority=authority.principal_uri,
            decision_timestamp=_utc_rfc3339(now),
            valid_from=now,
            valid_until=now + ttl_seconds,
            execution_principal=execution_principal_uri,
            allowed_capabilities=requested_capabilities,
            resource_limits=effective_limits,
            host_target_binding=host_target_binding,
            policy_conditions=conditions,
            satisfied_conditions=satisfied_conditions,
        )
        p_digest = draft.compute_digest()
        sig = authority_signing_key.sign_digest(
            object_class="POLICY_DECISION",
            purpose="authorize_execution",
            digest_sha256=p_digest,
        )
        signed_policy = PolicyDecision(
            policy_id=draft.policy_id,
            policy_version=draft.policy_version,
            subject_component_id=draft.subject_component_id,
            subject_declaration_digest=draft.subject_declaration_digest,
            decision=draft.decision,
            decision_authority=draft.decision_authority,
            decision_timestamp=draft.decision_timestamp,
            valid_from=draft.valid_from,
            valid_until=draft.valid_until,
            execution_principal=draft.execution_principal,
            allowed_capabilities=draft.allowed_capabilities,
            resource_limits=draft.resource_limits,
            host_target_binding=draft.host_target_binding,
            policy_conditions=draft.policy_conditions,
            satisfied_conditions=draft.satisfied_conditions,
            policy_digest=p_digest,
            authority_signature=sig,
        )
        self._policies[signed_policy.policy_id] = signed_policy
        return signed_policy

    def revoke_policy(self, *, policy_id: str, actor_uri: str, reason: RevocationReason) -> None:
        actor = self.assert_principal_active(actor_uri)
        if actor.principal_type not in {
            PrincipalType.POLICY_AUTHORITY,
            PrincipalType.TRUST_ADMINISTRATOR,
        }:
            raise UsfPolicyError(
                "Apenas POLICY_AUTHORITY ou TRUST_ADMINISTRATOR pode revogar políticas",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCI-02",
            )
        self.revocation_registry.revoke(
            RevocationRecord(
                target_id=policy_id,
                revoking_authority=actor.principal_uri,
                reason=reason,
                revoked_at=_utc_rfc3339(_now_epoch(self._clock)),
            )
        )

    def verify_policy_for_execution(
        self,
        *,
        policy: PolicyDecision,
        sender_uri: str,
        component_id: str,
        required_capabilities: frozenset[str],
        execution_mode: ExecutionMode,
    ) -> None:
        """Verifica fail-closed se uma decisão UCC-P autoriza a execução solicitada."""
        authority = self.assert_principal_active(policy.decision_authority)
        self.assert_principal_active(sender_uri)
        self.revocation_registry.assert_not_revoked(
            policy.policy_id,
            error_code=UsfErrorCode.RPC_POLICY_REVOKED,
        )
        now = _now_epoch(self._clock)
        if now < policy.valid_from or now > policy.valid_until:
            raise UsfPolicyError(
                f"Política expirada: {policy.policy_id!r}",
                error_code=UsfErrorCode.RPC_POLICY_EXPIRED,
                invariant="RPC-014",
            )
        if policy.authority_signature is None:
            raise UsfPolicyError(
                "Política sem assinatura da autoridade",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCI-02",
            )
        expected_digest = policy.compute_digest()
        if policy.policy_digest != expected_digest:
            raise UsfPolicyError(
                "policy_digest divergente do conteúdo canônico",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCI-04",
            )
        verify_domain_signature(
            signature=policy.authority_signature,
            public_key=authority.public_key,
            expected_object_class="POLICY_DECISION",
            expected_purpose="authorize_execution",
            expected_digest_sha256=expected_digest,
        )
        if policy.decision is PolicyDecisionKind.DENY:
            raise UsfPolicyError(
                f"Execução negada pela política {policy.policy_id!r}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="I12",
            )
        if policy.decision is PolicyDecisionKind.CONDITIONAL_ALLOW:
            pending = [c for c in policy.policy_conditions if c not in policy.satisfied_conditions]
            if pending:
                raise UsfPolicyError(
                    f"CONDITIONAL_ALLOW bloqueado: condições pendentes {pending}",
                    error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                    invariant="UCC-P-3.3",
                )
        if policy.subject_component_id != component_id:
            raise UsfPolicyError(
                f"Política emitida para {policy.subject_component_id!r}, não para {component_id!r}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="XCI-01",
            )
        if policy.execution_principal != sender_uri:
            raise UsfPolicyError(
                f"Principal emissor {sender_uri!r} diverge do execution_principal autorizado",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="RPC-008",
            )
        if policy.host_target_binding is not execution_mode:
            raise UsfPolicyError(
                f"Modo de execução {execution_mode.value} diverge do autorizado "
                f"({policy.host_target_binding.value})",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="I14",
            )
        if not required_capabilities.issubset(policy.allowed_capabilities):
            missing = sorted(required_capabilities - policy.allowed_capabilities)
            raise UsfPolicyError(
                f"Capabilities não autorizadas pela política: {missing}",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="I4",
            )


# =============================================================================
# 5. Plano T / P5 — Execution Broker (USF-RPC/1, Idempotência e ADR-XCF-002)
# =============================================================================


class RpcMessageType(StrEnum):
    """Tipos de mensagem USF-RPC/1 (seção 3.3)."""

    REQUEST = "REQUEST"
    RESPONSE = "RESPONSE"
    EVENT = "EVENT"
    CANCEL = "CANCEL"
    ACK = "ACK"
    ERROR = "ERROR"
    HEARTBEAT = "HEARTBEAT"


class ExecutionLifecycleState(StrEnum):
    """Estados operacionais de execução — sem `UNKNOWN` (ADR-XCF-002)."""

    CREATED = "CREATED"
    AUTHENTICATED = "AUTHENTICATED"
    AUTHORIZED = "AUTHORIZED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELLED = "CANCELLED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    QUARANTINED = "QUARANTINED"


class ExecutionObservationState(StrEnum):
    """Estado epistêmico de observação da execução (ADR-XCF-002)."""

    KNOWN = "KNOWN"
    UNKNOWN = "UNKNOWN"
    RECONCILING = "RECONCILING"
    RECONCILED = "RECONCILED"
    UNRESOLVED = "UNRESOLVED"


class MutableOpState(StrEnum):
    """Máquina de estados durável para operações mutáveis (ADR-XCF-005)."""

    RECEIVED = "RECEIVED"
    VALIDATED = "VALIDATED"
    AUTHORIZED = "AUTHORIZED"
    INTENT_DURABLE = "INTENT_DURABLE"
    EFFECT_STARTED = "EFFECT_STARTED"
    EFFECT_CONFIRMED = "EFFECT_CONFIRMED"
    RESULT_DURABLE = "RESULT_DURABLE"
    RESPONDED = "RESPONDED"
    EFFECT_UNKNOWN = "EFFECT_UNKNOWN"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    RECONCILED = "RECONCILED"


@dataclass(frozen=True)
class RpcEnvelope:
    """Envelope normativo `USF-RPC/1` com campos Host–Target (seções 3.2 e 3.11)."""

    protocol_version: int
    message_type: RpcMessageType
    message_id: str
    sender_principal: str
    recipient_service: str
    operation_id: str
    issued_at: float
    expires_at: float
    nonce: str
    payload_digest: str
    payload: Mapping[str, Any]
    correlation_id: str | None = None
    idempotency_key: str | None = None
    component_id: str | None = None
    execution_id: str | None = None
    policy_id: str | None = None
    host_environment_id: str = "host-default"
    target_environment_id: str = "target-sandbox"
    execution_mode: ExecutionMode = ExecutionMode.CONTAINERIZED
    resource_profile_id: str = "usf-exec-profile-v0.1"


@dataclass
class IdempotencyJournalEntry:
    """Registro durável de intenção e resultado de operação mutável (ADR-XCF-005)."""

    principal_id: str
    operation_id: str
    idempotency_key: str
    request_digest: str
    state: MutableOpState
    execution_id: str | None = None
    result_payload: dict[str, Any] | None = None
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass(frozen=True)
class ExecutionEvidence:
    """Evidência assinada UCC-E produzida somente com estado observável confirmado."""

    evidence_id: str
    execution_id: str
    component_id: str
    policy_id: str
    execution_mode: ExecutionMode
    host_environment_id: str
    target_environment_id: str
    result: EvidenceResult
    outputs_digest: str
    executor_principal: str
    observed_at: str
    evidence_digest: str
    signature: DomainSignature

    def semantic_projection(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "evidence_id": self.evidence_id,
            "execution_id": self.execution_id,
            "execution_mode": self.execution_mode.value,
            "executor_principal": self.executor_principal,
            "host_environment_id": self.host_environment_id,
            "observed_at": self.observed_at,
            "outputs_digest": self.outputs_digest,
            "policy_id": self.policy_id,
            "result": self.result.value,
            "target_environment_id": self.target_environment_id,
        }


@dataclass
class ExecutionRecord:
    """Estado de uma execução gerenciada pelo `ExecutionBroker`."""

    execution_id: str
    component_id: str
    policy_id: str
    sender_principal: str
    execution_mode: ExecutionMode
    host_environment_id: str
    target_environment_id: str
    resource_limits: ResourceLimits
    lifecycle_state: ExecutionLifecycleState
    observation_state: ExecutionObservationState
    outputs_digest: str | None = None
    evidence: ExecutionEvidence | None = None


@runtime_checkable
class ExecutionBrokerProtocol(Protocol):
    """Fronteira de protocolo do `ExecutionBroker` (Plano T / P5)."""

    def submit_execution(
        self,
        *,
        envelope: RpcEnvelope,
        policy: PolicyDecision,
        required_capabilities: frozenset[str],
        executor_fn: Callable[[ExecutionRecord], bytes] | None = None,
    ) -> ExecutionRecord: ...

    def mark_executor_disconnected(self, execution_id: str) -> ExecutionRecord: ...

    def request_cancel(self, execution_id: str, *, confirmed: bool = False) -> ExecutionRecord: ...

    def reconcile_execution(
        self,
        *,
        execution_id: str,
        evidence_execution_id: str,
        authority_uri: str,
        resolved_lifecycle: ExecutionLifecycleState | None,
    ) -> ExecutionRecord: ...

    def emit_completion_evidence(
        self,
        *,
        execution_id: str,
        claimed_mode: ExecutionMode | None = None,
    ) -> ExecutionEvidence: ...


class ExecutionBroker:
    """Broker fail-closed de execução com `USF-RPC/1`, idempotência e ADR-XCF-002."""

    def __init__(
        self,
        *,
        policy_engine: PolicyEngineProtocol,
        broker_signing_key: UsfSigningKey,
        broker_principal_uri: str,
        enforceable_controls: frozenset[str] | None = None,
        max_in_flight_per_principal: int = MAX_IN_FLIGHT_PER_PRINCIPAL,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._policy_engine = policy_engine
        self._signing_key = broker_signing_key
        self._broker_principal_uri = broker_principal_uri
        self._enforceable_controls = enforceable_controls or frozenset(
            {
                "cpu",
                "memory",
                "processes",
                "threads",
                "storage",
                "network",
                "duration",
                "io",
                "output_size",
                "filesystem",
                "devices",
            }
        )
        self._max_in_flight_per_principal = max_in_flight_per_principal
        self._clock = clock
        self._seen_nonces: set[tuple[str, str]] = set()
        self._journal: dict[tuple[str, str, str], IdempotencyJournalEntry] = {}
        self._executions: dict[str, ExecutionRecord] = {}
        self._in_flight_by_principal: dict[str, int] = {}

    def _validate_envelope(self, envelope: RpcEnvelope) -> bytes:
        if envelope.protocol_version != USF_RPC_PROTOCOL_VERSION:
            raise UsfExecutionError(
                f"Versão de protocolo não suportada: {envelope.protocol_version}",
                error_code=UsfErrorCode.RPC_VERSION_UNSUPPORTED,
                invariant="USF-RPC-3.2",
            )
        if not envelope.message_id or not envelope.message_id.strip():
            raise UsfExecutionError(
                "Envelope sem message_id obrigatório",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-001",
            )
        if envelope.operation_id not in REGISTERED_RPC_OPERATIONS:
            raise UsfExecutionError(
                f"Operação RPC desconhecida: {envelope.operation_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-009",
            )
        payload_bytes = usf_canon_bytes(envelope.payload)
        if len(payload_bytes) > MAX_RPC_REQUEST_PAYLOAD_BYTES:
            raise UsfExecutionError(
                f"Payload excede 768 KiB ({len(payload_bytes)} bytes)",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="RPC-003",
            )
        envelope_estimate = len(payload_bytes) + len(envelope.message_id.encode("utf-8")) + 512
        if envelope_estimate > MAX_RPC_ENVELOPE_BYTES:
            raise UsfExecutionError(
                f"Envelope excede 1 MiB ({envelope_estimate} bytes)",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="RPC-002",
            )
        actual_digest = hashlib.sha256(payload_bytes).hexdigest()
        if actual_digest != envelope.payload_digest:
            raise UsfExecutionError(
                "payload_digest diverge do SHA-256 canônico do payload",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCI-04",
            )
        now = _now_epoch(self._clock)
        if envelope.expires_at < now:
            raise UsfExecutionError(
                "Mensagem RPC expirada",
                error_code=UsfErrorCode.RPC_TIMEOUT,
                invariant="RPC-004",
            )
        if envelope.issued_at > now + MAX_RPC_CLOCK_SKEW_SECONDS:
            raise UsfExecutionError(
                "Timestamp issued_at no futuro além da tolerância de 5s",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-005",
            )
        if (envelope.expires_at - envelope.issued_at) > MAX_RPC_MESSAGE_TTL_SECONDS:
            raise UsfExecutionError(
                "Validade da mensagem excede 30 segundos",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-004",
            )
        if not envelope.nonce or len(envelope.nonce) < 16:
            raise UsfExecutionError(
                "Nonce anti-replay ausente ou insuficiente",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-006",
            )
        nonce_key = (envelope.sender_principal, envelope.nonce)
        if nonce_key in self._seen_nonces:
            raise UsfExecutionError(
                f"Replay detectado: nonce já consumido ({envelope.nonce!r})",
                error_code=UsfErrorCode.RPC_REPLAY_DETECTED,
                invariant="RPC-006",
            )
        self._seen_nonces.add(nonce_key)
        return payload_bytes

    def validate_response_correlation(
        self,
        *,
        request_message_id: str,
        response_envelope: RpcEnvelope,
    ) -> None:
        """Valida correlação explícita entre solicitação e resposta (`RPC-016`)."""
        if response_envelope.correlation_id != request_message_id:
            raise UsfExecutionError(
                f"correlation_id incorreto ({response_envelope.correlation_id!r} != {request_message_id!r})",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-016",
            )

    def submit_execution(
        self,
        *,
        envelope: RpcEnvelope,
        policy: PolicyDecision,
        required_capabilities: frozenset[str],
        executor_fn: Callable[[ExecutionRecord], bytes] | None = None,
    ) -> ExecutionRecord:
        """Recebe `rpc.execution.create`, valida política/limites/idempotência e executa."""
        self._validate_envelope(envelope)
        if envelope.operation_id != "rpc.execution.create":
            raise UsfExecutionError(
                f"submit_execution espera 'rpc.execution.create', obtido {envelope.operation_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="USF-RPC-3.4",
            )
        if not envelope.component_id or not envelope.idempotency_key:
            raise UsfExecutionError(
                "component_id e idempotency_key são obrigatórios para criar execução",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-005",
            )
        # RPC-013: Target não pode solicitar acesso privilegiado ao host
        if any(cap.startswith("host.privileged") for cap in required_capabilities):
            raise UsfExecutionError(
                "Target não pode solicitar acesso privilegiado ao host",
                error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                invariant="RPC-013",
            )

        # Idempotência durável (ADR-XCF-005)
        jkey = (envelope.sender_principal, envelope.operation_id, envelope.idempotency_key)
        existing = self._journal.get(jkey)
        if existing is not None:
            if existing.request_digest != envelope.payload_digest:
                raise UsfExecutionError(
                    "Chave de idempotência reutilizada com payload divergente",
                    error_code=UsfErrorCode.RPC_IDEMPOTENCY_CONFLICT,
                    invariant="RPC-007",
                )
            if existing.state in {
                MutableOpState.EFFECT_UNKNOWN,
                MutableOpState.RECONCILIATION_REQUIRED,
            }:
                raise UsfExecutionError(
                    "Retry automático bloqueado: operação em estado incerto exige reconciliação",
                    error_code=UsfErrorCode.RPC_EXECUTION_UNKNOWN,
                    invariant="XCT-IDEMP-008",
                )
            if existing.execution_id and existing.execution_id in self._executions:
                return self._executions[existing.execution_id]

        # Autorização no receptor via PolicyEngine (nunca confiar em autodeclaração do cliente)
        self._policy_engine.verify_policy_for_execution(
            policy=policy,
            sender_uri=envelope.sender_principal,
            component_id=envelope.component_id,
            required_capabilities=required_capabilities,
            execution_mode=envelope.execution_mode,
        )
        # Imposição obrigatória dos 11 limites de recursos (seção 3.9)
        policy.resource_limits.validate_enforceable(enforceable_controls=self._enforceable_controls)

        # Cota de mensagens/execuções em voo por principal (RPC-010)
        in_flight = self._in_flight_by_principal.get(envelope.sender_principal, 0)
        if in_flight >= self._max_in_flight_per_principal:
            raise UsfExecutionError(
                "Limite de execuções em voo por principal excedido",
                error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                invariant="RPC-010",
            )

        now = _now_epoch(self._clock)
        exec_id = (
            envelope.execution_id or f"exec-{envelope.payload_digest[:12]}-{envelope.nonce[:8]}"
        )
        # ADR-XCF-005 regra 1: nenhum efeito começa antes de INTENT_DURABLE
        entry = IdempotencyJournalEntry(
            principal_id=envelope.sender_principal,
            operation_id=envelope.operation_id,
            idempotency_key=envelope.idempotency_key,
            request_digest=envelope.payload_digest,
            state=MutableOpState.INTENT_DURABLE,
            execution_id=exec_id,
            created_at=now,
            updated_at=now,
        )
        self._journal[jkey] = entry

        record = ExecutionRecord(
            execution_id=exec_id,
            component_id=envelope.component_id,
            policy_id=policy.policy_id,
            sender_principal=envelope.sender_principal,
            execution_mode=envelope.execution_mode,
            host_environment_id=envelope.host_environment_id,
            target_environment_id=envelope.target_environment_id,
            resource_limits=policy.resource_limits,
            lifecycle_state=ExecutionLifecycleState.AUTHORIZED,
            observation_state=ExecutionObservationState.KNOWN,
        )
        self._executions[exec_id] = record
        self._in_flight_by_principal[envelope.sender_principal] = in_flight + 1

        try:
            entry.state = MutableOpState.EFFECT_STARTED
            record.lifecycle_state = ExecutionLifecycleState.RUNNING
            if executor_fn is None:
                return record
            output_bytes = executor_fn(record)
            if len(output_bytes) > policy.resource_limits.max_output_bytes:
                record.lifecycle_state = ExecutionLifecycleState.FAILED
                raise UsfExecutionError(
                    "Saída da execução excedeu max_output_bytes",
                    error_code=UsfErrorCode.RPC_RESOURCE_LIMIT,
                    invariant="XCI-05",
                )
            record.outputs_digest = hashlib.sha256(output_bytes).hexdigest()
            record.lifecycle_state = ExecutionLifecycleState.COMPLETED
            entry.state = MutableOpState.EFFECT_CONFIRMED
            entry.result_payload = {
                "execution_id": exec_id,
                "outputs_digest": record.outputs_digest,
            }
            entry.state = MutableOpState.RESULT_DURABLE
            entry.updated_at = _now_epoch(self._clock)
            return record
        except UsfExecutionError:
            raise
        except Exception as exc:
            # Falha inesperada de comunicação/executor sem confirmação -> UNKNOWN
            record.observation_state = ExecutionObservationState.UNKNOWN
            entry.state = MutableOpState.EFFECT_UNKNOWN
            entry.updated_at = _now_epoch(self._clock)
            raise UsfExecutionError(
                f"Perda de confirmação durante execução {exec_id!r}: {exc}",
                error_code=UsfErrorCode.RPC_EXECUTION_UNKNOWN,
                invariant="XCT-IDEMP-003",
            ) from exc
        finally:
            if record.lifecycle_state in {
                ExecutionLifecycleState.COMPLETED,
                ExecutionLifecycleState.FAILED,
                ExecutionLifecycleState.CANCELLED,
                ExecutionLifecycleState.TIMED_OUT,
            }:
                self._in_flight_by_principal[envelope.sender_principal] = max(
                    0,
                    self._in_flight_by_principal.get(envelope.sender_principal, 1) - 1,
                )

    def mark_executor_disconnected(self, execution_id: str) -> ExecutionRecord:
        """Registra perda de conexão sem alterar `lifecycle_state` (`XCT-STATE-001`, `RPC-012`)."""
        record = self._executions.get(execution_id)
        if record is None:
            raise UsfExecutionError(
                f"Execução desconhecida: {execution_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-002",
            )
        record.observation_state = ExecutionObservationState.UNKNOWN
        for entry in self._journal.values():
            if entry.execution_id == execution_id:
                entry.state = MutableOpState.EFFECT_UNKNOWN
                entry.updated_at = _now_epoch(self._clock)
        return record

    def promote_without_reconciliation(
        self,
        execution_id: str,
        target_state: ExecutionLifecycleState,
    ) -> None:
        """Impede promoção de `UNKNOWN`/`UNRESOLVED` para `COMPLETED` sem prova (`XCT-STATE-002`)."""
        record = self._executions.get(execution_id)
        if record is None:
            raise UsfExecutionError(
                f"Execução desconhecida: {execution_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-002",
            )
        if record.observation_state in {
            ExecutionObservationState.UNKNOWN,
            ExecutionObservationState.RECONCILING,
            ExecutionObservationState.UNRESOLVED,
        }:
            raise UsfExecutionError(
                f"Proibido promover execução em observação {record.observation_state.value} "
                f"para {target_state.value} sem reconciliação autorizada",
                error_code=UsfErrorCode.RPC_EXECUTION_UNKNOWN,
                invariant="XCT-STATE-002",
            )

    def request_cancel(self, execution_id: str, *, confirmed: bool = False) -> ExecutionRecord:
        """Solicita cancelamento; sem confirmação explícita permanece `CANCEL_REQUESTED` (`RPC-015`)."""
        record = self._executions.get(execution_id)
        if record is None:
            raise UsfExecutionError(
                f"Execução desconhecida: {execution_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="RPC-015",
            )
        record.lifecycle_state = (
            ExecutionLifecycleState.CANCELLED
            if confirmed
            else ExecutionLifecycleState.CANCEL_REQUESTED
        )
        if confirmed:
            self._in_flight_by_principal[record.sender_principal] = max(
                0,
                self._in_flight_by_principal.get(record.sender_principal, 1) - 1,
            )
        return record

    def reconcile_execution(
        self,
        *,
        execution_id: str,
        evidence_execution_id: str,
        authority_uri: str,
        resolved_lifecycle: ExecutionLifecycleState | None,
    ) -> ExecutionRecord:
        """Reconcilia execução incerta com verificação de `execution_id` e autoridade (`XCT-STATE-004..006`)."""
        record = self._executions.get(execution_id)
        if record is None:
            raise UsfExecutionError(
                f"Execução desconhecida para reconciliação: {execution_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-002",
            )
        if evidence_execution_id != execution_id:
            raise UsfExecutionError(
                "Evidência de outro execution_id rejeitada na reconciliação",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="XCT-STATE-004",
            )
        if isinstance(self._policy_engine, PolicyEngine):
            auth = self._policy_engine.assert_principal_active(authority_uri)
            if auth.principal_type not in {
                PrincipalType.VERIFIER,
                PrincipalType.POLICY_AUTHORITY,
                PrincipalType.TRUST_ADMINISTRATOR,
            }:
                raise UsfExecutionError(
                    "Principal sem autoridade para reconciliar estado de execução",
                    error_code=UsfErrorCode.RPC_AUTHORIZATION_DENIED,
                    invariant="ADR-XCF-002",
                )
        record.observation_state = ExecutionObservationState.RECONCILING
        if resolved_lifecycle is None:
            record.observation_state = ExecutionObservationState.UNRESOLVED
            return record
        record.lifecycle_state = resolved_lifecycle
        record.observation_state = ExecutionObservationState.RECONCILED
        for entry in self._journal.values():
            if entry.execution_id == execution_id:
                entry.state = MutableOpState.RECONCILED
                entry.updated_at = _now_epoch(self._clock)
        if resolved_lifecycle in {
            ExecutionLifecycleState.COMPLETED,
            ExecutionLifecycleState.FAILED,
            ExecutionLifecycleState.CANCELLED,
            ExecutionLifecycleState.TIMED_OUT,
        }:
            self._in_flight_by_principal[record.sender_principal] = max(
                0,
                self._in_flight_by_principal.get(record.sender_principal, 1) - 1,
            )
        return record

    def emit_completion_evidence(
        self,
        *,
        execution_id: str,
        claimed_mode: ExecutionMode | None = None,
    ) -> ExecutionEvidence:
        """Emite evidência UCC-E assinada; bloqueia se observação for incerta ou modo adulterado."""
        record = self._executions.get(execution_id)
        if record is None:
            raise UsfExecutionError(
                f"Execução desconhecida: {execution_id!r}",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="ADR-XCF-002",
            )
        if record.observation_state not in {
            ExecutionObservationState.KNOWN,
            ExecutionObservationState.RECONCILED,
        }:
            raise UsfExecutionError(
                f"Proibido emitir evidência positiva em estado de observação {record.observation_state.value}",
                error_code=UsfErrorCode.RPC_EXECUTION_UNKNOWN,
                invariant="XCT-STATE-006",
            )
        if record.lifecycle_state is not ExecutionLifecycleState.COMPLETED:
            raise UsfExecutionError(
                f"Execução não concluída com sucesso (estado={record.lifecycle_state.value})",
                error_code=UsfErrorCode.RPC_INVALID_MESSAGE,
                invariant="XCI-03",
            )
        # Seção 3.11: evidência EMULATED nunca pode ser apresentada como PHYSICAL_TARGET
        if claimed_mode is not None and claimed_mode is not record.execution_mode:
            raise UsfExecutionError(
                f"Separação Host–Target violada: execução ocorreu em {record.execution_mode.value}, "
                f"não pode ser emitida como {claimed_mode.value}",
                error_code=UsfErrorCode.RPC_INTEGRITY_FAILURE,
                invariant="I14",
            )
        outputs_digest = record.outputs_digest or hashlib.sha256(b"").hexdigest()
        observed_at = _utc_rfc3339(_now_epoch(self._clock))
        evidence_id = f"ev-{record.execution_id}"
        projection = {
            "component_id": record.component_id,
            "evidence_id": evidence_id,
            "execution_id": record.execution_id,
            "execution_mode": record.execution_mode.value,
            "executor_principal": self._broker_principal_uri,
            "host_environment_id": record.host_environment_id,
            "observed_at": observed_at,
            "outputs_digest": outputs_digest,
            "policy_id": record.policy_id,
            "result": EvidenceResult.PASS.value,
            "target_environment_id": record.target_environment_id,
        }
        ev_digest = usf_canon_sha256(projection)
        sig = self._signing_key.sign_digest(
            object_class="EVIDENCE_RECORD",
            purpose="attest_execution",
            digest_sha256=ev_digest,
        )
        evidence = ExecutionEvidence(
            evidence_id=evidence_id,
            execution_id=record.execution_id,
            component_id=record.component_id,
            policy_id=record.policy_id,
            execution_mode=record.execution_mode,
            host_environment_id=record.host_environment_id,
            target_environment_id=record.target_environment_id,
            result=EvidenceResult.PASS,
            outputs_digest=outputs_digest,
            executor_principal=self._broker_principal_uri,
            observed_at=observed_at,
            evidence_digest=ev_digest,
            signature=sig,
        )
        record.evidence = evidence
        return evidence

    def garbage_collect_journal(self) -> int:
        """Remove apenas entradas concluídas além de 24h; preserva operações incertas (`XCT-IDEMP-007`)."""
        now = _now_epoch(self._clock)
        removable: list[tuple[str, str, str]] = []
        for key, entry in self._journal.items():
            if entry.state in {
                MutableOpState.EFFECT_UNKNOWN,
                MutableOpState.RECONCILIATION_REQUIRED,
            }:
                # ADR-XCF-005 regra 9: operações incertas NUNCA são esquecidas por TTL
                continue
            if (now - entry.updated_at) >= MIN_DEDUP_RETENTION_SECONDS:
                removable.append(key)
        for key in removable:
            del self._journal[key]
        return len(removable)

    def get_journal_entry(
        self,
        *,
        principal_id: str,
        operation_id: str,
        idempotency_key: str,
    ) -> IdempotencyJournalEntry | None:
        return self._journal.get((principal_id, operation_id, idempotency_key))


__all__ = [
    "CANONICAL_LAB_CATALOG",
    "MAX_DELEGATION_DEPTH_V01",
    "MAX_IN_FLIGHT_PER_PRINCIPAL",
    "MAX_IN_FLIGHT_PER_SERVICE",
    "MAX_RPC_CLOCK_SKEW_SECONDS",
    "MAX_RPC_ENVELOPE_BYTES",
    "MAX_RPC_MESSAGE_TTL_SECONDS",
    "MAX_RPC_REQUEST_PAYLOAD_BYTES",
    "MAX_RPC_RESPONSE_PAYLOAD_BYTES",
    "MIN_DEDUP_RETENTION_SECONDS",
    "REGISTERED_RPC_OPERATIONS",
    "SAFE_INT_MAX",
    "SAFE_INT_MIN",
    "USF_CANON_PROFILE",
    "USF_CORE_SCHEMA_VERSION",
    "USF_RPC_PROTOCOL_VERSION",
    "ArtifactRecord",
    "ArtifactStore",
    "ArtifactStoreProtocol",
    "BootstrapProfile",
    "BuildOrchestratorDag",
    "BuildOrchestratorProtocol",
    "BuildRecord",
    "ComponentDeclaration",
    "DelegationGrant",
    "DependencyEdge",
    "DependencyType",
    "DomainSignature",
    "EvidenceResult",
    "ExecutionBroker",
    "ExecutionBrokerProtocol",
    "ExecutionEvidence",
    "ExecutionLifecycleState",
    "ExecutionMode",
    "ExecutionObservationState",
    "ExecutionRecord",
    "Fnd003Subsystem",
    "IdempotencyJournalEntry",
    "MutableOpState",
    "PolicyDecision",
    "PolicyDecisionKind",
    "PolicyEngine",
    "PolicyEngineProtocol",
    "PrincipalIdentity",
    "PrincipalStatus",
    "PrincipalType",
    "ResourceLimits",
    "RevocationReason",
    "RevocationRecord",
    "RevocationRegistry",
    "RpcEnvelope",
    "RpcMessageType",
    "TransferProfile",
    "TransferStatus",
    "UsfArtifactError",
    "UsfBuildDagError",
    "UsfCanonicalizationError",
    "UsfCoreError",
    "UsfErrorCode",
    "UsfExecutionError",
    "UsfPolicyError",
    "UsfSigningKey",
    "parse_usf_canon_json",
    "usf_canon_bytes",
    "usf_canon_sha256",
    "verify_domain_signature",
]
