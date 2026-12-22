"""Contratos executáveis dos módulos Softspace² M1, M1b e M2 para ciclo de vida de KV cache.

Este módulo define os contratos fail-closed para:
- **M1:** ciclo de vida de blocos KV (`HOT`, `WARM_PAGED`, `EVICTED`, `ZEROIZED`) sob
  orçamento exato em **GB decimais** (`10^9` bytes, piso `13.5` GB decimais para `27b-4bit`);
- **M1b:** paging e eviction determinísticos governados por seed fixa;
- **M2:** isolamento multi-tenant com zeragem/invalidação na troca de tenant, acoplado
  ao contrato `RetrievalSecurityContext` de `cognition/arkhe-rag/src/retrieval.rs` (PR #1664)
  e ao contrato de serving local de `apps/arkhe-ask/src/providers/local_serving.rs`.

Nenhuma implementação paralela de servidor de inferência ou índice RAG é introduzida aqui.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum, IntEnum
from typing import Literal, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes canônicas Softspace² (Phase 0, SS-I1..SS-I8, TM-01..TM-08)
# ---------------------------------------------------------------------------

BYTES_PER_DECIMAL_GB: int = 1_000_000_000
MIN_27B_4BIT_DECIMAL_GB: Decimal = Decimal("13.5")
MIN_27B_4BIT_BYTES: int = 13_500_000_000

PHASE0_OPEN_DECISIONS: tuple[str, ...] = tuple(f"OD-{index:02d}" for index in range(1, 26))

SOFTSPACE2_INVARIANTS: tuple[str, ...] = (
    "SS-I1",
    "SS-I2",
    "SS-I3",
    "SS-I4",
    "SS-I5",
    "SS-I6",
    "SS-I7",
    "SS-I8",
)

SOFTSPACE2_THREAT_MITIGATIONS: tuple[str, ...] = (
    "TM-01",
    "TM-02",
    "TM-03",
    "TM-04",
    "TM-05",
    "TM-06",
    "TM-07",
    "TM-08",
)

SUPPORTED_SERVING_BACKENDS: tuple[str, ...] = ("ollama", "vllm", "azure")


# ---------------------------------------------------------------------------
# Enumerações e exceções fail-closed
# ---------------------------------------------------------------------------


class ClearanceLevel(IntEnum):
    """Espelho canônico de `ClearanceLevel` em `cognition/arkhe-rag/src/retrieval.rs`."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class ChunkRejectionReason(str, Enum):
    """Espelho canônico de `ChunkRejectionReason` em `cognition/arkhe-rag/src/retrieval.rs`."""

    MISSING_TENANT_ID = "MissingTenantId"
    CROSS_TENANT_MISMATCH = "CrossTenantMismatch"
    MISSING_CLEARANCE_LEVEL = "MissingClearanceLevel"
    INSUFFICIENT_CLEARANCE = "InsufficientClearance"
    INSUFFICIENT_ROLE = "InsufficientRole"
    INVALID_CHUNK_METADATA = "InvalidChunkMetadata"


class KvTier(str, Enum):
    """Estados canônicos do ciclo de vida de um bloco KV (M1 / M1b / M2)."""

    HOT = "HOT"
    WARM_PAGED = "WARM_PAGED"
    EVICTED = "EVICTED"
    ZEROIZED = "ZEROIZED"


class KvLifecycleError(ValueError):
    """Erro fail-closed emitido quando um invariante `SS-I1..SS-I8` ou mitigação `TM-01..TM-08` é violado."""

    def __init__(
        self,
        message: str,
        *,
        invariant: str | None = None,
        mitigation: str | None = None,
    ) -> None:
        self.invariant = invariant
        self.mitigation = mitigation
        prefix = "FAIL_CLOSED:"
        tags = [tag for tag in (invariant, mitigation) if tag]
        tag_str = f" [{'/'.join(tags)}]" if tags else ""
        full_message = message if message.startswith(prefix) else f"{prefix}{tag_str} {message}"
        super().__init__(full_message)


# ---------------------------------------------------------------------------
# Contratos de acoplamento canônico (Phase 0, arkhe-rag, arkhe-ask)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Phase0ClosureGate:
    """Pré-condição fail-closed de fechamento da Phase 0 (`OD-01`–`OD-25`) para `SS-I1`/`TM-08`."""

    closed_decisions: frozenset[str]
    closure_manifest_sha256: str

    def validate(self) -> None:
        """Valida que todas as decisões `OD-01`–`OD-25` estão fechadas."""
        raise NotImplementedError("Phase0ClosureGate.validate ainda não implementado")


@dataclass(frozen=True)
class RetrievalSecurityContextBinding:
    """Acoplamento contratual ao `RetrievalSecurityContext` de `cognition/arkhe-rag/src/retrieval.rs`."""

    tenant_id: str
    principal_roles: frozenset[str]
    clearance_level: ClearanceLevel

    def validate(self) -> None:
        """Valida invariantes estruturais de tenant e papéis em modo fail-closed."""
        raise NotImplementedError("RetrievalSecurityContextBinding.validate ainda não implementado")


@dataclass(frozen=True)
class RetrievalChunkBinding:
    """Espelho contratual de `RetrievedChunkCandidate` de `cognition/arkhe-rag/src/retrieval.rs`."""

    chunk_id: str
    score: float
    text: str
    tenant_id: str | None
    clearance_level: ClearanceLevel | None
    allowed_roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RetrievalRejectionAudit:
    """Registro de auditoria emitido para chunk rejeitado pelo filtro fail-closed."""

    chunk_id: str
    reason: ChunkRejectionReason


@dataclass(frozen=True)
class RetrievalAuthorizationReport:
    """Resultado da autorização de chunks para hidratação segura de KV cache."""

    authorized: tuple[RetrievalChunkBinding, ...]
    rejections: tuple[RetrievalRejectionAudit, ...]


@dataclass(frozen=True)
class LocalServingContractBinding:
    """Acoplamento contratual a `apps/arkhe-ask/src/providers/local_serving.rs` (`ServingBackendConfig`)."""

    backend: Literal["ollama", "vllm", "azure"]
    model_id: str
    model_profile: str
    model_digest: str
    context_tokens: int
    max_output_tokens: int

    def validate(self) -> None:
        """Valida pinagem de `model_digest` e limites de contexto em modo fail-closed."""
        raise NotImplementedError("LocalServingContractBinding.validate ainda não implementado")


# ---------------------------------------------------------------------------
# Contratos de interface obrigatórios (Commit 1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KvBlockId:
    """Identificador imutável de um bloco KV vinculado a tenant e época de isolamento."""

    block_id: str
    tenant_id: str
    epoch: int
    layer_index: int
    sequence_slot: int
    content_digest: str

    def validate(self) -> None:
        """Valida invariantes estruturais do identificador de bloco KV."""
        raise NotImplementedError("KvBlockId.validate ainda não implementado")


@dataclass(frozen=True)
class TenantIsolationEpoch:
    """Época monotônica de isolamento multi-tenant acoplada a RAG e serving local."""

    tenant_id: str
    epoch: int
    security_context: RetrievalSecurityContextBinding
    serving_binding: LocalServingContractBinding
    epoch_nonce_sha256: str


@dataclass(frozen=True)
class DecimalMemoryBudget:
    """Orçamento de memória exato em GB decimais (`10^9` bytes), com piso `13.5` GB para `27b-4bit`."""

    model_profile: str
    total_decimal_gb: Decimal
    weights_decimal_gb: Decimal
    hot_tier_decimal_gb: Decimal
    warm_tier_decimal_gb: Decimal

    @property
    def total_bytes(self) -> int:
        return int(self.total_decimal_gb * BYTES_PER_DECIMAL_GB)

    @property
    def weights_bytes(self) -> int:
        return int(self.weights_decimal_gb * BYTES_PER_DECIMAL_GB)

    @property
    def hot_tier_cap_bytes(self) -> int:
        return int(self.hot_tier_decimal_gb * BYTES_PER_DECIMAL_GB)

    @property
    def warm_tier_cap_bytes(self) -> int:
        return int(self.warm_tier_decimal_gb * BYTES_PER_DECIMAL_GB)

    @property
    def kv_total_cap_bytes(self) -> int:
        return self.hot_tier_cap_bytes + self.warm_tier_cap_bytes

    def validate(self) -> None:
        """Valida o orçamento decimal e o piso obrigatório de `13.5` GB decimais para `27b-4bit`."""
        raise NotImplementedError("DecimalMemoryBudget.validate ainda não implementado")


@dataclass(frozen=True)
class KvBlockRecord:
    """Metadados públicos imutáveis de um bloco KV gerenciado pelo controlador."""

    block_id: KvBlockId
    tier: KvTier
    size_bytes: int
    clearance_level: ClearanceLevel
    pinned: bool
    last_access_tick: int
    payload_sha256: str


@dataclass(frozen=True)
class EvictionDecision:
    """Registro determinístico de paging (`HOT -> WARM_PAGED`) ou eviction/zeragem."""

    block_id: KvBlockId
    from_tier: KvTier
    to_tier: KvTier
    freed_bytes: int
    tiebreak_digest: str
    zeroized: bool


@dataclass(frozen=True)
class TenantSwitchReceipt:
    """Recibo verificável de troca de tenant com contagem e comprovação de zeragem."""

    previous_tenant_id: str
    previous_epoch: int
    new_tenant_id: str
    new_epoch: int
    invalidated_blocks: tuple[KvBlockId, ...]
    zeroized_bytes: int
    all_buffers_zeroized: bool
    receipt_sha256: str


@dataclass(frozen=True)
class InvariantVerificationReport:
    """Relatório executável de conformidade de `SS-I1..SS-I8` e `TM-01..TM-08`."""

    passed: bool
    checked_invariants: tuple[str, ...]
    checked_mitigations: tuple[str, ...]
    violations: tuple[str, ...]


@dataclass(frozen=True)
class KvLifecycleState:
    """Snapshot imutável e determinístico do estado do controlador de ciclo de vida KV."""

    phase0_closed: bool
    active_epoch: TenantIsolationEpoch
    budget: DecimalMemoryBudget
    hot_bytes: int
    warm_bytes: int
    hot_blocks: tuple[KvBlockId, ...]
    warm_blocks: tuple[KvBlockId, ...]
    zeroized_block_count: int
    eviction_count: int
    paging_count: int
    deterministic_seed: int
    state_digest_sha256: str
    enforced_invariants: tuple[str, ...] = SOFTSPACE2_INVARIANTS
    active_mitigations: tuple[str, ...] = SOFTSPACE2_THREAT_MITIGATIONS


@runtime_checkable
class KvLifecycleController(Protocol):
    """Protocolo canônico dos módulos Softspace² M1, M1b e M2."""

    def state(self) -> KvLifecycleState:
        """Retorna o snapshot imutável do estado atual do ciclo de vida KV."""
        ...

    def allocate_block(
        self,
        block_id: KvBlockId,
        *,
        payload: bytes,
        security_context: RetrievalSecurityContextBinding,
        clearance_level: ClearanceLevel = ClearanceLevel.INTERNAL,
        pinned: bool = False,
    ) -> KvBlockRecord:
        """Aloca um bloco KV no tier `HOT`, acionando paging/eviction determinístico se necessário."""
        ...

    def access_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        """Registra acesso a um bloco KV ativo após validação fail-closed de tenant e época."""
        ...

    def promote_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        """Promove um bloco de `WARM_PAGED` para `HOT` preservando os tetos decimais."""
        ...

    def page_out_deterministic(self, required_bytes: int) -> tuple[EvictionDecision, ...]:
        """Executa paging/eviction determinístico governado por seed fixa para liberar `required_bytes`."""
        ...

    def switch_tenant(
        self,
        new_security_context: RetrievalSecurityContextBinding,
    ) -> TenantSwitchReceipt:
        """Alterna o tenant ativo, incrementa a época e zera/invalida todos os blocos anteriores."""
        ...

    def authorize_retrieval_for_kv(
        self,
        candidates: Sequence[RetrievalChunkBinding],
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> RetrievalAuthorizationReport:
        """Aplica filtragem row-level fail-closed acoplada a `RetrievalSecurityContext`."""
        ...

    def verify_invariants(self) -> InvariantVerificationReport:
        """Verifica em tempo de execução os invariantes `SS-I1..SS-I8` e mitigações `TM-01..TM-08`."""
        ...


class Softspace2KvLifecycleController:
    """Implementação canônica de `KvLifecycleController` (stub de interface no Commit 1)."""

    def __init__(
        self,
        *,
        phase0_gate: Phase0ClosureGate,
        budget: DecimalMemoryBudget,
        initial_security_context: RetrievalSecurityContextBinding,
        serving_binding: LocalServingContractBinding,
        deterministic_seed: int,
    ) -> None:
        raise NotImplementedError("Softspace2KvLifecycleController ainda não implementado")

    def state(self) -> KvLifecycleState:
        raise NotImplementedError

    def allocate_block(
        self,
        block_id: KvBlockId,
        *,
        payload: bytes,
        security_context: RetrievalSecurityContextBinding,
        clearance_level: ClearanceLevel = ClearanceLevel.INTERNAL,
        pinned: bool = False,
    ) -> KvBlockRecord:
        raise NotImplementedError

    def access_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        raise NotImplementedError

    def promote_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        raise NotImplementedError

    def page_out_deterministic(self, required_bytes: int) -> tuple[EvictionDecision, ...]:
        raise NotImplementedError

    def switch_tenant(
        self,
        new_security_context: RetrievalSecurityContextBinding,
    ) -> TenantSwitchReceipt:
        raise NotImplementedError

    def authorize_retrieval_for_kv(
        self,
        candidates: Sequence[RetrievalChunkBinding],
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> RetrievalAuthorizationReport:
        raise NotImplementedError

    def verify_invariants(self) -> InvariantVerificationReport:
        raise NotImplementedError


__all__ = [
    "BYTES_PER_DECIMAL_GB",
    "ChunkRejectionReason",
    "ClearanceLevel",
    "DecimalMemoryBudget",
    "EvictionDecision",
    "InvariantVerificationReport",
    "KvBlockId",
    "KvBlockRecord",
    "KvLifecycleController",
    "KvLifecycleError",
    "KvLifecycleState",
    "KvTier",
    "LocalServingContractBinding",
    "MIN_27B_4BIT_BYTES",
    "MIN_27B_4BIT_DECIMAL_GB",
    "PHASE0_OPEN_DECISIONS",
    "Phase0ClosureGate",
    "RetrievalAuthorizationReport",
    "RetrievalChunkBinding",
    "RetrievalRejectionAudit",
    "RetrievalSecurityContextBinding",
    "SOFTSPACE2_INVARIANTS",
    "SOFTSPACE2_THREAT_MITIGATIONS",
    "SUPPORTED_SERVING_BACKENDS",
    "Softspace2KvLifecycleController",
    "TenantIsolationEpoch",
    "TenantSwitchReceipt",
]
