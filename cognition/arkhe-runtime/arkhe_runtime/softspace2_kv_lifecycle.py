"""Contratos executáveis dos módulos Softspace² M1, M1b e M2 para ciclo de vida de KV cache.

Este módulo define e implementa os contratos fail-closed para:
- **M1:** ciclo de vida de blocos KV (`HOT`, `WARM_PAGED`, `EVICTED`, `ZEROIZED`) sob
  orçamento exato em **GB decimais** (`10^9` bytes, piso `13.5` GB decimais para `27b-4bit`);
- **M1b:** paging e eviction determinísticos governados por seed fixa;
- **M2:** isolamento multi-tenant com zeragem/invalidação na troca de tenant, acoplado
  ao contrato `RetrievalSecurityContext` de `cognition/arkhe-rag/src/retrieval.rs` (PR #1664)
  e ao contrato de serving local de `apps/arkhe-ask/src/providers/local_serving.rs`.

Nenhuma implementação paralela de servidor de inferência ou índice RAG é introduzida aqui.
Todo digest JSON estruturado emitido por este módulo segue a disciplina canônica
`UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`) delegada a `arkhe_runtime.experiment_contract`
com rejeição fail-closed de valores não finitos (`NaN`/`Inf`) e colisões de chave após NFC.
"""

from __future__ import annotations

import hashlib
import heapq
import math
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum, IntEnum
from typing import Literal, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)
from arkhe_runtime.serving_optimization_contract import (
    ServingOptimizationContractError,
    ServingOptimizationProfile,
)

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
# Utilitários puros de validação, hashing e zeragem
# ---------------------------------------------------------------------------


def _is_non_empty_trimmed(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value == value.strip()


def _is_sha256_hex(value: object) -> bool:
    """Valida digest SHA-256 (regra F0.1): exatamente 64 hex ASCII minúsculos, sem whitespace interno."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _is_27b_4bit_profile(model_profile: str) -> bool:
    normalized = model_profile.lower().replace("-", "").replace("_", "").replace(" ", "")
    return "27b" in normalized and "4bit" in normalized


def _zeroize_buffer(buffer: bytearray) -> bool:
    """Sobrescreve o buffer de payload KV in-place com bytes `0x00` (`TM-02`)."""
    if buffer:
        buffer[:] = bytes(len(buffer))
    return all(byte == 0 for byte in buffer)


def _canonical_sha256(payload: object) -> str:
    """Computa SHA-256 canônico sob disciplina `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    try:
        return sha256_jcs_canonical(payload)
    except ExperimentContractError as exc:
        raise KvLifecycleError(
            f"Canonicalização UTF-8 -> NFC -> RFC 8785 JCS rejeitada: {exc}",
            invariant="F0-I03",
            mitigation="TM-04",
        ) from exc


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
        if not _is_sha256_hex(self.closure_manifest_sha256):
            raise KvLifecycleError(
                "closure_manifest_sha256 inválido: esperado digest SHA-256 de 64 hex",
                invariant="SS-I1",
                mitigation="TM-08",
            )
        missing = [od for od in PHASE0_OPEN_DECISIONS if od not in self.closed_decisions]
        if missing:
            raise KvLifecycleError(
                f"Phase 0 incompleta; decisões abertas bloqueiam ativação de M1/M1b/M2: {', '.join(missing)}",
                invariant="SS-I1",
                mitigation="TM-08",
            )


@dataclass(frozen=True)
class RetrievalSecurityContextBinding:
    """Acoplamento contratual ao `RetrievalSecurityContext` de `cognition/arkhe-rag/src/retrieval.rs`."""

    tenant_id: str
    principal_roles: frozenset[str]
    clearance_level: ClearanceLevel

    def validate(self) -> None:
        """Valida invariantes estruturais de tenant e papéis em modo fail-closed."""
        if not _is_non_empty_trimmed(self.tenant_id):
            raise KvLifecycleError(
                "tenant_id obrigatório e sem espaços nas extremidades",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        if not isinstance(self.clearance_level, ClearanceLevel):
            raise KvLifecycleError(
                "clearance_level inválido para RetrievalSecurityContext",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        for role in self.principal_roles:
            if not _is_non_empty_trimmed(role):
                raise KvLifecycleError(
                    "principal_roles não pode conter papéis vazios ou com espaços",
                    invariant="SS-I7",
                    mitigation="TM-06",
                )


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
    optimization_profile: ServingOptimizationProfile | None = None

    def validate(self) -> None:
        """Valida pinagem de `model_digest`, limites de contexto e `optimization_profile` em modo fail-closed."""
        if self.backend not in SUPPORTED_SERVING_BACKENDS:
            raise KvLifecycleError(
                f"backend de serving não suportado: {self.backend!r}",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if not _is_non_empty_trimmed(self.model_id):
            raise KvLifecycleError(
                "model_id obrigatório e sem espaços nas extremidades",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if not _is_non_empty_trimmed(self.model_profile):
            raise KvLifecycleError(
                "model_profile obrigatório e sem espaços nas extremidades",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if not _is_non_empty_trimmed(self.model_digest):
            raise KvLifecycleError(
                "model_digest/snapshot_id fixado é obrigatório em local_serving.rs",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if (
            isinstance(self.context_tokens, bool)
            or isinstance(self.max_output_tokens, bool)
            or self.context_tokens <= 0
            or self.max_output_tokens <= 0
            or self.max_output_tokens > self.context_tokens
        ):
            raise KvLifecycleError(
                "context_tokens e max_output_tokens devem ser positivos com max_output_tokens <= context_tokens",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if self.optimization_profile is not None:
            if not isinstance(self.optimization_profile, ServingOptimizationProfile):
                raise KvLifecycleError(
                    "optimization_profile deve ser instância de ServingOptimizationProfile",
                    invariant="SS-I8",
                    mitigation="TM-07",
                )
            try:
                self.optimization_profile.validate(
                    context_tokens=self.context_tokens,
                    backend=self.backend,
                )
            except ServingOptimizationContractError as exc:
                raise KvLifecycleError(
                    f"optimization_profile inválido: {exc}",
                    invariant="SS-I8",
                    mitigation="TM-07",
                ) from exc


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
        if not _is_non_empty_trimmed(self.block_id):
            raise KvLifecycleError(
                "block_id obrigatório e sem espaços nas extremidades",
                invariant="SS-I3",
                mitigation="TM-01",
            )
        if not _is_non_empty_trimmed(self.tenant_id):
            raise KvLifecycleError(
                "tenant_id do KvBlockId obrigatório e sem espaços nas extremidades",
                invariant="SS-I5",
                mitigation="TM-01",
            )
        if isinstance(self.epoch, bool) or self.epoch < 1:
            raise KvLifecycleError(
                "epoch do KvBlockId deve ser inteiro >= 1",
                invariant="SS-I5",
                mitigation="TM-05",
            )
        if isinstance(self.layer_index, bool) or self.layer_index < 0:
            raise KvLifecycleError(
                "layer_index do KvBlockId deve ser inteiro >= 0",
                invariant="SS-I3",
                mitigation="TM-01",
            )
        if isinstance(self.sequence_slot, bool) or self.sequence_slot < 0:
            raise KvLifecycleError(
                "sequence_slot do KvBlockId deve ser inteiro >= 0",
                invariant="SS-I3",
                mitigation="TM-01",
            )
        if not _is_sha256_hex(self.content_digest):
            raise KvLifecycleError(
                "content_digest do KvBlockId deve ser SHA-256 hexadecimal de 64 caracteres",
                invariant="SS-I3",
                mitigation="TM-01",
            )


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
        if not _is_non_empty_trimmed(self.model_profile):
            raise KvLifecycleError(
                "model_profile obrigatório no orçamento decimal",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        decimal_fields = (
            ("total_decimal_gb", self.total_decimal_gb),
            ("weights_decimal_gb", self.weights_decimal_gb),
            ("hot_tier_decimal_gb", self.hot_tier_decimal_gb),
            ("warm_tier_decimal_gb", self.warm_tier_decimal_gb),
        )
        for field_name, value in decimal_fields:
            if not isinstance(value, Decimal) or not value.is_finite():
                raise KvLifecycleError(
                    f"{field_name} deve ser Decimal finito (float/GiB rejeitado para evitar drift)",
                    invariant="SS-I2",
                    mitigation="TM-03",
                )

        if self.total_decimal_gb <= Decimal("0"):
            raise KvLifecycleError(
                "total_decimal_gb deve ser estritamente positivo",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if self.weights_decimal_gb < Decimal("0"):
            raise KvLifecycleError(
                "weights_decimal_gb não pode ser negativo",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if self.hot_tier_decimal_gb <= Decimal("0") or self.hot_tier_cap_bytes <= 0:
            raise KvLifecycleError(
                "hot_tier_decimal_gb deve reservar ao menos 1 byte decimal",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if self.warm_tier_decimal_gb < Decimal("0") or self.warm_tier_cap_bytes < 0:
            raise KvLifecycleError(
                "warm_tier_decimal_gb não pode ser negativo",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        allocated_gb = (
            self.weights_decimal_gb + self.hot_tier_decimal_gb + self.warm_tier_decimal_gb
        )
        if allocated_gb > self.total_decimal_gb:
            raise KvLifecycleError(
                f"soma dos partitions ({allocated_gb} GB) excede total_decimal_gb ({self.total_decimal_gb} GB)",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        if (
            _is_27b_4bit_profile(self.model_profile)
            and self.total_decimal_gb < MIN_27B_4BIT_DECIMAL_GB
        ):
            raise KvLifecycleError(
                f"orçamento decimal {self.total_decimal_gb} GB abaixo do piso obrigatório "
                f"de {MIN_27B_4BIT_DECIMAL_GB} GB decimais ({MIN_27B_4BIT_BYTES} bytes) para perfil 27B 4-bit",
                invariant="SS-I2",
                mitigation="TM-03",
            )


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


# ---------------------------------------------------------------------------
# Implementação executável Softspace² M1, M1b e M2 (Commit 2)
# ---------------------------------------------------------------------------


@dataclass
class _ManagedKvEntry:
    """Entrada interna mutável que mantém o buffer de payload KV para zeragem in-place."""

    record: KvBlockRecord
    buffer: bytearray
    tiebreak_digest: str


class Softspace2KvLifecycleController:
    """Controlador determinístico e fail-closed de ciclo de vida KV Softspace² (M1, M1b e M2)."""

    def __init__(
        self,
        *,
        phase0_gate: Phase0ClosureGate,
        budget: DecimalMemoryBudget,
        initial_security_context: RetrievalSecurityContextBinding,
        serving_binding: LocalServingContractBinding,
        deterministic_seed: int,
    ) -> None:
        if isinstance(deterministic_seed, bool) or not isinstance(deterministic_seed, int):
            raise KvLifecycleError(
                "deterministic_seed deve ser inteiro determinístico",
                invariant="SS-I4",
                mitigation="TM-04",
            )

        # SS-I1 / TM-08: pré-condição de fechamento da Phase 0 (OD-01..OD-25)
        phase0_gate.validate()
        # SS-I2 / TM-03: orçamento decimal exato (piso 13.5 GB para 27b-4bit)
        budget.validate()
        # SS-I7 / TM-06: contexto de segurança RAG válido
        initial_security_context.validate()
        # SS-I8 / TM-07: contrato de serving local válido e pinado
        serving_binding.validate()

        if serving_binding.model_profile != budget.model_profile:
            raise KvLifecycleError(
                f"model_profile divergente entre budget ({budget.model_profile!r}) "
                f"e serving_binding ({serving_binding.model_profile!r})",
                invariant="SS-I8",
                mitigation="TM-07",
            )

        self._phase0_gate = phase0_gate
        self._budget = budget
        self._serving_binding = serving_binding
        self._deterministic_seed = deterministic_seed
        self._tick: int = 0
        self._hot_entries: dict[str, _ManagedKvEntry] = {}
        self._warm_entries: dict[str, _ManagedKvEntry] = {}
        self._hot_bytes_total: int = 0
        self._warm_bytes_total: int = 0
        self._unpinned_hot_bytes_total: int = 0
        self._pinned_warm_bytes_total: int = 0
        self._hot_victim_heap: list[tuple[int, str, str]] = []
        self._warm_victim_heap: list[tuple[int, str, str]] = []
        self._zeroized_block_keys: set[tuple[str, str, int]] = set()
        self._zeroized_block_count: int = 0
        self._eviction_count: int = 0
        self._paging_count: int = 0
        self._all_zeroizations_verified: bool = True

        self._active_epoch = self._build_epoch(
            epoch=1,
            security_context=initial_security_context,
        )

    def _build_epoch(
        self,
        *,
        epoch: int,
        security_context: RetrievalSecurityContextBinding,
    ) -> TenantIsolationEpoch:
        nonce = _canonical_sha256(
            {
                "seed": self._deterministic_seed,
                "tenant_id": security_context.tenant_id,
                "epoch": epoch,
                "model_digest": self._serving_binding.model_digest,
                "phase0_manifest": self._phase0_gate.closure_manifest_sha256,
            }
        )
        return TenantIsolationEpoch(
            tenant_id=security_context.tenant_id,
            epoch=epoch,
            security_context=security_context,
            serving_binding=self._serving_binding,
            epoch_nonce_sha256=nonce,
        )

    def _next_tick(self) -> int:
        self._tick += 1
        return self._tick

    def _tiebreak_digest(self, block_id: str) -> str:
        return hashlib.sha256(f"{self._deterministic_seed}:{block_id}".encode()).hexdigest()

    def _compact_hot_victim_heap(self) -> None:
        rebuilt = [
            (entry.record.last_access_tick, entry.tiebreak_digest, key)
            for key, entry in self._hot_entries.items()
            if not entry.record.pinned
        ]
        heapq.heapify(rebuilt)
        self._hot_victim_heap = rebuilt

    def _compact_warm_victim_heap(self) -> None:
        rebuilt = [
            (entry.record.last_access_tick, entry.tiebreak_digest, key)
            for key, entry in self._warm_entries.items()
            if not entry.record.pinned
        ]
        heapq.heapify(rebuilt)
        self._warm_victim_heap = rebuilt

    def _push_hot_victim(self, key: str, entry: _ManagedKvEntry) -> None:
        if entry.record.pinned:
            return
        heapq.heappush(
            self._hot_victim_heap,
            (entry.record.last_access_tick, entry.tiebreak_digest, key),
        )
        if len(self._hot_victim_heap) > 4 * len(self._hot_entries):
            self._compact_hot_victim_heap()

    def _push_warm_victim(self, key: str, entry: _ManagedKvEntry) -> None:
        if entry.record.pinned:
            return
        heapq.heappush(
            self._warm_victim_heap,
            (entry.record.last_access_tick, entry.tiebreak_digest, key),
        )
        if len(self._warm_victim_heap) > 4 * len(self._warm_entries):
            self._compact_warm_victim_heap()

    def _pop_valid_victim(
        self,
        pool: dict[str, _ManagedKvEntry],
        heap: list[tuple[int, str, str]],
        *,
        excluded_keys: set[str] | None = None,
    ) -> tuple[int, str, str, _ManagedKvEntry]:
        while heap:
            tick, tiebreak, key = heapq.heappop(heap)
            if excluded_keys is not None and key in excluded_keys:
                continue
            entry = pool.get(key)
            if entry is None or entry.record.pinned:
                continue
            if entry.record.last_access_tick != tick:
                continue
            return tick, tiebreak, key, entry
        raise KvLifecycleError(
            "nenhum bloco elegível para paging/eviction (todos estão pinned)",
            invariant="SS-I2",
            mitigation="TM-03",
        )

    def _assert_active_security_context(
        self,
        security_context: RetrievalSecurityContextBinding,
    ) -> None:
        security_context.validate()
        active_ctx = self._active_epoch.security_context
        if security_context.tenant_id != active_ctx.tenant_id:
            raise KvLifecycleError(
                f"acesso cross-tenant bloqueado: contexto {security_context.tenant_id!r} "
                f"!= tenant ativo {active_ctx.tenant_id!r}",
                invariant="SS-I6",
                mitigation="TM-01",
            )
        if (
            security_context.clearance_level != active_ctx.clearance_level
            or security_context.principal_roles != active_ctx.principal_roles
        ):
            raise KvLifecycleError(
                "contexto de segurança divergente da época ativa; execute switch_tenant",
                invariant="SS-I7",
                mitigation="TM-06",
            )

    def _assert_block_belongs_to_active_epoch(self, block_id: KvBlockId) -> None:
        block_id.validate()
        if block_id.tenant_id != self._active_epoch.tenant_id:
            raise KvLifecycleError(
                f"reuso cross-tenant de bloco KV bloqueado: bloco {block_id.block_id!r} "
                f"pertence a {block_id.tenant_id!r}, ativo={self._active_epoch.tenant_id!r}",
                invariant="SS-I5",
                mitigation="TM-01",
            )
        if block_id.epoch != self._active_epoch.epoch:
            raise KvLifecycleError(
                f"replay de época obsoleta bloqueado: bloco {block_id.block_id!r} "
                f"usa época {block_id.epoch}, época ativa={self._active_epoch.epoch}",
                invariant="SS-I6",
                mitigation="TM-05",
            )

    def _zeroize_entry(self, entry: _ManagedKvEntry) -> bool:
        cleared = _zeroize_buffer(entry.buffer)
        if not cleared:
            self._all_zeroizations_verified = False
        blk = entry.record.block_id
        self._zeroized_block_keys.add((blk.block_id, blk.tenant_id, blk.epoch))
        self._zeroized_block_count += 1
        return cleared

    def _evict_warm_for_bytes(self, required_bytes: int) -> list[EvictionDecision]:
        if self._pinned_warm_bytes_total + required_bytes > self._budget.warm_tier_cap_bytes:
            raise KvLifecycleError(
                "capacidade WARM_PAGED insuficiente para comportar o bloco selecionado",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        decisions: list[EvictionDecision] = []
        while self._warm_bytes_total + required_bytes > self._budget.warm_tier_cap_bytes:
            if not self._warm_entries:
                raise KvLifecycleError(
                    "capacidade WARM_PAGED insuficiente para comportar o bloco selecionado",
                    invariant="SS-I2",
                    mitigation="TM-03",
                )
            _, tiebreak, victim_key, victim_entry = self._pop_valid_victim(
                self._warm_entries,
                self._warm_victim_heap,
            )
            del self._warm_entries[victim_key]
            self._warm_bytes_total -= victim_entry.record.size_bytes
            cleared = self._zeroize_entry(victim_entry)
            self._eviction_count += 1
            decisions.append(
                EvictionDecision(
                    block_id=victim_entry.record.block_id,
                    from_tier=KvTier.WARM_PAGED,
                    to_tier=KvTier.ZEROIZED,
                    freed_bytes=victim_entry.record.size_bytes,
                    tiebreak_digest=tiebreak,
                    zeroized=cleared,
                )
            )
        if len(self._warm_victim_heap) > 4 * len(self._warm_entries):
            self._compact_warm_victim_heap()
        return decisions

    def _compute_state_digest(
        self,
        *,
        hot_blocks: tuple[KvBlockId, ...],
        warm_blocks: tuple[KvBlockId, ...],
        hot_bytes: int,
        warm_bytes: int,
    ) -> str:
        return _canonical_sha256(
            {
                "phase0_manifest": self._phase0_gate.closure_manifest_sha256,
                "tenant_id": self._active_epoch.tenant_id,
                "epoch": self._active_epoch.epoch,
                "epoch_nonce": self._active_epoch.epoch_nonce_sha256,
                "seed": self._deterministic_seed,
                "hot_bytes": hot_bytes,
                "warm_bytes": warm_bytes,
                "hot_blocks": [
                    (
                        b.block_id,
                        b.tenant_id,
                        b.epoch,
                        b.layer_index,
                        b.sequence_slot,
                        b.content_digest,
                    )
                    for b in hot_blocks
                ],
                "warm_blocks": [
                    (
                        b.block_id,
                        b.tenant_id,
                        b.epoch,
                        b.layer_index,
                        b.sequence_slot,
                        b.content_digest,
                    )
                    for b in warm_blocks
                ],
                "zeroized_block_count": self._zeroized_block_count,
                "eviction_count": self._eviction_count,
                "paging_count": self._paging_count,
            }
        )

    def state(self) -> KvLifecycleState:
        hot_blocks = tuple(
            entry.record.block_id
            for entry in sorted(
                self._hot_entries.values(),
                key=lambda e: (e.record.block_id.block_id, e.record.block_id.sequence_slot),
            )
        )
        warm_blocks = tuple(
            entry.record.block_id
            for entry in sorted(
                self._warm_entries.values(),
                key=lambda e: (e.record.block_id.block_id, e.record.block_id.sequence_slot),
            )
        )
        hot_bytes = self._hot_bytes_total
        warm_bytes = self._warm_bytes_total
        digest = self._compute_state_digest(
            hot_blocks=hot_blocks,
            warm_blocks=warm_blocks,
            hot_bytes=hot_bytes,
            warm_bytes=warm_bytes,
        )
        return KvLifecycleState(
            phase0_closed=True,
            active_epoch=self._active_epoch,
            budget=self._budget,
            hot_bytes=hot_bytes,
            warm_bytes=warm_bytes,
            hot_blocks=hot_blocks,
            warm_blocks=warm_blocks,
            zeroized_block_count=self._zeroized_block_count,
            eviction_count=self._eviction_count,
            paging_count=self._paging_count,
            deterministic_seed=self._deterministic_seed,
            state_digest_sha256=digest,
        )

    def allocate_block(
        self,
        block_id: KvBlockId,
        *,
        payload: bytes,
        security_context: RetrievalSecurityContextBinding,
        clearance_level: ClearanceLevel = ClearanceLevel.INTERNAL,
        pinned: bool = False,
    ) -> KvBlockRecord:
        self._assert_active_security_context(security_context)
        self._assert_block_belongs_to_active_epoch(block_id)

        if not isinstance(clearance_level, ClearanceLevel):
            raise KvLifecycleError(
                "clearance_level inválido para bloco KV",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        if clearance_level > security_context.clearance_level:
            raise KvLifecycleError(
                f"clearance do bloco ({clearance_level.name}) excede clearance do principal "
                f"({security_context.clearance_level.name})",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise KvLifecycleError(
                "payload KV deve ser não vazio",
                invariant="SS-I3",
                mitigation="TM-01",
            )
        size_bytes = len(payload)
        if size_bytes > self._budget.hot_tier_cap_bytes:
            raise KvLifecycleError(
                f"bloco KV ({size_bytes} B) excede capacidade HOT ({self._budget.hot_tier_cap_bytes} B)",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        payload_sha256 = hashlib.sha256(payload).hexdigest()
        if payload_sha256 != block_id.content_digest:
            raise KvLifecycleError(
                "content_digest do KvBlockId diverge do SHA-256 do payload",
                invariant="SS-I3",
                mitigation="TM-01",
            )

        block_key = block_id.block_id
        zeroized_tuple = (block_id.block_id, block_id.tenant_id, block_id.epoch)
        if (
            block_key in self._hot_entries
            or block_key in self._warm_entries
            or zeroized_tuple in self._zeroized_block_keys
        ):
            raise KvLifecycleError(
                f"bloco KV {block_key!r} já existe ou foi zerado nesta época",
                invariant="SS-I3",
                mitigation="TM-05",
            )

        overflow = (self._hot_bytes_total + size_bytes) - self._budget.hot_tier_cap_bytes
        if overflow > 0:
            self.page_out_deterministic(overflow)

        record = KvBlockRecord(
            block_id=block_id,
            tier=KvTier.HOT,
            size_bytes=size_bytes,
            clearance_level=clearance_level,
            pinned=pinned,
            last_access_tick=self._next_tick(),
            payload_sha256=payload_sha256,
        )
        entry = _ManagedKvEntry(
            record=record,
            buffer=bytearray(payload),
            tiebreak_digest=self._tiebreak_digest(block_key),
        )
        self._hot_entries[block_key] = entry
        self._hot_bytes_total += size_bytes
        if not pinned:
            self._unpinned_hot_bytes_total += size_bytes
            self._push_hot_victim(block_key, entry)
        return record

    def _assert_entry_integrity(self, entry: _ManagedKvEntry) -> None:
        actual_sha256 = hashlib.sha256(entry.buffer).hexdigest()
        if actual_sha256 != entry.record.payload_sha256:
            raise KvLifecycleError(
                f"adulteração detectada no payload KV {entry.record.block_id.block_id!r} "
                "(divergência SHA-256)",
                invariant="SS-I3",
                mitigation="TM-05",
            )

    def access_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        self._assert_active_security_context(security_context)
        self._assert_block_belongs_to_active_epoch(block_id)

        block_key = block_id.block_id
        entry = self._hot_entries.get(block_key) or self._warm_entries.get(block_key)
        if entry is None or entry.record.block_id != block_id:
            raise KvLifecycleError(
                f"bloco KV {block_key!r} inexistente, evictado ou zerado na época ativa",
                invariant="SS-I3",
                mitigation="TM-05",
            )
        if entry.record.clearance_level > security_context.clearance_level:
            raise KvLifecycleError(
                "clearance insuficiente para leitura do bloco KV",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        self._assert_entry_integrity(entry)

        updated = KvBlockRecord(
            block_id=entry.record.block_id,
            tier=entry.record.tier,
            size_bytes=entry.record.size_bytes,
            clearance_level=entry.record.clearance_level,
            pinned=entry.record.pinned,
            last_access_tick=self._next_tick(),
            payload_sha256=entry.record.payload_sha256,
        )
        entry.record = updated
        if not updated.pinned:
            if updated.tier is KvTier.HOT:
                self._push_hot_victim(block_key, entry)
            else:
                self._push_warm_victim(block_key, entry)
        return updated

    def promote_block(
        self,
        block_id: KvBlockId,
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> KvBlockRecord:
        self._assert_active_security_context(security_context)
        self._assert_block_belongs_to_active_epoch(block_id)

        block_key = block_id.block_id
        if block_key in self._hot_entries:
            return self.access_block(block_id, security_context=security_context)

        entry = self._warm_entries.get(block_key)
        if entry is None or entry.record.block_id != block_id:
            raise KvLifecycleError(
                f"não é possível promover bloco KV {block_key!r}: ausente de WARM_PAGED ou já zerado",
                invariant="SS-I3",
                mitigation="TM-05",
            )
        if entry.record.clearance_level > security_context.clearance_level:
            raise KvLifecycleError(
                "clearance insuficiente para promover bloco KV",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        self._assert_entry_integrity(entry)

        size_bytes = entry.record.size_bytes
        if size_bytes > self._budget.hot_tier_cap_bytes:
            raise KvLifecycleError(
                f"bloco KV ({size_bytes} B) excede capacidade HOT ({self._budget.hot_tier_cap_bytes} B)",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        overflow = (self._hot_bytes_total + size_bytes) - self._budget.hot_tier_cap_bytes
        if overflow > self._unpinned_hot_bytes_total:
            raise KvLifecycleError(
                "nenhum bloco elegível para paging/eviction (todos estão pinned)",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        # Remove temporariamente de WARM_PAGED para impedir auto-eviction durante o paging de HOT.
        del self._warm_entries[block_key]
        self._warm_bytes_total -= size_bytes
        if entry.record.pinned:
            self._pinned_warm_bytes_total -= size_bytes
        try:
            if overflow > 0:
                self.page_out_deterministic(overflow)
        except Exception:
            self._warm_entries[block_key] = entry
            self._warm_bytes_total += size_bytes
            if entry.record.pinned:
                self._pinned_warm_bytes_total += size_bytes
            raise

        promoted = KvBlockRecord(
            block_id=entry.record.block_id,
            tier=KvTier.HOT,
            size_bytes=size_bytes,
            clearance_level=entry.record.clearance_level,
            pinned=entry.record.pinned,
            last_access_tick=self._next_tick(),
            payload_sha256=entry.record.payload_sha256,
        )
        entry.record = promoted
        self._hot_entries[block_key] = entry
        self._hot_bytes_total += size_bytes
        if not promoted.pinned:
            self._unpinned_hot_bytes_total += size_bytes
            self._push_hot_victim(block_key, entry)
        return promoted

    def page_out_deterministic(self, required_bytes: int) -> tuple[EvictionDecision, ...]:
        if isinstance(required_bytes, bool) or required_bytes < 0:
            raise KvLifecycleError(
                "required_bytes deve ser inteiro >= 0",
                invariant="SS-I4",
                mitigation="TM-04",
            )
        if required_bytes == 0:
            return ()

        # Pré-validação atômica O(1): impede qualquer mutação parcial ou zeragem de WARM sob falha.
        if required_bytes > self._unpinned_hot_bytes_total:
            raise KvLifecycleError(
                "nenhum bloco elegível para paging/eviction (todos estão pinned)",
                invariant="SS-I2",
                mitigation="TM-03",
            )

        # Fase de planejamento sem mutação de estado: seleciona vítimas HOT e valida suficiência WARM.
        planned_victims: list[tuple[int, str, str, _ManagedKvEntry]] = []
        planned_keys: set[str] = set()
        planned_freed_bytes = 0
        try:
            while planned_freed_bytes < required_bytes:
                tick, tiebreak, victim_key, victim_entry = self._pop_valid_victim(
                    self._hot_entries,
                    self._hot_victim_heap,
                    excluded_keys=planned_keys,
                )
                size_bytes = victim_entry.record.size_bytes
                planned_victims.append((tick, tiebreak, victim_key, victim_entry))
                planned_keys.add(victim_key)
                if (
                    size_bytes <= self._budget.warm_tier_cap_bytes
                    and self._pinned_warm_bytes_total + size_bytes
                    > self._budget.warm_tier_cap_bytes
                ):
                    raise KvLifecycleError(
                        "capacidade WARM_PAGED insuficiente para comportar o bloco selecionado",
                        invariant="SS-I2",
                        mitigation="TM-03",
                    )
                planned_freed_bytes += size_bytes
        except Exception:
            for tick, tiebreak, victim_key, _ in planned_victims:
                heapq.heappush(self._hot_victim_heap, (tick, tiebreak, victim_key))
            raise

        # Fase de commit atômica: após a pré-validação, todas as transições são garantidas.
        decisions: list[EvictionDecision] = []
        for _, tiebreak, victim_key, victim_entry in planned_victims:
            del self._hot_entries[victim_key]
            size_bytes = victim_entry.record.size_bytes
            self._hot_bytes_total -= size_bytes
            self._unpinned_hot_bytes_total -= size_bytes

            if size_bytes <= self._budget.warm_tier_cap_bytes:
                decisions.extend(self._evict_warm_for_bytes(size_bytes))
                paged_record = KvBlockRecord(
                    block_id=victim_entry.record.block_id,
                    tier=KvTier.WARM_PAGED,
                    size_bytes=size_bytes,
                    clearance_level=victim_entry.record.clearance_level,
                    pinned=victim_entry.record.pinned,
                    last_access_tick=victim_entry.record.last_access_tick,
                    payload_sha256=victim_entry.record.payload_sha256,
                )
                victim_entry.record = paged_record
                self._warm_entries[victim_key] = victim_entry
                self._warm_bytes_total += size_bytes
                self._push_warm_victim(victim_key, victim_entry)
                self._paging_count += 1
                decisions.append(
                    EvictionDecision(
                        block_id=paged_record.block_id,
                        from_tier=KvTier.HOT,
                        to_tier=KvTier.WARM_PAGED,
                        freed_bytes=size_bytes,
                        tiebreak_digest=tiebreak,
                        zeroized=False,
                    )
                )
            else:
                cleared = self._zeroize_entry(victim_entry)
                self._eviction_count += 1
                decisions.append(
                    EvictionDecision(
                        block_id=victim_entry.record.block_id,
                        from_tier=KvTier.HOT,
                        to_tier=KvTier.ZEROIZED,
                        freed_bytes=size_bytes,
                        tiebreak_digest=tiebreak,
                        zeroized=cleared,
                    )
                )

        if len(self._hot_victim_heap) > 4 * len(self._hot_entries):
            self._compact_hot_victim_heap()
        return tuple(decisions)

    def switch_tenant(
        self,
        new_security_context: RetrievalSecurityContextBinding,
    ) -> TenantSwitchReceipt:
        new_security_context.validate()

        previous_epoch = self._active_epoch
        all_entries = sorted(
            [*self._hot_entries.values(), *self._warm_entries.values()],
            key=lambda e: (e.record.block_id.block_id, e.record.block_id.sequence_slot),
        )

        invalidated_blocks: list[KvBlockId] = []
        zeroized_bytes = 0
        all_buffers_zeroized = True
        for entry in all_entries:
            cleared = self._zeroize_entry(entry)
            all_buffers_zeroized = all_buffers_zeroized and cleared
            invalidated_blocks.append(entry.record.block_id)
            zeroized_bytes += entry.record.size_bytes

        self._hot_entries.clear()
        self._warm_entries.clear()
        self._hot_victim_heap.clear()
        self._warm_victim_heap.clear()
        self._hot_bytes_total = 0
        self._warm_bytes_total = 0
        self._unpinned_hot_bytes_total = 0
        self._pinned_warm_bytes_total = 0

        next_epoch = self._build_epoch(
            epoch=previous_epoch.epoch + 1,
            security_context=new_security_context,
        )
        self._active_epoch = next_epoch

        receipt_sha256 = _canonical_sha256(
            {
                "previous_tenant_id": previous_epoch.tenant_id,
                "previous_epoch": previous_epoch.epoch,
                "new_tenant_id": next_epoch.tenant_id,
                "new_epoch": next_epoch.epoch,
                "invalidated_block_ids": [b.block_id for b in invalidated_blocks],
                "zeroized_bytes": zeroized_bytes,
                "all_buffers_zeroized": all_buffers_zeroized,
            }
        )
        return TenantSwitchReceipt(
            previous_tenant_id=previous_epoch.tenant_id,
            previous_epoch=previous_epoch.epoch,
            new_tenant_id=next_epoch.tenant_id,
            new_epoch=next_epoch.epoch,
            invalidated_blocks=tuple(invalidated_blocks),
            zeroized_bytes=zeroized_bytes,
            all_buffers_zeroized=all_buffers_zeroized,
            receipt_sha256=receipt_sha256,
        )

    def authorize_retrieval_for_kv(
        self,
        candidates: Sequence[RetrievalChunkBinding],
        *,
        security_context: RetrievalSecurityContextBinding,
    ) -> RetrievalAuthorizationReport:
        """Filtra candidatos pós-recuperação em paridade exata com `cognition/arkhe-rag/src/retrieval.rs`."""
        self._assert_active_security_context(security_context)

        authorized: list[RetrievalChunkBinding] = []
        rejections: list[RetrievalRejectionAudit] = []

        for candidate in candidates:
            if not _is_non_empty_trimmed(candidate.chunk_id) or not math.isfinite(candidate.score):
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.INVALID_CHUNK_METADATA,
                    )
                )
                continue

            if candidate.tenant_id is None or not candidate.tenant_id.strip():
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.MISSING_TENANT_ID,
                    )
                )
                continue

            if (
                candidate.tenant_id != candidate.tenant_id.strip()
                or candidate.tenant_id != security_context.tenant_id
            ):
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.CROSS_TENANT_MISMATCH,
                    )
                )
                continue

            if candidate.clearance_level is None:
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.MISSING_CLEARANCE_LEVEL,
                    )
                )
                continue

            if not isinstance(candidate.clearance_level, ClearanceLevel):
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.INVALID_CHUNK_METADATA,
                    )
                )
                continue

            if candidate.clearance_level > security_context.clearance_level:
                rejections.append(
                    RetrievalRejectionAudit(
                        chunk_id=candidate.chunk_id,
                        reason=ChunkRejectionReason.INSUFFICIENT_CLEARANCE,
                    )
                )
                continue

            if candidate.allowed_roles:
                if any(not _is_non_empty_trimmed(role) for role in candidate.allowed_roles):
                    rejections.append(
                        RetrievalRejectionAudit(
                            chunk_id=candidate.chunk_id,
                            reason=ChunkRejectionReason.INVALID_CHUNK_METADATA,
                        )
                    )
                    continue
                if candidate.allowed_roles.isdisjoint(security_context.principal_roles):
                    rejections.append(
                        RetrievalRejectionAudit(
                            chunk_id=candidate.chunk_id,
                            reason=ChunkRejectionReason.INSUFFICIENT_ROLE,
                        )
                    )
                    continue

            authorized.append(candidate)

        return RetrievalAuthorizationReport(
            authorized=tuple(authorized),
            rejections=tuple(rejections),
        )

    def verify_invariants(self) -> InvariantVerificationReport:
        violations: list[str] = []

        # SS-I1: Phase 0 closure
        try:
            self._phase0_gate.validate()
        except KvLifecycleError as exc:
            violations.append(f"SS-I1: {exc}")

        # SS-I2: Decimal memory budget & runtime caps
        try:
            self._budget.validate()
        except KvLifecycleError as exc:
            violations.append(f"SS-I2: {exc}")
        hot_bytes = self._hot_bytes_total
        warm_bytes = self._warm_bytes_total
        if hot_bytes > self._budget.hot_tier_cap_bytes:
            violations.append(
                f"SS-I2: hot_bytes ({hot_bytes}) excede teto ({self._budget.hot_tier_cap_bytes})"
            )
        if warm_bytes > self._budget.warm_tier_cap_bytes:
            violations.append(
                f"SS-I2: warm_bytes ({warm_bytes}) excede teto ({self._budget.warm_tier_cap_bytes})"
            )
        if hot_bytes + warm_bytes > self._budget.kv_total_cap_bytes:
            violations.append("SS-I2: soma HOT+WARM excede kv_total_cap_bytes")

        # SS-I3: Valid tier states & disjointness
        overlap = set(self._hot_entries).intersection(self._warm_entries)
        if overlap:
            violations.append(f"SS-I3: blocos duplicados em HOT e WARM_PAGED: {sorted(overlap)}")
        measured_hot_bytes = 0
        measured_unpinned_hot_bytes = 0
        for entry in self._hot_entries.values():
            measured_hot_bytes += entry.record.size_bytes
            if not entry.record.pinned:
                measured_unpinned_hot_bytes += entry.record.size_bytes
            if entry.record.tier is not KvTier.HOT:
                violations.append(
                    f"SS-I3: bloco {entry.record.block_id.block_id} em HOT com tier {entry.record.tier}"
                )
            if hashlib.sha256(entry.buffer).hexdigest() != entry.record.payload_sha256:
                violations.append(
                    f"SS-I3: adulteração SHA-256 detectada no bloco {entry.record.block_id.block_id} (TM-05)"
                )
        measured_warm_bytes = 0
        measured_pinned_warm_bytes = 0
        for entry in self._warm_entries.values():
            measured_warm_bytes += entry.record.size_bytes
            if entry.record.pinned:
                measured_pinned_warm_bytes += entry.record.size_bytes
            if entry.record.tier is not KvTier.WARM_PAGED:
                violations.append(
                    f"SS-I3: bloco {entry.record.block_id.block_id} em WARM com tier {entry.record.tier}"
                )
            if hashlib.sha256(entry.buffer).hexdigest() != entry.record.payload_sha256:
                violations.append(
                    f"SS-I3: adulteração SHA-256 detectada no bloco {entry.record.block_id.block_id} (TM-05)"
                )
        if (
            measured_hot_bytes != self._hot_bytes_total
            or measured_warm_bytes != self._warm_bytes_total
            or measured_unpinned_hot_bytes != self._unpinned_hot_bytes_total
            or measured_pinned_warm_bytes != self._pinned_warm_bytes_total
        ):
            violations.append("SS-I2: divergência nos contadores incrementais de bytes HOT/WARM")

        # SS-I4: Deterministic seed integrity
        if isinstance(self._deterministic_seed, bool) or not isinstance(
            self._deterministic_seed, int
        ):
            violations.append("SS-I4: deterministic_seed inválido")

        # SS-I5 & SS-I6: Single-tenant epoch ownership & verified zeroization
        for entry in (*self._hot_entries.values(), *self._warm_entries.values()):
            blk = entry.record.block_id
            if blk.tenant_id != self._active_epoch.tenant_id:
                violations.append(
                    f"SS-I5: bloco {blk.block_id} pertence a tenant divergente {blk.tenant_id}"
                )
            if blk.epoch != self._active_epoch.epoch:
                violations.append(
                    f"SS-I6: bloco {blk.block_id} pertence a época divergente {blk.epoch}"
                )
        if not self._all_zeroizations_verified:
            violations.append("SS-I6: falha na comprovação de zeragem de buffer KV (TM-02)")

        # SS-I7: RetrievalSecurityContext validity
        try:
            self._active_epoch.security_context.validate()
        except KvLifecycleError as exc:
            violations.append(f"SS-I7: {exc}")

        # SS-I8: LocalServingContractBinding validity
        try:
            self._serving_binding.validate()
        except KvLifecycleError as exc:
            violations.append(f"SS-I8: {exc}")

        return InvariantVerificationReport(
            passed=len(violations) == 0,
            checked_invariants=SOFTSPACE2_INVARIANTS,
            checked_mitigations=SOFTSPACE2_THREAT_MITIGATIONS,
            violations=tuple(violations),
        )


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
