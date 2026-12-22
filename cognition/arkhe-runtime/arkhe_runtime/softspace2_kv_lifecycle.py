"""Contratos executáveis Softspace² (M1, M1b e M2) para ciclo de vida de KV cache.

Define os tipos imutáveis, protocolos e o controlador fail-closed para:
- **M1**: ciclo de vida de blocos KV e orçamento de memória em GB decimais
  (`1 GB = 1_000_000_000 bytes`), com piso obrigatório de `13.5 GB` decimais para o
  perfil `27b-4bit`;
- **M1b**: paging (`HOT -> WARM -> COLD`) e eviction (`-> ZEROIZED`) determinísticos
  guiados por `seed` fixa, sem dependência de relógio de parede ou entropia do SO;
- **M2**: isolamento multi-tenant por época monotônica (`TenantIsolationEpoch`),
  zeragem física de buffers na troca de tenant e acoplamento fail-closed ao
  `RetrievalSecurityContext` de `cognition/arkhe-rag` (PR #1664) e aos contratos de
  serving de `apps/arkhe-ask/src/providers/local_serving.rs`.

A inicialização é condicionada ao fechamento integral da Phase 0 (`OD-01`–`OD-25`).
Este módulo não instancia novo servidor de inferência nem índice RAG paralelo.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum, IntEnum
from typing import Protocol, runtime_checkable

# 1 GB decimal = 10^9 bytes (nunca confundir com GiB = 1024^3).
DECIMAL_GB_BYTES: int = 1_000_000_000

# Perfil 27B 4-bit e piso normativo em GB decimais (SS-I2 / TM-03).
PROFILE_27B_4BIT: str = "27b-4bit"
MIN_DECIMAL_GB_27B_4BIT: Decimal = Decimal("13.5")

# Fechamento normativo obrigatório da Phase 0 (OD-01..OD-25).
PHASE0_OPEN_DECISION_IDS: tuple[str, ...] = tuple(f"OD-{idx:02d}" for idx in range(1, 26))

# Catálogo normativo de invariantes (SS-I1..SS-I8) e mitigações (TM-01..TM-08).
SOFTSPACE2_INVARIANTS: tuple[str, ...] = tuple(f"SS-I{idx}" for idx in range(1, 9))
SOFTSPACE2_MITIGATIONS: tuple[str, ...] = tuple(f"TM-{idx:02d}" for idx in range(1, 9))

# Nome canônico da métrica compartilhada com cognition/arkhe-rag/src/retrieval.rs.
METRIC_RAG_SECURITY_REJECTIONS_TOTAL: str = "arkhe_rag_security_rejections_total"

_EPOCH_TOKEN_DOMAIN: bytes = b"ARKHE_SOFTSPACE2_TENANT_EPOCH_V1"


class KvLifecycleError(ValueError):
    """Erro fail-closed emitido por violações de contrato Softspace² (`SS-I1`–`SS-I8`)."""


class Phase0GateError(KvLifecycleError):
    """Erro fail-closed quando a Phase 0 (`OD-01`–`OD-25`) não está integralmente fechada."""


class BudgetViolationError(KvLifecycleError):
    """Erro fail-closed para violações de orçamento decimal ou exaustão por blocos pinados."""


class TenantIsolationError(KvLifecycleError):
    """Erro fail-closed para violações de isolamento multi-tenant ou segurança de retrieval."""


class IntegrityViolationError(KvLifecycleError):
    """Erro fail-closed para adulteração de payload ou transição ilegal de estado de bloco KV."""


class ClearanceLevel(IntEnum):
    """Nível hierárquico de clearance em paridade com `cognition/arkhe-rag/src/retrieval.rs`."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class ServingBackendKind(str, Enum):
    """Backends canônicos em paridade com `apps/arkhe-ask/src/providers/local_serving.rs`."""

    OLLAMA = "ollama"
    VLLM_OPENAI_COMPATIBLE = "vllm_openai_compatible"
    AZURE = "azure"


class KvTier(str, Enum):
    """Camadas válidas do ciclo de vida de blocos KV (M1/M1b/M2)."""

    HOT = "hot"
    WARM = "warm"
    COLD = "cold"
    EVICTED = "evicted"
    ZEROIZED = "zeroized"


def _validate_non_empty_trimmed(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise KvLifecycleError(f"FAIL_CLOSED: {field_name} deve ser string")
    trimmed = value.strip()
    if not trimmed or value != trimmed:
        raise TenantIsolationError(
            f"FAIL_CLOSED: {field_name} obrigatório e sem espaços nas extremidades"
        )
    return value


def _validate_sha256_hex(value: str, field_name: str) -> str:
    cleaned = _validate_non_empty_trimmed(value, field_name)
    raw_hex = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    if len(raw_hex) != 64:
        raise KvLifecycleError(f"FAIL_CLOSED: {field_name} deve conter digest SHA-256 de 64 hex")
    try:
        bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise KvLifecycleError(f"FAIL_CLOSED: {field_name} contém hexadecimal inválido") from exc
    return raw_hex.lower()


def _parse_decimal_strict(value: Decimal | int | str, field_name: str) -> Decimal:
    if isinstance(value, bool) or isinstance(value, float):
        raise BudgetViolationError(
            f"FAIL_CLOSED: {field_name} rejeita float/bool; utilize Decimal, int ou str decimal"
        )
    try:
        parsed = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise BudgetViolationError(f"FAIL_CLOSED: {field_name} decimal inválido") from exc
    if not parsed.is_finite():
        raise BudgetViolationError(f"FAIL_CLOSED: {field_name} deve ser decimal finito")
    return parsed


@dataclass(frozen=True)
class Phase0ClosureGate:
    """Portão fail-closed que condiciona M1/M1b/M2 ao fechamento de `OD-01`–`OD-25`."""

    closed_decisions: frozenset[str]
    artifact_digest: str

    def validate(self) -> None:
        """Valida que todas as decisões `OD-01`–`OD-25` estão fechadas com digest íntegro."""
        _validate_sha256_hex(self.artifact_digest, "artifact_digest")
        missing = sorted(set(PHASE0_OPEN_DECISION_IDS) - set(self.closed_decisions))
        if missing:
            raise Phase0GateError(
                f"FAIL_CLOSED: Phase 0 incompleta; decisões abertas: {', '.join(missing)}"
            )


@dataclass(frozen=True)
class ServingContractBinding:
    """Vínculo ao contrato de serving canônico de `apps/arkhe-ask/src/providers/local_serving.rs`."""

    backend: ServingBackendKind
    model_id: str
    model_digest: str
    context_tokens: int
    max_output_tokens: int
    temperature: Decimal = Decimal("0")

    def validate(self) -> None:
        """Valida que o contrato de serving está fixado por digest e pronto para replay."""
        if not isinstance(self.backend, ServingBackendKind):
            raise KvLifecycleError("FAIL_CLOSED: backend de serving inválido")
        _validate_non_empty_trimmed(self.model_id, "model_id")
        _validate_non_empty_trimmed(self.model_digest, "model_digest")
        if self.context_tokens <= 0 or self.max_output_tokens <= 0:
            raise KvLifecycleError(
                "FAIL_CLOSED: context_tokens e max_output_tokens devem ser positivos"
            )
        temp = _parse_decimal_strict(self.temperature, "temperature")
        if temp != Decimal("0"):
            raise KvLifecycleError(
                "FAIL_CLOSED: temperature deve ser Decimal('0') para determinismo estrito"
            )


@dataclass(frozen=True)
class RetrievalSecurityContext:
    """Espelho fail-closed do `RetrievalSecurityContext` de `cognition/arkhe-rag` (PR #1664)."""

    tenant_id: str
    principal_roles: frozenset[str]
    clearance_level: ClearanceLevel

    def validate(self) -> None:
        """Valida invariantes estruturais em paridade com `arkhe-rag/src/retrieval.rs`."""
        _validate_non_empty_trimmed(self.tenant_id, "tenant_id")
        if not isinstance(self.clearance_level, ClearanceLevel):
            raise TenantIsolationError("FAIL_CLOSED: clearance_level inválido")
        for role in self.principal_roles:
            _validate_non_empty_trimmed(role, "principal_roles")


@dataclass(frozen=True)
class RetrievalChunkRef:
    """Referência de chunk candidato submetido à filtragem row-level antes do binding ao KV."""

    chunk_id: str
    tenant_id: str | None
    clearance_level: ClearanceLevel | None
    allowed_roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class KvBlockId:
    """Identificador canônico imutável de um bloco KV vinculado a tenant e época."""

    tenant_id: str
    epoch: int
    sequence_id: str
    block_index: int

    def __post_init__(self) -> None:
        _validate_non_empty_trimmed(self.tenant_id, "tenant_id")
        _validate_non_empty_trimmed(self.sequence_id, "sequence_id")
        if isinstance(self.epoch, bool) or self.epoch < 1:
            raise KvLifecycleError("FAIL_CLOSED: epoch deve ser inteiro >= 1")
        if isinstance(self.block_index, bool) or self.block_index < 0:
            raise KvLifecycleError("FAIL_CLOSED: block_index deve ser inteiro >= 0")

    def canonical_key(self) -> str:
        """Retorna chave textual determinística para indexação e auditoria."""
        return f"{self.tenant_id}:e{self.epoch}:{self.sequence_id}:{self.block_index}"

    def digest(self) -> str:
        """Retorna digest SHA-256 determinístico da identidade do bloco."""
        return hashlib.sha256(self.canonical_key().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TenantIsolationEpoch:
    """Época monotônica de isolamento de tenant vinculada ao `RetrievalSecurityContext`."""

    tenant_id: str
    epoch: int
    security_context: RetrievalSecurityContext
    epoch_token: str = ""

    def __post_init__(self) -> None:
        _validate_non_empty_trimmed(self.tenant_id, "tenant_id")
        if isinstance(self.epoch, bool) or self.epoch < 1:
            raise TenantIsolationError("FAIL_CLOSED: epoch de tenant deve ser inteiro >= 1")
        self.security_context.validate()
        if self.security_context.tenant_id != self.tenant_id:
            raise TenantIsolationError(
                "FAIL_CLOSED: divergência entre tenant_id da época e RetrievalSecurityContext"
            )
        expected_token = self.compute_token(self.tenant_id, self.epoch, self.security_context)
        if not self.epoch_token:
            object.__setattr__(self, "epoch_token", expected_token)
        elif self.epoch_token != expected_token:
            raise TenantIsolationError("FAIL_CLOSED: epoch_token divergente do contexto canônico")

    @staticmethod
    def compute_token(
        tenant_id: str,
        epoch: int,
        security_context: RetrievalSecurityContext,
    ) -> str:
        """Calcula token SHA-256 determinístico separando domínio, tenant, época e clearance."""
        roles_joined = ",".join(sorted(security_context.principal_roles))
        payload = (
            _EPOCH_TOKEN_DOMAIN
            + b"|"
            + tenant_id.encode("utf-8")
            + b"|"
            + str(epoch).encode("ascii")
            + b"|"
            + str(int(security_context.clearance_level)).encode("ascii")
            + b"|"
            + roles_joined.encode("utf-8")
        )
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class DecimalMemoryBudget:
    """Orçamento de memória em GB decimais (`1 GB = 10^9 bytes`) com piso para `27b-4bit`."""

    profile: str
    total_decimal_gb: Decimal
    hot_tier_decimal_gb: Decimal
    warm_tier_decimal_gb: Decimal
    cold_tier_decimal_gb: Decimal = Decimal("0")
    block_size_bytes: int = 16_000_000

    def __post_init__(self) -> None:
        _validate_non_empty_trimmed(self.profile, "profile")
        total = _parse_decimal_strict(self.total_decimal_gb, "total_decimal_gb")
        hot = _parse_decimal_strict(self.hot_tier_decimal_gb, "hot_tier_decimal_gb")
        warm = _parse_decimal_strict(self.warm_tier_decimal_gb, "warm_tier_decimal_gb")
        cold = _parse_decimal_strict(self.cold_tier_decimal_gb, "cold_tier_decimal_gb")

        object.__setattr__(self, "total_decimal_gb", total)
        object.__setattr__(self, "hot_tier_decimal_gb", hot)
        object.__setattr__(self, "warm_tier_decimal_gb", warm)
        object.__setattr__(self, "cold_tier_decimal_gb", cold)

        if (
            total <= Decimal("0")
            or hot <= Decimal("0")
            or warm < Decimal("0")
            or cold < Decimal("0")
        ):
            raise BudgetViolationError(
                "FAIL_CLOSED: limites decimais de memória devem ser positivos (hot/total) e não negativos (warm/cold)"
            )
        if hot + warm + cold != total:
            raise BudgetViolationError(
                "FAIL_CLOSED: soma hot + warm + cold em GB decimais deve igualar total_decimal_gb"
            )
        if isinstance(self.block_size_bytes, bool) or self.block_size_bytes <= 0:
            raise BudgetViolationError("FAIL_CLOSED: block_size_bytes deve ser inteiro positivo")
        if self.profile == PROFILE_27B_4BIT and total < MIN_DECIMAL_GB_27B_4BIT:
            raise BudgetViolationError(
                f"FAIL_CLOSED: perfil {PROFILE_27B_4BIT} exige piso mínimo de "
                f"{MIN_DECIMAL_GB_27B_4BIT} GB decimais (recebido: {total} GB)"
            )

    @property
    def total_bytes(self) -> int:
        return int(self.total_decimal_gb * DECIMAL_GB_BYTES)

    @property
    def hot_tier_bytes(self) -> int:
        return int(self.hot_tier_decimal_gb * DECIMAL_GB_BYTES)

    @property
    def warm_tier_bytes(self) -> int:
        return int(self.warm_tier_decimal_gb * DECIMAL_GB_BYTES)

    @property
    def cold_tier_bytes(self) -> int:
        return int(self.cold_tier_decimal_gb * DECIMAL_GB_BYTES)


@dataclass
class KvBlockRecord:
    """Registro executável de um bloco KV com buffer zerável e digest de integridade."""

    block_id: KvBlockId
    tier: KvTier
    size_bytes: int
    payload: bytearray
    payload_sha256: str
    clearance_level: ClearanceLevel
    allowed_roles: frozenset[str]
    created_step: int
    last_access_step: int
    access_count: int = 1
    pinned: bool = False
    zeroized: bool = False
    audit_chunk_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class KvLifecycleState:
    """Instantâneo imutável do estado do controlador KV (M1/M1b/M2)."""

    active_epoch: TenantIsolationEpoch
    budget: DecimalMemoryBudget
    hot_bytes_used: int
    warm_bytes_used: int
    cold_bytes_used: int
    step: int
    seed: int
    block_tiers: dict[str, KvTier]
    eviction_log: tuple[str, ...]
    zeroized_blocks_total: int
    security_rejections_total: int
    invariants_verified: tuple[str, ...]
    mitigations_verified: tuple[str, ...]


@runtime_checkable
class KvLifecycleController(Protocol):
    """Protocolo canônico Softspace² cobrindo os módulos M1, M1b e M2."""

    def state(self) -> KvLifecycleState:
        """Retorna instantâneo imutável do estado atual do ciclo de vida KV."""
        ...

    def allocate_block(
        self,
        *,
        sequence_id: str,
        block_index: int,
        payload: bytes,
        security_context: RetrievalSecurityContext,
        retrieval_chunks: Sequence[RetrievalChunkRef] = (),
        pinned: bool = False,
        size_bytes_override: int | None = None,
    ) -> KvBlockRecord:
        """Aloca um bloco KV no tier HOT respeitando SS-I1..SS-I8 e TM-01..TM-08."""
        ...

    def read_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> bytes:
        """Lê um bloco KV validando época ativa, tenant, clearance, papéis e SHA-256."""
        ...

    def promote_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> KvBlockRecord:
        """Promove um bloco WARM/COLD para HOT com paging determinístico se necessário."""
        ...

    def page_out_deterministic(self, required_hot_bytes: int) -> tuple[KvBlockId, ...]:
        """Executa paging determinístico (HOT -> WARM/COLD) por seed fixa."""
        ...

    def evict_deterministic(self, required_total_bytes: int) -> tuple[KvBlockId, ...]:
        """Executa eviction determinística (-> ZEROIZED) com zeragem física de buffer."""
        ...

    def switch_tenant(self, new_context: RetrievalSecurityContext) -> TenantIsolationEpoch:
        """Incrementa a época monotônica e zera/invalida todos os blocos do tenant anterior."""
        ...

    def authorize_retrieval_chunks(
        self,
        chunks: Sequence[RetrievalChunkRef],
        security_context: RetrievalSecurityContext,
    ) -> tuple[RetrievalChunkRef, ...]:
        """Filtra chunks candidatos em paridade fail-closed com `arkhe-rag` (PR #1664)."""
        ...

    def verify_invariants(self) -> dict[str, bool]:
        """Executa auto-verificação executável das invariantes `SS-I1`–`SS-I8`."""
        ...


class Softspace2KvLifecycleController:
    """Implementação canônica do protocolo `KvLifecycleController` (M1, M1b, M2)."""

    def __init__(
        self,
        *,
        phase0_gate: Phase0ClosureGate,
        budget: DecimalMemoryBudget,
        serving_binding: ServingContractBinding,
        initial_context: RetrievalSecurityContext,
        seed: int,
    ) -> None:
        phase0_gate.validate()
        serving_binding.validate()
        initial_context.validate()
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise KvLifecycleError("FAIL_CLOSED: seed determinística deve ser inteiro")
        self._phase0_gate = phase0_gate
        self._budget = budget
        self._serving_binding = serving_binding
        self._seed = seed
        self._active_epoch = TenantIsolationEpoch(
            tenant_id=initial_context.tenant_id,
            epoch=1,
            security_context=initial_context,
        )

    def state(self) -> KvLifecycleState:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def allocate_block(
        self,
        *,
        sequence_id: str,
        block_index: int,
        payload: bytes,
        security_context: RetrievalSecurityContext,
        retrieval_chunks: Sequence[RetrievalChunkRef] = (),
        pinned: bool = False,
        size_bytes_override: int | None = None,
    ) -> KvBlockRecord:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def read_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> bytes:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def promote_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> KvBlockRecord:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def page_out_deterministic(self, required_hot_bytes: int) -> tuple[KvBlockId, ...]:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def evict_deterministic(self, required_total_bytes: int) -> tuple[KvBlockId, ...]:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def switch_tenant(self, new_context: RetrievalSecurityContext) -> TenantIsolationEpoch:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def authorize_retrieval_chunks(
        self,
        chunks: Sequence[RetrievalChunkRef],
        security_context: RetrievalSecurityContext,
    ) -> tuple[RetrievalChunkRef, ...]:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")

    def verify_invariants(self) -> dict[str, bool]:
        raise NotImplementedError("Commit 1 declara apenas a interface KvLifecycleController")
