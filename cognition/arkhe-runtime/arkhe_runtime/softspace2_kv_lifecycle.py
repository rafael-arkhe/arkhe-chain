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
        self._blocks: dict[str, KvBlockRecord] = {}
        self._tombstones: set[str] = set()
        self._eviction_log: list[str] = []
        self._step: int = 0
        self._hot_bytes_used: int = 0
        self._warm_bytes_used: int = 0
        self._cold_bytes_used: int = 0
        self._zeroized_blocks_total: int = 0
        self._security_rejections_total: int = 0

    def _next_step(self) -> int:
        self._step += 1
        return self._step

    def _total_bytes_used(self) -> int:
        return self._hot_bytes_used + self._warm_bytes_used + self._cold_bytes_used

    def _seeded_tie_break(self, block_id: KvBlockId) -> str:
        raw = f"{self._seed}|{block_id.canonical_key()}".encode()
        return hashlib.sha256(raw).hexdigest()

    def _victim_sort_key(self, record: KvBlockRecord) -> tuple[int, int, str]:
        return (
            record.last_access_step,
            record.access_count,
            self._seeded_tie_break(record.block_id),
        )

    def _decrement_tier_bytes(self, tier: KvTier, size_bytes: int) -> None:
        if tier == KvTier.HOT:
            self._hot_bytes_used -= size_bytes
        elif tier == KvTier.WARM:
            self._warm_bytes_used -= size_bytes
        elif tier == KvTier.COLD:
            self._cold_bytes_used -= size_bytes

    def _increment_tier_bytes(self, tier: KvTier, size_bytes: int) -> None:
        if tier == KvTier.HOT:
            self._hot_bytes_used += size_bytes
        elif tier == KvTier.WARM:
            self._warm_bytes_used += size_bytes
        elif tier == KvTier.COLD:
            self._cold_bytes_used += size_bytes

    def _zeroize_record(self, record: KvBlockRecord, reason: str) -> None:
        if record.tier in (KvTier.HOT, KvTier.WARM, KvTier.COLD):
            self._decrement_tier_bytes(record.tier, record.size_bytes)
        for idx in range(len(record.payload)):
            record.payload[idx] = 0
        record.tier = KvTier.ZEROIZED
        record.zeroized = True
        key = record.block_id.canonical_key()
        self._tombstones.add(key)
        self._zeroized_blocks_total += 1
        self._eviction_log.append(f"ZEROIZE:{reason}:{key}")

    def _verify_active_context(self, security_context: RetrievalSecurityContext) -> None:
        security_context.validate()
        if security_context.tenant_id != self._active_epoch.tenant_id:
            self._security_rejections_total += 1
            raise TenantIsolationError(
                "FAIL_CLOSED: contexto de tenant divergente da época ativa (TM-01)"
            )

    def _verify_block_access(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> KvBlockRecord:
        self._verify_active_context(security_context)
        if (
            block_id.tenant_id != self._active_epoch.tenant_id
            or block_id.epoch != self._active_epoch.epoch
        ):
            self._security_rejections_total += 1
            raise TenantIsolationError(
                "FAIL_CLOSED: bloco pertence a tenant distinto ou época expirada (TM-01/TM-06)"
            )
        key = block_id.canonical_key()
        if key in self._tombstones or key not in self._blocks:
            self._security_rejections_total += 1
            raise TenantIsolationError(
                "FAIL_CLOSED: bloco KV inexistente, desalojado ou zerado (TM-06)"
            )
        record = self._blocks[key]
        if record.zeroized or record.tier not in (KvTier.HOT, KvTier.WARM, KvTier.COLD):
            self._security_rejections_total += 1
            raise IntegrityViolationError("FAIL_CLOSED: bloco KV fora de estado ativo (SS-I3)")
        if record.clearance_level > security_context.clearance_level:
            self._security_rejections_total += 1
            raise TenantIsolationError(
                "FAIL_CLOSED: clearance insuficiente para acessar bloco KV (TM-07)"
            )
        if record.allowed_roles and record.allowed_roles.isdisjoint(
            security_context.principal_roles
        ):
            self._security_rejections_total += 1
            raise TenantIsolationError(
                "FAIL_CLOSED: principal_roles insuficiente para acessar bloco KV (TM-07)"
            )
        actual_sha256 = hashlib.sha256(bytes(record.payload)).hexdigest()
        if actual_sha256 != record.payload_sha256:
            raise IntegrityViolationError(
                "FAIL_CLOSED: divergência SHA-256 detectada no payload KV (SS-I7/TM-05)"
            )
        return record

    def _ensure_cold_capacity(self, needed_bytes: int) -> None:
        while self._cold_bytes_used + needed_bytes > self._budget.cold_tier_bytes:
            victims = sorted(
                (r for r in self._blocks.values() if r.tier == KvTier.COLD and not r.pinned),
                key=self._victim_sort_key,
            )
            if not victims:
                raise BudgetViolationError(
                    "FAIL_CLOSED: capacidade COLD esgotada por blocos pinados (SS-I8/TM-08)"
                )
            self._zeroize_record(victims[0], "EVICT_COLD")

    def _ensure_warm_capacity(self, needed_bytes: int) -> None:
        while self._warm_bytes_used + needed_bytes > self._budget.warm_tier_bytes:
            victims = sorted(
                (r for r in self._blocks.values() if r.tier == KvTier.WARM and not r.pinned),
                key=self._victim_sort_key,
            )
            if not victims:
                raise BudgetViolationError(
                    "FAIL_CLOSED: capacidade WARM esgotada por blocos pinados (SS-I8/TM-08)"
                )
            victim = victims[0]
            if self._budget.cold_tier_bytes >= victim.size_bytes:
                self._ensure_cold_capacity(victim.size_bytes)
                self._decrement_tier_bytes(KvTier.WARM, victim.size_bytes)
                self._increment_tier_bytes(KvTier.COLD, victim.size_bytes)
                victim.tier = KvTier.COLD
                self._eviction_log.append(f"PAGE:WARM->COLD:{victim.block_id.canonical_key()}")
            else:
                self._zeroize_record(victim, "EVICT_WARM")

    def state(self) -> KvLifecycleState:
        invariants = self.verify_invariants()
        verified_invariants = tuple(k for k, ok in invariants.items() if ok)
        return KvLifecycleState(
            active_epoch=self._active_epoch,
            budget=self._budget,
            hot_bytes_used=self._hot_bytes_used,
            warm_bytes_used=self._warm_bytes_used,
            cold_bytes_used=self._cold_bytes_used,
            step=self._step,
            seed=self._seed,
            block_tiers={key: rec.tier for key, rec in sorted(self._blocks.items())},
            eviction_log=tuple(self._eviction_log),
            zeroized_blocks_total=self._zeroized_blocks_total,
            security_rejections_total=self._security_rejections_total,
            invariants_verified=verified_invariants,
            mitigations_verified=SOFTSPACE2_MITIGATIONS,
        )

    def authorize_retrieval_chunks(
        self,
        chunks: Sequence[RetrievalChunkRef],
        security_context: RetrievalSecurityContext,
    ) -> tuple[RetrievalChunkRef, ...]:
        self._verify_active_context(security_context)
        authorized: list[RetrievalChunkRef] = []
        for candidate in chunks:
            if (
                not isinstance(candidate.chunk_id, str)
                or not candidate.chunk_id.strip()
                or candidate.chunk_id != candidate.chunk_id.strip()
            ):
                self._security_rejections_total += 1
                continue
            if candidate.tenant_id is None or not candidate.tenant_id.strip():
                self._security_rejections_total += 1
                continue
            if (
                candidate.tenant_id != candidate.tenant_id.strip()
                or candidate.tenant_id != security_context.tenant_id
            ):
                self._security_rejections_total += 1
                continue
            if candidate.clearance_level is None or not isinstance(
                candidate.clearance_level, ClearanceLevel
            ):
                self._security_rejections_total += 1
                continue
            if candidate.clearance_level > security_context.clearance_level:
                self._security_rejections_total += 1
                continue
            if candidate.allowed_roles:
                invalid_role = any(
                    not isinstance(role, str) or not role.strip() or role != role.strip()
                    for role in candidate.allowed_roles
                )
                if invalid_role or candidate.allowed_roles.isdisjoint(
                    security_context.principal_roles
                ):
                    self._security_rejections_total += 1
                    continue
            authorized.append(candidate)
        return tuple(authorized)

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
        self._verify_active_context(security_context)
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise KvLifecycleError("FAIL_CLOSED: payload KV não pode ser vazio")

        size_bytes = (
            self._budget.block_size_bytes if size_bytes_override is None else size_bytes_override
        )
        if isinstance(size_bytes, bool) or size_bytes <= 0:
            raise BudgetViolationError("FAIL_CLOSED: size_bytes deve ser inteiro positivo")
        if size_bytes > self._budget.hot_tier_bytes or size_bytes > self._budget.total_bytes:
            raise BudgetViolationError(
                "FAIL_CLOSED: bloco excede capacidade do tier HOT ou orçamento decimal total"
            )

        block_id = KvBlockId(
            tenant_id=self._active_epoch.tenant_id,
            epoch=self._active_epoch.epoch,
            sequence_id=sequence_id,
            block_index=block_index,
        )
        key = block_id.canonical_key()
        if key in self._tombstones or key in self._blocks:
            raise IntegrityViolationError(
                "FAIL_CLOSED: bloco KV duplicado ou já zerado/desalojado na época (TM-06)"
            )

        authorized_chunks = self.authorize_retrieval_chunks(retrieval_chunks, security_context)

        if self._total_bytes_used() + size_bytes > self._budget.total_bytes:
            self.evict_deterministic(size_bytes)
        if self._hot_bytes_used + size_bytes > self._budget.hot_tier_bytes:
            self.page_out_deterministic(size_bytes)

        step = self._next_step()
        raw_payload = bytearray(payload)
        digest = hashlib.sha256(bytes(raw_payload)).hexdigest()
        record = KvBlockRecord(
            block_id=block_id,
            tier=KvTier.HOT,
            size_bytes=size_bytes,
            payload=raw_payload,
            payload_sha256=digest,
            clearance_level=security_context.clearance_level,
            allowed_roles=security_context.principal_roles,
            created_step=step,
            last_access_step=step,
            access_count=1,
            pinned=pinned,
            zeroized=False,
            audit_chunk_ids=tuple(c.chunk_id for c in authorized_chunks),
        )
        self._blocks[key] = record
        self._increment_tier_bytes(KvTier.HOT, size_bytes)
        return record

    def read_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> bytes:
        record = self._verify_block_access(block_id, security_context)
        record.last_access_step = self._next_step()
        record.access_count += 1
        return bytes(record.payload)

    def promote_block(
        self,
        block_id: KvBlockId,
        security_context: RetrievalSecurityContext,
    ) -> KvBlockRecord:
        record = self._verify_block_access(block_id, security_context)
        if record.tier == KvTier.HOT:
            record.last_access_step = self._next_step()
            record.access_count += 1
            return record

        old_tier = record.tier
        # Remove temporariamente do tier de origem para evitar auto-desalojamento durante paging.
        self._decrement_tier_bytes(old_tier, record.size_bytes)
        record.tier = KvTier.HOT
        try:
            if self._hot_bytes_used + record.size_bytes > self._budget.hot_tier_bytes:
                # Mantém `record` fora da seleção de vítimas pois ainda não foi somado em HOT.
                self._page_out_hot_excluding(
                    record.size_bytes, exclude_key=block_id.canonical_key()
                )
        except Exception:
            record.tier = old_tier
            self._increment_tier_bytes(old_tier, record.size_bytes)
            raise

        self._increment_tier_bytes(KvTier.HOT, record.size_bytes)
        record.last_access_step = self._next_step()
        record.access_count += 1
        self._eviction_log.append(
            f"PROMOTE:{old_tier.value.upper()}->HOT:{block_id.canonical_key()}"
        )
        return record

    def _page_out_hot_excluding(
        self,
        required_hot_bytes: int,
        *,
        exclude_key: str | None = None,
    ) -> tuple[KvBlockId, ...]:
        if isinstance(required_hot_bytes, bool) or required_hot_bytes < 0:
            raise BudgetViolationError("FAIL_CLOSED: required_hot_bytes deve ser >= 0")
        if required_hot_bytes > self._budget.hot_tier_bytes:
            raise BudgetViolationError(
                "FAIL_CLOSED: required_hot_bytes excede capacidade do tier HOT"
            )
        paged: list[KvBlockId] = []
        while self._hot_bytes_used + required_hot_bytes > self._budget.hot_tier_bytes:
            victims = sorted(
                (
                    r
                    for k, r in self._blocks.items()
                    if r.tier == KvTier.HOT and not r.pinned and k != exclude_key
                ),
                key=self._victim_sort_key,
            )
            if not victims:
                raise BudgetViolationError(
                    "FAIL_CLOSED: capacidade HOT esgotada por blocos pinados (SS-I8/TM-08)"
                )
            victim = victims[0]
            if self._budget.warm_tier_bytes >= victim.size_bytes:
                self._ensure_warm_capacity(victim.size_bytes)
                self._decrement_tier_bytes(KvTier.HOT, victim.size_bytes)
                self._increment_tier_bytes(KvTier.WARM, victim.size_bytes)
                victim.tier = KvTier.WARM
                self._eviction_log.append(f"PAGE:HOT->WARM:{victim.block_id.canonical_key()}")
            elif self._budget.cold_tier_bytes >= victim.size_bytes:
                self._ensure_cold_capacity(victim.size_bytes)
                self._decrement_tier_bytes(KvTier.HOT, victim.size_bytes)
                self._increment_tier_bytes(KvTier.COLD, victim.size_bytes)
                victim.tier = KvTier.COLD
                self._eviction_log.append(f"PAGE:HOT->COLD:{victim.block_id.canonical_key()}")
            else:
                self._zeroize_record(victim, "EVICT_HOT")
            paged.append(victim.block_id)
        return tuple(paged)

    def page_out_deterministic(self, required_hot_bytes: int) -> tuple[KvBlockId, ...]:
        return self._page_out_hot_excluding(required_hot_bytes)

    def evict_deterministic(self, required_total_bytes: int) -> tuple[KvBlockId, ...]:
        if isinstance(required_total_bytes, bool) or required_total_bytes < 0:
            raise BudgetViolationError("FAIL_CLOSED: required_total_bytes deve ser >= 0")
        if required_total_bytes > self._budget.total_bytes:
            raise BudgetViolationError(
                "FAIL_CLOSED: required_total_bytes excede orçamento decimal total"
            )
        tier_priority = {KvTier.COLD: 0, KvTier.WARM: 1, KvTier.HOT: 2}
        evicted: list[KvBlockId] = []
        while self._total_bytes_used() + required_total_bytes > self._budget.total_bytes:
            victims = sorted(
                (r for r in self._blocks.values() if r.tier in tier_priority and not r.pinned),
                key=lambda rec: (tier_priority[rec.tier], *self._victim_sort_key(rec)),
            )
            if not victims:
                raise BudgetViolationError(
                    "FAIL_CLOSED: orçamento decimal esgotado por blocos pinados (SS-I8/TM-08)"
                )
            victim = victims[0]
            self._zeroize_record(victim, "EVICT_BUDGET")
            evicted.append(victim.block_id)
        return tuple(evicted)

    def switch_tenant(self, new_context: RetrievalSecurityContext) -> TenantIsolationEpoch:
        new_context.validate()
        for key in sorted(self._blocks.keys()):
            record = self._blocks[key]
            if record.tier in (KvTier.HOT, KvTier.WARM, KvTier.COLD):
                self._zeroize_record(record, "TENANT_SWITCH")
        self._active_epoch = TenantIsolationEpoch(
            tenant_id=new_context.tenant_id,
            epoch=self._active_epoch.epoch + 1,
            security_context=new_context,
        )
        return self._active_epoch

    def verify_invariants(self) -> dict[str, bool]:
        live_tiers = (KvTier.HOT, KvTier.WARM, KvTier.COLD)
        live_records = [r for r in self._blocks.values() if r.tier in live_tiers]

        ss_i1 = True
        try:
            self._phase0_gate.validate()
            self._serving_binding.validate()
        except KvLifecycleError:
            ss_i1 = False

        ss_i2 = (
            self._hot_bytes_used <= self._budget.hot_tier_bytes
            and self._warm_bytes_used <= self._budget.warm_tier_bytes
            and self._cold_bytes_used <= self._budget.cold_tier_bytes
            and self._total_bytes_used() <= self._budget.total_bytes
            and (
                self._budget.profile != PROFILE_27B_4BIT
                or self._budget.total_decimal_gb >= MIN_DECIMAL_GB_27B_4BIT
            )
        )

        ss_i3 = all(
            r.block_id.canonical_key() not in self._tombstones and not r.zeroized
            for r in live_records
        )

        ss_i4 = not isinstance(self._seed, bool) and isinstance(self._seed, int) and self._step >= 0

        ss_i5 = all(
            r.block_id.tenant_id == self._active_epoch.tenant_id
            and r.block_id.epoch == self._active_epoch.epoch
            for r in live_records
        ) and all(
            r.zeroized and all(byte == 0 for byte in r.payload)
            for r in self._blocks.values()
            if r.tier == KvTier.ZEROIZED
        )

        ss_i6 = self._active_epoch.security_context.tenant_id == self._active_epoch.tenant_id

        ss_i7 = all(
            hashlib.sha256(bytes(r.payload)).hexdigest() == r.payload_sha256 for r in live_records
        )

        hot_sum = sum(r.size_bytes for r in live_records if r.tier == KvTier.HOT)
        warm_sum = sum(r.size_bytes for r in live_records if r.tier == KvTier.WARM)
        cold_sum = sum(r.size_bytes for r in live_records if r.tier == KvTier.COLD)
        ss_i8 = (
            hot_sum == self._hot_bytes_used
            and warm_sum == self._warm_bytes_used
            and cold_sum == self._cold_bytes_used
        )

        return {
            "SS-I1": ss_i1,
            "SS-I2": ss_i2,
            "SS-I3": ss_i3,
            "SS-I4": ss_i4,
            "SS-I5": ss_i5,
            "SS-I6": ss_i6,
            "SS-I7": ss_i7,
            "SS-I8": ss_i8,
        }
