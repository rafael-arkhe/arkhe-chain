"""Contrato executável fail-closed `ServingOptimizationProfile` para otimizações de serving.

Cobre as 6 técnicas canônicas de otimização de inferência local/GPU sob disciplina
F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`):
1. `Context Compression` (`ContextCompressionPolicy`);
2. `FlashAttention` (`flash_attention_enabled`, `flash_attention_backend`, `flash_attention_causal`);
3. `PagedAttention` (`PagedAttentionSpec`);
4. `Continuous Batching` (`ContinuousBatchingSpec`);
5. `Prefix Caching` com isolamento obrigatório por tenant e época (`PrefixCachingPolicy`);
6. `Speculative Decoding` com pinagem obrigatória de draft-model (`SpeculativeDecodingSpec`).

Acoplado como campo opcional `optimization_profile` em `LocalServingContractBinding`
(`arkhe_runtime.softspace2_kv_lifecycle`), sem introduzir servidor de inferência paralelo.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from arkhe_runtime.f01_jcs_core import (
    JCS_MAX_SAFE_INT,
    F01JcsCanonicalizationError,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
    strict_json_loads,
)

SERVING_OPTIMIZATION_SCHEMA_VERSION: str = "arkhe.serving-optimization-profile.v1"

SUPPORTED_CONTEXT_COMPRESSION_METHODS: tuple[str, ...] = (
    "none",
    "prompt_pruning",
    "kv_quant_int8",
    "kv_quant_fp8",
    "sliding_window_sink",
)
SUPPORTED_FLASH_ATTENTION_BACKENDS: tuple[str, ...] = (
    "flash_attention_2",
    "flash_attention_3",
    "sdpa_flash",
    "disabled",
)
SUPPORTED_PAGED_ATTENTION_BLOCK_SIZES: tuple[int, ...] = (8, 16, 32, 64, 128)
SUPPORTED_SCHEDULING_POLICIES: tuple[str, ...] = ("fcfs", "priority")
SUPPORTED_PREEMPTION_MODES: tuple[str, ...] = ("recompute", "swap")
SUPPORTED_PREFIX_HASH_ALGORITHMS: tuple[str, ...] = ("sha256",)

MAX_CONTEXT_COMPRESSION_RATIO: float = 16.0
MAX_GPU_MEMORY_UTILIZATION: float = 0.95
MAX_SWAP_SPACE_DECIMAL_GB: float = 1024.0
MAX_CONTINUOUS_BATCH_SEQS: int = 4096
MAX_QUEUE_WAIT_MS: int = 300_000
MAX_CACHED_PREFIXES: int = 1_000_000
MAX_SPECULATIVE_TOKENS: int = 16

_CONTEXT_COMPRESSION_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "method",
        "max_compression_ratio",
        "preserve_system_prompt",
        "preserve_citations",
        "min_retained_tokens",
    }
)
_PAGED_ATTENTION_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "block_size_tokens",
        "max_num_blocks",
        "gpu_memory_utilization",
        "swap_space_decimal_gb",
        "zeroize_freed_blocks",
    }
)
_CONTINUOUS_BATCHING_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "max_num_seqs",
        "max_num_batched_tokens",
        "chunked_prefill",
        "scheduling_policy",
        "preemption_mode",
        "max_queue_wait_ms",
    }
)
_PREFIX_CACHING_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "isolate_by_tenant",
        "isolate_by_epoch",
        "invalidate_on_tenant_switch",
        "max_cached_prefixes",
        "prefix_hash_algorithm",
    }
)
_SPECULATIVE_DECODING_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "draft_model_id",
        "draft_model_digest",
        "num_speculative_tokens",
        "min_acceptance_rate",
        "require_exact_target_verification",
    }
)
_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "flash_attention_enabled",
        "flash_attention_backend",
        "flash_attention_causal",
        "context_compression",
        "paged_attention",
        "continuous_batching",
        "prefix_caching",
        "speculative_decoding",
    }
)


class ServingOptimizationContractError(ValueError):
    """Erro fail-closed emitido quando qualquer invariante de `ServingOptimizationProfile` é violado."""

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


def _require_bool(value: object, field_name: str, *, invariant: str = "F0-I03") -> bool:
    if not isinstance(value, bool):
        raise ServingOptimizationContractError(
            f"{field_name} deve ser booleano estrito, obtido {type(value).__name__}",
            invariant=invariant,
        )
    return value


def _require_int(
    value: object,
    field_name: str,
    *,
    minimum: int,
    maximum: int = JCS_MAX_SAFE_INT,
    invariant: str = "F0-I03",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ServingOptimizationContractError(
            f"{field_name} deve ser inteiro estrito (bool rejeitado), obtido {type(value).__name__}",
            invariant=invariant,
        )
    if value < minimum or value > maximum:
        raise ServingOptimizationContractError(
            f"{field_name} fora da faixa permitida [{minimum}, {maximum}]: {value}",
            invariant=invariant,
        )
    return value


def _require_finite_number(
    value: object,
    field_name: str,
    *,
    invariant: str = "F0-I03",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ServingOptimizationContractError(
            f"{field_name} deve ser número finito (bool rejeitado), obtido {type(value).__name__}",
            invariant=invariant,
        )
    as_float = float(value)
    if not math.isfinite(as_float):
        raise ServingOptimizationContractError(
            f"{field_name} deve ser número finito (NaN/Inf proibido): {value!r}",
            invariant=invariant,
        )
    return as_float


def _is_non_empty_trimmed(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value == value.strip()


def _is_pinned_sha256_digest(value: object) -> bool:
    """Valida digest SHA-256 (regra F0.1): exatamente 64 hex ASCII minúsculos, sem whitespace interno."""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    hex_part = value[7:] if value.startswith("sha256:") else value
    return len(hex_part) == 64 and all(ch in "0123456789abcdef" for ch in hex_part)


def _validate_closed_mapping(
    payload: object,
    *,
    allowed_keys: frozenset[str],
    section_name: str,
) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise ServingOptimizationContractError(
            f"{section_name} deve ser um objeto JSON/mapeamento, obtido {type(payload).__name__}",
            invariant="F0-I03",
        )
    unknown = sorted(k for k in payload if k not in allowed_keys)
    if unknown:
        raise ServingOptimizationContractError(
            f"{section_name} contém chaves desconhecidas (schema fechado): {', '.join(unknown)}",
            invariant="F0-I03",
        )
    return payload


@dataclass(frozen=True)
class ContextCompressionPolicy:
    """Política fail-closed de compressão de contexto com preservação de prompt de sistema e citações."""

    enabled: bool = False
    method: Literal[
        "none",
        "prompt_pruning",
        "kv_quant_int8",
        "kv_quant_fp8",
        "sliding_window_sink",
    ] = "none"
    max_compression_ratio: float = 1.0
    preserve_system_prompt: bool = True
    preserve_citations: bool = True
    min_retained_tokens: int = 0

    def validate(self, *, context_tokens: int | None = None) -> None:
        """Valida invariantes F0.1 da política de compressão de contexto."""
        enabled = _require_bool(self.enabled, "context_compression.enabled")
        preserve_system = _require_bool(
            self.preserve_system_prompt, "context_compression.preserve_system_prompt"
        )
        preserve_citations = _require_bool(
            self.preserve_citations, "context_compression.preserve_citations"
        )
        if self.method not in SUPPORTED_CONTEXT_COMPRESSION_METHODS:
            raise ServingOptimizationContractError(
                f"context_compression.method não suportado: {self.method!r}",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        ratio = _require_finite_number(
            self.max_compression_ratio, "context_compression.max_compression_ratio"
        )
        min_retained = _require_int(
            self.min_retained_tokens,
            "context_compression.min_retained_tokens",
            minimum=0,
        )
        if not enabled:
            if self.method != "none":
                raise ServingOptimizationContractError(
                    "context_compression desabilitado exige method='none'",
                    invariant="SS-I8",
                )
            if ratio != 1.0:
                raise ServingOptimizationContractError(
                    f"context_compression desabilitado exige max_compression_ratio == 1.0, obtido {ratio}",
                    invariant="SS-I8",
                )
            return

        if self.method == "none":
            raise ServingOptimizationContractError(
                "context_compression habilitado exige method diferente de 'none'",
                invariant="SS-I8",
            )
        if ratio <= 1.0 or ratio > MAX_CONTEXT_COMPRESSION_RATIO:
            raise ServingOptimizationContractError(
                f"context_compression.max_compression_ratio deve estar em (1.0, {MAX_CONTEXT_COMPRESSION_RATIO}]: {ratio}",
                invariant="SS-I8",
            )
        if not preserve_system:
            raise ServingOptimizationContractError(
                "context_compression habilitado exige preserve_system_prompt=True (fail-closed)",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if not preserve_citations:
            raise ServingOptimizationContractError(
                "context_compression habilitado exige preserve_citations=True (rastreabilidade RAG)",
                invariant="SS-I7",
                mitigation="TM-06",
            )
        if min_retained < 1:
            raise ServingOptimizationContractError(
                "context_compression habilitado exige min_retained_tokens >= 1",
                invariant="SS-I8",
            )
        if context_tokens is not None and min_retained > context_tokens:
            raise ServingOptimizationContractError(
                f"context_compression.min_retained_tokens ({min_retained}) excede context_tokens ({context_tokens})",
                invariant="SS-I8",
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a política em dicionário canônico."""
        return {
            "enabled": self.enabled,
            "method": self.method,
            "max_compression_ratio": self.max_compression_ratio,
            "preserve_system_prompt": self.preserve_system_prompt,
            "preserve_citations": self.preserve_citations,
            "min_retained_tokens": self.min_retained_tokens,
        }


@dataclass(frozen=True)
class PagedAttentionSpec:
    """Especificação fail-closed de PagedAttention com zeragem de blocos liberados."""

    enabled: bool = True
    block_size_tokens: int = 16
    max_num_blocks: int = 2048
    gpu_memory_utilization: float = 0.85
    swap_space_decimal_gb: float = 0.0
    zeroize_freed_blocks: bool = True

    def validate(self, *, context_tokens: int | None = None) -> None:
        """Valida invariantes F0.1 da especificação de PagedAttention."""
        enabled = _require_bool(self.enabled, "paged_attention.enabled")
        zeroize = _require_bool(self.zeroize_freed_blocks, "paged_attention.zeroize_freed_blocks")
        block_size = _require_int(
            self.block_size_tokens, "paged_attention.block_size_tokens", minimum=1
        )
        max_blocks = _require_int(self.max_num_blocks, "paged_attention.max_num_blocks", minimum=0)
        gpu_util = _require_finite_number(
            self.gpu_memory_utilization, "paged_attention.gpu_memory_utilization"
        )
        swap_gb = _require_finite_number(
            self.swap_space_decimal_gb, "paged_attention.swap_space_decimal_gb"
        )

        if swap_gb < 0.0 or swap_gb > MAX_SWAP_SPACE_DECIMAL_GB:
            raise ServingOptimizationContractError(
                f"paged_attention.swap_space_decimal_gb fora de [0.0, {MAX_SWAP_SPACE_DECIMAL_GB}]: {swap_gb}",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if not enabled:
            return

        if block_size not in SUPPORTED_PAGED_ATTENTION_BLOCK_SIZES:
            raise ServingOptimizationContractError(
                f"paged_attention.block_size_tokens deve ser potência de 2 em "
                f"{SUPPORTED_PAGED_ATTENTION_BLOCK_SIZES}: {block_size}",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if max_blocks < 1:
            raise ServingOptimizationContractError(
                "paged_attention habilitado exige max_num_blocks >= 1",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if gpu_util <= 0.0 or gpu_util > MAX_GPU_MEMORY_UTILIZATION:
            raise ServingOptimizationContractError(
                f"paged_attention.gpu_memory_utilization deve estar em (0.0, {MAX_GPU_MEMORY_UTILIZATION}]: {gpu_util}",
                invariant="SS-I2",
                mitigation="TM-03",
            )
        if not zeroize:
            raise ServingOptimizationContractError(
                "paged_attention habilitado exige zeroize_freed_blocks=True (TM-02)",
                invariant="SS-I6",
                mitigation="TM-02",
            )
        if context_tokens is not None and (block_size * max_blocks) < context_tokens:
            raise ServingOptimizationContractError(
                f"capacidade total de PagedAttention ({block_size * max_blocks} tokens) "
                f"é inferior a context_tokens ({context_tokens})",
                invariant="SS-I2",
                mitigation="TM-03",
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação em dicionário canônico."""
        return {
            "enabled": self.enabled,
            "block_size_tokens": self.block_size_tokens,
            "max_num_blocks": self.max_num_blocks,
            "gpu_memory_utilization": self.gpu_memory_utilization,
            "swap_space_decimal_gb": self.swap_space_decimal_gb,
            "zeroize_freed_blocks": self.zeroize_freed_blocks,
        }


@dataclass(frozen=True)
class ContinuousBatchingSpec:
    """Especificação fail-closed de continuous batching e escalonamento de lotes."""

    enabled: bool = True
    max_num_seqs: int = 64
    max_num_batched_tokens: int = 8192
    chunked_prefill: bool = True
    scheduling_policy: Literal["fcfs", "priority"] = "fcfs"
    preemption_mode: Literal["recompute", "swap"] = "recompute"
    max_queue_wait_ms: int = 5000

    def validate(self, *, context_tokens: int | None = None) -> None:
        """Valida invariantes F0.1 da especificação de continuous batching."""
        enabled = _require_bool(self.enabled, "continuous_batching.enabled")
        chunked_prefill = _require_bool(self.chunked_prefill, "continuous_batching.chunked_prefill")
        if self.scheduling_policy not in SUPPORTED_SCHEDULING_POLICIES:
            raise ServingOptimizationContractError(
                f"continuous_batching.scheduling_policy não suportada: {self.scheduling_policy!r}",
                invariant="SS-I8",
            )
        if self.preemption_mode not in SUPPORTED_PREEMPTION_MODES:
            raise ServingOptimizationContractError(
                f"continuous_batching.preemption_mode não suportado: {self.preemption_mode!r}",
                invariant="SS-I8",
            )
        max_seqs = _require_int(
            self.max_num_seqs,
            "continuous_batching.max_num_seqs",
            minimum=0,
            maximum=MAX_CONTINUOUS_BATCH_SEQS,
        )
        max_batched = _require_int(
            self.max_num_batched_tokens,
            "continuous_batching.max_num_batched_tokens",
            minimum=0,
        )
        max_wait = _require_int(
            self.max_queue_wait_ms,
            "continuous_batching.max_queue_wait_ms",
            minimum=0,
            maximum=MAX_QUEUE_WAIT_MS,
        )
        if not enabled:
            return

        if max_seqs < 1:
            raise ServingOptimizationContractError(
                "continuous_batching habilitado exige max_num_seqs >= 1",
                invariant="SS-I8",
            )
        if max_batched < max_seqs:
            raise ServingOptimizationContractError(
                f"continuous_batching.max_num_batched_tokens ({max_batched}) "
                f"deve ser >= max_num_seqs ({max_seqs})",
                invariant="SS-I8",
            )
        if not chunked_prefill and context_tokens is not None and max_batched < context_tokens:
            raise ServingOptimizationContractError(
                f"continuous_batching sem chunked_prefill exige max_num_batched_tokens ({max_batched}) "
                f">= context_tokens ({context_tokens})",
                invariant="SS-I8",
            )
        if max_wait < 1:
            raise ServingOptimizationContractError(
                "continuous_batching habilitado exige max_queue_wait_ms >= 1",
                invariant="SS-I8",
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação em dicionário canônico."""
        return {
            "enabled": self.enabled,
            "max_num_seqs": self.max_num_seqs,
            "max_num_batched_tokens": self.max_num_batched_tokens,
            "chunked_prefill": self.chunked_prefill,
            "scheduling_policy": self.scheduling_policy,
            "preemption_mode": self.preemption_mode,
            "max_queue_wait_ms": self.max_queue_wait_ms,
        }


@dataclass(frozen=True)
class PrefixCachingPolicy:
    """Política fail-closed de prefix caching com isolamento estrito por tenant e época."""

    enabled: bool = False
    isolate_by_tenant: bool = True
    isolate_by_epoch: bool = True
    invalidate_on_tenant_switch: bool = True
    max_cached_prefixes: int = 256
    prefix_hash_algorithm: Literal["sha256"] = "sha256"

    def validate(self) -> None:
        """Valida invariantes F0.1 de isolamento multi-tenant e época do prefix caching."""
        enabled = _require_bool(self.enabled, "prefix_caching.enabled")
        isolate_tenant = _require_bool(
            self.isolate_by_tenant, "prefix_caching.isolate_by_tenant", invariant="SS-I5"
        )
        isolate_epoch = _require_bool(
            self.isolate_by_epoch, "prefix_caching.isolate_by_epoch", invariant="SS-I5"
        )
        invalidate_switch = _require_bool(
            self.invalidate_on_tenant_switch,
            "prefix_caching.invalidate_on_tenant_switch",
            invariant="SS-I6",
        )
        max_prefixes = _require_int(
            self.max_cached_prefixes,
            "prefix_caching.max_cached_prefixes",
            minimum=0,
            maximum=MAX_CACHED_PREFIXES,
        )
        if self.prefix_hash_algorithm not in SUPPORTED_PREFIX_HASH_ALGORITHMS:
            raise ServingOptimizationContractError(
                f"prefix_caching.prefix_hash_algorithm não suportado (exigido sha256): "
                f"{self.prefix_hash_algorithm!r}",
                invariant="SS-I5",
                mitigation="TM-01",
            )
        if not enabled:
            return

        if not isolate_tenant:
            raise ServingOptimizationContractError(
                "prefix_caching habilitado exige isolate_by_tenant=True (bloqueio cross-tenant)",
                invariant="SS-I5",
                mitigation="TM-01",
            )
        if not isolate_epoch:
            raise ServingOptimizationContractError(
                "prefix_caching habilitado exige isolate_by_epoch=True (bloqueio de época obsoleta)",
                invariant="SS-I5",
                mitigation="TM-05",
            )
        if not invalidate_switch:
            raise ServingOptimizationContractError(
                "prefix_caching habilitado exige invalidate_on_tenant_switch=True (TM-02)",
                invariant="SS-I6",
                mitigation="TM-02",
            )
        if max_prefixes < 1:
            raise ServingOptimizationContractError(
                "prefix_caching habilitado exige max_cached_prefixes >= 1",
                invariant="SS-I5",
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a política em dicionário canônico."""
        return {
            "enabled": self.enabled,
            "isolate_by_tenant": self.isolate_by_tenant,
            "isolate_by_epoch": self.isolate_by_epoch,
            "invalidate_on_tenant_switch": self.invalidate_on_tenant_switch,
            "max_cached_prefixes": self.max_cached_prefixes,
            "prefix_hash_algorithm": self.prefix_hash_algorithm,
        }


@dataclass(frozen=True)
class SpeculativeDecodingSpec:
    """Especificação fail-closed de speculative decoding com pinagem criptográfica do draft-model."""

    enabled: bool = False
    draft_model_id: str | None = None
    draft_model_digest: str | None = None
    num_speculative_tokens: int = 0
    min_acceptance_rate: float = 0.0
    require_exact_target_verification: bool = True

    def validate(self, *, context_tokens: int | None = None) -> None:
        """Valida invariantes F0.1 de pinagem do draft-model e verificação exata."""
        enabled = _require_bool(self.enabled, "speculative_decoding.enabled")
        exact_verify = _require_bool(
            self.require_exact_target_verification,
            "speculative_decoding.require_exact_target_verification",
            invariant="SS-I8",
        )
        num_tokens = _require_int(
            self.num_speculative_tokens,
            "speculative_decoding.num_speculative_tokens",
            minimum=0,
            maximum=MAX_SPECULATIVE_TOKENS,
        )
        acceptance = _require_finite_number(
            self.min_acceptance_rate,
            "speculative_decoding.min_acceptance_rate",
        )
        if acceptance < 0.0 or acceptance > 1.0:
            raise ServingOptimizationContractError(
                f"speculative_decoding.min_acceptance_rate fora de [0.0, 1.0]: {acceptance}",
                invariant="SS-I8",
            )

        if not enabled:
            if num_tokens != 0:
                raise ServingOptimizationContractError(
                    f"speculative_decoding desabilitado exige num_speculative_tokens == 0, obtido {num_tokens}",
                    invariant="SS-I8",
                )
            return

        if not _is_non_empty_trimmed(self.draft_model_id):
            raise ServingOptimizationContractError(
                "speculative_decoding habilitado exige draft_model_id não vazio e sem espaços",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if not _is_pinned_sha256_digest(self.draft_model_digest):
            raise ServingOptimizationContractError(
                "speculative_decoding habilitado exige draft_model_digest SHA-256 pinado "
                "(formato 'sha256:<64-hex>' ou '<64-hex>'; tags mutáveis são proibidas)",
                invariant="SS-I8",
                mitigation="TM-07",
            )
        if num_tokens < 1:
            raise ServingOptimizationContractError(
                f"speculative_decoding habilitado exige num_speculative_tokens em [1, {MAX_SPECULATIVE_TOKENS}]",
                invariant="SS-I8",
            )
        if context_tokens is not None and num_tokens >= context_tokens:
            raise ServingOptimizationContractError(
                f"speculative_decoding.num_speculative_tokens ({num_tokens}) "
                f"deve ser < context_tokens ({context_tokens})",
                invariant="SS-I8",
            )
        if acceptance <= 0.0:
            raise ServingOptimizationContractError(
                "speculative_decoding habilitado exige min_acceptance_rate em (0.0, 1.0]",
                invariant="SS-I8",
            )
        if not exact_verify:
            raise ServingOptimizationContractError(
                "speculative_decoding habilitado exige require_exact_target_verification=True (lossless)",
                invariant="SS-I8",
                mitigation="TM-07",
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação em dicionário canônico."""
        return {
            "enabled": self.enabled,
            "draft_model_id": self.draft_model_id,
            "draft_model_digest": self.draft_model_digest,
            "num_speculative_tokens": self.num_speculative_tokens,
            "min_acceptance_rate": self.min_acceptance_rate,
            "require_exact_target_verification": self.require_exact_target_verification,
        }


@dataclass(frozen=True)
class ServingOptimizationProfile:
    """Contrato fail-closed agregando as 6 técnicas canônicas de otimização de serving."""

    schema_version: str = SERVING_OPTIMIZATION_SCHEMA_VERSION
    flash_attention_enabled: bool = True
    flash_attention_backend: Literal[
        "flash_attention_2",
        "flash_attention_3",
        "sdpa_flash",
        "disabled",
    ] = "flash_attention_2"
    flash_attention_causal: bool = True
    context_compression: ContextCompressionPolicy = field(default_factory=ContextCompressionPolicy)
    paged_attention: PagedAttentionSpec = field(default_factory=PagedAttentionSpec)
    continuous_batching: ContinuousBatchingSpec = field(default_factory=ContinuousBatchingSpec)
    prefix_caching: PrefixCachingPolicy = field(default_factory=PrefixCachingPolicy)
    speculative_decoding: SpeculativeDecodingSpec = field(default_factory=SpeculativeDecodingSpec)

    def validate(
        self,
        *,
        context_tokens: int | None = None,
        backend: str | None = None,
    ) -> None:
        """Valida o perfil completo sob disciplina F0.1 e consistência cruzada entre técnicas."""
        if self.schema_version != SERVING_OPTIMIZATION_SCHEMA_VERSION:
            raise ServingOptimizationContractError(
                f"schema_version inválido: esperado {SERVING_OPTIMIZATION_SCHEMA_VERSION!r}, "
                f"obtido {self.schema_version!r}",
                invariant="F0-I03",
            )
        if context_tokens is not None:
            _require_int(context_tokens, "context_tokens", minimum=1)
        if backend is not None and not _is_non_empty_trimmed(backend):
            raise ServingOptimizationContractError(
                "backend de serving inválido na validação de ServingOptimizationProfile",
                invariant="SS-I8",
            )

        # Técnica 2: FlashAttention
        fa_enabled = _require_bool(self.flash_attention_enabled, "flash_attention_enabled")
        _require_bool(self.flash_attention_causal, "flash_attention_causal")
        if self.flash_attention_backend not in SUPPORTED_FLASH_ATTENTION_BACKENDS:
            raise ServingOptimizationContractError(
                f"flash_attention_backend não suportado: {self.flash_attention_backend!r}",
                invariant="SS-I8",
            )
        if fa_enabled and self.flash_attention_backend == "disabled":
            raise ServingOptimizationContractError(
                "flash_attention_enabled=True incompatível com flash_attention_backend='disabled'",
                invariant="SS-I8",
            )
        if not fa_enabled and self.flash_attention_backend != "disabled":
            raise ServingOptimizationContractError(
                "flash_attention_enabled=False exige flash_attention_backend='disabled'",
                invariant="SS-I8",
            )

        # Validação de tipos dos sub-contratos
        if not isinstance(self.context_compression, ContextCompressionPolicy):
            raise ServingOptimizationContractError(
                "context_compression deve ser instância de ContextCompressionPolicy",
                invariant="F0-I03",
            )
        if not isinstance(self.paged_attention, PagedAttentionSpec):
            raise ServingOptimizationContractError(
                "paged_attention deve ser instância de PagedAttentionSpec",
                invariant="F0-I03",
            )
        if not isinstance(self.continuous_batching, ContinuousBatchingSpec):
            raise ServingOptimizationContractError(
                "continuous_batching deve ser instância de ContinuousBatchingSpec",
                invariant="F0-I03",
            )
        if not isinstance(self.prefix_caching, PrefixCachingPolicy):
            raise ServingOptimizationContractError(
                "prefix_caching deve ser instância de PrefixCachingPolicy",
                invariant="F0-I03",
            )
        if not isinstance(self.speculative_decoding, SpeculativeDecodingSpec):
            raise ServingOptimizationContractError(
                "speculative_decoding deve ser instância de SpeculativeDecodingSpec",
                invariant="F0-I03",
            )

        # Técnicas 1, 3, 4, 5 e 6
        self.context_compression.validate(context_tokens=context_tokens)
        self.paged_attention.validate(context_tokens=context_tokens)
        self.continuous_batching.validate(context_tokens=context_tokens)
        self.prefix_caching.validate()
        self.speculative_decoding.validate(context_tokens=context_tokens)

        # Consistência cruzada: Prefix Caching exige PagedAttention ativo
        if self.prefix_caching.enabled and not self.paged_attention.enabled:
            raise ServingOptimizationContractError(
                "prefix_caching habilitado exige paged_attention.enabled=True",
                invariant="SS-I5",
                mitigation="TM-01",
            )

        # Garante serialização canônica F0.1 (UTF-8 -> NFC -> RFC 8785 JCS)
        try:
            jcs_canonical_bytes(self.to_dict())
        except F01JcsCanonicalizationError as exc:
            raise ServingOptimizationContractError(
                f"Canonicalização F0.1 rejeitada: {exc}",
                invariant="F0-I03",
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        """Serializa o perfil completo em dicionário canônico."""
        return {
            "schema_version": self.schema_version,
            "flash_attention_enabled": self.flash_attention_enabled,
            "flash_attention_backend": self.flash_attention_backend,
            "flash_attention_causal": self.flash_attention_causal,
            "context_compression": self.context_compression.to_dict(),
            "paged_attention": self.paged_attention.to_dict(),
            "continuous_batching": self.continuous_batching.to_dict(),
            "prefix_caching": self.prefix_caching.to_dict(),
            "speculative_decoding": self.speculative_decoding.to_dict(),
        }

    def canonical_sha256(self) -> str:
        """Computa digest SHA-256 canônico sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
        self.validate()
        try:
            return sha256_jcs_canonical(self.to_dict())
        except F01JcsCanonicalizationError as exc:
            raise ServingOptimizationContractError(
                f"Digest canônico F0.1 rejeitado: {exc}",
                invariant="F0-I03",
            ) from exc

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> ServingOptimizationProfile:
        """Constrói e valida `ServingOptimizationProfile` a partir de mapeamento estrito."""
        root = _validate_closed_mapping(
            payload,
            allowed_keys=_PROFILE_KEYS,
            section_name="ServingOptimizationProfile",
        )
        cc_raw = _validate_closed_mapping(
            root.get("context_compression", {}),
            allowed_keys=_CONTEXT_COMPRESSION_KEYS,
            section_name="context_compression",
        )
        pa_raw = _validate_closed_mapping(
            root.get("paged_attention", {}),
            allowed_keys=_PAGED_ATTENTION_KEYS,
            section_name="paged_attention",
        )
        cb_raw = _validate_closed_mapping(
            root.get("continuous_batching", {}),
            allowed_keys=_CONTINUOUS_BATCHING_KEYS,
            section_name="continuous_batching",
        )
        pc_raw = _validate_closed_mapping(
            root.get("prefix_caching", {}),
            allowed_keys=_PREFIX_CACHING_KEYS,
            section_name="prefix_caching",
        )
        sd_raw = _validate_closed_mapping(
            root.get("speculative_decoding", {}),
            allowed_keys=_SPECULATIVE_DECODING_KEYS,
            section_name="speculative_decoding",
        )

        profile = cls(
            schema_version=root.get("schema_version", SERVING_OPTIMIZATION_SCHEMA_VERSION),
            flash_attention_enabled=root.get("flash_attention_enabled", True),
            flash_attention_backend=root.get("flash_attention_backend", "flash_attention_2"),
            flash_attention_causal=root.get("flash_attention_causal", True),
            context_compression=ContextCompressionPolicy(**cc_raw),
            paged_attention=PagedAttentionSpec(**pa_raw),
            continuous_batching=ContinuousBatchingSpec(**cb_raw),
            prefix_caching=PrefixCachingPolicy(**pc_raw),
            speculative_decoding=SpeculativeDecodingSpec(**sd_raw),
        )
        profile.validate()
        return profile

    @classmethod
    def from_json(cls, raw: str) -> ServingOptimizationProfile:
        """Desserializa e valida JSON estrito sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`)."""
        try:
            parsed = strict_json_loads(raw)
        except F01JcsCanonicalizationError as exc:
            raise ServingOptimizationContractError(
                f"JSON F0.1 inválido em ServingOptimizationProfile: {exc}",
                invariant="F0-I03",
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ServingOptimizationContractError(
                "JSON de ServingOptimizationProfile deve representar um objeto",
                invariant="F0-I03",
            )
        return cls.from_dict(parsed)


__all__ = [
    "ContextCompressionPolicy",
    "ContinuousBatchingSpec",
    "MAX_CACHED_PREFIXES",
    "MAX_CONTEXT_COMPRESSION_RATIO",
    "MAX_CONTINUOUS_BATCH_SEQS",
    "MAX_GPU_MEMORY_UTILIZATION",
    "MAX_QUEUE_WAIT_MS",
    "MAX_SPECULATIVE_TOKENS",
    "MAX_SWAP_SPACE_DECIMAL_GB",
    "PagedAttentionSpec",
    "PrefixCachingPolicy",
    "SERVING_OPTIMIZATION_SCHEMA_VERSION",
    "SUPPORTED_CONTEXT_COMPRESSION_METHODS",
    "SUPPORTED_FLASH_ATTENTION_BACKENDS",
    "SUPPORTED_PAGED_ATTENTION_BLOCK_SIZES",
    "SUPPORTED_PREEMPTION_MODES",
    "SUPPORTED_PREFIX_HASH_ALGORITHMS",
    "SUPPORTED_SCHEDULING_POLICIES",
    "ServingOptimizationContractError",
    "ServingOptimizationProfile",
    "SpeculativeDecodingSpec",
]
