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

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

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
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> ServingOptimizationProfile:
        """Constrói e valida `ServingOptimizationProfile` a partir de mapeamento estrito."""
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")

    @classmethod
    def from_json(cls, raw: str) -> ServingOptimizationProfile:
        """Desserializa e valida JSON estrito sob disciplina F0.1 (`UTF-8 -> NFC -> JCS`)."""
        raise NotImplementedError("Validadores F0.1 serão implementados no Commit 2.")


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
