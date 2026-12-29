"""Testes consumidores fail-closed para `ServingOptimizationProfile` e acoplamento em `LocalServingContractBinding`."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from decimal import Decimal

import pytest
from arkhe_runtime.serving_optimization_contract import (
    SERVING_OPTIMIZATION_SCHEMA_VERSION,
    ContextCompressionPolicy,
    ContinuousBatchingSpec,
    PagedAttentionSpec,
    PrefixCachingPolicy,
    ServingOptimizationContractError,
    ServingOptimizationProfile,
    SpeculativeDecodingSpec,
)
from arkhe_runtime.softspace2_kv_lifecycle import (
    PHASE0_OPEN_DECISIONS,
    ClearanceLevel,
    DecimalMemoryBudget,
    KvLifecycleError,
    LocalServingContractBinding,
    Phase0ClosureGate,
    RetrievalSecurityContextBinding,
    Softspace2KvLifecycleController,
)


def _valid_full_profile() -> ServingOptimizationProfile:
    return ServingOptimizationProfile(
        schema_version=SERVING_OPTIMIZATION_SCHEMA_VERSION,
        flash_attention_enabled=True,
        flash_attention_backend="flash_attention_2",
        flash_attention_causal=True,
        context_compression=ContextCompressionPolicy(
            enabled=True,
            method="kv_quant_fp8",
            max_compression_ratio=2.0,
            preserve_system_prompt=True,
            preserve_citations=True,
            min_retained_tokens=512,
        ),
        paged_attention=PagedAttentionSpec(
            enabled=True,
            block_size_tokens=16,
            max_num_blocks=2048,
            gpu_memory_utilization=0.85,
            swap_space_decimal_gb=4.0,
            zeroize_freed_blocks=True,
        ),
        continuous_batching=ContinuousBatchingSpec(
            enabled=True,
            max_num_seqs=64,
            max_num_batched_tokens=8192,
            chunked_prefill=True,
            scheduling_policy="fcfs",
            preemption_mode="recompute",
            max_queue_wait_ms=5000,
        ),
        prefix_caching=PrefixCachingPolicy(
            enabled=True,
            isolate_by_tenant=True,
            isolate_by_epoch=True,
            invalidate_on_tenant_switch=True,
            max_cached_prefixes=512,
            prefix_hash_algorithm="sha256",
        ),
        speculative_decoding=SpeculativeDecodingSpec(
            enabled=True,
            draft_model_id="qwen2.5-1.5b-draft",
            draft_model_digest="sha256:" + ("b" * 64),
            num_speculative_tokens=4,
            min_acceptance_rate=0.65,
            require_exact_target_verification=True,
        ),
    )


def test_valid_full_serving_optimization_profile_and_deterministic_jcs_digest() -> None:
    profile = _valid_full_profile()
    profile.validate(context_tokens=8192, backend="vllm")

    digest_a = profile.canonical_sha256()
    digest_b = ServingOptimizationProfile.from_json(
        json.dumps(profile.to_dict(), sort_keys=False)
    ).canonical_sha256()
    assert len(digest_a) == 64
    assert digest_a == digest_b


def test_context_compression_rejects_invalid_configs_fail_closed() -> None:
    base = _valid_full_profile()

    invalid_policies = [
        # habilitado com method="none"
        replace(base.context_compression, enabled=True, method="none"),
        # desabilitado com method != "none"
        replace(
            base.context_compression,
            enabled=False,
            method="kv_quant_fp8",
            max_compression_ratio=1.0,
        ),
        # desabilitado com ratio != 1.0
        replace(base.context_compression, enabled=False, method="none", max_compression_ratio=2.0),
        # ratio <= 1.0 ou > 16.0 ou NaN ou bool
        replace(base.context_compression, max_compression_ratio=1.0),
        replace(base.context_compression, max_compression_ratio=16.5),
        replace(base.context_compression, max_compression_ratio=float("nan")),
        replace(base.context_compression, max_compression_ratio=True),  # type: ignore[arg-type]
        # desabilitar preservação de system prompt ou citações
        replace(base.context_compression, preserve_system_prompt=False),
        replace(base.context_compression, preserve_citations=False),
        # min_retained_tokens inválido ou maior que context_tokens
        replace(base.context_compression, min_retained_tokens=0),
        replace(base.context_compression, min_retained_tokens=16384),
        replace(base.context_compression, min_retained_tokens=True),  # type: ignore[arg-type]
    ]
    for policy in invalid_policies:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            replace(base, context_compression=policy).validate(context_tokens=8192)


def test_flash_attention_rejects_inconsistent_or_unknown_backend() -> None:
    base = _valid_full_profile()

    invalid_profiles = [
        replace(base, flash_attention_enabled=True, flash_attention_backend="disabled"),
        replace(base, flash_attention_enabled=False, flash_attention_backend="flash_attention_2"),
        replace(base, flash_attention_backend="triton_legacy"),  # type: ignore[arg-type]
        replace(base, flash_attention_causal=1),  # type: ignore[arg-type]
    ]
    for profile in invalid_profiles:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            profile.validate(context_tokens=8192)


def test_paged_attention_rejects_non_power_of_two_oom_or_missing_zeroization() -> None:
    base = _valid_full_profile()

    invalid_specs = [
        replace(base.paged_attention, block_size_tokens=12),
        replace(base.paged_attention, block_size_tokens=True),  # type: ignore[arg-type]
        replace(base.paged_attention, max_num_blocks=0),
        # capacidade total de blocos (16 * 100 = 1600) < context_tokens (8192)
        replace(base.paged_attention, block_size_tokens=16, max_num_blocks=100),
        replace(base.paged_attention, gpu_memory_utilization=0.0),
        replace(base.paged_attention, gpu_memory_utilization=0.99),
        replace(base.paged_attention, gpu_memory_utilization=float("inf")),
        replace(base.paged_attention, swap_space_decimal_gb=-1.0),
        replace(base.paged_attention, zeroize_freed_blocks=False),
    ]
    for spec in invalid_specs:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            replace(base, paged_attention=spec).validate(context_tokens=8192)


def test_continuous_batching_rejects_invalid_limits_and_policies() -> None:
    base = _valid_full_profile()

    invalid_specs = [
        replace(base.continuous_batching, max_num_seqs=0),
        replace(base.continuous_batching, max_num_seqs=True),  # type: ignore[arg-type]
        replace(base.continuous_batching, max_num_seqs=128, max_num_batched_tokens=64),
        # sem chunked_prefill, max_num_batched_tokens não pode ser menor que context_tokens
        replace(base.continuous_batching, chunked_prefill=False, max_num_batched_tokens=4096),
        replace(base.continuous_batching, scheduling_policy="lifo"),  # type: ignore[arg-type]
        replace(base.continuous_batching, preemption_mode="drop"),  # type: ignore[arg-type]
        replace(base.continuous_batching, max_queue_wait_ms=0),
    ]
    for spec in invalid_specs:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            replace(base, continuous_batching=spec).validate(context_tokens=8192)


def test_prefix_caching_enforces_tenant_epoch_isolation_and_paged_attention() -> None:
    base = _valid_full_profile()

    invalid_policies = [
        replace(base.prefix_caching, isolate_by_tenant=False),
        replace(base.prefix_caching, isolate_by_epoch=False),
        replace(base.prefix_caching, invalidate_on_tenant_switch=False),
        replace(base.prefix_caching, max_cached_prefixes=0),
        replace(base.prefix_caching, prefix_hash_algorithm="xxhash64"),  # type: ignore[arg-type]
    ]
    for policy in invalid_policies:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            replace(base, prefix_caching=policy).validate(context_tokens=8192)

    # Prefix caching habilitado sem PagedAttention deve falhar fechado
    no_paged = replace(
        base,
        paged_attention=replace(base.paged_attention, enabled=False),
    )
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
        no_paged.validate(context_tokens=8192)


def test_speculative_decoding_enforces_draft_model_pinning_and_exact_verification() -> None:
    base = _valid_full_profile()

    invalid_specs = [
        # sem draft_model_id
        replace(base.speculative_decoding, draft_model_id=None),
        replace(base.speculative_decoding, draft_model_id="  qwen2.5-1.5b  "),
        # sem digest ou com tag mutável não pinada
        replace(base.speculative_decoding, draft_model_digest=None),
        replace(base.speculative_decoding, draft_model_digest="latest"),
        replace(base.speculative_decoding, draft_model_digest="sha256:short"),
        # whitespace interno, tabs/newlines e hex maiúsculo (fail-closed)
        replace(base.speculative_decoding, draft_model_digest="aa" + (" " * 60) + "bb"),
        replace(base.speculative_decoding, draft_model_digest="sha256:" + "aa" + (" " * 60) + "bb"),
        replace(base.speculative_decoding, draft_model_digest=("a" * 60) + "\t\nbb"),
        replace(base.speculative_decoding, draft_model_digest="sha256:" + ("a" * 60) + "\t\nbb"),
        replace(base.speculative_decoding, draft_model_digest="A" * 64),
        replace(base.speculative_decoding, draft_model_digest="sha256:" + ("A" * 64)),
        # num_speculative_tokens fora da faixa [1, 16]
        replace(base.speculative_decoding, num_speculative_tokens=0),
        replace(base.speculative_decoding, num_speculative_tokens=32),
        replace(base.speculative_decoding, num_speculative_tokens=True),  # type: ignore[arg-type]
        # min_acceptance_rate fora de (0, 1] ou NaN
        replace(base.speculative_decoding, min_acceptance_rate=0.0),
        replace(base.speculative_decoding, min_acceptance_rate=1.05),
        replace(base.speculative_decoding, min_acceptance_rate=float("nan")),
        # verificação exata pelo target-model desabilitada
        replace(base.speculative_decoding, require_exact_target_verification=False),
        # desabilitado com num_speculative_tokens != 0
        replace(base.speculative_decoding, enabled=False, num_speculative_tokens=4),
    ]
    for spec in invalid_specs:
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            replace(base, speculative_decoding=spec).validate(context_tokens=8192)


def test_f01_strict_json_rejects_duplicate_keys_nfc_collision_non_finite_and_unknown_fields() -> (
    None
):
    raw_valid = json.dumps(_valid_full_profile().to_dict())

    # 1. Chave duplicada
    dup_raw = raw_valid.replace(
        '"flash_attention_causal": true',
        '"flash_attention_causal": true, "flash_attention_causal": false',
        1,
    )
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:.*F0-I03"):
        ServingOptimizationProfile.from_json(dup_raw)

    # 2. Colisão NFC vs NFD
    nfc_raw = raw_valid[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}'
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:.*F0-I03"):
        ServingOptimizationProfile.from_json(nfc_raw)

    # 3. Constante não finita (NaN) e overflow IEEE-754 (1e309)
    nan_raw = raw_valid.replace(
        '"gpu_memory_utilization": 0.85', '"gpu_memory_utilization": NaN', 1
    )
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:.*F0-I03"):
        ServingOptimizationProfile.from_json(nan_raw)

    overflow_raw = raw_valid.replace(
        '"gpu_memory_utilization": 0.85', '"gpu_memory_utilization": 1e309', 1
    )
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:.*F0-I03"):
        ServingOptimizationProfile.from_json(overflow_raw)

    # 4. Surrogate isolado UTF-16
    surrogate_raw = raw_valid.replace("qwen2.5-1.5b-draft", "draft-\\ud800", 1)
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:.*F0-I03"):
        ServingOptimizationProfile.from_json(surrogate_raw)

    # 5. Chave desconhecida (schema fechado)
    unknown_payload = _valid_full_profile().to_dict()
    unknown_payload["unexpected_key"] = True
    with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
        ServingOptimizationProfile.from_dict(unknown_payload)


def test_local_serving_contract_binding_validates_optional_optimization_profile() -> None:
    valid_binding = LocalServingContractBinding(
        backend="vllm",
        model_id="qwen2.5-27b-4bit",
        model_profile="27b-4bit",
        model_digest="sha256:" + ("a" * 64),
        context_tokens=8192,
        max_output_tokens=1024,
        optimization_profile=_valid_full_profile(),
    )
    valid_binding.validate()

    # Deve funcionar perfeitamente no controlador Softspace² com perfil válido
    phase0_digest = hashlib.sha256(",".join(PHASE0_OPEN_DECISIONS).encode("utf-8")).hexdigest()
    controller = Softspace2KvLifecycleController(
        phase0_gate=Phase0ClosureGate(
            closed_decisions=frozenset(PHASE0_OPEN_DECISIONS),
            closure_manifest_sha256=phase0_digest,
        ),
        budget=DecimalMemoryBudget(
            model_profile="27b-4bit",
            total_decimal_gb=Decimal("13.5"),
            weights_decimal_gb=Decimal("13.499997"),
            hot_tier_decimal_gb=Decimal("0.000002"),
            warm_tier_decimal_gb=Decimal("0.000001"),
        ),
        initial_security_context=RetrievalSecurityContextBinding(
            tenant_id="tenant-alpha",
            principal_roles=frozenset({"analyst"}),
            clearance_level=ClearanceLevel.CONFIDENTIAL,
        ),
        serving_binding=valid_binding,
        deterministic_seed=20261228,
    )
    assert controller.verify_invariants().passed is True

    # Perfil inválido (prefix caching sem isolamento por tenant) deve bloquear fail-closed via SS-I8/TM-07
    unsafe_profile = replace(
        _valid_full_profile(),
        prefix_caching=replace(_valid_full_profile().prefix_caching, isolate_by_tenant=False),
    )
    unsafe_binding = replace(valid_binding, optimization_profile=unsafe_profile)
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I8"):
        unsafe_binding.validate()

    # Tipo inválido no campo optimization_profile também deve falhar fechado
    wrong_type_binding = replace(valid_binding, optimization_profile={"invalid": True})  # type: ignore[arg-type]
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I8"):
        wrong_type_binding.validate()


def test_f01_sha256_digest_rejects_internal_whitespace_and_uppercase_hex() -> None:
    """Regra F0.1: digests SHA-256 devem ter exatamente 64 hex ASCII minúsculos, sem whitespace interno."""
    base = _valid_full_profile()
    malformed_digests: tuple[object, ...] = (
        "sha256:aa" + (" " * 60) + "bb",
        "aa" + (" " * 60) + "bb",
        "sha256:aa" + ("\t" * 60) + "bb",
        "sha256:aa" + ("\n" * 60) + "bb",
        "sha256:aa" + ("\r" * 60) + "bb",
        "sha256:" + ("A" * 64),
        "A" * 64,
        123,
    )

    for bad_digest in malformed_digests:
        bad_profile = replace(
            base,
            speculative_decoding=replace(
                base.speculative_decoding,
                draft_model_digest=bad_digest,  # type: ignore[arg-type]
            ),
        )
        with pytest.raises(ServingOptimizationContractError, match="FAIL_CLOSED:"):
            bad_profile.validate(context_tokens=8192, backend="vllm")

        bad_binding = LocalServingContractBinding(
            backend="vllm",
            model_id="qwen2.5-27b-4bit",
            model_profile="27b-4bit",
            model_digest="sha256:" + ("a" * 64),
            context_tokens=8192,
            max_output_tokens=1024,
            optimization_profile=bad_profile,
        )
        with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I8"):
            bad_binding.validate()
