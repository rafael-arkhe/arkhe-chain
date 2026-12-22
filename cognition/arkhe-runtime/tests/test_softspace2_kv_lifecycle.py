"""Testes consumidores executáveis Softspace² (M1, M1b, M2: SS-I1..SS-I8 e TM-01..TM-08)."""

from __future__ import annotations

from decimal import Decimal

import pytest
from arkhe_runtime.softspace2_kv_lifecycle import (
    DECIMAL_GB_BYTES,
    MIN_DECIMAL_GB_27B_4BIT,
    PHASE0_OPEN_DECISION_IDS,
    PROFILE_27B_4BIT,
    SOFTSPACE2_INVARIANTS,
    SOFTSPACE2_MITIGATIONS,
    BudgetViolationError,
    ClearanceLevel,
    DecimalMemoryBudget,
    IntegrityViolationError,
    KvBlockId,
    KvLifecycleController,
    KvTier,
    Phase0ClosureGate,
    Phase0GateError,
    RetrievalChunkRef,
    RetrievalSecurityContext,
    ServingBackendKind,
    ServingContractBinding,
    Softspace2KvLifecycleController,
    TenantIsolationEpoch,
    TenantIsolationError,
)


def _valid_phase0_gate() -> Phase0ClosureGate:
    return Phase0ClosureGate(
        closed_decisions=frozenset(PHASE0_OPEN_DECISION_IDS),
        artifact_digest="a" * 64,
    )


def _valid_serving_binding() -> ServingContractBinding:
    return ServingContractBinding(
        backend=ServingBackendKind.OLLAMA,
        model_id="qwen2.5:27b-q4_K_M",
        model_digest="sha256:" + ("b" * 64),
        context_tokens=8192,
        max_output_tokens=1024,
        temperature=Decimal("0"),
    )


def _valid_27b_budget() -> DecimalMemoryBudget:
    return DecimalMemoryBudget(
        profile=PROFILE_27B_4BIT,
        total_decimal_gb=Decimal("13.5"),
        hot_tier_decimal_gb=Decimal("6.0"),
        warm_tier_decimal_gb=Decimal("5.5"),
        cold_tier_decimal_gb=Decimal("2.0"),
        block_size_bytes=2_000_000_000,
    )


def _tenant_context(
    tenant_id: str,
    roles: tuple[str, ...] = ("analyst",),
    clearance: ClearanceLevel = ClearanceLevel.CONFIDENTIAL,
) -> RetrievalSecurityContext:
    return RetrievalSecurityContext(
        tenant_id=tenant_id,
        principal_roles=frozenset(roles),
        clearance_level=clearance,
    )


def _run_seeded_trace(seed: int) -> tuple[tuple[str, ...], dict[str, KvTier]]:
    budget = _valid_27b_budget()
    ctx = _tenant_context("tenant-alpha")
    controller = Softspace2KvLifecycleController(
        phase0_gate=_valid_phase0_gate(),
        budget=budget,
        serving_binding=_valid_serving_binding(),
        initial_context=ctx,
        seed=seed,
    )
    # 8 blocos de 2.0 GB decimais (= 16.0 GB > 13.5 GB) forçam paging HOT->WARM->COLD e eviction.
    for idx in range(8):
        controller.allocate_block(
            sequence_id="seq-deterministic",
            block_index=idx,
            payload=f"kv-payload-{idx}".encode(),
            security_context=ctx,
            size_bytes_override=2_000_000_000,
        )
    snap = controller.state()
    return snap.eviction_log, snap.block_tiers


def test_kv_lifecycle_enforces_ss_i1_through_ss_i8_and_blocks_cross_tenant_reuse() -> None:
    """Teste consumidor obrigatório: exercita M1, M1b, M2, SS-I1..SS-I8 e TM-01..TM-08."""
    # SS-I1: Phase 0 incompleta falha fechado antes de inicializar o controlador.
    incomplete_gate = Phase0ClosureGate(
        closed_decisions=frozenset(PHASE0_OPEN_DECISION_IDS[:-1]),
        artifact_digest="a" * 64,
    )
    with pytest.raises(Phase0GateError, match="FAIL_CLOSED"):
        Softspace2KvLifecycleController(
            phase0_gate=incomplete_gate,
            budget=_valid_27b_budget(),
            serving_binding=_valid_serving_binding(),
            initial_context=_tenant_context("tenant-alpha"),
            seed=42,
        )

    # SS-I2 / TM-03: orçamento decimal < 13.5 GB para perfil 27b-4bit falha fechado.
    with pytest.raises(BudgetViolationError, match="FAIL_CLOSED"):
        DecimalMemoryBudget(
            profile=PROFILE_27B_4BIT,
            total_decimal_gb=Decimal("13.49"),
            hot_tier_decimal_gb=Decimal("6.00"),
            warm_tier_decimal_gb=Decimal("5.49"),
            cold_tier_decimal_gb=Decimal("2.00"),
        )

    # Verifica aritmética decimal estrita (13.5 GB decimais == 13_500_000_000 bytes, não GiB).
    budget = _valid_27b_budget()
    assert budget.total_decimal_gb == MIN_DECIMAL_GB_27B_4BIT
    assert budget.total_bytes == int(Decimal("13.5") * DECIMAL_GB_BYTES)

    ctx_alpha = _tenant_context("tenant-alpha", roles=("analyst", "ops"))
    ctx_beta = _tenant_context("tenant-beta", roles=("analyst",))

    controller = Softspace2KvLifecycleController(
        phase0_gate=_valid_phase0_gate(),
        budget=budget,
        serving_binding=_valid_serving_binding(),
        initial_context=ctx_alpha,
        seed=1337,
    )
    assert isinstance(controller, KvLifecycleController)

    # SS-I6 / TM-07: filtragem row-level em paridade com arkhe-rag::RetrievalSecurityContext.
    retrieval_candidates = [
        RetrievalChunkRef(
            chunk_id="chunk-ok",
            tenant_id="tenant-alpha",
            clearance_level=ClearanceLevel.INTERNAL,
            allowed_roles=frozenset({"analyst"}),
        ),
        RetrievalChunkRef(
            chunk_id="chunk-cross-tenant",
            tenant_id="tenant-beta",
            clearance_level=ClearanceLevel.PUBLIC,
            allowed_roles=frozenset({"analyst"}),
        ),
        RetrievalChunkRef(
            chunk_id="chunk-high-clearance",
            tenant_id="tenant-alpha",
            clearance_level=ClearanceLevel.RESTRICTED,
            allowed_roles=frozenset({"analyst"}),
        ),
        RetrievalChunkRef(
            chunk_id="chunk-missing-tenant",
            tenant_id=None,
            clearance_level=ClearanceLevel.PUBLIC,
        ),
        RetrievalChunkRef(
            chunk_id="chunk-wrong-role",
            tenant_id="tenant-alpha",
            clearance_level=ClearanceLevel.PUBLIC,
            allowed_roles=frozenset({"security-admin"}),
        ),
    ]
    authorized = controller.authorize_retrieval_chunks(retrieval_candidates, ctx_alpha)
    assert [c.chunk_id for c in authorized] == ["chunk-ok"]

    # M1: alocação de blocos KV com paging determinístico ao ultrapassar hot_tier (6.0 GB).
    b0 = controller.allocate_block(
        sequence_id="seq-1",
        block_index=0,
        payload=b"secret-alpha-prefix-0",
        security_context=ctx_alpha,
        retrieval_chunks=retrieval_candidates,
        size_bytes_override=2_000_000_000,
    )
    assert b0.audit_chunk_ids == ("chunk-ok",)
    b1 = controller.allocate_block(
        sequence_id="seq-1",
        block_index=1,
        payload=b"secret-alpha-prefix-1",
        security_context=ctx_alpha,
        size_bytes_override=2_000_000_000,
    )
    b2 = controller.allocate_block(
        sequence_id="seq-1",
        block_index=2,
        payload=b"secret-alpha-prefix-2",
        security_context=ctx_alpha,
        size_bytes_override=2_000_000_000,
    )
    # 4º bloco excede hot_tier (6.0 GB) -> dispara paging determinístico (HOT -> WARM).
    b3 = controller.allocate_block(
        sequence_id="seq-1",
        block_index=3,
        payload=b"secret-alpha-prefix-3",
        security_context=ctx_alpha,
        size_bytes_override=2_000_000_000,
    )
    assert b3.tier == KvTier.HOT
    assert b0.tier == KvTier.WARM
    assert b1.tier == KvTier.HOT
    assert b2.tier == KvTier.HOT

    # Promoção WARM -> HOT preserva integridade (SS-I3 / SS-I7).
    promoted = controller.promote_block(b0.block_id, ctx_alpha)
    assert promoted.tier == KvTier.HOT
    assert controller.read_block(b0.block_id, ctx_alpha) == b"secret-alpha-prefix-0"

    # SS-I4 / TM-04: determinismo bit-a-bit por seed fixa.
    log_run_1, tiers_run_1 = _run_seeded_trace(seed=2026)
    log_run_2, tiers_run_2 = _run_seeded_trace(seed=2026)
    assert log_run_1 == log_run_2
    assert tiers_run_1 == tiers_run_2
    assert len(log_run_1) > 0

    # SS-I1..SS-I8 todas verdadeiras antes da troca de tenant.
    invariants = controller.verify_invariants()
    assert tuple(invariants.keys()) == SOFTSPACE2_INVARIANTS
    assert all(invariants.values())
    snap_before_switch = controller.state()
    assert snap_before_switch.mitigations_verified == SOFTSPACE2_MITIGATIONS
    assert snap_before_switch.security_rejections_total >= 4

    # SS-I5 / TM-01 / TM-02 / TM-06: troca de tenant incrementa época, invalida e zera buffers.
    previous_buffers = [b0.payload, b1.payload, b2.payload, b3.payload]
    new_epoch = controller.switch_tenant(ctx_beta)
    assert isinstance(new_epoch, TenantIsolationEpoch)
    assert new_epoch.tenant_id == "tenant-beta"
    assert new_epoch.epoch == 2

    # Todos os buffers físicos do tenant anterior devem estar zerados (0x00).
    for buf in previous_buffers:
        assert all(byte == 0 for byte in buf)

    # Qualquer tentativa de leitura ou promoção cross-tenant / época antiga falha fechado.
    with pytest.raises(TenantIsolationError, match="FAIL_CLOSED"):
        controller.read_block(b0.block_id, ctx_beta)
    with pytest.raises(TenantIsolationError, match="FAIL_CLOSED"):
        controller.promote_block(b0.block_id, ctx_beta)
    with pytest.raises(TenantIsolationError, match="FAIL_CLOSED"):
        controller.read_block(b0.block_id, ctx_alpha)

    snap_after_switch = controller.state()
    assert snap_after_switch.hot_bytes_used == 0
    assert snap_after_switch.warm_bytes_used == 0
    assert snap_after_switch.cold_bytes_used == 0
    assert snap_after_switch.zeroized_blocks_total >= 4
    assert all(controller.verify_invariants().values())


def test_tm05_payload_tampering_detected_fail_closed() -> None:
    """TM-05 / SS-I7: adulteração em memória no buffer KV falha fechado na leitura e promoção."""
    ctx = _tenant_context("tenant-integrity")
    controller = Softspace2KvLifecycleController(
        phase0_gate=_valid_phase0_gate(),
        budget=_valid_27b_budget(),
        serving_binding=_valid_serving_binding(),
        initial_context=ctx,
        seed=7,
    )
    record = controller.allocate_block(
        sequence_id="seq-tamper",
        block_index=0,
        payload=b"authentic-kv-tensor",
        security_context=ctx,
        size_bytes_override=1_000_000_000,
    )
    # Adultera 1 byte diretamente no buffer sem atualizar payload_sha256.
    record.payload[0] ^= 0xFF
    with pytest.raises(IntegrityViolationError, match="FAIL_CLOSED"):
        controller.read_block(record.block_id, ctx)


def test_tm08_pinned_blocks_exhaustion_fails_closed_without_overflow() -> None:
    """TM-08 / SS-I8: blocos pinados não são desalojados e excesso de orçamento falha fechado."""
    ctx = _tenant_context("tenant-pinned")
    controller = Softspace2KvLifecycleController(
        phase0_gate=_valid_phase0_gate(),
        budget=_valid_27b_budget(),
        serving_binding=_valid_serving_binding(),
        initial_context=ctx,
        seed=99,
    )
    # 3 blocos pinados de 2.0 GB ocupam 100% do tier HOT (6.0 GB).
    for idx in range(3):
        controller.allocate_block(
            sequence_id="seq-pin",
            block_index=idx,
            payload=f"pinned-{idx}".encode(),
            security_context=ctx,
            pinned=True,
            size_bytes_override=2_000_000_000,
        )
    # Alocar mais 2.0 GB em HOT deve falhar fechado sem violar o teto nem desalojar pinados.
    with pytest.raises(BudgetViolationError, match="FAIL_CLOSED"):
        controller.allocate_block(
            sequence_id="seq-pin",
            block_index=3,
            payload=b"overflow",
            security_context=ctx,
            size_bytes_override=2_000_000_000,
        )
    snap = controller.state()
    assert snap.hot_bytes_used == 6_000_000_000
    assert all(controller.verify_invariants().values())


def test_tm03_rejects_float_budget_and_invalid_block_id() -> None:
    """TM-03: rejeita float no orçamento decimal e valida invariantes de KvBlockId."""
    with pytest.raises(BudgetViolationError, match="FAIL_CLOSED"):
        DecimalMemoryBudget(
            profile=PROFILE_27B_4BIT,
            total_decimal_gb=13.5,  # type: ignore[arg-type]
            hot_tier_decimal_gb=Decimal("6.0"),
            warm_tier_decimal_gb=Decimal("5.5"),
            cold_tier_decimal_gb=Decimal("2.0"),
        )
    with pytest.raises(TenantIsolationError, match="FAIL_CLOSED"):
        KvBlockId(tenant_id=" tenant-space ", epoch=1, sequence_id="s", block_index=0)
