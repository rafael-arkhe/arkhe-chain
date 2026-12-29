"""Testes consumidores dos contratos Softspace² M1, M1b e M2 (`SS-I1..SS-I8`, `TM-01..TM-08`)."""

from __future__ import annotations

import hashlib
import time
from decimal import Decimal

import pytest
from arkhe_runtime.softspace2_kv_lifecycle import (
    BYTES_PER_DECIMAL_GB,
    MIN_27B_4BIT_DECIMAL_GB,
    PHASE0_OPEN_DECISIONS,
    SOFTSPACE2_INVARIANTS,
    SOFTSPACE2_THREAT_MITIGATIONS,
    ChunkRejectionReason,
    ClearanceLevel,
    DecimalMemoryBudget,
    KvBlockId,
    KvLifecycleController,
    KvLifecycleError,
    KvTier,
    LocalServingContractBinding,
    Phase0ClosureGate,
    RetrievalChunkBinding,
    RetrievalSecurityContextBinding,
    Softspace2KvLifecycleController,
)


def _closed_phase0_gate() -> Phase0ClosureGate:
    digest = hashlib.sha256(",".join(PHASE0_OPEN_DECISIONS).encode("utf-8")).hexdigest()
    return Phase0ClosureGate(
        closed_decisions=frozenset(PHASE0_OPEN_DECISIONS),
        closure_manifest_sha256=digest,
    )


def _serving_27b_4bit() -> LocalServingContractBinding:
    return LocalServingContractBinding(
        backend="vllm",
        model_id="qwen2.5-27b-4bit",
        model_profile="27b-4bit",
        model_digest="sha256:" + ("a" * 64),
        context_tokens=8192,
        max_output_tokens=1024,
    )


def _tenant_ctx(
    tenant_id: str,
    *,
    roles: frozenset[str] = frozenset({"analyst"}),
    clearance: ClearanceLevel = ClearanceLevel.CONFIDENTIAL,
) -> RetrievalSecurityContextBinding:
    return RetrievalSecurityContextBinding(
        tenant_id=tenant_id,
        principal_roles=roles,
        clearance_level=clearance,
    )


def _budget_27b_4bit(
    *,
    total_gb: Decimal = Decimal("13.5"),
    weights_gb: Decimal = Decimal("13.499997"),
    hot_gb: Decimal = Decimal("0.000002"),
    warm_gb: Decimal = Decimal("0.000001"),
) -> DecimalMemoryBudget:
    """Cria orçamento decimal exato >= 13.5 GB com tiers compactos para exercitar paging/eviction."""
    return DecimalMemoryBudget(
        model_profile="27b-4bit",
        total_decimal_gb=total_gb,
        weights_decimal_gb=weights_gb,
        hot_tier_decimal_gb=hot_gb,
        warm_tier_decimal_gb=warm_gb,
    )


def _make_block(
    block_id: str,
    *,
    tenant_id: str,
    epoch: int,
    payload: bytes,
    layer_index: int = 0,
    sequence_slot: int = 0,
) -> KvBlockId:
    return KvBlockId(
        block_id=block_id,
        tenant_id=tenant_id,
        epoch=epoch,
        layer_index=layer_index,
        sequence_slot=sequence_slot,
        content_digest=hashlib.sha256(payload).hexdigest(),
    )


def test_kv_lifecycle_enforces_ss_i1_through_ss_i8_and_blocks_cross_tenant_reuse() -> None:
    """Teste consumidor obrigatório que exercita M1, M1b, M2, SS-I1..SS-I8 e TM-01..TM-08."""
    # SS-I2 / TM-03: piso decimal estrito de 13.5 GB decimais para perfil 27b-4bit
    under_floor_budget = DecimalMemoryBudget(
        model_profile="27b-4bit",
        total_decimal_gb=Decimal("13.499"),
        weights_decimal_gb=Decimal("13.0"),
        hot_tier_decimal_gb=Decimal("0.3"),
        warm_tier_decimal_gb=Decimal("0.199"),
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I2"):
        Softspace2KvLifecycleController(
            phase0_gate=_closed_phase0_gate(),
            budget=under_floor_budget,
            initial_security_context=_tenant_ctx("tenant-alpha"),
            serving_binding=_serving_27b_4bit(),
            deterministic_seed=42,
        )

    # SS-I1 / TM-08: bloqueia ativação se qualquer decisão OD-01..OD-25 estiver aberta
    incomplete_phase0 = Phase0ClosureGate(
        closed_decisions=frozenset(PHASE0_OPEN_DECISIONS[:-1]),
        closure_manifest_sha256="b" * 64,
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I1"):
        Softspace2KvLifecycleController(
            phase0_gate=incomplete_phase0,
            budget=_budget_27b_4bit(),
            initial_security_context=_tenant_ctx("tenant-alpha"),
            serving_binding=_serving_27b_4bit(),
            deterministic_seed=42,
        )

    # Inicialização canônica com 13.5 GB decimais (hot=2000 B, warm=1000 B)
    ctx_alpha = _tenant_ctx("tenant-alpha", roles=frozenset({"analyst", "finance"}))
    controller_a = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),
        initial_security_context=ctx_alpha,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261222,
    )
    controller_b = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),
        initial_security_context=ctx_alpha,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261222,
    )
    assert isinstance(controller_a, KvLifecycleController)

    # M1 + M1b: alocação, paging determinístico HOT->WARM e promoção WARM->HOT
    p1 = b"A" * 1000
    p2 = b"B" * 1000
    p3 = b"C" * 1000
    b1 = _make_block("blk-1", tenant_id="tenant-alpha", epoch=1, payload=p1, sequence_slot=0)
    b2 = _make_block("blk-2", tenant_id="tenant-alpha", epoch=1, payload=p2, sequence_slot=1)
    b3 = _make_block("blk-3", tenant_id="tenant-alpha", epoch=1, payload=p3, sequence_slot=2)

    for ctrl in (controller_a, controller_b):
        r1 = ctrl.allocate_block(b1, payload=p1, security_context=ctx_alpha)
        r2 = ctrl.allocate_block(b2, payload=p2, security_context=ctx_alpha)
        assert r1.tier is KvTier.HOT
        assert r2.tier is KvTier.HOT
        # Alocar b3 excede HOT (2000 B) -> paging determinístico para WARM (1000 B)
        r3 = ctrl.allocate_block(b3, payload=p3, security_context=ctx_alpha)
        assert r3.tier is KvTier.HOT

    state_a = controller_a.state()
    state_b = controller_b.state()
    # SS-I4 / TM-04: determinismo bit-a-bit sob seed fixa
    assert state_a.state_digest_sha256 == state_b.state_digest_sha256
    assert state_a.hot_blocks == state_b.hot_blocks
    assert state_a.warm_blocks == state_b.warm_blocks
    assert state_a.hot_bytes <= state_a.budget.hot_tier_cap_bytes
    assert state_a.warm_bytes <= state_a.budget.warm_tier_cap_bytes
    assert len(state_a.warm_blocks) == 1

    # Promoção WARM -> HOT mantendo limites decimais
    paged_block_id = state_a.warm_blocks[0]
    promoted_a = controller_a.promote_block(paged_block_id, security_context=ctx_alpha)
    promoted_b = controller_b.promote_block(paged_block_id, security_context=ctx_alpha)
    assert promoted_a.tier is KvTier.HOT
    assert promoted_b.tier is KvTier.HOT
    assert controller_a.state().state_digest_sha256 == controller_b.state().state_digest_sha256

    # SS-I7 / TM-06: acoplamento fail-closed ao RetrievalSecurityContext (arkhe-rag PR #1664)
    auth_report = controller_a.authorize_retrieval_for_kv(
        [
            RetrievalChunkBinding(
                chunk_id="chunk-ok",
                score=0.91,
                text="memória autorizada do tenant alpha",
                tenant_id="tenant-alpha",
                clearance_level=ClearanceLevel.INTERNAL,
                allowed_roles=frozenset({"analyst"}),
            ),
            RetrievalChunkBinding(
                chunk_id="chunk-cross-tenant",
                score=0.99,
                text="segredo de outro tenant",
                tenant_id="tenant-beta",
                clearance_level=ClearanceLevel.PUBLIC,
                allowed_roles=frozenset(),
            ),
            RetrievalChunkBinding(
                chunk_id="chunk-restricted",
                score=0.88,
                text="acima do clearance",
                tenant_id="tenant-alpha",
                clearance_level=ClearanceLevel.RESTRICTED,
                allowed_roles=frozenset({"analyst"}),
            ),
            RetrievalChunkBinding(
                chunk_id="chunk-wrong-role",
                score=0.77,
                text="papel não autorizado",
                tenant_id="tenant-alpha",
                clearance_level=ClearanceLevel.INTERNAL,
                allowed_roles=frozenset({"auditor-only"}),
            ),
        ],
        security_context=ctx_alpha,
    )
    assert [c.chunk_id for c in auth_report.authorized] == ["chunk-ok"]
    assert {r.chunk_id: r.reason for r in auth_report.rejections} == {
        "chunk-cross-tenant": ChunkRejectionReason.CROSS_TENANT_MISMATCH,
        "chunk-restricted": ChunkRejectionReason.INSUFFICIENT_CLEARANCE,
        "chunk-wrong-role": ChunkRejectionReason.INSUFFICIENT_ROLE,
    }

    # SS-I5 / SS-I6 / TM-01 / TM-02 / TM-05: troca de tenant zera/invalida blocos e bloqueia reuso
    ctx_beta = _tenant_ctx("tenant-beta", roles=frozenset({"analyst"}))
    switch_receipt = controller_a.switch_tenant(ctx_beta)
    assert switch_receipt.previous_tenant_id == "tenant-alpha"
    assert switch_receipt.previous_epoch == 1
    assert switch_receipt.new_tenant_id == "tenant-beta"
    assert switch_receipt.new_epoch == 2
    assert switch_receipt.all_buffers_zeroized is True
    assert switch_receipt.zeroized_bytes == 3000
    assert len(switch_receipt.invalidated_blocks) == 3

    post_switch_state = controller_a.state()
    assert post_switch_state.hot_bytes == 0
    assert post_switch_state.warm_bytes == 0
    assert post_switch_state.hot_blocks == ()
    assert post_switch_state.warm_blocks == ()
    assert post_switch_state.zeroized_block_count >= 3

    # Tentativa de reuso cross-tenant ou replay de época obsoleta deve falhar closed
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
        controller_a.access_block(b1, security_context=ctx_beta)
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
        controller_a.access_block(b1, security_context=ctx_alpha)
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
        controller_a.promote_block(paged_block_id, security_context=ctx_beta)

    # Mesmo voltando para tenant-alpha, época 1 continua bloqueada (TM-05)
    controller_a.switch_tenant(ctx_alpha)
    assert controller_a.state().active_epoch.epoch == 3
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
        controller_a.access_block(b1, security_context=ctx_alpha)

    # Verificação integral dos invariantes SS-I1..SS-I8 e mitigações TM-01..TM-08
    report = controller_a.verify_invariants()
    assert report.passed is True
    assert report.checked_invariants == SOFTSPACE2_INVARIANTS
    assert report.checked_mitigations == SOFTSPACE2_THREAT_MITIGATIONS
    assert report.violations == ()


def test_decimal_memory_budget_rejects_float_and_enforces_decimal_gb_units() -> None:
    """Garante aritmética decimal exata (10^9 bytes) e rejeição de float/GiB (SS-I2 / TM-03)."""
    budget = _budget_27b_4bit(total_gb=MIN_27B_4BIT_DECIMAL_GB)
    budget.validate()
    assert budget.total_bytes == 13_500_000_000
    assert BYTES_PER_DECIMAL_GB == 1_000_000_000

    # Float não é aceito para evitar drift binário e ambiguidade GiB vs GB decimal
    bad_float_budget = DecimalMemoryBudget(
        model_profile="27b-4bit",
        total_decimal_gb=13.5,  # type: ignore[arg-type]
        weights_decimal_gb=Decimal("13.0"),
        hot_tier_decimal_gb=Decimal("0.3"),
        warm_tier_decimal_gb=Decimal("0.2"),
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I2"):
        bad_float_budget.validate()


def test_serving_contract_binding_rejects_unpinned_model_digest() -> None:
    """Garante que `local_serving.rs` exija `model_digest` fixado em modo fail-closed (SS-I8 / TM-07)."""
    unpinned = LocalServingContractBinding(
        backend="ollama",
        model_id="qwen2.5:27b-q4_K_M",
        model_profile="27b-4bit",
        model_digest="   ",
        context_tokens=8192,
        max_output_tokens=1024,
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I8"):
        Softspace2KvLifecycleController(
            phase0_gate=_closed_phase0_gate(),
            budget=_budget_27b_4bit(),
            initial_security_context=_tenant_ctx("tenant-alpha"),
            serving_binding=unpinned,
            deterministic_seed=7,
        )


def test_deterministic_eviction_zeroizes_warm_blocks_under_pressure() -> None:
    """Valida que eviction de WARM_PAGED zera buffers e preserva determinismo sob seed fixa (SS-I3/SS-I4/TM-02)."""
    ctx = _tenant_ctx("tenant-evict")
    ctrl = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),  # hot=2000 B, warm=1000 B
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=99,
    )
    for idx in range(4):
        payload = bytes([65 + idx]) * 1000
        blk = _make_block(
            f"blk-evict-{idx}",
            tenant_id="tenant-evict",
            epoch=1,
            payload=payload,
            sequence_slot=idx,
        )
        ctrl.allocate_block(blk, payload=payload, security_context=ctx)

    st = ctrl.state()
    assert st.hot_bytes == 2000
    assert st.warm_bytes == 1000
    assert st.eviction_count >= 1
    assert st.zeroized_block_count >= 1
    assert ctrl.verify_invariants().passed is True


def test_pinned_hot_blocks_fail_closed_when_eviction_impossible() -> None:
    """Garante falha fechada quando todos os blocos HOT estão pinned e há pressão de memória (SS-I2/TM-03)."""
    ctx = _tenant_ctx("tenant-pinned")
    ctrl = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),  # hot=2000 B, warm=1000 B
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=11,
    )
    for idx in range(2):
        payload = bytes([80 + idx]) * 1000
        blk = _make_block(
            f"pin-{idx}", tenant_id="tenant-pinned", epoch=1, payload=payload, sequence_slot=idx
        )
        ctrl.allocate_block(blk, payload=payload, security_context=ctx, pinned=True)

    overflow_payload = b"Z" * 1000
    overflow_blk = _make_block(
        "pin-overflow", tenant_id="tenant-pinned", epoch=1, payload=overflow_payload
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I2"):
        ctrl.allocate_block(overflow_blk, payload=overflow_payload, security_context=ctx)


def test_rag_coupling_rejects_missing_tenant_clearance_and_non_finite_scores() -> None:
    """Valida paridade fail-closed com `cognition/arkhe-rag/src/retrieval.rs` (SS-I7/TM-06)."""
    ctx = _tenant_ctx("tenant-rag", roles=frozenset({"ops"}), clearance=ClearanceLevel.INTERNAL)
    ctrl = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=5,
    )
    report = ctrl.authorize_retrieval_for_kv(
        [
            RetrievalChunkBinding(
                chunk_id="chunk-nan",
                score=float("nan"),
                text="inválido",
                tenant_id="tenant-rag",
                clearance_level=ClearanceLevel.PUBLIC,
            ),
            RetrievalChunkBinding(
                chunk_id="chunk-no-tenant",
                score=0.5,
                text="sem tenant",
                tenant_id=None,
                clearance_level=ClearanceLevel.PUBLIC,
            ),
            RetrievalChunkBinding(
                chunk_id="chunk-no-clearance",
                score=0.5,
                text="sem clearance",
                tenant_id="tenant-rag",
                clearance_level=None,
            ),
        ],
        security_context=ctx,
    )
    assert report.authorized == ()
    assert {r.chunk_id: r.reason for r in report.rejections} == {
        "chunk-nan": ChunkRejectionReason.INVALID_CHUNK_METADATA,
        "chunk-no-tenant": ChunkRejectionReason.MISSING_TENANT_ID,
        "chunk-no-clearance": ChunkRejectionReason.MISSING_CLEARANCE_LEVEL,
    }


def test_access_and_promote_detect_payload_tampering_fail_closed() -> None:
    """Garante detecção fail-closed de adulteração de buffer KV em leitura, promoção e auditoria (SS-I3/TM-05)."""
    ctx = _tenant_ctx("tenant-integrity")
    ctrl = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),  # hot=2000 B, warm=1000 B
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=19,
    )
    payload_hot = b"H" * 1000
    blk_hot = _make_block("blk-hot", tenant_id="tenant-integrity", epoch=1, payload=payload_hot)
    ctrl.allocate_block(blk_hot, payload=payload_hot, security_context=ctx)

    payload_warm = b"W" * 1000
    blk_warm = _make_block(
        "blk-warm", tenant_id="tenant-integrity", epoch=1, payload=payload_warm, sequence_slot=1
    )
    ctrl.allocate_block(blk_warm, payload=payload_warm, security_context=ctx)

    # Força paging determinístico de um bloco para WARM_PAGED
    decisions = ctrl.page_out_deterministic(1000)
    assert len(decisions) == 1
    warm_block_id = decisions[0].block_id
    hot_block_id = blk_hot if warm_block_id == blk_warm else blk_warm

    # Adultera 1 byte no buffer HOT
    ctrl._hot_entries[hot_block_id.block_id].buffer[0] ^= 0xFF
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I3.*TM-05"):
        ctrl.access_block(hot_block_id, security_context=ctx)
    report = ctrl.verify_invariants()
    assert report.passed is False
    assert any("TM-05" in violation for violation in report.violations)

    # Adultera 1 byte no buffer WARM_PAGED e garante bloqueio na promoção
    ctrl._warm_entries[warm_block_id.block_id].buffer[0] ^= 0xFF
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I3.*TM-05"):
        ctrl.promote_block(warm_block_id, security_context=ctx)


def test_kv_lifecycle_phase0_closure_gate_binds_normative_contract() -> None:
    """Garante que `Phase0ClosureGate` consome diretamente o contrato normativo selado `OD-01`–`OD-25`."""
    from arkhe_runtime.softspace2_phase0 import (
        ContractFreezeStatus,
        Phase0FreezeEvaluator,
        default_contract_path,
        load_phase0_contract_decisions,
    )

    decisions = load_phase0_contract_decisions(default_contract_path())
    frozen_eval = Phase0FreezeEvaluator().require_frozen(decisions)
    assert frozen_eval.contract_status is ContractFreezeStatus.FROZEN
    assert frozen_eval.freeze_manifest_sha256 is not None

    closure_gate = Phase0ClosureGate(
        closed_decisions=frozenset(frozen_eval.closed_decisions),
        closure_manifest_sha256=frozen_eval.freeze_manifest_sha256,
    )
    closure_gate.validate()

    ctx = _tenant_ctx("tenant-phase0-contract")
    controller = Softspace2KvLifecycleController(
        phase0_gate=closure_gate,
        budget=_budget_27b_4bit(),
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261222,
    )
    payload = b"N" * 512
    blk = _make_block("blk-normative", tenant_id="tenant-phase0-contract", epoch=1, payload=payload)
    record = controller.allocate_block(blk, payload=payload, security_context=ctx)
    assert record.tier is KvTier.HOT
    assert controller.verify_invariants().passed is True


def test_kv_canonical_digest_enforces_nfc_jcs_and_rejects_nan() -> None:
    """Teste consumidor obrigatório (`F0-I03`): exige `UTF-8 -> NFC -> RFC 8785 JCS` no KV lifecycle."""
    import unicodedata

    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.softspace2_kv_lifecycle import _canonical_sha256

    nfc_label = unicodedata.normalize("NFC", "Decisão")
    nfd_label = unicodedata.normalize("NFD", "Decisão")
    assert nfc_label != nfd_label

    # Equivalência NFC == NFD no helper canônico e paridade com sha256_jcs_canonical
    assert _canonical_sha256({"label": nfc_label}) == _canonical_sha256({"label": nfd_label})
    assert _canonical_sha256({"label": nfd_label}) == sha256_jcs_canonical({"label": nfc_label})

    # Equivalência NFC == NFD no estado/nonce emitidos pelo controlador KV consumidor
    ctrl_nfc = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),
        initial_security_context=_tenant_ctx(f"tenant-{nfc_label}"),
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261223,
    )
    ctrl_nfd = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=_budget_27b_4bit(),
        initial_security_context=_tenant_ctx(f"tenant-{nfd_label}"),
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261223,
    )
    assert ctrl_nfc.state().state_digest_sha256 == ctrl_nfd.state().state_digest_sha256

    # Rejeição fail-closed de valores não finitos (NaN, +Inf, -Inf)
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
            _canonical_sha256({"metric": bad_value})

    # Rejeição fail-closed de colisão de chaves após normalização NFC
    nfc_key = unicodedata.normalize("NFC", "café")
    nfd_key = unicodedata.normalize("NFD", "café")
    assert nfc_key != nfd_key
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:"):
        _canonical_sha256({nfc_key: 1, nfd_key: 2})


def test_failed_allocate_and_promote_preserve_warm_blocks_and_state_digest_atomically() -> None:
    """Teste consumidor fail-first: falhas em allocate/promote não podem mutar estado nem zerar WARM."""
    ctx = _tenant_ctx("tenant-atomic")

    # Cenário 1: HOT=1000B, WARM=500B; HOT=[b1(400B, unpinned), b2(500B, pinned)], WARM=[w0(400B, unpinned)]
    budget_alloc = _budget_27b_4bit(
        weights_gb=Decimal("13.4999985"),
        hot_gb=Decimal("0.0000010"),
        warm_gb=Decimal("0.0000005"),
    )
    assert budget_alloc.hot_tier_cap_bytes == 1000
    assert budget_alloc.warm_tier_cap_bytes == 500

    ctrl = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=budget_alloc,
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261227,
    )

    p_w0 = b"W" * 400
    p_b1 = b"1" * 400
    p_b2 = b"2" * 500
    p_b3 = b"3" * 600
    w0 = _make_block("w0", tenant_id="tenant-atomic", epoch=1, payload=p_w0, sequence_slot=0)
    b1 = _make_block("b1", tenant_id="tenant-atomic", epoch=1, payload=p_b1, sequence_slot=1)
    b2 = _make_block("b2", tenant_id="tenant-atomic", epoch=1, payload=p_b2, sequence_slot=2)
    b3 = _make_block("b3", tenant_id="tenant-atomic", epoch=1, payload=p_b3, sequence_slot=3)

    ctrl.allocate_block(w0, payload=p_w0, security_context=ctx, pinned=False)
    ctrl.page_out_deterministic(400)
    ctrl.allocate_block(b1, payload=p_b1, security_context=ctx, pinned=False)
    ctrl.allocate_block(b2, payload=p_b2, security_context=ctx, pinned=True)

    before_alloc = ctrl.state()
    assert before_alloc.hot_bytes == 900
    assert before_alloc.warm_bytes == 400
    assert before_alloc.zeroized_block_count == 0
    assert bytes(ctrl._warm_entries["w0"].buffer) == p_w0

    # Tentar alocar b3(600B) exige liberar 500B de HOT, mas só há 400B unpinned -> falha atômica
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I2"):
        ctrl.allocate_block(b3, payload=p_b3, security_context=ctx, pinned=False)

    after_alloc = ctrl.state()
    assert after_alloc.state_digest_sha256 == before_alloc.state_digest_sha256
    assert after_alloc.hot_blocks == before_alloc.hot_blocks
    assert after_alloc.warm_blocks == before_alloc.warm_blocks
    assert after_alloc.hot_bytes == before_alloc.hot_bytes
    assert after_alloc.warm_bytes == before_alloc.warm_bytes
    assert after_alloc.zeroized_block_count == before_alloc.zeroized_block_count
    assert after_alloc.eviction_count == before_alloc.eviction_count
    assert after_alloc.paging_count == before_alloc.paging_count
    assert bytes(ctrl._warm_entries["w0"].buffer) == p_w0
    assert ctrl.verify_invariants().passed is True

    # Cenário 2: promote_block incompatível também deve falhar atomicamente preservando WARM e digest
    budget_promote = _budget_27b_4bit(
        weights_gb=Decimal("13.4999980"),
        hot_gb=Decimal("0.0000010"),
        warm_gb=Decimal("0.0000010"),
    )
    ctrl_promote = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=budget_promote,
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=20261227,
    )

    p_w_keep = b"K" * 400
    p_w_big = b"M" * 600
    p_h_unpinned = b"U" * 300
    p_h_pinned = b"P" * 600
    w_keep = _make_block(
        "w-keep", tenant_id="tenant-atomic", epoch=1, payload=p_w_keep, sequence_slot=0
    )
    w_big = _make_block(
        "w-big", tenant_id="tenant-atomic", epoch=1, payload=p_w_big, sequence_slot=1
    )
    h_unpinned = _make_block(
        "h-unpinned", tenant_id="tenant-atomic", epoch=1, payload=p_h_unpinned, sequence_slot=2
    )
    h_pinned = _make_block(
        "h-pinned", tenant_id="tenant-atomic", epoch=1, payload=p_h_pinned, sequence_slot=3
    )

    ctrl_promote.allocate_block(w_keep, payload=p_w_keep, security_context=ctx, pinned=False)
    ctrl_promote.allocate_block(w_big, payload=p_w_big, security_context=ctx, pinned=False)
    ctrl_promote.page_out_deterministic(1000)
    ctrl_promote.allocate_block(
        h_unpinned, payload=p_h_unpinned, security_context=ctx, pinned=False
    )
    ctrl_promote.allocate_block(h_pinned, payload=p_h_pinned, security_context=ctx, pinned=True)

    before_promote = ctrl_promote.state()
    assert before_promote.hot_bytes == 900
    assert before_promote.warm_bytes == 1000
    assert before_promote.zeroized_block_count == 0

    # Promover w_big(600B) exige liberar 500B de HOT, mas só há 300B unpinned -> falha atômica
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I2"):
        ctrl_promote.promote_block(w_big, security_context=ctx)

    after_promote = ctrl_promote.state()
    assert after_promote.state_digest_sha256 == before_promote.state_digest_sha256
    assert after_promote.hot_blocks == before_promote.hot_blocks
    assert after_promote.warm_blocks == before_promote.warm_blocks
    assert after_promote.hot_bytes == before_promote.hot_bytes
    assert after_promote.warm_bytes == before_promote.warm_bytes
    assert after_promote.zeroized_block_count == before_promote.zeroized_block_count
    assert after_promote.eviction_count == before_promote.eviction_count
    assert after_promote.paging_count == before_promote.paging_count
    assert bytes(ctrl_promote._warm_entries["w-keep"].buffer) == p_w_keep
    assert bytes(ctrl_promote._warm_entries["w-big"].buffer) == p_w_big
    assert ctrl_promote.access_block(w_keep, security_context=ctx).tier is KvTier.WARM_PAGED
    assert ctrl_promote.verify_invariants().passed is True


def test_page_out_deterministic_min_heap_parity_and_subquadratic_scaling() -> None:
    """Valida paridade bit-a-bit de EvictionDecision/digest e escalabilidade O(k log N) em N=2000."""
    ctx = _tenant_ctx("tenant-heap")
    seed = 20261227

    # Parte 1: paridade bit-a-bit contra oráculo de ordenação canônica (tick, tiebreak, block_id)
    budget_parity = _budget_27b_4bit(
        weights_gb=Decimal("13.499990"),
        hot_gb=Decimal("0.000008"),
        warm_gb=Decimal("0.000002"),
    )
    ctrl_a = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=budget_parity,
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=seed,
    )
    ctrl_b = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=budget_parity,
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=seed,
    )

    blocks: list[KvBlockId] = []
    # Oráculo local: acompanha (last_access_tick, tiebreak_digest, size_bytes, pinned)
    oracle_hot: dict[str, tuple[int, str, int, bool, KvBlockId]] = {}
    oracle_warm: dict[str, tuple[int, str, int, bool, KvBlockId]] = {}
    oracle_tick = 0

    for idx in range(40):
        payload = bytes([33 + (idx % 90)]) * 200
        blk = _make_block(
            f"blk-{idx:03d}",
            tenant_id="tenant-heap",
            epoch=1,
            payload=payload,
            sequence_slot=idx,
        )
        blocks.append(blk)
        is_pinned = idx % 10 == 0
        ctrl_a.allocate_block(blk, payload=payload, security_context=ctx, pinned=is_pinned)
        ctrl_b.allocate_block(blk, payload=payload, security_context=ctx, pinned=is_pinned)
        oracle_tick += 1
        tiebreak = hashlib.sha256(f"{seed}:{blk.block_id}".encode()).hexdigest()
        oracle_hot[blk.block_id] = (oracle_tick, tiebreak, 200, is_pinned, blk)

    # Acessa alguns blocos para exercitar atualização de tick e lazy deletion no heap
    for idx in (1, 3, 5, 7, 1, 9, 15, 21):
        ctrl_a.access_block(blocks[idx], security_context=ctx)
        ctrl_b.access_block(blocks[idx], security_context=ctx)
        oracle_tick += 1
        old_tick, tiebreak, size_b, is_pinned, blk = oracle_hot[blocks[idx].block_id]
        assert oracle_tick > old_tick
        oracle_hot[blk.block_id] = (oracle_tick, tiebreak, size_b, is_pinned, blk)

    decisions_a = ctrl_a.page_out_deterministic(6000)
    decisions_b = ctrl_b.page_out_deterministic(6000)
    assert decisions_a == decisions_b
    assert ctrl_a.state().state_digest_sha256 == ctrl_b.state().state_digest_sha256

    # Simula o oráculo canônico para verificar paridade exata de cada EvictionDecision
    expected_decisions: list[tuple[str, KvTier, KvTier, int, str, bool]] = []
    freed = 0
    warm_bytes = 0
    while freed < 6000:
        hot_key = min(
            (k for k, v in oracle_hot.items() if not v[3]),
            key=lambda k: (oracle_hot[k][0], oracle_hot[k][1], k),
        )
        tick_h, tb_h, sz_h, pin_h, blk_h = oracle_hot.pop(hot_key)
        freed += sz_h
        while warm_bytes + sz_h > budget_parity.warm_tier_cap_bytes:
            warm_key = min(
                (k for k, v in oracle_warm.items() if not v[3]),
                key=lambda k: (oracle_warm[k][0], oracle_warm[k][1], k),
            )
            _, tb_w, sz_w, _, blk_w = oracle_warm.pop(warm_key)
            warm_bytes -= sz_w
            expected_decisions.append(
                (blk_w.block_id, KvTier.WARM_PAGED, KvTier.ZEROIZED, sz_w, tb_w, True)
            )
        oracle_warm[hot_key] = (tick_h, tb_h, sz_h, pin_h, blk_h)
        warm_bytes += sz_h
        expected_decisions.append(
            (blk_h.block_id, KvTier.HOT, KvTier.WARM_PAGED, sz_h, tb_h, False)
        )

    actual_decisions = [
        (d.block_id.block_id, d.from_tier, d.to_tier, d.freed_bytes, d.tiebreak_digest, d.zeroized)
        for d in decisions_a
    ]
    assert actual_decisions == expected_decisions
    assert ctrl_a.verify_invariants().passed is True

    # Parte 2: orçamento de tempo compatível com O(k log N) em N=2000
    n_blocks = 2000
    block_size = 100
    budget_scale = _budget_27b_4bit(
        weights_gb=Decimal("13.499700"),
        hot_gb=Decimal("0.000200"),
        warm_gb=Decimal("0.000100"),
    )
    ctrl_scale = Softspace2KvLifecycleController(
        phase0_gate=_closed_phase0_gate(),
        budget=budget_scale,
        initial_security_context=ctx,
        serving_binding=_serving_27b_4bit(),
        deterministic_seed=seed,
    )
    payload_scale = b"S" * block_size
    digest_scale = hashlib.sha256(payload_scale).hexdigest()
    scale_blocks: list[KvBlockId] = []
    for idx in range(n_blocks):
        blk = KvBlockId(
            block_id=f"scale-{idx:04d}",
            tenant_id="tenant-heap",
            epoch=1,
            layer_index=0,
            sequence_slot=idx,
            content_digest=digest_scale,
        )
        scale_blocks.append(blk)
        ctrl_scale.allocate_block(blk, payload=payload_scale, security_context=ctx, pinned=False)

    # Exercita atualizações de acesso (lazy deletion) antes de drenar o pool inteiro
    for idx in range(0, n_blocks, 10):
        ctrl_scale.access_block(scale_blocks[idx], security_context=ctx)

    started = time.perf_counter()
    scale_decisions = ctrl_scale.page_out_deterministic(n_blocks * block_size)
    elapsed_seconds = time.perf_counter() - started

    assert len(scale_decisions) == 3000  # 2000 HOT->WARM + 1000 WARM->ZEROIZED
    assert ctrl_scale.state().hot_bytes == 0
    assert ctrl_scale.state().warm_bytes == 100_000
    assert elapsed_seconds < 1.0, (
        f"page_out_deterministic em N={n_blocks} levou {elapsed_seconds:.3f}s "
        "(acima do orçamento subquadrático de 1.0s)"
    )
    assert ctrl_scale.verify_invariants().passed is True


@pytest.mark.parametrize(
    "bad_digest",
    [
        "aa" + (" " * 60) + "bb",
        ("a" * 60) + "\t\nbb",
        ("a" * 63) + "\n",
        "\t" + ("a" * 63),
        "A" * 64,
        ("a" * 63) + "F",
    ],
)
def test_softspace2_kv_lifecycle_rejects_non_strict_sha256_digests(bad_digest: str) -> None:
    """Rejeita whitespace interno, tabs/newlines e hex maiúsculo em digests SHA-256."""
    gate = Phase0ClosureGate(
        closed_decisions=frozenset(PHASE0_OPEN_DECISIONS),
        closure_manifest_sha256=bad_digest,
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I1"):
        gate.validate()

    blk = KvBlockId(
        block_id="blk-bad-digest",
        tenant_id="tenant-alpha",
        epoch=1,
        layer_index=0,
        sequence_slot=0,
        content_digest=bad_digest,
    )
    with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I3"):
        blk.validate()


def test_f01_sha256_hex_rejects_internal_whitespace_and_uppercase_hex() -> None:
    """Regra F0.1: digests SHA-256 em KvBlockId e Phase0ClosureGate exigem 64 hex ASCII minúsculos."""
    malformed_digests: tuple[object, ...] = (
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        "A" * 64,
        "a" * 63 + "F",
        123,
    )

    for bad_digest in malformed_digests:
        bad_block = KvBlockId(
            block_id="blk-bad-digest",
            tenant_id="tenant-alpha",
            epoch=1,
            layer_index=0,
            sequence_slot=0,
            content_digest=bad_digest,  # type: ignore[arg-type]
        )
        with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I3"):
            bad_block.validate()

        bad_gate = Phase0ClosureGate(
            closed_decisions=frozenset(PHASE0_OPEN_DECISIONS),
            closure_manifest_sha256=bad_digest,  # type: ignore[arg-type]
        )
        with pytest.raises(KvLifecycleError, match="FAIL_CLOSED:.*SS-I1"):
            bad_gate.validate()
