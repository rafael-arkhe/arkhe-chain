"""Testes consumidores ACAL para promoção de modelos e portão pré-registrado em `arkhe_runtime.stylus_gate`."""

from __future__ import annotations

import struct
from dataclasses import replace

import numpy as np
import pytest
from arkhe_runtime.agievm_ablation_contract import (
    ABLATION_MMR_LEAF_DOMAIN,
    MIN_PAIRED_SEEDS,
    AblationContract,
    AblationGateRejectedError,
    AblationVerdict,
    SignedAblationVerdict,
    WormGraphCheckpointPayload,
)
from arkhe_runtime.episodic_memory import keccak256
from arkhe_runtime.stylus_gate import (
    ACAL_ABLATION_DOMAIN_TAG,
    ACAL_MAX_P_VALUE_FP,
    ACAL_MIN_SEEDS,
    ANCHOR_CHECKPOINT_SELECTOR,
    ANCHOR_CHECKPOINT_SIGNATURE,
    AcalAblationEvidence,
    AcalAblationRejectedError,
    PreregisteredAblationGate,
    SelfModelAblationTarget,
    SignedAcalAblationReceipt,
    StylusGateClient,
    StylusSubmissionResult,
    StylusTransitionPayload,
    build_signed_ablation_receipt_from_eval_report,
    build_signed_stylus_transition,
    compute_ablation_digest,
    compute_ablation_profile_digest,
    compute_welch_t_test,
    compute_wormgraph_mmr_root,
    encode_anchor_checkpoint_calldata,
    verify_ablation_receipt,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_abi import encode as abi_encode


def _sample_transition_payload(signing_key: Ed25519PrivateKey) -> StylusTransitionPayload:
    gate = PreregisteredAblationGate(SelfModelAblationTarget)
    verdict = gate.evaluate_paired_ablation()
    signed_verdict = gate.sign_verdict(verdict, signing_key)
    return build_signed_stylus_transition(
        proposal_id="acal-promotion-prop-1",
        model_id_after="arkhe-acal-v2",
        target_model_address="0x2222222222222222222222222222222222222222",
        target_scope="lifelong_projector.encoder",
        weights_before=[0.0, 0.0],
        weights_after=[1.0, 0.0],
        budget_ratio=0.25,
        forgetting_estimate=0.05,
        nonce=1,
        signing_key=signing_key,
        ablation_verdict=signed_verdict,
    )


def _sample_eval_report(
    *,
    case_id: str = "acal-gwt-hot-lesion-metacognition-01",
    lesion_target: str = "lesion_metacognition",
    seed_count: int = 20,
    p_value_upper_bound: float = 0.0012,
    coupled_mean: float = 0.11,
    lesioned_mean: float = 0.46,
    fail_closed_triggered: bool = False,
    passed: bool = True,
) -> dict[str, object]:
    """Constrói um `AcalCaseReport` no formato JSON emitido por `arkhe-eval-worker.rs`."""
    return {
        "schema_version": "acal-bench/v1",
        "case_id": case_id,
        "protocol": "gwt_hot",
        "lesion_target": lesion_target,
        "tau_status": "derivado_simulacao_em_memoria",
        "tau_label": "DERIVADO",
        "criteria_tau_status": "derivado_simulacao_em_memoria",
        "criteria_tau_label": "DERIVADO",
        "seed_count": seed_count,
        "welch_t_statistic": 8.42,
        "welch_df": 34.0,
        "p_value_upper_bound": p_value_upper_bound,
        "derived_threshold": 0.28,
        "coupled_mean": coupled_mean,
        "lesioned_mean": lesioned_mean,
        "first_order_abs_drift": None,
        "expect_fail_closed": False,
        "fail_closed_triggered": fail_closed_triggered,
        "passed": passed,
        "notes": "paired multi-seed ablation report from arkhe-eval-worker.rs",
    }


def test_stylus_gate_rejects_promotion_without_paired_ablation_separation() -> None:
    """Rejeita fail-closed promoções sem recibo válido ou sem separação estatística ACAL (`p < 0.05`, `n >= 20`)."""
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x31] * 32))
    payload = _sample_transition_payload(signing_key)
    transport_calls = 0

    def _never_called_transport(
        _addr: str, calldata: bytes, p: StylusTransitionPayload
    ) -> StylusSubmissionResult:
        nonlocal transport_calls
        transport_calls += 1
        return StylusSubmissionResult(
            approved=True,
            status_code=0,
            status="AUTHORIZED_FOR_INTEGRATION",
            recomputed_delta_norm_fp=p.declared_delta_norm_fp,
            model_hash_after_hex=p.model_hash_after.hex(),
            proof_hash_hex=p.signing_digest.hex(),
            calldata_hex="0x" + calldata.hex(),
        )

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        transport=_never_called_transport,
    )

    # 1. Recibo ausente -> REJECTED_MISSING_ABLATION_EVIDENCE
    with pytest.raises(AcalAblationRejectedError) as missing_exc:
        client.verify_promotion_with_ablation(payload, None)
    assert missing_exc.value.reason_code == "REJECTED_MISSING_ABLATION_EVIDENCE"

    # 2. Lesão no-op (`noop_negative_control` ou médias idênticas) -> REJECTED_ABLATION_NOT_SIGNIFICANT
    noop_report = _sample_eval_report(
        case_id="acal-noop-control",
        lesion_target="noop_negative_control",
        coupled_mean=0.11,
        lesioned_mean=0.11,
    )
    noop_receipt = build_signed_ablation_receipt_from_eval_report(noop_report, signing_key)
    with pytest.raises(AcalAblationRejectedError) as noop_exc:
        client.verify_promotion_with_ablation(payload, noop_receipt)
    assert noop_exc.value.reason_code == "REJECTED_ABLATION_NOT_SIGNIFICANT"

    # 3. Lesão `lesion_metacognition` sem degradação funcional (lesioned_mean == coupled_mean) -> REJECTED_ABLATION_NOT_SIGNIFICANT
    flat_report = _sample_eval_report(
        case_id="acal-flat-lesion",
        lesion_target="lesion_metacognition",
        coupled_mean=0.15,
        lesioned_mean=0.15,
    )
    flat_receipt = build_signed_ablation_receipt_from_eval_report(flat_report, signing_key)
    with pytest.raises(AcalAblationRejectedError) as flat_exc:
        client.verify_promotion_with_ablation(payload, flat_receipt)
    assert flat_exc.value.reason_code == "REJECTED_ABLATION_NOT_SIGNIFICANT"

    # 4. Welch t-test não significativo (`p = 0.05` no limite exclusivo e `p = 0.25`) -> REJECTED_ABLATION_NOT_SIGNIFICANT
    for non_sig_p in (0.05, 0.25):
        non_sig_report = _sample_eval_report(
            case_id=f"acal-high-p-{non_sig_p}",
            p_value_upper_bound=non_sig_p,
        )
        non_sig_receipt = build_signed_ablation_receipt_from_eval_report(
            non_sig_report, signing_key
        )
        with pytest.raises(AcalAblationRejectedError) as p_exc:
            client.verify_promotion_with_ablation(payload, non_sig_receipt)
        assert p_exc.value.reason_code == "REJECTED_ABLATION_NOT_SIGNIFICANT"

    # 5. Menos de 20 seeds pareadas (`seed_count = 19 < ACAL_MIN_SEEDS`) -> REJECTED_ABLATION_NOT_SIGNIFICANT
    few_seeds_report = _sample_eval_report(
        case_id="acal-few-seeds",
        seed_count=ACAL_MIN_SEEDS - 1,
    )
    few_seeds_receipt = build_signed_ablation_receipt_from_eval_report(
        few_seeds_report, signing_key
    )
    with pytest.raises(AcalAblationRejectedError) as seed_exc:
        client.verify_promotion_with_ablation(payload, few_seeds_receipt)
    assert seed_exc.value.reason_code == "REJECTED_ABLATION_NOT_SIGNIFICANT"

    # 6. Digest adulterado -> REJECTED_MISSING_ABLATION_EVIDENCE
    valid_receipt = build_signed_ablation_receipt_from_eval_report(
        _sample_eval_report(), signing_key
    )
    tampered_receipt = SignedAcalAblationReceipt(
        evidence=valid_receipt.evidence,
        ablation_digest=bytes([0xEE] * 32),
        signature=valid_receipt.signature,
        signer_pubkey=valid_receipt.signer_pubkey,
        lesion_target=valid_receipt.lesion_target,
    )
    with pytest.raises(AcalAblationRejectedError) as tamper_exc:
        client.verify_promotion_with_ablation(payload, tampered_receipt)
    assert tamper_exc.value.reason_code == "REJECTED_MISSING_ABLATION_EVIDENCE"

    assert transport_calls == 0


def test_stylus_gate_accepts_paired_acal_ablation_from_eval_worker_reports() -> None:
    """Aceita recibos assinados de `lesion_metacognition` e `lesion_broadcast` com `n >= 20` e `p < 0.05`."""
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([0x52] * 32))
    payload = _sample_transition_payload(signing_key)
    seen_calls = 0

    def _ok_transport(
        _addr: str, calldata: bytes, p: StylusTransitionPayload
    ) -> StylusSubmissionResult:
        nonlocal seen_calls
        seen_calls += 1
        return StylusSubmissionResult(
            approved=True,
            status_code=0,
            status="AUTHORIZED_FOR_INTEGRATION",
            recomputed_delta_norm_fp=p.declared_delta_norm_fp,
            model_hash_after_hex=p.model_hash_after.hex(),
            proof_hash_hex=p.signing_digest.hex(),
            calldata_hex="0x" + calldata.hex(),
        )

    client = StylusGateClient(
        contract_address="0x1111111111111111111111111111111111111111",
        transport=_ok_transport,
    )

    reports = [
        _sample_eval_report(
            case_id="acal-gwt-hot-metacog-v1",
            lesion_target="lesion_metacognition",
            seed_count=20,
            p_value_upper_bound=0.002,
            coupled_mean=0.10,
            lesioned_mean=0.45,
        ),
        _sample_eval_report(
            case_id="acal-gwt-hot-broadcast-v2",
            lesion_target="lesion_broadcast",
            seed_count=24,
            p_value_upper_bound=0.0005,
            coupled_mean=0.88,
            lesioned_mean=0.0,
        ),
    ]

    for rep in reports:
        receipt = build_signed_ablation_receipt_from_eval_report(rep, signing_key)
        assert receipt.evidence.seed_count >= ACAL_MIN_SEEDS
        assert receipt.evidence.p_value_fp < ACAL_MAX_P_VALUE_FP
        assert receipt.evidence.lesion_degraded is True
        ok, reason = verify_ablation_receipt(receipt, authorized_pubkeys=(receipt.signer_pubkey,))
        assert ok is True
        assert reason == "AUTHORIZED_FOR_INTEGRATION"

        res = client.verify_promotion_with_ablation(
            payload, receipt, authorized_pubkeys=(receipt.signer_pubkey,)
        )
        assert res.approved is True
        assert res.status == "AUTHORIZED_FOR_INTEGRATION"

    assert seen_calls == 2


def test_ablation_digest_matches_solidity_abi_encoding() -> None:
    """Garante paridade bit-a-bit entre `compute_ablation_digest` e `abi.encode` Solidity (incluindo `int32` negativo)."""
    from arkhe_runtime.stylus_gate import _keccak256

    evidence = AcalAblationEvidence(
        benchmark_id=_keccak256(b"acal-parity-case"),
        baseline_anchor=_keccak256(b"baseline-parity"),
        lesioned_anchor=_keccak256(b"lesioned-parity"),
        seed_count=20,
        p_value_fp=12_345,
        effect_size_fp=-42_000,
        lesion_degraded=True,
    )
    domain_hash = _keccak256(ACAL_ABLATION_DOMAIN_TAG)
    expected = _keccak256(
        abi_encode(
            [
                "bytes32",
                "bytes32",
                "bytes32",
                "bytes32",
                "uint16",
                "uint32",
                "int32",
                "bool",
            ],
            [
                domain_hash,
                evidence.benchmark_id,
                evidence.baseline_anchor,
                evidence.lesioned_anchor,
                evidence.seed_count,
                evidence.p_value_fp,
                evidence.effect_size_fp,
                evidence.lesion_degraded,
            ],
        )
    )
    assert compute_ablation_digest(evidence) == expected


class _RecordingSigningKey:
    """Wrapper sobre `Ed25519PrivateKey` que contabiliza chamadas a `sign()`."""

    def __init__(self, seed_byte: int = 0x33) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte] * 32))
        self.sign_calls: int = 0

    def public_key(self):
        return self._key.public_key()

    def sign(self, data: bytes) -> bytes:
        self.sign_calls += 1
        return self._key.sign(data)


class _NoopLesionTarget:
    """Controle negativo: `lesion()` não altera o comportamento nem o score do alvo."""

    def __init__(self, *, report_applied: bool) -> None:
        self._report_applied = report_applied

    def lesion(self) -> bool:
        return self._report_applied

    def run_trial(self, seed: int) -> tuple[float, bytes]:
        rng = np.random.default_rng(seed)
        score = float(rng.normal(loc=5000.0, scale=120.0))
        receipt = keccak256(ABLATION_MMR_LEAF_DOMAIN + struct.pack(">Qd", seed, score))
        return score, receipt


class _InMemoryWormGraphAnchorer:
    """Registrador de checkpoints enviados para `WormGraphReceiptAnchor.anchorCheckpoint`."""

    def __init__(self) -> None:
        self.checkpoints: list[WormGraphCheckpointPayload] = []
        self.calldatas: list[bytes] = []

    def anchor_checkpoint(self, checkpoint: WormGraphCheckpointPayload) -> str | None:
        self.checkpoints.append(checkpoint)
        calldata = encode_anchor_checkpoint_calldata(checkpoint)
        self.calldatas.append(calldata)
        return "0x" + keccak256(calldata).hex()


def test_ablation_gate_blocks_ed25519_proposal_signing_on_noop_lesion() -> None:
    """Controle negativo obrigatório: lesão no-op bloqueia assinatura Ed25519 em `stylus_gate.py`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x11] * 32))

    # Caso 1: gancho `lesion()` retorna explicitamente False (no-op honesto).
    # Caso 2: gancho `lesion()` mente retornando True, mas produz scores e MMR idênticos.
    for report_applied in (False, True):
        proposal_key = _RecordingSigningKey(seed_byte=0x22)
        anchorer = _InMemoryWormGraphAnchorer()
        gate = PreregisteredAblationGate(
            lambda applied=report_applied: _NoopLesionTarget(report_applied=applied),
            lesion_target="lesion_metacognition",
        )
        assert isinstance(gate, AblationContract)

        verdict = gate.evaluate_paired_ablation()
        assert verdict.seed_count >= MIN_PAIRED_SEEDS
        assert verdict.passed is False
        assert verdict.welch_p_value >= 0.05
        assert verdict.coupled_mmr_root == verdict.lesioned_mmr_root

        signed_verdict = gate.sign_verdict(verdict, verdict_key)
        with pytest.raises(AblationGateRejectedError):
            build_signed_stylus_transition(
                proposal_id="noop-lesion-proposal",
                model_id_after="model-v2-blocked",
                target_model_address="0x2222222222222222222222222222222222222222",
                target_scope="lifelong_projector.encoder",
                weights_before=[0.1, 0.2, 0.3, 0.4],
                weights_after=[0.11, 0.21, 0.31, 0.41],
                budget_ratio=0.1,
                forgetting_estimate=0.01,
                nonce=1,
                signing_key=proposal_key,  # type: ignore[arg-type]
                ablation_verdict=signed_verdict,
                wormgraph_anchorer=anchorer,
            )

        # Nenhuma assinatura Ed25519 nem ancoragem pode ocorrer após rejeição fail-closed.
        assert proposal_key.sign_calls == 0
        assert len(anchorer.checkpoints) == 0


def test_ablation_gate_rejects_insufficient_seeds_forged_signature_and_hypothesis_tau() -> None:
    """Rejeita fail-closed quando `n < 20`, assinatura do veredito é adulterada ou `τ == HIPÓTESE`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x41] * 32))
    proposal_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42] * 32))

    # 1. Menos de 20 seeds pareadas -> rejeição fail-closed.
    short_gate = PreregisteredAblationGate(SelfModelAblationTarget)
    short_verdict = short_gate.evaluate_paired_ablation(seeds=range(1, 12))
    assert short_verdict.seed_count == 11
    assert short_verdict.passed is False
    short_signed = short_gate.sign_verdict(short_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="short-seeds-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=1,
            signing_key=proposal_key,
            ablation_verdict=short_signed,
        )

    # 2. Status epistêmico `HIPÓTESE` não autoriza assinatura de promoção.
    hypothesis_gate = PreregisteredAblationGate(SelfModelAblationTarget, tau_status="HIPÓTESE")
    hypothesis_verdict = hypothesis_gate.evaluate_paired_ablation()
    assert hypothesis_verdict.passed is False
    assert hypothesis_verdict.tau_status == "HIPÓTESE"
    hypothesis_signed = hypothesis_gate.sign_verdict(hypothesis_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="hypothesis-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=2,
            signing_key=proposal_key,
            ablation_verdict=hypothesis_signed,
        )

    # 3. Veredito válido com assinatura adulterada ou chave não autorizada -> bloqueado.
    valid_gate = PreregisteredAblationGate(SelfModelAblationTarget)
    valid_verdict = valid_gate.evaluate_paired_ablation()
    assert valid_verdict.passed is True
    valid_signed = valid_gate.sign_verdict(valid_verdict, verdict_key)
    tampered_sig = SignedAblationVerdict(
        verdict=valid_verdict,
        signer_pubkey=valid_signed.signer_pubkey,
        signature=bytes([valid_signed.signature[0] ^ 0xFF]) + valid_signed.signature[1:],
    )
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="tampered-sig-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=3,
            signing_key=proposal_key,
            ablation_verdict=tampered_sig,
        )

    other_pub = (
        Ed25519PrivateKey.from_private_bytes(bytes([0x99] * 32))
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="unauthorized-verdict-signer",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=4,
            signing_key=proposal_key,
            ablation_verdict=valid_signed,
            authorized_ablation_pubkeys=(other_pub,),
        )

    # 4. Adulteração de `profile_digest` sem recomputação -> bloqueado mesmo se re-assinado.
    spoofed_verdict = replace(valid_verdict, profile_digest=bytes([0xAB] * 32))
    spoofed_signed = valid_gate.sign_verdict(spoofed_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="spoofed-profile-digest",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=5,
            signing_key=proposal_key,
            ablation_verdict=spoofed_signed,
        )


def test_ablation_gate_approves_real_lesion_and_anchors_wormgraph_profile_digest() -> None:
    """Aprova lesão real (`n >= 20`, Welch `p < 0.05`, `τ=DERIVADO`) e ancora `profileDigest`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x51] * 32))
    verdict_pub = verdict_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    proposal_key = Ed25519PrivateKey.from_private_bytes(bytes([0x52] * 32))
    anchorer = _InMemoryWormGraphAnchorer()

    gate = PreregisteredAblationGate(SelfModelAblationTarget, min_seeds=20)
    verdict: AblationVerdict = gate.evaluate_paired_ablation()

    assert verdict.passed is True
    assert verdict.seed_count == 20
    assert verdict.welch_p_value < 0.05
    assert verdict.tau_status == "DERIVADO"
    assert verdict.coupled_mmr_root != verdict.lesioned_mmr_root
    expected_digest = compute_ablation_profile_digest(
        protocol_id=verdict.protocol_id,
        lesion_target=verdict.lesion_target,
        seed_count=verdict.seed_count,
        welch_p_value=verdict.welch_p_value,
        coupled_mmr_root=verdict.coupled_mmr_root,
        lesioned_mmr_root=verdict.lesioned_mmr_root,
        tau_status=verdict.tau_status,
    )
    assert verdict.profile_digest == expected_digest

    signed_verdict = gate.sign_verdict(verdict, verdict_key)
    payload = build_signed_stylus_transition(
        proposal_id="acal-approved-proposal",
        model_id_after="model-v3",
        target_model_address="0x2222222222222222222222222222222222222222",
        target_scope="lifelong_projector.encoder",
        weights_before=[0.1, 0.2, 0.3, 0.4],
        weights_after=[0.12, 0.22, 0.32, 0.42],
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        nonce=7,
        signing_key=proposal_key,
        ablation_verdict=signed_verdict,
        authorized_ablation_pubkeys=(verdict_pub,),
        wormgraph_anchorer=anchorer,
    )

    assert len(payload.signature) == 64
    assert payload.ablation_profile_digest == verdict.profile_digest
    assert len(anchorer.checkpoints) == 1

    cp = anchorer.checkpoints[0]
    assert cp.leaf_count == 20
    assert cp.mmr_size == 38
    assert cp.checkpoint_mmr_root == verdict.coupled_mmr_root
    assert cp.profile_digest == verdict.profile_digest
    assert cp.covered_up_to == verdict.lesioned_mmr_root
    assert cp.action_gate_receipt_hash == payload.proposal_id

    calldata = anchorer.calldatas[0]
    assert calldata[:4] == ANCHOR_CHECKPOINT_SELECTOR
    assert calldata[:4] == keccak256(ANCHOR_CHECKPOINT_SIGNATURE.encode("utf-8"))[:4]
    # 4 bytes selector + 8 palavras ABI estáticas (256 bytes) = 260 bytes.
    assert len(calldata) == 260


def test_wormgraph_mmr_root_and_welch_t_test_parity() -> None:
    """Confirma paridade exata de MMR com `WormGraphReceiptAnchor._appendMmrLeaf` e Welch t-test."""
    leaf1 = keccak256(b"leaf-1")
    leaf2 = keccak256(b"leaf-2")
    leaf3 = keccak256(b"leaf-3")

    root1, size1 = compute_wormgraph_mmr_root([leaf1])
    assert root1 == leaf1
    assert size1 == 1

    root2, size2 = compute_wormgraph_mmr_root([leaf1, leaf2])
    expected_root2 = keccak256(leaf1 + leaf2)
    assert root2 == expected_root2
    assert size2 == 3

    root3, size3 = compute_wormgraph_mmr_root([leaf1, leaf2, leaf3])
    expected_root3 = keccak256(expected_root2 + leaf3)
    assert root3 == expected_root3
    assert size3 == 4

    # Welch t-test: amostras idênticas -> p = 1.0; amostras separadas -> p < 0.001.
    _, _, p_same = compute_welch_t_test([1.0, 2.0, 3.0, 4.0], [1.0, 2.0, 3.0, 4.0])
    assert p_same == pytest.approx(1.0, abs=1e-9)

    t_sep, df_sep, p_sep = compute_welch_t_test(
        [10.0 + (i % 3) * 0.1 for i in range(20)],
        [1.0 + (i % 3) * 0.1 for i in range(20)],
    )
    assert t_sep > 10.0
    assert df_sep > 10.0
    assert p_sep < 1e-6
