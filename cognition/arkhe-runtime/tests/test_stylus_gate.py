"""Testes consumidores ACAL para promoção de modelos em `arkhe_runtime.stylus_gate`."""

from __future__ import annotations

import pytest
from arkhe_runtime.stylus_gate import (
    ACAL_ABLATION_DOMAIN_TAG,
    ACAL_MAX_P_VALUE_FP,
    ACAL_MIN_SEEDS,
    AcalAblationEvidence,
    AcalAblationRejectedError,
    SignedAcalAblationReceipt,
    StylusGateClient,
    StylusSubmissionResult,
    StylusTransitionPayload,
    build_signed_ablation_receipt_from_eval_report,
    build_signed_stylus_transition,
    compute_ablation_digest,
    verify_ablation_receipt,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_abi import encode as abi_encode


def _sample_transition_payload(signing_key: Ed25519PrivateKey) -> StylusTransitionPayload:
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
