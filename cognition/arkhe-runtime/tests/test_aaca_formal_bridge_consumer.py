"""Teste consumidor/integração fail-closed da ponte formal AACA (`VanillaGapReport` + Lean 4).

Valida ponta a ponta:
1. Promoção de modelo robusto falha em modo fail-closed se `VanillaGapReport` ou
   `vanilla_gap` for omitido, ou se o certificado formal Lean 4 não validar
   (`test_robust_model_promotion_fails_closed_without_vanilla_gap_and_lean_cert`);
2. Aprovação legítima de modelo robusto quando `VanillaGapReport` e o certificado
   formal Lean 4 (`VjpPreservationSpec`, `AttentionAbstractEnvelope`,
   `RlPolicySafetyBound`) validam com `CODE_OK` e digest SHA-256 íntegro;
3. Rejeição determinística para violações individuais de VJP, simplex/envelope de
   atenção, kernel/piso de segurança RL, `vanilla_gap` inconsistente, digest
   adulterado e violação da Seam S4 (`FORMALLY_VERIFIED` sem prova válida);
4. Paridade dos códigos `CODE_ERR_AACA_*` com `AacaFormalVerification.lean`.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.aaca_formal_bridge import (
    AACA_LEAN_MODULE_CANONICAL,
    AACA_LEAN_VERDICT_CODES,
    CAUSAL_ATTENTION_INVARIANT_ID,
    CAUSAL_ATTENTION_LEAN_THEOREM_IDS,
    CAUSAL_ATTENTION_PRIMARY_THEOREM_ID,
    INTERNAL_ATTENTION_INVARIANT_ID,
    INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL,
    INTERNAL_ATTENTION_REQUIRED_THEOREMS,
    AacaEpistemicState,
    AacaFormalBridge,
    AacaFormalBridgeError,
    AacaFormalBridgeProtocol,
    AacaFormalBridgeRejectionStatus,
    AacaFormalCertificate,
    AacaLeanVerdictCode,
    AacaPromotionStatus,
    AttentionEnvelopeCertSpec,
    CausalAttentionInvariantCheck,
    InternalAttentionFixedVector,
    RlPolicySafetyCertSpec,
    RobustModelPromotionRequest,
    VanillaGapReport,
    VjpCertSpec,
    canonical_internal_attention_manifest,
    compute_formal_cert_digest,
    evaluate_robust_model_promotion,
    validate_aaca_formal_certificate,
    verify_causal_attention_invariants_bps,
)


def _valid_formal_certificate() -> AacaFormalCertificate:
    return AacaFormalCertificate(
        property_id="aaca.a_g8.neural_attn_rl.v1",
        artifact_hash="a" * 64,
        lean_module=AACA_LEAN_MODULE_CANONICAL,
        vjp_spec=VjpCertSpec(
            cotangent_norm=1.0,
            affine_spectral_norm=1.2,
            activation_lipschitz=1.0,
            vjp_norm_bound=1.25,
        ),
        attention_envelope=AttentionEnvelopeCertSpec(
            value_lower=0.1,
            value_upper=0.9,
            value_max_abs=0.9,
            simplex_sum=1.0,
            simplex_l1_perturbation=0.1,
            output_lower=0.05,
            output_upper=0.95,
            output_lipschitz_radius=0.1,
        ),
        rl_policy_bound=RlPolicySafetyCertSpec(
            kernel_sum=1.0,
            safety_floor=0.80,
            discount_factor=0.95,
            expected_step_safety=0.85,
            horizon_steps=10,
            discounted_safety_bound=6.0,
        ),
        assumptions=("bounded_spectral_norm", "simplex_softmax", "stochastic_kernel"),
    )


def _valid_vanilla_gap_report(cert: AacaFormalCertificate) -> VanillaGapReport:
    clean_metric = 0.92
    robust_metric = 0.78
    return VanillaGapReport(
        clean_metric=clean_metric,
        robust_metric=robust_metric,
        vanilla_gap=round(robust_metric - clean_metric, 6),
        verified_formal_cert_digest=compute_formal_cert_digest(cert),
    )


def test_robust_model_promotion_fails_closed_without_vanilla_gap_and_lean_cert() -> None:
    """Guardrail 1: modelo robusto sem `vanilla_gap` ou sem certificado Lean válido falha fechado."""
    bridge = AacaFormalBridge()
    assert isinstance(bridge, AacaFormalBridgeProtocol)

    cert = _valid_formal_certificate()
    digest = compute_formal_cert_digest(cert)

    # Caso 1: modelo robusto omitindo completamente VanillaGapReport.
    req_no_report = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=None,
        formal_certificate=cert,
    )
    verdict_no_report = bridge.evaluate_robust_model_promotion(req_no_report)
    assert verdict_no_report.approved is False
    assert verdict_no_report.status is AacaPromotionStatus.REJECTED_MISSING_VANILLA_GAP
    assert verdict_no_report.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING
    assert verdict_no_report.epistemic_state is AacaEpistemicState.UNVERIFIED
    assert (
        verdict_no_report.rejection_status
        is AacaFormalBridgeRejectionStatus.REJECTED_MISSING_VANILLA_GAP
    )

    with pytest.raises(AacaFormalBridgeError) as exc_info:
        bridge.evaluate_robust_model_promotion(req_no_report, raise_on_reject=True)
    assert exc_info.value.verdict_code is AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING

    # Caso 2: modelo robusto com VanillaGapReport omitindo o campo `vanilla_gap` (None).
    req_none_gap = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=VanillaGapReport(
            clean_metric=0.92,
            robust_metric=0.78,
            vanilla_gap=None,
            verified_formal_cert_digest=digest,
        ),
        formal_certificate=cert,
    )
    verdict_none_gap = evaluate_robust_model_promotion(req_none_gap)
    assert verdict_none_gap.approved is False
    assert verdict_none_gap.status is AacaPromotionStatus.REJECTED_MISSING_VANILLA_GAP
    assert verdict_none_gap.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_VANILLA_GAP_MISSING

    # Caso 3: modelo robusto omitindo certificado formal Lean.
    req_no_cert = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=_valid_vanilla_gap_report(cert),
        formal_certificate=None,
    )
    verdict_no_cert = evaluate_robust_model_promotion(req_no_cert)
    assert verdict_no_cert.approved is False
    assert verdict_no_cert.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert verdict_no_cert.epistemic_state is AacaEpistemicState.UNVERIFIED
    assert (
        verdict_no_cert.rejection_status
        is AacaFormalBridgeRejectionStatus.REJECTED_INVALID_FORMAL_CERT
    )

    # Caso 4: modelo robusto com certificado Lean inválido (violação VJP).
    bad_vjp_cert = replace(
        cert,
        vjp_spec=VjpCertSpec(
            cotangent_norm=1.5,
            affine_spectral_norm=1.2,
            activation_lipschitz=1.0,
            vjp_norm_bound=1.0,
        ),
    )
    req_bad_cert = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=_valid_vanilla_gap_report(bad_vjp_cert),
        formal_certificate=bad_vjp_cert,
    )
    verdict_bad_cert = evaluate_robust_model_promotion(req_bad_cert)
    assert verdict_bad_cert.approved is False
    assert verdict_bad_cert.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert verdict_bad_cert.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_VJP_LIP


def test_robust_model_promotion_approves_with_valid_vanilla_gap_and_lean_cert() -> None:
    """Modelo robusto com `VanillaGapReport` íntegro e certificado Lean válido é aprovado."""
    cert = _valid_formal_certificate()
    report = _valid_vanilla_gap_report(cert)
    request = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=report,
        formal_certificate=cert,
        claimed_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
    )
    verdict = evaluate_robust_model_promotion(request, raise_on_reject=True)
    assert verdict.approved is True
    assert verdict.status is AacaPromotionStatus.APPROVED
    assert verdict.lean_verdict_code is AacaLeanVerdictCode.OK
    assert verdict.epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED
    assert verdict.verified_formal_cert_digest == report.verified_formal_cert_digest
    assert verdict.vanilla_gap == pytest.approx(-0.14)
    assert verdict.failure_reasons == ()


def test_tampered_vanilla_gap_or_digest_fails_closed() -> None:
    """Rejeita `vanilla_gap` inconsistente com `robust_metric - clean_metric` e digest adulterado."""
    cert = _valid_formal_certificate()
    digest = compute_formal_cert_digest(cert)

    # Gap mentiroso (declara -0.01 quando o gap real é -0.14).
    tampered_gap_req = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=VanillaGapReport(
            clean_metric=0.92,
            robust_metric=0.78,
            vanilla_gap=-0.01,
            verified_formal_cert_digest=digest,
        ),
        formal_certificate=cert,
    )
    verdict_gap = evaluate_robust_model_promotion(tampered_gap_req)
    assert verdict_gap.approved is False
    assert verdict_gap.status is AacaPromotionStatus.REJECTED_INVALID_VANILLA_GAP

    # Digest adulterado em relação ao certificado formal.
    tampered_digest_req = RobustModelPromotionRequest(
        model_id="robust-transformer-v1",
        is_robust_model=True,
        vanilla_gap_report=VanillaGapReport(
            clean_metric=0.92,
            robust_metric=0.78,
            vanilla_gap=-0.14,
            verified_formal_cert_digest="f" * 64,
        ),
        formal_certificate=cert,
    )
    verdict_digest = evaluate_robust_model_promotion(tampered_digest_req)
    assert verdict_digest.approved is False
    assert verdict_digest.status is AacaPromotionStatus.REJECTED_CERT_DIGEST_MISMATCH


def test_attention_and_rl_formal_violations_map_to_lean_codes() -> None:
    """Valida mapeamento exato de falhas de atenção e RL para os códigos Lean 4."""
    base = _valid_formal_certificate()

    # Atenção fora do simplex (soma 0.99 != 1.0).
    bad_simplex = replace(
        base,
        attention_envelope=replace(base.attention_envelope, simplex_sum=0.99),
    )
    assert (
        validate_aaca_formal_certificate(bad_simplex) is AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX
    )

    # Envelope de atenção violando cota Lipschitz (0.2 * 0.9 = 0.18 > 0.10).
    bad_envelope = replace(
        base,
        attention_envelope=replace(base.attention_envelope, simplex_l1_perturbation=0.2),
    )
    assert (
        validate_aaca_formal_certificate(bad_envelope) is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    )

    # Kernel RL fora do simplex.
    bad_kernel = replace(
        base,
        rl_policy_bound=replace(base.rl_policy_bound, kernel_sum=0.95),
    )
    assert validate_aaca_formal_certificate(bad_kernel) is AacaLeanVerdictCode.ERR_AACA_RL_KERNEL

    # Segurança esperada RL abaixo do piso.
    bad_safety = replace(
        base,
        rl_policy_bound=replace(base.rl_policy_bound, expected_step_safety=0.75),
    )
    assert (
        validate_aaca_formal_certificate(bad_safety) is AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    )


def test_seam_s4_rejects_unlabeled_formal_claim_without_certificate() -> None:
    """Seam S4 / AACA-I9: modelo não robusto que reivindica FORMALLY_VERIFIED sem prova falha."""
    req = RobustModelPromotionRequest(
        model_id="baseline-vanilla-v1",
        is_robust_model=False,
        vanilla_gap_report=None,
        formal_certificate=None,
        claimed_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
    )
    verdict = evaluate_robust_model_promotion(req)
    assert verdict.approved is False
    assert verdict.status is AacaPromotionStatus.REJECTED_UNLABELED_CLAIM
    assert verdict.epistemic_state is AacaEpistemicState.UNVERIFIED
    assert verdict.rejection_status is AacaFormalBridgeRejectionStatus.REJECTED_UNLABELED_CLAIM


def test_vacuous_attention_rl_and_empty_assumptions_certificates_fail_closed() -> None:
    """Guardrail anti-vacuidade: certificados vacúos de atenção/RL ou Seam S2 falham fechados."""
    base = _valid_formal_certificate()

    # 1a. Envelope de atenção vacúo: value_max_abs = 0.0 < max(|0.1|, |0.9|) zera cota Lipschitz.
    vacuous_attn_zero = replace(
        base,
        attention_envelope=replace(
            base.attention_envelope,
            value_max_abs=0.0,
            output_lipschitz_radius=0.0,
        ),
    )
    assert (
        validate_aaca_formal_certificate(vacuous_attn_zero)
        is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    )
    verdict_attn_zero = evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-transformer-vacuous-attn",
            is_robust_model=True,
            vanilla_gap_report=_valid_vanilla_gap_report(vacuous_attn_zero),
            formal_certificate=vacuous_attn_zero,
        )
    )
    assert verdict_attn_zero.approved is False
    assert verdict_attn_zero.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert verdict_attn_zero.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE

    # 1b. Envelope de atenção subestimando magnitude (0.5 < 0.9).
    vacuous_attn_below = replace(
        base,
        attention_envelope=replace(base.attention_envelope, value_max_abs=0.5),
    )
    assert (
        validate_aaca_formal_certificate(vacuous_attn_below)
        is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    )

    # 2a. Política RL com horizonte vacúo (horizon_steps == 0).
    vacuous_rl_horizon = replace(
        base,
        rl_policy_bound=replace(
            base.rl_policy_bound,
            horizon_steps=0,
            discounted_safety_bound=0.0,
        ),
    )
    assert (
        validate_aaca_formal_certificate(vacuous_rl_horizon)
        is AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    )
    verdict_rl_horizon = evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-rl-vacuous-horizon",
            is_robust_model=True,
            vanilla_gap_report=_valid_vanilla_gap_report(vacuous_rl_horizon),
            formal_certificate=vacuous_rl_horizon,
        )
    )
    assert verdict_rl_horizon.approved is False
    assert verdict_rl_horizon.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert verdict_rl_horizon.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR

    # 2b. Política RL com cota descontada negativa (discounted_safety_bound < 0.0).
    vacuous_rl_negative = replace(
        base,
        rl_policy_bound=replace(base.rl_policy_bound, discounted_safety_bound=-1.0),
    )
    assert (
        validate_aaca_formal_certificate(vacuous_rl_negative)
        is AacaLeanVerdictCode.ERR_AACA_RL_SAFETY_FLOOR
    )

    # 3a. Seam S2: certificado sem premissas declaradas (`assumptions=()`).
    empty_assumptions = replace(base, assumptions=())
    assert (
        validate_aaca_formal_certificate(empty_assumptions)
        is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    )
    verdict_empty_assumptions = evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-transformer-empty-assumptions",
            is_robust_model=True,
            vanilla_gap_report=_valid_vanilla_gap_report(empty_assumptions),
            formal_certificate=empty_assumptions,
        )
    )
    assert verdict_empty_assumptions.approved is False
    assert verdict_empty_assumptions.status is AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
    assert (
        verdict_empty_assumptions.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    )

    # 3b. Seam S2: premissa apenas com espaços em branco.
    blank_assumptions = replace(base, assumptions=("   ",))
    assert (
        validate_aaca_formal_certificate(blank_assumptions)
        is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    )

    # 3c. Seam S2: `artifact_hash` zerado ("0" * 64) rejeitado em modo fail-closed.
    zero_hash_cert = replace(base, artifact_hash="0" * 64)
    assert (
        validate_aaca_formal_certificate(zero_hash_cert)
        is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
    )
    verdict_zero_hash = evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-transformer-zero-hash",
            is_robust_model=True,
            vanilla_gap_report=_valid_vanilla_gap_report(zero_hash_cert),
            formal_certificate=zero_hash_cert,
        )
    )
    assert verdict_zero_hash.approved is False
    assert verdict_zero_hash.status is AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
    assert verdict_zero_hash.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF


def test_seam_s2_rejects_empty_assumptions_or_unscoped_proof() -> None:
    """Seam S2: `assumptions=()`, `property_id=""` ou `artifact_hash` zerado/inválido falha fechado."""
    base = _valid_formal_certificate()
    unscoped_cases = [
        ("empty_assumptions", replace(base, assumptions=())),
        ("blank_assumption_entry", replace(base, assumptions=("bounded_spectral_norm", "   "))),
        ("empty_property_id", replace(base, property_id="")),
        ("blank_property_id", replace(base, property_id="   ")),
        ("zero_artifact_hash", replace(base, artifact_hash="0" * 64)),
        ("malformed_artifact_hash", replace(base, artifact_hash="xyz-not-sha256")),
        ("wrong_lean_module", replace(base, lean_module="UnexpectedModule")),
    ]

    for case_name, bad_cert in unscoped_cases:
        assert (
            validate_aaca_formal_certificate(bad_cert)
            is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
        ), f"caso {case_name} deve retornar ERR_AACA_UNSCOPED_PROOF"

        req = RobustModelPromotionRequest(
            model_id=f"robust-model-{case_name}",
            is_robust_model=True,
            vanilla_gap_report=_valid_vanilla_gap_report(bad_cert),
            formal_certificate=bad_cert,
        )
        verdict = evaluate_robust_model_promotion(req)
        assert verdict.approved is False, case_name
        assert verdict.status is AacaPromotionStatus.REJECTED_UNSCOPED_PROOF, case_name
        assert verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF, case_name

        with pytest.raises(AacaFormalBridgeError) as exc_info:
            evaluate_robust_model_promotion(req, raise_on_reject=True)
        assert exc_info.value.verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF
        assert exc_info.value.reason == AacaPromotionStatus.REJECTED_UNSCOPED_PROOF.value

    # Também rejeita modelo não robusto com certificado formal sem escopo (Seam S2).
    non_robust_req = RobustModelPromotionRequest(
        model_id="vanilla-with-unscoped-cert",
        is_robust_model=False,
        vanilla_gap_report=None,
        formal_certificate=replace(base, assumptions=()),
    )
    non_robust_verdict = evaluate_robust_model_promotion(non_robust_req)
    assert non_robust_verdict.approved is False
    assert non_robust_verdict.status is AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
    assert non_robust_verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF


def test_aaca_verdict_codes_match_lean_file_when_sibling_present() -> None:
    """Confirma sincronia entre `AACA_LEAN_VERDICT_CODES` e `AacaFormalVerification.lean`."""
    assert {int(code): code.name for code in AacaLeanVerdictCode} == AACA_LEAN_VERDICT_CODES
    sibling_lean = (
        Path(__file__).resolve().parents[4] / "arkhe/lean-llm-agi/AacaFormalVerification.lean"
    )
    if sibling_lean.is_file():
        src = sibling_lean.read_text(encoding="utf-8")
        for code_num, label in AACA_LEAN_VERDICT_CODES.items():
            assert f"def CODE_{label} : UInt8 := {code_num}" in src


def test_causal_attention_internal_invariants_fail_closed_on_future_leak_and_simplex_drift() -> (
    None
):
    """Consumidor `AacaFormalBridge` falha fechado em vazamento futuro, drift simplex ou shift."""
    bridge = AacaFormalBridge()
    cert = _valid_formal_certificate()
    report = _valid_vanilla_gap_report(cert)

    # 1. Caso válido: soma 10_000 bps, posições futuras j > 1 estritamente zero, invariante a shift.
    valid_check = CausalAttentionInvariantCheck(
        query_index=1,
        weights_bps=(3_500, 6_500, 0, 0),
        shifted_weights_bps=(3_500, 6_500, 0, 0),
        simplex_tol_bps=1,
        shift_tol_bps=1,
    )
    ok_receipt = verify_causal_attention_invariants_bps(valid_check)
    assert ok_receipt.passed is True
    assert ok_receipt.verdict_code is AacaLeanVerdictCode.OK
    assert ok_receipt.invariant_id == CAUSAL_ATTENTION_INVARIANT_ID
    assert ok_receipt.theorem_id == CAUSAL_ATTENTION_PRIMARY_THEOREM_ID
    assert ok_receipt.linked_theorems == CAUSAL_ATTENTION_LEAN_THEOREM_IDS
    assert ok_receipt.simplex_sum_bps == 10_000
    assert ok_receipt.future_leak_indices == ()
    assert ok_receipt.max_shift_drift_bps == 0

    approved_verdict = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-causal-transformer-v1",
            is_robust_model=True,
            vanilla_gap_report=report,
            formal_certificate=cert,
            causal_attention_check=valid_check,
        ),
        raise_on_reject=True,
    )
    assert approved_verdict.approved is True
    assert approved_verdict.status is AacaPromotionStatus.APPROVED
    assert approved_verdict.causal_attention_receipt is not None
    assert approved_verdict.causal_attention_receipt.theorem_id == (
        "LLM.causal_attention_in_convex_envelope"
    )
    assert approved_verdict.causal_attention_receipt.invariant_id == "INV-ARKHE-02"

    # 2. Vazamento causal futuro (j = 2 > query_index = 1 com peso 100 bps) falha fechado.
    future_leak_check = CausalAttentionInvariantCheck(
        query_index=1,
        weights_bps=(3_500, 6_400, 100, 0),
        shifted_weights_bps=(3_500, 6_400, 100, 0),
    )
    leak_verdict = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-causal-future-leak",
            is_robust_model=True,
            vanilla_gap_report=report,
            formal_certificate=cert,
            causal_attention_check=future_leak_check,
        )
    )
    assert leak_verdict.approved is False
    assert leak_verdict.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert leak_verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    assert leak_verdict.epistemic_state is AacaEpistemicState.UNVERIFIED
    assert leak_verdict.causal_attention_receipt is not None
    assert leak_verdict.causal_attention_receipt.passed is False
    assert leak_verdict.causal_attention_receipt.future_leak_indices == (2,)
    with pytest.raises(AacaFormalBridgeError) as exc_leak:
        bridge.evaluate_robust_model_promotion(
            RobustModelPromotionRequest(
                model_id="robust-causal-future-leak",
                is_robust_model=True,
                vanilla_gap_report=report,
                formal_certificate=cert,
                causal_attention_check=future_leak_check,
            ),
            raise_on_reject=True,
        )
    assert exc_leak.value.verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE

    # 3. Drift de simplex fora da tolerância (soma = 9_900 bps != 10_000 ± 1) falha fechado.
    simplex_drift_check = CausalAttentionInvariantCheck(
        query_index=1,
        weights_bps=(3_500, 6_400, 0, 0),
        simplex_tol_bps=1,
    )
    drift_verdict = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-causal-simplex-drift",
            is_robust_model=True,
            vanilla_gap_report=report,
            formal_certificate=cert,
            causal_attention_check=simplex_drift_check,
        )
    )
    assert drift_verdict.approved is False
    assert drift_verdict.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert drift_verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX
    assert drift_verdict.causal_attention_receipt is not None
    assert drift_verdict.causal_attention_receipt.simplex_sum_bps == 9_900

    # 4. Violação de invariância a shift (desvio de 10 bps > tol 1 bps) falha fechado.
    shift_drift_check = CausalAttentionInvariantCheck(
        query_index=1,
        weights_bps=(3_500, 6_500, 0, 0),
        shifted_weights_bps=(3_510, 6_490, 0, 0),
        shift_tol_bps=1,
    )
    shift_verdict = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-causal-shift-drift",
            is_robust_model=True,
            vanilla_gap_report=report,
            formal_certificate=cert,
            causal_attention_check=shift_drift_check,
        )
    )
    assert shift_verdict.approved is False
    assert shift_verdict.status is AacaPromotionStatus.REJECTED_INVALID_FORMAL_CERT
    assert shift_verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE
    assert shift_verdict.causal_attention_receipt is not None
    assert shift_verdict.causal_attention_receipt.max_shift_drift_bps == 10

    # 5. `theorem_id` desconhecido falha fechado como prova sem escopo (Seam S2).
    unscoped_check = replace(valid_check, theorem_id="LLM.unverified_theorem")
    unscoped_verdict = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-causal-unscoped-theorem",
            is_robust_model=True,
            vanilla_gap_report=report,
            formal_certificate=cert,
            causal_attention_check=unscoped_check,
        )
    )
    assert unscoped_verdict.approved is False
    assert unscoped_verdict.status is AacaPromotionStatus.REJECTED_UNSCOPED_PROOF
    assert unscoped_verdict.lean_verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    # 6. Fronteira de tolerância simplex: 9_999 bps passa com tol=1 e falha com tol=0.
    boundary_ok = verify_causal_attention_invariants_bps(
        CausalAttentionInvariantCheck(
            query_index=1,
            weights_bps=(3_500, 6_499, 0, 0),
            simplex_tol_bps=1,
        )
    )
    assert boundary_ok.passed is True
    boundary_fail = verify_causal_attention_invariants_bps(
        CausalAttentionInvariantCheck(
            query_index=1,
            weights_bps=(3_500, 6_499, 0, 0),
            simplex_tol_bps=0,
        )
    )
    assert boundary_fail.passed is False
    assert boundary_fail.verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_SIMPLEX

    # 7. Paridade cross-repo com `LLM.lean` quando clone irmão está presente.
    sibling_llm = Path(__file__).resolve().parents[4] / "arkhe/lean-llm-agi/LLM.lean"
    if sibling_llm.is_file():
        llm_src = sibling_llm.read_text(encoding="utf-8")
        for full_theorem_id in CAUSAL_ATTENTION_LEAN_THEOREM_IDS:
            short_name = full_theorem_id.split(".", 1)[1]
            assert f"theorem {short_name}" in llm_src
        assert "def attention_forward" not in llm_src


def test_internal_attention_golden_vectors_match_lean_manifest(tmp_path: Path) -> None:
    """Guardrail consumidor (`INV-ARKHE-02`): valida manifesto e vetores golden de atenção interna."""
    bridge = AacaFormalBridge()
    assert isinstance(bridge, AacaFormalBridgeProtocol)

    manifest = canonical_internal_attention_manifest()
    assert manifest.invariant_id == INTERNAL_ATTENTION_INVARIANT_ID
    assert manifest.lean_module == INTERNAL_ATTENTION_LEAN_MODULE_CANONICAL
    assert manifest.theorems == INTERNAL_ATTENTION_REQUIRED_THEOREMS

    # 1. Validação dos vetores determinísticos em ponto fixo do manifesto canônico.
    verdict = bridge.validate_internal_attention_manifest(manifest)
    assert verdict.valid is True, verdict.failure_reasons
    assert verdict.verdict_code is AacaLeanVerdictCode.OK
    assert verdict.checked_theorems == len(INTERNAL_ATTENTION_REQUIRED_THEOREMS)
    assert verdict.checked_vectors == len(manifest.golden_vectors)
    assert verdict.failure_reasons == ()

    # 2. Quando o clone irmão `rafael-arkhe/arkhe` está presente, valida paridade direta
    #    com `InternalAttentionInvariants.lean` e confirma remoção do placeholder em `LLM.lean`.
    sibling_lean_dir = Path(__file__).resolve().parents[4] / "arkhe/lean-llm-agi"
    sibling_internal_lean = sibling_lean_dir / "InternalAttentionInvariants.lean"
    sibling_llm_lean = sibling_lean_dir / "LLM.lean"
    if sibling_lean_dir.is_dir():
        lean_verdict = bridge.validate_internal_attention_manifest(
            manifest,
            lean_source_path=sibling_internal_lean,
        )
        assert lean_verdict.valid is True, lean_verdict.failure_reasons
        assert lean_verdict.verdict_code is AacaLeanVerdictCode.OK
        assert sibling_llm_lean.is_file()
        llm_src = sibling_llm_lean.read_text(encoding="utf-8")
        assert "import InternalAttentionInvariants" in llm_src
        assert "def attention_forward" not in llm_src

    # 3. Falha fechada se um teorema obrigatório for removido do manifesto.
    missing_thm_manifest = replace(manifest, theorems=manifest.theorems[:-1])
    missing_thm_verdict = bridge.validate_internal_attention_manifest(missing_thm_manifest)
    assert missing_thm_verdict.valid is False
    assert missing_thm_verdict.verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    # 4. Falha fechada se um vetor golden tentar aceitar vazamento futuro como OK.
    tampered_vec = InternalAttentionFixedVector(
        name="tampered_future_leak_as_ok",
        weights_sum_e6=1_000_000,
        future_mass_e6=1,
        val_lo_e6=100_000,
        val_hi_e6=900_000,
        out_e6=500_000,
        expected_code=AacaLeanVerdictCode.OK,
    )
    tampered_manifest = replace(
        manifest,
        golden_vectors=(*manifest.golden_vectors, tampered_vec),
    )
    tampered_verdict = bridge.validate_internal_attention_manifest(tampered_manifest)
    assert tampered_verdict.valid is False
    assert tampered_verdict.verdict_code is AacaLeanVerdictCode.ERR_AACA_ATTN_ENVELOPE

    # 5. Falha fechada se o arquivo Lean informado estiver ausente ou contiver `sorry`.
    missing_file_verdict = bridge.validate_internal_attention_manifest(
        manifest,
        lean_source_path=tmp_path / "MissingInternalAttention.lean",
    )
    assert missing_file_verdict.valid is False
    assert missing_file_verdict.verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF

    broken_lean = tmp_path / "BrokenInternalAttention.lean"
    broken_lean.write_text(
        "theorem softmax_weights_simplex : 1 = 1 := by sorry\n",
        encoding="utf-8",
    )
    broken_verdict = bridge.validate_internal_attention_manifest(
        manifest,
        lean_source_path=broken_lean,
    )
    assert broken_verdict.valid is False
    assert broken_verdict.verdict_code is AacaLeanVerdictCode.ERR_AACA_UNSCOPED_PROOF


def test_validate_attention_envelope_fails_closed_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão fail-closed sob python -O: rejeita NaN/Infinity/None e estado inválido sem assert."""
    from arkhe_runtime import aaca_formal_bridge as bridge_mod

    valid_spec = AttentionEnvelopeCertSpec(
        value_lower=0.10,
        value_upper=0.90,
        value_max_abs=0.90,
        simplex_sum=1.0,
        simplex_l1_perturbation=0.05,
        output_lower=0.05,
        output_upper=0.95,
        output_lipschitz_radius=0.10,
    )
    assert bridge_mod.validate_attention_envelope(valid_spec) is AacaLeanVerdictCode.OK

    for bad_value in (float("nan"), float("inf"), float("-inf"), None):
        bad_spec = replace(valid_spec, value_lower=bad_value)  # type: ignore[arg-type]
        assert (
            bridge_mod.validate_attention_envelope(bad_spec)
            is AacaLeanVerdictCode.ERR_AACA_OVERFLOW
        )

    # Se `_to_fixed_u64` retornar tipo inválido (não `int`), deve falhar fechado com ValueError
    # mesmo sob `python3 -O` (onde `assert` seria removido).
    monkeypatch.setattr(bridge_mod, "_to_fixed_u64", lambda _v: "invalid-fixed-point")
    with pytest.raises(ValueError):
        bridge_mod.validate_attention_envelope(valid_spec)


def test_validate_attention_envelope_rejects_none_and_invalid_types_without_assert_under_python_optimize() -> (
    None
):
    """Garante falha fechada sem `assert` em `validate_attention_envelope` sob `python3 -O`."""
    import ast
    import inspect
    from typing import Any, cast

    from arkhe_runtime.aaca_formal_bridge import validate_attention_envelope

    source = inspect.getsource(validate_attention_envelope)
    tree = ast.parse(source)
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), (
        "validate_attention_envelope não deve depender de assert em produção sob python3 -O"
    )

    valid = _valid_formal_certificate().attention_envelope
    invalid_specs = (
        replace(valid, value_lower=cast(Any, None)),
        replace(valid, simplex_sum=cast(Any, "invalid")),
        replace(valid, output_lipschitz_radius=float("nan")),
    )
    for bad_spec in invalid_specs:
        verdict = validate_attention_envelope(bad_spec)
        assert verdict is AacaLeanVerdictCode.ERR_AACA_OVERFLOW
