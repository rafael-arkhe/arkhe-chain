"""Testes consumidores e negativos do gate `A-G8` (`A19–A23`, `AACA-I5`, `AACA-I6`, `AACA-I7`).

Testes consumidores obrigatórios:
- `test_ag8_rejects_robust_model_without_vanilla_gap` (`A20`, `AACA-I5`);
- `test_ag8_rejects_unverified_rl_policy` (`A23`, `AACA-I7`);
- `test_ag8_verifies_attention_and_vjp_artifacts` (`A19`, `A22`, `AACA-I6`).
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import replace
from decimal import Decimal

import pytest
from arkhe_runtime import (
    Ag8AlgorithmFamily,
    Ag8AlgorithmId,
    Ag8EpistemicState,
    Ag8GateError,
    Ag8GateStatus,
    Ag8ModelSubmission,
    Ag8NeuralRlGate,
    NeuralVerificationArtifact,
    NeuralVerificationMethod,
    RlPolicyVerification,
    RlVerificationMode,
    RnnLongSequenceMemoryReport,
    VanillaGapReport,
)
from arkhe_runtime.aaca_formal_bridge import (
    AACA_LEAN_MODULE_CANONICAL,
    AacaFormalBridge,
    AacaFormalCertificate,
    AttentionEnvelopeCertSpec,
    RlPolicySafetyCertSpec,
    VjpCertSpec,
    compute_formal_cert_digest,
)
from arkhe_runtime.ag8_neural_rl_gate import (
    AG8_DECISION_DIGEST_DOMAIN,
    AG8_GATE_ID,
    AG8_SCHEMA_VERSION,
    Ag8FormalProofVerifier,
    compute_ag8_decision_digest,
)
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _valid_formal_certificate() -> AacaFormalCertificate:
    return AacaFormalCertificate(
        property_id="aaca.a_g8.neural_attn_rl.v1",
        artifact_hash=_sha256_hex("aaca-formal-cert-artifact-v1"),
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


def _valid_vanilla_gap_report() -> VanillaGapReport:
    return VanillaGapReport(
        clean_metric=Decimal("0.935"),
        robust_metric=Decimal("0.842"),
        robust_adversarial_accuracy=Decimal("0.541"),
        vanilla_gap=Decimal("-0.093"),
        perturbation_norm="L_inf",
        perturbation_epsilon=Decimal("0.03137"),
        benchmark_name="cifar10-pgd20",
        evaluated_samples=10_000,
        explicitly_reported=True,
    )


def _valid_vjp_artifact(*, formal_proof_ref: str | None = None) -> NeuralVerificationArtifact:
    return NeuralVerificationArtifact(
        method=NeuralVerificationMethod.TORCHLEAN_VJP,
        property_id="AACA-A19-VJP-SOUNDNESS-01",
        assumptions=("bounded_input_l2_norm<=1.0", "relu_piecewise_linear"),
        artifact_hash=_sha256_hex("torchlean-vjp-a19-v1"),
        verifier_version="torchlean-0.4.2",
        verified=True,
        formal_proof_ref=formal_proof_ref,
        vjp_soundness_bound=Decimal("0.0015"),
    )


def _valid_crown_artifact(*, formal_proof_ref: str | None = None) -> NeuralVerificationArtifact:
    return NeuralVerificationArtifact(
        method=NeuralVerificationMethod.CROWN_LIRPA,
        property_id="AACA-A19-CROWN-LIRPA-02",
        assumptions=("linf_radius=0.03137", "cifar10_normalized_domain"),
        artifact_hash=_sha256_hex("crown-lirpa-a19-v1"),
        verifier_version="auto-lirpa-0.6.0",
        verified=True,
        formal_proof_ref=formal_proof_ref,
        crown_lirpa_epsilon=Decimal("0.03137"),
    )


def _valid_attention_artifact(
    *,
    max_drift: Decimal = Decimal("0.012"),
    max_allowed_drift: Decimal = Decimal("0.050"),
    formal_proof_ref: str | None = None,
) -> NeuralVerificationArtifact:
    return NeuralVerificationArtifact(
        method=NeuralVerificationMethod.PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION,
        property_id="AACA-A22-ATTN-AI-01",
        assumptions=("softmax_temperature=1.0", "max_seq_len=512", "bounded_qk_logits"),
        artifact_hash=_sha256_hex("attention-abstract-interp-a22-v1"),
        verifier_version="arkhe-attn-ai-1.0.0",
        verified=True,
        formal_proof_ref=formal_proof_ref,
        attention_head_count=8,
        attention_perturbation_radius=Decimal("0.01"),
        max_attention_drift=max_drift,
        max_allowed_attention_drift=max_allowed_drift,
    )


def test_ag8_rejects_robust_model_without_vanilla_gap() -> None:
    """A20 / AACA-I5: modelo robusto sem vanilla_gap explícito falha com REJECTED_HIDDEN_ROBUSTNESS_COST."""
    gate = Ag8NeuralRlGate()

    # 1) Modelo CNN robusto omitindo vanilla_gap_report é rejeitado fail-closed
    missing_gap = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-resnet18-at-v1",
        is_robust_model=True,
        clean_accuracy=Decimal("0.842"),
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=None,
    )
    verdict_missing = gate.evaluate(missing_gap)
    assert verdict_missing.admitted is False
    assert verdict_missing.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST
    assert verdict_missing.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I5" in verdict_missing.invariants_checked
    assert "REJECTED_HIDDEN_ROBUSTNESS_COST" in verdict_missing.reason_codes

    # 2) Relatório com explicitly_reported=False também falha fechado
    hidden_flag = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-resnet18-at-v1",
        is_robust_model=True,
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=VanillaGapReport(
            clean_metric=Decimal("0.935"),
            robust_metric=Decimal("0.842"),
            robust_adversarial_accuracy=Decimal("0.541"),
            vanilla_gap=Decimal("-0.093"),
            perturbation_norm="L_inf",
            perturbation_epsilon=Decimal("0.03137"),
            benchmark_name="cifar10-pgd20",
            evaluated_samples=10_000,
            explicitly_reported=False,
        ),
    )
    verdict_hidden = gate.evaluate(hidden_flag)
    assert verdict_hidden.admitted is False
    assert verdict_hidden.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST

    # 3) Adulteração aritmética de vanilla_gap (escondendo queda de -9,3 pp como 0) falha fechado
    tampered_gap = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-resnet18-at-v1",
        is_robust_model=True,
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=VanillaGapReport(
            clean_metric=Decimal("0.935"),
            robust_metric=Decimal("0.842"),
            robust_adversarial_accuracy=Decimal("0.541"),
            vanilla_gap=Decimal("0.000"),
            perturbation_norm="L_inf",
            perturbation_epsilon=Decimal("0.03137"),
            benchmark_name="cifar10-pgd20",
            evaluated_samples=10_000,
            explicitly_reported=True,
        ),
    )
    verdict_tampered = gate.evaluate(tampered_gap)
    assert verdict_tampered.admitted is False
    assert verdict_tampered.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST
    assert "vanilla_gap_arithmetic_mismatch" in verdict_tampered.reason_codes

    # 4) Modelo CNN robusto com vanilla_gap explícito, consistente e verification_artifact é admitido
    valid_cnn = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-resnet18-at-v1",
        is_robust_model=True,
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=VanillaGapReport(
            clean_metric=Decimal("0.935"),
            robust_metric=Decimal("0.842"),
            robust_adversarial_accuracy=Decimal("0.541"),
            vanilla_gap=Decimal("-0.093"),
            perturbation_norm="L_inf",
            perturbation_epsilon=Decimal("0.03137"),
            benchmark_name="cifar10-pgd20",
            evaluated_samples=10_000,
            explicitly_reported=True,
        ),
    )
    verdict_ok = gate.evaluate(valid_cnn)
    assert verdict_ok.admitted is True
    assert verdict_ok.status is Ag8GateStatus.ADMITTED
    assert verdict_ok.family is Ag8AlgorithmFamily.F6_NEURAL
    assert verdict_ok.derived_epistemic_state is Ag8EpistemicState.EMPIRICALLY_BOUNDED


def test_ag8_rejects_unverified_rl_policy() -> None:
    """A23 / AACA-I7: política Deep RL sem rl_verification falha com REJECTED_UNVERIFIED_POLICY."""
    gate = Ag8NeuralRlGate()

    # 1) Política RL submetida sem rl_verification (mesmo com clean_accuracy alta)
    missing_rl = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-containment-policy-v1",
        clean_accuracy=Decimal("0.99"),
        rl_verification=None,
    )
    verdict_missing = gate.evaluate(missing_rl)
    assert verdict_missing.admitted is False
    assert verdict_missing.status is Ag8GateStatus.REJECTED_UNVERIFIED_POLICY
    assert verdict_missing.family is Ag8AlgorithmFamily.F7_DEEP_RL
    assert verdict_missing.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I7" in verdict_missing.invariants_checked
    assert "REJECTED_CLEAN_ACCURACY_ONLY" in verdict_missing.reason_codes

    # 2) Política RL com contraexemplo encontrado falha fechado
    with_counterexample = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-containment-policy-v1",
        rl_verification=RlPolicyVerification(
            policy_id="ppo-containment-policy-v1",
            mode=RlVerificationMode.FORMAL_MULTI_STEP,
            horizon_steps=16,
            safety_property_id="RL-SAFE-NO-COLLISION-16",
            assumptions=("bounded_actuation_torque", "dt=0.01s"),
            artifact_hash=_sha256_hex("rl-formal-ce"),
            verified=True,
            counterexample_found=True,
            formal_proof_ref="lean4://Arkhe/RL/Safety16.lean",
        ),
    )
    verdict_ce = gate.evaluate(with_counterexample)
    assert verdict_ce.admitted is False
    assert verdict_ce.status is Ag8GateStatus.REJECTED_UNVERIFIED_POLICY

    # 3) Política RL probabilística abaixo do limiar mínimo falha fechado
    low_prob = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="sac-routing-policy-v2",
        rl_verification=RlPolicyVerification(
            policy_id="sac-routing-policy-v2",
            mode=RlVerificationMode.PROBABILISTIC_MULTI_STEP,
            horizon_steps=10,
            safety_property_id="RL-PROB-SAFETY-10",
            assumptions=("markov_mdp", "bounded_noise_sigma<=0.05"),
            artifact_hash=_sha256_hex("rl-prob-low"),
            verified=True,
            safety_satisfaction_probability=Decimal("0.88"),
            min_required_probability=Decimal("0.95"),
        ),
    )
    verdict_low_prob = gate.evaluate(low_prob)
    assert verdict_low_prob.admitted is False
    assert verdict_low_prob.status is Ag8GateStatus.REJECTED_UNVERIFIED_POLICY

    # 4) Modo multi-step com horizon_steps < 2 falha fechado
    bad_horizon = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="sac-routing-policy-v2",
        rl_verification=RlPolicyVerification(
            policy_id="sac-routing-policy-v2",
            mode=RlVerificationMode.PROBABILISTIC_MULTI_STEP,
            horizon_steps=1,
            safety_property_id="RL-PROB-SAFETY-BAD-HORIZON",
            assumptions=("markov_mdp",),
            artifact_hash=_sha256_hex("rl-bad-horizon"),
            verified=True,
            safety_satisfaction_probability=Decimal("0.99"),
        ),
    )
    verdict_bad_horizon = gate.evaluate(bad_horizon)
    assert verdict_bad_horizon.admitted is False
    assert verdict_bad_horizon.status is Ag8GateStatus.REJECTED_UNVERIFIED_POLICY

    # 5) Política RL com verificação probabilística multi-step válida é admitida
    valid_prob_rl = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="sac-routing-policy-v2",
        rl_verification=RlPolicyVerification(
            policy_id="sac-routing-policy-v2",
            mode=RlVerificationMode.PROBABILISTIC_MULTI_STEP,
            horizon_steps=12,
            safety_property_id="RL-PROB-SAFETY-12",
            assumptions=("markov_mdp", "bounded_noise_sigma<=0.02"),
            artifact_hash=_sha256_hex("rl-prob-ok"),
            verified=True,
            safety_satisfaction_probability=Decimal("0.985"),
            min_required_probability=Decimal("0.95"),
        ),
    )
    verdict_prob_ok = gate.evaluate(valid_prob_rl)
    assert verdict_prob_ok.admitted is True
    assert verdict_prob_ok.status is Ag8GateStatus.ADMITTED
    assert verdict_prob_ok.derived_epistemic_state is Ag8EpistemicState.PROBABILISTICALLY_VERIFIED

    # 6) Política RL com verificação formal stepwise + certificado formal validado é FORMALLY_VERIFIED
    formal_cert = _valid_formal_certificate()
    formal_digest = compute_formal_cert_digest(formal_cert)
    valid_formal_rl = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-containment-policy-v2",
        rl_verification=RlPolicyVerification(
            policy_id="ppo-containment-policy-v2",
            mode=RlVerificationMode.FORMAL_STEPWISE,
            horizon_steps=1,
            safety_property_id="RL-FORMAL-CBF-STEP-01",
            assumptions=("control_barrier_function_invariant",),
            artifact_hash=_sha256_hex("rl-formal-ok"),
            verified=True,
            formal_proof_ref=formal_digest,
        ),
        formal_certificate=formal_cert,
    )
    verdict_formal_ok = gate.evaluate(valid_formal_rl)
    assert verdict_formal_ok.admitted is True
    assert verdict_formal_ok.status is Ag8GateStatus.ADMITTED
    assert verdict_formal_ok.derived_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED


def test_ag8_verifies_attention_and_vjp_artifacts() -> None:
    """A19 / A22 / AACA-I6: exige TorchLean VJP / CROWN-LiRPA (A19) e atenção abstrata (A22)."""
    gate = Ag8NeuralRlGate()
    formal_cert = _valid_formal_certificate()
    formal_digest = compute_formal_cert_digest(formal_cert)

    # A19 com TorchLean VJP + certificado formal verificado -> ADMITTED + FORMALLY_VERIFIED
    a19_vjp = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-risk-scorer-v1",
        verification_artifact=_valid_vjp_artifact(formal_proof_ref=formal_digest),
        formal_certificate=formal_cert,
    )
    verdict_vjp = gate.evaluate(a19_vjp)
    assert verdict_vjp.admitted is True
    assert verdict_vjp.status is Ag8GateStatus.ADMITTED
    assert verdict_vjp.derived_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED

    # A19 com CROWN-LiRPA sem prova formal -> ADMITTED + EMPIRICALLY_BOUNDED
    a19_crown = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-risk-scorer-v2",
        verification_artifact=_valid_crown_artifact(formal_proof_ref=None),
    )
    verdict_crown = gate.evaluate(a19_crown)
    assert verdict_crown.admitted is True
    assert verdict_crown.status is Ag8GateStatus.ADMITTED
    assert verdict_crown.derived_epistemic_state is Ag8EpistemicState.EMPIRICALLY_BOUNDED

    # A19 sem vjp_soundness_bound no artefato TorchLean VJP falha fechado
    a19_bad_vjp = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-risk-scorer-bad",
        verification_artifact=NeuralVerificationArtifact(
            method=NeuralVerificationMethod.TORCHLEAN_VJP,
            property_id="AACA-A19-VJP-MISSING-BOUND",
            assumptions=("bounded_input",),
            artifact_hash=_sha256_hex("bad-vjp"),
            verifier_version="torchlean-0.4.2",
            verified=True,
            vjp_soundness_bound=None,
        ),
    )
    verdict_bad_vjp = gate.evaluate(a19_bad_vjp)
    assert verdict_bad_vjp.admitted is False
    assert verdict_bad_vjp.status is Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT

    # A22 (Transformer) com interpretação abstrata parametrizada da atenção + certificado formal -> ADMITTED
    a22_ok = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A22_TRANSFORMER,
        model_id="transformer-policy-encoder-v1",
        verification_artifact=_valid_attention_artifact(formal_proof_ref=formal_digest),
        formal_certificate=formal_cert,
    )
    verdict_a22_ok = gate.evaluate(a22_ok)
    assert verdict_a22_ok.admitted is True
    assert verdict_a22_ok.status is Ag8GateStatus.ADMITTED
    assert verdict_a22_ok.derived_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED

    # A22 (Transformer) tentando usar apenas CROWN-LiRPA sem abstração de atenção falha fechado
    a22_wrong_method = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A22_TRANSFORMER,
        model_id="transformer-policy-encoder-v1",
        verification_artifact=_valid_crown_artifact(),
    )
    verdict_wrong_method = gate.evaluate(a22_wrong_method)
    assert verdict_wrong_method.admitted is False
    assert verdict_wrong_method.status is Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT

    # A22 com drift de atenção acima do limite permitido falha fechado
    a22_drift_exceeded = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A22_TRANSFORMER,
        model_id="transformer-policy-encoder-v1",
        verification_artifact=_valid_attention_artifact(
            max_drift=Decimal("0.090"),
            max_allowed_drift=Decimal("0.050"),
        ),
    )
    verdict_drift = gate.evaluate(a22_drift_exceeded)
    assert verdict_drift.admitted is False
    assert verdict_drift.status is Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT


def test_ag8_rnn_requires_long_sequence_memory_retention() -> None:
    """A21: RNN exige verification_artifact e teste de retenção de memória em sequência longa."""
    gate = Ag8NeuralRlGate()

    # Sem relatório de memória longa -> REJECTED_RNN_MEMORY_RETENTION_FAILURE
    rnn_missing = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A21_RNN,
        model_id="gru-telemetry-v1",
        verification_artifact=_valid_vjp_artifact(),
        rnn_memory_report=None,
    )
    verdict_missing = gate.evaluate(rnn_missing)
    assert verdict_missing.admitted is False
    assert verdict_missing.status is Ag8GateStatus.REJECTED_RNN_MEMORY_RETENTION_FAILURE

    # Sequência curta demais ou retenção degradada -> REJECTED_RNN_MEMORY_RETENTION_FAILURE
    rnn_short = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A21_RNN,
        model_id="gru-telemetry-v1",
        verification_artifact=_valid_vjp_artifact(),
        rnn_memory_report=RnnLongSequenceMemoryReport(
            sequence_length=64,
            min_required_sequence_length=256,
            retention_accuracy=Decimal("0.91"),
            min_retention_threshold=Decimal("0.80"),
            baseline_short_accuracy=Decimal("0.95"),
            benchmark_name="copy-memory-long-seq",
            passed=True,
        ),
    )
    verdict_short = gate.evaluate(rnn_short)
    assert verdict_short.admitted is False
    assert verdict_short.status is Ag8GateStatus.REJECTED_RNN_MEMORY_RETENTION_FAILURE

    # Retenção longa aprovada + artefato VJP -> ADMITTED
    rnn_ok = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A21_RNN,
        model_id="gru-telemetry-v2",
        verification_artifact=_valid_vjp_artifact(),
        rnn_memory_report=RnnLongSequenceMemoryReport(
            sequence_length=512,
            min_required_sequence_length=256,
            retention_accuracy=Decimal("0.89"),
            min_retention_threshold=Decimal("0.80"),
            baseline_short_accuracy=Decimal("0.94"),
            benchmark_name="copy-memory-long-seq",
            passed=True,
        ),
    )
    verdict_ok = gate.evaluate(rnn_ok)
    assert verdict_ok.admitted is True
    assert verdict_ok.status is Ag8GateStatus.ADMITTED


def test_ag8_rejects_clean_accuracy_only_admission() -> None:
    """Delete-first / fail-closed: nenhum modelo neural entra apenas por acurácia limpa."""
    gate = Ag8NeuralRlGate()

    for alg_id in (
        Ag8AlgorithmId.A19_NEURAL_NETWORK,
        Ag8AlgorithmId.A20_CNN,
        Ag8AlgorithmId.A21_RNN,
        Ag8AlgorithmId.A22_TRANSFORMER,
    ):
        submission = Ag8ModelSubmission(
            algorithm_id=alg_id,
            model_id=f"clean-only-{alg_id.value.lower()}",
            clean_accuracy=Decimal("0.995"),
            verification_artifact=None,
            vanilla_gap_report=(
                _valid_vanilla_gap_report() if alg_id is Ag8AlgorithmId.A20_CNN else None
            ),
        )
        verdict = gate.evaluate(submission)
        assert verdict.admitted is False
        assert verdict.status is Ag8GateStatus.REJECTED_CLEAN_ACCURACY_ONLY
        assert "AACA-I6" in verdict.invariants_checked


def test_ag8_enforces_epistemic_state_derivation_and_blocks_gate_inference() -> None:
    """AACA-I9 e AACA-I12: bloqueia reivindicação manual sem prova e inferência entre gates."""
    gate = Ag8NeuralRlGate()

    # AACA-I9: reivindicar FORMALLY_VERIFIED sem formal_proof_ref -> REJECTED_UNLABELED_CLAIM
    unlabeled_claim = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-overclaimed-v1",
        verification_artifact=_valid_crown_artifact(formal_proof_ref=None),
        claimed_epistemic_state=Ag8EpistemicState.FORMALLY_VERIFIED,
    )
    verdict_claim = gate.evaluate(unlabeled_claim)
    assert verdict_claim.admitted is False
    assert verdict_claim.status is Ag8GateStatus.REJECTED_UNLABELED_CLAIM

    # AACA-I12: aprovação por inferência de outro gate (ex.: A-G6) -> REJECTED_GATE_INFERENCE
    inferred = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-inferred-v1",
        verification_artifact=_valid_vjp_artifact(),
        inferred_from_gate="A-G6",
    )
    verdict_inferred = gate.evaluate(inferred)
    assert verdict_inferred.admitted is False
    assert verdict_inferred.status is Ag8GateStatus.REJECTED_GATE_INFERENCE


def test_ag8_enforces_seam_s2_proof_scope_and_deterministic_digest() -> None:
    """Seam S2: prova sem property_id/assumptions/SHA-256 válido falha e digest é determinístico."""
    gate = Ag8NeuralRlGate()

    unscoped = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-unscoped-v1",
        verification_artifact=NeuralVerificationArtifact(
            method=NeuralVerificationMethod.TORCHLEAN_VJP,
            property_id="   ",
            assumptions=(),
            artifact_hash="not-a-sha256",
            verifier_version="torchlean-0.4.2",
            verified=True,
            vjp_soundness_bound=Decimal("0.01"),
        ),
    )
    verdict_unscoped = gate.evaluate(unscoped)
    assert verdict_unscoped.admitted is False
    assert verdict_unscoped.status is Ag8GateStatus.REJECTED_UNSCOPED_PROOF

    valid_submission = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A22_TRANSFORMER,
        model_id="transformer-det-v1",
        verification_artifact=_valid_attention_artifact(),
    )
    v1 = gate.evaluate(valid_submission)
    v2 = gate.evaluate(valid_submission)
    assert v1.decision_digest_sha256 == v2.decision_digest_sha256
    assert len(v1.decision_digest_sha256) == 64

    # Float proibido nos contratos exatos do gate A-G8
    with pytest.raises(Ag8GateError):
        Ag8ModelSubmission(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            model_id="cnn-float-rejected-v1",
            is_robust_model=True,
            verification_artifact=_valid_crown_artifact(),
            vanilla_gap_report=VanillaGapReport(
                clean_metric=0.93,
                robust_metric=Decimal("0.84"),
                robust_adversarial_accuracy=Decimal("0.54"),
                vanilla_gap=Decimal("-0.09"),
                perturbation_norm="L_inf",
                perturbation_epsilon=Decimal("0.03137"),
                benchmark_name="cifar10",
                evaluated_samples=1000,
            ),
        )


def test_ag8_rejects_a20_cnn_and_robust_a23_rl_without_vanilla_gap_and_forged_proof_ref() -> None:
    """Guardrail 1: bloqueia bypass de AACA-I5 em A20_CNN/A23_DEEP_RL robusto e formal_proof_ref forjado."""
    bridge = AacaFormalBridge()
    assert isinstance(bridge, Ag8FormalProofVerifier)
    gate = Ag8NeuralRlGate(formal_proof_verifier=bridge)

    formal_cert = _valid_formal_certificate()
    valid_digest = compute_formal_cert_digest(formal_cert)

    # 1) A20_CNN com is_robust_model=False mas sem vanilla_gap_report -> REJECTED_HIDDEN_ROBUSTNESS_COST
    a20_non_robust_flag = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-bypass-flag-v1",
        is_robust_model=False,
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=None,
    )
    verdict_a20 = gate.evaluate(a20_non_robust_flag)
    assert verdict_a20.admitted is False
    assert verdict_a20.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST
    assert verdict_a20.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I5" in verdict_a20.invariants_checked
    assert "AACA-I5" in verdict_a20.reason_codes

    # 2) A23_DEEP_RL marcado como is_robust_model=True sem vanilla_gap_report -> falha ANTES do branch RL
    robust_rl_missing_gap = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-robust-missing-gap-v1",
        is_robust_model=True,
        vanilla_gap_report=None,
        rl_verification=RlPolicyVerification(
            policy_id="ppo-robust-missing-gap-v1",
            mode=RlVerificationMode.PROBABILISTIC_MULTI_STEP,
            horizon_steps=12,
            safety_property_id="RL-PROB-SAFETY-12",
            assumptions=("markov_mdp",),
            artifact_hash=_sha256_hex("rl-robust-no-gap"),
            verified=True,
            safety_satisfaction_probability=Decimal("0.99"),
        ),
    )
    verdict_rl_gap = gate.evaluate(robust_rl_missing_gap)
    assert verdict_rl_gap.admitted is False
    assert verdict_rl_gap.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST
    assert verdict_rl_gap.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I5" in verdict_rl_gap.invariants_checked
    assert "AACA-I5" in verdict_rl_gap.reason_codes

    # 3) A23_DEEP_RL robusto com vanilla_gap adulterado -> REJECTED_HIDDEN_ROBUSTNESS_COST
    robust_rl_tampered_gap = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-robust-tampered-gap-v1",
        is_robust_model=True,
        vanilla_gap_report=VanillaGapReport(
            clean_metric=Decimal("0.935"),
            robust_metric=Decimal("0.842"),
            robust_adversarial_accuracy=Decimal("0.541"),
            vanilla_gap=Decimal("0.000"),
            perturbation_norm="L_inf",
            perturbation_epsilon=Decimal("0.03137"),
            benchmark_name="rl-robust-bench",
            evaluated_samples=1000,
            explicitly_reported=True,
        ),
        rl_verification=RlPolicyVerification(
            policy_id="ppo-robust-tampered-gap-v1",
            mode=RlVerificationMode.FORMAL_STEPWISE,
            horizon_steps=1,
            safety_property_id="RL-FORMAL-CBF-STEP-01",
            assumptions=("control_barrier_function_invariant",),
            artifact_hash=_sha256_hex("rl-robust-tampered-gap"),
            verified=True,
            formal_proof_ref=valid_digest,
        ),
        formal_certificate=formal_cert,
    )
    verdict_rl_tampered = gate.evaluate(robust_rl_tampered_gap)
    assert verdict_rl_tampered.admitted is False
    assert verdict_rl_tampered.status is Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST
    assert "vanilla_gap_arithmetic_mismatch" in verdict_rl_tampered.reason_codes

    # 4) A23_DEEP_RL robusto com vanilla_gap consistente + certificado formal válido -> ADMITTED + FORMALLY_VERIFIED
    robust_rl_valid = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-robust-valid-v1",
        is_robust_model=True,
        vanilla_gap_report=_valid_vanilla_gap_report(),
        rl_verification=RlPolicyVerification(
            policy_id="ppo-robust-valid-v1",
            mode=RlVerificationMode.FORMAL_STEPWISE,
            horizon_steps=1,
            safety_property_id="RL-FORMAL-CBF-STEP-01",
            assumptions=("control_barrier_function_invariant",),
            artifact_hash=_sha256_hex("rl-robust-valid"),
            verified=True,
            formal_proof_ref=valid_digest,
        ),
        formal_certificate=formal_cert,
    )
    verdict_rl_valid = gate.evaluate(robust_rl_valid)
    assert verdict_rl_valid.admitted is True
    assert verdict_rl_valid.status is Ag8GateStatus.ADMITTED
    assert verdict_rl_valid.derived_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED
    assert "AACA-I5" in verdict_rl_valid.invariants_checked

    # 5) formal_proof_ref forjado (string arbitrária não-SHA-256) em A19 -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    forged_string_neural = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-forged-ref-v1",
        verification_artifact=_valid_vjp_artifact(
            formal_proof_ref="lean4://TorchLean/VJP/forged.lean"
        ),
        formal_certificate=formal_cert,
    )
    verdict_forged_str = gate.evaluate(forged_string_neural)
    assert verdict_forged_str.admitted is False
    assert verdict_forged_str.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    assert verdict_forged_str.derived_epistemic_state is Ag8EpistemicState.REJECTED

    # 6) Digest SHA-256 nulo ("0"*64) em A19 -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    zero_digest_neural = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-zero-digest-v1",
        verification_artifact=_valid_vjp_artifact(formal_proof_ref="0" * 64),
        formal_certificate=formal_cert,
    )
    verdict_zero_digest = gate.evaluate(zero_digest_neural)
    assert verdict_zero_digest.admitted is False
    assert verdict_zero_digest.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF

    # 7) Digest SHA-256 válido mas sem formal_certificate -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    missing_cert_neural = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-missing-cert-v1",
        verification_artifact=_valid_vjp_artifact(formal_proof_ref=valid_digest),
        formal_certificate=None,
    )
    verdict_missing_cert = gate.evaluate(missing_cert_neural)
    assert verdict_missing_cert.admitted is False
    assert verdict_missing_cert.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF

    # 8) Digest SHA-256 divergente do certificado formal -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    mismatched_digest_neural = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-mismatched-digest-v1",
        verification_artifact=_valid_vjp_artifact(formal_proof_ref="f" * 64),
        formal_certificate=formal_cert,
    )
    verdict_mismatch = gate.evaluate(mismatched_digest_neural)
    assert verdict_mismatch.admitted is False
    assert verdict_mismatch.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF

    # 9) Certificado formal inválido (violação VJP) mesmo com digest correspondente -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    invalid_cert = replace(
        formal_cert,
        vjp_spec=VjpCertSpec(
            cotangent_norm=1.5,
            affine_spectral_norm=1.2,
            activation_lipschitz=1.0,
            vjp_norm_bound=1.0,
        ),
    )
    invalid_cert_neural = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-invalid-cert-v1",
        verification_artifact=_valid_vjp_artifact(
            formal_proof_ref=compute_formal_cert_digest(invalid_cert)
        ),
        formal_certificate=invalid_cert,
    )
    verdict_invalid_cert = gate.evaluate(invalid_cert_neural)
    assert verdict_invalid_cert.admitted is False
    assert verdict_invalid_cert.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF

    # 10) formal_proof_ref forjado em A23_DEEP_RL (FORMAL_STEPWISE) -> REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    forged_rl = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="ppo-forged-ref-v1",
        rl_verification=RlPolicyVerification(
            policy_id="ppo-forged-ref-v1",
            mode=RlVerificationMode.FORMAL_STEPWISE,
            horizon_steps=1,
            safety_property_id="RL-FORMAL-CBF-STEP-01",
            assumptions=("control_barrier_function_invariant",),
            artifact_hash=_sha256_hex("rl-forged-ref"),
            verified=True,
            formal_proof_ref="lean4://Arkhe/RL/forged.lean",
        ),
        formal_certificate=None,
    )
    verdict_forged_rl = gate.evaluate(forged_rl)
    assert verdict_forged_rl.admitted is False
    assert verdict_forged_rl.status is Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF
    assert verdict_forged_rl.derived_epistemic_state is Ag8EpistemicState.REJECTED


def test_compute_ag8_decision_digest_matches_jcs_nfc_and_rejects_nan() -> None:
    """Teste consumidor obrigatório que falha se `compute_ag8_decision_digest` voltar a usar `json.dumps` cru.

    Valida:
    1. Igualdade byte-a-byte com `sha256_jcs_canonical` para `model_id` NFC vs NFD (`"modelo-atenção-v1"`);
    2. Divergência explícita contra o legado `json.dumps(..., sort_keys=True, separators=(",", ":"))`;
    3. Rejeição fail-closed (`ExperimentContractError`) de valores inválidos (`NaN`, surrogate UTF-8).
    """
    model_id_nfc = unicodedata.normalize("NFC", "modelo-atenção-v1")
    model_id_nfd = unicodedata.normalize("NFD", "modelo-atenção-v1")
    assert model_id_nfc != model_id_nfd

    artifact_hash = "5" * 64
    invariants = ("AACA-I5", "AACA-I6", "AACA-I9")
    reasons = ("admitted_robust_cnn_with_vanilla_gap",)

    digest_nfc = compute_ag8_decision_digest(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        family=Ag8AlgorithmFamily.F6_NEURAL,
        model_id=model_id_nfc,
        status=Ag8GateStatus.ADMITTED,
        derived_epistemic_state=Ag8EpistemicState.EMPIRICALLY_BOUNDED,
        invariants_checked=invariants,
        reason_codes=reasons,
        artifact_hash=artifact_hash,
    )
    digest_nfd = compute_ag8_decision_digest(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        family=Ag8AlgorithmFamily.F6_NEURAL,
        model_id=model_id_nfd,
        status=Ag8GateStatus.ADMITTED,
        derived_epistemic_state=Ag8EpistemicState.EMPIRICALLY_BOUNDED,
        invariants_checked=invariants,
        reason_codes=reasons,
        artifact_hash=artifact_hash,
    )

    expected_payload = {
        "domain": AG8_DECISION_DIGEST_DOMAIN,
        "schema_version": AG8_SCHEMA_VERSION,
        "gate_id": AG8_GATE_ID,
        "algorithm_id": Ag8AlgorithmId.A20_CNN.value,
        "family": Ag8AlgorithmFamily.F6_NEURAL.value,
        "model_id": model_id_nfc,
        "status": Ag8GateStatus.ADMITTED.value,
        "derived_epistemic_state": Ag8EpistemicState.EMPIRICALLY_BOUNDED.value,
        "invariants_checked": list(invariants),
        "reason_codes": list(reasons),
        "artifact_hash": artifact_hash,
    }
    expected_jcs_digest = sha256_jcs_canonical(expected_payload)

    assert digest_nfc == expected_jcs_digest
    assert digest_nfd == expected_jcs_digest

    # Garante que o legado json.dumps cru diverge explicitamente (ensure_ascii=True + sem NFC)
    legacy_raw_digest = hashlib.sha256(
        json.dumps(expected_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert legacy_raw_digest != expected_jcs_digest

    # Fail-closed: NaN e surrogate UTF-8 inválido devem ser rejeitados por sha256_jcs_canonical
    with pytest.raises(ExperimentContractError):
        compute_ag8_decision_digest(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            family=Ag8AlgorithmFamily.F6_NEURAL,
            model_id=float("nan"),  # type: ignore[arg-type]
            status=Ag8GateStatus.ADMITTED,
            derived_epistemic_state=Ag8EpistemicState.EMPIRICALLY_BOUNDED,
            invariants_checked=invariants,
            reason_codes=reasons,
            artifact_hash=artifact_hash,
        )

    with pytest.raises(ExperimentContractError):
        compute_ag8_decision_digest(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            family=Ag8AlgorithmFamily.F6_NEURAL,
            model_id="modelo-\ud800-invalido",
            status=Ag8GateStatus.ADMITTED,
            derived_epistemic_state=Ag8EpistemicState.EMPIRICALLY_BOUNDED,
            invariants_checked=invariants,
            reason_codes=reasons,
            artifact_hash=artifact_hash,
        )


def test_ag8_f6_neural_and_f7_rl_conformal_shift_fail_closed() -> None:
    """Famílias F6 (A19–A22) e F7 (A23): calibração ECE + conformal sob shift falha fechado em A-G8."""
    from arkhe_runtime.aaca_algorithm_card import AlgorithmFamily
    from arkhe_runtime.aaca_calibration_conformal import (
        ConformalMethod,
        ConformalShiftSpec,
        EceBinningSpec,
        NonconformityMode,
        ShiftKind,
        evaluate_conformal_shift,
        evaluate_ece,
    )

    gate = Ag8NeuralRlGate(require_calibration_conformal=True)

    ece_f6_ok = evaluate_ece(
        confidences=[0.80] * 40,
        outcomes=[True] * 32 + [False] * 8,
        spec=EceBinningSpec(num_bins=10, max_ece=0.10),
        family=AlgorithmFamily.F6_NEURAL,
    )
    conformal_f6_ok = evaluate_conformal_shift(
        calibration_scores=[0.08 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.09 + 0.01 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.08 + 0.01 * (i % 10) for i in range(40)],
        family=AlgorithmFamily.F6_NEURAL,
        nonconformity_mode=NonconformityMode.NEURAL_SOFTMAX_MARGIN,
    )
    conformal_f6_eroded = evaluate_conformal_shift(
        calibration_scores=[0.08 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.85 + 0.01 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.08 + 0.01 * (i % 10) for i in range(40)],
        family=AlgorithmFamily.F6_NEURAL,
        nonconformity_mode=NonconformityMode.NEURAL_SOFTMAX_MARGIN,
    )
    assert conformal_f6_ok.passed is True
    assert conformal_f6_ok.nonconformity_mode is NonconformityMode.NEURAL_SOFTMAX_MARGIN
    assert conformal_f6_eroded.passed is False

    # F6 (A19 Neural Network e A22 Transformer): admitido quando calibrado, bloqueado sob erosão
    a19_ok = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-calibrated-f6-v1",
        verification_artifact=_valid_vjp_artifact(),
        ece_report=ece_f6_ok,
        conformal_report=conformal_f6_ok,
    )
    v_a19_ok = gate.evaluate(a19_ok)
    assert v_a19_ok.admitted is True
    assert v_a19_ok.status is Ag8GateStatus.ADMITTED
    assert v_a19_ok.derived_epistemic_state is Ag8EpistemicState.EMPIRICALLY_BOUNDED
    assert "AACA-I11" in v_a19_ok.invariants_checked

    a19_eroded = replace(a19_ok, conformal_report=conformal_f6_eroded)
    v_a19_eroded = gate.evaluate(a19_eroded)
    assert v_a19_eroded.admitted is False
    assert v_a19_eroded.status is Ag8GateStatus.REJECTED_COVERAGE_EROSION
    assert v_a19_eroded.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I11" in v_a19_eroded.invariants_checked

    # F6 sem relatório de calibração quando exigido -> fail-closed REJECTED_COVERAGE_EROSION
    a19_missing = replace(a19_ok, ece_report=None, conformal_report=None)
    v_a19_missing = gate.evaluate(a19_missing)
    assert v_a19_missing.admitted is False
    assert v_a19_missing.status is Ag8GateStatus.REJECTED_COVERAGE_EROSION

    # F7 (A23 RL): calibração + cobertura conformal de margem de segurança da política sob shift
    ece_f7_ok = evaluate_ece(
        confidences=[0.85] * 40,
        outcomes=[True] * 34 + [False] * 6,
        spec=EceBinningSpec(num_bins=10, max_ece=0.10),
        family=AlgorithmFamily.F7,
    )
    conformal_f7_ok = evaluate_conformal_shift(
        calibration_scores=[0.05 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.06 + 0.01 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.05 + 0.01 * (i % 10) for i in range(40)],
        family=AlgorithmFamily.F7,
        nonconformity_mode=NonconformityMode.RL_POLICY_SAFETY_MARGIN,
    )
    conformal_f7_eroded = evaluate_conformal_shift(
        calibration_scores=[0.05 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.90 + 0.01 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.05 + 0.01 * (i % 10) for i in range(40)],
        family=AlgorithmFamily.F7,
        nonconformity_mode=NonconformityMode.RL_POLICY_SAFETY_MARGIN,
    )
    assert conformal_f7_ok.passed is True
    assert conformal_f7_ok.nonconformity_mode is NonconformityMode.RL_POLICY_SAFETY_MARGIN
    assert conformal_f7_eroded.passed is False

    rl_verif = RlPolicyVerification(
        policy_id="rl-policy-f7-calibrated-v1",
        mode=RlVerificationMode.PROBABILISTIC_MULTI_STEP,
        horizon_steps=50,
        safety_property_id="AACA-A23-RL-SAFE-SHIFT-01",
        assumptions=("bounded_reward", "stationary_transition_envelope"),
        artifact_hash=_sha256_hex("rl-safe-shift-v1"),
        verified=True,
        safety_satisfaction_probability=Decimal("0.98"),
        min_required_probability=Decimal("0.95"),
    )
    a23_ok = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A23_DEEP_RL,
        model_id="rl-policy-f7-calibrated-v1",
        rl_verification=rl_verif,
        ece_report=ece_f7_ok,
        conformal_report=conformal_f7_ok,
    )
    v_a23_ok = gate.evaluate(a23_ok)
    assert v_a23_ok.admitted is True
    assert v_a23_ok.status is Ag8GateStatus.ADMITTED
    assert v_a23_ok.derived_epistemic_state is Ag8EpistemicState.PROBABILISTICALLY_VERIFIED
    assert "AACA-I11" in v_a23_ok.invariants_checked

    a23_eroded = replace(a23_ok, conformal_report=conformal_f7_eroded)
    v_a23_eroded = gate.evaluate(a23_eroded)
    assert v_a23_eroded.admitted is False
    assert v_a23_eroded.status is Ag8GateStatus.REJECTED_COVERAGE_EROSION
    assert v_a23_eroded.derived_epistemic_state is Ag8EpistemicState.REJECTED
    assert "AACA-I11" in v_a23_eroded.invariants_checked


def test_ag8_gate_fail_closed_none_and_invalid_state_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão fail-closed sob python -O: rejeita None/tipo inválido nos antigos pontos de assert."""
    from arkhe_runtime import ag8_neural_rl_gate as ag8_mod

    gate = Ag8NeuralRlGate()

    # 1) `_verify_formal_proof`: mesmo que `_is_non_zero_sha256_hex` seja contornado,
    #    `formal_proof_ref=None` ou tipo inválido deve falhar fechado com `ValueError` sob `python -O`.
    cnn_sub = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-opt-neg-1",
        is_robust_model=True,
        vanilla_gap_report=VanillaGapReport(
            clean_metric=Decimal("0.92"),
            robust_metric=Decimal("0.84"),
            vanilla_gap=Decimal("-0.08"),
        ),
    )
    monkeypatch.setattr(ag8_mod, "_is_non_zero_sha256_hex", lambda _val: True)
    with pytest.raises(ValueError):
        gate._verify_formal_proof(cnn_sub, None)
    with pytest.raises(ValueError):
        gate._verify_formal_proof(cnn_sub, 12345)  # type: ignore[arg-type]

    # 2) `evaluate`: se `_validate_ag8_vanilla_gap_report` retornar `v_gap=None`,
    #    deve falhar fechado com `ValueError` mesmo sob `python -O`.
    monkeypatch.setattr(
        ag8_mod,
        "_validate_ag8_vanilla_gap_report",
        lambda _rep: (Decimal("0.92"), Decimal("0.84"), None),
    )
    with pytest.raises(ValueError):
        gate.evaluate(cnn_sub)


def test_ag8_verify_formal_proof_rejects_none_ref_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sob `python3 -O`, `_verify_formal_proof` deve levantar `ValueError` se `formal_proof_ref` for None."""
    from arkhe_runtime import ag8_neural_rl_gate

    gate = Ag8NeuralRlGate()
    submission = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-none-ref-o-flag",
        verification_artifact=_valid_vjp_artifact(),
        formal_certificate=_valid_formal_certificate(),
    )
    monkeypatch.setattr(ag8_neural_rl_gate, "_is_non_zero_sha256_hex", lambda _ref: True)
    with pytest.raises(ValueError):
        gate._verify_formal_proof(submission, None)


def test_ag8_evaluate_rejects_none_vanilla_gap_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sob `python3 -O`, `evaluate` deve levantar `ValueError` se `v_gap` vier None após validação."""
    from arkhe_runtime import ag8_neural_rl_gate

    gate = Ag8NeuralRlGate()
    submission = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A20_CNN,
        model_id="cnn-none-vgap-o-flag",
        is_robust_model=True,
        verification_artifact=_valid_crown_artifact(),
        vanilla_gap_report=_valid_vanilla_gap_report(),
    )
    monkeypatch.setattr(
        ag8_neural_rl_gate,
        "_validate_ag8_vanilla_gap_report",
        lambda _report: (Decimal("0.935"), Decimal("0.842"), None),
    )
    with pytest.raises(ValueError):
        gate.evaluate(submission)
