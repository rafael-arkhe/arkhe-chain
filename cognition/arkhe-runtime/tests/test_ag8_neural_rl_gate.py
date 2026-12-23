"""Testes consumidores e negativos do gate `A-G8` (`A19–A23`, `AACA-I5`, `AACA-I6`, `AACA-I7`).

Testes consumidores obrigatórios:
- `test_ag8_rejects_robust_model_without_vanilla_gap` (`A20`, `AACA-I5`);
- `test_ag8_rejects_unverified_rl_policy` (`A23`, `AACA-I7`);
- `test_ag8_verifies_attention_and_vjp_artifacts` (`A19`, `A22`, `AACA-I6`).
"""

from __future__ import annotations

import hashlib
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


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _valid_vjp_artifact(
    *, formal_proof_ref: str | None = "lean4://TorchLean/VJP/A19.lean"
) -> NeuralVerificationArtifact:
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
    formal_proof_ref: str | None = "lean4://Arkhe/AttentionAI/A22.lean",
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

    # 6) Política RL com verificação formal stepwise e formal_proof_ref é FORMALLY_VERIFIED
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
            formal_proof_ref="lean4://Arkhe/RL/StepwiseCBF.lean",
        ),
    )
    verdict_formal_ok = gate.evaluate(valid_formal_rl)
    assert verdict_formal_ok.admitted is True
    assert verdict_formal_ok.status is Ag8GateStatus.ADMITTED
    assert verdict_formal_ok.derived_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED


def test_ag8_verifies_attention_and_vjp_artifacts() -> None:
    """A19 / A22 / AACA-I6: exige TorchLean VJP / CROWN-LiRPA (A19) e atenção abstrata (A22)."""
    gate = Ag8NeuralRlGate()

    # A19 com TorchLean VJP + prova formal -> ADMITTED + FORMALLY_VERIFIED
    a19_vjp = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A19_NEURAL_NETWORK,
        model_id="mlp-risk-scorer-v1",
        verification_artifact=_valid_vjp_artifact(),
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

    # A22 (Transformer) com interpretação abstrata parametrizada da atenção -> ADMITTED
    a22_ok = Ag8ModelSubmission(
        algorithm_id=Ag8AlgorithmId.A22_TRANSFORMER,
        model_id="transformer-policy-encoder-v1",
        verification_artifact=_valid_attention_artifact(),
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
