"""Testes consumidores e unitários para deduplicação CAPI (`event_id` determinístico)
e validador de experimento A/B com `z_beta` e horizonte fixo sem *peeking* (`M-S15`–`M-S17`).
"""

from __future__ import annotations

import math

import pytest
from arkhe_validators.growth_experimentation import (
    AbExperimentConfigError,
    AbExperimentObservation,
    AbExperimentSpec,
    AbVerdictStatus,
    CapiChannel,
    CapiDedupStatus,
    CapiEventEnvelope,
    CapiPayloadConflictError,
    CapiValidationError,
    GrowthExperimentConsumer,
    compute_deterministic_event_id,
    required_sample_size_per_variant,
    validate_ab_experiment,
)


def test_capi_dedup_and_ab_fixed_horizon_z_beta() -> None:
    """Teste consumidor ponta a ponta (`M-S15`–`M-S17`) que falha se deduplicação CAPI
    ou validação de horizonte fixo com `z_beta` forem removidas.
    """
    spec = AbExperimentSpec(
        experiment_id="exp-checkout-2026-q4",
        baseline_rate=0.10,
        mde_absolute=0.05,
        fixed_horizon_days=14,
        alpha=0.05,
        power=0.80,
    )

    calc = required_sample_size_per_variant(spec)
    assert math.isclose(calc.z_alpha_over_2, 1.959963984540054, rel_tol=1e-9)
    assert math.isclose(calc.z_beta, 0.8416212335729143, rel_tol=1e-9)

    # Verifica que omitir z_beta (z_beta = 0) subdimensionaria drasticamente o tamanho amostral n.
    p0 = spec.baseline_rate
    p1 = p0 + spec.mde_absolute
    p_bar = 0.5 * (p0 + p1)
    underpowered_without_z_beta = math.ceil(
        ((calc.z_alpha_over_2 * math.sqrt(2.0 * p_bar * (1.0 - p_bar))) ** 2) / ((p1 - p0) ** 2)
    )
    assert calc.n_per_variant > 2 * underpowered_without_z_beta
    assert calc.n_per_variant == 686
    assert calc.total_sample_size == 1372

    consumer = GrowthExperimentConsumer(spec)

    # Registra 70 conversões no controle e 115 no tratamento; cada conversão chega duplicada
    # via Browser Pixel e Server CAPI com o mesmo event_id determinístico.
    for idx in range(70):
        pixel_evt = CapiEventEnvelope.build(
            event_name="Purchase",
            channel=CapiChannel.BROWSER_PIXEL,
            subject_id=f"ctrl-user-{idx}",
            transaction_id=f"tx-ctrl-{idx}",
            event_time_s=1_795_000_000 + idx,
            value_cents=19_900,
            currency="BRL",
            experiment_id=spec.experiment_id,
            variant="control",
        )
        capi_evt = CapiEventEnvelope.build(
            event_name="Purchase",
            channel=CapiChannel.SERVER_CAPI,
            subject_id=f"ctrl-user-{idx}",
            transaction_id=f"tx-ctrl-{idx}",
            event_time_s=1_795_000_000 + idx,
            value_cents=19_900,
            currency="BRL",
            experiment_id=spec.experiment_id,
            variant="control",
        )
        assert pixel_evt.event_id == capi_evt.event_id
        d1 = consumer.record_capi_conversion(pixel_evt)
        d2 = consumer.record_capi_conversion(capi_evt)
        assert d1.status is CapiDedupStatus.ACCEPTED
        assert d1.counted is True
        assert d2.status is CapiDedupStatus.DUPLICATE_DROPPED
        assert d2.counted is False
        assert d2.channels_seen == (CapiChannel.BROWSER_PIXEL, CapiChannel.SERVER_CAPI)

    for idx in range(115):
        pixel_evt = CapiEventEnvelope.build(
            event_name="Purchase",
            channel=CapiChannel.BROWSER_PIXEL,
            subject_id=f"treat-user-{idx}",
            transaction_id=f"tx-treat-{idx}",
            event_time_s=1_795_100_000 + idx,
            value_cents=19_900,
            currency="BRL",
            experiment_id=spec.experiment_id,
            variant="treatment",
        )
        capi_evt = CapiEventEnvelope.build(
            event_name="Purchase",
            channel=CapiChannel.SERVER_CAPI,
            subject_id=f"treat-user-{idx}",
            transaction_id=f"tx-treat-{idx}",
            event_time_s=1_795_100_000 + idx,
            value_cents=19_900,
            currency="BRL",
            experiment_id=spec.experiment_id,
            variant="treatment",
        )
        assert pixel_evt.event_id == capi_evt.event_id
        assert consumer.record_capi_conversion(pixel_evt).counted is True
        assert consumer.record_capi_conversion(capi_evt).counted is False

    # Contagem deduplicada: exatamente 185 únicas e 185 duplicatas descartadas.
    assert consumer.control_conversions == 70
    assert consumer.treatment_conversions == 115
    assert consumer.deduplicator.unique_count == 185
    assert consumer.deduplicator.duplicates_dropped == 185

    # Duplicata com mesmo event_id mas payload adulterado falha fechado.
    tampered_capi = CapiEventEnvelope.build(
        event_name="Purchase",
        channel=CapiChannel.SERVER_CAPI,
        subject_id="ctrl-user-0",
        transaction_id="tx-ctrl-0",
        event_time_s=1_795_000_000,
        value_cents=99_900,
        currency="BRL",
        experiment_id=spec.experiment_id,
        variant="control",
    )
    with pytest.raises(CapiPayloadConflictError):
        consumer.record_capi_conversion(tampered_capi)

    # 1) Bloqueia peeking intermediário mesmo com horizonte e amostra satisfeitos.
    verdict_peek = consumer.evaluate(
        elapsed_days=14,
        control_exposures=700,
        treatment_exposures=700,
        interim_peeks_performed=1,
    )
    assert verdict_peek.valid is False
    assert verdict_peek.status is AbVerdictStatus.REJECTED_PEEKING_VIOLATION
    assert verdict_peek.statistically_significant is False

    # 2) Bloqueia parada precoce (early stopping) em horizonte fixo.
    verdict_early = consumer.evaluate(
        elapsed_days=10,
        control_exposures=700,
        treatment_exposures=700,
        early_stop_requested=True,
    )
    assert verdict_early.valid is False
    assert verdict_early.status is AbVerdictStatus.REJECTED_PEEKING_VIOLATION

    # 3) Bloqueia avaliação antes do término do horizonte fixo (13 < 14 dias).
    verdict_horizon = consumer.evaluate(
        elapsed_days=13,
        control_exposures=700,
        treatment_exposures=700,
    )
    assert verdict_horizon.valid is False
    assert verdict_horizon.status is AbVerdictStatus.REJECTED_HORIZON_INCOMPLETE

    # 4) Bloqueia amostra abaixo de n(z_beta) (mesmo acima do n sem z_beta!).
    verdict_underpowered = consumer.evaluate(
        elapsed_days=14,
        control_exposures=underpowered_without_z_beta + 10,
        treatment_exposures=underpowered_without_z_beta + 10,
    )
    assert verdict_underpowered.valid is False
    assert verdict_underpowered.status is AbVerdictStatus.REJECTED_UNDERPOWERED_SAMPLE

    # 5) Horizonte fixo cumprido + amostra >= n(z_beta) + zero peeking => veredito válido.
    verdict_valid = consumer.evaluate(
        elapsed_days=14,
        control_exposures=700,
        treatment_exposures=700,
    )
    assert verdict_valid.valid is True
    assert verdict_valid.status is AbVerdictStatus.VALID_FIXED_HORIZON
    assert verdict_valid.required_n_per_variant == 686
    assert math.isclose(verdict_valid.observed_control_rate, 70 / 700, rel_tol=1e-9)
    assert math.isclose(verdict_valid.observed_treatment_rate, 115 / 700, rel_tol=1e-9)
    assert verdict_valid.observed_lift > 0.06
    assert verdict_valid.z_stat is not None and verdict_valid.z_stat > 3.0
    assert verdict_valid.p_value is not None and verdict_valid.p_value < 0.005
    assert verdict_valid.statistically_significant is True


def test_capi_envelope_rejects_missing_or_nondeterministic_event_id() -> None:
    deterministic_id = compute_deterministic_event_id(
        event_name="Lead",
        subject_id="lead-hash-1",
        transaction_id="form-42",
        event_time_s=1_795_200_000,
    )
    assert deterministic_id.startswith("capi_")
    assert len(deterministic_id) == 37

    with pytest.raises(CapiValidationError, match="event_id"):
        CapiEventEnvelope(
            event_id="",
            event_name="Lead",
            channel=CapiChannel.SERVER_CAPI,
            subject_id="lead-hash-1",
            transaction_id="form-42",
            event_time_s=1_795_200_000,
        )

    with pytest.raises(CapiValidationError, match="não determinístico"):
        CapiEventEnvelope(
            event_id="capi_00000000000000000000000000000000",
            event_name="Lead",
            channel=CapiChannel.SERVER_CAPI,
            subject_id="lead-hash-1",
            transaction_id="form-42",
            event_time_s=1_795_200_000,
        )

    with pytest.raises(CapiValidationError, match="conjunto"):
        CapiEventEnvelope.build(
            event_name="Lead",
            channel=CapiChannel.SERVER_CAPI,
            subject_id="lead-hash-1",
            transaction_id="form-42",
            event_time_s=1_795_200_000,
            experiment_id="exp-1",
            variant=None,
        )


def test_ab_spec_rejects_peeking_enabled_and_underpowered_min_sample() -> None:
    with pytest.raises(AbExperimentConfigError, match="peeking"):
        AbExperimentSpec(
            experiment_id="exp-bad-peek",
            baseline_rate=0.10,
            mde_absolute=0.05,
            fixed_horizon_days=7,
            allow_peeking=True,
        )

    with pytest.raises(AbExperimentConfigError, match="z_beta"):
        AbExperimentSpec(
            experiment_id="exp-underpowered-min",
            baseline_rate=0.10,
            mde_absolute=0.05,
            fixed_horizon_days=7,
            min_sample_per_variant=350,
        )

    with pytest.raises(AbExperimentConfigError, match="power"):
        AbExperimentSpec(
            experiment_id="exp-bad-power",
            baseline_rate=0.10,
            mde_absolute=0.05,
            fixed_horizon_days=7,
            power=0.50,
        )


def test_ab_validator_handles_experiment_mismatch_and_zero_variance() -> None:
    spec = AbExperimentSpec(
        experiment_id="exp-zero-var",
        baseline_rate=0.20,
        mde_absolute=0.10,
        fixed_horizon_days=7,
    )
    calc = required_sample_size_per_variant(spec)

    mismatch = validate_ab_experiment(
        spec,
        AbExperimentObservation(
            experiment_id="exp-other",
            elapsed_days=7,
            control_exposures=calc.n_per_variant,
            control_conversions=0,
            treatment_exposures=calc.n_per_variant,
            treatment_conversions=0,
        ),
    )
    assert mismatch.valid is False
    assert mismatch.status is AbVerdictStatus.REJECTED_EXPERIMENT_MISMATCH

    zero_var = validate_ab_experiment(
        spec,
        AbExperimentObservation(
            experiment_id="exp-zero-var",
            elapsed_days=7,
            control_exposures=calc.n_per_variant,
            control_conversions=0,
            treatment_exposures=calc.n_per_variant,
            treatment_conversions=0,
        ),
    )
    assert zero_var.valid is True
    assert zero_var.z_stat == 0.0
    assert zero_var.p_value == 1.0
    assert zero_var.statistically_significant is False


def test_strict_bool_and_non_finite_input_rejection() -> None:
    with pytest.raises(CapiValidationError, match="booleano"):
        CapiEventEnvelope.build(
            event_name="Purchase",
            channel=CapiChannel.SERVER_CAPI,
            subject_id="u1",
            transaction_id="t1",
            event_time_s=True,  # type: ignore[arg-type]
        )

    with pytest.raises(AbExperimentConfigError, match="finito"):
        AbExperimentSpec(
            experiment_id="exp-nan",
            baseline_rate=float("nan"),
            mde_absolute=0.05,
            fixed_horizon_days=7,
        )

    with pytest.raises(AbExperimentConfigError, match="excede"):
        AbExperimentObservation(
            experiment_id="exp-1",
            elapsed_days=7,
            control_exposures=10,
            control_conversions=11,
            treatment_exposures=10,
            treatment_conversions=2,
        )
