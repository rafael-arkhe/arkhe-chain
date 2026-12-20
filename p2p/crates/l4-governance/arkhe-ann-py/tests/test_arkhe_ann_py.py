"""Unit tests for arkhe_ann_py v2 PyO3 bindings."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import arkhe_ann_py
import pytest

FIXTURE_PATH = (
    Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "rsi_step_delta_v3_3_sharp.json"
)


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_schema_constants_and_accumulator():
    assert arkhe_ann_py.SCHEMA_VERSION == "arkhe.rsi.step_delta.v2"
    assert arkhe_ann_py.RSI_STEP_DELTA_SCHEMA_VERSION == "arkhe.rsi.step_delta.v2"
    assert arkhe_ann_py.FIXED_POINT_SCALE == 1_000_000
    acc = arkhe_ann_py.WindingAccumulatorState(1000, 16)
    h0 = acc.accumulator_hash_hex
    assert h0 == "00" * 32
    metrics = arkhe_ann_py.StepMetrics(10_000_000, -50_000, 2_000_000)
    h1 = acc.wind_step(b"delta1", metrics)
    assert h1 != h0
    assert acc.winding_index == 1
    assert acc.verify_state_transition(h0, b"delta1", h1, 1, metrics)
    assert not acc.verify_state_transition(h0, b"delta2", h1, 1, metrics)


def test_verify_v2_fixture_and_tamper_detection():
    bundle = _load_fixture()
    trusted = [bundle["nostr_event"]["pubkey"]]
    raw = json.dumps(bundle)
    final_hash = arkhe_ann_py.verify_rsi_evidence_bundle_json(raw, trusted)
    assert final_hash == bundle["final_accumulator_hash"]

    state = arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(raw, trusted)
    assert state.winding_index == 6
    assert state.accumulator_hash_hex == bundle["final_accumulator_hash"]
    assert len(state.invariant_roots) == 6

    # Allowlist-free entrypoints must not exist, and empty/omitted allowlists must fail closed
    assert not hasattr(arkhe_ann_py, "verify_rsi_evidence_bundle")
    assert not hasattr(arkhe_ann_py, "verify_rsi_evidence_bundle_with_bounds")
    with pytest.raises(TypeError):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw)  # type: ignore[call-arg]
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trusted_pubkeys"):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(raw, [])
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trusted_pubkeys"):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(raw, [])
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="untrusted_nostr_pubkey"):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(raw, ["00" * 32])

    tampered = copy.deepcopy(bundle)
    tampered["steps"][1]["payload"]["entropy_e6"] += 1
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=2: metric_delta_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered), trusted)

    tampered_acc = copy.deepcopy(bundle)
    tampered_acc["steps"][0]["accumulator_hash"] = "aa" * 32
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match=r"step=1: accumulator_hash_mismatch"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered_acc), trusted)


def test_verify_with_stricter_policy_bounds_rejects_fixture():
    bundle = _load_fixture()
    trusted = [bundle["nostr_event"]["pubkey"]]
    raw = json.dumps(bundle)
    strict = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=10 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=100_000,
        min_entropy_fp=0,
        max_entropy_fp=100 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError):
        arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(raw, trusted, policy_ceiling=strict)


def test_tampered_accumulator_state_json_rejected():
    state = arkhe_ann_py.WindingAccumulatorState(10, 4)
    state.wind_step(b"delta-1", arkhe_ann_py.StepMetrics.from_f64(1.0, -0.1, 0.5))
    serialized = json.loads(state.to_json())

    # Out-of-range winding_index
    bad_idx = copy.deepcopy(serialized)
    bad_idx["winding_index"] = 10
    with pytest.raises(arkhe_ann_py.AnnVerificationError):
        arkhe_ann_py.WindingAccumulatorState.from_json(json.dumps(bad_idx))

    # Head-hash mismatch
    bad_head = copy.deepcopy(serialized)
    bad_head["accumulator_hash"] = "ff" * 32
    with pytest.raises(arkhe_ann_py.AnnVerificationError):
        arkhe_ann_py.WindingAccumulatorState.from_json(json.dumps(bad_head))

    # Policy ceiling enforcement
    policy = arkhe_ann_py.ConvergenceBounds(
        max_weight_norm_fp=50 * arkhe_ann_py.FIXED_POINT_SCALE,
        max_loss_delta_fp=10_000,
        min_entropy_fp=0,
        max_entropy_fp=10 * arkhe_ann_py.FIXED_POINT_SCALE,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError):
        state.validate_with_policy(policy)


def test_step_metrics_from_f64_round_ties_even():
    m1 = arkhe_ann_py.StepMetrics.from_f64(5e-7, -5e-7, 1.5e-6)
    assert m1.weight_norm_fp == 0
    assert m1.loss_delta_fp == 0
    assert m1.entropy_fp == 2

    m2 = arkhe_ann_py.StepMetrics.from_f64(2.5e-6, -2.5e-6, 3.5e-6)
    assert m2.weight_norm_fp == 2
    assert m2.loss_delta_fp == -2
    assert m2.entropy_fp == 4


def test_missing_metrics_raises_type_error_fail_closed():
    acc = arkhe_ann_py.WindingAccumulatorState(1000, 16)
    h0 = acc.accumulator_hash_hex
    metrics = arkhe_ann_py.StepMetrics(1_000_000, 0, 1_000_000)

    with pytest.raises(TypeError):
        acc.wind_step(b"delta1")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        acc.wind_step(b"delta1", None)  # type: ignore[arg-type]

    h1 = acc.wind_step(b"delta1", metrics)
    with pytest.raises(TypeError):
        acc.verify_state_transition(h0, b"delta1", h1, 1)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        acc.verify_state_transition(h0, b"delta1", h1, 1, None)  # type: ignore[arg-type]


def test_forged_loss_delta_inconsistent_rejected():
    bundle = _load_fixture()
    trusted = [bundle["nostr_event"]["pubkey"]]
    tampered = copy.deepcopy(bundle)
    step2 = tampered["steps"][1]["payload"]
    expected_delta = step2["loss_e6"] - tampered["steps"][0]["payload"]["loss_e6"]
    step2["loss_delta_e6"] = expected_delta - 500
    with pytest.raises(
        arkhe_ann_py.ConvergenceViolationError, match=r"step=2: loss_delta_inconsistent"
    ):
        arkhe_ann_py.verify_rsi_evidence_bundle_json(json.dumps(tampered), trusted)


def test_verify_rsi_evidence_envelope_json_accepts_real_v2_envelope_and_fails_closed():
    envelope_path = (
        Path(__file__).resolve().parents[4]
        / "tests"
        / "fixtures"
        / "rsi_v3_3_v2_envelope_with_ext_digest.json"
    )
    raw = envelope_path.read_text(encoding="utf-8")
    envelope = json.loads(raw)
    ed_pub = envelope["attestation"]["public_key_hex"]
    nostr_pub = envelope["bundle"]["nostr_event"]["pubkey"]

    assert arkhe_ann_py.RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION == "arkhe.rsi.evidence_envelope.v2"
    final_hash = arkhe_ann_py.verify_rsi_evidence_envelope_json(raw, [ed_pub], [nostr_pub])
    assert final_hash == envelope["bundle"]["final_accumulator_hash"]

    # Raízes de confiança vazias devem falhar fechado
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="empty_trust_roots"):
        arkhe_ann_py.verify_rsi_evidence_envelope_json(raw, [], [nostr_pub])

    # Chave Ed25519 não confiável deve falhar fechado
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="untrusted_attestation_key"):
        arkhe_ann_py.verify_rsi_evidence_envelope_json(raw, ["00" * 32], [nostr_pub])

    # Adulteração no bundle interno invalida envelope_digest
    tampered = copy.deepcopy(envelope)
    tampered["bundle"]["seed"] += 1
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="envelope_digest_mismatch"):
        arkhe_ann_py.verify_rsi_evidence_envelope_json(json.dumps(tampered), [ed_pub], [nostr_pub])


def _sample_acal_ipc(
    *,
    schema_version: str = "acal-ipc/v2",
    provenance: str = "in_memory_simulation",
    tau_status: str = "DERIVADO",
    attestation_digest: str | None = None,
) -> dict:
    payload: dict = {
        "schema_version": schema_version,
        "provenance": provenance,
        "tau_status": tau_status,
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": 3,
            "competing_signals": [
                {
                    "signal_id": "sig-dream",
                    "label": "dream_consolidation",
                    "salience_bps": 7_500,
                    "noise_level": 0.08,
                }
            ],
            "attended_focus_id": "sig-dream",
            "actual_focus_share_bps": 8_000,
            "actual_competition_bps": 2_000,
            "actual_transition": "Maintain",
            "first_order_task_succeeded": True,
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-dream",
            "reported_focus_share_bps": 8_000,
            "reported_competition_bps": 2_000,
            "reported_transition": "Maintain",
            "process_confidence_bps": 9_000,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 3,
        },
        "broadcast_event": {
            "broadcast_id": "dream-step-3",
            "source_module": "arkhe-rsi-jax.dream_rsi_eval",
            "salience_bps": 7_500,
            "noise_level": 0.08,
            "effective_noise": 0.04,
            "calibrated_confidence_bps": 9_000,
            "broadcast_active": True,
            "metacognition_active": True,
        },
        "focus_dwell_steps": 3,
        "focus_transitions_tracked": 1,
    }
    if provenance == "hardware_attested" and attestation_digest is not None:
        payload["attestation_digest"] = attestation_digest
    return payload


def test_verify_acal_rsi_calibration_and_fail_closed_invariants():
    assert arkhe_ann_py.ACAL_IPC_SCHEMA_VERSION == "acal-ipc/v2"

    valid_ipc = _sample_acal_ipc()
    validated = arkhe_ann_py.validate_acal_telemetry_ipc(json.dumps(valid_ipc))
    assert validated["schema_version"] == "acal-ipc/v2"
    assert validated["provenance"] == "in_memory_simulation"
    assert validated["tau_status"] == "DERIVADO"

    # Predições perfeitas: Brier=0 ppm, ECE=0 bps
    report = arkhe_ann_py.verify_acal_rsi_calibration(
        json.dumps(valid_ipc),
        [(0, False), (10_000, True)],
        cohort_label="test/cohort-v1",
        minimum_samples=2,
        baseline_ece_bps=500,
        max_ece_regression_bps=0,
    )
    assert report["status"] == "DescriptiveMetricsAvailable"
    assert report["brier_ppm"] == 0
    assert report["ece_bps"] == 0
    assert report["ece_delta_bps"] == -500

    # Hardware attested + CONFIRMADO sem signer_key_id/assinatura ML-DSA-65 deve falhar fechado
    hw_unsigned_ipc = _sample_acal_ipc(
        provenance="hardware_attested",
        tau_status="CONFIRMADO",
        attestation_digest="sha256:" + "ab" * 32,
    )
    with pytest.raises(
        arkhe_ann_py.AnnVerificationError, match="invalid_acal_attestation_signature"
    ):
        arkhe_ann_py.verify_acal_rsi_calibration(
            json.dumps(hw_unsigned_ipc),
            [(5_000, True), (5_000, False)],
            minimum_samples=2,
        )

    # Hardware attested + CONFIRMADO com digest e metadados ML-DSA-65 completos é aceito
    hw_ipc = _sample_acal_ipc(
        provenance="hardware_attested",
        tau_status="CONFIRMADO",
        attestation_digest="sha256:" + "ab" * 32,
    )
    hw_ipc["signer_key_id"] = "tee-attestor-key-1"
    hw_ipc["nonce"] = 1
    hw_ipc["fips204_context"] = "arkhe.acal.telemetry.v1"
    hw_ipc["signature_mldsa65"] = "aa" * 3309
    hw_report = arkhe_ann_py.verify_acal_rsi_calibration(
        json.dumps(hw_ipc),
        [(5_000, True), (5_000, False)],
        minimum_samples=2,
    )
    assert hw_report["provenance"] == "hardware_attested"
    assert hw_report["tau_status"] == "CONFIRMADO"
    assert hw_report["brier_ppm"] == 250_000
    assert hw_report["ece_bps"] == 0

    # Rejeita legado acal-ipc/v1 fail-closed
    v1_ipc = _sample_acal_ipc(schema_version="acal-ipc/v1")
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="invalid_acal_schema_version"):
        arkhe_ann_py.verify_acal_rsi_calibration(json.dumps(v1_ipc), [(5_000, True)])

    # Rejeita CONFIRMADO em simulação em memória fail-closed
    bad_tau_ipc = _sample_acal_ipc(tau_status="CONFIRMADO")
    with pytest.raises(arkhe_ann_py.AnnVerificationError, match="invalid_provenance_tau"):
        arkhe_ann_py.verify_acal_rsi_calibration(json.dumps(bad_tau_ipc), [(5_000, True)])

    # Rejeita regressão de ECE fail-closed
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError, match="ece_regression"):
        arkhe_ann_py.verify_acal_rsi_calibration(
            json.dumps(valid_ipc),
            [(10_000, False), (0, True)],
            minimum_samples=2,
            baseline_ece_bps=1_000,
            max_ece_regression_bps=0,
        )


def test_numerical_envelope_triggers_hold_outside_proved_regime():
    """Violação de precisão, número de condição ou iteração dispara HOLD fail-closed."""
    scale = arkhe_ann_py.FIXED_POINT_SCALE
    envelope = arkhe_ann_py.NumericalEnvelope(
        min_precision_bits=32,
        max_precision_bits=64,
        max_condition_number_fp=100 * scale,
        max_iterations=2,
    )
    bounds = arkhe_ann_py.ConvergenceBounds(numerical_envelope=envelope)
    assert bounds.numerical_envelope == envelope

    acc = arkhe_ann_py.WindingAccumulatorState(1000, 16, bounds)

    # 1. Passo dentro do regime numérico provado é aprovado e avança o acumulador.
    ok_metrics = arkhe_ann_py.StepMetrics(
        10 * scale,
        -50_000,
        2 * scale,
        precision_bits=64,
        condition_number_fp=25 * scale,
        iteration=1,
    )
    assert acc.evaluate_envelope(ok_metrics) == arkhe_ann_py.EnvelopeStatus.WithinEnvelope
    status, digest = acc.wind_step_with_status(b"step-1", ok_metrics)
    assert status == arkhe_ann_py.EnvelopeStatus.WithinEnvelope
    assert status.is_within_envelope()
    assert not status.is_hold()
    assert status.as_str() == "WITHIN_ENVELOPE"
    assert digest is not None
    assert acc.winding_index == 1
    assert acc.iteration_count == 1

    snapshot_hash = acc.accumulator_hash_hex
    snapshot_roots = list(acc.invariant_roots)

    # 2. Número de condição acima do limite dispara HOLD sem avançar o acumulador.
    high_cond = arkhe_ann_py.StepMetrics(
        10 * scale,
        -10_000,
        2 * scale,
        precision_bits=64,
        condition_number_fp=100 * scale + 1,
        iteration=2,
    )
    assert acc.evaluate_envelope(high_cond) == arkhe_ann_py.EnvelopeStatus.Hold
    hold_status, hold_digest = acc.wind_step_with_status(b"high-cond", high_cond)
    assert hold_status == arkhe_ann_py.EnvelopeStatus.Hold
    assert hold_status.is_hold()
    assert hold_status.as_str() == "HOLD"
    assert hold_digest is None
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError, match="HOLD"):
        acc.wind_step(b"high-cond", high_cond)
    assert acc.winding_index == 1
    assert acc.iteration_count == 1
    assert acc.accumulator_hash_hex == snapshot_hash
    assert acc.invariant_roots == snapshot_roots

    # 3. Precisão fora da faixa (abaixo de 32 bits e acima de 64 bits) dispara HOLD fail-closed.
    low_prec = arkhe_ann_py.StepMetrics(
        10 * scale,
        -10_000,
        2 * scale,
        precision_bits=16,
        condition_number_fp=10 * scale,
        iteration=2,
    )
    assert acc.evaluate_envelope(low_prec) == arkhe_ann_py.EnvelopeStatus.Hold
    assert acc.wind_step_with_status(b"low-prec", low_prec) == (
        arkhe_ann_py.EnvelopeStatus.Hold,
        None,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError, match="HOLD"):
        acc.wind_step(b"low-prec", low_prec)

    high_prec = arkhe_ann_py.StepMetrics(
        10 * scale,
        -10_000,
        2 * scale,
        precision_bits=128,
        condition_number_fp=10 * scale,
        iteration=2,
    )
    assert acc.evaluate_envelope(high_prec) == arkhe_ann_py.EnvelopeStatus.Hold
    assert acc.wind_step_with_status(b"high-prec", high_prec) == (
        arkhe_ann_py.EnvelopeStatus.Hold,
        None,
    )
    assert acc.winding_index == 1
    assert acc.iteration_count == 1
    assert acc.accumulator_hash_hex == snapshot_hash

    # 4. Iteração além do teto (explícita e acumulada) dispara HOLD sem avançar o acumulador.
    explicit_oob_iter = arkhe_ann_py.StepMetrics(
        10 * scale,
        -10_000,
        2 * scale,
        precision_bits=32,
        condition_number_fp=10 * scale,
        iteration=3,
    )
    assert acc.evaluate_envelope(explicit_oob_iter) == arkhe_ann_py.EnvelopeStatus.Hold
    assert acc.wind_step_with_status(b"oob-iter", explicit_oob_iter) == (
        arkhe_ann_py.EnvelopeStatus.Hold,
        None,
    )
    assert acc.iteration_count == 1

    # Passo 2 válido atinge o teto (2); passo 3 subsequente dispara HOLD automático.
    step2 = arkhe_ann_py.StepMetrics(
        10 * scale,
        -10_000,
        2 * scale,
        precision_bits=32,
        condition_number_fp=10 * scale,
        iteration=2,
    )
    status2, digest2 = acc.wind_step_with_status(b"step-2", step2)
    assert status2 == arkhe_ann_py.EnvelopeStatus.WithinEnvelope
    assert digest2 is not None
    assert acc.iteration_count == 2
    assert acc.winding_index == 2

    step3_after_ceiling = arkhe_ann_py.StepMetrics.from_f64(
        10.0,
        -0.01,
        2.0,
        precision_bits=64,
        condition_number=5.0,
    )
    assert acc.evaluate_envelope(step3_after_ceiling) == arkhe_ann_py.EnvelopeStatus.Hold
    assert acc.wind_step_with_status(b"step-3", step3_after_ceiling) == (
        arkhe_ann_py.EnvelopeStatus.Hold,
        None,
    )
    with pytest.raises(arkhe_ann_py.ConvergenceViolationError, match="HOLD"):
        acc.wind_step(b"step-3", step3_after_ceiling)
    assert acc.iteration_count == 2
    assert acc.winding_index == 2
    assert acc.accumulator_hash_hex == digest2
