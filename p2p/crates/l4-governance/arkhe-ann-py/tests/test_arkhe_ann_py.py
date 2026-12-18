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
