"""Unit tests for the arkhe-rsi-jax IPC telemetry proposal adapter."""

from __future__ import annotations

import pytest
from arkhe_rsi_jax import _canonical_jcs, arkhe_chain_bridge


def test_propose_from_telemetry_reuses_world_model_and_handoff() -> None:
    telemetry = {
        "cpu_usage": 42.0,
        "network_latency": 30.0,
        "active_connections": 120.0,
        "memory_usage": 50.0,
        "scenario_id": "rsi-scenario-nominal-1",
        "scenario_metadata": {
            "baseline_ref": "a" * 64,
            "candidate_ref": "b" * 64,
        },
    }
    first = arkhe_chain_bridge.propose_from_telemetry(
        telemetry, external_goal="OPTIMIZE_THROUGHPUT"
    )
    second = arkhe_chain_bridge.propose_from_telemetry(
        telemetry, external_goal="OPTIMIZE_THROUGHPUT"
    )

    assert first == second
    assert first["backend"] == "rsi_jax"
    assert first["anchor"] == "NOMINAL_ACTIVE"
    assert first["action"] == "RSI_WORLD_MODEL_PROPOSE"
    assert first["goal"] == "OPTIMIZE_THROUGHPUT"
    assert first["horizon"] >= 1
    assert 0.0 <= first["saturation"] <= 1.0

    record = first["worker_record"]
    arkhe_chain_bridge.validate_learning_record_policy(record)
    assert record["input_digest"] == "a" * 64
    assert record["confidence_bps"] is None
    assert len(record["evidence_refs"]) == 2
    assert len(first["world_model_forecast"]["scenario_digest"]) == 64
    assert len(first["world_model_forecast"]["forecast_digest"]) == 64


def test_propose_from_telemetry_critical_stress_sheds_load() -> None:
    telemetry = {
        "cpu_usage": 95.0,
        "network_latency": 450.0,
        "active_connections": 900.0,
        "memory_usage": 88.0,
        "scenario_id": "rsi-scenario-stress",
    }
    res = arkhe_chain_bridge.propose_from_telemetry(telemetry)
    assert res["anchor"] == "CRITICAL_STRESS"
    assert res["action"] == "SHED_LIGHT_LOAD"
    assert res["horizon"] == 1
    arkhe_chain_bridge.validate_learning_record_policy(res["worker_record"])


def test_propose_from_telemetry_rejects_non_finite_and_canonicalizes_nfc_jcs() -> None:
    """Teste consumidor fail-closed: falha se validação de finitude ou NFC/JCS forem removidos."""
    base = {
        "cpu_usage": 10.0,
        "network_latency": 20.0,
        "active_connections": 30.0,
        "memory_usage": 40.0,
    }
    for key in ("cpu_usage", "network_latency", "active_connections", "memory_usage"):
        for bad_value in (float("nan"), float("inf"), float("-inf"), True, False):
            bad_telemetry = dict(base)
            bad_telemetry[key] = bad_value
            with pytest.raises(ValueError):
                arkhe_chain_bridge.propose_from_telemetry(bad_telemetry)

    nfc_telemetry = {
        "cpu_usage": 0.0,
        "network_latency": 0.0,
        "active_connections": 0.0,
        "memory_usage": 0.0,
        "scenario_id": "cen\u00e1rio-caf\u00e9",
        "scenario_metadata": {"r\u00f3tulo": "caf\u00e9"},
    }
    nfd_telemetry = {
        "cpu_usage": -0.0,
        "network_latency": -0.0,
        "active_connections": -0.0,
        "memory_usage": -0.0,
        "scenario_id": "cena\u0301rio-cafe\u0301",
        "scenario_metadata": {"ro\u0301tulo": "cafe\u0301"},
    }

    nfc_res = arkhe_chain_bridge.propose_from_telemetry(
        nfc_telemetry,
        external_goal="otimizar-caf\u00e9",
    )
    nfd_res = arkhe_chain_bridge.propose_from_telemetry(
        nfd_telemetry,
        external_goal="otimizar-cafe\u0301",
    )

    assert nfc_res["world_model_forecast"] == nfd_res["world_model_forecast"]
    assert nfc_res["world_model_record"] == nfd_res["world_model_record"]
    assert nfc_res["worker_record"] == nfd_res["worker_record"]

    expected_scenario_bytes = _canonical_jcs.canonical_jcs_bytes(
        {
            "cpu_usage": 0.0,
            "network_latency": 0.0,
            "active_connections": 0.0,
            "memory_usage": 0.0,
            "external_goal": "otimizar-caf\u00e9",
            "scenario_id": "cen\u00e1rio-caf\u00e9",
            "scenario_metadata": {"r\u00f3tulo": "caf\u00e9"},
        }
    )
    expected_forecast, _ = arkhe_chain_bridge.world_model_simulate(expected_scenario_bytes)
    assert nfc_res["world_model_forecast"]["scenario_digest"] == expected_forecast.scenario_digest
    assert nfc_res["world_model_forecast"]["forecast_digest"] == expected_forecast.forecast_digest

    collision_telemetry = dict(base)
    collision_telemetry["scenario_metadata"] = {"caf\u00e9": 1, "cafe\u0301": 2}
    with pytest.raises(ValueError, match="NFC"):
        arkhe_chain_bridge.propose_from_telemetry(collision_telemetry)
