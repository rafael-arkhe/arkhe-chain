"""Unit tests for the arkhe-rsi-jax IPC telemetry proposal adapter."""

from __future__ import annotations

from arkhe_rsi_jax import arkhe_chain_bridge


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
