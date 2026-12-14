"""Deterministic CPU tests for Dream-RSI consolidation benchmark and arkhe-chain bridge."""

from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

import jax.numpy as jnp
import pytest

pytestmark = pytest.mark.fast

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_chain_bridge  # noqa: E402
import dream_rsi_benchmark  # noqa: E402


def _find_arkhe_chain_dir() -> Path | None:
    env_dir = os.environ.get("ARKHE_CHAIN_DIR")
    if env_dir:
        p = Path(env_dir)
        if (p / "Cargo.toml").is_file():
            return p
    for candidate in (
        RSI_DIR.parent / ".vendor" / "arkhe-chain",
        Path("/app/arkhe-chain"),
    ):
        if (candidate / "Cargo.toml").is_file():
            return candidate
    return None


def test_dream_rsi_benchmark_is_deterministic_and_improves_retention_and_transfer():
    scenario = b"arkhe:dream-rsi:scenario:transfer-retention:v1"
    run1 = dream_rsi_benchmark.run_dream_rsi_benchmark(scenario=scenario, steps=50, lr=0.03)
    run2 = dream_rsi_benchmark.run_dream_rsi_benchmark(scenario=scenario, steps=50, lr=0.03)

    assert run1["world_model_forecast"] == run2["world_model_forecast"]
    assert run1["proposal"] == run2["proposal"]
    assert run1["learning_record"] == run2["learning_record"]
    assert run1["evaluation"] == run2["evaluation"]

    ev = run1["evaluation"]
    # Dream consolidation must retain Task A better than naive sequential adaptation
    assert ev["consolidated"]["task_a_mse"] < ev["naive"]["task_a_mse"]
    assert ev["retention_gain"] > 0.0
    # Dream consolidation must transfer positively to held-out Task C over Task-A baseline
    assert ev["consolidated"]["task_c_mse"] < ev["baseline"]["task_c_mse"]
    assert ev["transfer_gain"] > 0.0

    # Containment review and shadow-run policy must be strictly preserved
    lr = run1["learning_record"]
    arkhe_chain_bridge.validate_learning_record_policy(lr)
    assert lr["confidence_bps"] is None
    assert "containment review" in lr["uncertainty_note"]
    assert "shadow run" in lr["uncertainty_note"]


def test_arkhe_chain_bridge_rejects_policy_bypass_and_order_swaps():
    base = "11" * 32
    cand = "22" * 32
    ev = "33" * 32
    roll = "44" * 32

    rec = arkhe_chain_bridge.learning_propose(
        arkhe_chain_bridge.LearningProposal(
            baseline_ref=base,
            candidate_ref=cand,
            evaluation_ref=ev,
            rollback_ref=roll,
        )
    )
    arkhe_chain_bridge.validate_learning_record_policy(rec)

    # Swapping candidate_ref and evaluation_ref must change output_digest
    swapped = arkhe_chain_bridge.learning_propose(
        arkhe_chain_bridge.LearningProposal(
            baseline_ref=base,
            candidate_ref=ev,
            evaluation_ref=cand,
            rollback_ref=roll,
        )
    )
    assert swapped["output_digest"] != rec["output_digest"]

    # Attempting to bypass containment review or assert confidence_bps must fail closed
    bypassed = copy.deepcopy(rec)
    bypassed["confidence_bps"] = 9500
    with pytest.raises(ValueError, match="confidence_bps"):
        arkhe_chain_bridge.validate_learning_record_policy(bypassed)

    stripped_note = copy.deepcopy(rec)
    stripped_note["uncertainty_note"] = "auto-approved"
    with pytest.raises(ValueError, match="containment review|proposal only"):
        arkhe_chain_bridge.validate_learning_record_policy(stripped_note)


def test_dream_rsi_benchmark_verified_by_arkhe_chain_rust_crates():
    chain_dir = _find_arkhe_chain_dir()
    require_chain = os.environ.get("ARKHE_REQUIRE_CHAIN_BRIDGE", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if chain_dir is None:
        if require_chain:
            pytest.fail(
                "ARKHE_REQUIRE_CHAIN_BRIDGE=1 is set but arkhe-chain checkout was not found"
            )
        pytest.skip("arkhe-chain checkout not present locally")

    result = dream_rsi_benchmark.run_dream_rsi_benchmark(
        scenario=b"arkhe:dream-rsi:ci:world-model-bridge:v1",
        steps=40,
        lr=0.03,
    )
    verified = arkhe_chain_bridge.verify_bridge_with_arkhe_chain_rust(
        result["chain_bridge_payload"],
        chain_dir,
    )
    assert verified["status"] == "verified"
    assert (
        verified["world_model_record"]["input_digest"]
        == result["world_model_forecast"]["scenario_digest"]
    )
    assert (
        verified["world_model_record"]["output_digest"]
        == result["world_model_forecast"]["forecast_digest"]
    )
    assert (
        verified["learning_record"]["output_digest"] == result["learning_record"]["output_digest"]
    )
    assert verified["learning_record"]["execution_id"] == result["learning_record"]["execution_id"]
    assert verified["learning_record"]["confidence_bps"] is None
    assert "containment review" in verified["learning_record"]["uncertainty_note"]
    assert "shadow run" in verified["learning_record"]["uncertainty_note"]

    # Tampering with scenario digest must fail closed in Rust verifier
    tampered = copy.deepcopy(result["chain_bridge_payload"])
    tampered["expected_scenario_digest"] = "00" * 32
    with pytest.raises(RuntimeError, match="scenario_digest mismatch"):
        arkhe_chain_bridge.verify_bridge_with_arkhe_chain_rust(tampered, chain_dir)


def test_dream_rsi_benchmark_stress_lr_bounds_weights_and_blocks_divergent_proposal(monkeypatch):
    """Under lr=5.0, weight_norm stays <= 25.0 and divergent runs never emit LearningProposal."""
    from jax import random

    # 1. Single-task training under lr=5.0 must keep weight_norm <= 25.0
    key = random.PRNGKey(42)
    params = dream_rsi_benchmark._init_model(key, in_dim=8, hidden_dim=16)
    x = random.normal(random.PRNGKey(1), (64, 8), dtype=jnp.float32)
    y = random.normal(random.PRNGKey(2), (64,), dtype=jnp.float32)
    trained = dream_rsi_benchmark._train_single_task(params, x, y, steps=20, lr=5.0)
    assert dream_rsi_benchmark._compute_weight_norm(trained) <= 25.0 + 1e-4

    # 2. Divergent run under lr=5.0 must fail closed and never emit LearningProposal or WorkerExecutionRecord
    emitted: list[object] = []
    orig_propose = arkhe_chain_bridge.learning_propose

    def _spy_propose(proposal, **kwargs):
        emitted.append(proposal)
        return orig_propose(proposal, **kwargs)

    monkeypatch.setattr(arkhe_chain_bridge, "learning_propose", _spy_propose)

    with pytest.raises(ValueError, match="Convergence failure|Non-finite|weight_norm"):
        dream_rsi_benchmark.run_dream_rsi_benchmark(
            scenario=b"arkhe:dream-rsi:stress:lr5:v1",
            steps=30,
            lr=5.0,
        )
    assert emitted == []


def test_dream_rsi_benchmark_aborts_fail_closed_on_nan_or_inf():
    """Per-step finiteness checks abort fail-closed on NaN/Inf in single-task and consolidation loops."""
    from jax import random

    key = random.PRNGKey(7)
    params = dream_rsi_benchmark._init_model(key, in_dim=4, hidden_dim=8)
    x = random.normal(random.PRNGKey(8), (16, 4), dtype=jnp.float32)
    y_nan = jnp.full((16,), float("nan"), dtype=jnp.float32)

    with pytest.raises(ValueError, match="Non-finite"):
        dream_rsi_benchmark._train_single_task(params, x, y_nan, steps=5, lr=0.01)

    y_ok = jnp.zeros((16,), dtype=jnp.float32)
    with pytest.raises(ValueError, match="Non-finite"):
        dream_rsi_benchmark._train_dream_consolidation(params, x, y_ok, x, y_nan, steps=5, lr=0.01)
