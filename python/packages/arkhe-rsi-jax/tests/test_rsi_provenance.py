"""Unit tests for the shared rsi_provenance module."""

from __future__ import annotations

import pytest
from arkhe_rsi_jax import rsi_evidence, rsi_provenance


@pytest.mark.fast
def test_build_provenance_contains_required_keys_and_degrades_outside_repo(tmp_path):
    prov = rsi_provenance.build_provenance(repo_dir=tmp_path)
    assert prov["git_commit"] == "unknown"
    assert prov["timestamp_utc"].endswith("Z")
    assert {"python", "jax", "jaxlib", "numpy"}.issubset(prov["versions"].keys())


@pytest.mark.fast
def test_build_training_metadata_includes_regularization_and_validates(tmp_path):
    hp = rsi_provenance.build_training_hyperparams(
        seed=42,
        dim=16,
        n_samples=8,
        pert=0.5,
        steps=10,
        lr=0.02,
        mode="sharp",
        optimizer="adam",
        clip_norm=10.0,
        eig_jitter=0.0,
        train_key_mode="stochastic",
        weight_decay=0.003,
        max_weight_norm=20.0,
        warmup_steps=4,
    )
    meta = rsi_provenance.build_training_metadata(
        script_version="RSI-v3.3",
        hyperparams=hp,
        repo_dir=tmp_path,
    )
    rsi_evidence.validate_provenance_envelope(meta)
    assert meta["weight_decay"] == pytest.approx(0.003)
    assert meta["max_weight_norm"] == pytest.approx(20.0)
    assert meta["warmup_steps"] == 4
    assert meta["hyperparams"]["weight_decay"] == pytest.approx(0.003)
    assert meta["hyperparams"]["max_weight_norm"] == pytest.approx(20.0)
    assert meta["hyperparams"]["warmup_steps"] == 4


@pytest.mark.fast
def test_build_interference_report_embeds_provenance_and_validates(tmp_path):
    hp = rsi_provenance.build_interference_hyperparams(
        steps=2,
        batch_size=256,
        eval_n=4096,
        lr=2e-3,
        max_grad_norm=1.0,
        seq_len=10,
        alpha=0.05,
        alpha_adjusted=0.05 / 3,
        n_comparisons=3,
        bootstrap_resamples=100,
        bootstrap_seed=0,
    )
    ok_report = rsi_provenance.build_interference_report(
        status="ok",
        suite="order-trend",
        seeds=[0, 1],
        hyperparams=hp,
        suites={"order-trend": []},
        regimes=[],
        non_finite_count=0,
        repo_dir=tmp_path,
    )
    rsi_evidence.validate_provenance_envelope(ok_report)
    assert ok_report["provenance"]["git_commit"] == ok_report["git_commit"]
    assert ok_report["provenance"]["timestamp_utc"] == ok_report["timestamp_utc"]
    assert ok_report["provenance"]["versions"] == ok_report["versions"]

    fail_report = rsi_provenance.build_interference_report(
        status="failed",
        suite="stress",
        seeds=[0],
        hyperparams=hp,
        suites={},
        regimes=[],
        non_finite_count=1,
        error={"regime": "R0", "variant": "baseline", "seed": 0, "step": 1, "metric": "loss"},
        repo_dir=tmp_path,
    )
    rsi_evidence.validate_provenance_envelope(fail_report)
    assert fail_report["provenance"]["git_commit"] == fail_report["git_commit"]
    assert fail_report["error"]["regime"] == "R0"
