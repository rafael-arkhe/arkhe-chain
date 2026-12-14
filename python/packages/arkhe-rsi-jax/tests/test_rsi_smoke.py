"""Deterministic CPU smoke tests for arkhe_rsi_v3_1 and arkhe_rsi_v3_3."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest
from jax import random

RSI_DIR = Path(__file__).resolve().parents[1]
if str(RSI_DIR) not in sys.path:
    sys.path.insert(0, str(RSI_DIR))

import arkhe_rsi_v3_1 as v31  # noqa: E402
import arkhe_rsi_v3_3 as v33  # noqa: E402
import rsi_core  # noqa: E402
import rsi_evidence  # noqa: E402

SHARED_CORE_SYMBOLS = (
    "DEFAULT_DIM",
    "DEFAULT_ENSEMBLE_N",
    "DEFAULT_SEED",
    "DEFAULT_PERT",
    "DEFAULT_LR",
    "DEFAULT_STEPS",
    "DEFAULT_MODE",
    "DEFAULT_OPTIMIZER",
    "DEFAULT_OUTPUT_DIR",
    "DEFAULT_CLIP_NORM",
    "DEFAULT_WEIGHT_DECAY",
    "DEFAULT_MAX_WEIGHT_NORM",
    "DEFAULT_MAX_SPECTRAL_NORM",
    "DEFAULT_MAX_1D_RMS",
    "DEFAULT_WARMUP_STEPS",
    "FIXED_ENSEMBLE_KEY",
    "RSIState",
    "R_operator",
    "membrane",
    "sample_pair",
    "_normalized_membrane",
    "_normalized_membrane_batch",
    "density_matrix",
    "gram_matrix",
    "von_neumann_entropy",
    "entropy_from_ensemble",
    "purity",
    "fidelity",
    "visibility",
    "effective_rank",
    "AdamState",
    "SgdState",
    "adam_init",
    "sgd_init",
    "_cap_param_norm",
    "adam_update",
    "sgd_update",
    "_all_finite",
    "_global_norm",
    "_clip",
    "_get_git_commit",
    "write_metadata_sidecar",
)


@pytest.mark.fast
@pytest.mark.parametrize("mod,grad_key", [(v31, "global_norm"), (v33, "grad_norm")])
def test_shared_rsi_core_reexports_and_deterministic_trajectories(mod, grad_key):
    """Both scripts must re-export shared rsi_core symbols and keep deterministic trajectories."""
    for sym in SHARED_CORE_SYMBOLS:
        assert hasattr(mod, sym), f"{mod.__name__} missing shared symbol {sym}"
        assert getattr(mod, sym) is getattr(rsi_core, sym), (
            f"{mod.__name__}.{sym} must be re-exported directly from rsi_core"
        )

    def _run():
        root = random.PRNGKey(2025)
        k_init, k_train, k_eval = random.split(root, 3)
        st = mod.RSIState(dim=16, key=k_init)
        return mod.train(
            st,
            k_train,
            steps=5,
            lr=0.02,
            mode="sharp",
            n_samples=8,
            eval_key=k_eval,
        )

    h1 = _run()
    h2 = _run()
    assert h1["aborted"] is False
    assert h2["aborted"] is False
    for key in ("S", "P", "V", "F", "eff_rank", "loss", grad_key, "weight_norm"):
        assert np.array_equal(np.asarray(h1[key]), np.asarray(h2[key]))


@pytest.mark.fast
@pytest.mark.parametrize("mod,grad_key", [(v31, "global_norm"), (v33, "grad_norm")])
@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_short_step_smoke_finite_metrics_and_trends(mod, grad_key, mode):
    """Run deterministic short-step CPU smoke training and assert finite metrics & trends."""
    root_key = random.PRNGKey(42)
    k_init, k_train, k_eval = random.split(root_key, 3)
    state = mod.RSIState(dim=16, key=k_init)

    kwargs = dict(
        steps=18,
        lr=0.05,
        mode=mode,
        optimizer="adam",
        n_samples=8,
        eval_key=k_eval,
        warmup_steps=2,
    )
    hist = mod.train(state, k_train, **kwargs)

    assert hist["aborted"] is False, f"Unexpected abort: {hist['abort_reason']}"
    assert len(hist["S"]) == 18

    for metric_name in ("S", "P", "V", "F", "eff_rank", "loss", grad_key, "weight_norm"):
        arr = np.asarray(hist[metric_name], dtype=np.float64)
        assert arr.shape == (18,), f"Unexpected length for {metric_name}"
        assert np.all(np.isfinite(arr)), f"Non-finite values in {metric_name}"

    # Bounds checks on density matrix quantities
    S = np.asarray(hist["S"], dtype=np.float64)
    P = np.asarray(hist["P"], dtype=np.float64)
    assert np.all(S >= -1e-6)
    assert np.all((P > 0.0) & (P <= 1.0 + 1e-5))

    # Expected directional trends
    if mode == "sharp":
        assert S[-1] < S[0], (
            f"Expected entropy S to decrease in sharp mode: {S[0]:.4f} -> {S[-1]:.4f}"
        )
        assert P[-1] > P[0], (
            f"Expected purity P to increase in sharp mode: {P[0]:.4f} -> {P[-1]:.4f}"
        )
    else:
        if mod is v33:
            assert P[-1] < P[0], (
                f"Expected purity P to decrease in v3.3 explore mode: {P[0]:.4f} -> {P[-1]:.4f}"
            )
            assert hist["eff_rank"][-1] > hist["eff_rank"][0]
        else:
            assert S[-1] > S[0], (
                f"Expected entropy S to increase in v3.1 explore mode: {S[0]:.4f} -> {S[-1]:.4f}"
            )


@pytest.mark.fast
@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_v3_3_deterministic_replay(mode):
    """Repeated runs with the same seed must produce bit-identical trajectories."""

    def _run():
        root = random.PRNGKey(1337)
        k_init, k_train, k_eval = random.split(root, 3)
        st = v33.RSIState(dim=16, key=k_init)
        return v33.train(st, k_train, steps=6, lr=0.02, mode=mode, n_samples=8, eval_key=k_eval)

    h1 = _run()
    h2 = _run()
    for key in ("S", "P", "eff_rank", "loss", "grad_norm"):
        assert np.array_equal(np.asarray(h1[key]), np.asarray(h2[key]))


@pytest.mark.slow
@pytest.mark.parametrize(
    "script,expected_version",
    [
        ("arkhe_rsi_v3_1.py", "RSI-v3.1"),
        ("arkhe_rsi_v3_3.py", "RSI-v3.3"),
    ],
)
def test_cli_emits_valid_canonical_evidence_bundle(tmp_path, script, expected_version):
    """CLI --no-plot --nostr --evidence-out writes a schema-valid canonical evidence bundle."""
    evidence_path = tmp_path / f"{Path(script).stem}_evidence.json"
    cmd = [
        sys.executable,
        str(RSI_DIR / script),
        "--mode",
        "sharp",
        "--steps",
        "5",
        "--dim",
        "16",
        "--ensemble",
        "8",
        "--seed",
        "42",
        "--no-plot",
        "--nostr",
        "--output",
        str(tmp_path),
        "--evidence-out",
        str(evidence_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "COMPLETO" in res.stdout
    assert evidence_path.exists()

    raw = json.loads(evidence_path.read_text(encoding="utf-8"))
    pubkey = raw["nostr_event"]["pubkey"]
    bundle = rsi_evidence.load_and_validate_evidence_file(
        evidence_path,
        trusted_pubkeys={pubkey},
    )
    assert bundle["schema_version"] == rsi_evidence.SCHEMA_VERSION
    assert bundle["script_version"] == expected_version
    assert len(bundle["steps"]) == 5
    assert bundle["nostr_event"]["kind"] == 39000
    assert len(bundle["nostr_event"]["pubkey"]) == 64
    assert len(bundle["nostr_event"]["id"]) == 64
    assert len(bundle["nostr_event"]["sig"]) == 128
    nostr_content = rsi_evidence.parse_nostr_content(bundle["nostr_event"])
    assert nostr_content["accumulator_hash"] == bundle["final_accumulator_hash"]
    assert len(nostr_content["bundle_header_digest"]) == 64
