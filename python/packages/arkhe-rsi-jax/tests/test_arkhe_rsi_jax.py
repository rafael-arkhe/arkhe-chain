"""Verification tests for PRNG hygiene, held-out evaluation, sidecar metadata,
and deterministic reproducibility in arkhe-rsi-jax scripts."""

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pytest

jax = pytest.importorskip("jax")

RSI_DIR = Path(__file__).resolve().parents[1]

EXPECTED_NPZ_KEYS = {"B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim"}
REQUIRED_META_KEYS = {
    "seed",
    "dim",
    "n_samples",
    "pert",
    "steps",
    "lr",
    "mode",
    "optimizer",
    "clip_norm",
    "weight_decay",
    "max_weight_norm",
    "warmup_steps",
    "eig_jitter",
    "train_key_mode",
    "script_version",
    "schema_version",
    "artifact_kind",
    "provenance_digest",
    "hyperparams",
    "git_commit",
    "timestamp_utc",
    "versions",
}
REQUIRED_VERSION_KEYS = {"python", "jax", "jaxlib", "numpy"}


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, RSI_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _key_id(key) -> tuple:
    arr = np.asarray(jax.random.key_data(key) if hasattr(jax.random, "key_data") else key)
    return tuple(int(x) for x in arr.reshape(-1).tolist())


def _is_tracer(x) -> bool:
    return isinstance(x, jax.core.Tracer)


@pytest.mark.fast
def test_v3_1_train_splits_loss_pair_and_eval_keys(monkeypatch):
    mod = _load_module("arkhe_rsi_v3_1_test", "arkhe_rsi_v3_1.py")

    loss_keys = []
    pair_keys = []
    eval_keys = []

    orig_loss = mod._loss
    orig_sample_pair = mod.sample_pair
    orig_density_matrix = mod.density_matrix
    in_loss = {"active": False}

    def wrapped_loss(params, key, n_samples, pert, sign):
        if not _is_tracer(key):
            loss_keys.append(_key_id(key))
        in_loss["active"] = True
        try:
            return orig_loss(params, key, n_samples, pert, sign)
        finally:
            in_loss["active"] = False

    def wrapped_sample_pair(Lambda, key, pert=mod.DEFAULT_PERT):
        if not _is_tracer(key) and not in_loss["active"]:
            pair_keys.append(_key_id(key))
        return orig_sample_pair(Lambda, key, pert)

    def wrapped_density_matrix(
        Lambda, B, W1, b1, W2, b2, key, n_samples=mod.DEFAULT_ENSEMBLE_N, pert=mod.DEFAULT_PERT
    ):
        if not _is_tracer(key) and not in_loss["active"]:
            eval_keys.append(_key_id(key))
        return orig_density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)

    monkeypatch.setattr(mod, "_loss", wrapped_loss)
    monkeypatch.setattr(mod, "sample_pair", wrapped_sample_pair)
    monkeypatch.setattr(mod, "density_matrix", wrapped_density_matrix)

    root = jax.random.PRNGKey(123)
    k_init, k_train, k_eval = jax.random.split(root, 3)
    state = mod.RSIState(12, k_init)
    mod.train(state, k_train, steps=4, n_samples=6, eval_key=k_eval)

    eval_key_id = _key_id(k_eval)
    assert len(loss_keys) == 4
    assert len(pair_keys) == 4
    assert len(eval_keys) == 4
    # Every step gets fresh disjoint k_loss and k_pair
    assert len(set(loss_keys)) == 4
    assert len(set(pair_keys)) == 4
    assert set(loss_keys).isdisjoint(set(pair_keys))
    assert eval_key_id not in set(loss_keys)
    assert eval_key_id not in set(pair_keys)
    # Trajectory density_matrix is evaluated on held-out eval_key
    assert set(eval_keys) == {eval_key_id}


@pytest.mark.fast
@pytest.mark.parametrize(
    "mode,train_key_mode",
    [
        ("sharp", "stochastic"),
        ("sharp", "fixed"),
        ("explore", "fixed"),
        ("explore", "stochastic"),
    ],
)
def test_v3_3_train_never_overlaps_loss_and_eval_keys(monkeypatch, mode, train_key_mode):
    mod = _load_module(f"arkhe_rsi_v3_3_{mode}_{train_key_mode}", "arkhe_rsi_v3_3.py")

    loss_keys = []
    pair_keys = []
    traj_eval_keys = []

    orig_loss = mod._loss
    orig_sample_pair = mod.sample_pair
    orig_density_matrix = mod.density_matrix
    in_loss = {"active": False}

    def wrapped_loss(params, key, n_samples, pert, mode_, eig_jitter):
        if not _is_tracer(key):
            loss_keys.append(_key_id(key))
        in_loss["active"] = True
        try:
            return orig_loss(params, key, n_samples, pert, mode_, eig_jitter)
        finally:
            in_loss["active"] = False

    def wrapped_sample_pair(Lambda, key, pert=mod.DEFAULT_PERT):
        if not _is_tracer(key) and not in_loss["active"]:
            pair_keys.append(_key_id(key))
        return orig_sample_pair(Lambda, key, pert)

    def wrapped_density_matrix(
        Lambda, B, W1, b1, W2, b2, key, n_samples=mod.DEFAULT_ENSEMBLE_N, pert=mod.DEFAULT_PERT
    ):
        if not _is_tracer(key) and not in_loss["active"]:
            traj_eval_keys.append(_key_id(key))
        return orig_density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)

    monkeypatch.setattr(mod, "_loss", wrapped_loss)
    monkeypatch.setattr(mod, "sample_pair", wrapped_sample_pair)
    monkeypatch.setattr(mod, "density_matrix", wrapped_density_matrix)

    root = jax.random.PRNGKey(99)
    k_init, k_train, k_eval = jax.random.split(root, 3)
    state = mod.RSIState(12, k_init)
    mod.train(
        state,
        k_train,
        steps=4,
        mode=mode,
        n_samples=6,
        eval_key=k_eval,
        train_key_mode=train_key_mode,
    )

    eval_key_id = _key_id(k_eval)
    assert len(loss_keys) == 4
    assert len(pair_keys) == 4
    assert len(traj_eval_keys) == 4
    assert set(traj_eval_keys) == {eval_key_id}
    # Core guarantee: loss_key is never equal to eval_key
    assert eval_key_id not in set(loss_keys)
    # Pair keys never collide with loss_key or eval_key
    assert len(set(pair_keys)) == 4
    assert set(pair_keys).isdisjoint(set(loss_keys))
    assert eval_key_id not in set(pair_keys)
    if train_key_mode == "stochastic":
        assert len(set(loss_keys)) == 4
    else:
        assert len(set(loss_keys)) == 1


@pytest.mark.fast
def test_v3_0_main_uses_distinct_split_keys(monkeypatch):
    mod = _load_module("arkhe_rsi_v3_0_test", "arkhe_rsi_v3_0.py")
    monkeypatch.setattr(mod, "_HAVE_MPL", False)
    monkeypatch.setattr(mod, "_MPL_ERR", None, raising=False)

    recorded = {
        "init": [],
        "train_ens": [],
        "train_eval": [],
        "nostr": [],
    }
    orig_init = mod.RSIState.__init__
    orig_train = mod.train_min_entropy

    def wrapped_init(self, dim, key=None):
        recorded["init"].append(_key_id(key))
        return orig_init(self, dim, key)

    def wrapped_train(
        state, ens_key, eta=0.5, steps=80, n_samples=mod.ENSEMBLE_N, clip=10.0, eval_key=None
    ):
        recorded["train_ens"].append(_key_id(ens_key))
        recorded["train_eval"].append(_key_id(eval_key) if eval_key is not None else None)
        return orig_train(
            state, ens_key, eta=eta, steps=3, n_samples=n_samples, clip=clip, eval_key=eval_key
        )

    monkeypatch.setattr(mod.RSIState, "__init__", wrapped_init)
    monkeypatch.setattr(mod, "train_min_entropy", wrapped_train)
    monkeypatch.setattr(mod, "DIM", 16)
    monkeypatch.setattr(mod, "ENSEMBLE_N", 8)

    mod.main()

    assert len(recorded["init"]) == 1
    assert len(recorded["train_ens"]) == 1
    assert recorded["train_eval"][0] is not None
    assert len({recorded["init"][0], recorded["train_ens"][0], recorded["train_eval"][0]}) == 3


@pytest.mark.fast
def test_git_commit_degrades_gracefully_outside_repo():
    mod_31 = _load_module("arkhe_rsi_v3_1_git", "arkhe_rsi_v3_1.py")
    mod_33 = _load_module("arkhe_rsi_v3_3_git", "arkhe_rsi_v3_3.py")
    with tempfile.TemporaryDirectory() as tmpdir:
        assert mod_31._get_git_commit(tmpdir) == "unknown"
        assert mod_33._get_git_commit(tmpdir) == "unknown"


@pytest.mark.slow
@pytest.mark.parametrize(
    "script,extra_args,expected_npz,expected_version,expected_train_key_mode",
    [
        (
            "arkhe_rsi_v3_1.py",
            ["--mode", "sharp", "--optimizer", "adam"],
            "arkhe_rsi_v3_1_sharp_state.npz",
            "RSI-v3.1",
            "stochastic",
        ),
        (
            "arkhe_rsi_v3_3.py",
            ["--mode", "sharp", "--optimizer", "adam"],
            "arkhe_rsi_v3_3_sharp_adam_state.npz",
            "RSI-v3.3",
            "stochastic",
        ),
        (
            "arkhe_rsi_v3_3.py",
            ["--mode", "explore", "--optimizer", "adam"],
            "arkhe_rsi_v3_3_explore_adam_state.npz",
            "RSI-v3.3",
            "fixed",
        ),
    ],
)
def test_checkpoints_and_metadata_sidecars(
    tmp_path, script, extra_args, expected_npz, expected_version, expected_train_key_mode
):
    cmd = [
        sys.executable,
        str(RSI_DIR / script),
        "--steps",
        "4",
        "--dim",
        "12",
        "--ensemble",
        "6",
        "--seed",
        "77",
        "--weight-decay",
        "0.002",
        "--max-weight-norm",
        "18.5",
        "--warmup-steps",
        "3",
        "--no-plot",
        "--nostr",
        "--output",
        str(tmp_path),
        *extra_args,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "COMPLETO" in res.stdout

    npz_path = tmp_path / expected_npz
    assert npz_path.exists()
    with np.load(npz_path) as data:
        assert set(data.files) == EXPECTED_NPZ_KEYS

    meta_path = tmp_path / f"{npz_path.stem}_metadata.json"
    assert meta_path.exists()
    rsi_evidence = _load_module("rsi_evidence_check", "rsi_evidence.py")
    meta = rsi_evidence.load_and_validate_provenance_file(meta_path)
    assert REQUIRED_META_KEYS.issubset(meta.keys())
    assert REQUIRED_VERSION_KEYS.issubset(meta["versions"].keys())
    assert meta["schema_version"] == rsi_evidence.PROVENANCE_SCHEMA_VERSION
    assert meta["seed"] == 77
    assert meta["dim"] == 12
    assert meta["n_samples"] == 6
    assert meta["steps"] == 4
    assert meta["weight_decay"] == pytest.approx(0.002)
    assert meta["max_weight_norm"] == pytest.approx(18.5)
    assert meta["warmup_steps"] == 3
    assert meta["hyperparams"]["weight_decay"] == pytest.approx(0.002)
    assert meta["hyperparams"]["max_weight_norm"] == pytest.approx(18.5)
    assert meta["hyperparams"]["warmup_steps"] == 3
    assert meta["script_version"] == expected_version
    assert meta["train_key_mode"] == expected_train_key_mode
    assert isinstance(meta["git_commit"], str) and len(meta["git_commit"]) > 0
    assert meta["timestamp_utc"].endswith("Z")


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_v3_3_deterministic_reproducibility(tmp_path, mode):
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    base_cmd = [
        sys.executable,
        str(RSI_DIR / "arkhe_rsi_v3_3.py"),
        "--mode",
        mode,
        "--steps",
        "5",
        "--dim",
        "12",
        "--ensemble",
        "6",
        "--seed",
        "31415",
        "--no-plot",
    ]
    res_a = subprocess.run(
        [*base_cmd, "--output", str(out_a)], capture_output=True, text=True, check=True
    )
    res_b = subprocess.run(
        [*base_cmd, "--output", str(out_b)], capture_output=True, text=True, check=True
    )

    # Metric lines in stdout must match identically
    metric_lines_a = [
        ln
        for ln in res_a.stdout.splitlines()
        if any(tok in ln for tok in ("S(rho):", "P:", "eff_rank:", "||grad||:", "Piso de ruido"))
    ]
    metric_lines_b = [
        ln
        for ln in res_b.stdout.splitlines()
        if any(tok in ln for tok in ("S(rho):", "P:", "eff_rank:", "||grad||:", "Piso de ruido"))
    ]
    assert metric_lines_a and metric_lines_a == metric_lines_b

    npz_name = f"arkhe_rsi_v3_3_{mode}_adam_state.npz"
    with np.load(out_a / npz_name) as da, np.load(out_b / npz_name) as db:
        assert set(da.files) == EXPECTED_NPZ_KEYS
        assert set(db.files) == EXPECTED_NPZ_KEYS
        for k in EXPECTED_NPZ_KEYS:
            assert np.array_equal(da[k], db[k]), f"Mismatch in array {k}"
