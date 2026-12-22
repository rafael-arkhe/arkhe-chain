"""Tests for the paired ablation harness in interference_transformer.py."""

import json
import math
import subprocess
import sys

import jax.numpy as jnp
import numpy as np
import pytest
from arkhe_rsi_jax import interference_transformer as it
from arkhe_rsi_jax import rsi_evidence
from jax import random
from scipy import stats as scipy_stats

# ==============================================================================
# 1. Seed parsing and defaults
# ==============================================================================


@pytest.mark.fast
def test_default_seeds_are_0_through_9():
    assert it.DEFAULT_SEEDS == tuple(range(10))
    assert it.parse_seeds() == list(range(10))


@pytest.mark.fast
def test_parse_seeds_formats():
    assert it.parse_seeds(["0", "2", "4"]) == [0, 2, 4]
    assert it.parse_seeds(["0..4"]) == [0, 1, 2, 3, 4]
    assert it.parse_seeds(["0,2,5..7"]) == [0, 2, 5, 6, 7]
    assert it.parse_seeds(num_seeds=5) == [0, 1, 2, 3, 4]


@pytest.mark.fast
def test_parse_seeds_validation():
    with pytest.raises(ValueError, match="mutually exclusive"):
        it.parse_seeds(seed_tokens=["0", "1"], num_seeds=2)
    with pytest.raises(ValueError, match=">= 1"):
        it.parse_seeds(num_seeds=0)
    with pytest.raises(ValueError, match="descending"):
        it.parse_seeds(["5..2"])
    with pytest.raises(ValueError, match="Duplicate seeds"):
        it.parse_seeds(["0", "1", "0"])
    with pytest.raises(ValueError, match="Duplicate seeds"):
        it.parse_seeds(["0,2,2"])
    with pytest.raises(ValueError, match="Duplicate seeds"):
        it.parse_seeds(["0..3", "2..5"])


# ==============================================================================
# 2. Pure-NumPy/stdlib paired statistics vs SciPy reference
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize(
    "deltas",
    [
        [0.01, 0.02, 0.015, 0.018, 0.012, 0.021, 0.009, 0.014, 0.019, 0.016],
        [-0.05, -0.02, -0.08, -0.04, -0.06, -0.03, -0.07, -0.05, -0.04, -0.06],
        [0.01, -0.02, 0.03, -0.01, 0.005, -0.015, 0.02, -0.025, 0.01, -0.005],
        [0.5, 1.2, -0.1, 0.8],
        [0.123, 0.456],
    ],
)
def test_paired_t_test_matches_scipy(deltas):
    t_stat, p_val = it.paired_t_test(deltas)
    ref = scipy_stats.ttest_1samp(deltas, popmean=0.0)
    assert np.isclose(t_stat, float(ref.statistic), rtol=1e-10, atol=1e-12)
    assert np.isclose(p_val, float(ref.pvalue), rtol=1e-8, atol=1e-12)


@pytest.mark.fast
def test_paired_t_test_edge_cases():
    assert it.paired_t_test([0.1]) == (0.0, 1.0)
    assert it.paired_t_test([0.0, 0.0, 0.0]) == (0.0, 1.0)
    t_pos, p_pos = it.paired_t_test([0.05, 0.05, 0.05])
    assert math.isinf(t_pos) and t_pos > 0 and p_pos == 0.0
    t_neg, p_neg = it.paired_t_test([-0.05, -0.05, -0.05])
    assert math.isinf(t_neg) and t_neg < 0 and p_neg == 0.0


@pytest.mark.fast
def test_bootstrap_ci_is_deterministic_and_brackets_mean():
    deltas = [0.02, 0.03, 0.025, 0.018, 0.027, 0.022, 0.029, 0.021, 0.024, 0.026]
    lo1, hi1 = it.bootstrap_ci(deltas)
    lo2, hi2 = it.bootstrap_ci(deltas)
    assert (lo1, hi1) == (lo2, hi2)
    mean_d = float(np.mean(deltas))
    assert lo1 < mean_d < hi1
    assert lo1 > 0.0


@pytest.mark.fast
def test_summarize_paired_detects_consistent_per_seed_gain_despite_seed_variance():
    # Large between-seed variance (baseline spans 0.05..0.50), but interference
    # beats baseline by a consistent ~0.015 on every seed. Legacy unpaired half-SD
    # heuristic would call this TIE, while paired test detects separation.
    base = np.linspace(0.05, 0.50, 10)
    interf = base - np.array([0.014, 0.016, 0.015, 0.017, 0.013, 0.015, 0.016, 0.014, 0.015, 0.016])

    summary = it.summarize_paired(base, interf)
    assert summary["verdict"] == "interference BETTER"
    assert summary["separated"] is True
    assert summary["interference_wins"] == 10
    assert summary["baseline_wins"] == 0
    assert summary["ties"] == 0
    assert summary["p_value"] < 0.001
    assert summary["ci_95_low"] > 0.0

    # Symmetric case: baseline consistently better
    summary_rev = it.summarize_paired(interf, base)
    assert summary_rev["verdict"] == "baseline BETTER"
    assert summary_rev["separated"] is True
    assert summary_rev["baseline_wins"] == 10

    # Noise around zero -> TIE
    noisy_interf = base + np.array(
        [0.01, -0.01, 0.015, -0.015, 0.005, -0.005, 0.02, -0.02, 0.002, -0.002]
    )
    summary_tie = it.summarize_paired(base, noisy_interf)
    assert summary_tie["verdict"] == "TIE (not significant)"
    assert summary_tie["separated"] is False


def test_summarize_paired_bonferroni_adjustment():
    # Borderline separation: significant at nominal alpha=0.05 (p ~ 0.02),
    # but NOT significant after Bonferroni adjustment for m=8 regimes (alpha/8 = 0.00625).
    base = np.zeros(6, dtype=np.float64)
    deltas = np.array([0.01, 0.03, 0.02, 0.005, 0.04, 0.002], dtype=np.float64)
    interf = base - deltas

    unadj = it.summarize_paired(base, interf, alpha=0.05, n_comparisons=1)
    assert 0.00625 < unadj["p_value"] < 0.05
    assert unadj["alpha"] == pytest.approx(0.05)
    assert unadj["alpha_adjusted"] == pytest.approx(0.05)
    assert unadj["n_comparisons"] == 1
    assert unadj["ci_adjusted_level"] == pytest.approx(0.95)
    assert unadj["ci_adjusted_low"] == pytest.approx(unadj["ci_95_low"])
    assert unadj["ci_adjusted_high"] == pytest.approx(unadj["ci_95_high"])
    assert unadj["separated"] is True
    assert unadj["verdict"] == "interference BETTER"

    adj = it.summarize_paired(base, interf, alpha=0.05, n_comparisons=8)
    expected_nom_lo, expected_nom_hi = it.bootstrap_ci(deltas, alpha=0.05)
    expected_adj_lo, expected_adj_hi = it.bootstrap_ci(deltas, alpha=0.05 / 8)
    assert adj["alpha"] == pytest.approx(0.05)
    assert adj["alpha_adjusted"] == pytest.approx(0.05 / 8)
    assert adj["n_comparisons"] == 8
    assert adj["p_value_adjusted"] == pytest.approx(min(1.0, unadj["p_value"] * 8))
    assert adj["ci_95_low"] == pytest.approx(expected_nom_lo)
    assert adj["ci_95_high"] == pytest.approx(expected_nom_hi)
    assert adj["ci_adjusted_low"] == pytest.approx(expected_adj_lo)
    assert adj["ci_adjusted_high"] == pytest.approx(expected_adj_hi)
    assert adj["ci_adjusted_level"] == pytest.approx(1.0 - 0.05 / 8)
    assert adj["ci_adjusted_low"] <= adj["ci_95_low"]
    assert adj["ci_adjusted_high"] >= adj["ci_95_high"]
    assert adj["separated"] is False
    assert adj["verdict"] == "TIE (not significant)"


def test_get_git_commit_degrades_gracefully_outside_repo(tmp_path):
    assert it._get_git_commit(str(tmp_path)) == "unknown"


@pytest.mark.fast
def test_holm_bonferroni_and_multi_regime_p_value_adjusted():
    raw = [0.01, 0.04, 0.03, 0.005]
    holm = it.holm_bonferroni_adjust(raw)
    # Sorted: 0.005 (*4=0.02), 0.01 (*3=0.03), 0.03 (*2=0.06), 0.04 (*1=0.04 -> max=0.06)
    assert holm == pytest.approx([0.03, 0.06, 0.06, 0.02])

    regimes = [
        {
            "id": f"R{i}",
            "paired": {
                "n_seeds": 10,
                "p_value": p,
                "p_value_adjusted": min(1.0, p * len(raw)),
                "ci_95_low": 0.01,
                "ci_95_high": 0.05,
            },
        }
        for i, p in enumerate(raw)
    ]
    it.apply_multiple_testing_corrections(regimes, alpha=0.05)
    for res, p_raw, p_expected in zip(regimes, raw, holm):
        paired = res["paired"]
        assert paired["p_value"] == pytest.approx(p_raw)
        assert paired["p_value_raw"] == pytest.approx(p_raw)
        assert paired["p_value_holm"] == pytest.approx(p_expected)
        assert paired["p_value_adjusted"] == pytest.approx(p_expected)


# ==============================================================================
# 3. Model parity, gradient clipping, and finiteness guards
# ==============================================================================


@pytest.mark.fast
def test_clip_grads_by_global_norm_caps_large_gradients():
    grads = {
        "W1": jnp.ones((8, 8), dtype=jnp.float32) * 3.0,
        "W2": jnp.ones((8, 8), dtype=jnp.float32) * 4.0,
    }
    clipped, raw_norm, clipped_norm = it.clip_grads_by_global_norm(grads, 1.0)
    assert float(raw_norm) == pytest.approx(40.0, rel=1e-5)
    assert float(clipped_norm) == pytest.approx(1.0, rel=1e-5)
    assert float(clipped_norm) <= 1.0 + 1e-6

    # Small gradients below threshold are not scaled
    small_grads = {"W1": jnp.ones((2, 2), dtype=jnp.float32) * 0.1}
    clipped_s, raw_s, clipped_s_norm = it.clip_grads_by_global_norm(small_grads, 1.0)
    assert np.allclose(np.asarray(clipped_s["W1"]), np.asarray(small_grads["W1"]))
    assert float(raw_s) == pytest.approx(float(clipped_s_norm), rel=1e-6)


@pytest.mark.fast
@pytest.mark.parametrize("interference", [False, True])
@pytest.mark.parametrize("freeze_attn", [False, True])
def test_train_step_enforces_max_grad_norm(interference, freeze_attn):
    key = random.PRNGKey(0)
    p = it.init_params(key, d=8)
    pe = it.pos_encoding(it.SEQ_LEN, 8)
    m, v, t = it.adam_init(p)
    feats, y = it.make_batch(random.PRNGKey(1), 64, "mul", it.SEQ_LEN, 2)
    # Amplify targets so raw gradient norm exceeds 0.05
    y_large = y * 50.0
    max_gn = 0.05
    p_new, _, _, _, loss, raw_gn, clipped_gn, params_finite = it.train_step(
        p, m, v, t, feats, y_large, it.LR, pe, interference, freeze_attn, max_gn
    )
    assert bool(params_finite)
    assert math.isfinite(float(loss))
    assert float(raw_gn) > max_gn
    assert float(clipped_gn) <= max_gn + 1e-5
    if freeze_attn:
        for k in it._ATTN_KEYS:
            assert np.allclose(np.asarray(p_new[k]), np.asarray(p[k]))


@pytest.mark.fast
def test_run_aborts_on_nan_loss_with_structured_diagnostic(monkeypatch):
    real_train_step = it.train_step

    def _nan_step(p, m, v, t, feats, y, lr, pe, interference, freeze_attn, max_grad_norm):
        out = real_train_step(
            p, m, v, t, feats, y, lr, pe, interference, freeze_attn, max_grad_norm
        )
        if int(out[3]) == 2:
            return (*out[:4], jnp.asarray(jnp.nan), *out[5:])
        return out

    monkeypatch.setattr(it, "train_step", _nan_step)
    with pytest.raises(it.NonFiniteError) as exc_info:
        it.run(
            seed=7,
            task="mul",
            interference=True,
            steps=5,
            dim=8,
            regime_name="Rc",
        )
    err = exc_info.value
    assert err.regime == "Rc"
    assert err.variant == "interference"
    assert err.seed == 7
    assert err.step == 2
    assert err.metric == "loss"
    msg = str(err)
    assert "Rc" in msg and "interference" in msg and "seed=7" in msg and "step=2" in msg


@pytest.mark.fast
def test_run_aborts_on_nan_grad_norm(monkeypatch):
    real_train_step = it.train_step

    def _nan_grad_step(p, m, v, t, feats, y, lr, pe, interference, freeze_attn, max_grad_norm):
        out = real_train_step(
            p, m, v, t, feats, y, lr, pe, interference, freeze_attn, max_grad_norm
        )
        return (*out[:5], jnp.asarray(jnp.inf), *out[6:])

    monkeypatch.setattr(it, "train_step", _nan_grad_step)
    with pytest.raises(it.NonFiniteError) as exc_info:
        it.run(seed=3, task="add", interference=False, steps=3, dim=8, regime_name="R0_ADD")
    err = exc_info.value
    assert err.regime == "R0_ADD"
    assert err.variant == "baseline"
    assert err.seed == 3
    assert err.step == 1
    assert err.metric == "grad_norm"


@pytest.mark.fast
def test_run_aborts_on_nan_eval_mse(monkeypatch):
    def _nan_mse(*args, **kwargs):
        return jnp.asarray(jnp.nan)

    monkeypatch.setattr(it, "mse_loss", _nan_mse)
    with pytest.raises(it.NonFiniteError) as exc_info:
        # steps=0 skips train loop? Use a wrapper on train_step or test eval directly.
        it.run(seed=2, task="mul", interference=False, steps=0, dim=8, regime_name="R0")
    err = exc_info.value
    assert err.regime == "R0"
    assert err.variant == "baseline"
    assert err.seed == 2
    assert err.step == "eval"
    assert err.metric == "eval_mse"


@pytest.mark.fast
def test_run_aborts_on_extreme_lr():
    with pytest.raises(it.NonFiniteError) as exc_info:
        it.run(
            seed=0,
            task="mul",
            interference=False,
            steps=5,
            dim=8,
            lr=1e25,
            regime_name="R0",
        )
    err = exc_info.value
    assert err.regime == "R0"
    assert err.variant == "baseline"
    assert err.seed == 0
    assert isinstance(err.step, int) and 1 <= err.step <= 5


# ==============================================================================
# 4. Suite definitions & CLI end-to-end tests
# ==============================================================================


@pytest.mark.fast
def test_suite_definitions_cover_mul_add_and_order_trend():
    stress_ids = [r["id"] for r in it.STRESS_REGIMES]
    assert "R0" in stress_ids and "R0_ADD" in stress_ids
    assert "Ra" in stress_ids and "Ra_ADD" in stress_ids
    assert "Rb" in stress_ids and "Rb_ADD" in stress_ids
    assert "Rc" in stress_ids and "Rc_ADD" in stress_ids

    order_marks = [r["n_mark"] for r in it.ORDER_TREND_REGIMES]
    assert order_marks == [2, 3, 4]


@pytest.mark.slow
def test_cli_all_suite_json_and_text_outputs(tmp_path):
    json_path = tmp_path / "report.json"
    text_path = tmp_path / "report.txt"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_rsi_jax.interference_transformer",
            "--suite",
            "all",
            "--steps",
            "2",
            "--seeds",
            "0..1",
            "--max-grad-norm",
            "0.5",
            "--json-out",
            str(json_path),
            "--text-out",
            str(text_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    assert json_path.exists()
    assert text_path.exists()
    text_out = text_path.read_text(encoding="utf-8")
    assert "R0_ADD" in text_out
    assert "2-way" in text_out and "3-way" in text_out and "4-way" in text_out
    assert "paired delta" in text_out
    assert "99.38% Bonf CI" in text_out
    assert "98.33% Bonf CI" in text_out
    assert "95% CI" not in text_out
    assert text_out.strip() == proc.stdout.strip()

    report = json.loads(json_path.read_text(encoding="utf-8"))
    rsi_evidence.validate_provenance_envelope(report)
    assert report["schema_version"] == rsi_evidence.PROVENANCE_SCHEMA_VERSION
    assert report["artifact_kind"] == "interference_ablation_report"
    assert report["status"] == "ok"
    assert report["suite"] == "all"
    assert report["seeds"] == [0, 1]
    assert report["non_finite_count"] == 0
    assert report["hyperparams"]["max_grad_norm"] == 0.5
    assert report["hyperparams"]["family_scope"] == "per_suite"
    assert report["hyperparams"]["suite_comparisons"] == {"order-trend": 3, "stress": 8}
    assert isinstance(report["git_commit"], str) and len(report["git_commit"]) > 0
    assert report["timestamp_utc"].endswith("Z")
    assert {"python", "jax", "jaxlib", "numpy"}.issubset(report["versions"].keys())
    assert report["provenance"]["git_commit"] == report["git_commit"]
    assert report["provenance"]["timestamp_utc"] == report["timestamp_utc"]
    assert report["provenance"]["versions"] == report["versions"]
    assert "stress" in report["suites"]
    assert "order-trend" in report["suites"]
    assert len(report["suites"]["stress"]) == 8
    assert len(report["suites"]["order-trend"]) == 3

    expected_family_sizes = {"stress": 8, "order-trend": 3}
    for suite_name, expected_m in expected_family_sizes.items():
        for reg in report["suites"][suite_name]:
            assert len(reg["baseline"]["mse_per_seed"]) == 2
            assert len(reg["interference"]["mse_per_seed"]) == 2
            assert len(reg["baseline"]["r2_per_seed"]) == 2
            assert len(reg["interference"]["r2_per_seed"]) == 2
            assert reg["baseline"]["max_clipped_grad_norm"] <= 0.5 + 1e-4
            assert reg["interference"]["max_clipped_grad_norm"] <= 0.5 + 1e-4
            p = reg["paired"]
            assert len(p["deltas"]) == 2
            assert "p_value" in p and "ci_95_low" in p and "ci_95_high" in p
            assert "ci_adjusted_low" in p and "ci_adjusted_high" in p and "ci_adjusted_level" in p
            assert p["p_value_adjusted"] == pytest.approx(p["p_value_holm"])
            assert p["n_comparisons"] == expected_m
            assert p["n_tests"] == expected_m
            assert p["family_scope"] == "per_suite"
            assert p["alpha_adjusted"] == pytest.approx(it.DEFAULT_ALPHA / expected_m)
            assert p["ci_adjusted_level"] == pytest.approx(1.0 - it.DEFAULT_ALPHA / expected_m)
            assert p["ci_adjusted_low"] <= p["ci_95_low"] + 1e-12
            assert p["ci_adjusted_high"] >= p["ci_95_high"] - 1e-12
            assert "interference_wins" in p and "verdict" in p
            assert reg["non_finite_count"] == 0


@pytest.mark.slow
def test_cli_exits_nonzero_with_diagnostic_on_extreme_lr(tmp_path):
    json_path = tmp_path / "fail.json"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_rsi_jax.interference_transformer",
            "--suite",
            "stress",
            "--steps",
            "5",
            "--seeds",
            "0",
            "--lr",
            "1e25",
            "--json-out",
            str(json_path),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "Non-finite" in proc.stderr
    assert "regime='R0'" in proc.stderr
    assert "variant='baseline'" in proc.stderr
    assert "seed=0" in proc.stderr
    assert "step=" in proc.stderr

    fail_report = json.loads(json_path.read_text(encoding="utf-8"))
    rsi_evidence.validate_provenance_envelope(fail_report)
    assert fail_report["status"] == "failed"
    assert fail_report["non_finite_count"] == 1
    assert fail_report["error"]["regime"] == "R0"
    assert fail_report["error"]["seed"] == 0
    assert isinstance(fail_report["git_commit"], str) and len(fail_report["git_commit"]) > 0
    assert fail_report["timestamp_utc"].endswith("Z")
    assert {"python", "jax", "jaxlib", "numpy"}.issubset(fail_report["versions"].keys())
    assert fail_report["provenance"]["git_commit"] == fail_report["git_commit"]
    assert fail_report["provenance"]["timestamp_utc"] == fail_report["timestamp_utc"]
    assert fail_report["provenance"]["versions"] == fail_report["versions"]
