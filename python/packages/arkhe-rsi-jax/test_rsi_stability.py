"""Numerical stability tests for arkhe_rsi_v3_0, arkhe_rsi_v3_1, and arkhe_rsi_v3_3."""

import os
import sys

import jax
import jax.numpy as jnp
import numpy as np
import pytest
from jax import random, value_and_grad

sys.path.insert(0, os.path.dirname(__file__))

import arkhe_rsi_v3_0 as v30
import arkhe_rsi_v3_1 as v31
import arkhe_rsi_v3_3 as v33

MODULES = [
    pytest.param(v31, id="v3_1"),
    pytest.param(v33, id="v3_3"),
]


def _layer_sech2(state):
    """Compute Layer 1 and Layer 2 sech^2 on I, J, I+J."""
    BI = state.B @ state.I
    BJ = state.B @ state.J
    l1_vals = []
    l2_vals = []
    for x in (BI, BJ, BI + BJ):
        h1 = jnp.tanh(state.W1 @ x + state.b1)
        h2 = jnp.tanh(state.W2 @ h1 + state.b2)
        l1_vals.append(1.0 - h1 * h1)
        l2_vals.append(1.0 - h2 * h2)
    return jnp.concatenate(l1_vals), jnp.concatenate(l2_vals)


def _spectral_norm(mat):
    return float(jnp.linalg.svd(mat, compute_uv=False)[0])


def _rms_norm(vec):
    return float(jnp.sqrt(jnp.mean(vec * vec)))


# ==============================================================================
# 1. NaN guards and abort diagnostics
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_abort_on_nan_loss_step0_preserves_initial_state(mod, monkeypatch, tmp_path):
    key = random.PRNGKey(0)
    state = mod.RSIState(dim=16, key=key)

    def _nan_loss(*args, **kwargs):
        return jnp.asarray(jnp.nan, dtype=jnp.float32)

    monkeypatch.setattr(mod, "_loss", _nan_loss)
    hist = mod.train(state, key, steps=5, n_samples=8)

    assert hist["aborted"] is True
    assert hist["abort_reason"] is not None
    assert "loss" in hist["abort_reason"]
    assert len(hist["S"]) == 0
    assert len(hist["states"]) == 1
    assert np.allclose(np.asarray(hist["states"][-1].W1), np.asarray(state.W1))

    # plot_static must handle empty metric lists without raising
    out_png = str(tmp_path / "empty.png")
    if mod is v31:
        mod.plot_static(hist, out_png, n_samples=8)
    else:
        mod.plot_static(hist, out_png, mode="sharp")
    assert not os.path.exists(out_png)


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_abort_on_nan_grads_mid_run_preserves_last_valid_state(mod, monkeypatch):
    key = random.PRNGKey(1)
    state = mod.RSIState(dim=16, key=key)
    real_vag = mod.value_and_grad
    call_count = {"n": 0}

    def _patched_vag(fn):
        base = real_vag(fn)

        def _wrapped(*args, **kwargs):
            loss, grads = base(*args, **kwargs)
            call_count["n"] += 1
            if call_count["n"] == 3:
                bad_grads = (
                    jnp.full_like(grads[0], jnp.nan),
                    *grads[1:],
                )
                return loss, bad_grads
            return loss, grads

        return _wrapped

    monkeypatch.setattr(mod, "value_and_grad", _patched_vag)
    hist = mod.train(state, key, steps=6, n_samples=8)

    assert hist["aborted"] is True
    assert hist["abort_reason"] is not None
    assert "grads" in hist["abort_reason"]
    assert len(hist["S"]) == 2
    assert len(hist["states"]) == 2
    last_state = hist["states"][-1]
    assert mod._all_finite(
        (
            last_state.B,
            last_state.W1,
            last_state.b1,
            last_state.W2,
            last_state.b2,
            last_state.Lambda,
        )
    )


# ==============================================================================
# 2. Weight decay, 2D spectral/Frobenius caps, and 1D RMS cap
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("optimizer", ["adam", "sgd"])
def test_weight_decay_and_norm_caps_for_2d_and_1d_params(mod, optimizer):
    dim = 8
    # Rank-1 matrix of 5.0s: Frobenius = 40.0, spectral = 40.0
    B = jnp.ones((dim, dim), dtype=jnp.float32) * 5.0
    # Scaled identity: Frobenius = 2*sqrt(8) ~= 5.66, spectral = 2.0
    W1 = jnp.eye(dim, dtype=jnp.float32) * 2.0
    # Scaled identity with large Frobenius (16*sqrt(8) ~= 45.25) and spectral = 16.0
    W2 = jnp.eye(dim, dtype=jnp.float32) * 16.0
    # 1D vectors: b1 above RMS cap, b2 below RMS cap (tests pure decay), Lambda above cap
    b1 = jnp.ones((dim,), dtype=jnp.float32) * 3.0
    b2 = jnp.ones((dim,), dtype=jnp.float32) * 0.5
    Lambda = jnp.ones((dim,), dtype=jnp.float32) * 3.0
    params = (B, W1, b1, W2, b2, Lambda)
    zero_grads = jax.tree_util.tree_map(jnp.zeros_like, params)

    if optimizer == "adam":
        st = mod.adam_init(params)
        new_params, _ = mod.adam_update(
            params,
            zero_grads,
            st,
            lr=0.1,
            weight_decay=0.1,
            max_weight_norm=5.0,
            max_spectral_norm=2.5,
            max_1d_rms=1.0,
        )
    else:
        st = mod.sgd_init(params)
        new_params, _ = mod.sgd_update(
            params,
            zero_grads,
            st,
            lr=0.1,
            weight_decay=0.1,
            max_weight_norm=5.0,
            max_spectral_norm=2.5,
            max_1d_rms=1.0,
        )

    nB, nW1, nb1, nW2, nb2, nLambda = new_params
    # All 2D matrices respect both spectral cap (2.5) and Frobenius cap (5.0)
    for mat in (nB, nW1, nW2):
        assert _spectral_norm(mat) <= 2.5 + 1e-5
        assert float(jnp.linalg.norm(mat)) <= 5.0 + 1e-5
    # Spectral cap tightened B (rank-1) to spectral <= 2.5 => Frobenius <= 2.5
    assert float(jnp.linalg.norm(nB)) <= 2.5 + 1e-5
    # Frobenius cap tightened W1 (spectral=1.98 < 2.5, Frobenius=5.60 > 5.0) to 5.0
    assert np.isclose(float(jnp.linalg.norm(nW1)), 5.0, atol=1e-4)

    # 1D vectors undergo weight decay and RMS capping
    assert np.isclose(_rms_norm(nb1), 1.0, atol=1e-5)
    assert np.isclose(_rms_norm(nLambda), 1.0, atol=1e-5)
    # b2 started at 0.5 (< 1.0 RMS cap), so weight decay strictly shrinks it: 0.5 * (1 - 0.1*0.1) = 0.495
    assert np.allclose(np.asarray(nb2), np.asarray(b2) * 0.99, atol=1e-5)


@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("disabled_val", [None, 0.0, -1.0])
def test_disabled_caps_do_not_divide_by_zero_or_nan(mod, disabled_val):
    dim = 4
    zeros = (
        jnp.zeros((dim, dim), dtype=jnp.float32),
        jnp.ones((dim, dim), dtype=jnp.float32) * 10.0,
        jnp.zeros((dim,), dtype=jnp.float32),
        jnp.ones((dim, dim), dtype=jnp.float32) * 10.0,
        jnp.ones((dim,), dtype=jnp.float32) * 5.0,
        jnp.zeros((dim,), dtype=jnp.float32),
    )
    zero_grads = jax.tree_util.tree_map(jnp.zeros_like, zeros)
    st = mod.adam_init(zeros)
    new_params, _ = mod.adam_update(
        zeros,
        zero_grads,
        st,
        lr=0.1,
        weight_decay=0.0,
        max_weight_norm=disabled_val,
        max_spectral_norm=disabled_val,
        max_1d_rms=disabled_val,
    )
    assert mod._all_finite(new_params)
    # Uncapped W1 and b2 keep their original magnitudes
    assert np.allclose(np.asarray(new_params[1]), np.asarray(zeros[1]))
    assert np.allclose(np.asarray(new_params[4]), np.asarray(zeros[4]))


# ==============================================================================
# 3. 80-step stability: bounded norms and non-zero Layer 1 & Layer 2 sech^2
# ==============================================================================


@pytest.mark.slow
@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("mode", ["sharp", "explore"])
@pytest.mark.parametrize("optimizer", ["adam", "sgd"])
def test_80_steps_bounded_norms_and_nonzero_sech2(mod, mode, optimizer):
    key = random.PRNGKey(mod.DEFAULT_SEED)
    state = mod.RSIState(dim=mod.DEFAULT_DIM, key=key)

    hist = mod.train(
        state,
        key,
        steps=80,
        lr=mod.DEFAULT_LR,
        mode=mode,
        optimizer=optimizer,
        n_samples=mod.DEFAULT_ENSEMBLE_N,
    )

    assert hist["aborted"] is False
    assert hist["abort_reason"] is None
    assert len(hist["S"]) == 80
    assert np.all(np.isfinite(hist["S"]))
    assert np.all(np.isfinite(hist["P"]))
    assert np.all(np.isfinite(hist["loss"]))

    final = hist["states"][-1]
    for mat_name, mat in (("B", final.B), ("W1", final.W1), ("W2", final.W2)):
        norm = float(jnp.linalg.norm(mat))
        spec = _spectral_norm(mat)
        assert np.isfinite(norm) and np.isfinite(spec), f"{mat_name} norm is not finite"
        assert norm <= mod.DEFAULT_MAX_WEIGHT_NORM + 1e-4, (
            f"{mat_name} Frobenius norm {norm:.3f} exceeded cap {mod.DEFAULT_MAX_WEIGHT_NORM}"
        )
        assert spec <= mod.DEFAULT_MAX_SPECTRAL_NORM + 1e-4, (
            f"{mat_name} spectral norm {spec:.3f} exceeded cap {mod.DEFAULT_MAX_SPECTRAL_NORM}"
        )

    for vec_name, vec in (("b1", final.b1), ("b2", final.b2), ("Lambda", final.Lambda)):
        rms = _rms_norm(vec)
        assert np.isfinite(rms), f"{vec_name} RMS is not finite"
        assert rms <= mod.DEFAULT_MAX_1D_RMS + 1e-4, (
            f"{vec_name} RMS {rms:.3f} exceeded cap {mod.DEFAULT_MAX_1D_RMS}"
        )

    l1_sech2, l2_sech2 = _layer_sech2(final)
    for layer_name, sech2 in (("Layer 1", np.asarray(l1_sech2)), ("Layer 2", np.asarray(l2_sech2))):
        assert np.all(np.isfinite(sech2))
        assert float(np.mean(sech2)) > 0.05, (
            f"{layer_name} sech^2 collapsed to {float(np.mean(sech2)):.3e}"
        )
        assert float(np.mean(sech2 > 0.05)) > 0.25, (
            f"{layer_name} active fraction collapsed to {float(np.mean(sech2 > 0.05)):.3f}"
        )


@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("mode", ["sharp", "explore"])
@pytest.mark.parametrize("optimizer", ["adam", "sgd"])
def test_dim32_high_lr_bounded_norms_and_active_tanh(mod, mode, optimizer):
    key = random.PRNGKey(mod.DEFAULT_SEED)
    state = mod.RSIState(dim=32, key=key)

    hist = mod.train(
        state,
        key,
        steps=80,
        lr=0.1,
        mode=mode,
        optimizer=optimizer,
        n_samples=16,
    )

    assert hist["aborted"] is False
    assert len(hist["S"]) == 80
    assert np.all(np.isfinite(hist["S"]))
    assert np.all(np.isfinite(hist["loss"]))

    final = hist["states"][-1]
    for mat in (final.B, final.W1, final.W2):
        assert _spectral_norm(mat) <= mod.DEFAULT_MAX_SPECTRAL_NORM + 1e-4
        assert float(jnp.linalg.norm(mat)) <= mod.DEFAULT_MAX_WEIGHT_NORM + 1e-4
    for vec in (final.b1, final.b2, final.Lambda):
        assert _rms_norm(vec) <= mod.DEFAULT_MAX_1D_RMS + 1e-4

    l1_sech2, l2_sech2 = _layer_sech2(final)
    for layer_name, sech2 in (("Layer 1", np.asarray(l1_sech2)), ("Layer 2", np.asarray(l2_sech2))):
        assert np.all(np.isfinite(sech2))
        assert float(np.mean(sech2)) > 0.05, (
            f"{layer_name} sech^2 collapsed at dim=32 lr=0.1: {float(np.mean(sech2)):.3e}"
        )
        assert float(np.mean(sech2 > 0.05)) > 0.25


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_lr_warmup_scales_initial_step(mod):
    key = random.PRNGKey(3)
    state = mod.RSIState(dim=16, key=key)

    hist_warm = mod.train(state, key, steps=1, lr=0.05, n_samples=8, warmup_steps=5)
    hist_nowarm = mod.train(state, key, steps=1, lr=0.05, n_samples=8, warmup_steps=0)

    d_warm = float(jnp.linalg.norm(hist_warm["states"][-1].W1 - state.W1))
    d_nowarm = float(jnp.linalg.norm(hist_nowarm["states"][-1].W1 - state.W1))
    assert d_warm < d_nowarm


# ==============================================================================
# 4. Dual Gram matrix eigenvalue parity and finite gradients
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_gram_matrix_eigenvalue_parity_and_finite_grads(mod):
    key = random.PRNGKey(42)
    dim = 64
    n_samples = 16  # n_samples < dim -> dual Gram path
    state = mod.RSIState(dim=dim, key=key)
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    rho = mod.density_matrix(
        state.Lambda,
        state.B,
        state.W1,
        state.b1,
        state.W2,
        state.b2,
        mod.FIXED_ENSEMBLE_KEY,
        n_samples=n_samples,
    )
    G = mod.gram_matrix(
        state.Lambda,
        state.B,
        state.W1,
        state.b1,
        state.W2,
        state.b2,
        mod.FIXED_ENSEMBLE_KEY,
        n_samples=n_samples,
    )

    assert rho.shape == (dim, dim)
    assert G.shape == (n_samples, n_samples)

    ev_rho = np.sort(np.asarray(jnp.linalg.eigvalsh(rho)))[::-1]
    ev_G = np.sort(np.asarray(jnp.linalg.eigvalsh(G)))[::-1]

    # Top N eigenvalues of rho must match all N eigenvalues of G
    assert np.allclose(ev_rho[:n_samples], ev_G, atol=1e-5, rtol=1e-4)
    # Remaining dim - N eigenvalues of rho are structurally zero
    assert np.allclose(ev_rho[n_samples:], 0.0, atol=1e-5)

    # Entropy parity
    S_rho = float(mod.von_neumann_entropy(rho))
    S_G = float(mod.von_neumann_entropy(G))
    S_ens = float(
        mod.entropy_from_ensemble(
            state.Lambda,
            state.B,
            state.W1,
            state.b1,
            state.W2,
            state.b2,
            mod.FIXED_ENSEMBLE_KEY,
            n_samples=n_samples,
        )
    )
    assert np.isclose(S_rho, S_G, atol=1e-5)
    assert np.isclose(S_ens, S_G, atol=1e-6)

    # Gradients through dual Gram entropy are finite
    def _ent(p):
        B, W1, b1, W2, b2, Lambda = p
        return mod.entropy_from_ensemble(
            Lambda, B, W1, b1, W2, b2, mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples
        )

    val, grads = value_and_grad(_ent)(params)
    assert bool(jnp.isfinite(val))
    assert mod._all_finite(grads)

    # Rank-deficient case (all-zero W2 -> identical/zero membranes) still yields finite grads
    zero_params = (state.B, state.W1, state.b1, jnp.zeros_like(state.W2), state.b2, state.Lambda)
    val_z, grads_z = value_and_grad(_ent)(zero_params)
    assert bool(jnp.isfinite(val_z))
    assert mod._all_finite(grads_z)


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_entropy_fallback_when_n_samples_ge_dim(mod):
    key = random.PRNGKey(7)
    dim = 12
    n_samples = 20  # n_samples >= dim -> fallback to d x d rho
    state = mod.RSIState(dim=dim, key=key)
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    rho = mod.density_matrix(
        state.Lambda,
        state.B,
        state.W1,
        state.b1,
        state.W2,
        state.b2,
        mod.FIXED_ENSEMBLE_KEY,
        n_samples=n_samples,
    )
    S_rho = float(mod.von_neumann_entropy(rho))
    S_ens = float(
        mod.entropy_from_ensemble(
            state.Lambda,
            state.B,
            state.W1,
            state.b1,
            state.W2,
            state.b2,
            mod.FIXED_ENSEMBLE_KEY,
            n_samples=n_samples,
        )
    )
    assert np.isclose(S_ens, S_rho, atol=1e-6)

    def _ent(p):
        B, W1, b1, W2, b2, Lambda = p
        return mod.entropy_from_ensemble(
            Lambda, B, W1, b1, W2, b2, mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples
        )

    val, grads = value_and_grad(_ent)(params)
    assert bool(jnp.isfinite(val))
    assert mod._all_finite(grads)


# ==============================================================================
# 5. v3.0 dual Gram parity, finite rank-deficient grads, and NaN rollback
# ==============================================================================


def test_v3_0_dual_gram_parity_and_finite_rank_deficient_grads():
    key = random.PRNGKey(42)
    ens_key = random.PRNGKey(2024)
    dim = 64
    n_samples = 16  # n_samples < dim -> dual Gram path
    state = v30.RSIState(dim=dim, key=key)
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    rho = v30.density_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2, ens_key, n_samples=n_samples
    )
    G = v30.gram_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2, ens_key, n_samples=n_samples
    )

    assert rho.shape == (dim, dim)
    assert G.shape == (n_samples, n_samples)

    ev_rho = np.sort(np.asarray(jnp.linalg.eigvalsh(rho)))[::-1]
    ev_G = np.sort(np.asarray(jnp.linalg.eigvalsh(G)))[::-1]
    assert np.allclose(ev_rho[:n_samples], ev_G, atol=1e-5, rtol=1e-4)
    assert np.allclose(ev_rho[n_samples:], 0.0, atol=1e-5)

    S_rho = float(v30.von_neumann_entropy(rho))
    S_G = float(v30.von_neumann_entropy(G))
    S_ens = float(
        v30.entropy_from_ensemble(
            state.Lambda,
            state.B,
            state.W1,
            state.b1,
            state.W2,
            state.b2,
            ens_key,
            n_samples=n_samples,
        )
    )
    S_sharp = float(v30.sharpness(state, ens_key, n_samples=n_samples))
    assert np.isclose(S_rho, S_G, atol=1e-5)
    assert np.isclose(S_ens, S_G, atol=1e-6)
    assert np.isclose(S_sharp, S_G, atol=1e-6)

    # Normal and rank-deficient (all-zero W2) gradients are finite
    val, grads = v30._entropy_vg(params, ens_key, n_samples)
    assert bool(jnp.isfinite(val))
    assert v30._all_finite(grads)

    zero_params = (state.B, state.W1, state.b1, jnp.zeros_like(state.W2), state.b2, state.Lambda)
    val_z, grads_z = v30._entropy_vg(zero_params, ens_key, n_samples)
    assert bool(jnp.isfinite(val_z))
    assert v30._all_finite(grads_z)

    # Fallback when n_samples >= dim uses d x d density matrix
    state_small = v30.RSIState(dim=12, key=key)
    rho_small = v30.density_matrix(
        state_small.Lambda,
        state_small.B,
        state_small.W1,
        state_small.b1,
        state_small.W2,
        state_small.b2,
        ens_key,
        n_samples=20,
    )
    S_rho_small = float(v30.von_neumann_entropy(rho_small))
    S_ens_small = float(
        v30.entropy_from_ensemble(
            state_small.Lambda,
            state_small.B,
            state_small.W1,
            state_small.b1,
            state_small.W2,
            state_small.b2,
            ens_key,
            n_samples=20,
        )
    )
    assert np.isclose(S_ens_small, S_rho_small, atol=1e-6)


def test_v3_0_nan_rollback_at_extreme_eta_preserves_initial_state():
    root = random.PRNGKey(42)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v30.RSIState(dim=16, key=k_init)

    new_state, S_hist, g_hist = v30.train_min_entropy(
        state, k_train, eta=1e38, steps=5, n_samples=8, eval_key=k_eval
    )

    assert len(S_hist) == 0
    assert len(g_hist) == 0
    assert v30._all_finite(
        (
            new_state.B,
            new_state.W1,
            new_state.b1,
            new_state.W2,
            new_state.b2,
            new_state.Lambda,
        )
    )
    assert np.allclose(np.asarray(new_state.B), np.asarray(state.B))
    assert np.allclose(np.asarray(new_state.W1), np.asarray(state.W1))
    assert np.allclose(np.asarray(new_state.Lambda), np.asarray(state.Lambda))


def test_v3_0_nan_rollback_mid_run_preserves_last_valid_state(monkeypatch):
    root = random.PRNGKey(7)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v30.RSIState(dim=16, key=k_init)

    real_step = v30._train_step
    call_count = {"n": 0}

    def _patched_step(*args, **kwargs):
        cand_params, S, grads, gnorm = real_step(*args, **kwargs)
        call_count["n"] += 1
        if call_count["n"] == 3:
            bad_cand = (jnp.full_like(cand_params[0], jnp.nan), *cand_params[1:])
            return bad_cand, S, grads, gnorm
        return cand_params, S, grads, gnorm

    monkeypatch.setattr(v30, "_train_step", _patched_step)
    new_state, S_hist, g_hist = v30.train_min_entropy(
        state, k_train, eta=0.5, steps=6, n_samples=8, eval_key=k_eval
    )

    assert len(S_hist) == 2
    assert len(g_hist) == 2
    assert np.all(np.isfinite(np.asarray(S_hist)))
    assert np.all(np.isfinite(np.asarray(g_hist)))
    assert v30._all_finite(
        (
            new_state.B,
            new_state.W1,
            new_state.b1,
            new_state.W2,
            new_state.b2,
            new_state.Lambda,
        )
    )
    # Must have progressed past initial state before rolling back step 3
    assert not np.allclose(np.asarray(new_state.W1), np.asarray(state.W1))
