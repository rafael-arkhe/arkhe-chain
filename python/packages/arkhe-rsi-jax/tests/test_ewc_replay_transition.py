"""Tests for optional EWC Fisher penalty, experience replay, and transition bundle export."""

from __future__ import annotations

import json

import jax.numpy as jnp
import numpy as np
from arkhe_rsi_jax import arkhe_chain_bridge, rsi_core
from jax import random


def _simple_loss(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    S = rsi_core.entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return -S


def _state_params(st):
    return (st.B, st.W1, st.b1, st.W2, st.b2, st.Lambda)


def test_default_training_loop_unchanged_when_ewc_and_replay_disabled():
    key = random.PRNGKey(42)
    st = rsi_core.RSIState(dim=8, key=key)

    hist_default = rsi_core.run_training_loop(
        st,
        random.PRNGKey(101),
        loss_fn=_simple_loss,
        steps=4,
        lr=0.01,
        n_samples=4,
    )
    hist_explicit_off = rsi_core.run_training_loop(
        st,
        random.PRNGKey(101),
        loss_fn=_simple_loss,
        steps=4,
        lr=0.01,
        n_samples=4,
        ewc_lambda=0.0,
        replay_buffer_size=0,
        replay_weight=0.0,
    )

    assert set(hist_default.keys()) == set(hist_explicit_off.keys())
    assert "ewc_penalty" not in hist_default
    assert "replay_loss" not in hist_default
    assert "ewc_fisher_final" not in hist_default
    for metric in ("S", "P", "V", "F", "loss", "weight_norm"):
        np.testing.assert_allclose(
            hist_default[metric], hist_explicit_off[metric], rtol=0.0, atol=0.0
        )


def test_training_loop_with_ewc_and_experience_replay_and_transition_export(tmp_path):
    st = rsi_core.RSIState(dim=8, key=random.PRNGKey(7))
    params_before = _state_params(st)

    hist = rsi_core.run_training_loop(
        st,
        random.PRNGKey(99),
        loss_fn=_simple_loss,
        steps=5,
        lr=0.01,
        n_samples=4,
        ewc_lambda=2.5,
        replay_buffer_size=3,
        replay_weight=0.25,
    )

    assert hist["aborted"] is False
    assert len(hist["states"]) == 5
    assert len(hist["ewc_penalty"]) == 5
    assert len(hist["replay_loss"]) == 5
    assert "ewc_fisher_final" in hist
    assert all(np.isfinite(v) and v >= 0.0 for v in hist["ewc_penalty"])
    assert all(np.isfinite(v) for v in hist["replay_loss"])
    assert any(float(jnp.sum(f)) > 0.0 for f in hist["ewc_fisher_final"])

    params_after = _state_params(hist["states"][-1])
    bundle_a = arkhe_chain_bridge.build_transition_bundle(
        proposal_id="rsi-ewc-transition-001",
        params_before=params_before,
        params_after=params_after,
        budget_ratio=0.25,
        forgetting_estimate=0.02,
        target_scope="lifelong_projector.encoder",
        ewc_lambda=2.5,
        replay_buffer_size=3,
        replay_weight=0.25,
        steps=5,
    )
    bundle_b = arkhe_chain_bridge.build_transition_bundle(
        proposal_id="rsi-ewc-transition-001",
        params_before=params_before,
        params_after=params_after,
        budget_ratio=0.25,
        forgetting_estimate=0.02,
        target_scope="lifelong_projector.encoder",
        ewc_lambda=2.5,
        replay_buffer_size=3,
        replay_weight=0.25,
        steps=5,
    )

    assert bundle_a == bundle_b
    assert len(bundle_a.model_hash_before) == 64
    assert len(bundle_a.model_hash_after) == 64
    assert len(bundle_a.bundle_digest) == 64
    assert bundle_a.model_hash_before != bundle_a.model_hash_after
    assert bundle_a.fixed_point_scale == arkhe_chain_bridge.FIXED_POINT_SCALE
    assert bundle_a.delta_norm_fp == int(round(bundle_a.delta_norm * 1_000_000))
    assert bundle_a.budget_ratio_fp == 250_000
    assert bundle_a.forgetting_estimate_fp == 20_000

    out_path = arkhe_chain_bridge.export_transition_bundle(bundle_a, tmp_path / "transition.json")
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["schema"] == "arkhe.continual_transition.v1"
    assert loaded["bundle_digest"] == bundle_a.bundle_digest
    assert loaded["fixed_point"]["delta_norm"] == bundle_a.delta_norm_fp
    assert loaded["continual_learning"]["ewc_lambda"] == 2.5
    assert loaded["continual_learning"]["replay_buffer_size"] == 3
