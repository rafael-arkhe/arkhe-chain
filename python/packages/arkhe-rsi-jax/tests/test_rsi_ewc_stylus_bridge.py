"""Testes de EWC + experience replay em `rsi_core.py` e ponte JSON em ponto fixo para o contrato Stylus."""

from __future__ import annotations

import json
from pathlib import Path

import jax.numpy as jnp
import pytest
from arkhe_rsi_jax.rsi_core import (
    EWCConfig,
    ReplayBufferConfig,
    RSIState,
    compute_diagonal_fisher,
    run_training_loop,
)
from jax import random

STYLUS_CRATE_DIR = (
    Path(__file__).resolve().parents[3]
    / "arkhe-chain"
    / "contracts"
    / "agievm"
    / "stylus-metacognitive-gate"
)


def _toy_loss(params, key, n_samples, pert):
    """Perda suave determinística para validar EWC, experience replay e quantização Stylus."""
    B, W1, b1, W2, b2, Lambda = params
    noise = random.normal(key, B.shape) * pert
    return (
        0.5 * jnp.mean((B + noise) ** 2)
        + 0.1 * jnp.mean(W1**2)
        + 0.1 * jnp.mean(b1**2)
        + 0.1 * jnp.mean(W2**2)
        + 0.1 * jnp.mean(b2**2)
        + 0.05 * jnp.mean((Lambda - 1.0) ** 2)
    )


def test_run_training_loop_with_optional_ewc_and_experience_replay():
    key = random.PRNGKey(42)
    key, init_key, fisher_key, train_key = random.split(key, 4)
    state0 = RSIState(dim=4, key=init_key)
    params0 = (state0.B, state0.W1, state0.b1, state0.W2, state0.b2, state0.Lambda)

    fisher_keys = list(random.split(fisher_key, 3))
    fisher0 = compute_diagonal_fisher(
        params0,
        fisher_keys,
        loss_fn=_toy_loss,
        n_samples=4,
        pert=0.05,
    )
    assert len(fisher0) == len(params0)
    assert all(bool(jnp.all(jnp.isfinite(f))) for f in fisher0)

    ewc_cfg = EWCConfig(
        enabled=True,
        ewc_lambda=8.0,
        fisher_ema_decay=0.85,
        anchor_params=params0,
        fisher_diag=fisher0,
    )
    replay_cfg = ReplayBufferConfig(
        enabled=True,
        capacity=8,
        batch_size=2,
        replay_weight=0.25,
    )

    hist = run_training_loop(
        state0,
        train_key,
        loss_fn=_toy_loss,
        steps=5,
        lr=0.02,
        n_samples=4,
        pert=0.05,
        warmup_steps=1,
        ewc_config=ewc_cfg,
        replay_config=replay_cfg,
    )

    assert hist["aborted"] is False
    assert len(hist["states"]) == 5
    assert len(hist["ewc_penalty"]) == 5
    assert len(hist["replay_loss"]) == 5
    assert hist["replay_buffer_size"] == [1, 2, 3, 4, 5]
    assert "fisher_diag" in hist
    assert "anchor_params" in hist


def test_jax_ewc_transition_exports_valid_stylus_proposal_json_and_passes_rust_gate(tmp_path):
    from arkhe_rsi_jax.arkhe_chain_bridge import (
        STYLUS_FIXED_SCALE,
        build_stylus_gate_proposal,
        export_stylus_proposal_json,
        recompute_stylus_l2_delta_fp,
        verify_stylus_proposal_with_rust,
    )

    key = random.PRNGKey(7)
    key, init_key, train_key = random.split(key, 3)
    state_before = RSIState(dim=4, key=init_key)

    hist = run_training_loop(
        state_before,
        train_key,
        loss_fn=_toy_loss,
        steps=3,
        lr=0.01,
        n_samples=4,
        pert=0.02,
        warmup_steps=1,
        ewc_config=EWCConfig(enabled=True, ewc_lambda=5.0),
        replay_config=ReplayBufferConfig(enabled=True, capacity=8, batch_size=2, replay_weight=0.2),
    )
    assert hist["aborted"] is False
    state_after = hist["states"][-1]

    signing_seed = bytes([0x33] * 32)
    proposal = build_stylus_gate_proposal(
        state_before=state_before,
        state_after=state_after,
        proposal_id="jax-ewc-proposal-001",
        model_id_after="jax-ewc-model-v2",
        target_model_address="0x3333333333333333333333333333333333333333",
        target_scope="lifelong_projector.encoder",
        budget_ratio=0.20,
        forgetting_estimate=0.01,
        nonce=1,
        signing_key=signing_seed,
    )

    assert proposal.declared_delta_norm_fp == recompute_stylus_l2_delta_fp(
        proposal.weights_before_fp,
        proposal.weights_after_fp,
    )
    assert proposal.declared_delta_norm_fp <= 5 * STYLUS_FIXED_SCALE

    out_file = export_stylus_proposal_json(proposal, tmp_path / "jax_stylus_proposal.json")
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["target_scope"] == "lifelong_projector.encoder"
    assert len(loaded["weights_before_fp"]) == len(loaded["weights_after_fp"])

    if not (STYLUS_CRATE_DIR / "Cargo.toml").is_file():
        pytest.skip("Crate Stylus do repositório irmão arkhe-chain não encontrado")

    verify_stylus_proposal_with_rust(proposal, STYLUS_CRATE_DIR)
