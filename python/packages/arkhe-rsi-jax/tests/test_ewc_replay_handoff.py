"""Testes dos hooks opcionais de EWC/replay em rsi_core.py e metadados EWC em arkhe_chain_handoff.py."""

from __future__ import annotations

import math
from pathlib import Path

import jax
import jax.numpy as jnp
import pytest
from arkhe_rsi_jax import arkhe_chain_handoff, rsi_core
from jax import random

pytestmark = pytest.mark.fast


def _simple_loss(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    rho = rsi_core.density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return -rsi_core.entropy_from_ensemble(
        Lambda, B, W1, b1, W2, b2, key, n_samples, pert
    ) + 0.05 * jnp.sum(rho * rho)


def _simple_replay_loss(params, replay_buf, _key):
    B, W1, b1, W2, b2, _Lambda = params
    acc = jnp.array(0.0, dtype=jnp.float32)
    for sample_i, sample_j in replay_buf:
        mem = rsi_core.membrane(sample_i, sample_j, B, W1, b1, W2, b2)
        acc = acc + jnp.mean(mem * mem)
    return acc / float(len(replay_buf))


def test_ewc_and_experience_replay_hooks_execute_and_constrain_drift() -> None:
    """Verifica que EWC + experience replay executam em run_training_loop e contêm desvio de pesos."""
    key = random.PRNGKey(42)
    k_init, k_free, k_ewc = random.split(key, 3)
    state = rsi_core.RSIState(dim=8, key=k_init)
    ref_params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)
    fisher_ones = jax.tree_util.tree_map(jnp.ones_like, ref_params)

    protocol = rsi_core.RsiPreregProtocol.create(steps=6, lr=0.05)
    hist_free = rsi_core.run_training_loop(
        state,
        k_free,
        loss_fn=_simple_loss,
        prereg_protocol=protocol,
        n_samples=8,
        warmup_steps=0,
    )
    assert not hist_free["aborted"]
    assert hist_free["prereg_protocol_digest"] == protocol.protocol_digest
    assert "ewc_metadata" not in hist_free

    hist_ewc = rsi_core.run_training_loop(
        state,
        k_ewc,
        loss_fn=_simple_loss,
        prereg_protocol=protocol,
        n_samples=8,
        warmup_steps=0,
        ewc_lambda=25.0,
        ewc_reference_params=ref_params,
        ewc_fisher_diag=fisher_ones,
        replay_buffer=[(state.I, state.J)],
        replay_loss_fn=_simple_replay_loss,
        replay_weight=0.5,
        replay_capacity=4,
    )
    assert not hist_ewc["aborted"]
    assert len(hist_ewc["ewc_penalty"]) == 6
    assert len(hist_ewc["replay_loss"]) == 6
    assert all(math.isfinite(x) and x >= 0.0 for x in hist_ewc["ewc_penalty"])
    assert all(math.isfinite(x) and x >= 0.0 for x in hist_ewc["replay_loss"])
    assert len(hist_ewc["replay_buffer"]) == 4

    meta = hist_ewc["ewc_metadata"]
    assert meta["ewc_active"] is True
    assert meta["replay_active"] is True
    assert meta["ewc_lambda"] == 25.0
    assert meta["replay_weight"] == 0.5
    assert meta["replay_buffer_size"] == 4
    assert meta["replay_capacity"] == 4
    assert meta["fisher_trace"] > 0.0
    assert meta["parameter_delta_l2"] >= 0.0

    # Com penalidade EWC forte, o desvio L2 em relação à referência é menor do que sem EWC.
    free_final = hist_free["states"][-1]
    free_params = (
        free_final.B,
        free_final.W1,
        free_final.b1,
        free_final.W2,
        free_final.b2,
        free_final.Lambda,
    )
    free_delta = float(
        jnp.sqrt(
            sum(
                float(jnp.sum((p - r) * (p - r)))
                for p, r in zip(
                    jax.tree_util.tree_leaves(free_params),
                    jax.tree_util.tree_leaves(ref_params),
                )
            )
        )
    )
    assert meta["parameter_delta_l2"] < free_delta


def test_handoff_exports_and_validates_ewc_metadata(tmp_path: Path) -> None:
    """Verifica exportação JSON canônica e validação de WorkerExecutionRecord com ewc_metadata."""
    key = random.PRNGKey(7)
    k_init, k_train = random.split(key)
    state = rsi_core.RSIState(dim=8, key=k_init)
    ref_params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)
    fisher_ones = jax.tree_util.tree_map(jnp.ones_like, ref_params)

    protocol = rsi_core.RsiPreregProtocol.create(steps=4, lr=0.02)
    hist = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=_simple_loss,
        prereg_protocol=protocol,
        n_samples=8,
        warmup_steps=0,
        ewc_lambda=10.0,
        ewc_reference_params=ref_params,
        ewc_fisher_diag=fisher_ones,
        replay_capacity=3,
    )
    final_st = hist["states"][-1]

    baseline_ref = arkhe_chain_handoff.compute_checkpoint_digest({"W1": state.W1, "W2": state.W2})
    candidate_ref = arkhe_chain_handoff.compute_checkpoint_digest(
        {"W1": final_st.W1, "W2": final_st.W2}
    )
    rollback_ref = arkhe_chain_handoff.compute_rollback_checkpoint_digest(
        {"W1": state.W1, "W2": state.W2}
    )
    evaluation_ref = arkhe_chain_handoff.compute_ewc_metadata_digest(hist["ewc_metadata"])

    record = arkhe_chain_handoff.build_worker_execution_record(
        baseline_ref=baseline_ref,
        candidate_ref=candidate_ref,
        evaluation_ref=evaluation_ref,
        rollback_ref=rollback_ref,
        ewc_metadata=hist["ewc_metadata"],
    )

    assert record["ewc_metadata"] == hist["ewc_metadata"]
    assert record["ewc_metadata_digest"] == evaluation_ref

    out_file = arkhe_chain_handoff.write_worker_execution_record(
        tmp_path / "handoff_ewc.json", record
    )
    reloaded = arkhe_chain_handoff.load_and_validate_worker_execution_record(out_file)
    assert reloaded["ewc_metadata_digest"] == evaluation_ref
    assert reloaded["ewc_metadata"]["ewc_active"] is True

    # Adulterar ewc_metadata sem recalcular digest deve falhar na validação.
    tampered = dict(reloaded)
    tampered["ewc_metadata"] = dict(reloaded["ewc_metadata"], ewc_lambda=999.0)
    with pytest.raises(arkhe_chain_handoff.HandoffValidationError):
        arkhe_chain_handoff.validate_worker_execution_record(tampered)

    # Valores negativos ou não finitos em ewc_metadata devem ser rejeitados.
    bad_meta = dict(hist["ewc_metadata"], ewc_lambda=-1.0)
    with pytest.raises(arkhe_chain_handoff.HandoffValidationError):
        arkhe_chain_handoff.validate_ewc_metadata(bad_meta)
