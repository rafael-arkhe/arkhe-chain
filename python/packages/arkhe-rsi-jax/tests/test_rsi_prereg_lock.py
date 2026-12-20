"""Testes de travamento imutável e fail-closed do contrato RsiPreregProtocol em rsi_core.py."""

from __future__ import annotations

import inspect
from dataclasses import FrozenInstanceError, replace

import jax.numpy as jnp
import numpy as np
import pytest
from arkhe_rsi_jax import arkhe_rsi_v3_3 as v33
from arkhe_rsi_jax import dream_rsi_eval, rsi_core, rsi_evidence
from jax import random

pytestmark = pytest.mark.fast


def _snapshot_state(state: rsi_core.RSIState) -> dict[str, np.ndarray]:
    return {
        "B": np.array(state.B, copy=True),
        "W1": np.array(state.W1, copy=True),
        "b1": np.array(state.b1, copy=True),
        "W2": np.array(state.W2, copy=True),
        "b2": np.array(state.b2, copy=True),
        "Lambda": np.array(state.Lambda, copy=True),
        "I": np.array(state.I, copy=True),
        "J": np.array(state.J, copy=True),
    }


def _assert_state_unchanged(state: rsi_core.RSIState, before: dict[str, np.ndarray]) -> None:
    for field_name, arr in before.items():
        np.testing.assert_array_equal(np.asarray(getattr(state, field_name)), arr)


def _simple_loss(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    return rsi_core.entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)


def test_rsi_core_aborts_without_locked_convergence_protocol() -> None:
    """run_training_loop aborta fail-closed sem protocolo travado, expirado ou com digest adulterado."""
    root = random.PRNGKey(2026)
    k_init, k_train = random.split(root, 2)
    state = rsi_core.RSIState(dim=8, key=k_init)
    before = _snapshot_state(state)

    # 1. Parâmetros soltos de banda de convergência/aborto foram removidos da assinatura.
    sig = inspect.signature(rsi_core.run_training_loop)
    for removed_param in (
        "steps",
        "lr",
        "max_weight_norm",
        "max_spectral_norm",
        "max_1d_rms",
        "max_ece_regression_bps",
    ):
        assert removed_param not in sig.parameters
    assert "prereg_protocol" in sig.parameters

    # 2. Chamada sem prereg_protocol falha fail-closed antes do passo 0 sem mutar estado.
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_missing:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            n_samples=4,
        )
    assert exc_missing.value.reason == "prereg_protocol_missing"
    _assert_state_unchanged(state, before)

    # 3. Chamada com objeto que não é RsiPreregProtocol falha fail-closed.
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_type:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            prereg_protocol={"steps": 4, "lr": 0.02},  # type: ignore[arg-type]
            n_samples=4,
        )
    assert exc_type.value.reason == "prereg_protocol_invalid_type"
    _assert_state_unchanged(state, before)

    # 4. Protocolo sem digest calculado falha fail-closed.
    unlocked = rsi_core.RsiPreregProtocol(steps=4, lr=0.02)
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_no_digest:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            prereg_protocol=unlocked,
            n_samples=4,
        )
    assert exc_no_digest.value.reason == "prereg_protocol_digest_missing"
    _assert_state_unchanged(state, before)

    # 5. Digest adulterado (um nibble alterado) falha fail-closed.
    valid = rsi_core.RsiPreregProtocol.create(steps=4, lr=0.02)
    bad_first = "0" if valid.protocol_digest[0] != "0" else "1"
    tampered_digest = replace(valid, protocol_digest=bad_first + valid.protocol_digest[1:])
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_tampered:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            prereg_protocol=tampered_digest,
            n_samples=4,
        )
    assert exc_tampered.value.reason == "prereg_protocol_digest_mismatch"
    _assert_state_unchanged(state, before)

    # 6. Campo adulterado mantendo digest antigo falha fail-closed.
    tampered_field = replace(valid, max_weight_norm=999.0)
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_field:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            prereg_protocol=tampered_field,
            n_samples=4,
        )
    assert exc_field.value.reason == "prereg_protocol_digest_mismatch"
    _assert_state_unchanged(state, before)

    # 7. Protocolo expirado falha fail-closed antes do passo 0.
    expiring = rsi_core.RsiPreregProtocol.create(
        steps=4,
        lr=0.02,
        expires_at=1_700_000_000,
        now_unix=1_699_999_900,
    )
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc_expired:
        rsi_core.run_training_loop(
            state,
            k_train,
            loss_fn=_simple_loss,
            prereg_protocol=expiring,
            protocol_now_unix=1_700_000_001,
            n_samples=4,
        )
    assert exc_expired.value.reason == "prereg_protocol_expired"
    _assert_state_unchanged(state, before)


@pytest.mark.parametrize("digest_algorithm", ["sha256", "blake3"])
def test_rsi_prereg_protocol_is_immutable_and_records_digest(digest_algorithm: str) -> None:
    """RsiPreregProtocol é congelado (@dataclass(frozen=True)) e registra digest imutável no histórico."""
    protocol = rsi_core.RsiPreregProtocol.create(
        steps=4,
        lr=0.02,
        digest_algorithm=digest_algorithm,
    )
    assert len(protocol.protocol_digest) == 64
    assert protocol.protocol_digest == protocol.compute_digest()

    with pytest.raises(FrozenInstanceError):
        protocol.steps = 99  # type: ignore[misc]

    root = random.PRNGKey(77)
    k_init, k_train, k_eval = random.split(root, 3)
    state = rsi_core.RSIState(dim=8, key=k_init)
    hist = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=_simple_loss,
        prereg_protocol=protocol,
        n_samples=4,
        eval_key=k_eval,
        warmup_steps=0,
    )
    assert hist["aborted"] is False
    assert hist["abort_reason"] is None
    assert hist["abort_details"] is None
    assert hist["prereg_protocol_digest"] == protocol.protocol_digest
    assert hist["prereg_protocol_id"] == protocol.protocol_id
    assert len(hist["S"]) == 4


def test_rsi_core_records_structured_abort_details_on_refutation_rules() -> None:
    """Regras de refutação do protocolo disparam aborto fail-closed com motivo estruturado."""
    root = random.PRNGKey(19)
    k_init, k_train, k_eval = random.split(root, 3)
    state = rsi_core.RSIState(dim=8, key=k_init)

    # 1. Regra entropy_out_of_band (teto de entropia abaixo da entropia observada).
    proto_entropy = rsi_core.RsiPreregProtocol.create(
        steps=5,
        lr=0.02,
        min_entropy=0.0,
        max_entropy=1e-6,
        refutation_rules=("entropy_out_of_band",),
    )
    hist_entropy = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=_simple_loss,
        prereg_protocol=proto_entropy,
        n_samples=4,
        eval_key=k_eval,
        warmup_steps=0,
    )
    assert hist_entropy["aborted"] is True
    assert hist_entropy["abort_reason"] == "prereg_entropy_out_of_band"
    assert hist_entropy["prereg_protocol_digest"] == proto_entropy.protocol_digest
    assert hist_entropy["abort_details"]["rule"] == "entropy_out_of_band"
    assert hist_entropy["abort_details"]["protocol_digest"] == proto_entropy.protocol_digest
    assert hist_entropy["abort_details"]["step"] == 0
    assert len(hist_entropy["S"]) == 1

    # 2. Regra ece_regression_exceeded com janela ACAL.
    def _degrading_cal(_st, step, _hist):
        return rsi_evidence.AcalCalibrationMetrics(
            ece_bps=100 + int(step) * 80,
            brier_ppm=40_000,
            ablation_delta_e6=10_000,
            seed_count=1,
            provenance="in_memory_simulation",
            tau_status="DERIVADO",
        )

    proto_ece = rsi_core.RsiPreregProtocol.create(
        steps=5,
        lr=0.02,
        max_ece_regression_bps=50,
    )
    hist_ece = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=proto_ece,
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=4,
        eval_key=k_eval,
        calibration_evaluator=_degrading_cal,
        calibration_window=1,
    )
    assert hist_ece["aborted"] is True
    assert hist_ece["abort_reason"] == "acal_ece_regression_exceeded"
    assert hist_ece["prereg_protocol_digest"] == proto_ece.protocol_digest
    assert hist_ece["abort_details"]["rule"] == "ece_regression_exceeded"
    assert hist_ece["abort_details"]["max_ece_regression_bps"] == 50

    # 3. Regra non_finite_metric quando a perda retorna NaN.
    def _nan_loss(params, _key, _n_samples, _pert):
        return jnp.nan * jnp.sum(params[0])

    proto_nan = rsi_core.RsiPreregProtocol.create(steps=3, lr=0.02)
    hist_nan = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=_nan_loss,
        prereg_protocol=proto_nan,
        n_samples=4,
        eval_key=k_eval,
    )
    assert hist_nan["aborted"] is True
    assert hist_nan["abort_details"]["rule"] == "non_finite_metric"
    assert hist_nan["abort_details"]["protocol_digest"] == proto_nan.protocol_digest
    assert hist_nan["prereg_protocol_digest"] == proto_nan.protocol_digest


def test_dream_rsi_eval_enforces_locked_prereg_protocol() -> None:
    """dream_rsi_eval valida RsiPreregProtocol fail-closed e grava prereg_protocol_digest no relatório."""
    valid = rsi_core.RsiPreregProtocol.create(
        steps=2,
        lr=0.015,
        max_ece_regression_bps=500,
        protocol_id="arkhe.dream_rsi.prereg.test",
        digest_algorithm="blake3",
    )
    tampered = replace(valid, protocol_digest="f" * 64)
    with pytest.raises(rsi_core.RsiPreregProtocolError) as exc:
        dream_rsi_eval.run_dream_rsi_evaluation(
            seed=7,
            dim=8,
            out_dim=2,
            base_steps=3,
            adapt_steps=2,
            dream_steps=2,
            batch_size=16,
            prereg_protocol=tampered,
            created_at=1_770_000_777,
        )
    assert exc.value.reason == "prereg_protocol_digest_mismatch"

    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=7,
        dim=8,
        out_dim=2,
        base_steps=3,
        adapt_steps=2,
        dream_steps=2,
        batch_size=16,
        prereg_protocol=valid,
        created_at=1_770_000_777,
    )
    assert res["report"]["prereg_protocol_digest"] == valid.protocol_digest
