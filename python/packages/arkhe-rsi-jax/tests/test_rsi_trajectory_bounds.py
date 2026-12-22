"""Automated tests for RSI step-size control, held-out loss evaluation, and trajectory bounds."""

from __future__ import annotations

import json

import numpy as np
import pytest
from arkhe_rsi_jax import agi_params, rsi_evidence
from arkhe_rsi_jax import arkhe_rsi_v3_1 as v31
from arkhe_rsi_jax import arkhe_rsi_v3_3 as v33
from arkhe_rsi_jax import validate_rsi_artifacts as validator
from jax import random


def _build_bundle(
    mod,
    state,
    hist,
    *,
    mode: str,
    dim: int,
    n_samples: int,
    seed: int,
    extensions_digest: str | None = None,
) -> dict:
    root_key = random.PRNGKey(seed)
    _, _, _, _, k_nostr = random.split(root_key, 5)
    privkey = rsi_evidence.generate_nostr_private_key_hex()
    nostr_ev = mod.prepare_nostr_event(
        hist["states"][-1],
        k_nostr,
        n_samples,
        mode=mode,
        private_key_hex=privkey,
    )
    return rsi_evidence.build_evidence_bundle(
        initial_state=state,
        hist=hist,
        script_version=mod.SCRIPT_VERSION,
        mode=mode,
        optimizer="adam",
        dim=dim,
        n_samples=n_samples,
        seed=seed,
        nostr_event=nostr_ev,
        nostr_private_key_hex=privkey,
        extensions_digest=extensions_digest,
    )


@pytest.mark.parametrize("mod", [pytest.param(v31, id="v3_1"), pytest.param(v33, id="v3_3")])
def test_high_dim_sharp_early_steps_respect_purity_perturbation_tolerance(mod):
    """Early sharp-mode steps in dim=127, ensemble=64 must keep |delta_purity| <= 0.25."""
    seed = 42
    dim = 127
    n_samples = 64
    steps = 8

    root_key = random.PRNGKey(seed)
    k_init, k_train, k_eval, _, _ = random.split(root_key, 5)
    state = mod.RSIState(dim=dim, key=k_init)
    hist = mod.train(
        state,
        k_train,
        steps=steps,
        lr=mod.DEFAULT_LR,
        mode="sharp",
        optimizer="adam",
        n_samples=n_samples,
        eval_key=k_eval,
    )

    assert hist["aborted"] is False, f"Unexpected abort: {hist['abort_reason']}"
    assert len(hist["P"]) == steps

    purity_deltas = np.abs(np.diff(np.asarray(hist["P"], dtype=np.float64)))
    assert np.all(purity_deltas <= agi_params.PERTURBATION_TOLERANCE), (
        f"Purity perturbation exceeded {agi_params.PERTURBATION_TOLERANCE}: "
        f"max={float(np.max(purity_deltas)):.6f}"
    )
    assert hist["S"][-1] < hist["S"][0]
    assert hist["P"][-1] > hist["P"][0]

    bundle = _build_bundle(mod, state, hist, mode="sharp", dim=dim, n_samples=n_samples, seed=seed)
    rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys=[bundle["nostr_event"]["pubkey"]],
    )
    compliance = validator.validate_evidence_trajectory_bounds(bundle)
    assert compliance["compliant"] is True
    assert compliance["observed"]["max_purity_perturbation"] <= agi_params.PERTURBATION_TOLERANCE
    assert compliance["observed"]["max_loss_delta"] <= agi_params.MAX_STEP_DELTA


@pytest.mark.fast
@pytest.mark.parametrize("mod", [pytest.param(v31, id="v3_1"), pytest.param(v33, id="v3_3")])
def test_explore_small_ensemble_respects_convergence_bounds(mod):
    """20-step explore runs with dim=16, ensemble=8 must pass ConvergenceBounds.default()."""
    seed = 42
    dim = 16
    n_samples = 8
    steps = 20

    root_key = random.PRNGKey(seed)
    k_init, k_train, k_eval, _, _ = random.split(root_key, 5)
    state = mod.RSIState(dim=dim, key=k_init)
    hist = mod.train(
        state,
        k_train,
        steps=steps,
        lr=mod.DEFAULT_LR,
        mode="explore",
        optimizer="adam",
        n_samples=n_samples,
        eval_key=k_eval,
    )

    assert hist["aborted"] is False, f"Unexpected abort: {hist['abort_reason']}"
    assert len(hist["loss"]) == steps

    # hist["loss"] must match held-out eval_key metrics (aligned with S / P)
    if mod is v31:
        assert np.allclose(hist["loss"], -np.asarray(hist["S"]), atol=1e-5)
    else:
        assert np.allclose(hist["loss"], np.asarray(hist["P"]), atol=1e-5)

    bundle = _build_bundle(
        mod, state, hist, mode="explore", dim=dim, n_samples=n_samples, seed=seed
    )
    rsi_evidence.validate_evidence_bundle(
        bundle,
        trusted_pubkeys=[bundle["nostr_event"]["pubkey"]],
    )
    compliance = validator.validate_evidence_trajectory_bounds(bundle)
    assert compliance["compliant"] is True
    assert compliance["observed"]["max_loss_delta"] <= agi_params.MAX_STEP_DELTA
    assert compliance["observed"]["max_purity_perturbation"] <= agi_params.PERTURBATION_TOLERANCE


@pytest.mark.fast
def test_validate_rsi_artifacts_rejects_artificial_trajectory_regressions(tmp_path):
    """validate_rsi_artifacts.py must fail when perturbation_tolerance or max_loss_delta_fp is violated."""
    seed = 42
    root_key = random.PRNGKey(seed)
    k_init, k_train, k_eval, _, _ = random.split(root_key, 5)
    state = v31.RSIState(dim=16, key=k_init)
    hist = v31.train(
        state,
        k_train,
        steps=4,
        lr=v31.DEFAULT_LR,
        mode="sharp",
        optimizer="adam",
        n_samples=8,
        eval_key=k_eval,
    )
    bundle = _build_bundle(v31, state, hist, mode="sharp", dim=16, n_samples=8, seed=seed)

    # 1. Artificial purity jump > perturbation_tolerance (0.25)
    bad_purity = json.loads(json.dumps(bundle))
    bad_purity["steps"][0]["payload"]["purity_e6"] = 100_000
    bad_purity["steps"][1]["payload"]["purity_e6"] = 450_000  # |delta_purity| = 0.35 > 0.25
    with pytest.raises(validator.ArtifactValidationError, match="perturbation_tolerance em purity"):
        validator.validate_evidence_trajectory_bounds(bad_purity, source_label="synthetic_purity")

    # 2. Artificial loss delta > max_step_delta (0.10)
    bad_loss = json.loads(json.dumps(bundle))
    bad_loss["steps"][1]["payload"]["loss_delta_e6"] = 150_000  # 0.15 > 0.10
    with pytest.raises(validator.ArtifactValidationError, match="max_step_delta"):
        validator.validate_evidence_trajectory_bounds(bad_loss, source_label="synthetic_loss")

    # 3. CLI validate_rsi_artifacts.py returns non-zero on invalid bundle in artifact_dir/evidence/
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True)
    (ev_dir / "bad_purity.json").write_text(json.dumps(bad_purity), encoding="utf-8")
    assert validator.main(["--artifact-dir", str(tmp_path)]) == 1


@pytest.mark.fast
def test_validate_rsi_artifacts_cli_validates_real_evidence_bundle_with_trusted_pubkey(tmp_path):
    """CLI de validate_rsi_artifacts valida bundle real sem monkeypatch com --trusted-pubkey e falha fechado sem chave ou revogada."""
    seed = 42
    dim = 16
    n_samples = 8
    root_key = random.PRNGKey(seed)
    k_init, k_train, k_eval, _, _ = random.split(root_key, 5)
    state = v31.RSIState(dim=dim, key=k_init)
    hist = v31.train(
        state,
        k_train,
        steps=4,
        lr=v31.DEFAULT_LR,
        mode="sharp",
        optimizer="adam",
        n_samples=n_samples,
        eval_key=k_eval,
    )

    alignment_metrics, coupled_trajectory = rsi_evidence.derive_alignment_and_coupled_trajectory(
        hist, mode="sharp"
    )
    extensions = rsi_evidence.build_extensions_attachment(
        alignment_metrics=alignment_metrics,
        coupled_trajectory=coupled_trajectory,
    )
    ext_digest = rsi_evidence.compute_extensions_digest(extensions)
    bundle = _build_bundle(
        v31,
        state,
        hist,
        mode="sharp",
        dim=dim,
        n_samples=n_samples,
        seed=seed,
        extensions_digest=ext_digest,
    )

    ev_path = tmp_path / "evidence" / "real_v31_sharp.json"
    rsi_evidence.write_evidence_bundle(ev_path, bundle)
    rsi_evidence.write_extensions_attachment(
        rsi_evidence.default_extensions_path(ev_path),
        extensions,
    )
    (tmp_path / "replication_manifest.json").write_text(
        json.dumps(
            {
                "initial_model_sha256": "a" * 64,
                "harness_sha256": "b" * 64,
                "seeds": [seed],
                "compute_cost": {
                    "estimated_flops": 1.0e6,
                    "wall_clock_seconds": 0.25,
                },
            }
        ),
        encoding="utf-8",
    )

    pubkey = bundle["nostr_event"]["pubkey"]
    other_pubkey = rsi_evidence.bip340_pubkey_from_seckey(
        rsi_evidence.generate_nostr_private_key_hex()
    )
    assert other_pubkey != pubkey

    # 1. Sucesso com --trusted-pubkey explícita (única e repetível)
    assert validator.main(["--artifact-dir", str(tmp_path), "--trusted-pubkey", pubkey]) == 0
    assert (
        validator.main(
            [
                "--artifact-dir",
                str(tmp_path),
                "--trusted-pubkey",
                other_pubkey,
                "--trusted-pubkey",
                pubkey,
            ]
        )
        == 0
    )

    # 2. Fail-closed quando --trusted-pubkey é omitida
    assert validator.main(["--artifact-dir", str(tmp_path)]) == 1

    # 3. Rejeição quando a chave confiável não corresponde ao assinante
    assert validator.main(["--artifact-dir", str(tmp_path), "--trusted-pubkey", other_pubkey]) == 1

    # 4. Rejeição quando a chave confiável também está em --revoked-pubkey
    assert (
        validator.main(
            [
                "--artifact-dir",
                str(tmp_path),
                "--trusted-pubkey",
                pubkey,
                "--revoked-pubkey",
                pubkey,
            ]
        )
        == 1
    )
