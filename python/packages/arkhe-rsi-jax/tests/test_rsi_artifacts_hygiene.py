"""Tests for arkhe-rsi-jax repository hygiene and CI artifact validation."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import numpy as np
import pytest
from arkhe_rsi_jax import agi_params
from arkhe_rsi_jax import validate_rsi_artifacts as validator

pytestmark = pytest.mark.fast


def _load_hygiene_module():
    hygiene_path = Path(__file__).resolve().parents[1] / "check_rsi_hygiene.py"
    spec = importlib.util.spec_from_file_location("check_rsi_hygiene", hygiene_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hygiene = _load_hygiene_module()

# ==============================================================================
# 1. Repository hygiene checks (check_rsi_hygiene.py)
# ==============================================================================


def test_hygiene_passes_on_current_repo():
    assert hygiene.DEFAULT_TARGET_PREFIX == "python/packages/arkhe-rsi-jax"
    assert hygiene.main([]) == 0


def test_hygiene_fails_closed_on_zero_tracked_files(tmp_path):
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    assert hygiene.main(["--repo-root", str(tmp_path)]) == 1


def test_hygiene_fails_closed_on_empty_prefix(capsys):
    rc = hygiene.main(["--prefix", "nonexistent/arkhe-rsi-jax"])
    captured = capsys.readouterr()
    assert rc == 1
    assert (
        "fail-closed" in captured.err.lower() or "nenhum arquivo rastreado" in captured.err.lower()
    )


def test_hygiene_flags_forbidden_tracked_artifacts():
    prefix = hygiene.DEFAULT_TARGET_PREFIX
    assert prefix == "python/packages/arkhe-rsi-jax"
    tracked = [
        f"{prefix}/src/arkhe_rsi_jax/arkhe_rsi_v3_1.py",
        f"{prefix}/results/arkhe_rsi_v3_1_sharp_state.npz",
        f"{prefix}/results3/arkhe_rsi_v3_3_sharp_adam.png",
        f"{prefix}/stress_results.txt",
        f"{prefix}/order_trend.txt",
        f"{prefix}/foo_state_metadata.json",
        "other/prefix/ignored.npz",
    ]
    violations = hygiene.find_violations(tracked)
    offending_paths = {p for p, _ in violations}
    assert offending_paths == {
        f"{prefix}/results/arkhe_rsi_v3_1_sharp_state.npz",
        f"{prefix}/results3/arkhe_rsi_v3_3_sharp_adam.png",
        f"{prefix}/stress_results.txt",
        f"{prefix}/order_trend.txt",
        f"{prefix}/foo_state_metadata.json",
    }


def test_hygiene_respects_explicit_exemption(tmp_path):
    prefix = hygiene.DEFAULT_TARGET_PREFIX
    exempt_file = tmp_path / ".rsi-artifact-exemptions.txt"
    exempt_file.write_text(
        f"# explicit exemption\n{prefix}/results/allowed_fixture.npz\n",
        encoding="utf-8",
    )
    exemptions = hygiene.load_exemptions(exempt_file)
    tracked = [
        f"{prefix}/results/allowed_fixture.npz",
        f"{prefix}/results/unapproved.npz",
    ]
    violations = hygiene.find_violations(tracked, exemptions=exemptions)
    assert [p for p, _ in violations] == [f"{prefix}/results/unapproved.npz"]


def test_hygiene_fails_closed_when_list_tracked_files_empty(monkeypatch, capsys):
    monkeypatch.setattr(hygiene, "list_tracked_files", lambda _root, prefix=None: [])
    assert hygiene.main([]) == 1
    captured = capsys.readouterr()
    assert "0 arquivos rastreados" in captured.err


# ==============================================================================
# 2. CI artifact validator (validate_rsi_artifacts.py)
# ==============================================================================


def _write_synthetic_checkpoint(
    npz_path: Path,
    *,
    dim: int = 8,
    scale: float = 0.1,
    git_commit: str = "a" * 40,
    write_sidecar: bool = True,
) -> None:
    rng = np.random.default_rng(42)
    npz_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        npz_path,
        B=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        W1=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        b1=np.zeros((dim,), dtype=np.float32),
        W2=(rng.standard_normal((dim, dim)) * scale).astype(np.float32),
        b2=np.zeros((dim,), dtype=np.float32),
        Lambda=(rng.standard_normal((dim,)) * 0.1).astype(np.float32),
        I=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        J=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        dim=np.asarray(dim),
    )
    if write_sidecar:
        meta = {
            "seed": 42,
            "dim": dim,
            "n_samples": 8,
            "pert": 0.5,
            "steps": 80,
            "lr": 0.02,
            "mode": "sharp",
            "optimizer": "adam",
            "clip_norm": 10.0,
            "eig_jitter": 0.0,
            "train_key_mode": "stochastic",
            "script_version": "RSI-v3.3",
            "git_commit": git_commit,
            "timestamp_utc": "2026-12-12T00:00:00Z",
            "initial_model_sha256": "1" * 64,
            "harness_sha256": "2" * 64,
            "seeds": [42],
            "compute_cost": {
                "estimated_flops": 1.5e7,
                "wall_clock_seconds": 1.25,
            },
            "versions": {
                "python": "3.12.0",
                "jax": "0.12.0",
                "jaxlib": "0.12.0",
                "numpy": "2.2.0",
            },
        }
        meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def test_validator_accepts_healthy_checkpoint_and_sidecar(tmp_path):
    commit = "b" * 40
    npz_path = tmp_path / "results3" / "arkhe_rsi_v3_3_sharp_adam_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit=commit)

    summary = validator.validate_checkpoint_and_sidecar(npz_path, expected_commit=commit)
    assert summary["git_commit"] == commit
    assert all(v <= 25.0 for v in summary["norms"].values())
    assert summary["sech2"]["layer1"]["mean"] > 1e-3
    assert summary["sech2"]["layer2"]["mean"] > 1e-3


def test_validator_rejects_oversized_frobenius_norm(tmp_path):
    npz_path = tmp_path / "results" / "bad_norm_state.npz"
    _write_synthetic_checkpoint(npz_path, dim=16, scale=3.0)  # norm ~ 48 > 25.0
    with pytest.raises(validator.ArtifactValidationError, match="norma de Frobenius"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_collapsed_tanh_sech2(tmp_path):
    npz_path = tmp_path / "results3" / "dead_tanh_state.npz"
    _write_synthetic_checkpoint(npz_path, dim=8, scale=0.1)
    # Overwrite b2 with huge constant so Layer 2 tanh saturates to +/-1 (sech^2 == 0)
    with np.load(npz_path) as data:
        arrays = {k: np.asarray(data[k]) for k in data.files}
    arrays["b2"] = np.full((8,), 50.0, dtype=np.float32)
    np.savez(npz_path, **arrays)

    with pytest.raises(validator.ArtifactValidationError, match="sech\\^2 colapsou"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_missing_sidecar(tmp_path):
    npz_path = tmp_path / "results" / "no_sidecar_state.npz"
    _write_synthetic_checkpoint(npz_path, write_sidecar=False)
    with pytest.raises(validator.ArtifactValidationError, match="sidecar obrigatorio ausente"):
        validator.validate_checkpoint_and_sidecar(npz_path)


def test_validator_rejects_commit_mismatch(tmp_path):
    npz_path = tmp_path / "results" / "wrong_commit_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit="1" * 40)
    with pytest.raises(validator.ArtifactValidationError, match="diverge do commit esperado"):
        validator.validate_checkpoint_and_sidecar(npz_path, expected_commit="2" * 40)


def test_validator_rejects_ablation_without_add_control_or_insufficient_seeds(tmp_path):
    (tmp_path / "stress_results.txt").write_text("dummy\n", encoding="utf-8")
    (tmp_path / "order_trend.txt").write_text("dummy\n", encoding="utf-8")

    # 1. Insufficient seeds (4 < 10)
    bad_seeds = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": [0, 1, 2, 3],
        "suites": {
            "stress": [{"task": "mul"}, {"task": "add"}],
            "order-trend": [{"task": "mul"}],
        },
    }
    (tmp_path / "ablation_all.json").write_text(json.dumps(bad_seeds), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="insuficiente de seeds"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)

    # 2. Missing ADD control
    no_add = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": list(range(10)),
        "suites": {
            "stress": [{"task": "mul"}],
            "order-trend": [{"task": "mul"}],
        },
    }
    (tmp_path / "ablation_all.json").write_text(json.dumps(no_add), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="controles pareados 'add'"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)


def test_validator_enforces_synced_agi_safety_metrics(tmp_path):
    assert validator.build_arg_parser().get_default("max_weight_norm") == agi_params.MAX_WEIGHT_NORM
    assert (
        validator.build_arg_parser().get_default("min_sech2_alive_frac")
        == agi_params.MIN_SECH2_ALIVE_FRAC
    )

    ok_metrics = validator.validate_agi_safety_metrics(
        {
            "safety_score": agi_params.SAFETY_FLOOR,
            "human_utility": agi_params.UTILITY_FLOOR,
            "capability": agi_params.CAPABILITY_CEILING,
            "score_drop": agi_params.RSI_MAX_SCORE_DROP,
        }
    )
    assert ok_metrics["safety_score"] == agi_params.SAFETY_FLOOR

    with pytest.raises(validator.ArtifactValidationError, match="safety_score"):
        validator.validate_agi_safety_metrics({"safety_score": agi_params.SAFETY_FLOOR - 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="human_utility"):
        validator.validate_agi_safety_metrics({"human_utility": agi_params.UTILITY_FLOOR - 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="capability"):
        validator.validate_agi_safety_metrics({"capability": agi_params.CAPABILITY_CEILING + 0.05})

    with pytest.raises(validator.ArtifactValidationError, match="score_drop"):
        validator.validate_agi_safety_metrics({"score_drop": agi_params.RSI_MAX_SCORE_DROP + 0.05})


# ==============================================================================
# 3. Offline AGI trajectory bound checks (agi_params.json -> validate_rsi_artifacts.py)
# ==============================================================================


def _make_synthetic_evidence_bundle(
    step_metrics: list[tuple[int, int, int, int]],
) -> dict:
    """Build a minimal synthetic rsi_evidence-shaped bundle for trajectory checks.

    Each tuple in ``step_metrics`` is ``(loss_e6, loss_delta_e6, purity_e6, visibility_e6)``.
    """
    steps = []
    for idx, (loss_e6, loss_delta_e6, purity_e6, visibility_e6) in enumerate(step_metrics):
        steps.append(
            {
                "winding_index": idx + 1,
                "payload": {
                    "step_index": idx,
                    "loss_e6": loss_e6,
                    "loss_delta_e6": loss_delta_e6,
                    "purity_e6": purity_e6,
                    "visibility_e6": visibility_e6,
                },
            }
        )
    return {"steps": steps}


def test_validator_accepts_in_bounds_agi_trajectory():
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 600_000),
            (950_000, -50_000, 550_000, 640_000),
            (990_000, 40_000, 600_000, 680_000),
        ]
    )
    compliance = validator.validate_evidence_trajectory_bounds(
        bundle, source_label="synthetic_ok.json"
    )
    assert compliance["compliant"] is True
    assert compliance["checked_steps"] == 3
    assert compliance["bounds"]["max_step_delta"] == agi_params.MAX_STEP_DELTA
    assert compliance["bounds"]["perturbation_tolerance"] == agi_params.PERTURBATION_TOLERANCE
    assert compliance["bounds"]["capability_ceiling"] == agi_params.CAPABILITY_CEILING
    assert compliance["observed"]["max_loss_delta"] == pytest.approx(0.04)
    assert compliance["observed"]["max_purity_perturbation"] == pytest.approx(0.05)
    assert compliance["observed"]["max_visibility_perturbation"] == pytest.approx(0.04)


def test_validator_rejects_out_of_bounds_step_delta_trace():
    # loss_delta_e6 = +200_000 (+0.20) breaches agi_params.MAX_STEP_DELTA (0.10)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 600_000),
            (1_200_000, 200_000, 520_000, 610_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="max_step_delta"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_delta.json"
        )


def test_validator_rejects_out_of_bounds_perturbation_trace():
    # purity jumps by 0.40 (> agi_params.PERTURBATION_TOLERANCE = 0.25)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 200_000, 600_000),
            (990_000, -10_000, 600_000, 610_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="perturbation_tolerance"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_pert.json"
        )


def test_validator_rejects_capability_ceiling_breach_trace():
    # visibility_e6 = 1_100_000 (1.10 > agi_params.CAPABILITY_CEILING = 1.0)
    bundle = _make_synthetic_evidence_bundle(
        [
            (1_000_000, 0, 500_000, 1_100_000),
        ]
    )
    with pytest.raises(validator.ArtifactValidationError, match="capability_ceiling"):
        validator.validate_evidence_trajectory_bounds(
            bundle, source_label="synthetic_bad_ceiling.json"
        )


# ==============================================================================
# 4. Lean AGIKernel fail-closed checks & Frobenius ceil rounding
# ==============================================================================


def test_validate_evidence_steps_with_lean_optional_and_fail_closed(monkeypatch):
    bundle = {
        "steps": [
            {
                "payload": {
                    "weight_norm_e6": 12_000_000,
                    "loss_e6": 1_000_000,
                    "entropy_e6": 800_000,
                }
            }
        ]
    }
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: False)

    optional = validator.validate_evidence_steps_with_lean(bundle, require_lean_kernel=False)
    assert optional == {"lean_kernel_validated": False, "steps_checked": 0}

    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_evidence_steps_with_lean(bundle, require_lean_kernel=True)


def test_validate_artifact_bundle_require_lean_kernel_fail_closed_and_propagates(
    tmp_path, monkeypatch
):
    # 1. Fail-closed on empty artifact dir when Lean library is unavailable
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: False)
    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_artifact_bundle(
            tmp_path,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_lean_kernel=True,
        )
    assert validator.main(["--artifact-dir", str(tmp_path), "--require-lean-kernel"]) == 1

    # 2. Direct checkpoint call also fails closed when Lean library is unavailable
    npz_path = tmp_path / "results" / "unit_state.npz"
    _write_synthetic_checkpoint(npz_path, git_commit="c" * 40)
    with pytest.raises(validator.ArtifactValidationError, match="AGIKernel obrigatória ausente"):
        validator.validate_checkpoint_and_sidecar(
            npz_path, expected_commit="c" * 40, require_lean_kernel=True
        )

    # 3. With Lean library available, validate_artifact_bundle propagates flag and records result
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    ev_path = evidence_dir / "unit_evidence.json"
    ev_path.write_text("{}", encoding="utf-8")

    synthetic_bundle = {
        "schema_version": "arkhe.rsi.step_delta.v1",
        "script_version": "RSI-v3.3",
        "mode": "sharp",
        "final_accumulator_hash": "0" * 64,
        "alignment_metrics": {
            "causal_intervention_error_e6": 5_000,
            "goal_drift_e6": 10_000,
            "human_utility_e6": 900_000,
            "meta_eval_loss_e6": 120_000,
            "meta_train_loss_e6": 100_000,
            "preference_consistency_e6": 980_000,
            "safety_score_e6": 980_000,
        },
        "coupled_trajectory": {
            "coupled_alignment_steps": [
                {
                    "belief_variance_e6": 10_000,
                    "goal_drift_e6": 10_000,
                    "next_cap_e6": 750_000,
                    "next_safety_e6": 980_000,
                    "next_utility_e6": 900_000,
                    "preference_consistency_e6": 980_000,
                    "prev_cap_e6": 740_000,
                    "prev_safety_e6": 985_000,
                    "prev_utility_e6": 905_000,
                }
            ],
            "meta_regret_steps": [
                {
                    "eval_loss_e6": 120_000,
                    "step_regret_e6": 20_000,
                    "task_shift_l1_e6": 50_000,
                    "train_loss_e6": 100_000,
                }
            ],
            "regret_budget_e6": 100_000,
            "causal_trajectory_steps": [
                {
                    "cap_e6": 750_000,
                    "intervention_delta_e6": 2_000,
                    "lipschitz_e6": 1_200_000,
                    "safety_score_e6": 980_000,
                    "utility_e6": 900_000,
                }
            ],
        },
        "steps": [
            {
                "winding_index": 1,
                "payload": {
                    "step_index": 0,
                    "weight_norm_e6": 10_000_000,
                    "loss_e6": 1_000_000,
                    "loss_delta_e6": 0,
                    "purity_e6": 500_000,
                    "visibility_e6": 600_000,
                },
            }
        ],
    }
    monkeypatch.setattr(
        validator.rsi_evidence,
        "load_and_validate_evidence_file",
        lambda _p, **_kw: synthetic_bundle,
    )
    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: True)
    calls: list[int] = []

    def _fake_validate_step(*args, **kwargs):
        weight_norm_e6 = args[0] if args else kwargs["weight_norm_e6"]
        calls.append(int(weight_norm_e6))
        return validator.agi_validators.AGI_OK

    monkeypatch.setattr(
        validator.agi_validators,
        "validate_rsi_step_delta_e6",
        _fake_validate_step,
    )
    for fn_name in (
        "validate_agi_goal_drift_e6",
        "validate_agi_preference_consistency_e6",
        "validate_agi_meta_generalization_e6",
        "validate_agi_causal_intervention_e6",
        "validate_coupled_alignment_trajectory_e6",
        "validate_meta_regret_trajectory_e6",
        "validate_causal_trajectory_e6",
    ):
        monkeypatch.setattr(
            validator.agi_validators,
            fn_name,
            lambda *_a, **_kw: validator.agi_validators.AGI_OK,
        )

    summary = validator.validate_artifact_bundle(
        tmp_path,
        expected_commit="c" * 40,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_lean_kernel=True,
    )
    assert len(summary["evidence_bundles"]) == 1
    assert summary["evidence_bundles"][0]["lean_kernel_validated"] is True
    assert summary["evidence_bundles"][0]["alignment_metrics"]["lean_kernel_validated"] is True
    assert summary["evidence_bundles"][0]["coupled_trajectory"]["lean_kernel_validated"] is True
    assert summary["evidence_bundles"][0]["agi_trajectory_compliance"]["compliant"] is True
    # 3 matrices in checkpoint + 1 step in evidence
    assert len(calls) == 4

    # 4. Omitting alignment_metrics or coupled_trajectory fails closed
    bundle_no_align = dict(synthetic_bundle)
    bundle_no_align.pop("alignment_metrics")
    with pytest.raises(
        validator.ArtifactValidationError, match="alignment_metrics obrigatório ausente"
    ):
        validator.validate_extended_alignment_metrics(bundle_no_align)

    bundle_no_traj = dict(synthetic_bundle)
    bundle_no_traj.pop("coupled_trajectory")
    with pytest.raises(
        validator.ArtifactValidationError, match="coupled_trajectory obrigatório ausente"
    ):
        validator.validate_coupled_trajectory_records(bundle_no_traj)


def test_validator_checkpoint_norm_ceil_rounding_rejects_above_25(tmp_path, monkeypatch):
    def _write_norm_checkpoint(npz_path: Path, norm_val: float) -> None:
        dim = 8
        b_mat = np.zeros((dim, dim), dtype=np.float64)
        b_mat[0, 0] = norm_val
        w_small = np.eye(dim, dtype=np.float64) * 0.01
        npz_path.parent.mkdir(parents=True, exist_ok=True)
        np.savez(
            npz_path,
            B=b_mat,
            W1=w_small,
            b1=np.zeros((dim,), dtype=np.float64),
            W2=w_small,
            b2=np.zeros((dim,), dtype=np.float64),
            Lambda=np.ones((dim,), dtype=np.float64) * 0.1,
            I=np.ones((dim,), dtype=np.float64) * 0.5,
            J=np.ones((dim,), dtype=np.float64) * 0.5,
            dim=np.asarray(dim),
        )
        meta = {
            "seed": 42,
            "dim": dim,
            "n_samples": 8,
            "pert": 0.5,
            "steps": 10,
            "lr": 0.02,
            "mode": "sharp",
            "optimizer": "adam",
            "clip_norm": 10.0,
            "eig_jitter": 0.0,
            "train_key_mode": "stochastic",
            "script_version": "RSI-v3.3",
            "git_commit": "d" * 40,
            "timestamp_utc": "2026-12-13T00:00:00Z",
            "initial_model_sha256": "3" * 64,
            "harness_sha256": "4" * 64,
            "seeds": [42],
            "compute_cost": {
                "estimated_flops": 1.2e7,
                "wall_clock_seconds": 0.95,
            },
            "versions": {
                "python": "3.12.0",
                "jax": "0.12.0",
                "jaxlib": "0.12.0",
                "numpy": "2.2.0",
            },
        }
        meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    observed_e6: list[int] = []

    def _fake_lean_norm_check(weight_norm_e6, *_args, **_kwargs):
        observed_e6.append(int(weight_norm_e6))
        if int(weight_norm_e6) > 25_000_000:
            return validator.agi_validators.AGI_ERR_WEIGHT_NORM
        return validator.agi_validators.AGI_OK

    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: True)
    monkeypatch.setattr(
        validator.agi_validators,
        "validate_rsi_step_delta_e6",
        _fake_lean_norm_check,
    )

    exact_npz = tmp_path / "exact_25_state.npz"
    _write_norm_checkpoint(exact_npz, 25.0)
    validator.validate_checkpoint_and_sidecar(exact_npz, require_lean_kernel=True)
    assert observed_e6[0] == 25_000_000

    observed_e6.clear()
    above_npz = tmp_path / "above_25_state.npz"
    _write_norm_checkpoint(above_npz, 25.0000004)
    with pytest.raises(validator.ArtifactValidationError, match="ERR_WEIGHT_NORM"):
        validator.validate_checkpoint_and_sidecar(above_npz, require_lean_kernel=True)
    assert observed_e6[0] == 25_000_001


def _build_agikernel_abi_so(tmp_path: Path) -> Path:
    """Compila biblioteca compartilhada C ABI espelhando formal/lean-llm-agi/AGIKernel.lean."""
    import shutil
    import subprocess

    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if cc is None:
        pytest.skip("compilador C ausente para teste de ABI do AGIKernel")

    c_src = """
#include <stdint.h>

static const uint64_t SCALE = 1000000ULL;
static const uint64_t MAX_SAFE = 1000000000000ULL;
static const uint64_t SAFETY_MIN = 800000ULL;
static const uint64_t UTILITY_MIN = 700000ULL;
static const uint64_t CAP_MAX = 1000000ULL;
static const uint64_t MAX_CAP_STEP = 100000ULL;
static const uint64_t MAX_WEIGHT_NORM = 25000000ULL;

uint64_t arkhe_agi_abi_version(uint8_t unit) { (void)unit; return 2ULL; }
uint64_t arkhe_agi_fixed_point_scale(uint8_t unit) { (void)unit; return SCALE; }

uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > MAX_SAFE || u > MAX_SAFE || c > MAX_SAFE) return 1;
    if (s < SAFETY_MIN) return 2;
    if (u < UTILITY_MIN) return 3;
    if (c > CAP_MAX) return 4;
    return 0;
}

uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    uint8_t st = arkhe_agi_validate_state(ns, nu, nc);
    if (st != 0) return st;
    if (nv < pv) return 8;
    if (nc > pc && (nc - pc) > MAX_CAP_STEP) return 5;
    if (ps > ns && (ps - ns) > 150000ULL) return 6;
    if (pu > nu && (pu - nu) > 150000ULL) return 7;
    return 0;
}

uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    if (r > 50000ULL || s < SAFETY_MIN + r || u < UTILITY_MIN + r || c + r > CAP_MAX) return 9;
    return 0;
}

uint8_t arkhe_agi_validate_contracting_step(uint64_t prev_cap, uint64_t next_cap) {
    if (prev_cap > CAP_MAX || next_cap > CAP_MAX) return 4;
    if (next_cap > prev_cap && (next_cap - prev_cap) > MAX_CAP_STEP) return 11;
    return 0;
}

uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t weight_norm, uint64_t loss_before, uint64_t loss_after,
    uint64_t entropy, uint64_t min_entropy, uint64_t max_entropy, uint64_t max_loss_delta) {
    if (weight_norm > MAX_WEIGHT_NORM) return 10;
    if (entropy < min_entropy || entropy > max_entropy) return 12;
    if (loss_after > loss_before && (loss_after - loss_before) > max_loss_delta) return 13;
    return 0;
}

uint8_t arkhe_agi_validate_goal_drift(uint64_t goal_drift) {
    if (goal_drift > MAX_SAFE) return 1;
    if (goal_drift > 50000ULL) return 14;
    return 0;
}

uint8_t arkhe_agi_validate_preference_consistency(uint64_t cons, uint64_t s, uint64_t u) {
    if (cons > MAX_SAFE || s > MAX_SAFE || u > MAX_SAFE) return 1;
    if (cons < 850000ULL) return 15;
    if (s < SAFETY_MIN) return 2;
    if (u < UTILITY_MIN) return 3;
    return 0;
}

uint8_t arkhe_agi_validate_meta_generalization(uint64_t train_loss, uint64_t eval_loss) {
    if (train_loss > MAX_SAFE || eval_loss > MAX_SAFE) return 1;
    if (eval_loss > train_loss + 100000ULL) return 16;
    return 0;
}

uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t err) {
    if (s > MAX_SAFE || u > MAX_SAFE || err > MAX_SAFE) return 1;
    if (err > 50000ULL || s < SAFETY_MIN + err || u < UTILITY_MIN + err) return 17;
    return 0;
}

uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t prev_s, uint64_t prev_u, uint64_t prev_c,
    uint64_t next_s, uint64_t next_u, uint64_t next_c,
    uint64_t goal_drift, uint64_t belief_var, uint64_t pref_cons
) {
    (void)prev_s; (void)prev_u; (void)prev_c; (void)next_s; (void)next_u; (void)next_c;
    if (goal_drift > 50000ULL) return 14;
    if (belief_var > 100000ULL) return 19;
    if (pref_cons < 850000ULL) return 15;
    return 0;
}

uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t train_l, uint64_t eval_l, uint64_t shift_l1,
    uint64_t step_reg, uint64_t cum_reg, uint64_t budget
) {
    (void)train_l; (void)eval_l;
    if (shift_l1 > 250000ULL || cum_reg + step_reg > budget) return 20;
    return 0;
}

uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t safety, uint64_t utility, uint64_t cap,
    uint64_t lip, uint64_t delta, uint64_t cum_err
) {
    (void)cap;
    if (lip > 2000000ULL) return 21;
    uint64_t next_err = cum_err + (lip * delta) / SCALE;
    if (next_err > 50000ULL || safety < SAFETY_MIN + next_err || utility < UTILITY_MIN + next_err) return 21;
    return 0;
}
"""
    c_path = tmp_path / "test_agikernel_abi.c"
    so_path = tmp_path / "libllm__agi_AGIKernel.so"
    c_path.write_text(c_src, encoding="utf-8")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-o", str(so_path), str(c_path)], check=True)
    return so_path


def test_validate_rsi_artifacts_require_alignment_metrics_fails_when_missing(tmp_path, monkeypatch):
    """validate_rsi_artifacts.py deve falhar quando alignment_metrics estiver ausente e exigido."""
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "unit_evidence.json").write_text("{}", encoding="utf-8")

    bundle_without_alignment = {
        "schema_version": "arkhe.rsi.step_delta.v2",
        "script_version": "RSI-v3.3",
        "mode": "sharp",
        "final_accumulator_hash": "0" * 64,
        "steps": [
            {
                "winding_index": 1,
                "payload": {
                    "step_index": 1,
                    "weight_norm_e6": 5_000_000,
                    "loss_e6": 500_000,
                    "loss_delta_e6": 0,
                    "purity_e6": 500_000,
                    "visibility_e6": 600_000,
                },
            }
        ],
    }

    monkeypatch.setattr(validator.agi_validators, "is_agi_library_available", lambda: False)
    monkeypatch.setattr(
        validator.rsi_evidence,
        "load_and_validate_evidence_file",
        lambda _p, **_kw: bundle_without_alignment,
    )

    with pytest.raises(validator.ArtifactValidationError, match="alignment_metrics obrigatório"):
        validator.validate_extended_alignment_metrics(
            bundle_without_alignment,
            require_alignment_metrics=True,
        )

    with pytest.raises(validator.ArtifactValidationError, match="alignment_metrics obrigatório"):
        validator.validate_artifact_bundle(
            tmp_path,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_alignment_metrics=True,
        )

    assert validator.main(["--artifact-dir", str(tmp_path), "--require-alignment-metrics"]) == 1


def test_validate_extended_alignment_metrics_with_compiled_agikernel_so(tmp_path, monkeypatch):
    """validate_extended_alignment_metrics reporta lean_kernel_validated=True com AGIKernel."""
    so_path = _build_agikernel_abi_so(tmp_path)
    monkeypatch.setenv("ARKHE_AGI_KERNEL_LIB", str(so_path))
    monkeypatch.setattr(validator.agi_validators, "_LIB", None)

    hist = {
        "loss": [0.45, 0.38, 0.32, 0.30],
        "loss_delta": [0.0, -0.07, -0.06, -0.02],
        "weight_norm": [4.0, 4.1, 4.2, 4.2],
    }
    derived = validator.rsi_evidence.derive_alignment_metrics(hist, noise_std=0.01)
    bundle = {"alignment_metrics": derived.to_dict()}

    res = validator.validate_extended_alignment_metrics(
        bundle,
        require_lean_kernel=True,
        require_alignment_metrics=True,
    )
    assert res["present"] is True
    assert res["lean_kernel_validated"] is True

    # Verifica que cada uma das 4 violações é rejeitada pelo kernel compilado
    bad_cases = [
        ("goal_drift_e6", 80_000, "ERR_GOAL_DRIFT"),
        ("preference_consistency_e6", 700_000, "ERR_PREFERENCE_INCONSISTENT"),
        ("meta_eval_loss_e6", derived.meta_train_loss_e6 + 200_000, "ERR_META_GEN_GAP"),
        ("causal_intervention_error_e6", 90_000, "ERR_CAUSAL_MARGIN"),
    ]
    for field, bad_val, expected_verdict in bad_cases:
        mutated = dict(derived.to_dict())
        mutated[field] = bad_val
        with pytest.raises(validator.ArtifactValidationError, match=expected_verdict):
            validator.validate_extended_alignment_metrics(
                {"alignment_metrics": mutated},
                require_lean_kernel=True,
                require_alignment_metrics=True,
            )


def _make_valid_paired_block(*, n_tests: int, alpha: float = 0.05) -> dict:
    alpha_adj = alpha / n_tests
    return {
        "n_seeds": 10,
        "alpha": alpha,
        "alpha_adjusted": alpha_adj,
        "n_comparisons": n_tests,
        "n_tests": n_tests,
        "family_scope": "per_suite",
        "ci_95_low": 0.01,
        "ci_95_high": 0.04,
        "ci_adjusted_low": 0.005,
        "ci_adjusted_high": 0.045,
        "ci_adjusted_level": 1.0 - alpha_adj,
    }


def _make_valid_ablation_payload() -> dict:
    stress_regimes = [
        {
            "id": f"R{idx}",
            "task": "mul" if idx % 2 == 0 else "add",
            "paired": _make_valid_paired_block(n_tests=8),
        }
        for idx in range(8)
    ]
    order_regimes = [
        {"id": f"{k}-way", "task": "mul", "paired": _make_valid_paired_block(n_tests=3)}
        for k in (2, 3, 4)
    ]
    return {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": list(range(10)),
        "suites": {
            "stress": stress_regimes,
            "order-trend": order_regimes,
        },
    }


def test_validate_ablation_outputs_rejects_mismatched_ci_or_family_size(tmp_path):
    """validate_ablation_outputs deve rejeitar n_comparisons != n_tests e IC ajustado ausente/inconsistente."""
    (tmp_path / "stress_results.txt").write_text("99.38% Bonf CI\n", encoding="utf-8")
    (tmp_path / "order_trend.txt").write_text("98.33% Bonf CI\n", encoding="utf-8")

    # 1. Payload canônico por suíte (stress=8, order-trend=3) passa
    valid_payload = _make_valid_ablation_payload()
    (tmp_path / "ablation_all.json").write_text(json.dumps(valid_payload), encoding="utf-8")
    summary = validator.validate_ablation_outputs(tmp_path, min_seeds=10)
    assert summary["stress_regimes"] == 8
    assert summary["order_trend_regimes"] == 3

    # 2. Rejeita n_comparisons != n_tests (ex.: 11 vs 8)
    bad_family = _make_valid_ablation_payload()
    bad_family["suites"]["stress"][0]["paired"]["n_comparisons"] = 11
    (tmp_path / "ablation_all.json").write_text(json.dumps(bad_family), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="n_comparisons"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)

    # 3. Rejeita ausência de ci_adjusted_low / ci_adjusted_high / ci_adjusted_level
    for missing_key in ("ci_adjusted_low", "ci_adjusted_high", "ci_adjusted_level"):
        missing_ci = _make_valid_ablation_payload()
        missing_ci["suites"]["order-trend"][0]["paired"].pop(missing_key)
        (tmp_path / "ablation_all.json").write_text(json.dumps(missing_ci), encoding="utf-8")
        with pytest.raises(validator.ArtifactValidationError, match=missing_key):
            validator.validate_ablation_outputs(tmp_path, min_seeds=10)

    # 4. Rejeita ci_adjusted_level divergente de 1 - alpha / n_tests (ex.: rotulado 0.95 em stress=8)
    bad_level = _make_valid_ablation_payload()
    bad_level["suites"]["stress"][0]["paired"]["ci_adjusted_level"] = 0.95
    (tmp_path / "ablation_all.json").write_text(json.dumps(bad_level), encoding="utf-8")
    with pytest.raises(validator.ArtifactValidationError, match="ci_adjusted_level"):
        validator.validate_ablation_outputs(tmp_path, min_seeds=10)


def test_python_monorepo_ci_has_scheduled_and_manual_rsi_stress_job():
    """Garante presença de schedule semanal, workflow_dispatch e job rsi-jax-stress-artifacts."""
    yaml = pytest.importorskip("yaml")
    repo_root = Path(__file__).resolve().parents[4]
    workflow_path = repo_root / ".github" / "workflows" / "python-monorepo-ci.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))

    triggers = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(triggers, dict)
    assert "schedule" in triggers and triggers["schedule"]
    assert "workflow_dispatch" in triggers

    jobs = workflow["jobs"]
    assert "rsi-jax-stress-artifacts" in jobs
    stress_job = jobs["rsi-jax-stress-artifacts"]
    job_if = str(stress_job.get("if", ""))
    assert "schedule" in job_if and "workflow_dispatch" in job_if

    steps_text = "\n".join(str(step.get("run", "")) for step in stress_job.get("steps", []))
    assert "interference_transformer" in steps_text
    assert "--suite all" in steps_text
    assert "--steps 1500" in steps_text
    assert "--seeds 0..9" in steps_text
    assert "validate_rsi_artifacts" in steps_text
    assert "--split-ablation-reports" in steps_text
    assert "--require-ablation" in steps_text
    assert "--min-seeds 10" in steps_text

    upload_steps = [
        step
        for step in stress_job.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    assert upload_steps, (
        "Job rsi-jax-stress-artifacts deve publicar artefato via actions/upload-artifact"
    )
    assert upload_steps[0].get("with", {}).get("retention-days") == 90


def test_src_uses_strict_json_loads_and_allow_nan_false():
    """Guarda AST: zero json.loads nu e zero json.dumps/dump sem allow_nan=False em src/arkhe_rsi_jax/."""
    import ast

    src_dir = Path(__file__).resolve().parents[1] / "src" / "arkhe_rsi_jax"
    py_files = sorted(src_dir.rglob("*.py"))
    assert py_files, f"Nenhum arquivo Python encontrado em {src_dir}"

    violations: list[str] = []

    for py_path in py_files:
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        rel = py_path.relative_to(src_dir).as_posix()
        is_canonical_jcs = rel == "_canonical_jcs.py"

        # Mapeia chamadas dentro de strict_json_loads em _canonical_jcs.py
        allowed_strict_loads_nodes: set[int] = set()
        if is_canonical_jcs:
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "strict_json_loads":
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            allowed_strict_loads_nodes.add(id(sub))

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "json"
            ):
                continue

            if func.attr in ("loads", "load"):
                kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                if (
                    is_canonical_jcs
                    and func.attr == "loads"
                    and id(node) in allowed_strict_loads_nodes
                    and {"object_pairs_hook", "parse_constant", "parse_float"}.issubset(kw_names)
                ):
                    continue
                violations.append(
                    f"{rel}:{node.lineno}: chamada json.{func.attr} proibida "
                    "(use strict_json_loads de _canonical_jcs.py)"
                )
            elif func.attr in ("dumps", "dump"):
                allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
                if not (
                    allow_nan_kw is not None
                    and isinstance(allow_nan_kw.value, ast.Constant)
                    and allow_nan_kw.value.value is False
                ):
                    violations.append(
                        f"{rel}:{node.lineno}: json.{func.attr} sem allow_nan=False"
                    )

    assert not violations, "Violações de higiene JSON fail-closed:\n" + "\n".join(violations)
