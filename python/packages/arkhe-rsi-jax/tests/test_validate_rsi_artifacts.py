"""Testes de integracao e fail-closed para RsiReplicationManifest em validate_rsi_artifacts.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from arkhe_rsi_jax import validate_rsi_artifacts as validator


def _valid_sidecar_metadata(
    *,
    dim: int = 8,
    git_commit: str = "a" * 40,
    seed: int = 42,
) -> dict[str, Any]:
    return {
        "seed": seed,
        "seeds": [seed, seed + 1],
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
        "git_commit": git_commit,
        "timestamp_utc": "2026-12-19T00:00:00Z",
        "initial_model_sha256": "1" * 64,
        "harness_sha256": "2" * 64,
        "compute_cost": {
            "estimated_flops": 2.5e7,
            "wall_clock_seconds": 1.75,
        },
        "versions": {
            "python": "3.12.16",
            "jax": "0.12.1",
            "jaxlib": "0.12.1",
            "numpy": "2.2.0",
        },
    }


def _write_real_checkpoint_bundle(
    artifact_dir: Path,
    *,
    meta_override: dict[str, Any] | None = None,
    drop_keys: tuple[str, ...] = (),
    dim: int = 8,
    git_commit: str = "a" * 40,
) -> tuple[Path, Path]:
    rng = np.random.default_rng(42)
    npz_path = artifact_dir / "results3" / "arkhe_rsi_v3_3_sharp_adam_state.npz"
    npz_path.parent.mkdir(parents=True, exist_ok=True)
    np.savez(
        npz_path,
        B=(rng.standard_normal((dim, dim)) * 0.1).astype(np.float32),
        W1=(rng.standard_normal((dim, dim)) * 0.1).astype(np.float32),
        b1=np.zeros((dim,), dtype=np.float32),
        W2=(rng.standard_normal((dim, dim)) * 0.1).astype(np.float32),
        b2=np.zeros((dim,), dtype=np.float32),
        Lambda=(rng.standard_normal((dim,)) * 0.1).astype(np.float32),
        I=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        J=(rng.standard_normal((dim,)) * 0.5).astype(np.float32),
        dim=np.asarray(dim),
    )

    meta = _valid_sidecar_metadata(dim=dim, git_commit=git_commit)
    if meta_override:
        meta.update(copy.deepcopy(meta_override))
    for key in drop_keys:
        meta.pop(key, None)

    meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return npz_path, meta_path


@pytest.mark.fast
@pytest.mark.parametrize(
    ("case_name", "drop_keys", "meta_override", "expected_match"),
    [
        ("missing_initial_model_sha256", ("initial_model_sha256",), None, "initial_model_sha256"),
        ("missing_harness_sha256", ("harness_sha256",), None, "harness_sha256"),
        ("missing_seeds", ("seeds",), None, "seeds"),
        ("empty_seeds", (), {"seeds": []}, "seeds"),
        ("missing_compute_cost", ("compute_cost",), None, "compute_cost"),
        (
            "zero_estimated_flops",
            (),
            {"compute_cost": {"estimated_flops": 0.0, "wall_clock_seconds": 1.0}},
            "estimated_flops",
        ),
        (
            "negative_wall_clock_seconds",
            (),
            {"compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": -0.5}},
            "wall_clock_seconds",
        ),
    ],
)
def test_rejects_rsi_artifact_missing_seed_or_compute_hashes(
    tmp_path: Path,
    case_name: str,
    drop_keys: tuple[str, ...],
    meta_override: dict[str, Any] | None,
    expected_match: str,
) -> None:
    """Valida um bundle real sem hashes de modelo/harness, seeds ou compute_cost e exige ArtifactValidationError."""
    bundle_dir = tmp_path / case_name
    _write_real_checkpoint_bundle(
        bundle_dir,
        drop_keys=drop_keys,
        meta_override=meta_override,
    )

    with pytest.raises(validator.ArtifactValidationError, match=expected_match):
        validator.validate_artifact_bundle(
            bundle_dir,
            expected_commit="a" * 40,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
        )

    assert (
        validator.main(
            [
                "--artifact-dir",
                str(bundle_dir),
                "--expected-commit",
                "a" * 40,
            ]
        )
        == 1
    )


@pytest.mark.fast
def test_rejects_empty_bundle_without_replication_manifest(tmp_path: Path) -> None:
    """Bundle sem checkpoints nem manifesto de replicacao falha fechado."""
    with pytest.raises(validator.ArtifactValidationError, match="RsiReplicationManifest"):
        validator.validate_artifact_bundle(
            tmp_path,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
        )


@pytest.mark.fast
@pytest.mark.parametrize(
    ("bad_override", "expected_match"),
    [
        ({"initial_model_sha256": "not-a-sha256"}, "initial_model_sha256"),
        ({"initial_model_sha256": "A" * 64}, "initial_model_sha256"),
        ({"harness_sha256": "1234"}, "harness_sha256"),
        ({"seeds": [True]}, "seeds"),
        ({"seeds": [99]}, "constar na lista 'seeds'"),
        (
            {"compute_cost": {"estimated_flops": float("nan"), "wall_clock_seconds": 1.0}},
            "estimated_flops",
        ),
        (
            {"compute_cost": {"estimated_flops": 100.0, "wall_clock_seconds": float("inf")}},
            "wall_clock_seconds",
        ),
        (
            {"compute_cost": {"estimated_flops": True, "wall_clock_seconds": 1.0}},
            "estimated_flops",
        ),
    ],
)
def test_rejects_malformed_replication_fields(
    tmp_path: Path,
    bad_override: dict[str, Any],
    expected_match: str,
) -> None:
    """Rejeita hashes malformados, seeds invalidas e metricas de custo nao finitas ou booleanas."""
    npz_path, _ = _write_real_checkpoint_bundle(tmp_path, meta_override=bad_override)
    with pytest.raises(validator.ArtifactValidationError, match=expected_match):
        validator.validate_checkpoint_and_sidecar(npz_path, expected_commit="a" * 40)


@pytest.mark.fast
def test_write_manifest_persists_canonical_rsi_replication_manifest_sorted(tmp_path: Path) -> None:
    """write_manifest persiste RsiReplicationManifest canonico com ordenacao deterministica de chaves."""
    commit = "b" * 40
    _write_real_checkpoint_bundle(tmp_path, git_commit=commit)

    summary = validator.validate_artifact_bundle(
        tmp_path,
        expected_commit=commit,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
    )
    assert summary["schema_version"] == validator.REPLICATION_MANIFEST_SCHEMA_VERSION
    assert summary["initial_model_sha256"] == "1" * 64
    assert summary["harness_sha256"] == "2" * 64
    assert summary["seeds"] == [42, 43]
    assert summary["compute_cost"] == {
        "estimated_flops": 2.5e7,
        "wall_clock_seconds": 1.75,
    }

    manifest_path = tmp_path / "manifest.json"
    out_path = validator.write_manifest(tmp_path, manifest_path, summary)
    assert out_path == manifest_path
    raw_text = manifest_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)

    # Ordenacao deterministica de chaves no arquivo persistido
    assert raw_text == json.dumps(parsed, indent=2, sort_keys=True) + "\n"
    assert list(parsed.keys()) == sorted(parsed.keys())
    assert list(parsed["compute_cost"].keys()) == ["estimated_flops", "wall_clock_seconds"]
    assert list(parsed["files_sha256"].keys()) == sorted(parsed["files_sha256"].keys())
    assert "results3/arkhe_rsi_v3_3_sharp_adam_state.npz" in parsed["files_sha256"]
    assert "results3/arkhe_rsi_v3_3_sharp_adam_state_metadata.json" in parsed["files_sha256"]

    # Round-trip estrito via RsiReplicationManifest
    roundtrip = validator.validate_replication_manifest(parsed, source=str(manifest_path))
    assert roundtrip.initial_model_sha256 == "1" * 64
    assert roundtrip.harness_sha256 == "2" * 64
    assert roundtrip.seeds == (42, 43)
    assert roundtrip.compute_cost == validator.ComputeCost(
        estimated_flops=2.5e7,
        wall_clock_seconds=1.75,
    )


@pytest.mark.fast
def test_cli_succeeds_and_writes_manifest_for_valid_bundle(tmp_path: Path) -> None:
    """CLI retorna 0 e grava RsiReplicationManifest valido para bundle completo."""
    commit = "c" * 40
    _write_real_checkpoint_bundle(tmp_path, git_commit=commit)
    manifest_out = tmp_path / "manifest.json"

    rc = validator.main(
        [
            "--artifact-dir",
            str(tmp_path),
            "--expected-commit",
            commit,
            "--write-manifest",
            str(manifest_out),
        ]
    )
    assert rc == 0
    assert manifest_out.is_file()
    loaded = json.loads(manifest_out.read_text(encoding="utf-8"))
    manifest = validator.RsiReplicationManifest.from_mapping(loaded, source=str(manifest_out))
    assert manifest.schema_version == validator.REPLICATION_MANIFEST_SCHEMA_VERSION
    assert manifest.git_commit == commit
    assert manifest.seeds == (42, 43)


@pytest.mark.fast
def test_required_meta_keys_replaced_by_rsi_replication_manifest() -> None:
    """Garante substituicao do conjunto parcial REQUIRED_META_KEYS pelo schema canonico."""
    assert not hasattr(validator, "REQUIRED_META_KEYS")
    assert hasattr(validator, "RsiReplicationManifest")
    assert hasattr(validator, "validate_replication_manifest")
