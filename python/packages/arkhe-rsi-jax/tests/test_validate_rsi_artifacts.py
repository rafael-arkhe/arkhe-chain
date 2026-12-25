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


@pytest.mark.fast
def test_ci_stress_workflow_enforces_neural_stability_and_acal_implies_conformal_shift(
    tmp_path: Path,
) -> None:
    """Falha imediatamente se o CI omitir --require-neural-stability ou se require_acal_calibration nao exigir conformal_shift."""
    from arkhe_rsi_jax import dream_rsi_eval, rsi_evidence

    repo_root = Path(__file__).resolve().parents[4]
    workflow_path = repo_root / ".github" / "workflows" / "python-monorepo-ci.yml"
    assert workflow_path.is_file(), f"Workflow ausente: {workflow_path}"

    workflow_text = workflow_path.read_text(encoding="utf-8")
    job_marker = "  rsi-jax-stress-artifacts:"
    assert job_marker in workflow_text, "Job 'rsi-jax-stress-artifacts' ausente no workflow"
    job_section = workflow_text.split(job_marker, maxsplit=1)[1]

    step_marker = "- name: Validate ablation artifacts and generate SHA-256 manifest"
    assert step_marker in job_section, (
        "Step 'Validate ablation artifacts and generate SHA-256 manifest' ausente em rsi-jax-stress-artifacts"
    )
    step_section = job_section.split(step_marker, maxsplit=1)[1].split(
        "\n      - name:", maxsplit=1
    )[0]
    assert "--require-neural-stability" in step_section, (
        "Step de validacao em rsi-jax-stress-artifacts deve passar --require-neural-stability (fail-closed A19-A22)"
    )

    # Verifica acoplamento fail-closed: require_acal_calibration=True exige conformal_shift
    privkey_hex = "44" * 32
    pubkey_hex = rsi_evidence.bip340_pubkey_from_seckey(privkey_hex)
    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=8,
        out_dim=2,
        base_steps=4,
        adapt_steps=3,
        dream_steps=2,
        nostr_private_key_hex=privkey_hex,
        created_at=1770000950,
        max_ece_regression_bps=10_000,
    )

    ext_without_conformal = copy.deepcopy(res["extensions"])
    assert "acal_calibration" in ext_without_conformal
    ext_without_conformal["acal_calibration"].pop("conformal_shift", None)
    assert "conformal_shift" not in ext_without_conformal["acal_calibration"]

    new_ext_digest = rsi_evidence.compute_extensions_digest(ext_without_conformal)
    bundle = copy.deepcopy(res["evidence_bundle"])
    content = rsi_evidence.parse_nostr_content(bundle["nostr_event"])
    tags = [t for t in bundle["nostr_event"]["tags"] if not (t and t[0] == "ext_digest")]
    tags.append(["ext_digest", new_ext_digest])
    bundle["nostr_event"] = rsi_evidence.sign_nostr_event(
        content,
        privkey_hex,
        created_at=bundle["nostr_event"]["created_at"],
        kind=bundle["nostr_event"]["kind"],
        tags=tags,
        aux_rand=b"\x07" * 32,
    )

    artifact_dir = tmp_path / "acal_without_conformal"
    ev_path = artifact_dir / "evidence" / "dream_rsi.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, bundle)
    rsi_evidence.write_extensions_attachment(ext_path, ext_without_conformal)

    with pytest.raises(
        validator.ArtifactValidationError,
        match="REJECTED_COVERAGE_EROSION",
    ):
        validator.validate_artifact_bundle(
            artifact_dir,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_acal_calibration=True,
            trusted_pubkeys=[pubkey_hex],
            replication_manifest={
                "initial_model_sha256": "1" * 64,
                "harness_sha256": "2" * 64,
                "seeds": [42],
                "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
            },
        )


def _write_ablation_bundle(
    artifact_dir: Path,
    *,
    neural_stability_summary: dict[str, Any],
) -> Path:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "stress_results.txt").write_text("99.38% Bonf CI\n", encoding="utf-8")
    (artifact_dir / "order_trend.txt").write_text("98.33% Bonf CI\n", encoding="utf-8")

    def _paired(n_tests: int) -> dict[str, Any]:
        alpha = 0.05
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

    payload = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": list(range(10)),
        "suites": {
            "stress": [
                {
                    "id": f"R{idx}",
                    "task": "mul" if idx % 2 == 0 else "add",
                    "paired": _paired(8),
                }
                for idx in range(8)
            ],
            "order-trend": [
                {"id": f"{k}-way", "task": "mul", "paired": _paired(3)} for k in (2, 3, 4)
            ],
        },
        "neural_stability_summary": neural_stability_summary,
    }
    json_path = artifact_dir / "ablation_all.json"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return json_path


@pytest.mark.fast
def test_validate_ablation_outputs_enforces_f01_nfc_jcs_and_closed_neural_stability_schema(
    tmp_path: Path,
) -> None:
    """Teste consumidor fail-closed (F0.1 / F0-I03): NFC/JCS, -0.0->0, chaves fechadas e placeholders."""
    from arkhe_rsi_jax import rsi_provenance

    diag = rsi_provenance.TransformerStabilityDiagnostics.from_metrics(
        max_raw_grad_norm=0.0,
        max_clipped_grad_norm=0.0,
        non_finite_count=0,
        min_attention_entropy=1.2,
        max_abs_pre_softmax_logit=3.0,
        max_attn_vjp_norm=1.5,
        max_membrane_vjp_norm=1.2,
        max_vjp_attn_to_membrane_ratio=1.25,
        seq_len=10,
    )
    nfc_summary = rsi_provenance.build_neural_stability_summary(
        diag,
        property_id="arkhe.rsi.estabilidade.caf\u00e9.v1",
        assumptions=("avalia\u00e7\u00e3o_deterministica_jax",),
    )

    # 1. NFD equivalente e -0.0 devem preservar o mesmo digest JCS (UTF-8 -> NFC -> JCS)
    nfd_summary = copy.deepcopy(nfc_summary)
    nfd_summary["property_id"] = "arkhe.rsi.estabilidade.cafe\u0301.v1"
    nfd_summary["assumptions"] = ["avaliac\u0327a\u0303o_deterministica_jax"]
    nfd_summary["metrics"]["max_raw_grad_norm"] = -0.0
    nfd_dir = tmp_path / "nfd_neg_zero"
    _write_ablation_bundle(nfd_dir, neural_stability_summary=nfd_summary)
    validated = validator.validate_ablation_outputs(
        nfd_dir,
        min_seeds=10,
        require_neural_stability=True,
    )
    assert validated["neural_stability_verified"] is True
    assert validated["neural_stability_summary"]["artifact_hash"] == nfc_summary["artifact_hash"]

    # 2. Chave extra não tipada no topo de neural_stability_summary deve falhar fechado
    extra_top = copy.deepcopy(nfc_summary)
    extra_top["untyped_extra_placeholder"] = "TBD"
    extra_top_dir = tmp_path / "extra_top_key"
    _write_ablation_bundle(extra_top_dir, neural_stability_summary=extra_top)
    with pytest.raises(validator.ArtifactValidationError, match="untyped_extra_placeholder"):
        validator.validate_ablation_outputs(
            extra_top_dir,
            min_seeds=10,
            require_neural_stability=True,
        )

    # 3. Chave extra não tipada em metrics deve falhar fechado (mesmo com hash recalculado)
    extra_metric = copy.deepcopy(nfc_summary)
    extra_metric["metrics"]["untyped_metric"] = 123
    extra_metric["artifact_hash"] = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id=extra_metric["property_id"],
        assumptions=extra_metric["assumptions"],
        verifier_version=extra_metric["verifier_version"],
        metrics=extra_metric["metrics"],
        thresholds=extra_metric["thresholds"],
    )
    extra_metric_dir = tmp_path / "extra_metric_key"
    _write_ablation_bundle(extra_metric_dir, neural_stability_summary=extra_metric)
    with pytest.raises(validator.ArtifactValidationError, match="untyped_metric"):
        validator.validate_ablation_outputs(
            extra_metric_dir,
            min_seeds=10,
            require_neural_stability=True,
        )

    # 4. Chave extra não tipada em thresholds deve falhar fechado
    extra_threshold = copy.deepcopy(nfc_summary)
    extra_threshold["thresholds"]["untyped_threshold"] = 999.0
    extra_threshold["artifact_hash"] = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id=extra_threshold["property_id"],
        assumptions=extra_threshold["assumptions"],
        verifier_version=extra_threshold["verifier_version"],
        metrics=extra_threshold["metrics"],
        thresholds=extra_threshold["thresholds"],
    )
    extra_threshold_dir = tmp_path / "extra_threshold_key"
    _write_ablation_bundle(extra_threshold_dir, neural_stability_summary=extra_threshold)
    with pytest.raises(validator.ArtifactValidationError, match="untyped_threshold"):
        validator.validate_ablation_outputs(
            extra_threshold_dir,
            min_seeds=10,
            require_neural_stability=True,
        )

    # 5. Valores placeholder em campos de texto (property_id / assumptions / verifier_version) devem falhar fechado
    for bad_field, bad_val in (
        ("property_id", "TBD"),
        ("assumptions", ["TODO"]),
        ("verifier_version", "N/A"),
        ("property_id", "arkhe.rsi.placeholder.v1"),
    ):
        placeholder_summary = copy.deepcopy(nfc_summary)
        placeholder_summary[bad_field] = bad_val
        placeholder_summary["artifact_hash"] = (
            rsi_provenance.compute_neural_stability_artifact_hash(
                property_id=placeholder_summary["property_id"],
                assumptions=placeholder_summary["assumptions"],
                verifier_version=placeholder_summary["verifier_version"],
                metrics=placeholder_summary["metrics"],
                thresholds=placeholder_summary["thresholds"],
            )
        )
        p_dir = tmp_path / f"placeholder_{bad_field}_{str(bad_val).replace('/', '_')}"
        _write_ablation_bundle(p_dir, neural_stability_summary=placeholder_summary)
        with pytest.raises(validator.ArtifactValidationError, match="placeholder"):
            validator.validate_ablation_outputs(
                p_dir,
                min_seeds=10,
                require_neural_stability=True,
            )


@pytest.mark.fast
def test_validate_ablation_outputs_rejects_duplicate_keys_nfc_collisions_and_nan(
    tmp_path: Path,
) -> None:
    """validate_ablation_outputs deve rejeitar chaves duplicadas, colisões pós-NFC e NaN/Infinity."""
    base_stress = (
        '[{"id":"R0","task":"mul","paired":{"n_seeds":10,"alpha":0.05,'
        '"alpha_adjusted":0.025,"n_comparisons":2,"n_tests":2,"family_scope":"per_suite",'
        '"ci_95_low":0.01,"ci_95_high":0.04,"ci_adjusted_low":0.005,'
        '"ci_adjusted_high":0.045,"ci_adjusted_level":0.975}},'
        '{"id":"R1","task":"add","paired":{"n_seeds":10,"alpha":0.05,'
        '"alpha_adjusted":0.025,"n_comparisons":2,"n_tests":2,"family_scope":"per_suite",'
        '"ci_95_low":0.01,"ci_95_high":0.04,"ci_adjusted_low":0.005,'
        '"ci_adjusted_high":0.045,"ci_adjusted_level":0.975}}]'
    )
    base_order = (
        '[{"id":"2-way","task":"mul","paired":{"n_seeds":10,"alpha":0.05,'
        '"alpha_adjusted":0.05,"n_comparisons":1,"n_tests":1,"family_scope":"per_suite",'
        '"ci_95_low":0.01,"ci_95_high":0.04,"ci_adjusted_low":0.005,'
        '"ci_adjusted_high":0.045,"ci_adjusted_level":0.95}}]'
    )
    seeds_json = "[0,1,2,3,4,5,6,7,8,9]"

    bad_payloads = {
        "duplicate_key": (
            '{"status":"failed","status":"ok","non_finite_count":0,'
            f'"seeds":{seeds_json},"suites":{{"stress":{base_stress},"order-trend":{base_order}}}}}'
        ),
        "nfc_collision": (
            '{"status":"ok","non_finite_count":0,'
            '"caf\\u00e9":1,"cafe\\u0301":2,'
            f'"seeds":{seeds_json},"suites":{{"stress":{base_stress},"order-trend":{base_order}}}}}'
        ),
        "nan_constant": (
            '{"status":"ok","non_finite_count":0,"extra_metric":NaN,'
            f'"seeds":{seeds_json},"suites":{{"stress":{base_stress},"order-trend":{base_order}}}}}'
        ),
        "infinity_constant": (
            '{"status":"ok","non_finite_count":0,"extra_metric":Infinity,'
            f'"seeds":{seeds_json},"suites":{{"stress":{base_stress},"order-trend":{base_order}}}}}'
        ),
        "neg_infinity_constant": (
            '{"status":"ok","non_finite_count":0,"extra_metric":-Infinity,'
            f'"seeds":{seeds_json},"suites":{{"stress":{base_stress},"order-trend":{base_order}}}}}'
        ),
    }

    for case_name, raw_json in bad_payloads.items():
        case_dir = tmp_path / case_name
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "stress_results.txt").write_text("dummy\n", encoding="utf-8")
        (case_dir / "order_trend.txt").write_text("dummy\n", encoding="utf-8")
        (case_dir / "ablation_all.json").write_text(raw_json, encoding="utf-8")
        with pytest.raises(validator.ArtifactValidationError, match="JSON invalido"):
            validator.validate_ablation_outputs(case_dir, min_seeds=10)
