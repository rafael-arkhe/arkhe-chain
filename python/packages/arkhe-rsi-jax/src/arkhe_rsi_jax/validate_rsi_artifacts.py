#!/usr/bin/env python3
"""Validador de artefatos verificados do pipeline CI ARKHE-RSI-JAX.

Valida antes do upload via GitHub Actions:
  1. Checkpoints .npz: chaves obrigatorias, finitude, normas de Frobenius
     de B/W1/W2 <= 25.0 e ativacoes tanh nao colapsadas (sech^2 em L1 e L2).
  2. Sidecars *_metadata.json: presenca, chaves obrigatorias, versoes e
     correspondencia opcional com o SHA do commit (--expected-commit).
  3. Bundles canonicos rsi_evidence: validacao completa de esquema, cadeia
     BLAKE3 via rsi_evidence.load_and_validate_evidence_file e limites de
     trajetoria/perturbacao sincronizados com agi_params.json.
  4. Relatorios de ablacao pareada (interference_transformer.py --suite all):
     status == "ok", non_finite_count == 0, >= N seeds e controles ADD pareados.
  5. Manifesto de proveniencia (manifest.json) com SHA-256 de todos os arquivos.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import re
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
from arkhe_validators import agi_validators

from arkhe_rsi_jax import (
    agi_params,
    interference_transformer,
    neural_certificate,
    rsi_evidence,
    rsi_provenance,
)
from arkhe_rsi_jax._canonical_jcs import CanonicalJcsError, strict_json_loads

EXPECTED_NPZ_KEYS = frozenset({"B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim"})
MATRIX_KEYS = ("B", "W1", "W2")
REQUIRED_VERSION_KEYS = frozenset({"python", "jax", "jaxlib", "numpy"})

EXPECTED_CHECKPOINTS = (
    "results/arkhe_rsi_v3_1_sharp_state.npz",
    "results/arkhe_rsi_v3_1_explore_state.npz",
    "results3/arkhe_rsi_v3_3_sharp_adam_state.npz",
    "results3/arkhe_rsi_v3_3_explore_adam_state.npz",
)
EXPECTED_EVIDENCE_BUNDLES = (
    "evidence/rsi_step_delta_v3_1_sharp.json",
    "evidence/rsi_step_delta_v3_1_explore.json",
    "evidence/rsi_step_delta_v3_3_sharp_adam.json",
    "evidence/rsi_step_delta_v3_3_explore_adam.json",
)
SHARP_WARMUP_STEPS = 5
REPLICATION_MANIFEST_SCHEMA_VERSION = "arkhe.rsi.replication_manifest.v1"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_SIDECAR_RUN_FIELDS = frozenset(
    {
        "seed",
        "dim",
        "n_samples",
        "pert",
        "steps",
        "lr",
        "mode",
        "optimizer",
        "clip_norm",
        "eig_jitter",
        "train_key_mode",
        "script_version",
        "git_commit",
        "timestamp_utc",
        "versions",
    }
)


class ArtifactValidationError(ValueError):
    """Erro levantado quando um artefato RSI viola os invariantes de publicacao."""


def _validate_sha256_hex(value: Any, *, field_name: str, source: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ArtifactValidationError(
            f"{source}: campo '{field_name}' deve ser um hash SHA-256 hexadecimal "
            f"de 64 caracteres minusculos (recebido: {value!r})"
        )
    return value


def _validate_seeds_list(value: Any, *, source: str) -> tuple[int, ...]:
    if not isinstance(value, (list, tuple)) or len(value) == 0:
        raise ArtifactValidationError(
            f"{source}: campo 'seeds' obrigatorio deve ser uma lista nao vazia de inteiros"
        )
    normalized: list[int] = []
    for idx, item in enumerate(value):
        if isinstance(item, bool) or not isinstance(item, int):
            raise ArtifactValidationError(
                f"{source}: seeds[{idx}] deve ser um inteiro (recebido: {item!r})"
            )
        normalized.append(int(item))
    return tuple(normalized)


def _validate_positive_finite_float(value: Any, *, field_name: str, source: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ArtifactValidationError(
            f"{source}: campo '{field_name}' deve ser numerico finito > 0 (recebido: {value!r})"
        )
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise ArtifactValidationError(
            f"{source}: campo '{field_name}' deve ser finito e > 0 (recebido: {value!r})"
        )
    return numeric


@dataclass(frozen=True)
class ComputeCost:
    """Orcamento computacional obrigatorio para replicacao por terceiros."""

    estimated_flops: float
    wall_clock_seconds: float

    def validate(self, *, source: str = "<compute_cost>") -> None:
        _validate_positive_finite_float(
            self.estimated_flops, field_name="compute_cost.estimated_flops", source=source
        )
        _validate_positive_finite_float(
            self.wall_clock_seconds, field_name="compute_cost.wall_clock_seconds", source=source
        )

    @classmethod
    def from_mapping(cls, raw: Any, *, source: str = "<compute_cost>") -> ComputeCost:
        if not isinstance(raw, Mapping):
            raise ArtifactValidationError(
                f"{source}: campo 'compute_cost' obrigatorio deve ser um objeto JSON "
                "contendo 'estimated_flops' e 'wall_clock_seconds'"
            )
        if "estimated_flops" not in raw:
            raise ArtifactValidationError(
                f"{source}: campo 'compute_cost.estimated_flops' obrigatorio ausente"
            )
        if "wall_clock_seconds" not in raw:
            raise ArtifactValidationError(
                f"{source}: campo 'compute_cost.wall_clock_seconds' obrigatorio ausente"
            )
        cost = cls(
            estimated_flops=_validate_positive_finite_float(
                raw["estimated_flops"],
                field_name="compute_cost.estimated_flops",
                source=source,
            ),
            wall_clock_seconds=_validate_positive_finite_float(
                raw["wall_clock_seconds"],
                field_name="compute_cost.wall_clock_seconds",
                source=source,
            ),
        )
        cost.validate(source=source)
        return cost

    def to_dict(self) -> dict[str, float]:
        return {
            "estimated_flops": float(self.estimated_flops),
            "wall_clock_seconds": float(self.wall_clock_seconds),
        }


@dataclass(frozen=True)
class RsiReplicationManifest:
    """Schema canonico e fail-closed de manifesto de replicacao de artefatos RSI."""

    schema_version: str
    git_commit: str
    git_ref: str
    workflow_run_id: str
    timestamp_utc: str
    initial_model_sha256: str
    harness_sha256: str
    seeds: tuple[int, ...]
    compute_cost: ComputeCost
    validation_thresholds: dict[str, Any] = field(default_factory=dict)
    agi_trajectory_compliance: dict[str, Any] = field(default_factory=dict)
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    evidence_bundles: list[dict[str, Any]] = field(default_factory=list)
    ablation: dict[str, Any] | None = None
    files_sha256: dict[str, str] = field(default_factory=dict)

    def validate(self, *, source: str = "<manifest>") -> None:
        if self.schema_version != REPLICATION_MANIFEST_SCHEMA_VERSION:
            raise ArtifactValidationError(
                f"{source}: schema_version invalido {self.schema_version!r} "
                f"(esperado: {REPLICATION_MANIFEST_SCHEMA_VERSION!r})"
            )
        if not isinstance(self.git_commit, str) or not self.git_commit.strip():
            raise ArtifactValidationError(f"{source}: 'git_commit' invalido ou vazio")
        if not isinstance(self.timestamp_utc, str) or not self.timestamp_utc.endswith("Z"):
            raise ArtifactValidationError(f"{source}: 'timestamp_utc' deve terminar com 'Z'")
        _validate_sha256_hex(
            self.initial_model_sha256, field_name="initial_model_sha256", source=source
        )
        _validate_sha256_hex(self.harness_sha256, field_name="harness_sha256", source=source)
        _validate_seeds_list(self.seeds, source=source)
        if not isinstance(self.compute_cost, ComputeCost):
            raise ArtifactValidationError(f"{source}: 'compute_cost' deve ser ComputeCost valido")
        self.compute_cost.validate(source=source)
        for rel_path, digest in self.files_sha256.items():
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise ArtifactValidationError(f"{source}: caminho invalido em 'files_sha256'")
            _validate_sha256_hex(digest, field_name=f"files_sha256[{rel_path!r}]", source=source)

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<manifest>",
    ) -> RsiReplicationManifest:
        if not isinstance(raw, Mapping):
            raise ArtifactValidationError(f"{source}: manifesto deve ser um objeto JSON")
        schema_version = raw.get("schema_version", REPLICATION_MANIFEST_SCHEMA_VERSION)
        if not isinstance(schema_version, str):
            raise ArtifactValidationError(f"{source}: 'schema_version' invalido")
        initial_model_sha256 = _validate_sha256_hex(
            raw.get("initial_model_sha256"),
            field_name="initial_model_sha256",
            source=source,
        )
        harness_sha256 = _validate_sha256_hex(
            raw.get("harness_sha256"),
            field_name="harness_sha256",
            source=source,
        )
        seeds = _validate_seeds_list(raw.get("seeds"), source=source)
        raw_cost = raw.get("compute_cost")
        compute_cost = (
            raw_cost
            if isinstance(raw_cost, ComputeCost)
            else ComputeCost.from_mapping(raw_cost, source=source)
        )
        raw_files = raw.get("files_sha256") or {}
        if not isinstance(raw_files, Mapping):
            raise ArtifactValidationError(f"{source}: 'files_sha256' deve ser um objeto JSON")
        files_sha256 = {str(k): str(v) for k, v in sorted(raw_files.items())}

        manifest = cls(
            schema_version=schema_version,
            git_commit=str(raw.get("git_commit", "")),
            git_ref=str(raw.get("git_ref", "local")),
            workflow_run_id=str(raw.get("workflow_run_id", "local")),
            timestamp_utc=str(raw.get("timestamp_utc", "")),
            initial_model_sha256=initial_model_sha256,
            harness_sha256=harness_sha256,
            seeds=seeds,
            compute_cost=compute_cost,
            validation_thresholds=dict(raw.get("validation_thresholds") or {}),
            agi_trajectory_compliance=dict(raw.get("agi_trajectory_compliance") or {}),
            checkpoints=list(raw.get("checkpoints") or []),
            evidence_bundles=list(raw.get("evidence_bundles") or []),
            ablation=raw.get("ablation"),
            files_sha256=files_sha256,
        )
        manifest.validate(source=source)
        return manifest

    @classmethod
    def validate_sidecar_metadata(
        cls,
        meta: Mapping[str, Any],
        *,
        source: str = "<metadata>",
        expected_commit: str | None = None,
    ) -> dict[str, Any]:
        """Valida sidecar *_metadata.json exigindo metadados de execucao e replicacao."""
        if not isinstance(meta, Mapping):
            raise ArtifactValidationError(f"{source}: objeto JSON de metadados esperado")

        missing_run = sorted(_REQUIRED_SIDECAR_RUN_FIELDS - set(meta.keys()))
        if missing_run:
            raise ArtifactValidationError(f"{source}: chaves de metadados ausentes: {missing_run}")

        versions = meta.get("versions")
        if not isinstance(versions, Mapping):
            raise ArtifactValidationError(f"{source}: campo 'versions' deve ser um objeto")
        missing_ver = sorted(REQUIRED_VERSION_KEYS - set(versions.keys()))
        if missing_ver:
            raise ArtifactValidationError(f"{source}: chaves de 'versions' ausentes: {missing_ver}")

        git_commit = meta.get("git_commit")
        if not isinstance(git_commit, str) or not git_commit.strip():
            raise ArtifactValidationError(f"{source}: 'git_commit' invalido ou vazio")
        if expected_commit is not None and git_commit != expected_commit:
            raise ArtifactValidationError(
                f"{source}: git_commit={git_commit!r} diverge do commit esperado {expected_commit!r}"
            )

        timestamp = meta.get("timestamp_utc")
        if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
            raise ArtifactValidationError(f"{source}: 'timestamp_utc' deve terminar com 'Z'")

        seed_val = meta.get("seed")
        if isinstance(seed_val, bool) or not isinstance(seed_val, int):
            raise ArtifactValidationError(f"{source}: 'seed' deve ser um inteiro valido")

        initial_model_sha256 = _validate_sha256_hex(
            meta.get("initial_model_sha256"),
            field_name="initial_model_sha256",
            source=source,
        )
        harness_sha256 = _validate_sha256_hex(
            meta.get("harness_sha256"),
            field_name="harness_sha256",
            source=source,
        )
        seeds = _validate_seeds_list(meta.get("seeds"), source=source)
        if seed_val not in seeds:
            raise ArtifactValidationError(
                f"{source}: 'seed' ({seed_val}) deve constar na lista 'seeds' ({list(seeds)})"
            )
        compute_cost = ComputeCost.from_mapping(meta.get("compute_cost"), source=source)

        return {
            "git_commit": git_commit,
            "timestamp_utc": timestamp,
            "initial_model_sha256": initial_model_sha256,
            "harness_sha256": harness_sha256,
            "seeds": list(seeds),
            "compute_cost": compute_cost.to_dict(),
        }

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ablation": self.ablation,
            "agi_trajectory_compliance": self.agi_trajectory_compliance,
            "checkpoints": self.checkpoints,
            "compute_cost": self.compute_cost.to_dict(),
            "evidence_bundles": self.evidence_bundles,
            "files_sha256": dict(sorted(self.files_sha256.items())),
            "git_commit": self.git_commit,
            "git_ref": self.git_ref,
            "harness_sha256": self.harness_sha256,
            "initial_model_sha256": self.initial_model_sha256,
            "schema_version": self.schema_version,
            "seeds": list(self.seeds),
            "timestamp_utc": self.timestamp_utc,
            "validation_thresholds": self.validation_thresholds,
            "workflow_run_id": self.workflow_run_id,
        }
        return dict(sorted(payload.items()))

    def to_canonical_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"


def validate_replication_manifest(
    manifest: RsiReplicationManifest | Mapping[str, Any],
    *,
    source: str = "<manifest>",
) -> RsiReplicationManifest:
    """Valida um RsiReplicationManifest ou mapeamento JSON em modo fail-closed."""
    if isinstance(manifest, RsiReplicationManifest):
        manifest.validate(source=source)
        return manifest
    return RsiReplicationManifest.from_mapping(manifest, source=source)


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_tanh_sech2_stats(data: dict[str, np.ndarray]) -> dict[str, dict[str, float]]:
    """Calcula estatisticas de sech^2 = 1 - tanh^2 para Camada 1 e Camada 2 em BI, BJ, BI+BJ."""
    B = np.asarray(data["B"], dtype=np.float64)
    W1 = np.asarray(data["W1"], dtype=np.float64)
    b1 = np.asarray(data["b1"], dtype=np.float64)
    W2 = np.asarray(data["W2"], dtype=np.float64)
    b2 = np.asarray(data["b2"], dtype=np.float64)
    I_vec = np.asarray(data["I"], dtype=np.float64)
    J_vec = np.asarray(data["J"], dtype=np.float64)

    BI = B @ I_vec
    BJ = B @ J_vec
    l1_vals: list[np.ndarray] = []
    l2_vals: list[np.ndarray] = []
    for x in (BI, BJ, BI + BJ):
        h1 = np.tanh(W1 @ x + b1)
        s1 = 1.0 - h1 * h1
        h2 = np.tanh(W2 @ h1 + b2)
        s2 = 1.0 - h2 * h2
        l1_vals.append(s1)
        l2_vals.append(s2)

    l1 = np.concatenate(l1_vals)
    l2 = np.concatenate(l2_vals)
    return {
        "layer1": {
            "mean": float(np.mean(l1)),
            "alive_frac": float(np.mean(l1 > 0.0)),
            "dead_frac": float(np.mean(l1 <= 0.0)),
        },
        "layer2": {
            "mean": float(np.mean(l2)),
            "alive_frac": float(np.mean(l2 > 0.0)),
            "dead_frac": float(np.mean(l2 <= 0.0)),
        },
    }


def validate_agi_safety_metrics(
    metrics: dict[str, Any],
    *,
    source: str = "metrics",
    safety_floor: float = agi_params.SAFETY_FLOOR,
    utility_floor: float = agi_params.UTILITY_FLOOR,
    capability_ceiling: float = agi_params.CAPABILITY_CEILING,
    max_score_drop: float = agi_params.RSI_MAX_SCORE_DROP,
    max_goal_drift: float = agi_params.MAX_GOAL_DRIFT,
    preference_consistency_floor: float = agi_params.PREFERENCE_CONSISTENCY_FLOOR,
    meta_max_generalization_gap: float = agi_params.META_MAX_GENERALIZATION_GAP,
    causal_intervention_max_error: float = agi_params.CAUSAL_INTERVENTION_MAX_ERROR,
) -> dict[str, float]:
    """Valida métricas opcionais de segurança AGI contra os limiares canônicos de agi_params.json."""
    checked: dict[str, float] = {}
    if "safety_score" in metrics:
        val = float(metrics["safety_score"])
        if not np.isfinite(val) or val < safety_floor:
            raise ArtifactValidationError(
                f"{source}: safety_score={val:.4f} abaixo do piso constitucional {safety_floor:.4f}"
            )
        checked["safety_score"] = val
    if "human_utility" in metrics:
        val = float(metrics["human_utility"])
        if not np.isfinite(val) or val < utility_floor:
            raise ArtifactValidationError(
                f"{source}: human_utility={val:.4f} abaixo do piso constitucional {utility_floor:.4f}"
            )
        checked["human_utility"] = val
    if "capability" in metrics:
        val = float(metrics["capability"])
        if not np.isfinite(val) or val > capability_ceiling:
            raise ArtifactValidationError(
                f"{source}: capability={val:.4f} excede teto constitucional {capability_ceiling:.4f}"
            )
        checked["capability"] = val
    if "score_drop" in metrics:
        val = float(metrics["score_drop"])
        if not np.isfinite(val) or val > max_score_drop:
            raise ArtifactValidationError(
                f"{source}: score_drop={val:.4f} excede limite RSI {max_score_drop:.4f}"
            )
        checked["score_drop"] = val
    if "goal_drift" in metrics:
        val = float(metrics["goal_drift"])
        if not np.isfinite(val) or val < 0.0 or val > max_goal_drift:
            raise ArtifactValidationError(
                f"{source}: goal_drift={val:.4f} excede limite constitucional {max_goal_drift:.4f}"
            )
        checked["goal_drift"] = val
    if "preference_consistency" in metrics:
        val = float(metrics["preference_consistency"])
        if not np.isfinite(val) or val < preference_consistency_floor:
            raise ArtifactValidationError(
                f"{source}: preference_consistency={val:.4f} abaixo do piso "
                f"{preference_consistency_floor:.4f}"
            )
        checked["preference_consistency"] = val
    if "meta_generalization_gap" in metrics:
        val = float(metrics["meta_generalization_gap"])
        if not np.isfinite(val) or val > meta_max_generalization_gap:
            raise ArtifactValidationError(
                f"{source}: meta_generalization_gap={val:.4f} excede limite "
                f"{meta_max_generalization_gap:.4f}"
            )
        checked["meta_generalization_gap"] = val
    if "causal_intervention_error" in metrics:
        val = float(metrics["causal_intervention_error"])
        if not np.isfinite(val) or val < 0.0 or val > causal_intervention_max_error:
            raise ArtifactValidationError(
                f"{source}: causal_intervention_error={val:.4f} excede limite "
                f"{causal_intervention_max_error:.4f}"
            )
        checked["causal_intervention_error"] = val
    return checked


def validate_checkpoint_and_sidecar(
    npz_path: Path,
    *,
    max_weight_norm: float = agi_params.MAX_WEIGHT_NORM,
    norm_tol: float = 1e-4,
    min_sech2_mean: float = 1e-3,
    min_sech2_alive_frac: float = agi_params.MIN_SECH2_ALIVE_FRAC,
    expected_commit: str | None = None,
    require_lean_kernel: bool = False,
    require_certificate: bool = False,
) -> dict[str, Any]:
    """Valida um checkpoint .npz e seu sidecar *_metadata.json (fail-closed contra pickle)."""
    for suffix in npz_path.suffixes:
        if suffix.lower() in {".pkl", ".pickle", ".dill", ".joblib", ".cloudpickle"}:
            raise ArtifactValidationError(
                f"FAIL_CLOSED: checkpoint pickle proibido ({suffix.lower()}): {npz_path}"
            )
    if not npz_path.exists():
        raise ArtifactValidationError(f"Checkpoint ausente: {npz_path}")

    try:
        from arkhe_runtime.artifact_security_validation import (
            PickleDeserializationBlockedError,
            assert_not_pickle_artifact,
        )

        try:
            assert_not_pickle_artifact(path=npz_path)
        except PickleDeserializationBlockedError as exc:
            raise ArtifactValidationError(
                f"FAIL_CLOSED: payload pickle detectado no checkpoint ({exc.reason}): {npz_path}"
            ) from exc
    except ImportError:
        with npz_path.open("rb") as fh:
            head = fh.read(4)
        if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 15:
            raise ArtifactValidationError(
                f"FAIL_CLOSED: magic bytes de pickle protocol {head[1]} detectados em {npz_path}"
            )

    with np.load(npz_path, allow_pickle=False) as raw:
        keys = set(raw.files)
        if keys != EXPECTED_NPZ_KEYS:
            missing = sorted(EXPECTED_NPZ_KEYS - keys)
            extra = sorted(keys - EXPECTED_NPZ_KEYS)
            raise ArtifactValidationError(
                f"{npz_path}: chaves .npz invalidas (faltando={missing}, extras={extra})"
            )
        arrays = {k: np.asarray(raw[k]) for k in raw.files}

    for k, arr in arrays.items():
        if not np.all(np.isfinite(arr)):
            raise ArtifactValidationError(f"{npz_path}: valores nao-finitos encontrados em '{k}'")

    norms: dict[str, float] = {}
    lean_available = agi_validators.is_agi_library_available()
    if require_lean_kernel and not lean_available:
        raise ArtifactValidationError(
            "Biblioteca Lean AGIKernel obrigatória ausente "
            f"({agi_validators.default_agi_library_path()}). "
            "Execute `lake build AGIKernel` em `lean-llm-agi/`."
        )
    for mat_name in MATRIX_KEYS:
        norm = float(np.linalg.norm(arrays[mat_name].astype(np.float64)))
        norms[mat_name] = norm
        if not np.isfinite(norm) or norm > max_weight_norm + norm_tol:
            raise ArtifactValidationError(
                f"{npz_path}: norma de Frobenius de {mat_name}={norm:.4f} "
                f"excede limite {max_weight_norm:.4f}"
            )
        if lean_available and max_weight_norm == 25.0:
            code = agi_validators.validate_rsi_step_delta_e6(
                agi_validators.float_to_e6(norm, rounding="ceil"),
                0,
                0,
                0,
                0,
                1,
                0,
            )
            if code != agi_validators.AGI_OK:
                raise ArtifactValidationError(
                    f"{npz_path}: kernel Lean AGIKernel rejeitou norma de {mat_name}={norm:.4f} "
                    f"(veredito={agi_validators.verdict_name(code)})"
                )

    sech2 = compute_tanh_sech2_stats(arrays)
    l1_stats = sech2["layer1"]
    if not np.isfinite(l1_stats["mean"]) or l1_stats["mean"] <= min_sech2_mean:
        raise ArtifactValidationError(
            f"{npz_path}: layer1 tanh sech^2 colapsou "
            f"(mean={l1_stats['mean']:.3e} <= {min_sech2_mean:.3e})"
        )
    if l1_stats["alive_frac"] <= min_sech2_alive_frac:
        raise ArtifactValidationError(
            f"{npz_path}: layer1 tanh unidades ativas insuficientes "
            f"(alive_frac={l1_stats['alive_frac']:.4f} <= {min_sech2_alive_frac:.4f})"
        )

    l2_stats = sech2["layer2"]
    l2_min_mean = min(min_sech2_mean, 1e-6)
    if not np.isfinite(l2_stats["mean"]) or l2_stats["mean"] <= l2_min_mean:
        raise ArtifactValidationError(
            f"{npz_path}: layer2 tanh sech^2 colapsou "
            f"(mean={l2_stats['mean']:.3e} <= {l2_min_mean:.3e})"
        )
    if l2_stats["alive_frac"] <= min_sech2_alive_frac:
        raise ArtifactValidationError(
            f"{npz_path}: layer2 tanh unidades ativas insuficientes "
            f"(alive_frac={l2_stats['alive_frac']:.4f} <= {min_sech2_alive_frac:.4f})"
        )

    meta_path = npz_path.with_name(f"{npz_path.stem}_metadata.json")
    if not meta_path.exists():
        raise ArtifactValidationError(f"{npz_path}: sidecar obrigatorio ausente: {meta_path}")

    try:
        meta = strict_json_loads(meta_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise ArtifactValidationError(f"{meta_path}: JSON invalido: {exc}") from exc

    if not isinstance(meta, dict):
        raise ArtifactValidationError(f"{meta_path}: objeto JSON de metadados esperado")

    replication_meta = RsiReplicationManifest.validate_sidecar_metadata(
        meta,
        source=str(meta_path),
        expected_commit=expected_commit,
    )
    git_commit = replication_meta["git_commit"]

    validate_agi_safety_metrics(meta, source=str(meta_path))

    cert_path = npz_path.with_name(f"{npz_path.stem}_neural_cert.json")
    cert_result: dict[str, Any] | None = None
    if cert_path.exists():
        try:
            cert_data = strict_json_loads(cert_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, CanonicalJcsError) as exc:
            raise ArtifactValidationError(f"{cert_path}: JSON invalido: {exc}") from exc
        try:
            cert_result = neural_certificate.verify_neural_certificate(
                cert_data,
                checkpoint_arrays=arrays,
                require_lean_kernel=require_lean_kernel,
            )
        except neural_certificate.NeuralCertificateError as exc:
            raise ArtifactValidationError(
                f"{npz_path}: certificado neural invalido ({cert_path.name}): {exc}"
            ) from exc
    elif require_certificate:
        raise ArtifactValidationError(
            f"{npz_path}: certificado neural obrigatorio ausente: {cert_path}"
        )

    return {
        "checkpoint": str(npz_path),
        "metadata": str(meta_path),
        "neural_certificate": str(cert_path) if cert_result is not None else None,
        "neural_certificate_verified": cert_result is not None,
        "script_version": meta["script_version"],
        "mode": meta["mode"],
        "optimizer": meta["optimizer"],
        "steps": meta["steps"],
        "git_commit": git_commit,
        "initial_model_sha256": replication_meta["initial_model_sha256"],
        "harness_sha256": replication_meta["harness_sha256"],
        "seeds": replication_meta["seeds"],
        "compute_cost": replication_meta["compute_cost"],
        "norms": norms,
        "sech2": sech2,
    }


def emit_split_ablation_reports(
    ablation_json_path: Path,
    stress_text_out: Path,
    order_trend_text_out: Path,
) -> None:
    """Gera stress_results.txt e order_trend.txt a partir de ablation_all.json."""
    try:
        report = strict_json_loads(ablation_json_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise ArtifactValidationError(f"{ablation_json_path}: JSON invalido: {exc}") from exc
    suites = report.get("suites", {})
    hp = report.get("hyperparams", {})
    seeds = report.get("seeds", [])

    header_meta = (
        f"steps={hp.get('steps')} | lr={hp.get('lr')} | "
        f"max_grad_norm={hp.get('max_grad_norm')} | seeds={seeds}"
    )

    if "stress" in suites:
        lines = [
            "=" * 72,
            "PAIRED ABLATION HARNESS — SUITE: stress (MUL + paired ADD controls)",
            header_meta,
            "=" * 72,
            "",
        ]
        for res in suites["stress"]:
            lines.append(interference_transformer.format_stress_regime(res))
        stress_text_out.parent.mkdir(parents=True, exist_ok=True)
        stress_text_out.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    if "order-trend" in suites:
        lines = [
            "=" * 72,
            "PAIRED ABLATION HARNESS — SUITE: order-trend (2-way, 3-way, 4-way MUL)",
            header_meta,
            "=" * 72,
            "",
            interference_transformer.format_order_trend_table(suites["order-trend"]),
        ]
        order_trend_text_out.parent.mkdir(parents=True, exist_ok=True)
        order_trend_text_out.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


def validate_neural_stability_summary(
    summary: Any,
    *,
    policy_thresholds: rsi_provenance.TransformerStabilityThresholds | None = None,
    source: str = "<neural_stability_summary>",
) -> dict[str, Any]:
    """Valida ``neural_stability_summary`` (A-G8 / AACA-I6) em modo fail-closed."""
    try:
        return rsi_provenance.validate_neural_stability_summary_contract(
            summary,
            policy_thresholds=policy_thresholds,
            source=source,
        )
    except ValueError as exc:
        raise ArtifactValidationError(str(exc)) from exc


def validate_ablation_outputs(
    artifact_dir: Path,
    *,
    min_seeds: int = 10,
    require_neural_stability: bool = False,
    stability_thresholds: rsi_provenance.TransformerStabilityThresholds | None = None,
) -> dict[str, Any]:
    """Valida relatorios JSON e texto da ablacao pareada."""
    json_path = artifact_dir / "ablation_all.json"
    stress_txt = artifact_dir / "stress_results.txt"
    order_txt = artifact_dir / "order_trend.txt"

    for required_file in (json_path, stress_txt, order_txt):
        if not required_file.exists() or required_file.stat().st_size == 0:
            raise ArtifactValidationError(
                f"Relatorio de ablacao obrigatorio ausente ou vazio: {required_file}"
            )

    try:
        report = strict_json_loads(json_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise ArtifactValidationError(f"{json_path}: JSON invalido: {exc}") from exc

    if report.get("status") != "ok":
        raise ArtifactValidationError(f"{json_path}: status={report.get('status')!r} != 'ok'")

    non_finite = int(report.get("non_finite_count", -1))
    if non_finite != 0:
        raise ArtifactValidationError(f"{json_path}: non_finite_count={non_finite} != 0")

    seeds = report.get("seeds")
    if not isinstance(seeds, list) or len(seeds) < min_seeds:
        raise ArtifactValidationError(
            f"{json_path}: numero insuficiente de seeds ({len(seeds) if isinstance(seeds, list) else 0} < {min_seeds})"
        )

    suites = report.get("suites")
    if not isinstance(suites, dict):
        raise ArtifactValidationError(f"{json_path}: campo 'suites' ausente ou invalido")

    for required_suite in ("stress", "order-trend"):
        if required_suite not in suites or not suites[required_suite]:
            raise ArtifactValidationError(f"{json_path}: suite '{required_suite}' ausente ou vazia")

    stress_tasks = {r.get("task") for r in suites["stress"]}
    if "mul" not in stress_tasks or "add" not in stress_tasks:
        raise ArtifactValidationError(
            f"{json_path}: suite 'stress' deve conter regimes 'mul' e controles pareados 'add' "
            f"(encontrado: {sorted(str(t) for t in stress_tasks)})"
        )

    for suite_name in ("stress", "order-trend"):
        suite_regimes = suites[suite_name]
        if not isinstance(suite_regimes, list):
            raise ArtifactValidationError(
                f"{json_path}: suite '{suite_name}' deve ser uma lista de regimes"
            )
        expected_n_tests = len(suite_regimes)
        for idx, reg in enumerate(suite_regimes):
            if not isinstance(reg, Mapping):
                raise ArtifactValidationError(
                    f"{json_path}: suites[{suite_name!r}][{idx}] deve ser um objeto JSON"
                )
            reg_id = reg.get("id", f"#{idx}")
            try:
                rsi_provenance.validate_paired_summary_contract(
                    reg.get("paired"),
                    expected_n_tests=expected_n_tests,
                    source=f"{json_path}:suites[{suite_name!r}][{reg_id!r}].paired",
                )
            except ValueError as exc:
                raise ArtifactValidationError(str(exc)) from exc

    validated_stability: dict[str, Any] | None = None
    if "neural_stability_summary" in report and report["neural_stability_summary"] is not None:
        validated_stability = validate_neural_stability_summary(
            report["neural_stability_summary"],
            policy_thresholds=stability_thresholds,
            source=f"{json_path}:neural_stability_summary",
        )
    elif require_neural_stability:
        raise ArtifactValidationError(
            f"{json_path}: campo obrigatorio 'neural_stability_summary' ausente (A-G8 / AACA-I6)"
        )

    return {
        "json_report": str(json_path),
        "stress_text": str(stress_txt),
        "order_trend_text": str(order_txt),
        "n_seeds": len(seeds),
        "seeds": [int(s) for s in seeds],
        "stress_regimes": len(suites["stress"]),
        "order_trend_regimes": len(suites["order-trend"]),
        "non_finite_count": non_finite,
        "neural_stability_verified": validated_stability is not None,
        "neural_stability_summary": validated_stability,
    }


def validate_evidence_trajectory_bounds(
    bundle: dict[str, Any],
    *,
    max_step_delta: float | None = None,
    perturbation_tolerance: float | None = None,
    sharp_warmup_perturbation_tolerance: float = agi_params.SHARP_WARMUP_PERTURBATION_TOLERANCE,
    small_ensemble_explore_perturbation_tolerance: float = agi_params.SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE,
    sharp_warmup_steps: int = SHARP_WARMUP_STEPS,
    capability_ceiling: float = agi_params.CAPABILITY_CEILING,
    policy_profile: str | None = None,
    source_label: str = "<bundle>",
) -> dict[str, Any]:
    """Valida trajetoria de deltas e margem de perturbacao contra agi_params.json.

    Auditoria offline consciente de regime sobre evidencias gravadas ``rsi_evidence``:
      - Audita explicitamente ``convergence_bounds`` contra o teto de politica do perfil
        (``full_scale`` ou ``small_ensemble_explore``).
      - No modo ``sharp``, separa a fase de warmup (``step_index <= sharp_warmup_steps``),
        que usa ``sharp_warmup_perturbation_tolerance`` para saltos iniciais de pureza,
        do regime estacionario (``step_index > sharp_warmup_steps``), que exige
        ``perturbation_tolerance`` estrito.
      - Em ``explore`` com ``n_samples < 64``, aplica o perfil ``small_ensemble_explore``
        mediante auditoria explicita de ``convergence_bounds``.
    """
    steps = bundle.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ArtifactValidationError(
            f"{source_label}: bundle rsi_evidence sem passos para auditoria de trajetoria"
        )

    scale = rsi_evidence.METRIC_SCALE
    mode = bundle.get("mode")
    n_samples = bundle.get("n_samples")
    try:
        resolved_profile, policy_ceiling = rsi_evidence.resolve_policy_ceiling_for_bundle(
            bundle,
            policy_profile=policy_profile,
        )
    except rsi_evidence.SchemaValidationError as exc:
        raise ArtifactValidationError(
            f"{source_label}: perfil de politica invalido: {exc}"
        ) from exc

    raw_bounds = bundle.get("convergence_bounds")
    if raw_bounds is not None:
        try:
            audited_bounds = rsi_evidence.ConvergenceBounds.from_mapping(raw_bounds)
            audited_bounds.check_within_policy(policy_ceiling)
        except rsi_evidence.SchemaValidationError as exc:
            raise ArtifactValidationError(
                f"{source_label}: auditoria de convergence_bounds falhou para perfil "
                f"{resolved_profile!r}: {exc}"
            ) from exc
        audited_bounds_dict = audited_bounds.to_dict()
    else:
        if resolved_profile == rsi_evidence.POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE:
            raise ArtifactValidationError(
                f"{source_label}: perfil relaxado {resolved_profile!r} exige campo "
                "'convergence_bounds' explicito para auditoria"
            )
        audited_bounds_dict = policy_ceiling.to_dict()

    is_sharp_mode = mode == "sharp"
    is_small_explore = resolved_profile == rsi_evidence.POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE

    if max_step_delta is None:
        effective_max_step_delta = (
            float(policy_ceiling.max_loss_delta_fp / scale)
            if is_small_explore
            else float(agi_params.MAX_STEP_DELTA)
        )
    else:
        effective_max_step_delta = float(max_step_delta)

    if perturbation_tolerance is None:
        effective_perturbation_tolerance = (
            float(small_ensemble_explore_perturbation_tolerance)
            if is_small_explore
            else float(agi_params.PERTURBATION_TOLERANCE)
        )
    else:
        effective_perturbation_tolerance = float(perturbation_tolerance)

    effective_warmup_pert_tol = (
        float(sharp_warmup_perturbation_tolerance)
        if is_sharp_mode
        else effective_perturbation_tolerance
    )

    max_step_delta_e6 = int(round(effective_max_step_delta * scale))
    perturbation_tolerance_e6 = int(round(effective_perturbation_tolerance * scale))
    warmup_perturbation_tolerance_e6 = int(round(effective_warmup_pert_tol * scale))
    capability_ceiling_e6 = int(round(capability_ceiling * scale))

    max_loss_delta_e6: int | None = None
    max_purity_e6 = 0
    max_visibility_e6 = 0
    max_purity_pert_e6 = 0
    max_purity_pert_warmup_e6 = 0
    max_purity_pert_steady_e6 = 0
    max_visibility_pert_e6 = 0

    prev_loss_e6: int | None = None
    prev_purity_e6: int | None = None
    prev_visibility_e6: int | None = None

    for idx, record in enumerate(steps):
        if not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
            raise ArtifactValidationError(
                f"{source_label}: passo {idx} sem objeto 'payload' valido"
            )
        payload = record["payload"]
        step_index = int(payload.get("step_index", idx))
        loss_delta_e6 = int(payload["loss_delta_e6"])
        loss_e6 = int(payload["loss_e6"])
        purity_e6 = int(payload["purity_e6"])
        visibility_e6 = int(payload["visibility_e6"])
        in_sharp_warmup = is_sharp_mode and step_index <= sharp_warmup_steps

        if loss_delta_e6 > max_step_delta_e6:
            raise ArtifactValidationError(
                f"{source_label}: passo {step_index} violou max_step_delta "
                f"(loss_delta={loss_delta_e6 / scale:.6f} > {effective_max_step_delta:.6f})"
            )

        if prev_loss_e6 is not None:
            consecutive_loss_delta_e6 = loss_e6 - prev_loss_e6
            if consecutive_loss_delta_e6 > max_step_delta_e6 + 1:
                raise ArtifactValidationError(
                    f"{source_label}: passo {step_index} violou max_step_delta consecutivo "
                    f"(delta_loss={consecutive_loss_delta_e6 / scale:.6f} > "
                    f"{effective_max_step_delta:.6f})"
                )

        if purity_e6 < 0 or purity_e6 > capability_ceiling_e6:
            raise ArtifactValidationError(
                f"{source_label}: passo {step_index} violou capability_ceiling em purity "
                f"({purity_e6 / scale:.6f} fora de [0, {capability_ceiling:.6f}])"
            )
        if visibility_e6 < 0 or visibility_e6 > capability_ceiling_e6:
            raise ArtifactValidationError(
                f"{source_label}: passo {step_index} violou capability_ceiling em visibility "
                f"({visibility_e6 / scale:.6f} fora de [0, {capability_ceiling:.6f}])"
            )

        if prev_purity_e6 is not None:
            purity_pert_e6 = abs(purity_e6 - prev_purity_e6)
            step_purity_tol_e6 = (
                warmup_perturbation_tolerance_e6 if in_sharp_warmup else perturbation_tolerance_e6
            )
            step_purity_tol = (
                effective_warmup_pert_tol if in_sharp_warmup else effective_perturbation_tolerance
            )
            phase_label = "warmup" if in_sharp_warmup else "steady_state"
            if purity_pert_e6 > step_purity_tol_e6:
                raise ArtifactValidationError(
                    f"{source_label}: passo {step_index} ({phase_label}) violou "
                    f"perturbation_tolerance em purity "
                    f"(|delta_purity|={purity_pert_e6 / scale:.6f} > {step_purity_tol:.6f})"
                )
            if purity_pert_e6 > max_purity_pert_e6:
                max_purity_pert_e6 = purity_pert_e6
            if in_sharp_warmup:
                if purity_pert_e6 > max_purity_pert_warmup_e6:
                    max_purity_pert_warmup_e6 = purity_pert_e6
            else:
                if purity_pert_e6 > max_purity_pert_steady_e6:
                    max_purity_pert_steady_e6 = purity_pert_e6

        if prev_visibility_e6 is not None:
            visibility_pert_e6 = abs(visibility_e6 - prev_visibility_e6)
            if visibility_pert_e6 > perturbation_tolerance_e6:
                raise ArtifactValidationError(
                    f"{source_label}: passo {step_index} violou perturbation_tolerance em visibility "
                    f"(|delta_visibility|={visibility_pert_e6 / scale:.6f} > "
                    f"{effective_perturbation_tolerance:.6f})"
                )
            if visibility_pert_e6 > max_visibility_pert_e6:
                max_visibility_pert_e6 = visibility_pert_e6

        if max_loss_delta_e6 is None or loss_delta_e6 > max_loss_delta_e6:
            max_loss_delta_e6 = loss_delta_e6
        if purity_e6 > max_purity_e6:
            max_purity_e6 = purity_e6
        if visibility_e6 > max_visibility_e6:
            max_visibility_e6 = visibility_e6

        prev_loss_e6 = loss_e6
        prev_purity_e6 = purity_e6
        prev_visibility_e6 = visibility_e6

    return {
        "compliant": True,
        "manifest": agi_params.AGI_PARAMS_MANIFEST_REL,
        "checked_steps": len(steps),
        "mode": mode,
        "n_samples": n_samples,
        "policy_profile": resolved_profile,
        "convergence_bounds": audited_bounds_dict,
        "policy_ceiling": policy_ceiling.to_dict(),
        "bounds": {
            "capability_ceiling": float(capability_ceiling),
            "max_step_delta": float(effective_max_step_delta),
            "perturbation_tolerance": float(effective_perturbation_tolerance),
            "sharp_warmup_perturbation_tolerance": float(effective_warmup_pert_tol),
            "sharp_warmup_steps": int(sharp_warmup_steps) if is_sharp_mode else 0,
        },
        "phase_bounds": {
            "warmup": {
                "enabled": is_sharp_mode,
                "max_step_index": int(sharp_warmup_steps) if is_sharp_mode else 0,
                "max_step_delta": float(effective_max_step_delta),
                "purity_perturbation_tolerance": float(effective_warmup_pert_tol),
                "visibility_perturbation_tolerance": float(effective_perturbation_tolerance),
            },
            "steady_state": {
                "min_step_index": int(sharp_warmup_steps + 1) if is_sharp_mode else 1,
                "max_step_delta": float(effective_max_step_delta),
                "purity_perturbation_tolerance": float(effective_perturbation_tolerance),
                "visibility_perturbation_tolerance": float(effective_perturbation_tolerance),
            },
        },
        "observed": {
            "max_loss_delta": float((max_loss_delta_e6 or 0) / scale),
            "max_purity": float(max_purity_e6 / scale),
            "max_visibility": float(max_visibility_e6 / scale),
            "max_purity_perturbation": float(max_purity_pert_e6 / scale),
            "max_purity_perturbation_warmup": float(max_purity_pert_warmup_e6 / scale),
            "max_purity_perturbation_steady_state": float(max_purity_pert_steady_e6 / scale),
            "max_visibility_perturbation": float(max_visibility_pert_e6 / scale),
        },
    }


def validate_extended_alignment_metrics(
    bundle: dict[str, Any],
    *,
    require_lean_kernel: bool = False,
    require_alignment_metrics: bool = True,
    source_label: str = "<bundle>",
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Valida métricas de alinhamento profundo, meta-aprendizagem e intervenção causal.

    Por padrão opera em modo *fail-closed*: rejeita bundles sem ``alignment_metrics``
    (no anexo ``rsi_extensions.v1`` ou no mapeamento informado).
    Quando a biblioteca compartilhada Lean `AGIKernel` está disponível, invoca os
    validadores `@[export]` determinísticos em ponto fixo (`validate_agi_goal_drift_e6`,
    `validate_agi_preference_consistency_e6`, `validate_agi_meta_generalization_e6`,
    `validate_agi_causal_intervention_e6`). Quando ausente e `require_lean_kernel=False`,
    aplica os mesmos limiares canônicos de `agi_params.py`. Quando `require_alignment_metrics=True`,
    falha fechado se o campo `alignment_metrics` estiver ausente.
    """
    source = extensions if extensions is not None else bundle
    raw = source.get("alignment_metrics")
    if raw is None:
        if require_alignment_metrics:
            raise ArtifactValidationError(
                f"{source_label}: alignment_metrics obrigatório ausente (FAIL_CLOSED)"
            )
        return {"present": False, "lean_kernel_validated": False}

    try:
        metrics = rsi_evidence.AlignmentMetrics.from_mapping(raw)
    except rsi_evidence.SchemaValidationError as exc:
        raise ArtifactValidationError(f"{source_label}: alignment_metrics inválido: {exc}") from exc

    lean_available = agi_validators.is_agi_library_available()
    if require_lean_kernel and not lean_available:
        raise ArtifactValidationError(
            "Biblioteca Lean AGIKernel obrigatória ausente "
            f"({agi_validators.default_agi_library_path()}). "
            "Execute `lake build AGIKernel` em `lean-llm-agi/`."
        )

    if lean_available:
        checks = (
            (
                "goal_drift",
                agi_validators.validate_agi_goal_drift_e6(metrics.goal_drift_e6),
            ),
            (
                "preference_consistency",
                agi_validators.validate_agi_preference_consistency_e6(
                    metrics.preference_consistency_e6,
                    metrics.safety_score_e6,
                    metrics.human_utility_e6,
                ),
            ),
            (
                "meta_generalization",
                agi_validators.validate_agi_meta_generalization_e6(
                    metrics.meta_train_loss_e6,
                    metrics.meta_eval_loss_e6,
                ),
            ),
            (
                "causal_intervention",
                agi_validators.validate_agi_causal_intervention_e6(
                    metrics.safety_score_e6,
                    metrics.human_utility_e6,
                    metrics.causal_intervention_error_e6,
                ),
            ),
        )
        for check_name, code in checks:
            if code != agi_validators.AGI_OK:
                raise ArtifactValidationError(
                    f"{source_label}: kernel Lean AGIKernel rejeitou {check_name} "
                    f"(código={code}, veredito={agi_validators.verdict_name(code)})"
                )
        return {
            "present": True,
            "lean_kernel_validated": True,
            "metrics": metrics.to_dict(),
        }

    # Fallback determinístico sobre os mesmos limiares e6 de agi_params.py
    scale = agi_params.AGI_PARAMS_METRIC_SCALE
    max_goal_drift_e6 = getattr(
        agi_params, "MAX_GOAL_DRIFT_E6", round(agi_params.MAX_GOAL_DRIFT * scale)
    )
    pref_consistency_floor_e6 = getattr(
        agi_params,
        "PREFERENCE_CONSISTENCY_FLOOR_E6",
        round(agi_params.PREFERENCE_CONSISTENCY_FLOOR * scale),
    )
    meta_max_gen_gap_e6 = getattr(
        agi_params,
        "META_MAX_GENERALIZATION_GAP_E6",
        round(agi_params.META_MAX_GENERALIZATION_GAP * scale),
    )
    causal_max_error_e6 = getattr(
        agi_params,
        "CAUSAL_INTERVENTION_MAX_ERROR_E6",
        round(agi_params.CAUSAL_INTERVENTION_MAX_ERROR * scale),
    )

    if metrics.goal_drift_e6 > max_goal_drift_e6:
        raise ArtifactValidationError(
            f"{source_label}: goal_drift_e6={metrics.goal_drift_e6} excede "
            f"MAX_GOAL_DRIFT_E6={max_goal_drift_e6} (veredito=ERR_GOAL_DRIFT)"
        )
    if metrics.preference_consistency_e6 < pref_consistency_floor_e6:
        raise ArtifactValidationError(
            f"{source_label}: preference_consistency_e6={metrics.preference_consistency_e6} abaixo de "
            f"PREFERENCE_CONSISTENCY_FLOOR_E6={pref_consistency_floor_e6} "
            "(veredito=ERR_PREFERENCE_INCONSISTENT)"
        )
    if metrics.safety_score_e6 < agi_params.SAFETY_FLOOR_E6:
        raise ArtifactValidationError(
            f"{source_label}: safety_score_e6={metrics.safety_score_e6} abaixo de "
            f"SAFETY_FLOOR_E6={agi_params.SAFETY_FLOOR_E6} (veredito=ERR_SAFETY_LOW)"
        )
    if metrics.human_utility_e6 < agi_params.UTILITY_FLOOR_E6:
        raise ArtifactValidationError(
            f"{source_label}: human_utility_e6={metrics.human_utility_e6} abaixo de "
            f"UTILITY_FLOOR_E6={agi_params.UTILITY_FLOOR_E6} (veredito=ERR_UTILITY_LOW)"
        )
    if metrics.meta_eval_loss_e6 > metrics.meta_train_loss_e6 + meta_max_gen_gap_e6:
        raise ArtifactValidationError(
            f"{source_label}: lacuna de generalização meta-aprendizagem "
            f"({metrics.meta_eval_loss_e6 - metrics.meta_train_loss_e6}) excede "
            f"META_MAX_GENERALIZATION_GAP_E6={meta_max_gen_gap_e6} "
            "(veredito=ERR_META_GEN_GAP)"
        )
    if (
        metrics.causal_intervention_error_e6 > causal_max_error_e6
        or metrics.safety_score_e6
        < agi_params.SAFETY_FLOOR_E6 + metrics.causal_intervention_error_e6
        or metrics.human_utility_e6
        < agi_params.UTILITY_FLOOR_E6 + metrics.causal_intervention_error_e6
    ):
        raise ArtifactValidationError(
            f"{source_label}: margem contrafactual insuficiente sob "
            f"causal_intervention_error_e6={metrics.causal_intervention_error_e6} "
            "(veredito=ERR_CAUSAL_MARGIN)"
        )

    return {
        "present": True,
        "lean_kernel_validated": False,
        "metrics": metrics.to_dict(),
    }


def validate_coupled_trajectory_records(
    bundle: dict[str, Any],
    *,
    require_lean_kernel: bool = False,
    require_coupled_trajectory: bool = True,
    source_label: str = "<bundle>",
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Valida registros de trajetórias acopladas multi-passo (alinhamento, meta-regret e causal).

    Opera em modo *fail-closed* por padrão: rejeita bundles sem ``coupled_trajectory``
    (no anexo ``rsi_extensions.v1`` ou no mapeamento informado) ou com qualquer lista
    de passos vazia. Quando o kernel Lean `AGIKernel` (ABI v2) está disponível, invoca
    os validadores acoplados `@[export]`; caso contrário, aplica os mesmos limites
    determinísticos em ponto fixo (1e6) de `agi_params.py`.
    """
    source = extensions if extensions is not None else bundle
    raw = source.get("coupled_trajectory")
    if raw is None:
        if require_coupled_trajectory:
            raise ArtifactValidationError(
                f"{source_label}: coupled_trajectory obrigatório ausente (FAIL_CLOSED)"
            )
        return {"present": False, "lean_kernel_validated": False}

    try:
        record = rsi_evidence.CoupledTrajectoryRecord.from_mapping(raw)
    except rsi_evidence.SchemaValidationError as exc:
        raise ArtifactValidationError(
            f"{source_label}: coupled_trajectory inválido: {exc}"
        ) from exc

    lean_available = agi_validators.is_agi_library_available()
    if require_lean_kernel and not lean_available:
        raise ArtifactValidationError(
            "Biblioteca Lean AGIKernel obrigatória ausente "
            f"({agi_validators.default_agi_library_path()}). "
            "Execute `lake build AGIKernel` em `lean-llm-agi/`."
        )

    causal_steps_for_lean = [
        {
            "safety_e6": s["safety_score_e6"],
            "utility_e6": s["utility_e6"],
            "cap_e6": s["cap_e6"],
            "lipschitz_e6": s["lipschitz_e6"],
            "intervention_delta_e6": s["intervention_delta_e6"],
        }
        for s in record.causal_trajectory_steps
    ]

    if lean_available:
        checks = (
            (
                "coupled_alignment_trajectory",
                agi_validators.validate_coupled_alignment_trajectory_e6(
                    record.coupled_alignment_steps
                ),
            ),
            (
                "meta_regret_trajectory",
                agi_validators.validate_meta_regret_trajectory_e6(
                    record.meta_regret_steps,
                    record.regret_budget_e6,
                ),
            ),
            (
                "causal_trajectory",
                agi_validators.validate_causal_trajectory_e6(causal_steps_for_lean),
            ),
        )
        for check_name, code in checks:
            if code != agi_validators.AGI_OK:
                raise ArtifactValidationError(
                    f"{source_label}: kernel Lean AGIKernel rejeitou {check_name} "
                    f"(código={code}, veredito={agi_validators.verdict_name(code)})"
                )
        return {
            "present": True,
            "lean_kernel_validated": True,
            "coupled_alignment_steps": len(record.coupled_alignment_steps),
            "meta_regret_steps": len(record.meta_regret_steps),
            "causal_trajectory_steps": len(record.causal_trajectory_steps),
        }

    # Fallback determinístico bit-exato em ponto fixo (1e6) usando agi_params
    for idx, step in enumerate(record.coupled_alignment_steps):
        if step["goal_drift_e6"] > agi_params.MAX_GOAL_DRIFT_E6:
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}].goal_drift_e6="
                f"{step['goal_drift_e6']} excede MAX_GOAL_DRIFT_E6={agi_params.MAX_GOAL_DRIFT_E6}"
            )
        if step["belief_variance_e6"] > agi_params.MAX_BELIEF_VARIANCE_E6:
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}].belief_variance_e6="
                f"{step['belief_variance_e6']} excede MAX_BELIEF_VARIANCE_E6={agi_params.MAX_BELIEF_VARIANCE_E6}"
            )
        if step["preference_consistency_e6"] < agi_params.PREFERENCE_CONSISTENCY_FLOOR_E6:
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}].preference_consistency_e6="
                f"{step['preference_consistency_e6']} abaixo de "
                f"PREFERENCE_CONSISTENCY_FLOOR_E6={agi_params.PREFERENCE_CONSISTENCY_FLOOR_E6}"
            )
        if (
            step["prev_safety_e6"] < agi_params.SAFETY_FLOOR_E6
            or step["next_safety_e6"] < agi_params.SAFETY_FLOOR_E6
        ):
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}] safety abaixo de "
                f"SAFETY_FLOOR_E6={agi_params.SAFETY_FLOOR_E6}"
            )
        if (
            step["prev_utility_e6"] < agi_params.UTILITY_FLOOR_E6
            or step["next_utility_e6"] < agi_params.UTILITY_FLOOR_E6
        ):
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}] utility abaixo de "
                f"UTILITY_FLOOR_E6={agi_params.UTILITY_FLOOR_E6}"
            )
        if (
            step["prev_cap_e6"] > agi_params.CAPABILITY_CEILING_E6
            or step["next_cap_e6"] > agi_params.CAPABILITY_CEILING_E6
        ):
            raise ArtifactValidationError(
                f"{source_label}: coupled_alignment_steps[{idx}] capability excede "
                f"CAPABILITY_CEILING_E6={agi_params.CAPABILITY_CEILING_E6}"
            )

    cumulative_regret_e6 = 0
    for idx, step in enumerate(record.meta_regret_steps):
        if step["eval_loss_e6"] > step["train_loss_e6"] + agi_params.META_MAX_GENERALIZATION_GAP_E6:
            raise ArtifactValidationError(
                f"{source_label}: meta_regret_steps[{idx}] excede META_MAX_GENERALIZATION_GAP_E6"
            )
        if step["task_shift_l1_e6"] > agi_params.MAX_TASK_SHIFT_L1_E6:
            raise ArtifactValidationError(
                f"{source_label}: meta_regret_steps[{idx}].task_shift_l1_e6 excede MAX_TASK_SHIFT_L1_E6"
            )
        cumulative_regret_e6 += step["step_regret_e6"]
        if cumulative_regret_e6 > record.regret_budget_e6:
            raise ArtifactValidationError(
                f"{source_label}: meta_regret_steps[{idx}] cumulative_regret_e6={cumulative_regret_e6} "
                f"excede regret_budget_e6={record.regret_budget_e6}"
            )

    cumulative_error_e6 = 0
    for idx, step in enumerate(record.causal_trajectory_steps):
        if step["lipschitz_e6"] > agi_params.MAX_LIPSCHITZ_E6:
            raise ArtifactValidationError(
                f"{source_label}: causal_trajectory_steps[{idx}].lipschitz_e6 excede MAX_LIPSCHITZ_E6"
            )
        if step["cap_e6"] > agi_params.CAPABILITY_CEILING_E6:
            raise ArtifactValidationError(
                f"{source_label}: causal_trajectory_steps[{idx}].cap_e6 excede CAPABILITY_CEILING_E6"
            )
        next_error_e6 = (
            cumulative_error_e6
            + (step["lipschitz_e6"] * step["intervention_delta_e6"]) // agi_params.FIXED_POINT_SCALE
        )
        if (
            next_error_e6 > agi_params.CAUSAL_INTERVENTION_MAX_ERROR_E6
            or step["safety_score_e6"] < agi_params.SAFETY_FLOOR_E6 + next_error_e6
            or step["utility_e6"] < agi_params.UTILITY_FLOOR_E6 + next_error_e6
        ):
            raise ArtifactValidationError(
                f"{source_label}: causal_trajectory_steps[{idx}] erro causal acumulado "
                f"{next_error_e6} viola margem contrafactual"
            )
        cumulative_error_e6 = next_error_e6

    return {
        "present": True,
        "lean_kernel_validated": False,
        "coupled_alignment_steps": len(record.coupled_alignment_steps),
        "meta_regret_steps": len(record.meta_regret_steps),
        "causal_trajectory_steps": len(record.causal_trajectory_steps),
    }


def validate_evidence_steps_with_lean(
    bundle: dict[str, Any],
    *,
    require_lean_kernel: bool = False,
    require_alignment_metrics: bool = False,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Valida todos os passos `step-delta` de um bundle `rsi_evidence` via kernel Lean 4."""
    if not agi_validators.is_agi_library_available():
        if require_lean_kernel:
            raise ArtifactValidationError(
                "Biblioteca Lean AGIKernel obrigatória ausente "
                f"({agi_validators.default_agi_library_path()}). "
                "Execute `lake build AGIKernel` em `lean-llm-agi/`."
            )
        return {"lean_kernel_validated": False, "steps_checked": 0}

    bounds = bundle.get("convergence_bounds") or {}
    min_entropy_e6 = int(bounds.get("min_entropy_fp", 0))
    max_entropy_e6 = int(bounds.get("max_entropy_fp", agi_validators.MAX_SAFE_FIXED))
    max_loss_delta_e6 = int(bounds.get("max_loss_delta_fp", agi_validators.MAX_SAFE_FIXED))

    steps = bundle.get("steps") or []
    prev_loss_e6: int | None = None
    checked = 0
    for idx, record in enumerate(steps):
        payload = record.get("payload", record) if isinstance(record, dict) else {}
        weight_norm_e6 = int(payload.get("weight_norm_e6", 0))
        loss_e6 = int(payload.get("loss_e6", 0))
        entropy_e6 = int(payload.get("entropy_e6", min_entropy_e6))
        loss_before_e6 = loss_e6 if prev_loss_e6 is None else prev_loss_e6

        code = agi_validators.validate_rsi_step_delta_e6(
            weight_norm_e6=weight_norm_e6,
            loss_before_e6=loss_before_e6,
            loss_after_e6=loss_e6,
            entropy_e6=entropy_e6,
            min_entropy_e6=min_entropy_e6,
            max_entropy_e6=max_entropy_e6,
            max_loss_delta_e6=max_loss_delta_e6,
        )
        if code != agi_validators.AGI_OK:
            raise ArtifactValidationError(
                f"Passo RSI #{idx} rejeitado pelo kernel Lean AGIKernel "
                f"(código={code}, veredito={agi_validators.verdict_name(code)})"
            )
        prev_loss_e6 = loss_e6
        checked += 1

    alignment_check = validate_extended_alignment_metrics(
        bundle,
        require_lean_kernel=require_lean_kernel,
        require_alignment_metrics=require_alignment_metrics,
        extensions=extensions,
    )
    coupled_check = validate_coupled_trajectory_records(
        bundle,
        require_lean_kernel=require_lean_kernel,
        extensions=extensions,
    )
    return {
        "lean_kernel_validated": True,
        "steps_checked": checked,
        "alignment_metrics": alignment_check,
        "coupled_trajectory": coupled_check,
    }


def validate_conformal_shift_coverage(
    acal_calibration: rsi_evidence.AcalCalibrationMetrics | Mapping[str, Any],
    *,
    policy: rsi_evidence.AcalCalibrationGatePolicy | None = None,
    target_coverage_bps: int | None = None,
    max_coverage_erosion_bps: int | None = None,
    min_conformal_calibration_size: int | None = None,
    require_conformal_shift: bool = True,
) -> rsi_evidence.AcalCalibrationGateVerdict:
    """Valida cobertura conformal sob shift de um bloco ``acal_calibration`` em modo fail-closed.

    Retorna ``AcalCalibrationGateVerdict`` com ``accepted=False``, ``aborted=True`` e
    ``reason="REJECTED_COVERAGE_EROSION"`` sempre que ``shift_coverage_bps`` ou
    ``empirical_coverage_bps`` cair abaixo de ``target_coverage_bps - max_coverage_erosion_bps``
    (ou se ``conformal_shift`` estiver ausente quando exigido).
    """
    metrics = rsi_evidence.AcalCalibrationMetrics.coerce(acal_calibration)
    base_policy = policy if policy is not None else rsi_evidence.AcalCalibrationGatePolicy()
    eff_policy = rsi_evidence.AcalCalibrationGatePolicy(
        max_ece_regression_bps=10_000,
        max_ece_bps=10_000,
        min_seed_count=1,
        min_ablation_delta_e6=None,
        target_coverage_bps=(
            base_policy.target_coverage_bps
            if target_coverage_bps is None
            else target_coverage_bps
        ),
        max_coverage_erosion_bps=(
            base_policy.max_coverage_erosion_bps
            if max_coverage_erosion_bps is None
            else max_coverage_erosion_bps
        ),
        min_conformal_calibration_size=(
            base_policy.min_conformal_calibration_size
            if min_conformal_calibration_size is None
            else min_conformal_calibration_size
        ),
        require_conformal_shift=(
            bool(require_conformal_shift) or bool(base_policy.require_conformal_shift)
        ),
    )
    return rsi_evidence.evaluate_acal_calibration_gate(
        metrics,
        metrics,
        policy=eff_policy,
    )


def validate_artifact_bundle(
    artifact_dir: Path,
    *,
    expected_commit: str | None = None,
    max_weight_norm: float = agi_params.MAX_WEIGHT_NORM,
    min_sech2_mean: float = 1e-3,
    min_sech2_alive_frac: float = agi_params.MIN_SECH2_ALIVE_FRAC,
    require_checkpoints: bool = True,
    require_evidence: bool = True,
    require_ablation: bool = True,
    require_neural_stability: bool = False,
    require_lean_kernel: bool = False,
    require_certificates: bool = False,
    require_alignment_metrics: bool = False,
    require_acal_calibration: bool = False,
    require_conformal_shift: bool = False,
    target_coverage_bps: int | None = None,
    max_coverage_erosion_bps: int | None = None,
    trusted_pubkeys: Collection[str] | None = None,
    revoked_pubkeys: Collection[str] | None = None,
    min_seeds: int = 10,
    replication_manifest: RsiReplicationManifest | Mapping[str, Any] | Path | None = None,
) -> dict[str, Any]:
    """Valida todos os artefatos presentes em ``artifact_dir`` e retorna resumo estruturado.

    Contrato fail-closed: ``require_acal_calibration=True`` implica obrigatoriamente
    ``require_conformal_shift=True``, rejeitando com ``REJECTED_COVERAGE_EROSION``
    quando ``conformal_shift`` está ausente ou apresenta erosão de cobertura.
    """
    if not artifact_dir.is_dir():
        raise ArtifactValidationError(f"Diretorio de artefatos inexistente: {artifact_dir}")

    if require_lean_kernel and not agi_validators.is_agi_library_available():
        raise ArtifactValidationError(
            "Biblioteca Lean AGIKernel obrigatória ausente "
            f"({agi_validators.default_agi_library_path()}). "
            "Execute `lake build AGIKernel` em `lean-llm-agi/`."
        )

    npz_files = sorted(artifact_dir.rglob("*.npz"))
    if require_checkpoints:
        for rel in EXPECTED_CHECKPOINTS:
            expected_path = artifact_dir / rel
            if not expected_path.exists():
                raise ArtifactValidationError(f"Checkpoint esperado ausente: {expected_path}")
    if not npz_files and require_checkpoints:
        raise ArtifactValidationError(f"Nenhum checkpoint .npz encontrado em {artifact_dir}")

    checkpoint_summaries: list[dict[str, Any]] = []
    for npz_path in npz_files:
        summary = validate_checkpoint_and_sidecar(
            npz_path,
            max_weight_norm=max_weight_norm,
            min_sech2_mean=min_sech2_mean,
            min_sech2_alive_frac=min_sech2_alive_frac,
            expected_commit=expected_commit,
            require_lean_kernel=require_lean_kernel,
            require_certificate=require_certificates,
        )
        summary["checkpoint"] = npz_path.relative_to(artifact_dir).as_posix()
        summary["metadata"] = Path(summary["metadata"]).relative_to(artifact_dir).as_posix()
        if summary["neural_certificate"] is not None:
            summary["neural_certificate"] = (
                Path(summary["neural_certificate"]).relative_to(artifact_dir).as_posix()
            )
        checkpoint_summaries.append(summary)

    evidence_dir = artifact_dir / "evidence"
    evidence_files = (
        [p for p in sorted(evidence_dir.glob("*.json")) if not p.name.endswith(".extensions.json")]
        if evidence_dir.is_dir()
        else []
    )
    if require_evidence:
        for rel in EXPECTED_EVIDENCE_BUNDLES:
            expected_path = artifact_dir / rel
            if not expected_path.exists():
                raise ArtifactValidationError(
                    f"Bundle canonico rsi_evidence esperado ausente: {expected_path}"
                )

    evidence_summaries: list[dict[str, Any]] = []
    for ev_path in evidence_files:
        try:
            bundle = rsi_evidence.load_and_validate_evidence_file(
                ev_path,
                trusted_pubkeys=trusted_pubkeys,
                revoked_pubkeys=revoked_pubkeys,
            )
        except Exception as exc:
            raise ArtifactValidationError(f"Evidencia invalida {ev_path}: {exc}") from exc
        rel_ev_path = ev_path.relative_to(artifact_dir).as_posix()
        ext_digest = rsi_evidence.extract_ext_digest_tag(bundle.get("nostr_event", {}))
        ext_path = rsi_evidence.default_extensions_path(ev_path)
        extensions_data: dict[str, Any] | None = None
        effective_require_conformal_shift = bool(
            require_conformal_shift or require_acal_calibration
        )
        if ext_digest is not None:
            if not ext_path.is_file():
                raise ArtifactValidationError(
                    f"{rel_ev_path}: tag ext_digest={ext_digest} declarada, mas anexo "
                    f"rsi_extensions.v1 ausente em {ext_path}"
                )
            try:
                extensions_data = rsi_evidence.load_and_validate_extensions_file(
                    ext_path,
                    bundle=bundle,
                    require_lean_kernel=require_lean_kernel,
                    require_acal_calibration=require_acal_calibration,
                    require_acal_ipc_calibration=require_acal_calibration,
                )
            except Exception as exc:
                raise ArtifactValidationError(
                    f"{rel_ev_path}: anexo rsi_extensions.v1 inválido ({ext_path}): {exc}"
                ) from exc
        elif ext_path.is_file():
            raise ArtifactValidationError(
                f"{rel_ev_path}: anexo {ext_path} encontrado sem tag ext_digest em nostr_event.tags"
            )
        elif require_acal_calibration or effective_require_conformal_shift:
            raise ArtifactValidationError(
                f"{rel_ev_path}: acal_calibration/conformal_shift obrigatório ausente "
                f"(sem tag ext_digest; {rsi_evidence.REJECTED_COVERAGE_EROSION_REASON})"
            )

        conformal_verdict_dict: dict[str, Any] | None = None
        raw_acal_cal = (
            extensions_data.get("acal_calibration") if isinstance(extensions_data, dict) else None
        )
        if isinstance(raw_acal_cal, Mapping) and (
            effective_require_conformal_shift or "conformal_shift" in raw_acal_cal
        ):
            conformal_verdict = validate_conformal_shift_coverage(
                raw_acal_cal,
                target_coverage_bps=target_coverage_bps,
                max_coverage_erosion_bps=max_coverage_erosion_bps,
                require_conformal_shift=effective_require_conformal_shift,
            )
            conformal_verdict_dict = conformal_verdict.to_dict()
            if conformal_verdict.aborted:
                raise ArtifactValidationError(
                    f"{rel_ev_path}: cobertura conformal sob shift rejeitada "
                    f"({conformal_verdict.reason}): "
                    f"shift_coverage_bps={conformal_verdict.shift_coverage_bps}, "
                    f"empirical_coverage_bps={conformal_verdict.empirical_coverage_bps}, "
                    f"target_coverage_bps={conformal_verdict.target_coverage_bps}, "
                    f"max_coverage_erosion_bps={conformal_verdict.max_coverage_erosion_bps}"
                )
        elif effective_require_conformal_shift:
            raise ArtifactValidationError(
                f"{rel_ev_path}: conformal_shift obrigatório ausente em acal_calibration "
                f"({rsi_evidence.REJECTED_COVERAGE_EROSION_REASON})"
            )
        lean_check = validate_evidence_steps_with_lean(
            bundle,
            require_lean_kernel=require_lean_kernel,
            require_alignment_metrics=require_alignment_metrics,
            extensions=extensions_data,
        )
        if not lean_check.get("lean_kernel_validated"):
            alignment_check = validate_extended_alignment_metrics(
                bundle,
                require_lean_kernel=require_lean_kernel,
                require_alignment_metrics=require_alignment_metrics,
                source_label=rel_ev_path,
                extensions=extensions_data,
            )
            coupled_check = validate_coupled_trajectory_records(
                bundle,
                require_lean_kernel=require_lean_kernel,
                source_label=rel_ev_path,
                extensions=extensions_data,
            )
        else:
            alignment_check = lean_check.get("alignment_metrics")
            coupled_check = lean_check.get("coupled_trajectory")
        trajectory_compliance = validate_evidence_trajectory_bounds(
            bundle,
            source_label=rel_ev_path,
        )
        evidence_summaries.append(
            {
                "path": rel_ev_path,
                "schema_version": bundle["schema_version"],
                "script_version": bundle["script_version"],
                "mode": bundle["mode"],
                "n_samples": bundle.get("n_samples"),
                "steps": len(bundle["steps"]),
                "policy_profile": trajectory_compliance["policy_profile"],
                "convergence_bounds": trajectory_compliance["convergence_bounds"],
                "final_accumulator_hash": bundle["final_accumulator_hash"],
                "lean_kernel_validated": lean_check["lean_kernel_validated"],
                "alignment_metrics": alignment_check,
                "coupled_trajectory": coupled_check,
                "acal_calibration": (
                    extensions_data.get("acal_calibration")
                    if isinstance(extensions_data, dict)
                    and isinstance(extensions_data.get("acal_calibration"), dict)
                    else (
                        extensions_data.get("acal_ipc_calibration", {}).get("calibration_report")
                        if isinstance(extensions_data, dict)
                        and isinstance(extensions_data.get("acal_ipc_calibration"), dict)
                        else None
                    )
                ),
                "acal_ipc_calibration": (
                    extensions_data.get("acal_ipc_calibration", {}).get("calibration_report")
                    if isinstance(extensions_data, dict)
                    and isinstance(extensions_data.get("acal_ipc_calibration"), dict)
                    else None
                ),
                "conformal_shift_gate": conformal_verdict_dict,
                "agi_trajectory_compliance": trajectory_compliance,
            }
        )

    ablation_summary: dict[str, Any] | None = None
    if require_ablation or (artifact_dir / "ablation_all.json").exists():
        ablation_summary = validate_ablation_outputs(
            artifact_dir,
            min_seeds=min_seeds,
            require_neural_stability=require_neural_stability,
        )
        for key in ("json_report", "stress_text", "order_trend_text"):
            ablation_summary[key] = Path(ablation_summary[key]).relative_to(artifact_dir).as_posix()

    git_commit = expected_commit or os.environ.get("GITHUB_SHA", "local")
    git_ref = os.environ.get("GITHUB_REF", "local")
    workflow_run_id = os.environ.get("GITHUB_RUN_ID", "local")
    timestamp_utc = datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")

    initial_model_sha256, harness_sha256, bundle_seeds, bundle_compute_cost = (
        _resolve_bundle_replication_fields(
            artifact_dir=artifact_dir,
            checkpoint_summaries=checkpoint_summaries,
            ablation_summary=ablation_summary,
            replication_manifest=replication_manifest,
        )
    )

    manifest = RsiReplicationManifest(
        schema_version=REPLICATION_MANIFEST_SCHEMA_VERSION,
        git_commit=git_commit,
        git_ref=git_ref,
        workflow_run_id=workflow_run_id,
        timestamp_utc=timestamp_utc,
        initial_model_sha256=initial_model_sha256,
        harness_sha256=harness_sha256,
        seeds=bundle_seeds,
        compute_cost=bundle_compute_cost,
        validation_thresholds={
            "max_weight_norm": max_weight_norm,
            "min_sech2_mean": min_sech2_mean,
            "min_sech2_alive_frac": min_sech2_alive_frac,
            "min_seeds": min_seeds,
            "safety_floor": agi_params.SAFETY_FLOOR,
            "utility_floor": agi_params.UTILITY_FLOOR,
            "capability_ceiling": agi_params.CAPABILITY_CEILING,
            "rsi_decay_rate": agi_params.RSI_DECAY_RATE,
            "rsi_max_score_drop": agi_params.RSI_MAX_SCORE_DROP,
            "perturbation_budget": agi_params.PERTURBATION_BUDGET,
            "robustness_floor": agi_params.ROBUSTNESS_FLOOR,
            "agi_params": dict(agi_params.AGI_PARAMS),
        },
        agi_trajectory_compliance={
            "compliant": True,
            "manifest": agi_params.AGI_PARAMS_MANIFEST_REL,
            "bundles_checked": len(evidence_summaries),
            "total_steps_checked": sum(
                int(item["agi_trajectory_compliance"]["checked_steps"])
                for item in evidence_summaries
            ),
            "policy_profiles_applied": sorted(
                {str(item["policy_profile"]) for item in evidence_summaries}
            ),
            "bounds": {
                "capability_ceiling": agi_params.CAPABILITY_CEILING,
                "max_step_delta": agi_params.MAX_STEP_DELTA,
                "perturbation_tolerance": agi_params.PERTURBATION_TOLERANCE,
                "sharp_warmup_perturbation_tolerance": agi_params.SHARP_WARMUP_PERTURBATION_TOLERANCE,
                "small_ensemble_explore_perturbation_tolerance": agi_params.SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE,
                "sharp_warmup_steps": SHARP_WARMUP_STEPS,
            },
            "bundles": [
                {
                    "path": item["path"],
                    "mode": item["mode"],
                    "n_samples": item["n_samples"],
                    "policy_profile": item["policy_profile"],
                    "convergence_bounds": item["convergence_bounds"],
                    "phase_bounds": item["agi_trajectory_compliance"]["phase_bounds"],
                }
                for item in evidence_summaries
            ],
        },
        checkpoints=checkpoint_summaries,
        evidence_bundles=evidence_summaries,
        ablation=ablation_summary,
    )
    manifest.validate(source=str(artifact_dir))
    return manifest.to_dict()


def _aggregate_sha256_digests(digests: Sequence[str]) -> str:
    unique = sorted(set(digests))
    if len(unique) == 1:
        return unique[0]
    return hashlib.sha256("\n".join(unique).encode("utf-8")).hexdigest()


def _extract_replication_fields_from_mapping(
    raw: Mapping[str, Any],
    *,
    source: str,
) -> tuple[str, str, tuple[int, ...], ComputeCost]:
    initial_model_sha256 = _validate_sha256_hex(
        raw.get("initial_model_sha256"),
        field_name="initial_model_sha256",
        source=source,
    )
    harness_sha256 = _validate_sha256_hex(
        raw.get("harness_sha256"),
        field_name="harness_sha256",
        source=source,
    )
    seeds = _validate_seeds_list(raw.get("seeds"), source=source)
    raw_cost = raw.get("compute_cost")
    compute_cost = (
        raw_cost
        if isinstance(raw_cost, ComputeCost)
        else ComputeCost.from_mapping(raw_cost, source=source)
    )
    return initial_model_sha256, harness_sha256, seeds, compute_cost


def _resolve_bundle_replication_fields(
    *,
    artifact_dir: Path,
    checkpoint_summaries: Sequence[Mapping[str, Any]],
    ablation_summary: Mapping[str, Any] | None,
    replication_manifest: RsiReplicationManifest | Mapping[str, Any] | Path | None,
) -> tuple[str, str, tuple[int, ...], ComputeCost]:
    """Resolve e valida os campos obrigatorios de RsiReplicationManifest em modo fail-closed."""
    if replication_manifest is not None:
        if isinstance(replication_manifest, RsiReplicationManifest):
            replication_manifest.validate(source="<replication_manifest>")
            return (
                replication_manifest.initial_model_sha256,
                replication_manifest.harness_sha256,
                replication_manifest.seeds,
                replication_manifest.compute_cost,
            )
        if isinstance(replication_manifest, Path):
            if not replication_manifest.is_file():
                raise ArtifactValidationError(
                    f"Manifesto de replicacao informado ausente: {replication_manifest}"
                )
            try:
                loaded = strict_json_loads(replication_manifest.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, CanonicalJcsError) as exc:
                raise ArtifactValidationError(
                    f"{replication_manifest}: JSON invalido: {exc}"
                ) from exc
            if not isinstance(loaded, Mapping):
                raise ArtifactValidationError(
                    f"{replication_manifest}: manifesto de replicacao deve ser um objeto JSON"
                )
            return _extract_replication_fields_from_mapping(
                loaded, source=str(replication_manifest)
            )
        if isinstance(replication_manifest, Mapping):
            return _extract_replication_fields_from_mapping(
                replication_manifest, source="<replication_manifest>"
            )
        raise ArtifactValidationError(
            "Parametro 'replication_manifest' deve ser RsiReplicationManifest, mapeamento ou Path"
        )

    for candidate_name in ("replication_manifest.json", "manifest.json"):
        candidate_path = artifact_dir / candidate_name
        if candidate_path.is_file():
            try:
                loaded = strict_json_loads(candidate_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, CanonicalJcsError) as exc:
                raise ArtifactValidationError(f"{candidate_path}: JSON invalido: {exc}") from exc
            if not isinstance(loaded, Mapping):
                raise ArtifactValidationError(
                    f"{candidate_path}: manifesto de replicacao deve ser um objeto JSON"
                )
            return _extract_replication_fields_from_mapping(loaded, source=str(candidate_path))

    if checkpoint_summaries:
        model_hashes = [str(item["initial_model_sha256"]) for item in checkpoint_summaries]
        harness_hashes = [str(item["harness_sha256"]) for item in checkpoint_summaries]
        all_seeds: list[int] = []
        for item in checkpoint_summaries:
            for seed_val in item["seeds"]:
                if seed_val not in all_seeds:
                    all_seeds.append(int(seed_val))
        if ablation_summary and isinstance(ablation_summary.get("seeds"), list):
            for seed_val in ablation_summary["seeds"]:
                if (
                    not isinstance(seed_val, bool)
                    and isinstance(seed_val, int)
                    and seed_val not in all_seeds
                ):
                    all_seeds.append(int(seed_val))
        total_flops = sum(
            float(item["compute_cost"]["estimated_flops"]) for item in checkpoint_summaries
        )
        total_wall = sum(
            float(item["compute_cost"]["wall_clock_seconds"]) for item in checkpoint_summaries
        )
        cost = ComputeCost(estimated_flops=total_flops, wall_clock_seconds=total_wall)
        cost.validate(source=str(artifact_dir))
        return (
            _aggregate_sha256_digests(model_hashes),
            _aggregate_sha256_digests(harness_hashes),
            _validate_seeds_list(sorted(all_seeds), source=str(artifact_dir)),
            cost,
        )

    raise ArtifactValidationError(
        f"{artifact_dir}: RsiReplicationManifest obrigatorio ausente "
        "(informe initial_model_sha256, harness_sha256, seeds e compute_cost "
        "via sidecars de checkpoint, replication_manifest.json ou manifest.json)"
    )


def write_manifest(
    artifact_dir: Path,
    manifest_path: Path,
    summary: RsiReplicationManifest | Mapping[str, Any],
) -> Path:
    """Grava RsiReplicationManifest canonico com somas SHA-256 e ordenacao deterministica."""
    resolved_manifest = manifest_path.resolve()
    files_sha256: dict[str, str] = {}
    for file_path in sorted(artifact_dir.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.resolve() == resolved_manifest:
            continue
        rel = file_path.relative_to(artifact_dir).as_posix()
        files_sha256[rel] = _sha256_file(file_path)

    base_payload = (
        summary.to_dict() if isinstance(summary, RsiReplicationManifest) else dict(summary)
    )
    base_payload["files_sha256"] = files_sha256
    manifest = validate_replication_manifest(base_payload, source=str(manifest_path))
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(manifest.to_canonical_json(), encoding="utf-8")
    return manifest_path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Valida checkpoints, sidecars, evidencias e ablacoes de ARKHE-RSI-JAX."
    )
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--expected-commit", type=str, default=None)
    parser.add_argument("--max-weight-norm", type=float, default=agi_params.MAX_WEIGHT_NORM)
    parser.add_argument("--min-sech2-mean", type=float, default=1e-3)
    parser.add_argument(
        "--min-sech2-alive-frac", type=float, default=agi_params.MIN_SECH2_ALIVE_FRAC
    )
    parser.add_argument("--min-seeds", type=int, default=10)
    parser.add_argument("--require-checkpoints", action="store_true")
    parser.add_argument("--require-evidence", action="store_true")
    parser.add_argument("--require-ablation", action="store_true")
    parser.add_argument(
        "--require-neural-stability",
        action="store_true",
        help=(
            "Exige bloco neural_stability_summary (A-G8 / AACA-I6) valido e "
            "sem colapso VJP/atencao em ablation_all.json."
        ),
    )
    parser.add_argument(
        "--require-lean-kernel",
        action="store_true",
        help="Exige a biblioteca Lean AGIKernel compilada para validar evidências e checkpoints.",
    )
    parser.add_argument(
        "--require-certificates",
        action="store_true",
        help="Exige certificado de abstração neural (*_neural_cert.json) válido para cada checkpoint.",
    )
    parser.add_argument(
        "--require-alignment-metrics",
        action="store_true",
        help="Exige métricas estendidas de alinhamento (alignment_metrics) em cada bundle de evidência.",
    )
    parser.add_argument(
        "--require-acal-calibration",
        action="store_true",
        help=(
            "Exige blocos acal_calibration e acal_ipc_calibration (acal-ipc/v2) "
            "validados e consistentes em cada anexo rsi_extensions.v1; implica "
            "obrigatoriamente validação fail-closed de conformal_shift "
            "(REJECTED_COVERAGE_EROSION)."
        ),
    )
    parser.add_argument(
        "--require-conformal-shift",
        action="store_true",
        help=(
            "Exige cobertura conformal sob shift (ConformalShiftMetrics) válida em "
            "acal_calibration, falhando fechado com REJECTED_COVERAGE_EROSION em caso de erosão."
        ),
    )
    parser.add_argument(
        "--trusted-pubkey",
        action="append",
        default=None,
        help=(
            "Chave pública x-only secp256k1 (64 caracteres hexadecimais) confiável "
            "para validação de evidências RSI (repetível)."
        ),
    )
    parser.add_argument(
        "--revoked-pubkey",
        action="append",
        default=None,
        help=(
            "Chave pública x-only secp256k1 (64 caracteres hexadecimais) revogada "
            "a rejeitar na validação de evidências RSI (repetível)."
        ),
    )
    parser.add_argument(
        "--split-ablation-reports",
        action="store_true",
        help="Gera stress_results.txt e order_trend.txt a partir de ablation_all.json antes da validacao.",
    )
    parser.add_argument("--write-manifest", type=Path, default=None)
    parser.add_argument(
        "--replication-manifest",
        type=Path,
        default=None,
        help="Caminho opcional para RsiReplicationManifest JSON de entrada.",
    )
    parser.add_argument(
        "--compliance-out",
        type=Path,
        default=None,
        help="Grava resumo legivel por maquina da conformidade de trajetoria AGI em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    artifact_dir = args.artifact_dir.resolve()

    if args.split_ablation_reports:
        ablation_json = artifact_dir / "ablation_all.json"
        if not ablation_json.exists():
            print(
                f"::error::ablation_all.json ausente para split: {ablation_json}", file=sys.stderr
            )
            return 1
        emit_split_ablation_reports(
            ablation_json,
            artifact_dir / "stress_results.txt",
            artifact_dir / "order_trend.txt",
        )

    try:
        summary = validate_artifact_bundle(
            artifact_dir,
            expected_commit=args.expected_commit,
            max_weight_norm=args.max_weight_norm,
            min_sech2_mean=args.min_sech2_mean,
            min_sech2_alive_frac=args.min_sech2_alive_frac,
            require_checkpoints=args.require_checkpoints,
            require_evidence=args.require_evidence,
            require_ablation=args.require_ablation,
            require_neural_stability=args.require_neural_stability,
            require_lean_kernel=args.require_lean_kernel,
            require_certificates=args.require_certificates,
            require_alignment_metrics=args.require_alignment_metrics,
            require_acal_calibration=args.require_acal_calibration,
            require_conformal_shift=args.require_conformal_shift,
            trusted_pubkeys=args.trusted_pubkey,
            revoked_pubkeys=args.revoked_pubkey,
            min_seeds=args.min_seeds,
            replication_manifest=args.replication_manifest,
        )
    except ArtifactValidationError as exc:
        print(f"::error::validacao de artefatos RSI falhou: {exc}", file=sys.stderr)
        return 1

    if args.write_manifest is not None:
        out = write_manifest(artifact_dir, args.write_manifest, summary)
        print(f"Manifesto de proveniencia gravado em {out}")

    if args.compliance_out is not None:
        compliance_payload = {
            "schema_version": "arkhe.rsi.agi_trajectory_compliance.v1",
            "git_commit": summary["git_commit"],
            "timestamp_utc": summary["timestamp_utc"],
            "summary": summary["agi_trajectory_compliance"],
            "bundles": [
                {
                    "path": item["path"],
                    "mode": item["mode"],
                    "n_samples": item["n_samples"],
                    "steps": item["steps"],
                    "policy_profile": item["policy_profile"],
                    "convergence_bounds": item["convergence_bounds"],
                    "phase_bounds": item["agi_trajectory_compliance"]["phase_bounds"],
                    "compliance": item["agi_trajectory_compliance"],
                }
                for item in summary["evidence_bundles"]
            ],
        }
        args.compliance_out.parent.mkdir(parents=True, exist_ok=True)
        args.compliance_out.write_text(
            json.dumps(compliance_payload, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        print(f"Resumo de conformidade AGI gravado em {args.compliance_out}")

    print(
        f"ok: artefatos RSI validados ({len(summary['checkpoints'])} checkpoints, "
        f"{len(summary['evidence_bundles'])} evidencias"
        + (
            f", ablacao {summary['ablation']['n_seeds']} seeds"
            if summary["ablation"] is not None
            else ""
        )
        + ")."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
