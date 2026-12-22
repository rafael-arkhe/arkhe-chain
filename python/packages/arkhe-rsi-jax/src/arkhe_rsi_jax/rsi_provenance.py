"""Shared provenance and hyperparameter metadata builders for arkhe-rsi-jax.

Centralizes git commit resolution, UTC timestamps, runtime package versions,
and standardized provenance/hyperparameter envelopes for ``arkhe_rsi_v3_1.py``,
``arkhe_rsi_v3_3.py``, and ``interference_transformer.py``.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from arkhe_rsi_jax import rsi_evidence

PROVENANCE_SCHEMA_VERSION = rsi_evidence.PROVENANCE_SCHEMA_VERSION
FAMILY_SCOPE_PER_SUITE = "per_suite"
REQUIRED_PAIRED_CI_FIELDS = frozenset(
    {
        "ci_95_low",
        "ci_95_high",
        "ci_adjusted_low",
        "ci_adjusted_high",
        "ci_adjusted_level",
    }
)


def _require_finite_number(value: Any, *, field_name: str, source: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{source}: campo '{field_name}' deve ser numérico finito (recebido: {value!r})"
        )
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{source}: campo '{field_name}' deve ser finito (recebido: {value!r})")
    return num


def _require_positive_int(value: Any, *, field_name: str, source: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(
            f"{source}: campo '{field_name}' deve ser inteiro >= 1 (recebido: {value!r})"
        )
    return int(value)


def validate_paired_summary_contract(
    paired: Any,
    *,
    expected_n_tests: int | None = None,
    source: str = "<paired>",
    level_tol: float = 1e-6,
) -> dict[str, Any]:
    """Valida o contrato estatístico fail-closed do bloco ``paired`` de ablação.

    Garante separação explícita entre o IC nominal de 95% (``ci_95_low``/``ci_95_high``)
    e o IC ajustado por Bonferroni (``ci_adjusted_low``/``ci_adjusted_high``/
    ``ci_adjusted_level``), bem como alinhamento estrito ``n_comparisons == n_tests``.
    """
    if not isinstance(paired, Mapping):
        raise ValueError(f"{source}: bloco 'paired' deve ser um mapeamento JSON")

    alpha = _require_finite_number(paired.get("alpha"), field_name="alpha", source=source)
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"{source}: 'alpha' deve estar em (0, 1) (recebido: {alpha!r})")

    n_comparisons = _require_positive_int(
        paired.get("n_comparisons"), field_name="n_comparisons", source=source
    )
    n_tests = _require_positive_int(paired.get("n_tests"), field_name="n_tests", source=source)
    if n_comparisons != n_tests:
        raise ValueError(
            f"{source}: n_comparisons ({n_comparisons}) diverge de n_tests ({n_tests})"
        )
    if expected_n_tests is not None and n_tests != int(expected_n_tests):
        raise ValueError(
            f"{source}: n_tests ({n_tests}) diverge do tamanho da suíte ({int(expected_n_tests)})"
        )

    expected_alpha_adjusted = alpha / n_tests
    alpha_adjusted = _require_finite_number(
        paired.get("alpha_adjusted"), field_name="alpha_adjusted", source=source
    )
    if not math.isclose(alpha_adjusted, expected_alpha_adjusted, rel_tol=1e-6, abs_tol=1e-9):
        raise ValueError(
            f"{source}: alpha_adjusted ({alpha_adjusted}) diverge de alpha / n_tests "
            f"({expected_alpha_adjusted})"
        )

    missing_ci = sorted(k for k in REQUIRED_PAIRED_CI_FIELDS if k not in paired)
    if missing_ci:
        raise ValueError(f"{source}: campos de IC obrigatórios ausentes: {missing_ci}")

    ci_95_low = _require_finite_number(paired["ci_95_low"], field_name="ci_95_low", source=source)
    ci_95_high = _require_finite_number(
        paired["ci_95_high"], field_name="ci_95_high", source=source
    )
    if ci_95_low > ci_95_high:
        raise ValueError(f"{source}: ci_95_low ({ci_95_low}) > ci_95_high ({ci_95_high})")

    ci_adjusted_low = _require_finite_number(
        paired["ci_adjusted_low"], field_name="ci_adjusted_low", source=source
    )
    ci_adjusted_high = _require_finite_number(
        paired["ci_adjusted_high"], field_name="ci_adjusted_high", source=source
    )
    if ci_adjusted_low > ci_adjusted_high:
        raise ValueError(
            f"{source}: ci_adjusted_low ({ci_adjusted_low}) > ci_adjusted_high ({ci_adjusted_high})"
        )

    ci_adjusted_level = _require_finite_number(
        paired["ci_adjusted_level"], field_name="ci_adjusted_level", source=source
    )
    expected_level = 1.0 - expected_alpha_adjusted
    if not math.isclose(ci_adjusted_level, expected_level, rel_tol=1e-6, abs_tol=level_tol):
        raise ValueError(
            f"{source}: ci_adjusted_level ({ci_adjusted_level:.8f}) diverge de "
            f"1 - alpha / n_tests ({expected_level:.8f})"
        )

    return {
        "alpha": alpha,
        "alpha_adjusted": alpha_adjusted,
        "n_comparisons": n_comparisons,
        "n_tests": n_tests,
        "ci_95_low": ci_95_low,
        "ci_95_high": ci_95_high,
        "ci_adjusted_low": ci_adjusted_low,
        "ci_adjusted_high": ci_adjusted_high,
        "ci_adjusted_level": ci_adjusted_level,
    }


def get_git_commit(repo_dir: str | Path | None = None) -> str:
    """Resolve current git HEAD commit SHA, degrading gracefully to 'unknown'."""
    return rsi_evidence.get_git_commit(repo_dir)


def utc_timestamp_now() -> str:
    """Return current UTC ISO-8601 timestamp ending in 'Z'."""
    return rsi_evidence.utc_timestamp_now()


def collect_runtime_versions(
    *,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
) -> dict[str, str]:
    """Collect sorted runtime software versions for provenance records."""
    return rsi_evidence.collect_runtime_versions(
        jax_module=jax_module,
        numpy_module=numpy_module,
        extra_packages=extra_packages,
    )


def build_provenance(
    *,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build a standardized provenance block with git_commit, timestamp_utc, and versions."""
    resolved_versions = (
        collect_runtime_versions(
            jax_module=jax_module,
            numpy_module=numpy_module,
            extra_packages=extra_packages,
        )
        if versions is None
        else {str(k): str(v) for k, v in sorted(versions.items())}
    )
    return {
        "git_commit": get_git_commit(repo_dir) if git_commit is None else str(git_commit),
        "timestamp_utc": utc_timestamp_now() if timestamp_utc is None else str(timestamp_utc),
        "versions": resolved_versions,
    }


def build_training_hyperparams(
    *,
    seed: int,
    dim: int,
    n_samples: int,
    pert: float,
    steps: int,
    lr: float,
    mode: str,
    optimizer: str,
    clip_norm: float,
    eig_jitter: float,
    train_key_mode: str,
    weight_decay: float,
    max_weight_norm: float,
    warmup_steps: int,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standardized hyperparameter record for RSI training scripts."""
    record: dict[str, Any] = {
        "seed": int(seed),
        "dim": int(dim),
        "n_samples": int(n_samples),
        "pert": float(pert),
        "steps": int(steps),
        "lr": float(lr),
        "mode": str(mode),
        "optimizer": str(optimizer),
        "clip_norm": float(clip_norm),
        "eig_jitter": float(eig_jitter),
        "train_key_mode": str(train_key_mode),
        "weight_decay": float(weight_decay),
        "max_weight_norm": float(max_weight_norm),
        "warmup_steps": int(warmup_steps),
    }
    if extra:
        record.update(extra)
    return dict(sorted(record.items()))


def build_training_metadata(
    *,
    script_version: str,
    hyperparams: Mapping[str, Any],
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    repo_dir: str | Path | None = None,
    initial_model_sha256: str | None = None,
    harness_sha256: str | None = None,
    seeds: Sequence[int] | None = None,
    compute_cost: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a validated ``rsi_training_metadata`` provenance envelope."""
    prov = build_provenance(
        git_commit=git_commit,
        timestamp_utc=timestamp_utc,
        versions=versions,
        jax_module=jax_module,
        numpy_module=numpy_module,
        repo_dir=repo_dir,
    )
    payload_fields: dict[str, Any] = {}
    if initial_model_sha256 is not None:
        payload_fields["initial_model_sha256"] = str(initial_model_sha256)
    if harness_sha256 is not None:
        payload_fields["harness_sha256"] = str(harness_sha256)
    if seeds is not None:
        payload_fields["seeds"] = [int(s) for s in seeds]
    elif "seed" in hyperparams:
        payload_fields["seeds"] = [int(hyperparams["seed"])]
    if compute_cost is not None:
        payload_fields["compute_cost"] = {
            "estimated_flops": float(compute_cost["estimated_flops"]),
            "wall_clock_seconds": float(compute_cost["wall_clock_seconds"]),
        }
    return rsi_evidence.build_provenance_envelope(
        artifact_kind="rsi_training_metadata",
        script_version=script_version,
        hyperparams=hyperparams,
        payload_fields=payload_fields or None,
        git_commit=prov["git_commit"],
        timestamp_utc=prov["timestamp_utc"],
        versions=prov["versions"],
    )


def build_interference_hyperparams(
    *,
    steps: int,
    batch_size: int,
    eval_n: int,
    lr: float,
    max_grad_norm: float,
    seq_len: int,
    alpha: float,
    alpha_adjusted: float | None = None,
    n_comparisons: int | None = None,
    bootstrap_resamples: int,
    bootstrap_seed: int,
    family_scope: str = FAMILY_SCOPE_PER_SUITE,
    suite_comparisons: Mapping[str, int] | None = None,
    weight_decay: float = 0.0,
    max_weight_norm: float = 0.0,
    warmup_steps: int = 0,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a standardized hyperparameter record for interference_transformer.py."""
    record: dict[str, Any] = {
        "steps": int(steps),
        "batch_size": int(batch_size),
        "eval_n": int(eval_n),
        "lr": float(lr),
        "max_grad_norm": float(max_grad_norm),
        "seq_len": int(seq_len),
        "alpha": float(alpha),
        "family_scope": str(family_scope),
        "bootstrap_resamples": int(bootstrap_resamples),
        "bootstrap_seed": int(bootstrap_seed),
        "weight_decay": float(weight_decay),
        "max_weight_norm": float(max_weight_norm),
        "warmup_steps": int(warmup_steps),
    }
    if alpha_adjusted is not None:
        record["alpha_adjusted"] = float(alpha_adjusted)
    if n_comparisons is not None:
        record["n_comparisons"] = int(n_comparisons)
    if suite_comparisons is not None:
        record["suite_comparisons"] = {
            str(suite_name): int(count) for suite_name, count in sorted(suite_comparisons.items())
        }
    if extra:
        record.update(extra)
    return dict(sorted(record.items()))


def build_interference_report(
    *,
    status: str,
    suite: str,
    seeds: Sequence[int],
    hyperparams: Mapping[str, Any],
    suites: Mapping[str, Any],
    regimes: Sequence[Mapping[str, Any]],
    non_finite_count: int,
    script_version: str = "interference-transformer-v1",
    error: Mapping[str, Any] | None = None,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    jax_module: Any = None,
    numpy_module: Any = None,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build a validated ``interference_ablation_report`` envelope with embedded provenance."""
    prov = build_provenance(
        git_commit=git_commit,
        timestamp_utc=timestamp_utc,
        versions=versions,
        jax_module=jax_module,
        numpy_module=numpy_module,
        repo_dir=repo_dir,
    )
    payload_fields: dict[str, Any] = {
        "status": str(status),
        "suite": str(suite),
        "seeds": [int(s) for s in seeds],
        "non_finite_count": int(non_finite_count),
        "suites": dict(suites),
        "regimes": list(regimes),
        "provenance": prov,
    }
    if error is not None:
        payload_fields["error"] = dict(error)
    return rsi_evidence.build_provenance_envelope(
        artifact_kind="interference_ablation_report",
        script_version=script_version,
        hyperparams=hyperparams,
        payload_fields=payload_fields,
        git_commit=prov["git_commit"],
        timestamp_utc=prov["timestamp_utc"],
        versions=prov["versions"],
    )


def write_provenance_json(path: str | Path, envelope: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON provenance envelope to disk."""
    return rsi_evidence.write_provenance_envelope(path, envelope)
