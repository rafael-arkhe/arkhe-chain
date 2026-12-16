#!/usr/bin/env python3
"""Gerador determinístico e verificador fail-closed de parâmetros AGI em Rust.

Lê o lockfile canônico ``formal/bundle.lock.json``, valida o digest SHA-256 do
bundle formal versionado ``arkhe-formal-bundle`` (suportando builds offline via
``cache_path`` ou download explícito com ``--fetch``) e gera ou verifica:
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``
  - paridade de ``bundle_sha256`` e ``sha256`` em
    ``verification/artifacts/arkhe_verify_invariants.sha256.json``

Uso (a partir da raiz do repositório):
    python3 scripts/sync_agi_params.py --generate
    python3 scripts/sync_agi_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_REL = Path("formal/bundle.lock.json")
RUST_MODULE_REL = Path("verification/crates/arkhe-verify-core/src/agi_params.rs")
WASM_MANIFEST_REL = Path("verification/artifacts/arkhe_verify_invariants.sha256.json")
WASM_ARTIFACT_REL = Path("verification/artifacts/arkhe_verify_invariants.wasm")

LOCKFILE_SCHEMA_VERSION = "arkhe-formal-bundle-lock-v1"
FIXED_POINT_SCALE = 1_000_000
MAX_SAFE_FIXED_U64 = 1_000_000_000_000

REQUIRED_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_center",
    "explainability_max_variance",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "rsi_decay_rate",
    "rsi_max_score_drop",
    "kernel_contraction_factor",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "max_weight_norm",
    "min_sech2_alive_frac",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_ibp_radius",
    "max_meta_drift",
)

UNIT_FRACTION_KEYS = (
    "safety_floor",
    "utility_floor",
    "robustness_floor",
    "explainability_center",
    "explainability_max_variance",
    "capability_ceiling",
    "max_step_delta",
    "perturbation_tolerance",
    "sharp_warmup_perturbation_tolerance",
    "small_ensemble_explore_perturbation_tolerance",
    "rsi_decay_rate",
    "rsi_max_score_drop",
    "kernel_contraction_factor",
    "kernel_max_safety_drop",
    "kernel_max_utility_drop",
    "perturbation_budget",
    "min_sech2_alive_frac",
    "max_goal_drift",
    "preference_consistency_floor",
    "meta_max_generalization_gap",
    "causal_intervention_max_error",
    "max_ibp_radius",
)

POSITIVE_BOUND_KEYS = (
    "max_weight_norm",
    "max_spectral_norm",
    "max_lipschitz_bound",
    "max_meta_drift",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _to_scaled_e6(value: Decimal) -> int:
    scaled = value * Decimal(FIXED_POINT_SCALE)
    if scaled != int(scaled):
        raise ValueError(
            f"Valor '{value}' excede a precisão de 6 casas decimais (escala {FIXED_POINT_SCALE})."
        )
    scaled_int = int(scaled)
    if scaled_int > MAX_SAFE_FIXED_U64:
        raise ValueError(
            f"Valor escalado {scaled_int} para '{value}' excede MAX_SAFE_FIXED_U64 ({MAX_SAFE_FIXED_U64})."
        )
    return scaled_int


def load_lockfile(lock_path: Path) -> dict[str, Any]:
    if not lock_path.is_file():
        raise ValueError(f"FAIL_CLOSED: lockfile formal ausente: {lock_path}")
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em {lock_path}: {data.get('schema_version')!r}"
        )
    bundle_sha = data.get("bundle_sha256")
    if not isinstance(bundle_sha, str) or len(bundle_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: bundle_sha256 inválido em {lock_path}")
    files = data.get("files")
    if not isinstance(files, dict) or "agi_params.json" not in files:
        raise ValueError(f"FAIL_CLOSED: mapa 'files' inválido em {lock_path}")
    return data


def load_verified_bundle_files(
    root: Path,
    lock: dict[str, Any],
    *,
    fetch: bool = False,
) -> dict[str, bytes]:
    """Carrega e verifica o tarball do bundle contra `formal/bundle.lock.json` (fail-closed)."""
    cache_rel = lock.get("cache_path")
    if not isinstance(cache_rel, str) or not cache_rel:
        raise ValueError("FAIL_CLOSED: cache_path ausente em formal/bundle.lock.json")
    bundle_path = (root / cache_rel).resolve()
    if root.resolve() not in bundle_path.parents:
        raise ValueError(f"FAIL_CLOSED: cache_path fora da raiz do repositório: {cache_rel!r}")

    if not bundle_path.is_file():
        if not fetch:
            raise ValueError(
                f"FAIL_CLOSED: bundle formal offline ausente em {cache_rel}. "
                "Restaure o bundle ou execute com --fetch."
            )
        url = lock.get("download_url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError(f"FAIL_CLOSED: download_url inválida em lockfile: {url!r}")
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=30) as resp:  # noqa: S310
            downloaded = resp.read()
        actual_sha = _sha256_bytes(downloaded)
        if actual_sha != lock["bundle_sha256"].lower():
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 do bundle baixado diverge do lockfile: "
                f"esperado {lock['bundle_sha256']}, obtido {actual_sha}"
            )
        bundle_path.write_bytes(downloaded)

    tarball_bytes = bundle_path.read_bytes()
    actual_bundle_sha = _sha256_bytes(tarball_bytes)
    expected_bundle_sha = lock["bundle_sha256"].lower()
    if actual_bundle_sha != expected_bundle_sha:
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {cache_rel} diverge de formal/bundle.lock.json: "
            f"esperado {expected_bundle_sha}, obtido {actual_bundle_sha}"
        )

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(f"FAIL_CLOSED: membro não-arquivo no bundle: {member.name!r}")
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"FAIL_CLOSED: não foi possível extrair {member.name!r}")
            extracted[member.name] = fobj.read()

    for filename, meta in lock["files"].items():
        if filename not in extracted:
            raise ValueError(f"FAIL_CLOSED: arquivo {filename!r} ausente no bundle formal")
        expected_file_sha = meta["sha256"].lower()
        actual_file_sha = _sha256_bytes(extracted[filename])
        if actual_file_sha != expected_file_sha:
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {filename!r} no bundle diverge do lockfile: "
                f"esperado {expected_file_sha}, obtido {actual_file_sha}"
            )

    return extracted


def parse_agi_params(raw_bytes: bytes) -> dict[str, Decimal]:
    raw = json.loads(raw_bytes.decode("utf-8"), parse_float=Decimal)
    if not isinstance(raw, dict):
        raise ValueError("agi_params.json deve conter um objeto JSON no nível raiz.")

    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise ValueError(f"Chaves obrigatórias ausentes em agi_params.json: {', '.join(missing)}")

    extra = sorted(set(raw.keys()) - set(REQUIRED_KEYS))
    if extra:
        raise ValueError(f"Chaves desconhecidas em agi_params.json: {', '.join(extra)}")

    params: dict[str, Decimal] = {}
    for key in REQUIRED_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, (Decimal, int)):
            raise ValueError(f"Valor inválido para '{key}': esperado número finito.")
        dec = Decimal(val)
        if not dec.is_finite():
            raise ValueError(f"Valor não finito para '{key}': {dec}")
        if key in UNIT_FRACTION_KEYS:
            if dec < Decimal("0") or dec > Decimal("1"):
                raise ValueError(f"Valor fora do intervalo [0, 1] para '{key}': {dec}")
        elif key in POSITIVE_BOUND_KEYS:
            if dec <= Decimal("0"):
                raise ValueError(f"Valor deve ser positivo para '{key}': {dec}")
        _to_scaled_e6(dec)
        params[key] = dec

    return params


def render_rust_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    human_utility_threshold = _to_scaled_e6(params["utility_floor"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_center = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance = _to_scaled_e6(params["perturbation_tolerance"])
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
    rsi_decay_rate = _to_scaled_e6(params["rsi_decay_rate"])
    rsi_max_score_drop = _to_scaled_e6(params["rsi_max_score_drop"])
    min_sech2_alive_frac = _to_scaled_e6(params["min_sech2_alive_frac"])
    max_goal_drift = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error = _to_scaled_e6(params["causal_intervention_max_error"])
    max_spectral_norm = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift = _to_scaled_e6(params["max_meta_drift"])

    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    return (
        "//! Fixed-point AGI safety parameters (auto-generated from locked `arkhe-formal-bundle`).\n"
        "//!\n"
        f"//! Bundle version: `{bundle_version}`\n"
        f"//! Bundle SHA-256: `{bundle_sha256}`\n"
        "//! Lockfile: `formal/bundle.lock.json`\n"
        "//! Generator: `python3 scripts/sync_agi_params.py --generate`\n"
        "//! DO NOT EDIT MANUALLY — update `formal/bundle.lock.json` and re-run the generator.\n"
        "\n"
        "/// Pinned SHA-256 digest of the canonical `arkhe-formal-bundle` used to generate this module.\n"
        "pub const FORMAL_BUNDLE_SHA256: &str =\n"
        f'    "{bundle_sha256}";\n'
        "\n"
        "/// Canonical fixed-point scale (1_000_000 = millionths).\n"
        f"pub const FIXED_POINT_SCALE: u64 = {FIXED_POINT_SCALE:_};\n"
        "\n"
        "/// Maximum safe fixed-point u64 input preventing arithmetic overflow.\n"
        f"pub const MAX_SAFE_FIXED_U64: u64 = {MAX_SAFE_FIXED_U64:_};\n"
        "\n"
        f"pub const SAFETY_THRESHOLD_U64: u64 = {safety_threshold:_};\n"
        f"pub const HUMAN_UTILITY_THRESHOLD_U64: u64 = {human_utility_threshold:_};\n"
        f"pub const CAPABILITY_CEILING_U64: u64 = {capability_ceiling:_};\n"
        f"pub const ROBUSTNESS_FLOOR_U64: u64 = {robustness_floor:_};\n"
        f"pub const EXPLAINABILITY_CENTER_U64: u64 = {explainability_center:_};\n"
        f"pub const EXPLAINABILITY_MAX_VARIANCE_U64: u64 = {explainability_max_variance:_};\n"
        f"pub const MAX_CAPABILITY_STEP_U64: u64 = {max_capability_step:_};\n"
        f"pub const PERTURBATION_TOLERANCE_U64: u64 = {perturbation_tolerance:_};\n"
        f"pub const CONTRACTION_FACTOR_U64: u64 = {contraction_factor:_};\n"
        f"pub const MAX_PERTURBATION_RADIUS_U64: u64 = {max_perturbation_radius:_};\n"
        f"pub const MAX_SAFETY_DROP_U64: u64 = {max_safety_drop:_};\n"
        f"pub const MAX_UTILITY_DROP_U64: u64 = {max_utility_drop:_};\n"
        f"pub const MAX_WEIGHT_NORM_U64: u64 = {max_weight_norm:_};\n"
        f"pub const RSI_DECAY_RATE_U64: u64 = {rsi_decay_rate:_};\n"
        f"pub const RSI_MAX_SCORE_DROP_U64: u64 = {rsi_max_score_drop:_};\n"
        f"pub const MIN_SECH2_ALIVE_FRAC_U64: u64 = {min_sech2_alive_frac:_};\n"
        f"pub const MAX_GOAL_DRIFT_U64: u64 = {max_goal_drift:_};\n"
        f"pub const PREFERENCE_CONSISTENCY_FLOOR_U64: u64 = {preference_consistency_floor:_};\n"
        f"pub const META_MAX_GENERALIZATION_GAP_U64: u64 = {meta_max_generalization_gap:_};\n"
        f"pub const CAUSAL_INTERVENTION_MAX_ERROR_U64: u64 = {causal_intervention_max_error:_};\n"
        f"pub const MAX_SPECTRAL_NORM_U64: u64 = {max_spectral_norm:_};\n"
        f"pub const MAX_LIPSCHITZ_BOUND_U64: u64 = {max_lipschitz_bound:_};\n"
        f"pub const MAX_IBP_RADIUS_U64: u64 = {max_ibp_radius:_};\n"
        f"pub const MAX_META_DRIFT_U64: u64 = {max_meta_drift:_};\n"
    )


def verify_wasm_manifest_parity(root: Path, lock: dict[str, Any]) -> None:
    manifest_path = root / WASM_MANIFEST_REL
    wasm_path = root / WASM_ARTIFACT_REL
    if not manifest_path.is_file():
        raise ValueError(f"FAIL_CLOSED: manifesto WASM ausente: {WASM_MANIFEST_REL}")
    if not wasm_path.is_file():
        raise ValueError(f"FAIL_CLOSED: artefato WASM ausente: {WASM_ARTIFACT_REL}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("bundle_sha256") != lock["bundle_sha256"]:
        raise ValueError(
            f"FAIL_CLOSED: {WASM_MANIFEST_REL} bundle_sha256 ({manifest.get('bundle_sha256')!r}) "
            f"diverge de {LOCKFILE_REL} ({lock['bundle_sha256']!r})"
        )
    actual_wasm_sha = _sha256_bytes(wasm_path.read_bytes())
    if manifest.get("sha256") != actual_wasm_sha:
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {WASM_ARTIFACT_REL} ({actual_wasm_sha}) "
            f"diverge de {WASM_MANIFEST_REL} ({manifest.get('sha256')!r})"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera ou verifica parâmetros AGI em Rust a partir do bundle formal fixado "
            "em formal/bundle.lock.json."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate", action="store_true", help="Gera agi_params.rs a partir do bundle"
    )
    mode.add_argument(
        "--check", action="store_true", help="Verifica lockfile, bundle, agi_params.rs e WASM"
    )
    parser.add_argument(
        "--fetch", action="store_true", help="Baixa o bundle bloqueado se ausente no cache"
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    try:
        lock = load_lockfile(root / LOCKFILE_REL)
        bundle_files = load_verified_bundle_files(root, lock, fetch=args.fetch)
        params = parse_agi_params(bundle_files["agi_params.json"])
        expected = render_rust_module(params, lock)
        target = root / RUST_MODULE_REL

        if args.check:
            if not target.exists():
                print(f"::error::Arquivo gerado ausente: {RUST_MODULE_REL}", file=sys.stderr)
                return 1
            actual = target.read_text(encoding="utf-8")
            if actual != expected:
                diff = "".join(
                    difflib.unified_diff(
                        actual.splitlines(keepends=True),
                        expected.splitlines(keepends=True),
                        fromfile=f"a/{RUST_MODULE_REL}",
                        tofile=f"b/{RUST_MODULE_REL} (expected)",
                    )
                )
                print(f"::error::Drift detectado em {RUST_MODULE_REL}:\n{diff}", file=sys.stderr)
                return 1
            verify_wasm_manifest_parity(root, lock)
            print(
                f"ok: {RUST_MODULE_REL} e {WASM_MANIFEST_REL} correspondem ao bundle "
                f"{lock['version']} ({lock['bundle_sha256'][:12]}...)"
            )
            return 0

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(expected, encoding="utf-8")
        print(f"Generated: {RUST_MODULE_REL}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
