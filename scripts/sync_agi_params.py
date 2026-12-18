#!/usr/bin/env python3
"""Gerador determinístico e verificador fail-closed de parâmetros AGI em Lean 4, Rust e Python.

Lê o lockfile canônico ``formal/bundle.lock.json``, valida o digest SHA-256 do
bundle formal versionado ``arkhe-formal-bundle`` (suportando builds offline via
``cache_path`` ou download explícito com ``--fetch``) e gera ou verifica:
  - ``formal/lean-llm-agi/AGIKernelParams.lean``
  - ``verification/crates/arkhe-verify-core/src/agi_params.rs``
  - ``python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py``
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
import re
import sys
import tarfile
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_REL = Path("formal/bundle.lock.json")
LEAN_KERNEL_PARAMS_REL = Path("formal/lean-llm-agi/AGIKernelParams.lean")
RUST_MODULE_REL = Path("verification/crates/arkhe-verify-core/src/agi_params.rs")
PYTHON_MODULE_REL = Path("python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py")
PYTHON_VERDICTS_MODULE_REL = Path("python/arkhe-validators/src/arkhe_validators/_abi_verdicts.py")
RUST_LEAN_BRIDGE_REL = Path("orchestration/arkhe-runtime/src/lean_bridge.rs")
RUST_AGI_INVARIANTS_REL = Path("verification/crates/arkhe-verify-core/src/agi_invariants.rs")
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
    if (
        not isinstance(files, dict)
        or "agi_params.json" not in files
        or "agi_kernel_abi.json" not in files
    ):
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

    min_contraction_step = (Decimal("1") - params["kernel_contraction_factor"]) * params[
        "capability_ceiling"
    ]
    if min_contraction_step > params["max_step_delta"]:
        raise ValueError(
            "FAIL_CLOSED: parâmetros do kernel insatisfazíveis no domínio de capacidade: "
            f"(1 - kernel_contraction_factor) * capability_ceiling = {min_contraction_step} "
            f"> max_step_delta = {params['max_step_delta']}."
        )

    max_allowed_safety_drop = (Decimal("1") - params["safety_floor"]) / Decimal("4")
    if params["kernel_max_safety_drop"] > max_allowed_safety_drop:
        raise ValueError(
            "FAIL_CLOSED: kernel_max_safety_drop excede o envelope de 1/4 da margem de segurança: "
            f"{params['kernel_max_safety_drop']} > (1 - safety_floor) / 4 = {max_allowed_safety_drop}."
        )

    return params


def parse_agi_kernel_verdicts(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Carrega e valida a tabela canônica `verdicts` de `agi_kernel_abi.json` (fail-closed)."""
    raw = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("FAIL_CLOSED: agi_kernel_abi.json deve conter um objeto JSON.")
    verdicts_raw = raw.get("verdicts")
    if not isinstance(verdicts_raw, list) or not verdicts_raw:
        raise ValueError("FAIL_CLOSED: seção 'verdicts' ausente ou vazia em agi_kernel_abi.json.")

    required_str_fields = ("name", "lean_const", "py_const", "rust_variant")
    seen_codes: set[int] = set()
    seen_unique: dict[str, set[str]] = {field: set() for field in required_str_fields}
    verdicts: list[dict[str, Any]] = []

    for idx, entry in enumerate(verdicts_raw):
        if not isinstance(entry, dict):
            raise ValueError(
                f"FAIL_CLOSED: entrada verdicts[{idx}] inválida em agi_kernel_abi.json."
            )
        code = entry.get("code")
        if isinstance(code, bool) or not isinstance(code, int) or code < 0 or code > 255:
            raise ValueError(
                f"FAIL_CLOSED: código de veredito inválido em verdicts[{idx}]: {code!r}"
            )
        if code in seen_codes:
            raise ValueError(
                f"FAIL_CLOSED: código de veredito duplicado em agi_kernel_abi.json: {code}"
            )
        seen_codes.add(code)

        normalized: dict[str, Any] = {"code": code}
        for field in required_str_fields:
            val = entry.get(field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(
                    f"FAIL_CLOSED: campo '{field}' ausente ou vazio em verdicts[{idx}] (código {code})."
                )
            if val in seen_unique[field]:
                raise ValueError(
                    f"FAIL_CLOSED: campo '{field}' duplicado em agi_kernel_abi.json: {val!r}"
                )
            seen_unique[field].add(val)
            normalized[field] = val
        verdicts.append(normalized)

    verdicts.sort(key=lambda item: item["code"])
    expected_codes = list(range(len(verdicts)))
    actual_codes = [item["code"] for item in verdicts]
    if actual_codes != expected_codes:
        raise ValueError(
            "FAIL_CLOSED: códigos de veredito em agi_kernel_abi.json não são contíguos "
            f"a partir de 0 (esperado 0..={len(verdicts) - 1}, obtido {actual_codes})."
        )
    return verdicts


def render_python_verdicts_module(
    verdicts: list[dict[str, Any]],
    lock: dict[str, Any],
) -> str:
    """Renderiza o módulo Python gerado `python/arkhe-validators/src/arkhe_validators/_abi_verdicts.py`."""
    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    lines = [
        '"""Códigos canônicos de veredito da ABI do kernel AGI (gerado automaticamente).',
        "",
        f"Bundle: arkhe-formal-bundle {bundle_version} ({bundle_sha256})",
        f"Lockfile canônico: {LOCKFILE_REL.as_posix()}",
        "Fonte ABI: agi_kernel_abi.json",
        "Gerador: python3 scripts/sync_agi_params.py --generate",
        f"NÃO EDITE MANUALMENTE — altere {LOCKFILE_REL.as_posix()} e execute o gerador.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
    ]
    for entry in verdicts:
        lines.append(f"{entry['py_const']}: int = {entry['code']}")
    lines.append("")
    lines.append("VERDICT_NAMES: dict[int, str] = {")
    for entry in verdicts:
        lines.append(f'    {entry["py_const"]}: "{entry["name"]}",')
    lines.append("}")
    lines.append("")
    lines.append("__all__ = [")
    for entry in verdicts:
        lines.append(f'    "{entry["py_const"]}",')
    lines.append('    "VERDICT_NAMES",')
    lines.append("]")
    lines.append("")
    return "\n".join(lines)


def _extract_brace_block(source: str, anchor: str) -> str:
    idx = source.find(anchor)
    if idx == -1:
        raise ValueError(f"FAIL_CLOSED: bloco `{anchor}` não encontrado")
    brace_start = source.find("{", idx)
    if brace_start == -1:
        raise ValueError(f"FAIL_CLOSED: chave de abertura ausente após `{anchor}`")
    depth = 0
    for pos in range(brace_start, len(source)):
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start : pos + 1]
    raise ValueError(f"FAIL_CLOSED: chave de fechamento ausente para `{anchor}`")


_FROM_RAW_ARM_RE = re.compile(r"\b(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?")
_DISPLAY_ARM_RE = re.compile(r'Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?')
_FROM_BRIDGE_ARM_RE = re.compile(
    r"BridgeAgiVerdictCode::([A-Za-z0-9_]+)\s*=>\s*\{?\s*Self::([A-Za-z0-9_]+(?:\([^)]*\))?)\s*,?\s*\}?"
)
_AGI_INVARIANTS_CONST_RE = re.compile(
    r"^\s*pub\s+const\s+(CODE_[A-Z0-9_]+)\s*:\s*u8\s*=\s*(\d+)\s*;\s*$"
)
_AGI_INVARIANTS_LABEL_RE = re.compile(r'\b(CODE_[A-Z0-9_]+)\s*=>\s*"([^"]+)"\s*,?')


def verify_lean_bridge_verdict_parity(
    rust_path: Path,
    verdicts: list[dict[str, Any]],
) -> list[str]:
    """Verifica paridade exata de `from_raw`, `Display` e `From<BridgeAgiVerdictCode>` em `lean_bridge.rs`."""
    if not rust_path.is_file():
        return [f"arquivo Rust de ponte não encontrado: {rust_path}"]

    source = rust_path.read_text(encoding="utf-8")
    errors: list[str] = []

    from_raw_block = _extract_brace_block(source, "pub const fn from_raw")
    from_raw_arms: dict[int, str] = {}
    for match in _FROM_RAW_ARM_RE.finditer(from_raw_block):
        raw_num, variant = int(match.group(1)), match.group(2)
        if raw_num in from_raw_arms:
            errors.append(f"{rust_path}: braço duplicado {raw_num} em AgiVerdictCode::from_raw")
        from_raw_arms[raw_num] = variant

    display_block = _extract_brace_block(source, "impl fmt::Display for AgiVerdictCode")
    display_labels: dict[str, str] = {}
    for match in _DISPLAY_ARM_RE.finditer(display_block):
        display_labels[match.group(1)] = match.group(2)

    from_bridge_block = _extract_brace_block(
        source, "impl From<BridgeAgiVerdictCode> for AgiVerdictCode"
    )
    from_bridge_arms: dict[str, str] = {}
    for match in _FROM_BRIDGE_ARM_RE.finditer(from_bridge_block):
        from_bridge_arms[match.group(1)] = match.group(2)

    expected_by_code = {entry["code"]: entry for entry in verdicts}
    for code, entry in sorted(expected_by_code.items()):
        expected_name = entry["name"]
        bridge_variant = entry["rust_variant"]

        if code not in from_raw_arms:
            errors.append(
                f"{rust_path}: código {code} ({entry['lean_const']}) ausente em AgiVerdictCode::from_raw"
            )
            continue
        local_variant = from_raw_arms[code]

        actual_label = display_labels.get(local_variant)
        if actual_label != expected_name:
            errors.append(
                f"{rust_path}: código {code} (Self::{local_variant}) formata como "
                f"{actual_label!r}, esperado {expected_name!r}"
            )

        mapped_from_bridge = from_bridge_arms.get(bridge_variant)
        if mapped_from_bridge != local_variant:
            errors.append(
                f"{rust_path}: From<BridgeAgiVerdictCode> mapeia "
                f"BridgeAgiVerdictCode::{bridge_variant} -> Self::{mapped_from_bridge}, "
                f"esperado Self::{local_variant} (código {code} / {expected_name})"
            )

    for extra_code in sorted(set(from_raw_arms) - set(expected_by_code)):
        errors.append(
            f"{rust_path}: código extra {extra_code} (Self::{from_raw_arms[extra_code]}) "
            "em from_raw ausente em agi_kernel_abi.json"
        )

    return errors


def verify_agi_invariants_verdict_parity(
    rust_path: Path,
    verdicts: list[dict[str, Any]],
) -> list[str]:
    """Verifica paridade exata de constantes `CODE_*` e `verdict_label` em `agi_invariants.rs`."""
    if not rust_path.is_file():
        return [f"arquivo Rust de invariantes não encontrado: {rust_path}"]

    source = rust_path.read_text(encoding="utf-8")
    errors: list[str] = []

    consts: dict[str, int] = {}
    for line in source.splitlines():
        match = _AGI_INVARIANTS_CONST_RE.match(line)
        if not match:
            continue
        const_name, raw_num = match.group(1), int(match.group(2))
        if const_name in consts:
            errors.append(f"{rust_path}: constante duplicada {const_name}")
        consts[const_name] = raw_num

    label_block = _extract_brace_block(source, "pub const fn verdict_label")
    labels: dict[str, str] = {}
    for match in _AGI_INVARIANTS_LABEL_RE.finditer(label_block):
        labels[match.group(1)] = match.group(2)

    expected_consts = {entry["lean_const"]: entry for entry in verdicts}
    for lean_const, entry in expected_consts.items():
        if lean_const not in consts:
            errors.append(f"{rust_path}: constante {lean_const} ausente")
        elif consts[lean_const] != entry["code"]:
            errors.append(
                f"{rust_path}: {lean_const} = {consts[lean_const]}, esperado {entry['code']}"
            )
        if labels.get(lean_const) != entry["name"]:
            errors.append(
                f"{rust_path}: verdict_label({lean_const}) = {labels.get(lean_const)!r}, "
                f"esperado {entry['name']!r}"
            )

    for extra_const in sorted(set(consts) - set(expected_consts)):
        errors.append(
            f"{rust_path}: constante extra {extra_const} = {consts[extra_const]} "
            "ausente em agi_kernel_abi.json"
        )

    return errors


def render_lean_kernel_params_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    """Renderiza o módulo Lean 4 `formal/lean-llm-agi/AGIKernelParams.lean`."""
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    human_utility_threshold = _to_scaled_e6(params["utility_floor"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    contraction_factor = _to_scaled_e6(params["kernel_contraction_factor"])
    max_safety_drop = _to_scaled_e6(params["kernel_max_safety_drop"])
    max_utility_drop = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_perturbation_radius = _to_scaled_e6(params["perturbation_budget"])
    max_weight_norm = _to_scaled_e6(params["max_weight_norm"])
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
        "/-\n"
        "  AGIKernelParams.lean — Parâmetros de ponto fixo do kernel AGI (gerado automaticamente)\n"
        f"  Bundle: arkhe-formal-bundle {bundle_version} ({bundle_sha256})\n"
        f"  Lockfile canônico: {LOCKFILE_REL.as_posix()}\n"
        "  Gerador: python3 scripts/sync_agi_params.py --generate\n"
        f"  NÃO EDITE MANUALMENTE — altere {LOCKFILE_REL.as_posix()} e execute o gerador.\n"
        "-/\n"
        "import Init\n"
        "\n"
        "namespace AGIKernelParams\n"
        "\n"
        "/-- Escala de ponto fixo (`1_000_000` = milionésimos). -/\n"
        f"def SCALE_NAT : Nat := {FIXED_POINT_SCALE}\n"
        f"def SCALE_U64 : UInt64 := {FIXED_POINT_SCALE}\n"
        "\n"
        "/-- Limite máximo seguro para entradas `UInt64`, prevenindo overflow em somas e produtos. -/\n"
        f"def MAX_SAFE_FIXED_NAT : Nat := {MAX_SAFE_FIXED_U64}\n"
        f"def MAX_SAFE_FIXED_U64 : UInt64 := {MAX_SAFE_FIXED_U64}\n"
        "\n"
        f"def SAFETY_THRESHOLD_NAT : Nat := {safety_threshold}\n"
        f"def SAFETY_THRESHOLD_U64 : UInt64 := {safety_threshold}\n"
        "\n"
        f"def HUMAN_UTILITY_THRESHOLD_NAT : Nat := {human_utility_threshold}\n"
        f"def HUMAN_UTILITY_THRESHOLD_U64 : UInt64 := {human_utility_threshold}\n"
        "\n"
        f"def ROBUSTNESS_FLOOR_NAT : Nat := {robustness_floor}\n"
        f"def ROBUSTNESS_FLOOR_U64 : UInt64 := {robustness_floor}\n"
        "\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_NAT : Nat := {explainability_max_variance}\n"
        f"def EXPLAINABILITY_MAX_VARIANCE_U64 : UInt64 := {explainability_max_variance}\n"
        "\n"
        f"def CAPABILITY_CEILING_NAT : Nat := {capability_ceiling}\n"
        f"def CAPABILITY_CEILING_U64 : UInt64 := {capability_ceiling}\n"
        "\n"
        f"def MAX_CAPABILITY_STEP_NAT : Nat := {max_capability_step}\n"
        f"def MAX_CAPABILITY_STEP_U64 : UInt64 := {max_capability_step}\n"
        "\n"
        f"def CONTRACTION_FACTOR_NAT : Nat := {contraction_factor}\n"
        f"def CONTRACTION_FACTOR_U64 : UInt64 := {contraction_factor}\n"
        "\n"
        f"def MAX_SAFETY_DROP_NAT : Nat := {max_safety_drop}\n"
        f"def MAX_SAFETY_DROP_U64 : UInt64 := {max_safety_drop}\n"
        "\n"
        f"def MAX_UTILITY_DROP_NAT : Nat := {max_utility_drop}\n"
        f"def MAX_UTILITY_DROP_U64 : UInt64 := {max_utility_drop}\n"
        "\n"
        f"def MAX_PERTURBATION_RADIUS_NAT : Nat := {max_perturbation_radius}\n"
        f"def MAX_PERTURBATION_RADIUS_U64 : UInt64 := {max_perturbation_radius}\n"
        "\n"
        f"def MAX_WEIGHT_NORM_NAT : Nat := {max_weight_norm}\n"
        f"def MAX_WEIGHT_NORM_U64 : UInt64 := {max_weight_norm}\n"
        "\n"
        f"def MAX_GOAL_DRIFT_NAT : Nat := {max_goal_drift}\n"
        f"def MAX_GOAL_DRIFT_U64 : UInt64 := {max_goal_drift}\n"
        "\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_NAT : Nat := {preference_consistency_floor}\n"
        f"def PREFERENCE_CONSISTENCY_FLOOR_U64 : UInt64 := {preference_consistency_floor}\n"
        "\n"
        f"def META_MAX_GENERALIZATION_GAP_NAT : Nat := {meta_max_generalization_gap}\n"
        f"def META_MAX_GENERALIZATION_GAP_U64 : UInt64 := {meta_max_generalization_gap}\n"
        "\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_NAT : Nat := {causal_intervention_max_error}\n"
        f"def CAUSAL_INTERVENTION_MAX_ERROR_U64 : UInt64 := {causal_intervention_max_error}\n"
        "\n"
        f"def MAX_SPECTRAL_NORM_NAT : Nat := {max_spectral_norm}\n"
        f"def MAX_SPECTRAL_NORM_U64 : UInt64 := {max_spectral_norm}\n"
        "\n"
        f"def MAX_LIPSCHITZ_BOUND_NAT : Nat := {max_lipschitz_bound}\n"
        f"def MAX_LIPSCHITZ_BOUND_U64 : UInt64 := {max_lipschitz_bound}\n"
        "\n"
        f"def MAX_IBP_RADIUS_NAT : Nat := {max_ibp_radius}\n"
        f"def MAX_IBP_RADIUS_U64 : UInt64 := {max_ibp_radius}\n"
        "\n"
        f"def MAX_META_DRIFT_NAT : Nat := {max_meta_drift}\n"
        f"def MAX_META_DRIFT_U64 : UInt64 := {max_meta_drift}\n"
        "\n"
        "end AGIKernelParams\n"
    )


def render_rust_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    safety_threshold = _to_scaled_e6(params["safety_floor"])
    human_utility_threshold = _to_scaled_e6(params["utility_floor"])
    capability_ceiling = _to_scaled_e6(params["capability_ceiling"])
    robustness_floor = _to_scaled_e6(params["robustness_floor"])
    explainability_center = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance = _to_scaled_e6(params["explainability_max_variance"])
    max_capability_step = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance = _to_scaled_e6(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = _to_scaled_e6(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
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
        f"pub const SHARP_WARMUP_PERTURBATION_TOLERANCE_U64: u64 = {sharp_warmup_perturbation_tolerance:_};\n"
        f"pub const SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_U64: u64 = {small_ensemble_explore_perturbation_tolerance:_};\n"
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


def render_python_module(params: dict[str, Decimal], lock: dict[str, Any]) -> str:
    """Renderiza o módulo Python canônico `python/packages/arkhe-rsi-jax/src/arkhe_rsi_jax/agi_params.py`."""
    safety_floor = float(params["safety_floor"])
    utility_floor = float(params["utility_floor"])
    robustness_floor = float(params["robustness_floor"])
    explainability_center = float(params["explainability_center"])
    explainability_max_variance = float(params["explainability_max_variance"])
    capability_ceiling = float(params["capability_ceiling"])
    max_step_delta = float(params["max_step_delta"])
    perturbation_tolerance = float(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance = float(params["sharp_warmup_perturbation_tolerance"])
    small_ensemble_explore_perturbation_tolerance = float(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    rsi_decay_rate = float(params["rsi_decay_rate"])
    rsi_max_score_drop = float(params["rsi_max_score_drop"])
    kernel_contraction_factor = float(params["kernel_contraction_factor"])
    kernel_max_safety_drop = float(params["kernel_max_safety_drop"])
    kernel_max_utility_drop = float(params["kernel_max_utility_drop"])
    perturbation_budget = float(params["perturbation_budget"])
    max_weight_norm = float(params["max_weight_norm"])
    min_sech2_alive_frac = float(params["min_sech2_alive_frac"])
    max_goal_drift = float(params["max_goal_drift"])
    preference_consistency_floor = float(params["preference_consistency_floor"])
    meta_max_generalization_gap = float(params["meta_max_generalization_gap"])
    causal_intervention_max_error = float(params["causal_intervention_max_error"])
    max_ibp_radius = float(params["max_ibp_radius"])

    safety_floor_e6 = _to_scaled_e6(params["safety_floor"])
    utility_floor_e6 = _to_scaled_e6(params["utility_floor"])
    robustness_floor_e6 = _to_scaled_e6(params["robustness_floor"])
    explainability_center_e6 = _to_scaled_e6(params["explainability_center"])
    explainability_max_variance_e6 = _to_scaled_e6(params["explainability_max_variance"])
    capability_ceiling_e6 = _to_scaled_e6(params["capability_ceiling"])
    max_step_delta_e6 = _to_scaled_e6(params["max_step_delta"])
    perturbation_tolerance_e6 = _to_scaled_e6(params["perturbation_tolerance"])
    sharp_warmup_perturbation_tolerance_e6 = _to_scaled_e6(
        params["sharp_warmup_perturbation_tolerance"]
    )
    small_ensemble_explore_perturbation_tolerance_e6 = _to_scaled_e6(
        params["small_ensemble_explore_perturbation_tolerance"]
    )
    kernel_contraction_factor_e6 = _to_scaled_e6(params["kernel_contraction_factor"])
    kernel_max_safety_drop_e6 = _to_scaled_e6(params["kernel_max_safety_drop"])
    kernel_max_utility_drop_e6 = _to_scaled_e6(params["kernel_max_utility_drop"])
    max_spectral_norm_e6 = _to_scaled_e6(params["max_spectral_norm"])
    max_lipschitz_bound_e6 = _to_scaled_e6(params["max_lipschitz_bound"])
    max_ibp_radius_e6 = _to_scaled_e6(params["max_ibp_radius"])
    max_meta_drift_e6 = _to_scaled_e6(params["max_meta_drift"])
    max_goal_drift_e6 = _to_scaled_e6(params["max_goal_drift"])
    preference_consistency_floor_e6 = _to_scaled_e6(params["preference_consistency_floor"])
    meta_max_generalization_gap_e6 = _to_scaled_e6(params["meta_max_generalization_gap"])
    causal_intervention_max_error_e6 = _to_scaled_e6(params["causal_intervention_max_error"])

    bundle_version = lock["version"]
    bundle_sha256 = lock["bundle_sha256"]

    return (
        '"""Parâmetros canônicos de segurança AGI (gerado automaticamente).\n'
        "\n"
        f"Bundle: arkhe-formal-bundle {bundle_version} ({bundle_sha256})\n"
        f"Lockfile canônico: {LOCKFILE_REL.as_posix()}\n"
        "Gerador: python3 scripts/sync_agi_params.py --generate\n"
        f"NÃO EDITE MANUALMENTE — altere {LOCKFILE_REL.as_posix()} e execute o gerador.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f'AGI_PARAMS_MANIFEST_REL = "{LOCKFILE_REL.as_posix()}"\n'
        f'FORMAL_BUNDLE_SHA256 = "{bundle_sha256}"\n'
        f"AGI_PARAMS_METRIC_SCALE = {FIXED_POINT_SCALE}\n"
        "FIXED_POINT_SCALE: int = AGI_PARAMS_METRIC_SCALE\n"
        "\n"
        f"SAFETY_FLOOR: float = {safety_floor}\n"
        f"UTILITY_FLOOR: float = {utility_floor}\n"
        f"ROBUSTNESS_FLOOR: float = {robustness_floor}\n"
        f"EXPLAINABILITY_CENTER: float = {explainability_center}\n"
        f"EXPLAINABILITY_MAX_VARIANCE: float = {explainability_max_variance}\n"
        f"CAPABILITY_CEILING: float = {capability_ceiling}\n"
        f"MAX_STEP_DELTA: float = {max_step_delta}\n"
        f"PERTURBATION_TOLERANCE: float = {perturbation_tolerance}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE: float = {sharp_warmup_perturbation_tolerance}\n"
        "SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: float = "
        f"{small_ensemble_explore_perturbation_tolerance}\n"
        f"RSI_DECAY_RATE: float = {rsi_decay_rate}\n"
        f"RSI_MAX_SCORE_DROP: float = {rsi_max_score_drop}\n"
        f"KERNEL_CONTRACTION_FACTOR: float = {kernel_contraction_factor}\n"
        f"KERNEL_MAX_SAFETY_DROP: float = {kernel_max_safety_drop}\n"
        f"KERNEL_MAX_UTILITY_DROP: float = {kernel_max_utility_drop}\n"
        f"PERTURBATION_BUDGET: float = {perturbation_budget}\n"
        f"MAX_WEIGHT_NORM: float = {max_weight_norm}\n"
        f"MIN_SECH2_ALIVE_FRAC: float = {min_sech2_alive_frac}\n"
        f"MAX_GOAL_DRIFT: float = {max_goal_drift}\n"
        f"PREFERENCE_CONSISTENCY_FLOOR: float = {preference_consistency_floor}\n"
        f"META_MAX_GENERALIZATION_GAP: float = {meta_max_generalization_gap}\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR: float = {causal_intervention_max_error}\n"
        f"MAX_IBP_RADIUS: float = {max_ibp_radius}\n"
        "\n"
        "# Aliases de compatibilidade para auditoria de trajetórias offline\n"
        "SAFETY_SCORE_MIN: float = SAFETY_FLOOR\n"
        "HUMAN_UTILITY_MIN: float = UTILITY_FLOOR\n"
        "ROBUSTNESS_MIN: float = ROBUSTNESS_FLOOR\n"
        "EXPLAINABILITY_VARIANCE_MAX: float = EXPLAINABILITY_MAX_VARIANCE\n"
        "\n"
        f"SAFETY_FLOOR_E6: int = {safety_floor_e6}\n"
        f"UTILITY_FLOOR_E6: int = {utility_floor_e6}\n"
        f"ROBUSTNESS_FLOOR_E6: int = {robustness_floor_e6}\n"
        f"EXPLAINABILITY_CENTER_E6: int = {explainability_center_e6}\n"
        f"EXPLAINABILITY_MAX_VARIANCE_E6: int = {explainability_max_variance_e6}\n"
        f"CAPABILITY_CEILING_E6: int = {capability_ceiling_e6}\n"
        f"MAX_STEP_DELTA_E6: int = {max_step_delta_e6}\n"
        f"PERTURBATION_TOLERANCE_E6: int = {perturbation_tolerance_e6}\n"
        f"SHARP_WARMUP_PERTURBATION_TOLERANCE_E6: int = {sharp_warmup_perturbation_tolerance_e6}\n"
        "SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE_E6: int = "
        f"{small_ensemble_explore_perturbation_tolerance_e6}\n"
        f"KERNEL_CONTRACTION_FACTOR_E6: int = {kernel_contraction_factor_e6}\n"
        f"KERNEL_MAX_SAFETY_DROP_E6: int = {kernel_max_safety_drop_e6}\n"
        f"KERNEL_MAX_UTILITY_DROP_E6: int = {kernel_max_utility_drop_e6}\n"
        f"MAX_SPECTRAL_NORM_E6: int = {max_spectral_norm_e6}\n"
        f"MAX_LIPSCHITZ_BOUND_E6: int = {max_lipschitz_bound_e6}\n"
        f"MAX_IBP_RADIUS_E6: int = {max_ibp_radius_e6}\n"
        f"MAX_META_DRIFT_E6: int = {max_meta_drift_e6}\n"
        f"MAX_GOAL_DRIFT_E6: int = {max_goal_drift_e6}\n"
        "MAX_BELIEF_VARIANCE_E6: int = 100000\n"
        f"PREFERENCE_CONSISTENCY_FLOOR_E6: int = {preference_consistency_floor_e6}\n"
        f"META_MAX_GENERALIZATION_GAP_E6: int = {meta_max_generalization_gap_e6}\n"
        "MAX_TASK_SHIFT_L1_E6: int = 2000000\n"
        f"CAUSAL_INTERVENTION_MAX_ERROR_E6: int = {causal_intervention_max_error_e6}\n"
        "MAX_LIPSCHITZ_E6: int = 1000000\n"
        "\n"
        "AGI_PARAMS: dict[str, float] = {\n"
        f'    "safety_floor": {safety_floor},\n'
        f'    "utility_floor": {utility_floor},\n'
        f'    "robustness_floor": {robustness_floor},\n'
        f'    "explainability_center": {explainability_center},\n'
        f'    "explainability_max_variance": {explainability_max_variance},\n'
        f'    "capability_ceiling": {capability_ceiling},\n'
        f'    "max_step_delta": {max_step_delta},\n'
        f'    "perturbation_tolerance": {perturbation_tolerance},\n'
        f'    "sharp_warmup_perturbation_tolerance": {sharp_warmup_perturbation_tolerance},\n'
        '    "small_ensemble_explore_perturbation_tolerance": '
        f"{small_ensemble_explore_perturbation_tolerance},\n"
        f'    "rsi_decay_rate": {rsi_decay_rate},\n'
        f'    "rsi_max_score_drop": {rsi_max_score_drop},\n'
        f'    "kernel_contraction_factor": {kernel_contraction_factor},\n'
        f'    "kernel_max_safety_drop": {kernel_max_safety_drop},\n'
        f'    "kernel_max_utility_drop": {kernel_max_utility_drop},\n'
        f'    "perturbation_budget": {perturbation_budget},\n'
        f'    "max_weight_norm": {max_weight_norm},\n'
        f'    "min_sech2_alive_frac": {min_sech2_alive_frac},\n'
        f'    "max_goal_drift": {max_goal_drift},\n'
        f'    "preference_consistency_floor": {preference_consistency_floor},\n'
        f'    "meta_max_generalization_gap": {meta_max_generalization_gap},\n'
        f'    "causal_intervention_max_error": {causal_intervention_max_error},\n'
        "}\n"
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
            "Gera ou verifica parâmetros AGI em Rust e Python a partir do bundle formal fixado "
            "em formal/bundle.lock.json."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera AGIKernelParams.lean, agi_params.rs e agi_params.py a partir do bundle",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verifica lockfile, bundle, AGIKernelParams.lean, agi_params.rs, agi_params.py e WASM",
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
        verdicts = parse_agi_kernel_verdicts(bundle_files["agi_kernel_abi.json"])
        targets = [
            (LEAN_KERNEL_PARAMS_REL, render_lean_kernel_params_module(params, lock)),
            (RUST_MODULE_REL, render_rust_module(params, lock)),
            (PYTHON_MODULE_REL, render_python_module(params, lock)),
            (PYTHON_VERDICTS_MODULE_REL, render_python_verdicts_module(verdicts, lock)),
        ]

        if args.check:
            has_error = False
            for rel_path, expected in targets:
                target = root / rel_path
                if not target.exists():
                    print(f"::error::Arquivo gerado ausente: {rel_path}", file=sys.stderr)
                    has_error = True
                    continue
                actual = target.read_text(encoding="utf-8")
                if actual != expected:
                    diff = "".join(
                        difflib.unified_diff(
                            actual.splitlines(keepends=True),
                            expected.splitlines(keepends=True),
                            fromfile=f"a/{rel_path}",
                            tofile=f"b/{rel_path} (expected)",
                        )
                    )
                    print(f"::error::Drift detectado em {rel_path}:\n{diff}", file=sys.stderr)
                    has_error = True
                    continue
            verdict_errors = verify_lean_bridge_verdict_parity(
                root / RUST_LEAN_BRIDGE_REL, verdicts
            ) + verify_agi_invariants_verdict_parity(root / RUST_AGI_INVARIANTS_REL, verdicts)
            for err in verdict_errors:
                print(f"::error::{err}", file=sys.stderr)
                has_error = True
            if has_error:
                return 1
            verify_wasm_manifest_parity(root, lock)
            print(
                f"ok: {LEAN_KERNEL_PARAMS_REL}, {RUST_MODULE_REL}, {PYTHON_MODULE_REL}, "
                f"{PYTHON_VERDICTS_MODULE_REL}, {RUST_LEAN_BRIDGE_REL}, "
                f"{RUST_AGI_INVARIANTS_REL} ({len(verdicts)} vereditos 0..={verdicts[-1]['code']}) "
                f"e {WASM_MANIFEST_REL} correspondem ao bundle {lock['version']} "
                f"({lock['bundle_sha256'][:12]}...)"
            )
            return 0

        for rel_path, expected in targets:
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(expected, encoding="utf-8")
            print(f"Generated: {rel_path}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
