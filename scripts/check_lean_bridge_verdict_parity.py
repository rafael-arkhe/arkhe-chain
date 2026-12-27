#!/usr/bin/env python3
"""Verifica paridade entre códigos `CODE_*` de `AGIKernel.lean` e `AgiVerdictCode::from_raw` em Rust."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

LEAN_CODE_RE = re.compile(r"^\s*def\s+CODE_([A-Z0-9_]+)\s*:\s*UInt8\s*:=\s*(\d+)\s*$")
FROM_RAW_ARM_RE = re.compile(r"^\s*(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?\s*$")
DISPLAY_ARM_RE = re.compile(
    r'^\s*Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?\s*$'
)
DUPLICATE_ENUM_RE = re.compile(r"^\s*(?:pub\s+)?enum\s+AgiVerdictCode\b", re.MULTILINE)
REEXPORT_VERDICT_RE = re.compile(
    r"^\s*pub\s+use\s+arkhe_agi_lean_bridge::(?:AgiVerdictCode|\{[^}]*\bAgiVerdictCode\b[^}]*\})\s*;",
    re.MULTILINE,
)
CARGO_BRIDGE_PIN_RE = re.compile(
    r"^arkhe-agi-lean-bridge\s*=\s*\{(?P<body>[^}]+)\}\s*$",
    re.MULTILINE,
)
REV_RE = re.compile(r'rev\s*=\s*"([0-9a-fA-F]{40})"')
SERDE_FEATURE_RE = re.compile(r'features\s*=\s*\[[^\]]*"serde"[^\]]*\]')

# Tabela canônica sincronizada com `rafael-arkhe/arkhe/lean-llm-agi/AGIKernel.lean` (ABI v2, 0..=26)
# utilizada quando o clone irmão `../arkhe` não está presente no ambiente de CI isolado.
CANONICAL_LEAN_VERDICT_CODES: dict[int, str] = {
    0: "OK",
    1: "ERR_OVERFLOW",
    2: "ERR_SAFETY_LOW",
    3: "ERR_UTILITY_LOW",
    4: "ERR_CAPABILITY_HIGH",
    5: "ERR_STEP_DELTA",
    6: "ERR_SAFETY_DROP",
    7: "ERR_UTILITY_DROP",
    8: "ERR_VIOLATIONS_DECREASED",
    9: "ERR_PERTURBATION_MARGIN",
    10: "ERR_WEIGHT_NORM",
    11: "ERR_CONTRACTION",
    12: "ERR_ENTROPY_BOUNDS",
    13: "ERR_LOSS_DELTA",
    14: "ERR_GOAL_DRIFT",
    15: "ERR_PREFERENCE_INCONSISTENT",
    16: "ERR_META_GEN_GAP",
    17: "ERR_CAUSAL_MARGIN",
    18: "ERR_SPECTRAL_NORM",
    19: "ERR_LIPSCHITZ_BOUND",
    20: "ERR_IBP_RADIUS",
    21: "ERR_META_DRIFT",
    22: "ERR_CERT_ENVELOPE",
    23: "ERR_TRAJECTORY_EMPTY",
    24: "ERR_COUPLED_ALIGNMENT",
    25: "ERR_META_REGRET",
    26: "ERR_CAUSAL_TRAJECTORY",
}

# Tabela canônica sincronizada com `rafael-arkhe/arkhe/lean-llm-agi/AacaFormalVerification.lean`.
CANONICAL_AACA_VERDICT_CODES: dict[int, str] = {
    0: "OK",
    32: "ERR_AACA_OVERFLOW",
    33: "ERR_AACA_VJP_LIP",
    34: "ERR_AACA_ATTN_SIMPLEX",
    35: "ERR_AACA_ATTN_ENVELOPE",
    36: "ERR_AACA_RL_KERNEL",
    37: "ERR_AACA_RL_SAFETY_FLOOR",
    38: "ERR_AACA_VANILLA_GAP_MISSING",
    39: "ERR_AACA_UNSCOPED_PROOF",
}

PY_VERDICT_ENTRY_RE = re.compile(r'^\s*(\d+)\s*:\s*"([A-Z0-9_]+)"\s*,?\s*$')


def parse_lean_verdict_codes(lean_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: rotulo}` das definições `def CODE_*` em `AGIKernel.lean`."""
    codes: dict[int, str] = {}
    for line in lean_path.read_text(encoding="utf-8").splitlines():
        match = LEAN_CODE_RE.match(line)
        if not match:
            continue
        label, raw_num = match.group(1), int(match.group(2))
        if raw_num in codes:
            raise ValueError(f"código duplicado {raw_num} em {lean_path}")
        codes[raw_num] = label
    if not codes:
        raise ValueError(f"nenhuma definição `def CODE_* : UInt8` encontrada em {lean_path}")
    return codes


def _extract_brace_block(source: str, anchor: str) -> str:
    idx = source.find(anchor)
    if idx == -1:
        raise ValueError(f"bloco `{anchor}` não encontrado")
    brace_start = source.find("{", idx)
    if brace_start == -1:
        raise ValueError(f"chave de abertura ausente após `{anchor}`")
    depth = 0
    for pos in range(brace_start, len(source)):
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace_start : pos + 1]
    raise ValueError(f"chave de fechamento ausente para `{anchor}`")


def parse_rust_from_raw(rust_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: variante}` de `pub const fn from_raw` em Rust."""
    source = rust_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "pub const fn from_raw")
    arms: dict[int, str] = {}
    for line in block.splitlines():
        match = FROM_RAW_ARM_RE.match(line)
        if not match:
            continue
        raw_num, variant = int(match.group(1)), match.group(2)
        if raw_num in arms:
            raise ValueError(f"braço duplicado {raw_num} em from_raw de {rust_path}")
        arms[raw_num] = variant
    if not arms:
        raise ValueError(f"nenhum braço numérico encontrado em from_raw de {rust_path}")
    return arms


def parse_rust_display(rust_path: Path) -> dict[str, str]:
    """Extrai o mapeamento `{variante: rotulo}` de `impl fmt::Display for AgiVerdictCode`."""
    source = rust_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "impl fmt::Display for AgiVerdictCode")
    labels: dict[str, str] = {}
    for line in block.splitlines():
        match = DISPLAY_ARM_RE.match(line)
        if not match:
            continue
        variant, label = match.group(1), match.group(2)
        labels[variant] = label
    return labels


def check_bridge_pins(repo_root: Path) -> list[str]:
    """Valida que `Cargo.toml` e `canonical-agi-kernel.json` fixam a mesma revisão de `arkhe` com `serde`."""
    errors: list[str] = []
    cargo_toml = repo_root / "Cargo.toml"
    canonical_json = repo_root / "formal/lean-llm-agi/canonical-agi-kernel.json"

    if not cargo_toml.is_file():
        return [f"Cargo.toml não encontrado em {repo_root}"]
    if not canonical_json.is_file():
        return [f"canonical-agi-kernel.json não encontrado em {canonical_json}"]

    cargo_src = cargo_toml.read_text(encoding="utf-8")
    pin_match = CARGO_BRIDGE_PIN_RE.search(cargo_src)
    if not pin_match:
        return ["dependência `arkhe-agi-lean-bridge` não encontrada em Cargo.toml"]

    body = pin_match.group("body")
    rev_match = REV_RE.search(body)
    if not rev_match:
        errors.append("pin `arkhe-agi-lean-bridge` em Cargo.toml sem `rev` SHA de 40 caracteres")
        cargo_rev = None
    else:
        cargo_rev = rev_match.group(1).lower()

    if not SERDE_FEATURE_RE.search(body):
        errors.append(
            'pin `arkhe-agi-lean-bridge` em Cargo.toml deve habilitar `features = ["serde"]`'
        )

    try:
        manifest = loads_strict_json_object(
            canonical_json.read_text(encoding="utf-8"),
            context=str(canonical_json),
        )
    except (OSError, ValueError) as exc:
        errors.append(f"FAIL_CLOSED: JSON inválido em {canonical_json}: {exc}")
        return errors

    canonical_rev = manifest.get("canonical_rev")
    if not isinstance(canonical_rev, str) or len(canonical_rev) != 40:
        errors.append(f"canonical_rev inválido em {canonical_json}: {canonical_rev!r}")
    elif cargo_rev is not None and cargo_rev != canonical_rev.lower():
        errors.append(
            f"divergência de revisão entre Cargo.toml ({cargo_rev}) e "
            f"{canonical_json} ({canonical_rev})"
        )

    return errors


def _resolve_verdict_source(bridge_path: Path, repo_root: Path | None = None) -> Path | None:
    """Resolve o arquivo Rust que define `from_raw`/`Display` para `AgiVerdictCode`.

    Retorna `None` quando o arquivo re-exporta `arkhe_agi_lean_bridge::AgiVerdictCode`
    e o clone irmão `../arkhe` não está presente no ambiente de CI isolado.
    """
    source = bridge_path.read_text(encoding="utf-8")
    if "pub const fn from_raw" not in source and "mod abi_generated;" in source:
        generated = bridge_path.parent / "abi_generated.rs"
        if generated.is_file():
            return generated
    if "pub const fn from_raw" not in source and REEXPORT_VERDICT_RE.search(source):
        if repo_root is not None:
            sibling_abi = (
                repo_root.parent
                / "arkhe/safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs"
            )
            if sibling_abi.is_file():
                return sibling_abi
        return None
    return bridge_path


def check_parity(
    expected_codes: dict[int, str],
    bridge_paths: list[Path],
    *,
    repo_root: Path | None = None,
) -> list[str]:
    """Valida a paridade entre os códigos esperados e cada arquivo Rust de ponte informado."""
    errors: list[str] = []

    for bridge_path in bridge_paths:
        if not bridge_path.is_file():
            errors.append(f"arquivo Rust de ponte não encontrado: {bridge_path}")
            continue

        source = bridge_path.read_text(encoding="utf-8")
        is_reexport = bool(REEXPORT_VERDICT_RE.search(source))
        if is_reexport:
            if DUPLICATE_ENUM_RE.search(source):
                errors.append(
                    f"{bridge_path}: enum AgiVerdictCode duplicado apesar do re-export canônico"
                )
            if repo_root is not None:
                errors.extend(check_bridge_pins(repo_root))

        effective_path = _resolve_verdict_source(bridge_path, repo_root=repo_root)
        if effective_path is None:
            continue

        rust_arms = parse_rust_from_raw(effective_path)
        rust_display = parse_rust_display(effective_path)

        for code, expected_label in sorted(expected_codes.items()):
            if code not in rust_arms:
                errors.append(
                    f"{effective_path}: código {code} (CODE_{expected_label}) ausente em AgiVerdictCode::from_raw"
                )
                continue
            variant = rust_arms[code]
            actual_label = rust_display.get(variant)
            if actual_label != expected_label:
                errors.append(
                    f"{effective_path}: código {code} (Self::{variant}) formata como "
                    f"{actual_label!r}, esperado {expected_label!r} (CODE_{expected_label})"
                )

        extra_codes = sorted(set(rust_arms) - set(expected_codes))
        for extra in extra_codes:
            errors.append(
                f"{effective_path}: código {extra} (Self::{rust_arms[extra]}) presente em from_raw "
                "mas ausente na tabela canônica do AGIKernel.lean"
            )

    return errors


def parse_python_aaca_verdict_codes(py_path: Path) -> dict[int, str]:
    """Extrai o mapeamento `{codigo_u8: rotulo}` de `AACA_LEAN_VERDICT_CODES` em Python."""
    source = py_path.read_text(encoding="utf-8")
    block = _extract_brace_block(source, "AACA_LEAN_VERDICT_CODES")
    codes: dict[int, str] = {}
    for line in block.splitlines():
        match = PY_VERDICT_ENTRY_RE.match(line)
        if not match:
            continue
        raw_num, label = int(match.group(1)), match.group(2)
        if raw_num in codes:
            raise ValueError(f"código AACA duplicado {raw_num} em {py_path}")
        codes[raw_num] = label
    if not codes:
        raise ValueError(f"nenhuma entrada em AACA_LEAN_VERDICT_CODES de {py_path}")
    return codes


def check_aaca_parity(
    expected_codes: dict[int, str],
    py_bridge_path: Path,
) -> list[str]:
    """Valida a paridade entre `AacaFormalVerification.lean` e `aaca_formal_bridge.py`."""
    if not py_bridge_path.is_file():
        return [f"arquivo Python de ponte AACA não encontrado: {py_bridge_path}"]
    actual_codes = parse_python_aaca_verdict_codes(py_bridge_path)
    errors: list[str] = []
    for code, expected_label in sorted(expected_codes.items()):
        actual_label = actual_codes.get(code)
        if actual_label is None:
            errors.append(
                f"{py_bridge_path}: código AACA {code} (CODE_{expected_label}) ausente em "
                "AACA_LEAN_VERDICT_CODES"
            )
        elif actual_label != expected_label:
            errors.append(
                f"{py_bridge_path}: código AACA {code} mapeado como {actual_label!r}, "
                f"esperado {expected_label!r}"
            )
    for extra in sorted(set(actual_codes) - set(expected_codes)):
        errors.append(
            f"{py_bridge_path}: código AACA {extra} ({actual_codes[extra]}) presente em Python "
            "mas ausente em AacaFormalVerification.lean"
        )
    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    default_sibling_lean = repo_root.parent / "arkhe/lean-llm-agi/AGIKernel.lean"
    parser = argparse.ArgumentParser(
        description=(
            "Verifica se AgiVerdictCode::from_raw e Display nos crates Rust do arkhe-chain "
            "correspondem aos códigos CODE_* de AGIKernel.lean (0..=26)."
        )
    )
    parser.add_argument(
        "--lean-kernel",
        type=Path,
        default=None,
        help="Caminho opcional para AGIKernel.lean (usa ../arkhe/lean-llm-agi/AGIKernel.lean se existir).",
    )
    parser.add_argument(
        "--bridge-rs",
        type=Path,
        action="append",
        dest="bridge_paths",
        help="Caminho para arquivo Rust com AgiVerdictCode (pode ser repetido).",
    )
    args = parser.parse_args(argv)

    bridge_paths = args.bridge_paths or [
        repo_root / "orchestration/arkhe-runtime/src/lean_bridge.rs",
    ]
    if args.bridge_paths is None:
        sibling_bridge = (
            repo_root.parent
            / "arkhe/safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/abi_generated.rs"
        )
        if sibling_bridge.is_file():
            bridge_paths.insert(0, sibling_bridge)

    try:
        if args.lean_kernel is not None:
            expected_codes = parse_lean_verdict_codes(args.lean_kernel)
            source_desc = str(args.lean_kernel)
        elif default_sibling_lean.is_file():
            expected_codes = parse_lean_verdict_codes(default_sibling_lean)
            source_desc = str(default_sibling_lean)
        else:
            expected_codes = dict(CANONICAL_LEAN_VERDICT_CODES)
            source_desc = "tabela canônica AGIKernel.lean (0..=26)"

        errors = check_parity(expected_codes, bridge_paths, repo_root=repo_root)

        aaca_lean_path = repo_root.parent / "arkhe/lean-llm-agi/AacaFormalVerification.lean"
        aaca_py_bridge = repo_root / "cognition/arkhe-runtime/arkhe_runtime/aaca_formal_bridge.py"
        if aaca_lean_path.is_file():
            aaca_expected = parse_lean_verdict_codes(aaca_lean_path)
        elif (repo_root.parent / "arkhe/lean-llm-agi").is_dir():
            errors.append(f"arquivo formal obrigatório ausente no clone irmão: {aaca_lean_path}")
            aaca_expected = dict(CANONICAL_AACA_VERDICT_CODES)
        else:
            aaca_expected = dict(CANONICAL_AACA_VERDICT_CODES)
        errors.extend(check_aaca_parity(aaca_expected, aaca_py_bridge))
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: {len(expected_codes)} códigos de veredito (0..={max(expected_codes)}) sincronizados "
        f"com {source_desc} em {len(bridge_paths)} arquivo(s) Rust."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
