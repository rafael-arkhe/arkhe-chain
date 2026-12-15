#!/usr/bin/env python3
"""Verifica paridade entre códigos `CODE_*` de `AGIKernel.lean` e `AgiVerdictCode::from_raw` em Rust."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

LEAN_CODE_RE = re.compile(r"^\s*def\s+CODE_([A-Z0-9_]+)\s*:\s*UInt8\s*:=\s*(\d+)\s*$")
FROM_RAW_ARM_RE = re.compile(r"^\s*(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?\s*$")
DISPLAY_ARM_RE = re.compile(
    r'^\s*Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?\s*$'
)

# Tabela canônica sincronizada com `rafael-arkhe/arkhe/lean-llm-agi/AGIKernel.lean` (ABI v2, 0..=21)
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
    18: "ERR_TRAJECTORY_EMPTY",
    19: "ERR_COUPLED_ALIGNMENT",
    20: "ERR_META_REGRET",
    21: "ERR_CAUSAL_TRAJECTORY",
}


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


def check_parity(expected_codes: dict[int, str], bridge_paths: list[Path]) -> list[str]:
    """Valida a paridade entre os códigos esperados e cada arquivo Rust de ponte informado."""
    errors: list[str] = []

    for bridge_path in bridge_paths:
        if not bridge_path.is_file():
            errors.append(f"arquivo Rust de ponte não encontrado: {bridge_path}")
            continue
        rust_arms = parse_rust_from_raw(bridge_path)
        rust_display = parse_rust_display(bridge_path)

        for code, expected_label in sorted(expected_codes.items()):
            if code not in rust_arms:
                errors.append(
                    f"{bridge_path}: código {code} (CODE_{expected_label}) ausente em AgiVerdictCode::from_raw"
                )
                continue
            variant = rust_arms[code]
            actual_label = rust_display.get(variant)
            if actual_label != expected_label:
                errors.append(
                    f"{bridge_path}: código {code} (Self::{variant}) formata como "
                    f"{actual_label!r}, esperado {expected_label!r} (CODE_{expected_label})"
                )

        extra_codes = sorted(set(rust_arms) - set(expected_codes))
        for extra in extra_codes:
            errors.append(
                f"{bridge_path}: código {extra} (Self::{rust_arms[extra]}) presente em from_raw "
                "mas ausente na tabela canônica do AGIKernel.lean"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    default_sibling_lean = repo_root.parent / "arkhe/lean-llm-agi/AGIKernel.lean"
    parser = argparse.ArgumentParser(
        description=(
            "Verifica se AgiVerdictCode::from_raw e Display nos crates Rust do arkhe-chain "
            "correspondem aos códigos CODE_* de AGIKernel.lean (0..=21)."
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
        sibling_bridge = repo_root.parent / "arkhe/safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs"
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
            source_desc = "tabela canônica AGIKernel.lean (0..=21)"

        errors = check_parity(expected_codes, bridge_paths)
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
