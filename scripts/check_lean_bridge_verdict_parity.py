#!/usr/bin/env python3
"""Verifica paridade dos códigos de veredito AGI entre `agi_kernel_abi.json`, Rust e Python.

Lê `agi_kernel_abi.json` diretamente do bundle formal travado via `formal/bundle.lock.json`
(com verificação fail-closed de SHA-256) e valida a paridade de todos os códigos (`0..=26`)
em `orchestration/arkhe-runtime/src/lean_bridge.rs` e
`python/arkhe-validators/src/arkhe_validators/agi_validators.py`.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

LOCKFILE_REL = Path("formal/bundle.lock.json")
LOCKFILE_SCHEMA_VERSION = "arkhe-formal-bundle-lock-v1"
ABI_FILENAME = "agi_kernel_abi.json"

LEAN_CODE_RE = re.compile(r"^\s*def\s+CODE_([A-Z0-9_]+)\s*:\s*UInt8\s*:=\s*(\d+)\s*$")
FROM_RAW_ARM_RE = re.compile(r"^\s*(\d+)\s*=>\s*Self::([A-Za-z0-9_]+)\s*,?\s*$")
DISPLAY_ARM_RE = re.compile(
    r'^\s*Self::([A-Za-z0-9_]+)\s*=>\s*write!\(\s*f\s*,\s*"([^"]+)"\s*\)\s*,?\s*$'
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_bundle_verdict_codes(
    repo_root: Path,
    lockfile_path: Path | None = None,
) -> tuple[dict[int, str], dict[int, str], str]:
    """Carrega `{codigo: nome}` e `{codigo: py_const}` de `agi_kernel_abi.json` no bundle travado."""
    resolved_root = repo_root.resolve()
    lock_path = (lockfile_path or (resolved_root / LOCKFILE_REL)).resolve()
    if not lock_path.is_file():
        raise ValueError(f"FAIL_CLOSED: lockfile formal ausente: {lock_path}")

    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(lock, dict) or lock.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version inválido em {lock_path}: {lock.get('schema_version')!r}"
        )

    cache_rel = lock.get("cache_path")
    if not isinstance(cache_rel, str) or not cache_rel:
        raise ValueError(f"FAIL_CLOSED: cache_path ausente em {lock_path}")

    bundle_path = (resolved_root / cache_rel).resolve()
    if resolved_root not in bundle_path.parents:
        raise ValueError(f"FAIL_CLOSED: cache_path fora da raiz do repositório: {cache_rel!r}")
    if not bundle_path.is_file():
        raise ValueError(f"FAIL_CLOSED: bundle formal ausente em {bundle_path}")

    expected_bundle_sha = lock.get("bundle_sha256")
    if not isinstance(expected_bundle_sha, str) or len(expected_bundle_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: bundle_sha256 inválido em {lock_path}")

    tarball_bytes = bundle_path.read_bytes()
    actual_bundle_sha = _sha256_bytes(tarball_bytes)
    if actual_bundle_sha != expected_bundle_sha.lower():
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {cache_rel} diverge de {lock_path}: "
            f"esperado {expected_bundle_sha.lower()}, obtido {actual_bundle_sha}"
        )

    files_meta = lock.get("files")
    if not isinstance(files_meta, dict) or ABI_FILENAME not in files_meta:
        raise ValueError(f"FAIL_CLOSED: entrada {ABI_FILENAME!r} ausente em {lock_path}")
    expected_abi_sha = files_meta[ABI_FILENAME].get("sha256")
    if not isinstance(expected_abi_sha, str) or len(expected_abi_sha) != 64:
        raise ValueError(f"FAIL_CLOSED: sha256 inválido para {ABI_FILENAME!r} em {lock_path}")

    abi_bytes: bytes | None = None
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(f"FAIL_CLOSED: membro não-arquivo no bundle: {member.name!r}")
            if Path(member.name).name == ABI_FILENAME:
                fobj = tf.extractfile(member)
                if fobj is None:
                    raise ValueError(f"FAIL_CLOSED: não foi possível extrair {member.name!r}")
                abi_bytes = fobj.read()
                break

    if abi_bytes is None:
        raise ValueError(f"FAIL_CLOSED: {ABI_FILENAME!r} ausente em {cache_rel}")

    actual_abi_sha = _sha256_bytes(abi_bytes)
    if actual_abi_sha != expected_abi_sha.lower():
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 de {ABI_FILENAME!r} diverge de {lock_path}: "
            f"esperado {expected_abi_sha.lower()}, obtido {actual_abi_sha}"
        )

    abi_doc = json.loads(abi_bytes.decode("utf-8"))
    verdicts = abi_doc.get("verdicts") if isinstance(abi_doc, dict) else None
    if not isinstance(verdicts, list) or not verdicts:
        raise ValueError(f"FAIL_CLOSED: lista 'verdicts' ausente ou vazia em {ABI_FILENAME}")

    codes: dict[int, str] = {}
    py_consts: dict[int, str] = {}
    for entry in verdicts:
        if not isinstance(entry, dict):
            raise ValueError(f"FAIL_CLOSED: entrada inválida em 'verdicts' de {ABI_FILENAME}")
        raw_num = entry.get("code")
        label = entry.get("name")
        py_const = entry.get("py_const")
        if (
            isinstance(raw_num, bool)
            or not isinstance(raw_num, int)
            or not isinstance(label, str)
            or not label
            or not isinstance(py_const, str)
            or not py_const
        ):
            raise ValueError(
                f"FAIL_CLOSED: metadados de veredito inválidos em {ABI_FILENAME}: {entry!r}"
            )
        if raw_num in codes:
            raise ValueError(f"FAIL_CLOSED: código duplicado {raw_num} em {ABI_FILENAME}")
        codes[raw_num] = label
        py_consts[raw_num] = py_const

    source_desc = f"{cache_rel}#{ABI_FILENAME} (via {LOCKFILE_REL})"
    return codes, py_consts, source_desc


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


def parse_python_agi_validators(py_path: Path) -> tuple[dict[str, int], dict[int, str]]:
    """Extrai constantes `AGI_OK`/`AGI_ERR_*` e `VERDICT_NAMES` de `agi_validators.py` via AST."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    constants: dict[str, int] = {}
    verdict_names_node: ast.Dict | None = None

    for node in tree.body:
        target_name: str | None = None
        value_node: ast.expr | None = None

        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            target_name = node.targets[0].id
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value

        if target_name is None or value_node is None:
            continue

        if target_name == "AGI_OK" or target_name.startswith("AGI_ERR_"):
            if (
                isinstance(value_node, ast.Constant)
                and isinstance(value_node.value, int)
                and not isinstance(value_node.value, bool)
            ):
                constants[target_name] = value_node.value
            else:
                raise ValueError(f"constante {target_name} sem literal inteiro em {py_path}")
        elif target_name == "VERDICT_NAMES":
            if not isinstance(value_node, ast.Dict):
                raise ValueError(f"VERDICT_NAMES não é um dicionário literal em {py_path}")
            verdict_names_node = value_node

    if not constants:
        raise ValueError(f"nenhuma constante AGI_OK/AGI_ERR_* encontrada em {py_path}")
    if verdict_names_node is None:
        raise ValueError(f"dicionário VERDICT_NAMES não encontrado em {py_path}")

    verdict_names: dict[int, str] = {}
    for key_node, val_node in zip(verdict_names_node.keys, verdict_names_node.values, strict=True):
        if isinstance(key_node, ast.Name):
            if key_node.id not in constants:
                raise ValueError(
                    f"chave desconhecida {key_node.id!r} em VERDICT_NAMES de {py_path}"
                )
            code = constants[key_node.id]
        elif (
            isinstance(key_node, ast.Constant)
            and isinstance(key_node.value, int)
            and not isinstance(key_node.value, bool)
        ):
            code = key_node.value
        else:
            raise ValueError(f"chave não suportada em VERDICT_NAMES de {py_path}")

        if not isinstance(val_node, ast.Constant) or not isinstance(val_node.value, str):
            raise ValueError(f"valor não-string para código {code} em VERDICT_NAMES de {py_path}")
        if code in verdict_names:
            raise ValueError(f"código duplicado {code} em VERDICT_NAMES de {py_path}")
        verdict_names[code] = val_node.value

    return constants, verdict_names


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
                "mas ausente na tabela canônica de agi_kernel_abi.json"
            )

    return errors


def check_python_parity(
    expected_codes: dict[int, str],
    py_validator_paths: list[Path],
    expected_py_consts: dict[int, str] | None = None,
) -> list[str]:
    """Valida a paridade entre os códigos esperados e `agi_validators.py`."""
    errors: list[str] = []
    py_consts_map = expected_py_consts or {
        code: f"AGI_{label}" for code, label in expected_codes.items()
    }

    for py_path in py_validator_paths:
        if not py_path.is_file():
            errors.append(f"arquivo Python de validadores não encontrado: {py_path}")
            continue
        constants, verdict_names = parse_python_agi_validators(py_path)

        for code, expected_label in sorted(expected_codes.items()):
            expected_const = py_consts_map[code]
            if expected_const not in constants:
                errors.append(f"{py_path}: constante {expected_const} (código {code}) ausente")
            elif constants[expected_const] != code:
                errors.append(
                    f"{py_path}: constante {expected_const} = {constants[expected_const]}, "
                    f"esperado {code} ({expected_label})"
                )

            actual_label = verdict_names.get(code)
            if actual_label != expected_label:
                errors.append(
                    f"{py_path}: VERDICT_NAMES[{code}] = {actual_label!r}, "
                    f"esperado {expected_label!r}"
                )

        expected_const_names = set(py_consts_map.values())
        for extra_const in sorted(set(constants) - expected_const_names):
            errors.append(
                f"{py_path}: constante extra {extra_const} = {constants[extra_const]} "
                "ausente na tabela canônica de agi_kernel_abi.json"
            )

        for extra_code in sorted(set(verdict_names) - set(expected_codes)):
            errors.append(
                f"{py_path}: VERDICT_NAMES[{extra_code}] = {verdict_names[extra_code]!r} "
                "ausente na tabela canônica de agi_kernel_abi.json"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica se AgiVerdictCode em Rust e as constantes/VERDICT_NAMES em Python "
            "correspondem à tabela canônica de agi_kernel_abi.json no bundle formal travado."
        )
    )
    parser.add_argument(
        "--bundle-lock",
        type=Path,
        default=None,
        help="Caminho opcional para formal/bundle.lock.json (padrão: formal/bundle.lock.json).",
    )
    parser.add_argument(
        "--lean-kernel",
        type=Path,
        default=None,
        help="Caminho opcional para AGIKernel.lean (sobrescreve a leitura do bundle formal travado).",
    )
    parser.add_argument(
        "--bridge-rs",
        type=Path,
        action="append",
        dest="bridge_paths",
        help="Caminho para arquivo Rust com AgiVerdictCode (pode ser repetido).",
    )
    parser.add_argument(
        "--py-validators",
        type=Path,
        action="append",
        dest="py_validator_paths",
        help="Caminho para arquivo Python agi_validators.py (pode ser repetido).",
    )
    args = parser.parse_args(argv)

    bridge_paths = args.bridge_paths or [
        repo_root / "orchestration/arkhe-runtime/src/lean_bridge.rs",
    ]
    if args.bridge_paths is None:
        sibling_bridge = (
            repo_root.parent / "arkhe/safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs"
        )
        if sibling_bridge.is_file():
            bridge_paths.insert(0, sibling_bridge)

    py_validator_paths = args.py_validator_paths or [
        repo_root / "python/arkhe-validators/src/arkhe_validators/agi_validators.py",
    ]

    try:
        if args.lean_kernel is not None:
            expected_codes = parse_lean_verdict_codes(args.lean_kernel)
            expected_py_consts = None
            source_desc = str(args.lean_kernel)
        else:
            expected_codes, expected_py_consts, source_desc = load_bundle_verdict_codes(
                repo_root,
                args.bundle_lock,
            )

        errors = check_parity(expected_codes, bridge_paths)
        errors.extend(check_python_parity(expected_codes, py_validator_paths, expected_py_consts))
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: {len(expected_codes)} códigos de veredito (0..={max(expected_codes)}) sincronizados "
        f"com {source_desc} em {len(bridge_paths)} arquivo(s) Rust e "
        f"{len(py_validator_paths)} arquivo(s) Python."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
