"""Validação determinística fail-closed dos descritores JSON de circuitos em `circuits/`."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


class CircuitDescriptorError(ValueError):
    """Erro fail-closed na validação estrutural de descritor de circuito ZK."""


def load_strict_json(path: Path) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise CircuitDescriptorError(f"chave JSON duplicada em {path.name}: {k}")
            out[k] = v
        return out

    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        raise CircuitDescriptorError(f"arquivo JSON vazio: {path}")
    return json.loads(raw, object_pairs_hook=_no_dups)


def verify_circuits_directory(circuits_root: Path) -> dict[str, str]:
    """Valida todos os descritores JSON em `circuits/` e `circuits/schemes/`, retornando mapa SHA-256."""
    if not circuits_root.is_dir():
        raise CircuitDescriptorError(f"diretório de circuitos ausente: {circuits_root}")

    expected_files = [
        circuits_root / "validity_slash.json",
        circuits_root / "schemes" / "bls12_381_groth16.json",
        circuits_root / "schemes" / "bn254_groth16_juno_v30.json",
        circuits_root / "schemes" / "pq_hash_stark.json",
        circuits_root / "schemes" / "test_vectors.json",
    ]
    digests: dict[str, str] = {}
    for fp in expected_files:
        if not fp.is_file():
            raise CircuitDescriptorError(f"descritor obrigatório ausente: {fp}")
        parsed = load_strict_json(fp)
        if not isinstance(parsed, (dict, list)) or len(parsed) == 0:
            raise CircuitDescriptorError(f"descritor vazio ou inválido: {fp.name}")
        rel = fp.relative_to(circuits_root).as_posix()
        digests[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return digests
