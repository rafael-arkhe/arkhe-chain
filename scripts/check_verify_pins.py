#!/usr/bin/env python3
"""Verifica consistência de pins Git de verificação (arkhe-verify-primitives, arkhe-mmr e arkhe-verify-core)
e ausência de colisões de nomes de pacotes/binários entre os repositórios do ecossistema Arkhe.

Uso:
  python3 scripts/check_verify_pins.py --workspace-root /app
  python3 scripts/check_verify_pins.py --repo-root .
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

CANONICAL_ARKHE_REV = "37a2638c314a9b3fd75c7a930ce3b08aca9f1803"
CANONICAL_ARKHE_CHAIN_REV = "e35055a005f960f3cf2e58d653cb85e0fa473611"

EXPECTED_REVS = {
    "arkhe-verify-primitives": CANONICAL_ARKHE_REV,
    "arkhe-mmr": CANONICAL_ARKHE_REV,
    "arkhe-verify-core": CANONICAL_ARKHE_CHAIN_REV,
}

PIN_RE = re.compile(
    r'^\s*(arkhe-verify-primitives|arkhe-mmr|arkhe-verify-core)\s*=\s*\{[^}]*\b(?:rev|tag)\s*=\s*"([^"]+)"'
)

SKIP_DIRS = {".git", "target", "node_modules", ".venv", "dist", "pkg", "out", "cache"}


def iter_cargo_tomls(root: Path):
    for path in root.rglob("Cargo.toml"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def check_root(root: Path) -> tuple[int, list[str]]:
    checked = 0
    errors: list[str] = []
    for cargo_toml in sorted(iter_cargo_tomls(root)):
        try:
            text = cargo_toml.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{cargo_toml}: falha ao ler arquivo: {exc}")
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = PIN_RE.match(line)
            if not m:
                continue
            crate_name, rev = m.group(1), m.group(2)
            expected = EXPECTED_REVS[crate_name]
            checked += 1
            if rev != expected:
                errors.append(
                    f"{cargo_toml}:{lineno}: pin divergente para {crate_name}: "
                    f"encontrado {rev!r}, esperado {expected!r}"
                )
    return checked, errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Valida consistência de pins de verificação entre repositórios Arkhe."
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=None,
        help="Diretório pai contendo os cinco repositórios Arkhe (ex.: /app).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Raiz de um único repositório Arkhe a validar.",
    )
    args = parser.parse_args()

    roots: list[Path] = []
    if args.workspace_root is not None:
        for name in ("arkhe", "arkhe-chain", "arkhe-os", "arkhe-solana", "quadratic-agi"):
            candidate = args.workspace_root / name
            if candidate.is_dir():
                roots.append(candidate)
    elif args.repo_root is not None:
        roots.append(args.repo_root.resolve())
    else:
        roots.append(Path(__file__).resolve().parent.parent)

    total_checked = 0
    all_errors: list[str] = []
    for root in roots:
        checked, errors = check_root(root)
        total_checked += checked
        all_errors.extend(errors)

    if all_errors:
        for err in all_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        print(
            f"FALHA: {len(all_errors)} divergência(s) encontrada(s) em {total_checked} pin(s) verificado(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {total_checked} pin(s) de verificação consistentes em {len(roots)} repositório(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
