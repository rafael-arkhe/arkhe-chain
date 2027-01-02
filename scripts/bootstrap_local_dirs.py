#!/usr/bin/env python3
"""Inicializador determinístico de diretórios locais ignorados pelo Git e submódulos.

Materializa as subpastas exigidas em tempo de execução por `docker-compose.yml`,
`testnet/docker-compose.yml`, `apps/arkhe-intra`, `apps/arkhe-govtech` e kits de
distribuição (`ops/local/*`, `testnet/data/inbox`, `dist`), além de inicializar
opcionalmente os submódulos Foundry (`forge-std` e `openzeppelin-contracts`) e,
somente mediante flag explícita `--include-agpl-os`, o submódulo `os/`.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

LOCAL_EPHEMERAL_DIRS: tuple[str, ...] = (
    "ops/local",
    "ops/local/intra",
    "ops/local/govtech",
    "ops/local/e01",
    "testnet/data/inbox",
    "dist",
    "apps/arkhe-intra/public/verifier",
    "verification/crates/arkhe-verify-wasm/pkg",
    "integrations/tucano-qvac/local/real-smoke/state",
)

PERMISSIVE_SUBMODULES: tuple[str, ...] = (
    "contracts/agievm/lib/openzeppelin-contracts",
    "contracts/agievm/lib/forge-std",
)


def materialize_local_dirs(root: Path) -> list[str]:
    created: list[str] = []
    for rel in LOCAL_EPHEMERAL_DIRS:
        target = root / rel
        target.mkdir(parents=True, exist_ok=True)
        created.append(rel)
    return created


def init_submodules(root: Path, *, include_agpl_os: bool = False) -> list[str]:
    targets = list(PERMISSIVE_SUBMODULES)
    if include_agpl_os:
        targets.append("os")
    cmd = ["git", "-C", str(root), "submodule", "update", "--init", "--depth", "1", "--"] + targets
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"FAIL_CLOSED: falha ao inicializar submódulos ({targets}): {proc.stderr.strip()}")
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--init-submodules", action="store_true")
    parser.add_argument("--include-agpl-os", action="store_true")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    created = materialize_local_dirs(root)
    initialized: list[str] = []
    if args.init_submodules:
        initialized = init_submodules(root, include_agpl_os=args.include_agpl_os)

    print(
        json.dumps(
            {
                "ok": True,
                "authority": False,
                "materialized_dirs": created,
                "initialized_submodules": initialized,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
