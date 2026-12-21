#!/usr/bin/env python3
"""Auditoria estática fail-closed da estrutura canônica e honestidade epistêmica (ADR-021)."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

COGNITION_CRATES: tuple[str, ...] = (
    "arkhe-perception",
    "arkhe-rag",
    "arkhe-metacognition",
    "arkhe-world-model",
    "arkhe-learning",
    "arkhe-agent",
)

STATUS_HONESTY_MARKERS: tuple[str, ...] = (
    "não demonstrad",
    "<!-- honestidade-epistemica:",
)


def _read_text_or_empty(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8")


def has_status_honesty_marker(status_text: str) -> bool:
    """Verifica presença de marcador canônico em pt-BR de não-demonstração ou honestidade epistêmica."""
    normalized = status_text.casefold()
    return any(marker in normalized for marker in STATUS_HONESTY_MARKERS)


def run_audit(root: Path) -> dict[str, bool]:
    """Executa verificações estáticas canônicas sobre a raiz `root` do repositório."""
    checks: dict[str, bool] = {}

    checks["workspace exists"] = (root / "Cargo.toml").exists()
    checks["containment exists"] = (root / "kernel/arkhe-kernel/src/lib.rs").exists()
    checks["worker record exists"] = "WorkerExecutionRecord" in _read_text_or_empty(
        root / "kernel/arkhe-core/src/worker.rs"
    )
    checks["wormgraph boundary exists"] = "EvidenceCommitter" in _read_text_or_empty(
        root / "evidence/arkhe-wormgraph/src/lib.rs"
    )
    checks["cognition modules complete"] = all(
        (root / "cognition" / name / "src/lib.rs").exists() for name in COGNITION_CRATES
    )
    checks["work layer exists"] = (root / "work/arkhe-work/src/lib.rs").exists()
    checks["governance exists"] = (root / "governance/arkhe-governance/src/lib.rs").exists()
    checks["compose exists"] = (root / "docker-compose.yml").exists()
    checks["status honesty"] = has_status_honesty_marker(
        _read_text_or_empty(root / "docs/STATUS.md")
    )
    return checks


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auditoria estática fail-closed da estrutura do repositório e honestidade epistêmica."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório a auditar (padrão: raiz deste repositório).",
    )
    args = parser.parse_args(argv)

    checks = run_audit(args.root)
    bad = []
    for key, passed in checks.items():
        print(("PASS" if passed else "FAIL"), key)
        if not passed:
            bad.append(key)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
