"""Release profile v100 (PyTorch cognitive/physics orchestrator)."""

from __future__ import annotations

import sys

from catedral_os.profiles.base import ReleaseProfile


def _run_v100(argv: list[str]) -> int:
    from catedral_os.orchestration import v100_orchestrator

    old_argv = sys.argv
    sys.argv = ["catedral-os --profile v100", *argv]
    try:
        if hasattr(v100_orchestrator, "main"):
            v100_orchestrator.main()
        return 0
    finally:
        sys.argv = old_argv


PROFILE = ReleaseProfile(
    name="v100",
    version="100.0",
    description="Catedral OS v100 — Núcleo PyTorch unificado.",
    ledger_id="catedral-os-v100",
    substrates=("v100_orchestrator",),
    runner=_run_v100,
)
