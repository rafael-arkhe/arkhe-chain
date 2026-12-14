"""Release profile v304 (Async daemon supervisor: Decisor, Zeno, Coherence)."""

from __future__ import annotations

import asyncio
import sys

from catedral_os.profiles.base import ReleaseProfile


def _run_v304(argv: list[str]) -> int:
    from catedral_os.orchestration.v304 import orchestrator

    old_argv = sys.argv
    sys.argv = ["catedral-os --profile v304", *argv]
    try:
        asyncio.run(orchestrator.main())
        return 0
    finally:
        sys.argv = old_argv


PROFILE = ReleaseProfile(
    name="v304",
    version="304.0",
    description="Catedral OS v304 — Orquestrador de Daemons de Produção (Decisor, Zeno, Coherence).",
    ledger_id="catedral-os-v304",
    invariants=("ProductionHardware",),
    substrates=("daemons.decisor", "daemons.zeno", "daemons.coherence"),
    runner=_run_v304,
)
