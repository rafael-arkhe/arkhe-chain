"""Release profile v280 (Consolidation: I238-I241, I255-I257, DQN/PER, IPFS/LocalLedger)."""

from __future__ import annotations

import sys

from catedral_os.assets import get_dashboard_dir, get_invariant_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v280(argv: list[str]) -> int:
    from catedral_os.orchestration.v280 import orchestrator

    old_argv = sys.argv
    sys.argv = ["catedral-os --profile v280", *argv]
    try:
        orchestrator.main()
        return 0
    finally:
        sys.argv = old_argv


PROFILE = ReleaseProfile(
    name="v280",
    version="280.0",
    description="Catedral OS v280 — Consolidação (I238-I241, I255-I257, Multi-Tunnel, DQN/PER, Local/IPFS Ledger).",
    ledger_id="catedral-os-v280",
    invariants=("I238", "I239", "I240", "I241", "I255", "I256", "I257"),
    theorem_file=str(get_invariant_file("v280", "ConsolidationInvariants.lean")),
    substrates=(
        "core.decider",
        "core.state",
        "core.tunnel",
        "dashboard.dash_app",
        "learning.dqn_agent",
        "learning.prioritized_replay",
        "scheduler.multi_tunnel",
        "stress.stress_tester",
    ),
    dashboard_asset=str(get_dashboard_dir("v280") / "dashboard.html"),
    runner=_run_v280,
)
