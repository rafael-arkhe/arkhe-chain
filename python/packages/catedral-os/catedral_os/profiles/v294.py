"""Release profile v294 (NHSE Quantum Skin Effect: I319-I323, Local/IPFS Ledger)."""

from __future__ import annotations

import sys

from catedral_os.assets import get_invariant_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v294(argv: list[str]) -> int:
    from catedral_os.orchestration.v294 import orchestrator

    old_argv = sys.argv
    sys.argv = ["catedral-os --profile v294", *argv]
    try:
        orchestrator.main()
        return 0
    finally:
        sys.argv = old_argv


PROFILE = ReleaseProfile(
    name="v294",
    version="294.0",
    description="Catedral OS v294 — Non-Hermitian Skin Effect (I319-I323, NHSEngine, NHSEDecider, Local/IPFS Ledger).",
    ledger_id="catedral-os-v294",
    invariants=("I319", "I320", "I321", "I322", "I323"),
    theorem_file=str(get_invariant_file("v294", "NHSEInvariants.lean")),
    substrates=("quantum.nhse_engine", "quantum.nhse_decider"),
    runner=_run_v294,
)
