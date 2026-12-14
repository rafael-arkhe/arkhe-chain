"""Release profile v86 (Ferronic, Metasurface, Spinor, Teukolsky, TSVF, Orch-OR)."""

from __future__ import annotations

import sys

from catedral_os.assets import get_invariant_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v86(argv: list[str]) -> int:
    from catedral_os.orchestration import v86_orchestrator

    old_argv = sys.argv
    sys.argv = ["catedral-os --profile v86", *argv]
    try:
        v86_orchestrator.main()
        return 0
    finally:
        sys.argv = old_argv


PROFILE = ReleaseProfile(
    name="v86",
    version="86.0",
    description="Catedral OS v86 — Ferronic, Metasurface, Spinor Cayley, Teukolsky, TSVF & Orch-OR.",
    ledger_id="catedral-os-v86",
    invariants=("v86_coherence",),
    theorem_file=str(get_invariant_file("v86", "catedral_os_v86.lean")),
    substrates=(
        "substrate_ferronic_engine",
        "substrate_metasurface_modulator",
        "substrate_observatory",
        "substrate_orch_or_consciousness",
        "substrate_spinor_cayley",
        "substrate_teukolsky_propagator",
        "substrate_tsvf_retrocausal",
    ),
    runner=_run_v86,
)
