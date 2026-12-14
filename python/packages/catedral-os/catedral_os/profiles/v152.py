"""Release profile v152 (Triad Integrator + Z1T bridge + Spectral/Entropy/TemporalChain)."""

from __future__ import annotations

from catedral_os.profiles.base import ReleaseProfile


def _run_v152(argv: list[str]) -> int:
    from catedral_os.orchestration.v152.triad_integrator import TriadIntegrator

    integrator = TriadIntegrator()
    status = (
        integrator.run_cycle() if hasattr(integrator, "run_cycle") else {"status": "initialized"}
    )
    print(status)
    return 0


PROFILE = ReleaseProfile(
    name="v152",
    version="152.0",
    description="Catedral OS v152 — Triad Integrator, TemporalChain SHA3-256, Z1T Bridge & LeanRuntime.",
    ledger_id="catedral-os-v152",
    invariants=("temporal_chain_sha3", "lean_runtime"),
    substrates=(
        "adaptive.governance_adaptive",
        "adaptive.shell_selector",
        "core.entropy",
        "core.spectral",
        "core.temporal_chain",
        "hardware.tcamera_pipeline",
        "hardware.undulator",
        "hardware.z1t_bridge",
        "vision.pipeline",
    ),
    runner=_run_v152,
)
