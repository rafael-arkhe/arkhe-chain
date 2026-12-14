"""Release profile v145 (Substratos 163-245 + HMAC auth + RSI/Plasma/PLX/QEC/WNBN)."""

from __future__ import annotations

import argparse

from catedral_os.assets import get_prolog_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v145(argv: list[str]) -> int:
    from catedral_os.orchestration.cathedral_orchestrator import run_v145

    parser = argparse.ArgumentParser(prog="catedral-os --profile v145")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--prolog-file", default=None)
    args = parser.parse_args(argv)
    run_v145(host=args.host, port=args.port, prolog_file=args.prolog_file)
    return 0


PROFILE = ReleaseProfile(
    name="v145",
    version="14.5",
    description="Catedral OS v14.5 — Substratos 163-245 (RSI, QEC, WNBN, Plasma, PLX, Magnet, Fractal, Dynamics).",
    ledger_id="catedral-os-v145",
    invariants=("anubis_veto", "peer_review_v2"),
    substrates=(
        "substrate_229_dynamics",
        "substrate_230_fractal",
        "substrate_237_plasma",
        "substrate_238_plx",
        "substrate_239_magnet",
        "substrate_244_qec",
        "substrate_245_wnbn",
        "substrate_264_peer_review",
    ),
    http_routes=(
        "/api/login",
        "/api/health",
        "/api/ledger",
        "/api/dynamics",
        "/api/fractal",
        "/api/rsi",
        "/api/wnbn/sensors",
        "/api/think",
        "/api/plasma/shot",
        "/api/plx/run",
        "/api/magnet/pulse",
        "/api/qec/analyze",
        "/api/wnbn/command",
    ),
    default_port=8443,
    use_tls=True,
    auth_mode="hmac_sha256",
    prolog_file=str(get_prolog_file("v145")),
    runner=_run_v145,
)
