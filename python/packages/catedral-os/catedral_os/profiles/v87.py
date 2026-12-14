"""Release profile v87 (Post-Eclipse HTTP + AGI.prolog + WormGraph + Anúbis Veto)."""

from __future__ import annotations

import argparse

from catedral_os.assets import get_dashboard_dir, get_prolog_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v87(argv: list[str]) -> int:
    from catedral_os.orchestration.cathedral_orchestrator import run_v87

    parser = argparse.ArgumentParser(prog="catedral-os --profile v87")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--prolog-file", default=None)
    args = parser.parse_args(argv)
    run_v87(host=args.host, port=args.port, prolog_file=args.prolog_file)
    return 0


PROFILE = ReleaseProfile(
    name="v87",
    version="8.7",
    description="Catedral OS v8.7 — Pós-Eclipse (AGI.prolog + WormGraph + Veto de Anúbis).",
    ledger_id="catedral-os-v87",
    invariants=("anubis_veto_alpha_0_95",),
    substrates=("anubis_veto", "android_sensor", "package_orchestrator"),
    http_routes=(
        "/",
        "/index.html",
        "/clareira_fractal.html",
        "/shared/clareira_fractal.js",
        "/api/login",
        "/api/think",
        "/api/vector_field",
        "/api/metrics",
        "/api/ledger",
        "/api/eclipse",
        "/api/health",
    ),
    default_port=8080,
    use_tls=False,
    auth_mode="hmac_sha256",
    prolog_file=str(get_prolog_file("v87")),
    dashboard_asset=str(get_dashboard_dir("v87") / "clareira_fractal.html"),
    runner=_run_v87,
)
