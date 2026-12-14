"""Release profile v98 (HTTPS + JWT + eSIM/ICCID + 6G/LEO Quantum Mesh)."""

from __future__ import annotations

import argparse

from catedral_os.assets import get_dashboard_dir, get_prolog_file
from catedral_os.profiles.base import ReleaseProfile


def _run_v98(argv: list[str]) -> int:
    from catedral_os.orchestration.cathedral_orchestrator import run_v98

    parser = argparse.ArgumentParser(prog="catedral-os --profile v98")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--prolog-file", default=None)
    args = parser.parse_args(argv)
    run_v98(port=args.port, prolog_file=args.prolog_file)
    return 0


PROFILE = ReleaseProfile(
    name="v98",
    version="9.8",
    description="Catedral OS v9.8 — Conectividade Segura (HTTPS + JWT + eSIM/ICCID + 6G/LEO Mesh).",
    ledger_id="catedral-os-v98",
    invariants=("anubis_veto_alpha_0_95", "anatel_band_guard", "iccid_luhn"),
    substrates=(
        "anubis_veto",
        "anatel_band_guard",
        "certificate_gateway",
        "crypto_utils",
        "esim_profile",
        "frequency_guard",
        "iccid",
        "substrate_212",
        "substrate_256",
        "substrate_257_v4_unified",
        "substrate_257_v5_bstcm",
    ),
    http_routes=(
        "/",
        "/index.html",
        "/clareira_fractal.html",
        "/shared/clareira_fractal.js",
        "/api/login",
        "/api/think",
        "/api/manifest_iccid",
        "/api/metrics",
        "/api/ledger",
        "/api/health",
        "/api/eclipse",
        "/api/network",
        "/api/quantum",
        "/api/network/stream",
    ),
    default_port=8443,
    use_tls=True,
    auth_mode="jwt_hs256",
    prolog_file=str(get_prolog_file("v98")),
    dashboard_asset=str(get_dashboard_dir("v98") / "clareira_fractal.html"),
    runner=_run_v98,
)
