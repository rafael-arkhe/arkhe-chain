"""Asset resource resolution for dashboards, Prolog cores, Lean invariants, and data files."""

from __future__ import annotations

from pathlib import Path

ASSETS_ROOT = Path(__file__).resolve().parent
DASHBOARDS_DIR = ASSETS_ROOT / "dashboards"
PROLOG_DIR = ASSETS_ROOT / "prolog"
INVARIANTS_DIR = ASSETS_ROOT / "invariants"
DATA_DIR = ASSETS_ROOT / "data"


def get_asset_path(*parts: str) -> Path:
    """Return an absolute Path inside catedral_os/assets."""
    return ASSETS_ROOT.joinpath(*parts)


def get_prolog_file(profile: str, filename: str = "agi_core.pl") -> Path:
    """Return the path to a profile's Prolog knowledge base."""
    return PROLOG_DIR / profile / filename


def get_dashboard_dir(profile: str) -> Path:
    """Return the dashboard directory for a release profile."""
    return DASHBOARDS_DIR / profile


def get_invariant_file(profile: str, filename: str) -> Path:
    """Return the path to a profile's Lean invariant specification."""
    return INVARIANTS_DIR / profile / filename


def get_data_file(profile: str, filename: str) -> Path:
    """Return the path to a profile's data artifact."""
    return DATA_DIR / profile / filename


__all__ = [
    "ASSETS_ROOT",
    "DASHBOARDS_DIR",
    "PROLOG_DIR",
    "INVARIANTS_DIR",
    "DATA_DIR",
    "get_asset_path",
    "get_prolog_file",
    "get_dashboard_dir",
    "get_invariant_file",
    "get_data_file",
]
