"""Registry of explicit Catedral OS release profiles (v86-v304)."""

from __future__ import annotations

from . import v86, v87, v98, v100, v145, v152, v280, v294, v304
from .base import ReleaseProfile

PROFILES: dict[str, ReleaseProfile] = {
    "v86": v86.PROFILE,
    "v87": v87.PROFILE,
    "v98": v98.PROFILE,
    "v100": v100.PROFILE,
    "v145": v145.PROFILE,
    "v152": v152.PROFILE,
    "v280": v280.PROFILE,
    "v294": v294.PROFILE,
    "v304": v304.PROFILE,
}


def get_profile(name: str) -> ReleaseProfile:
    """Return the ReleaseProfile for `name` (e.g. 'v98', 'v280', 'v294')."""
    key = name.strip().lower()
    if not key.startswith("v"):
        key = f"v{key}"
    if key not in PROFILES:
        available = ", ".join(PROFILES.keys())
        raise KeyError(f"Unknown Catedral OS profile {name!r}. Available: {available}")
    return PROFILES[key]


def list_profiles() -> list[str]:
    """Return all registered release profile names in release order."""
    return list(PROFILES.keys())


__all__ = ["ReleaseProfile", "PROFILES", "get_profile", "list_profiles"]
