"""Fail closed: no native government or hardware qualification is available in this cycle."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_federation_contract import loads_strict_json_object  # noqa: E402


def load_policy(policy_path: Path | None = None) -> dict[str, Any]:
    """Carrega a política gov em modo estrito AACA/F0.1 com strip de BOM UTF-8."""
    target = policy_path if policy_path is not None else ROOT / "config" / "gov-security.json"
    raw_text = target.read_text(encoding="utf-8-sig")
    return loads_strict_json_object(raw_text, context=f"gov security policy ({target})")


def validate(policy: dict[str, Any]) -> None:
    if set(policy.get("bridges", {})) != {"icp-brasil-cms", "cin-vio"}:
        raise ValueError("both credential profiles must be explicit")
    for name, bridge in policy["bridges"].items():
        if bridge.get("enabled") is not False:
            raise ValueError(name + ": native verifier qualification pending")
    if policy.get("level3", {}).get("enabled") is not False:
        raise ValueError(
            "TEE promotion blocked until platform, native roots and evidence are qualified"
        )
    if policy.get("publicRekor", {}).get("enabled") is not False:
        raise ValueError("public Rekor is prepare-only in this cycle")


def main() -> None:
    validate(load_policy())
    print("PASS native CIN/CMS, level 3 and public publication remain blocked")


if __name__ == "__main__":
    main()
