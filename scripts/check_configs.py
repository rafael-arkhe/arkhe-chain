#!/usr/bin/env python3
"""Validador fail-closed de `config/environment.toml` e `config/transition-registry.json`."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    with open(root / "config/environment.toml", "rb") as f:
        env = tomllib.load(f)

    environment = env.get("environment")
    if not isinstance(environment, dict) or environment.get("fail_closed") is not True:
        raise SystemExit(
            "FAIL_CLOSED: config/environment.toml exige environment.fail_closed = true"
        )

    cognition = env.get("cognition")
    if not isinstance(cognition, dict):
        raise SystemExit("FAIL_CLOSED: config/environment.toml exige seção [cognition]")
    if cognition.get("direct_wormgraph_write") is not False:
        raise SystemExit(
            "FAIL_CLOSED: config/environment.toml exige cognition.direct_wormgraph_write = false"
        )
    if cognition.get("signing_keys") is not False:
        raise SystemExit(
            "FAIL_CLOSED: config/environment.toml exige cognition.signing_keys = false"
        )
    if cognition.get("policy_authority") is not False:
        raise SystemExit(
            "FAIL_CLOSED: config/environment.toml exige cognition.policy_authority = false"
        )

    try:
        reg = loads_strict_json_object(
            (root / "config/transition-registry.json").read_text(encoding="utf-8"),
            context="config/transition-registry.json",
        )
    except ValueError as exc:
        raise SystemExit(f"FAIL_CLOSED: {exc}") from exc

    protected = reg.get("protected")
    unprotected = reg.get("unprotected")
    if not isinstance(protected, list) or not isinstance(unprotected, list):
        raise SystemExit(
            "FAIL_CLOSED: config/transition-registry.json exige listas 'protected' e 'unprotected'"
        )
    if not set(protected).isdisjoint(unprotected):
        raise SystemExit(
            "FAIL_CLOSED: config/transition-registry.json possui interseção entre 'protected' e 'unprotected'"
        )

    print("PASS fail-closed environment config")
    print("PASS cognition authority disabled")
    print("PASS transition registry partitions protected/unprotected")


if __name__ == "__main__":
    main()
