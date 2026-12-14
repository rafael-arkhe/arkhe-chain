"""Base definition for Catedral OS release profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class ReleaseProfile:
    """Declarative specification for a Catedral OS release profile."""

    name: str
    version: str
    description: str
    ledger_id: str
    invariants: tuple[str, ...] = ()
    theorem_file: str | None = None
    substrates: tuple[str, ...] = ()
    http_routes: tuple[str, ...] = ()
    default_port: int | None = None
    use_tls: bool = False
    auth_mode: str = "none"
    prolog_file: str | None = None
    dashboard_asset: str | None = None
    runner: Callable[[list[str]], Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "ledger_id": self.ledger_id,
            "invariants": list(self.invariants),
            "theorem_file": self.theorem_file,
            "substrates": list(self.substrates),
            "http_routes": list(self.http_routes),
            "default_port": self.default_port,
            "use_tls": self.use_tls,
            "auth_mode": self.auth_mode,
            "prolog_file": self.prolog_file,
            "dashboard_asset": self.dashboard_asset,
        }
