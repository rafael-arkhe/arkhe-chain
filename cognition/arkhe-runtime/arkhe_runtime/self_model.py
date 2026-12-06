"""Capability self-model and a small global workspace.

The workspace keeps the few highest-salience items from the current cycle.
The limit list is fixed: the cycle cannot authorize itself, rewrite ethics,
or treat its broadcast as consciousness.
"""

from __future__ import annotations


LIMITS = (
    "plans are proposals, not authorization",
    "ethics weights are frozen",
    "no claim of consciousness or moral status",
    "body is simulated telemetry, not a physical actuator guarantee",
)


class SelfModel:
    def __init__(self, identity: str = "arkhe-node"):
        self.identity = identity
        self.workspace: list[dict] = []
        self.capabilities = (
            "project telemetry",
            "propose a bounded weight update",
            "simulate a short action horizon",
            "veto irreversible actions outside critical saturation",
        )

    def broadcast(self, items: list[dict]) -> dict:
        ranked = sorted(items, key=lambda item: item.get("salience", 0.0), reverse=True)
        self.workspace = ranked[:4]
        return {
            "identity": self.identity,
            "capabilities": list(self.capabilities),
            "limits": list(LIMITS),
            "workspace": self.workspace,
        }
