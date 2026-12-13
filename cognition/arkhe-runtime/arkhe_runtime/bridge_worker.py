"""Isolated stdin/stdout JSON IPC worker for the Rust-Python cognition bridge.

Runs a single read-only cognitive evaluation without network sockets,
host credentials, signing keys, or database connections. On Unix systems,
applies RLIMIT_CPU to bound worst-case CPU consumption.
"""

from __future__ import annotations

import json
import os
import sys

try:
    import resource
except ImportError:  # pragma: no cover - non-Unix fallback
    resource = None  # type: ignore[assignment]

from arkhe_runtime.orchestrator import AgenticCognitiveCycle


def _apply_cpu_limit() -> None:
    if resource is None:
        return
    raw = os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2").strip()
    try:
        limit = max(1, int(raw))
    except ValueError:
        limit = 2
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        effective_hard = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        effective_soft = min(limit, effective_hard)
        resource.setrlimit(resource.RLIMIT_CPU, (effective_soft, effective_hard))
    except (OSError, ValueError):
        pass


def handle_request(payload: dict) -> dict:
    telemetry = payload.get("telemetry")
    if not isinstance(telemetry, dict):
        raise ValueError("missing telemetry object")
    external_goal = payload.get("external_goal")
    if external_goal is not None and not isinstance(external_goal, str):
        raise ValueError("external_goal must be a string or null")

    cycle = AgenticCognitiveCycle()
    decision = cycle.decide(
        {
            "cpu_usage": float(telemetry.get("cpu_usage", 0.0)),
            "network_latency": float(telemetry.get("network_latency", 0.0)),
            "active_connections": float(telemetry.get("active_connections", 0.0)),
            "memory_usage": float(telemetry.get("memory_usage", 0.0)),
        },
        external_goal=external_goal,
        mutate=False,
    )
    l4_gate = cycle.evaluate_l4_gate_readonly(decision)
    action = (
        str(decision["action"] or "MAINTAIN_STEADY_STATE")
        if l4_gate["allowed"]
        else "HALT"
    )
    return {
        "anchor": str(decision["anchor"]),
        "action": action,
        "saturation": float(decision["saturation"]),
        "goal": str(decision["goal"]["goal"]),
        "prediction_error": float(decision["prediction_error"]),
        "horizon": int(decision["plan"].get("horizon", cycle.meta.horizon)),
        "l4_gate": l4_gate,
        "env_keys_seen": sorted(os.environ.keys()),
    }


def main() -> int:
    _apply_cpu_limit()
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stderr.write("empty request\n")
        return 2
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("request must be a JSON object")
        response = handle_request(payload)
    except Exception as exc:
        sys.stderr.write(f"bridge_worker error: {exc}\n")
        return 1
    sys.stdout.write(json.dumps(response, sort_keys=True))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
