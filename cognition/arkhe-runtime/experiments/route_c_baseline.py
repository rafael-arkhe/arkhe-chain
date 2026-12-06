"""Safeguard baseline at lambda 0. Does not try any positive lambda.

Each telemetry seed runs the coupling trajectory with encoder initialization
42. After that seed's last step, code_z_channel_r2 re-encodes the critical
raw vectors of one subtype, in visit order, with the seed's final encoder.
A seed with fewer than four states in a subtype is left out of that cell.
The cell value is the unweighted mean of the remaining per-seed scores.
"""

from __future__ import annotations

import json

import numpy as np

from arkhe_runtime.coupling import _ANCHORS, _WARMUP, _telemetry
from arkhe_runtime.lifelong import code_z_channel_r2
from arkhe_runtime.orchestrator import AgenticCognitiveCycle

TELEMETRY_SEEDS = tuple(range(30))
ENCODER_SEED = 42
STEPS_PER_ANCHOR = 120
MIN_STATES = 4
CHANNELS = (("cpu", 0), ("latency", 1))
SUBTYPES = ("cpu-only", "latency-only", "both")


def _subtype(telemetry: dict) -> str | None:
    cpu_high = float(telemetry["cpu_usage"]) > 85.0
    latency_high = float(telemetry["network_latency"]) > 400.0
    if cpu_high and latency_high:
        return "both"
    if cpu_high:
        return "cpu-only"
    if latency_high:
        return "latency-only"
    return None


def _seed_vectors(seed: int):
    rng = np.random.RandomState(seed)
    cycle = AgenticCognitiveCycle(encoder_seed=ENCODER_SEED)
    if cycle.projector.lambda_inv != 0.0:
        raise RuntimeError("baseline refuses a positive lambda")
    grouped: dict[str, list[np.ndarray]] = {name: [] for name in SUBTYPES}
    seen = 0
    for _index in range(STEPS_PER_ANCHOR):
        for kind in _ANCHORS:
            telemetry = _telemetry(rng, kind)
            decision = cycle.decide(telemetry, mutate=False)
            if seen >= _WARMUP and decision["anchor"] == "CRITICAL_STRESS":
                subtype = _subtype(telemetry)
                if subtype is not None:
                    grouped[subtype].append(decision["raw"].copy())
            seen += 1
            cycle.step(telemetry)
    return grouped, cycle.projector


def main() -> None:
    per_seed: dict[str, list[float | None]] = {
        f"{channel}-{subtype}": [] for channel, _index in CHANNELS for subtype in SUBTYPES
    }
    for seed in TELEMETRY_SEEDS:
        grouped, projector = _seed_vectors(seed)
        for channel, index in CHANNELS:
            for subtype in SUBTYPES:
                rows = grouped[subtype]
                key = f"{channel}-{subtype}"
                if len(rows) < MIN_STATES:
                    per_seed[key].append(None)
                    continue
                score = code_z_channel_r2(projector, np.stack(rows), index)
                per_seed[key].append(score)
    cells = {}
    for key, scores in per_seed.items():
        kept = [score for score in scores if score is not None]
        cells[key] = {
            "eligible_seeds": len(kept),
            "excluded_seeds": len(scores) - len(kept),
            "mean": None if not kept else float(np.mean(kept)),
            "minimum": None if not kept else float(np.min(kept)),
        }
    passed = all(cell["mean"] is not None and cell["mean"] >= 0.30 for cell in cells.values())
    print(json.dumps({"passed": passed, "cells": cells}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
