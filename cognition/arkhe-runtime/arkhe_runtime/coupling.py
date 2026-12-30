"""Paired ablations of edges that might reach the selected action.

The baseline trajectory is the only one that updates the cycle. At each
visited state the removal and the ground-truth correction are scored and
discarded. Saturation stays on the real telemetry, so an action change cannot
come from that path.
"""

from __future__ import annotations

import numpy as np

from arkhe_runtime.f01_jcs_core import require_strict_non_neg_int
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import l2_normalize

_ANCHORS = ("NOMINAL_IDLE", "NOMINAL_ACTIVE", "CRITICAL_STRESS")
_WARMUP = 48


def _telemetry(rng: np.random.RandomState, kind: str) -> dict:
    connections = float(rng.uniform(0.0, 1000.0))
    memory = float(rng.uniform(0.0, 100.0))
    if kind == "NOMINAL_IDLE":
        cpu = float(rng.uniform(0.0, 14.0))
        latency = float(rng.uniform(0.0, 49.0))
    elif kind == "CRITICAL_STRESS":
        if rng.rand() < 0.5:
            cpu = float(rng.uniform(86.0, 100.0))
            latency = float(rng.uniform(0.0, 500.0))
        else:
            cpu = float(rng.uniform(0.0, 100.0))
            latency = float(rng.uniform(401.0, 500.0))
    else:
        cpu = float(rng.uniform(15.0, 85.0))
        latency = float(rng.uniform(50.0, 400.0))
    return {
        "cpu_usage": cpu,
        "network_latency": latency,
        "active_connections": connections,
        "memory_usage": memory,
    }


def _oracle_latent(cycle: AgenticCognitiveCycle, past: list[np.ndarray]):
    """Move the unit code so its linear readout of connections matches the truth.

    The probe is fit on earlier inputs re-encoded with the current weights.
    The step is that probe's residual. A code with no connections direction
    has a near-zero weight, and the correction stays put.
    """
    if len(past) < _WARMUP:
        return None
    codes = np.stack([cycle.projector.project(sample) for sample in past])
    targets = np.array([sample[2] for sample in past], dtype=float)
    design = np.concatenate([codes, np.ones((len(codes), 1))], axis=1)
    gram = design.T @ design + 1e-4 * np.eye(design.shape[1])
    coef = np.linalg.solve(gram, design.T @ targets)
    weight = coef[:-1]
    return (
        weight,
        float(coef[-1]),
        float(weight @ weight) + 1e-4,
        float(np.mean((design @ coef - targets) ** 2)),
    )


def _intensity_only(
    cycle: AgenticCognitiveCycle, telemetry: dict, latent: np.ndarray, baseline: dict
) -> dict:
    """Same goal and the same curiosity bonuses. Only the classic utility can move."""
    return cycle.decide(
        telemetry,
        latent=latent,
        bonuses=baseline["curiosity_bonus"],
        prediction_error=baseline["prediction_error"],
        mutate=False,
    )


def measure_connection_actions(steps_per_anchor: int = 120, seed: int = 0) -> dict:
    """Count baseline states whose action changes under two connections interventions.

    Removal zeroes the connections input before encoding. The ground-truth
    correction nudges the code by the current linear residual. Both are
    counterfactuals on the baseline state.
    """
    steps_per_anchor = require_strict_non_neg_int(steps_per_anchor, "steps_per_anchor")
    seed = require_strict_non_neg_int(seed, "seed")
    rng = np.random.RandomState(seed)
    cycle = AgenticCognitiveCycle(
        require_authority_token=False,
        allow_simulation_fallback=True,
    )
    past: list[np.ndarray] = []
    counts = {
        anchor: {
            "steps": 0,
            "removal": 0,
            "removal_intensity": 0,
            "oracle": 0,
            "oracle_intensity": 0,
            "removal_goal": 0,
            "saturation_mismatch": 0,
        }
        for anchor in _ANCHORS
    }
    residuals: list[float] = []
    corrected_residuals: list[float] = []
    probe_fit: list[float] = []
    targets: list[float] = []
    intensity_removal: list[float] = []
    intensity_oracle: list[float] = []
    late_removal = 0
    late_oracle = 0
    late_steps = 0
    critical_pairs: dict[tuple[str, str], int] = {}
    critical_rank_flips = 0
    critical_veto_flips = 0

    for index in range(steps_per_anchor):
        for kind in _ANCHORS:
            telemetry = _telemetry(rng, kind)
            baseline = cycle.decide(telemetry, mutate=False)
            raw = baseline["raw"].copy()
            removed_raw = raw.copy()
            removed_raw[2] = 0.0
            removed = cycle.decide(telemetry, raw=removed_raw, mutate=False)
            removed_intensity = _intensity_only(cycle, telemetry, removed["latent"], baseline)
            probe = _oracle_latent(cycle, past)
            scored = len(past) >= _WARMUP
            if scored:
                bucket = counts[baseline["anchor"]]
                bucket["steps"] += 1
                bucket["saturation_mismatch"] += int(
                    removed["saturation"] != baseline["saturation"]
                )
                bucket["removal"] += int(removed["action"] != baseline["action"])
                bucket["removal_intensity"] += int(
                    removed_intensity["action"] != baseline["action"]
                )
                bucket["removal_goal"] += int(removed["goal"]["goal"] != baseline["goal"]["goal"])
                intensity_removal.append(
                    abs(removed["latent_intensity"] - baseline["latent_intensity"])
                )
                weight, bias, scale, fit = probe
                predicted = float(baseline["latent"] @ weight + bias)
                residual = float(raw[2]) - predicted
                corrected = l2_normalize(baseline["latent"] + weight * residual / scale)
                full = cycle.decide(telemetry, latent=corrected, mutate=False)
                intensity = _intensity_only(cycle, telemetry, corrected, baseline)
                removal_flip = removed["action"] != baseline["action"]
                oracle_flip = full["action"] != baseline["action"]
                bucket["oracle"] += int(oracle_flip)
                bucket["oracle_intensity"] += int(intensity["action"] != baseline["action"])
                bucket["saturation_mismatch"] += int(full["saturation"] != baseline["saturation"])
                residuals.append(residual**2)
                after = float(corrected @ weight + bias)
                corrected_residuals.append((float(raw[2]) - after) ** 2)
                probe_fit.append(fit)
                targets.append(float(raw[2]))
                intensity_oracle.append(
                    abs(full["latent_intensity"] - baseline["latent_intensity"])
                )
                if baseline["anchor"] == "CRITICAL_STRESS" and removal_flip:
                    pair = (baseline["action"], removed["action"])
                    critical_pairs[pair] = critical_pairs.get(pair, 0) + 1
                    if baseline["vetoed_first"] or removed["vetoed_first"]:
                        critical_veto_flips += 1
                    else:
                        critical_rank_flips += 1
                half = steps_per_anchor * len(_ANCHORS) // 2
                if len(past) >= half:
                    late_steps += 1
                    late_removal += int(removal_flip)
                    late_oracle += int(oracle_flip)
            past.append(raw.copy())
            cycle.step(telemetry)

    def _total(key: str) -> int:
        return sum(bucket[key] for bucket in counts.values())

    scored_steps = _total("steps")
    target_variance = float(np.var(np.array(targets))) if targets else 0.0
    residual_mse = float(np.mean(residuals)) if residuals else 0.0
    return {
        "scored_steps": scored_steps,
        "removal_flips": _total("removal"),
        "removal_intensity_flips": _total("removal_intensity"),
        "removal_goal_flips": _total("removal_goal"),
        "oracle_flips": _total("oracle"),
        "oracle_intensity_flips": _total("oracle_intensity"),
        "saturation_mismatches": _total("saturation_mismatch"),
        "mean_abs_intensity_removal": float(np.mean(intensity_removal))
        if intensity_removal
        else 0.0,
        "mean_abs_intensity_oracle": float(np.mean(intensity_oracle)) if intensity_oracle else 0.0,
        "oracle_residual_mse": residual_mse,
        "corrected_residual_mse": float(np.mean(corrected_residuals))
        if corrected_residuals
        else 0.0,
        "readout_r2": 0.0 if target_variance <= 0.0 else 1.0 - residual_mse / target_variance,
        "probe_fit_mse": float(np.mean(probe_fit)) if probe_fit else 0.0,
        "late_steps": late_steps,
        "late_removal_flips": late_removal,
        "late_oracle_flips": late_oracle,
        "critical_rank_flips": critical_rank_flips,
        "critical_veto_flips": critical_veto_flips,
        "critical_removal_pairs": {
            f"{left}->{right}": count for (left, right), count in sorted(critical_pairs.items())
        },
        "by_anchor": counts,
    }
