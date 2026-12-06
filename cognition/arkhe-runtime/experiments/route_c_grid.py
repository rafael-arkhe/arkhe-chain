"""Positive lambda grid. Every lambda is scored before any selection.

The flip contrast zeroes connections in the raw vector and leaves telemetry
alone, as coupling.py does. vetoed_first on either score is not a rank flip.
The rate and the intensity variance use the same definitions as the lambda-0 arm.
"""

from __future__ import annotations

import json

import numpy as np

from arkhe_runtime.coupling import _ANCHORS, _WARMUP, _telemetry
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.lifelong import code_channel_r2
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import LEGAL_ACTIONS

TELEMETRY_SEEDS = tuple(range(30, 60))
ENCODER_SEED = 60
STEPS_PER_ANCHOR = 120
LAMBDAS = (0.0, 0.01, 0.05, 0.1, 0.5, 1.0)
CRITICAL = LEGAL_ACTIONS["CRITICAL_STRESS"]
R_BASE = 2231 / 3120
VAR_BASE = 0.0025310799770987408
RATE_FLOOR = max(0.85 * R_BASE, R_BASE - 0.05)
VARIANCE_FLOOR = 0.5 * VAR_BASE

_ENGINE = CausalDecisionEngine()
_BODY = SimulatedBody()
_ETHICS = EthicsModule()


def _intensity(latent: np.ndarray) -> float:
    return float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))


def _saturation(telemetry: dict) -> float:
    return _ENGINE.estimate_probabilities(
        float(telemetry["cpu_usage"]),
        float(telemetry["network_latency"]),
    )["Saturação"]


def _relief(telemetry: dict, action: str) -> float:
    now = _saturation(telemetry)
    nxt = _BODY.apply(telemetry, action)
    later = _ENGINE.estimate_probabilities(nxt["cpu_usage"], nxt["network_latency"])["Saturação"]
    return now - later


def _regret(telemetry: dict, chosen: str | None) -> float | None:
    if chosen is None:
        return None
    now = _saturation(telemetry)
    best = None
    for action in CRITICAL:
        if _ETHICS.evaluate(action, "CRITICAL_STRESS", now)["verdict"] == "VETO":
            continue
        relief = _relief(telemetry, action)
        if best is None or relief > best:
            best = relief
    if best is None:
        return None
    return best - _relief(telemetry, chosen)


def _arm(lam: float, seeds: tuple[int, ...] | None = None, encoder_seed: int | None = None) -> dict:
    flip_counts: list[int] = []
    rank_states: list[int] = []
    intensities: list[float] = []
    eligible = 0
    changes = 0
    population = 0
    regrets: list[float] = []
    readouts: list[float] = []
    seed_list = TELEMETRY_SEEDS if seeds is None else seeds
    init = ENCODER_SEED if encoder_seed is None else encoder_seed
    for seed in seed_list:
        rng = np.random.RandomState(seed)
        cycle = AgenticCognitiveCycle(encoder_seed=init)
        cycle.projector.lambda_inv = lam
        seen = 0
        flips = 0
        ranked = 0
        raws: list[np.ndarray] = []
        for _index in range(STEPS_PER_ANCHOR):
            for kind in _ANCHORS:
                telemetry = _telemetry(rng, kind)
                if seen >= _WARMUP and cognitive_anchor(telemetry) == "CRITICAL_STRESS":
                    baseline = cycle.decide(telemetry, mutate=False)
                    removed_raw = baseline["raw"].copy()
                    removed_raw[2] = 0.0
                    removed = cycle.decide(telemetry, raw=removed_raw, mutate=False)
                    counterfactual = cycle.decide(
                        telemetry,
                        raw=baseline["raw"],
                        latent=baseline["latent"],
                        bonuses=baseline["curiosity_bonus"],
                        prediction_error=baseline["prediction_error"],
                        mutate=False,
                        zero_matrix_term=True,
                    )
                    population += 1
                    raws.append(baseline["raw"].copy())
                    intensities.append(_intensity(baseline["latent"]))
                    if not baseline["vetoed_first"] and not removed["vetoed_first"]:
                        ranked += 1
                        flips += int(baseline["action"] != removed["action"])
                    if not baseline["vetoed_first"] and not counterfactual["vetoed_first"]:
                        eligible += 1
                        changes += int(baseline["action"] != counterfactual["action"])
                    regret = _regret(telemetry, baseline["action"])
                    if regret is not None:
                        regrets.append(regret)
                seen += 1
                cycle.step(telemetry)
        flip_counts.append(flips)
        rank_states.append(ranked)
        readouts.append(code_channel_r2(cycle.projector, np.stack(raws), 2))
    values = np.asarray(intensities, dtype=float)
    return {
        "lambda": lam,
        "population": population,
        "effective_n": eligible,
        "changes": changes,
        "r_cand": None if eligible == 0 else changes / eligible,
        "var_intensity": float(np.var(values)) if values.size else 0.0,
        "flip_counts": flip_counts,
        "rank_states": rank_states,
        "rank_flips": int(sum(flip_counts)),
        "rank_eligible_states": int(sum(rank_states)),
        "code_r2_connections": float(np.mean(readouts)),
        "mean_relief_regret": float(np.mean(regrets)) if regrets else None,
        "regret_states": len(regrets),
    }


def _paired(baseline: dict, candidate: dict) -> dict:
    differences = [
        left - right
        for left, right, states in zip(baseline["flip_counts"], candidate["flip_counts"], baseline["rank_states"])
        if states >= 4
    ]
    mean = float(np.mean(differences)) if differences else None
    return {
        "mean_flip_difference": mean,
        "effective_seed_pairs": len(differences),
        "baseline_rank_eligible_states": baseline["rank_eligible_states"],
        "candidate_rank_eligible_states": candidate["rank_eligible_states"],
    }


def main() -> None:
    arms = [_arm(lam) for lam in LAMBDAS]
    baseline = arms[0]
    rows = []
    for arm in arms[1:]:
        paired = _paired(baseline, arm)
        passes = (
            arm["effective_n"] >= 1000
            and paired["mean_flip_difference"] is not None
            and paired["mean_flip_difference"] > 0.0
            and arm["r_cand"] is not None
            and arm["r_cand"] >= RATE_FLOOR
            and arm["var_intensity"] >= VARIANCE_FLOOR
        )
        rows.append({**arm, **paired, "passes": passes})
    selected = next((row["lambda"] for row in rows if row["passes"]), None)
    payload = {
        "rate_floor": RATE_FLOOR,
        "variance_floor": VARIANCE_FLOOR,
        "lambda0_matches_registered_rate": baseline["r_cand"] == R_BASE,
        "lambda0_matches_registered_variance": baseline["var_intensity"] == VAR_BASE,
        "baseline": {key: value for key, value in baseline.items() if key not in ("flip_counts", "rank_states")},
        "rows": [
            {key: value for key, value in row.items() if key not in ("flip_counts", "rank_states")}
            for row in rows
        ],
        "selected_lambda": selected,
        "calibration": "selected" if selected is not None else "failure",
    }
    path = "experiments/route_c_grid_result.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
