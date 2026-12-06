"""Lambda-0 arm of the matrix-term safeguard. No positive lambda.

Population is every CRITICAL_STRESS state after warmup. The rate drops a
state when either score has vetoed_first. Intensity is clip(mean(abs(z)), 0, 1)
at the decision, and its variance uses the population divisor.
"""

from __future__ import annotations

import json

import numpy as np

from arkhe_runtime.coupling import _ANCHORS, _WARMUP, _telemetry
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.perception import cognitive_anchor

TELEMETRY_SEEDS = tuple(range(30, 60))
ENCODER_SEED = 60
STEPS_PER_ANCHOR = 120


def _intensity(latent: np.ndarray) -> float:
    return float(np.clip(np.mean(np.abs(latent)), 0.0, 1.0))


def main() -> None:
    intensities: list[float] = []
    population = 0
    eligible = 0
    changes = 0
    for seed in TELEMETRY_SEEDS:
        rng = np.random.RandomState(seed)
        cycle = AgenticCognitiveCycle(encoder_seed=ENCODER_SEED)
        if cycle.projector.lambda_inv != 0.0:
            raise RuntimeError("this arm refuses a positive lambda")
        seen = 0
        for _index in range(STEPS_PER_ANCHOR):
            for kind in _ANCHORS:
                telemetry = _telemetry(rng, kind)
                if seen >= _WARMUP and cognitive_anchor(telemetry) == "CRITICAL_STRESS":
                    baseline = cycle.decide(telemetry, mutate=False)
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
                    intensities.append(_intensity(baseline["latent"]))
                    if not baseline["vetoed_first"] and not counterfactual["vetoed_first"]:
                        eligible += 1
                        changes += int(baseline["action"] != counterfactual["action"])
                seen += 1
                cycle.step(telemetry)
    values = np.asarray(intensities, dtype=float)
    variance = float(np.var(values)) if values.size else 0.0
    rate = None if eligible == 0 else changes / eligible
    if eligible < 1000:
        outcome = "stop"
    elif rate is None or rate < 0.20:
        outcome = "inconclusive"
    elif variance == 0.0:
        outcome = "stop"
    else:
        outcome = "baseline_cleared"
    print(
        json.dumps(
            {
                "population": population,
                "effective_n": eligible,
                "changes": changes,
                "r_base": rate,
                "var_intensity": variance,
                "outcome": outcome,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
