"""Score the pre-registered holdout. Lambda stays 0.01. No re-selection."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def _load(name: str):
    path = Path(__file__).with_name(name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    registered = _load("route_c_confirmatory_preregistration.py")
    grid = _load("route_c_grid.py")
    seeds = registered.CONFIRMATORY_SEEDS
    encoder = registered.CONFIRMATORY_ENCODER_SEED
    lam = registered.FIXED_LAMBDA
    baseline = grid._arm(0.0, seeds, encoder)
    candidate = grid._arm(lam, seeds, encoder)
    paired = grid._paired(baseline, candidate)
    rate_floor = max(0.85 * baseline["r_cand"], baseline["r_cand"] - 0.05)
    variance_floor = 0.5 * baseline["var_intensity"]
    if candidate["effective_n"] < 1000:
        outcome = "stop"
    else:
        flip_ok = paired["mean_flip_difference"] is not None and paired["mean_flip_difference"] > 0.0
        rate_ok = candidate["r_cand"] is not None and candidate["r_cand"] >= rate_floor
        variance_ok = candidate["var_intensity"] >= variance_floor
        if flip_ok and rate_ok and variance_ok:
            outcome = "gates_pass"
        elif not flip_ok:
            outcome = "flip_sign_failed"
        else:
            outcome = "structure_not_preserved"
    payload = {
        "fixed_lambda": lam,
        "seeds": list(seeds),
        "encoder_seed": encoder,
        "rate_floor": rate_floor,
        "variance_floor": variance_floor,
        "outcome": outcome,
        "mean_flip_difference": paired["mean_flip_difference"],
        "effective_seed_pairs": paired["effective_seed_pairs"],
        "lambda0_rank_flips": baseline["rank_flips"],
        "lambda_rank_flips": candidate["rank_flips"],
        "lambda0_r": baseline["r_cand"],
        "r_cand": candidate["r_cand"],
        "lambda0_effective_n": baseline["effective_n"],
        "effective_n": candidate["effective_n"],
        "lambda0_var_intensity": baseline["var_intensity"],
        "var_intensity": candidate["var_intensity"],
        "lambda0_code_r2_connections": baseline["code_r2_connections"],
        "code_r2_connections": candidate["code_r2_connections"],
        "lambda0_mean_relief_regret": baseline["mean_relief_regret"],
        "mean_relief_regret": candidate["mean_relief_regret"],
        "population": candidate["population"],
    }
    path = Path(__file__).with_name("route_c_confirmatory_result.json")
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
