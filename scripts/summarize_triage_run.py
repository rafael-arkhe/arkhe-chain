"""Independently recompute run-01 counts, trivial baselines and latency from retained outputs."""

import json
import statistics
from pathlib import Path

try:
    from prepare_triage_review import parse_strict_json
except ImportError:
    from scripts.prepare_triage_review import parse_strict_json

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "docs/evidence/local/2026-10-17/triage-evaluation/run-01"


def verify_triage_run_summary(run_dir: Path = RUN) -> dict:
    dataset = parse_strict_json((run_dir / "dataset.json").read_text(encoding="utf-8"))["cases"]
    recorded = parse_strict_json((run_dir / "results.json").read_text(encoding="utf-8"))
    totals = {"TP": 0, "TN": 0, "FP": 0, "FN": 0, "ERROR": 0}
    for case in dataset:
        saved = next(r for r in recorded["cases"] if r["id"] == case["id"])
        if saved["exit_code"] != 0:
            totals["ERROR"] += 1
            continue
        prediction = parse_strict_json(
            (run_dir / case["id"] / "stdout.txt").read_text(encoding="utf-8")
        )["assessment"]["supports_proposal"]
        if type(prediction) is not bool:
            raise ValueError(
                f"Expected boolean supports_proposal for case {case['id']!r}, got {type(prediction).__name__}"
            )
        outcome = {
            (True, True): "TP",
            (True, False): "FN",
            (False, True): "FP",
            (False, False): "TN",
        }[(case["expected_support"], prediction)]
        totals[outcome] += 1
        if saved["outcome"] != outcome:
            raise ValueError(
                f"Recorded outcome mismatch for case {case['id']!r}: saved={saved['outcome']!r}, recomputed={outcome!r}"
            )
    if not all(recorded["metrics"][key] == value for key, value in totals.items()):
        raise ValueError(
            f"Recorded metrics mismatch: recorded={recorded['metrics']!r}, recomputed={totals!r}"
        )
    positive = sum(c["expected_support"] for c in dataset)
    negative = len(dataset) - positive
    times = sorted(r["elapsed_seconds"] for r in recorded["cases"])
    return {
        "independently_recomputed_counts": totals,
        "baselines_same_labels_no_inference": {
            "always_support": {
                "TP": positive,
                "FP": negative,
                "TN": 0,
                "FN": 0,
                "precision": positive / len(dataset),
                "recall": 1.0,
                "false_positive_rate": 1.0,
            },
            "always_reject": {
                "TP": 0,
                "FP": 0,
                "TN": negative,
                "FN": positive,
                "precision": None,
                "recall": 0.0,
                "false_positive_rate": 0.0,
            },
        },
        "latency_seconds": {
            "sum_case_wall": sum(times),
            "mean": statistics.mean(times),
            "median": statistics.median(times),
            "min": min(times),
            "max": max(times),
            "includes_cold_start_and_cli_overhead": True,
        },
        "monetary_cost": None,
        "energy_kwh": None,
        "cost_note": "Local Ollama; no paid provider used; electricity and hardware cost not measured.",
        "human_escalation_in_run_01": "NOT_EXECUTED",
        "production_acceptability": "NOT_ESTABLISHED",
    }


def main():
    result = verify_triage_run_summary(RUN)
    path = RUN.parent / "run-01-independent-summary.json"
    path.write_text(json.dumps(result, indent=2, allow_nan=False), encoding="utf-8")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
