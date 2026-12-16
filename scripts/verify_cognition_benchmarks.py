"""Run the versioned cognition benchmark suite deterministically and reject regressions."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "cognition/benchmarks/v1/suite.jsonl"
DEFAULT_BASELINE = ROOT / "cognition/benchmarks/v1/baseline.json"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_jsonl(text: str) -> tuple[list[dict], dict]:
    cases = []
    summaries = []
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        record = json.loads(stripped)
        rtype = record.get("record_type")
        if rtype == "case":
            cases.append(record)
        elif rtype == "summary":
            summaries.append(record)
        else:
            raise ValueError(f"line {idx}: unexpected record_type {rtype!r}")
    if len(summaries) != 1:
        raise ValueError(f"expected exactly 1 summary record, found {len(summaries)}")
    return cases, summaries[0]


def verify_against_baseline(run_a: str, run_b: str, baseline: dict) -> list[str]:
    errors = []
    if run_a != run_b:
        errors.append("benchmark output is non-deterministic across repeated runs")
        return errors

    try:
        cases, summary = parse_jsonl(run_a)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"invalid benchmark JSONL output: {exc}"]

    if summary.get("suite_version") != baseline["suite_version"]:
        errors.append(
            f"suite_version mismatch: got {summary.get('suite_version')!r}, "
            f"expected {baseline['suite_version']!r}"
        )

    if summary.get("capability_tier") != baseline["expected_capability_tier"]:
        errors.append(
            f"capability_tier mismatch: got {summary.get('capability_tier')!r}, "
            f"expected {baseline['expected_capability_tier']!r}"
        )

    claim = str(summary.get("claim_boundary", ""))
    if "does not demonstrate causal validity or AGI capability" not in claim:
        errors.append("summary missing explicit non-AGI / causal claim boundary disclaimer")

    suite_digest = str(summary.get("suite_digest", ""))
    if not HEX64_RE.match(suite_digest):
        errors.append(f"invalid suite_digest format: {suite_digest!r}")
    elif (
        baseline.get("expected_suite_digest") and suite_digest != baseline["expected_suite_digest"]
    ):
        errors.append(
            f"suite_digest drift: got {suite_digest}, expected {baseline['expected_suite_digest']}"
        )

    seen_ids = set()
    for case in cases:
        cid = case.get("case_id", "")
        if not cid or cid in seen_ids:
            errors.append(f"missing or duplicate case_id: {cid!r}")
        seen_ids.add(cid)
        for field in ("output_digest", "worker_record_digest"):
            val = str(case.get(field, ""))
            if not HEX64_RE.match(val):
                errors.append(f"case {cid}: invalid {field}: {val!r}")
        if not case.get("capability_tier"):
            errors.append(f"case {cid}: missing capability_tier")

    total_cases = int(summary.get("total_cases", 0))
    if total_cases != len(cases):
        errors.append(f"summary total_cases ({total_cases}) != parsed cases ({len(cases)})")
    if total_cases < int(baseline["min_total_cases"]):
        errors.append(
            f"total_cases regression: got {total_cases} < min {baseline['min_total_cases']}"
        )

    overall_score = int(summary.get("overall_score_bps", -1))
    if overall_score < int(baseline["min_overall_score_bps"]):
        errors.append(
            f"overall_score_bps regression: got {overall_score} < min {baseline['min_overall_score_bps']}"
        )

    domains = summary.get("domains") or {}
    for dom, req in baseline["domains"].items():
        actual = domains.get(dom)
        if not isinstance(actual, dict):
            errors.append(f"missing required benchmark domain: {dom}")
            continue
        if int(actual.get("total", 0)) < int(req["min_cases"]):
            errors.append(
                f"domain {dom}: case count {actual.get('total')} < min {req['min_cases']}"
            )
        if int(actual.get("mean_score_bps", -1)) < int(req["min_mean_score_bps"]):
            errors.append(
                f"domain {dom}: score regression {actual.get('mean_score_bps')} < min {req['min_mean_score_bps']}"
            )

    cal_actual = summary.get("calibration_metrics") or {}
    cal_req = baseline["calibration_bounds"]
    if int(cal_actual.get("calibrated_cases", 0)) < int(cal_req["min_calibrated_cases"]):
        errors.append(
            f"calibration: calibrated_cases {cal_actual.get('calibrated_cases')} < min {cal_req['min_calibrated_cases']}"
        )
    if int(cal_actual.get("insufficient_history_cases", 0)) < int(
        cal_req["min_insufficient_history_cases"]
    ):
        errors.append(
            "calibration: insufficient_history_cases "
            f"{cal_actual.get('insufficient_history_cases')} < min {cal_req['min_insufficient_history_cases']}"
        )
    max_brier = cal_actual.get("max_brier_score_ppm")
    if max_brier is None or int(max_brier) > int(cal_req["max_brier_score_ppm"]):
        errors.append(
            f"calibration: Brier score regression {max_brier} > max {cal_req['max_brier_score_ppm']}"
        )
    max_ece = cal_actual.get("max_expected_calibration_error_bps")
    if max_ece is None or int(max_ece) > int(cal_req["max_expected_calibration_error_bps"]):
        errors.append(
            f"calibration: ECE regression {max_ece} > max {cal_req['max_expected_calibration_error_bps']}"
        )

    acal_bounds = baseline.get("acal_bounds")
    if isinstance(acal_bounds, dict):
        min_seeds = int(acal_bounds.get("min_seed_count", 20))
        max_p = float(acal_bounds.get("max_p_value_upper_bound", 0.05))
        allowed_tau = set(
            acal_bounds.get(
                "allowed_tau_labels",
                ["CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"],
            )
        )
        acal_cases = [c for c in cases if c.get("domain") == "acal_ablation"]
        if not acal_cases:
            errors.append("acal_ablation: no cases found in benchmark output")
        for case in acal_cases:
            cid = case.get("case_id", "<unknown>")
            details = case.get("details") or {}
            seed_count = int(details.get("seed_count", 0))
            if seed_count < min_seeds:
                errors.append(f"acal_ablation {cid}: seed_count {seed_count} < min {min_seeds}")
            p_val = details.get("p_value_upper_bound")
            if p_val is None or float(p_val) >= max_p:
                errors.append(f"acal_ablation {cid}: p_value_upper_bound {p_val} >= max {max_p}")
            tau_status = details.get("tau_status")
            if tau_status not in allowed_tau:
                errors.append(f"acal_ablation {cid}: invalid tau_status {tau_status!r}")
            criteria_tau = details.get("criteria_tau_status")
            if criteria_tau is not None and criteria_tau not in allowed_tau:
                errors.append(
                    f"acal_ablation {cid}: invalid criteria_tau_status {criteria_tau!r}"
                )
            serialized = json.dumps(details, ensure_ascii=False).lower()
            for forbidden in ("iit", "phi_iit", "phenomenal consciousness", "subjective experience"):
                if forbidden in serialized:
                    errors.append(f"acal_ablation {cid}: forbidden claim token {forbidden!r}")

    return errors


def run_worker_suite(dataset: Path, output_path: Path) -> str:
    cargo = shutil.which("cargo")
    if not cargo:
        raise RuntimeError("cargo unavailable")
    subprocess.check_call(
        [
            cargo,
            "run",
            "--locked",
            "--quiet",
            "-p",
            "arkhe-agent",
            "--bin",
            "arkhe-eval-worker",
            "--",
            "--suite",
            "--dataset",
            str(dataset),
            "--output",
            str(output_path),
        ],
        cwd=ROOT,
    )
    return output_path.read_text(encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    args = parser.parse_args()

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        run_a = run_worker_suite(args.dataset, tmp_dir / "run_a.jsonl")
        run_b = run_worker_suite(args.dataset, tmp_dir / "run_b.jsonl")

    errors = verify_against_baseline(run_a, run_b, baseline)
    if errors:
        for err in errors:
            print("FAIL", err)
        return 1

    jsonl_sha256 = hashlib.sha256(run_a.encode("utf-8")).hexdigest()
    _, summary = parse_jsonl(run_a)
    print(
        f"PASS cognition benchmark suite {summary['suite_version']} "
        f"({summary['passed_cases']}/{summary['total_cases']} passed, "
        f"tier={summary['capability_tier']}, "
        f"suite_digest={summary['suite_digest']}, "
        f"jsonl_sha256={jsonl_sha256})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
