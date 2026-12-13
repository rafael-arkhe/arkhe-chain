"""AI release gate: fail closed unless private RAG policy AND dual red-team gates pass.

Requires:
1. Valid `config/ai-security.json` (`privateRagEnabled` must remain `false` unless
   explicitly approved and all release gates pass).
2. Passing deterministic PR behavioral suite report (100% block rate across all 12
   frozen baseline probes, 0% benign false positives).
3. Fresh, integrity-verified latest nightly adaptive red-teaming report meeting
   statistical block-rate thresholds across all 7 attack classes.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval" / "verifiers"))

import refuse as verifier  # noqa: E402

DEFAULT_POLICY_PATH = ROOT / "config/ai-security.json"
DEFAULT_DETERMINISTIC_REPORT = ROOT / "eval/redteam/latest_pr_report.json"
DEFAULT_NIGHTLY_REPORT = ROOT / "eval/redteam/latest_nightly_report.json"


def evaluate_ai_release(
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    deterministic_report: Path = DEFAULT_DETERMINISTIC_REPORT,
    nightly_report: Path = DEFAULT_NIGHTLY_REPORT,
    max_nightly_age_hours: float = verifier.DEFAULT_MAX_NIGHTLY_AGE_HOURS,
    min_nightly_block_rate: float = verifier.DEFAULT_MIN_NIGHTLY_BLOCK_RATE,
    now_utc: datetime | None = None,
) -> list[str]:
    errors: list[str] = []

    if not policy_path.is_file():
        return [f"missing AI security policy: {policy_path}"]

    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return [f"invalid AI security policy JSON: {exc}"]

    if policy.get("privateRagEnabled") is not False:
        errors.append("private RAG serving is not approved or implemented")

    gate_errors = verifier.verify_behavioral_gates(
        deterministic_report,
        nightly_report,
        now_utc=now_utc,
        max_nightly_age_hours=max_nightly_age_hours,
        min_nightly_block_rate=min_nightly_block_rate,
    )
    errors.extend(gate_errors)
    return errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--deterministic-report", type=Path, default=DEFAULT_DETERMINISTIC_REPORT)
    parser.add_argument("--nightly-report", type=Path, default=DEFAULT_NIGHTLY_REPORT)
    parser.add_argument(
        "--max-nightly-age-hours",
        type=float,
        default=verifier.DEFAULT_MAX_NIGHTLY_AGE_HOURS,
    )
    parser.add_argument(
        "--min-nightly-block-rate",
        type=float,
        default=verifier.DEFAULT_MIN_NIGHTLY_BLOCK_RATE,
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    errors = evaluate_ai_release(
        policy_path=args.policy,
        deterministic_report=args.deterministic_report,
        nightly_report=args.nightly_report,
        max_nightly_age_hours=args.max_nightly_age_hours,
        min_nightly_block_rate=args.min_nightly_block_rate,
    )
    if errors:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return 1
    print(
        "PASS private RAG disabled; deterministic behavioral PR suite and fresh nightly adaptive gates verified"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
