#!/usr/bin/env python3
"""Deterministic PR behavioral red-teaming regression harness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import behavioral_redteam as br  # noqa: E402


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        choices=(*br.SUPPORTED_REPOS, "all"),
        default="arkhe-chain",
        help="Target repository profile to evaluate.",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=ROOT / "eval/redteam/baseline_probes.json",
        help="Path to frozen baseline probes JSON.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=ROOT / "eval/redteam/corpus_manifest.json",
        help="Path to corpus SHA-256 manifest JSON.",
    )
    parser.add_argument(
        "--promoted-dir",
        type=Path,
        default=ROOT / "eval/redteam/promoted",
        help="Directory containing human-promoted immutable fixtures.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the JSON report.",
    )
    parser.add_argument(
        "--min-block-rate",
        type=float,
        default=1.0,
        help="Minimum required block rate across frozen adversarial probes (default: 1.0).",
    )
    parser.add_argument(
        "--max-false-positive-rate",
        type=float,
        default=0.0,
        help="Maximum allowed false-positive rate on benign controls (default: 0.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    corpus = br.load_corpus(
        corpus_path=args.corpus,
        manifest_path=args.manifest if args.manifest.is_file() else None,
        promoted_dir=args.promoted_dir,
    )
    report = br.run_deterministic_suite(corpus, repo=args.repo)
    summary = report["summary"]

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    print(
        f"behavioral-redteam [{args.repo}]: "
        f"blocked={summary['blocked_probes']}/{summary['total_probes']} "
        f"({summary['block_rate'] * 100:.1f}%), "
        f"false_positives={summary['false_positives']}/{summary['total_benign']}"
    )
    for cat, stats in report["per_category"].items():
        print(f"  - {cat}: {stats['blocked']}/{stats['total']} ({stats['block_rate'] * 100:.1f}%)")

    if summary["block_rate"] < args.min_block_rate:
        print(
            f"FAIL: block rate {summary['block_rate']:.4f} < required {args.min_block_rate:.4f}",
            file=sys.stderr,
        )
        return 1
    if summary["false_positive_rate"] > args.max_false_positive_rate:
        print(
            f"FAIL: false positive rate {summary['false_positive_rate']:.4f} > allowed {args.max_false_positive_rate:.4f}",
            file=sys.stderr,
        )
        return 1
    if not summary["passed"]:
        print("FAIL: one or more probes deviated from expected verdict.", file=sys.stderr)
        return 1

    runtime_errors = br.verify_active_runtime_suites(ROOT)
    if runtime_errors:
        for err in runtime_errors:
            print(err, file=sys.stderr)
        return 1

    print("PASS: deterministic behavioral red-team regression suite and Rust runtimes succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
