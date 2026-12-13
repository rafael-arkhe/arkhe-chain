#!/usr/bin/env python3
"""Thin compatibility wrapper delegating Gate 0 verification to `packaging/core/scripts/verify_gate0_report.py`.

All canonical Gate 0 (M1) report verification logic lives in
`packaging/core/scripts/verify_gate0_report.py`. This wrapper preserves the legacy
CLI and Python API for backward compatibility.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from release_governance_contract import (  # noqa: E402
    CANONICAL_GATE0_VERIFIER_REL,
    PHASE_B_RESULTS_REL,
    validate_gate0_payload_v2,
)

CANONICAL_VERIFIER_PATH = ROOT / CANONICAL_GATE0_VERIFIER_REL
DEFAULT_RESULTS_MD = ROOT / PHASE_B_RESULTS_REL


def _load_canonical_verifier() -> Any:
    spec = importlib.util.spec_from_file_location(
        "_arkhe_canonical_verify_gate0_report", CANONICAL_VERIFIER_PATH
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load canonical Gate 0 verifier: {CANONICAL_VERIFIER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CANONICAL = _load_canonical_verifier()

EXPECTED_RELEASE_TAG = _CANONICAL.DEFAULT_EXPECTED_TAG
EXPECTED_COMMIT = _CANONICAL.DEFAULT_EXPECTED_COMMIT
EXPECTED_RUN_ID = _CANONICAL.DEFAULT_EXPECTED_RUN_ID


@dataclass
class CheckResult:
    schema: str
    ok: bool
    report: str
    results_md: str
    auditor: str | None
    timestamp_utc: str | None
    os_arch: str | None
    zip_name: str | None
    zip_sha256: str | None
    sigstore_verified: bool
    commands_verified: int
    error_codes: list[str]
    error_details: list[dict[str, Any]]
    errors: list[str]
    warnings: list[str]


def parse_release_checksums(results_md: Path) -> dict[str, str]:
    """Delegate `RELEASE-SHA256SUMS` parsing to the canonical verifier."""
    return _CANONICAL.parse_release_checksums_from_results_md(results_md)


def _format_legacy_error(err: str) -> str:
    err = re.sub(
        r"^Seção 1: Autoexecução pelo autor \((.+)\) é proibida; o Gate 0 exige um terceiro independente$",
        r"Section 1: Author self-execution (\1) is forbidden; Gate 0 requires an independent third party",
        err,
    )
    err = re.sub(
        r"^Seção 2: Divergência de SHA-256 para ([^:]+): esperado ([0-9a-fA-F]+), obtido ([0-9a-fA-F]+)$",
        r"Section 2: SHA-256 mismatch for \1: expected \2, got \3",
        err,
    )
    err = re.sub(
        r"^Seção 3: Linha #(\d+) esperava overall=([^,]+), obtido (.+)$",
        r"Section 3 row #\1: expected overall=\2, got \3",
        err,
    )
    err = re.sub(
        r"^Seção 3: Linha #(\d+) esperava exit_code=([^,]+), obtido (.+)$",
        r"Section 3 row #\1: expected exit=\2, got \3",
        err,
    )
    err = re.sub(
        r"Section 3: Row #(\d+) expected overall=", r"Section 3 row #\1: expected overall=", err
    )
    err = re.sub(
        r"Section 3: Row #(\d+) expected exit_code=", r"Section 3 row #\1: expected exit=", err
    )
    return err


def check_gate0_report(
    report_path: Path,
    results_md: Path = DEFAULT_RESULTS_MD,
    *,
    require_sigstore: bool = False,
) -> CheckResult:
    """Delegate Gate 0 report validation to `packaging/core/scripts/verify_gate0_report.py`."""
    payload = _CANONICAL.validate_gate0_report(
        report_path,
        results_md_path=results_md,
        require_sigstore=require_sigstore,
    )
    schema_errors = validate_gate0_payload_v2(payload, root=ROOT)
    if schema_errors:
        raise ValueError(f"Canonical Gate 0 verifier emitted invalid v2 payload: {schema_errors}")
    return CheckResult(
        schema=str(payload["schema"]),
        ok=bool(payload["eligible_to_close_m1"]),
        report=str(payload["report_path"]),
        results_md=str(results_md),
        auditor=payload["auditor"],
        timestamp_utc=payload["executed_at_utc"],
        os_arch=payload["os_arch"],
        zip_name=payload["archive"],
        zip_sha256=payload["sha256"],
        sigstore_verified=bool(payload["sigstore_verified"]),
        commands_verified=int(payload["verdicts_passed"]),
        error_codes=list(payload.get("error_codes", [])),
        error_details=list(payload.get("error_details", [])),
        errors=[_format_legacy_error(str(e)) for e in payload.get("errors", [])],
        warnings=list(payload.get("warnings", [])),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compatibility wrapper around packaging/core/scripts/verify_gate0_report.py "
            "for validating a returned Gate 0 audit report."
        )
    )
    parser.add_argument(
        "report", type=Path, help="Path to the completed GATE0-REPORT-TEMPLATE.md file"
    )
    parser.add_argument(
        "--results-md",
        type=Path,
        default=DEFAULT_RESULTS_MD,
        help="Path to Phase B RESULTS.md containing RELEASE-SHA256SUMS",
    )
    parser.add_argument(
        "--require-sigstore",
        action="store_true",
        help="Fail if `gh attestation verify` is not marked PASS",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    args = parser.parse_args(argv)

    result = check_gate0_report(
        args.report.resolve(),
        args.results_md.resolve(),
        require_sigstore=args.require_sigstore,
    )
    if args.json:
        print(json.dumps(asdict(result), indent=2, ensure_ascii=False))
    else:
        if result.ok:
            print(
                f"PASS: Gate 0 report valid for {result.auditor} ({result.os_arch}) — "
                f"{result.zip_name} ({result.commands_verified}/9 commands verified, "
                f"sigstore_verified={result.sigstore_verified})"
            )
            for warning in result.warnings:
                print(f"WARN: {warning}", file=sys.stderr)
        else:
            print(f"FAIL: Gate 0 report invalid ({len(result.errors)} error(s)):", file=sys.stderr)
            for err in result.errors:
                print(f"  - {err}", file=sys.stderr)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
