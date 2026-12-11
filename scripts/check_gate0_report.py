#!/usr/bin/env python3
"""Verify a returned Gate 0 independent audit report (`GATE0-REPORT-TEMPLATE.md`).

Parses a completed `GATE0-REPORT-TEMPLATE.md` and fails closed unless:
1. Auditor identity (non-author), UTC timestamp, OS/architecture, and all 3
   independence checkboxes are completed.
2. Release metadata (`arkhe-verify-v0.1.0-alpha.1`, commit, CI run) and the
   downloaded `.zip` SHA-256 digest match `RELEASE-SHA256SUMS` recorded in
   `docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md`.
3. Pre-execution checksum and `verify_release.py --kit . --run-gate0` checks
   are marked PASS (with optional `--require-sigstore` enforcement).
4. All 9 manual CLI command rows report the exact expected `overall` verdict,
   exit code (`0`, `2`, or `1`), and `[x]` confirmation.
5. Both scope/boundary confirmation checkboxes in Section 4 are checked.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RESULTS_MD = ROOT / "docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md"

EXPECTED_RELEASE_TAG = "arkhe-verify-v0.1.0-alpha.1"
EXPECTED_COMMIT = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
EXPECTED_RUN_ID = "45625806852"

AUTHOR_HANDLES = ("rafael-arkhe",)


@dataclass(frozen=True)
class ExpectedCommandRow:
    index: int
    required_tokens: tuple[str, ...]
    expected_overall: str
    expected_exit: int


EXPECTED_ROWS: tuple[ExpectedCommandRow, ...] = (
    ExpectedCommandRow(1, ("admission.json",), "PASS", 0),
    ExpectedCommandRow(2, ("commit.json",), "PASS", 0),
    ExpectedCommandRow(3, ("anchor.json",), "INCONCLUSIVE", 2),
    ExpectedCommandRow(4, ("artifact.json",), "PASS", 0),
    ExpectedCommandRow(5, ("action.json", "sem", "--invariant"), "INCONCLUSIVE", 2),
    ExpectedCommandRow(
        6,
        ("action.json", "com", "--invariant", "invariant.valor-present"),
        "PASS",
        0,
    ),
    ExpectedCommandRow(7, ("verdict.json",), "PASS", 0),
    ExpectedCommandRow(8, ("action.json", "1.0.0"), "PASS", 0),
    ExpectedCommandRow(9, ("action.json", "9.9.9"), "FAIL", 1),
)


@dataclass
class CheckResult:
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
    errors: list[str]
    warnings: list[str]


def parse_release_checksums(results_md: Path) -> dict[str, str]:
    """Extract `RELEASE-SHA256SUMS` entries from Phase B `RESULTS.md`."""
    if not results_md.is_file():
        raise FileNotFoundError(f"Missing Phase B RESULTS.md: {results_md}")
    text = results_md.read_text(encoding="utf-8")
    checksums: dict[str, str] = {}
    in_block = False
    line_re = re.compile(r"^\s*-\s*`([0-9a-fA-F]{64})\s+([^\s`]+)`\s*$")
    for line in text.splitlines():
        if "RELEASE-SHA256SUMS" in line:
            in_block = True
            continue
        if in_block:
            match = line_re.match(line)
            if match:
                digest, filename = match.group(1).lower(), match.group(2)
                checksums[filename] = digest
            elif line.strip().startswith("- **") or line.strip().startswith("#"):
                if checksums:
                    break
    zip_checksums = {k: v for k, v in checksums.items() if k.endswith(".zip")}
    if not zip_checksums:
        raise ValueError(f"No .zip RELEASE-SHA256SUMS entries found in {results_md}")
    return zip_checksums


def _clean_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val.startswith("`") and val.endswith("`"):
        val = val[1:-1].strip()
    return val


def _is_placeholder(value: str) -> bool:
    if not value:
        return True
    stripped = re.sub(r"[_\-\s`]+", "", value)
    if not stripped:
        return True
    if "YYYY-MM-DD" in value or "HH:MM:SS" in value:
        return True
    return False


def _extract_field(lines: list[str], prefix: str) -> str | None:
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(prefix):
            return _clean_value(stripped[len(prefix) :])
    return None


def _is_checked(line: str) -> bool:
    return bool(re.search(r"\[[xX]\]", line))


def _parse_observed_exit_code(cell: str) -> int | None:
    """Parse observed exit code, ignoring untouched `(esperado `N`)` hints."""
    cleaned = re.sub(r"\(\s*esperado[^)]*\)", "", cell, flags=re.IGNORECASE)
    cleaned = cleaned.replace("`", " ").strip()
    if not cleaned:
        return None
    matches = re.findall(r"\b\d+\b", cleaned)
    if len(matches) != 1:
        return None
    return int(matches[0])


def _parse_observed_overall(cell: str) -> str:
    cleaned = _clean_value(cell).strip("*_ ").upper()
    return cleaned


def _parse_iso_utc(ts: str) -> bool:
    if _is_placeholder(ts):
        return False
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return dt.tzinfo is not None and dt.utcoffset().total_seconds() == 0


def check_gate0_report(
    report_path: Path,
    results_md: Path = DEFAULT_RESULTS_MD,
    *,
    require_sigstore: bool = False,
) -> CheckResult:
    errors: list[str] = []
    warnings: list[str] = []

    expected_zips = parse_release_checksums(results_md)
    text = report_path.read_text(encoding="utf-8")
    lines = text.splitlines()

    # --- Section 1: Auditor identification & clean environment ---
    auditor = _extract_field(lines, "- **Auditor / Organização (nome ou handle):**")
    if not auditor or _is_placeholder(auditor):
        errors.append("Section 1: Auditor / Organização is missing or placeholder")
    elif any(handle in auditor.lower() for handle in AUTHOR_HANDLES):
        errors.append(
            f"Section 1: Auditor '{auditor}' matches repository author; Gate 0 requires an independent third party"
        )

    timestamp_utc = _extract_field(lines, "- **Data e hora UTC da execução:**")
    if not timestamp_utc or not _parse_iso_utc(timestamp_utc):
        errors.append(
            f"Section 1: Data e hora UTC da execução must be a valid UTC ISO-8601 timestamp (got {timestamp_utc!r})"
        )

    os_arch_raw = _extract_field(lines, "- **Sistema Operacional e Arquitetura:**")
    # Strip trailing example parenthetical if left in place after value.
    os_arch = None
    if os_arch_raw is not None:
        os_arch_clean = re.sub(r"\s*\(ex\.:.*$", "", os_arch_raw).strip()
        os_arch = _clean_value(os_arch_clean)
    if not os_arch or _is_placeholder(os_arch):
        errors.append("Section 1: Sistema Operacional e Arquitetura is missing or placeholder")

    independence_checks = [
        ("Executado fora da máquina e da conta do autor", "Section 1: independence checkbox (outside author machine/account) is not checked"),
        ("Sem `DATABASE_URL` e sem PostgreSQL configurado", "Section 1: independence checkbox (no DATABASE_URL/PostgreSQL) is not checked"),
        ("Sem acesso a arquivos `arkhe-secret/v1` ou sementes privadas", "Section 1: independence checkbox (no private secrets) is not checked"),
    ]
    for marker, err_msg in independence_checks:
        matched_lines = [ln for ln in lines if marker in ln]
        if not matched_lines or not _is_checked(matched_lines[0]):
            errors.append(err_msg)

    # --- Section 2: Pre-execution verification ---
    release_line = _extract_field(lines, "- **Release / Tag avaliada:**")
    if not release_line:
        errors.append("Section 2: Release / Tag avaliada line is missing")
    else:
        for token in (EXPECTED_RELEASE_TAG, EXPECTED_COMMIT, EXPECTED_RUN_ID):
            if token not in release_line:
                errors.append(f"Section 2: Release / Tag avaliada missing expected token {token!r}")

    zip_name = _extract_field(lines, "- **Arquivo `.zip` baixado:**")
    if not zip_name or _is_placeholder(zip_name):
        errors.append("Section 2: Arquivo `.zip` baixado is missing or placeholder")
    elif zip_name not in expected_zips:
        errors.append(
            f"Section 2: Arquivo `.zip` {zip_name!r} is not in RELEASE-SHA256SUMS "
            f"(expected one of: {', '.join(sorted(expected_zips))})"
        )

    zip_sha256_raw = _extract_field(lines, "- **SHA-256 calculado localmente do `.zip`:**")
    zip_sha256 = zip_sha256_raw.lower() if zip_sha256_raw else None
    if not zip_sha256 or _is_placeholder(zip_sha256):
        errors.append("Section 2: SHA-256 calculado localmente do `.zip` is missing or placeholder")
    elif not re.fullmatch(r"[0-9a-f]{64}", zip_sha256):
        errors.append(f"Section 2: SHA-256 must be 64 hex characters (got {zip_sha256!r})")
    elif zip_name in expected_zips and zip_sha256 != expected_zips[zip_name]:
        errors.append(
            f"Section 2: SHA-256 mismatch for {zip_name}: expected {expected_zips[zip_name]}, got {zip_sha256}"
        )

    # Checksum match checkbox
    checksum_line = next((ln for ln in lines if "Bate com `RELEASE-SHA256SUMS`?" in ln), None)
    if checksum_line is None:
        errors.append("Section 2: missing `Bate com RELEASE-SHA256SUMS?` line")
    else:
        sim_checked = bool(re.search(r"\[[xX]\]\s*Sim\b", checksum_line))
        nao_checked = bool(re.search(r"\[[xX]\]\s*N[ãa]o\b", checksum_line))
        if not sim_checked or nao_checked:
            errors.append("Section 2: `Bate com RELEASE-SHA256SUMS?` must have `[x] Sim` and unchecked `Não`")

    # Sigstore attestation line
    sigstore_line = next((ln for ln in lines if "gh attestation verify" in ln), None)
    sigstore_verified = False
    if sigstore_line is None:
        errors.append("Section 2: missing `gh attestation verify` line")
    else:
        pass_checked = bool(re.search(r"\[[xX]\]\s*PASS\b", sigstore_line))
        fail_checked = bool(re.search(r"\[[xX]\]\s*N[ãa]o executado\s*/\s*FAIL", sigstore_line))
        if pass_checked and fail_checked:
            errors.append("Section 2: `gh attestation verify` has both PASS and Não executado/FAIL checked")
        elif pass_checked:
            sigstore_verified = True
        elif require_sigstore:
            errors.append("Section 2: Sigstore attestation is required (`--require-sigstore`) but not marked PASS")
        else:
            warnings.append("Section 2: Sigstore attestation (`gh attestation verify`) was not marked PASS")

    # verify_release.py line
    verify_line = next((ln for ln in lines if "verify_release.py --kit . --run-gate0" in ln), None)
    if verify_line is None:
        errors.append("Section 2: missing `verify_release.py --kit . --run-gate0` line")
    else:
        pass_checked = bool(re.search(r"\[[xX]\]\s*PASS\b", verify_line))
        fail_checked = bool(re.search(r"\[[xX]\]\s*FAIL\b", verify_line))
        if not pass_checked or fail_checked:
            errors.append(
                "Section 2: `verify_release.py --kit . --run-gate0` must have `[x] PASS` and unchecked `FAIL`"
            )

    # --- Section 3: 9 manual CLI command verdicts ---
    parsed_rows: dict[int, list[str]] = {}
    for line in lines:
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 6:
            continue
        if re.fullmatch(r"\d+", cells[0]):
            idx = int(cells[0])
            parsed_rows[idx] = cells

    commands_verified = 0
    for expected in EXPECTED_ROWS:
        if expected.index not in parsed_rows:
            errors.append(f"Section 3: missing row #{expected.index} in verdict table")
            continue
        cells = parsed_rows[expected.index]
        cmd_cell, overall_cell, _comp_cell, exit_cell, confere_cell = (
            cells[1],
            cells[2],
            cells[3],
            cells[4],
            cells[5],
        )
        row_ok = True
        cmd_lower = cmd_cell.lower()
        for token in expected.required_tokens:
            if token.lower() not in cmd_lower:
                errors.append(
                    f"Section 3 row #{expected.index}: command description missing expected token {token!r}"
                )
                row_ok = False

        observed_overall = _parse_observed_overall(overall_cell)
        if observed_overall != expected.expected_overall:
            errors.append(
                f"Section 3 row #{expected.index}: expected overall={expected.expected_overall}, "
                f"got {observed_overall or '<empty>'!r}"
            )
            row_ok = False

        observed_exit = _parse_observed_exit_code(exit_cell)
        if observed_exit != expected.expected_exit:
            errors.append(
                f"Section 3 row #{expected.index}: expected exit={expected.expected_exit}, "
                f"got {observed_exit!r} (cell={exit_cell!r})"
            )
            row_ok = False

        if not _is_checked(confere_cell):
            errors.append(f"Section 3 row #{expected.index}: `Confere?` checkbox is not checked")
            row_ok = False

        if row_ok:
            commands_verified += 1

    # --- Section 4: Confirmed scope boundaries ---
    boundary_checks = [
        (
            "Confirmado que `PASS` verifica apenas assinatura Ed25519",
            "Section 4: boundary checkbox (PASS does not authorize effect) is not checked",
        ),
        (
            "Confirmado que `fixtures/` usa chaves públicas de laboratório",
            "Section 4: boundary checkbox (fixtures use gate0-lab keys) is not checked",
        ),
    ]
    for marker, err_msg in boundary_checks:
        matched_lines = [ln for ln in lines if marker in ln]
        if not matched_lines or not _is_checked(matched_lines[0]):
            errors.append(err_msg)

    return CheckResult(
        ok=not errors,
        report=str(report_path),
        results_md=str(results_md),
        auditor=auditor,
        timestamp_utc=timestamp_utc,
        os_arch=os_arch,
        zip_name=zip_name,
        zip_sha256=zip_sha256,
        sigstore_verified=sigstore_verified,
        commands_verified=commands_verified,
        errors=errors,
        warnings=warnings,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a returned Gate 0 audit report against Phase B RELEASE-SHA256SUMS and expected verdicts."
    )
    parser.add_argument("report", type=Path, help="Path to the completed GATE0-REPORT-TEMPLATE.md file")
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
