#!/usr/bin/env python3
"""Validate a third-party Gate 0 (M1) audit report submission.

Checks a filled `GATE0-REPORT-TEMPLATE.md` against:
1. Independent auditor & clean-environment requirements (rejects author self-runs).
2. Pre-execution integrity (`RELEASE-SHA256SUMS`) and Sigstore OIDC attestation metadata.
3. All 9 required verdicts & exit codes from `HOW_TO_AUDIT.md` and `INVITE-AND-INSTRUCTIONS.md`.
4. Confirmed cryptographic & lab-fixture boundary checkboxes.

Never modifies repository files or closes Gate 0 automatically.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA = "arkhe-gate0-report-check/v1"
DEFAULT_EXPECTED_TAG = "arkhe-verify-v0.1.0-alpha.1"
DEFAULT_EXPECTED_COMMIT = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
DEFAULT_EXPECTED_RUN_ID = "45625806852"

# Canonical RELEASE-SHA256SUMS digests from Run 45625806852 (cebf25e00ac253fb63615bc8073fb97ac382f1a7)
KNOWN_RELEASE_CHECKSUMS: dict[str, str] = {
    "arkhe-verify-gate0-aarch64-apple-darwin.zip": "314da92617d0f3d5d85a0f8081a2de929eccd64918079714c973cf7231e6d551",
    "arkhe-verify-gate0-x86_64-pc-windows-msvc.zip": "9e27efdbce823259035b2e2892c3b5c6c27569f4163c19ca43cf13bfcc99f53f",
    "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip": "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812",
}

FORBIDDEN_AUTHOR_TOKENS = {
    "rafael-arkhe",
    "rafael_arkhe",
    "author",
    "autor",
}

# (row_number, required_command_tokens, expected_overall, expected_exit_code)
EXPECTED_VERDICTS: list[tuple[int, tuple[str, ...], str, int]] = [
    (1, ("admission.json",), "PASS", 0),
    (2, ("commit.json",), "PASS", 0),
    (3, ("anchor.json",), "INCONCLUSIVE", 2),
    (4, ("artifact.json",), "PASS", 0),
    (5, ("action.json", "sem", "--invariant"), "INCONCLUSIVE", 2),
    (
        6,
        ("action.json", "com", "--invariant", "invariant.valor-present"),
        "PASS",
        0,
    ),
    (7, ("verdict.json",), "PASS", 0),
    (8, ("action.json", "1.0.0"), "PASS", 0),
    (9, ("action.json", "9.9.9"), "FAIL", 1),
]

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_RE = re.compile(r"^[_.\-\s`]+$|^YYYY-MM-DD")


def parse_checksums_file(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed checksums line in {path}: {line}")
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        if not HEX64_RE.match(digest):
            raise ValueError(f"Invalid SHA-256 digest in {path}: {digest}")
        mapping[name] = digest
    if not mapping:
        raise ValueError(f"Checksums file is empty: {path}")
    return mapping


def parse_release_checksums_from_results_md(results_md: Path) -> dict[str, str]:
    """Extract `.zip` `RELEASE-SHA256SUMS` entries from Phase B `RESULTS.md`."""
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


def _extract_raw_field(text: str, label_pattern: str) -> str | None:
    pattern = re.compile(
        rf"^\s*-\s*\*\*{label_pattern}\*\*\s*(.+)$",
        re.IGNORECASE | re.MULTILINE,
    )
    match = pattern.search(text)
    if match:
        return match.group(1).strip()
    return None


def _extract_backtick_field(text: str, label_pattern: str) -> str | None:
    pattern = re.compile(
        rf"^\s*-\s*\*\*{label_pattern}\*\*\s*`([^`]*)`",
        re.IGNORECASE | re.MULTILINE,
    )
    match = pattern.search(text)
    if match:
        return match.group(1).strip()
    raw = _extract_raw_field(text, label_pattern)
    if raw is not None:
        return raw.strip("`").strip()
    return None


def _is_placeholder(value: str | None) -> bool:
    if not value:
        return True
    cleaned = value.strip()
    if not cleaned:
        return True
    if "YYYY-MM-DD" in cleaned or "HH:MM:SS" in cleaned:
        return True
    stripped = re.sub(r"[_\-\s`]+", "", cleaned)
    if not stripped:
        return True
    return bool(PLACEHOLDER_RE.match(cleaned))


def _is_author_identity(auditor: str) -> bool:
    lowered = auditor.lower()
    for token in FORBIDDEN_AUTHOR_TOKENS:
        if token in lowered:
            return True
    return False


def _validate_utc_timestamp(ts: str) -> bool:
    if _is_placeholder(ts):
        return False
    normalized = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return dt.tzinfo is not None and dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0


def _checkbox_checked(text: str, line_pattern: str) -> bool:
    pattern = re.compile(
        rf"^\s*-\s*\[[xX]\]\s*.*{line_pattern}",
        re.IGNORECASE | re.MULTILINE,
    )
    return bool(pattern.search(text))


def _inline_option_checked(text: str, line_prefix: str, yes_pattern: str, no_pattern: str) -> tuple[bool, bool]:
    line_re = re.compile(rf"^\s*-\s*\*\*.*{line_prefix}.*$", re.IGNORECASE | re.MULTILINE)
    match = line_re.search(text)
    if not match:
        return False, False
    line = match.group(0)
    yes = bool(re.search(rf"\[[xX]\]\s*{yes_pattern}", line, re.IGNORECASE))
    no = bool(re.search(rf"\[[xX]\]\s*{no_pattern}", line, re.IGNORECASE))
    return yes, no


def _parse_verdict_table(text: str) -> dict[int, dict[str, Any]]:
    rows: dict[int, dict[str, Any]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("|") or not line.endswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 6:
            continue
        if not cells[0].isdigit():
            continue
        row_num = int(cells[0])
        command_cell = cells[1]
        overall_raw = cells[2].strip("`*_ ").upper()
        exit_cell = cells[4]
        confirm_cell = cells[5]

        # Extract observed exit code: strip parenthetical expected hints like "(esperado `0`)"
        exit_without_hint = re.sub(r"\(\s*esperado[^)]*\)", "", exit_cell, flags=re.IGNORECASE)
        exit_without_hint = exit_without_hint.replace("`", " ").strip()
        exit_nums = re.findall(r"\b(\d+)\b", exit_without_hint)
        observed_exit = int(exit_nums[0]) if len(exit_nums) == 1 else None

        confirmed = bool(re.search(r"\[[xX]\]", confirm_cell))
        rows[row_num] = {
            "command": command_cell,
            "overall": overall_raw,
            "exit_code": observed_exit,
            "confirmed": confirmed,
        }
    return rows


def verify_attestation_bundle(attestation_path: Path, archive_name: str, expected_sha256: str) -> list[str]:
    errors: list[str] = []
    try:
        bundle = json.loads(attestation_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Failed to parse Sigstore attestation JSON ({attestation_path}): {exc}"]

    if not isinstance(bundle, dict):
        return ["Sigstore attestation bundle must be a JSON object"]

    if "mediaType" not in bundle or "sigstore" not in str(bundle.get("mediaType", "")):
        errors.append("Sigstore attestation bundle missing Sigstore mediaType")
    if "verificationMaterial" not in bundle:
        errors.append("Sigstore attestation bundle missing verificationMaterial")

    envelope = bundle.get("dsseEnvelope")
    if isinstance(envelope, dict) and isinstance(envelope.get("payload"), str):
        try:
            payload_bytes = base64.b64decode(envelope["payload"])
            statement = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            errors.append(f"Failed to decode DSSE payload in attestation bundle: {exc}")
            return errors
        subjects = statement.get("subject", [])
        if not isinstance(subjects, list) or not subjects:
            errors.append("Sigstore DSSE statement has no subjects")
            return errors
        matched = False
        for subj in subjects:
            if not isinstance(subj, dict):
                continue
            digest_obj = subj.get("digest", {})
            subj_sha = str(digest_obj.get("sha256", "")).lower()
            subj_name = str(subj.get("name", ""))
            if subj_sha == expected_sha256 and (not subj_name or subj_name.endswith(archive_name)):
                matched = True
                break
        if not matched:
            errors.append(
                f"Sigstore attestation subjects do not contain {archive_name} with sha256={expected_sha256}"
            )
    elif "messageSignature" not in bundle:
        errors.append("Sigstore attestation bundle missing dsseEnvelope or messageSignature")
    return errors


def validate_gate0_report(
    report_path: Path,
    *,
    checksums_path: Path | None = None,
    results_md_path: Path | None = None,
    attestation_path: Path | None = None,
    expected_tag: str = DEFAULT_EXPECTED_TAG,
    expected_commit: str | None = DEFAULT_EXPECTED_COMMIT,
    expected_run_id: str | None = DEFAULT_EXPECTED_RUN_ID,
    require_sigstore: bool = True,
) -> dict[str, Any]:
    text = report_path.read_text(encoding="utf-8")
    errors: list[str] = []
    warnings: list[str] = []

    if checksums_path is not None:
        checksums = parse_checksums_file(checksums_path)
    elif results_md_path is not None:
        checksums = parse_release_checksums_from_results_md(results_md_path)
    else:
        checksums = dict(KNOWN_RELEASE_CHECKSUMS)

    # Section 1: Auditor identification & clean environment
    auditor = _extract_backtick_field(text, r"Auditor / Organização[^:]*:")
    executed_at = _extract_backtick_field(text, r"Data e hora UTC da execução:")
    os_arch_raw = _extract_backtick_field(text, r"Sistema Operacional e Arquitetura:")
    os_arch = (
        re.sub(r"\s*\(ex\.:.*$", "", os_arch_raw).strip().strip("`")
        if os_arch_raw is not None
        else None
    )

    if _is_placeholder(auditor):
        errors.append("Section 1: Auditor / Organization is missing or still a placeholder")
    elif auditor and _is_author_identity(auditor):
        errors.append(
            f"Section 1: Author self-execution ({auditor!r}) is forbidden; Gate 0 requires an independent third party"
        )

    if _is_placeholder(executed_at) or not (executed_at and _validate_utc_timestamp(executed_at)):
        errors.append(
            f"Section 1: Execution UTC timestamp must be valid ISO-8601 YYYY-MM-DDTHH:MM:SSZ (got {executed_at!r})"
        )

    if _is_placeholder(os_arch):
        errors.append("Section 1: Operating system and architecture is missing or still a placeholder")

    if not _checkbox_checked(text, r"Executado fora da máquina e da conta do autor"):
        errors.append("Section 1: Independence checkbox (outside author machine/account) is not checked")
    if not _checkbox_checked(text, r"Sem `DATABASE_URL` e sem PostgreSQL configurado"):
        errors.append("Section 1: Clean-environment checkbox (no DATABASE_URL / PostgreSQL) is not checked")
    if not _checkbox_checked(text, r"Sem acesso a arquivos `arkhe-secret/v1`"):
        errors.append("Section 1: Zero-private-secrets checkbox is not checked")

    # Section 2: Pre-execution integrity + Sigstore provenance
    release_line = _extract_raw_field(text, r"Release / Tag avaliada:")
    release_tag = _extract_backtick_field(text, r"Release / Tag avaliada:")
    archive_name = _extract_backtick_field(text, r"Arquivo `\.zip` baixado:")
    sha256_value = _extract_backtick_field(text, r"SHA-256 calculado localmente do `\.zip`:")

    if not release_line:
        errors.append("Section 2: Release / Tag avaliada line is missing")
    else:
        if expected_tag and expected_tag not in release_line:
            errors.append(f"Section 2: Expected release tag {expected_tag!r} (got {release_tag!r})")
        if expected_commit and expected_commit not in release_line:
            errors.append(f"Section 2: Release / Tag avaliada missing expected commit {expected_commit!r}")
        if expected_run_id and expected_run_id not in release_line:
            errors.append(f"Section 2: Release / Tag avaliada missing expected CI run {expected_run_id!r}")

    normalized_sha = sha256_value.lower() if sha256_value else ""
    if _is_placeholder(archive_name):
        errors.append("Section 2: Downloaded .zip archive filename is missing or still a placeholder")
    if _is_placeholder(sha256_value) or not HEX64_RE.match(normalized_sha):
        errors.append(f"Section 2: Local SHA-256 must be 64 lowercase hex chars (got {sha256_value!r})")
    elif archive_name:
        expected_sha = checksums.get(archive_name)
        if expected_sha is None:
            errors.append(f"Section 2: Archive {archive_name!r} is not listed in RELEASE-SHA256SUMS")
        elif normalized_sha != expected_sha:
            errors.append(
                f"Section 2: SHA-256 mismatch for {archive_name}: expected {expected_sha}, got {normalized_sha}"
            )

    sha_yes, sha_no = _inline_option_checked(text, r"Bate com `RELEASE-SHA256SUMS`\?", r"Sim", r"N[ãa]o")
    if not sha_yes or sha_no:
        errors.append("Section 2: RELEASE-SHA256SUMS match must be checked as Sim (and not Não)")

    sig_yes, sig_no = _inline_option_checked(
        text, r"gh attestation verify", r"PASS\s*\(exit 0\)", r"N[ãa]o executado\s*/\s*FAIL"
    )
    sigstore_verified = False
    if sig_yes and sig_no:
        errors.append("Section 2: Sigstore `gh attestation verify` has both PASS and Não executado / FAIL checked")
    elif sig_yes:
        sigstore_verified = True
    elif require_sigstore:
        errors.append(
            "Section 2: Sigstore `gh attestation verify` is required (`--require-sigstore`) and must be checked as PASS (exit 0)"
        )
    else:
        warnings.append("Section 2: Sigstore attestation (`gh attestation verify`) was not marked PASS")

    vr_yes, vr_no = _inline_option_checked(
        text, r"verify_release\.py --kit \. --run-gate0", r"PASS\s*\(exit 0", r"FAIL"
    )
    if not vr_yes or vr_no:
        errors.append("Section 2: `verify_release.py --kit . --run-gate0` must be checked as PASS")

    if attestation_path is not None and archive_name and HEX64_RE.match(normalized_sha):
        errors.extend(verify_attestation_bundle(attestation_path, archive_name, normalized_sha))

    # Section 3: 9 required verdicts table
    parsed_rows = _parse_verdict_table(text)
    verdicts_passed = 0
    for row_num, required_tokens, want_overall, want_exit in EXPECTED_VERDICTS:
        row = parsed_rows.get(row_num)
        if row is None:
            errors.append(f"Section 3: Missing verdict row #{row_num}")
            continue
        row_ok = True
        cmd_lower = row["command"].lower()
        for token in required_tokens:
            if token.lower() not in cmd_lower:
                errors.append(
                    f"Section 3: Row #{row_num} command description missing expected token {token!r}"
                )
                row_ok = False
        if row["overall"] != want_overall:
            errors.append(
                f"Section 3: Row #{row_num} expected overall={want_overall}, got {row['overall']!r}"
            )
            row_ok = False
        if row["exit_code"] != want_exit:
            errors.append(
                f"Section 3: Row #{row_num} expected exit_code={want_exit}, got {row['exit_code']!r}"
            )
            row_ok = False
        if not row["confirmed"]:
            errors.append(f"Section 3: Row #{row_num} confirmation checkbox is not checked")
            row_ok = False
        if row_ok:
            verdicts_passed += 1

    # Section 4: Boundary confirmations
    if not _checkbox_checked(text, r"Confirmado que `PASS` verifica apenas assinatura Ed25519"):
        errors.append("Section 4: Cryptographic-only PASS boundary checkbox is not checked")
    if not _checkbox_checked(text, r"Confirmado que `fixtures/` usa chaves públicas de laboratório"):
        errors.append("Section 4: Lab fixtures boundary checkbox is not checked")

    return {
        "schema": SCHEMA,
        "report_path": str(report_path),
        "eligible_to_close_m1": len(errors) == 0,
        "auditor": auditor,
        "executed_at_utc": executed_at,
        "os_arch": os_arch,
        "release_tag": release_tag,
        "archive": archive_name,
        "sha256": normalized_sha or None,
        "sigstore_verified": sigstore_verified,
        "verdicts_checked": len(EXPECTED_VERDICTS),
        "verdicts_passed": verdicts_passed,
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a third-party Gate 0 (M1) audit report against RELEASE-SHA256SUMS, Sigstore metadata, and the 9 required verdicts."
    )
    parser.add_argument("--report", type=Path, required=True, help="Path to filled GATE0-REPORT markdown file.")
    parser.add_argument("--checksums", type=Path, help="Optional path to RELEASE-SHA256SUMS file.")
    parser.add_argument(
        "--results-md",
        type=Path,
        help="Optional path to Phase B RESULTS.md containing RELEASE-SHA256SUMS entries.",
    )
    parser.add_argument("--attestation", type=Path, help="Optional path to Sigstore attestation.json bundle.")
    parser.add_argument("--expected-tag", default=DEFAULT_EXPECTED_TAG, help="Expected release tag.")
    parser.add_argument("--expected-commit", default=DEFAULT_EXPECTED_COMMIT, help="Expected release commit SHA.")
    parser.add_argument("--expected-run-id", default=DEFAULT_EXPECTED_RUN_ID, help="Expected CI run ID.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    args = parser.parse_args(argv)

    result = validate_gate0_report(
        args.report,
        checksums_path=args.checksums,
        results_md_path=args.results_md,
        attestation_path=args.attestation,
        expected_tag=args.expected_tag,
        expected_commit=args.expected_commit,
        expected_run_id=args.expected_run_id,
        require_sigstore=True,
    )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if result["eligible_to_close_m1"]:
            print(
                f"PASS: Gate 0 report verified (auditor={result['auditor']!r}, "
                f"archive={result['archive']}, verdicts={result['verdicts_passed']}/{result['verdicts_checked']}, "
                f"eligible_to_close_m1=true)"
            )
        else:
            print(f"FAIL: Gate 0 report rejected ({len(result['errors'])} error(s)):", file=sys.stderr)
            for err in result["errors"]:
                print(f"  - {err}", file=sys.stderr)

    return 0 if result["eligible_to_close_m1"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
