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

_SDK_DIR = str(Path(__file__).resolve().parents[1] / "sdk")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)
from arkhe_l10n import t

SCHEMA = "arkhe-gate0-report-check/v1"
DEFAULT_EXPECTED_TAG = "arkhe-verify-v0.1.0-alpha.1"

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

# (row_number, expected_overall, expected_exit_code)
EXPECTED_VERDICTS: list[tuple[int, str, int]] = [
    (1, "PASS", 0),
    (2, "PASS", 0),
    (3, "INCONCLUSIVE", 2),
    (4, "PASS", 0),
    (5, "INCONCLUSIVE", 2),
    (6, "PASS", 0),
    (7, "PASS", 0),
    (8, "PASS", 0),
    (9, "FAIL", 1),
]

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_RE = re.compile(r"^[_.\-\s]+$|^YYYY-MM-DD")


def parse_checksums_file(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(t("gate0.malformed_checksums_line", path=path, line=line))
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        if not HEX64_RE.match(digest):
            raise ValueError(t("gate0.invalid_sha256_digest", path=path, digest=digest))
        mapping[name] = digest
    if not mapping:
        raise ValueError(t("gate0.empty_checksums_file", path=path))
    return mapping


def _extract_backtick_field(text: str, label_pattern: str) -> str | None:
    pattern = re.compile(
        rf"^\s*-\s*\*\*{label_pattern}\*\*\s*`([^`]*)`",
        re.IGNORECASE | re.MULTILINE,
    )
    match = pattern.search(text)
    if match:
        return match.group(1).strip()
    # Fallback without backticks
    fallback = re.compile(
        rf"^\s*-\s*\*\*{label_pattern}\*\*\s*(.+)$",
        re.IGNORECASE | re.MULTILINE,
    )
    match = fallback.search(text)
    if match:
        return match.group(1).strip().strip("`")
    return None


def _is_placeholder(value: str | None) -> bool:
    if not value:
        return True
    cleaned = value.strip()
    if not cleaned:
        return True
    return bool(PLACEHOLDER_RE.match(cleaned))


def _is_author_identity(auditor: str) -> bool:
    lowered = auditor.lower()
    for token in FORBIDDEN_AUTHOR_TOKENS:
        if token in lowered:
            return True
    return False


def _validate_utc_timestamp(ts: str) -> bool:
    if not ts.endswith("Z"):
        return False
    try:
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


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
        overall_raw = cells[2].strip("` ").upper()
        exit_cell = cells[4]
        confirm_cell = cells[5]

        # Extract observed exit code: strip parenthetical expected hints like "(esperado `0`)"
        exit_without_hint = re.sub(r"\(esperado[^)]*\)", "", exit_cell, flags=re.IGNORECASE).strip()
        exit_nums = re.findall(r"\b(\d+)\b", exit_without_hint)
        observed_exit = int(exit_nums[0]) if exit_nums else None

        confirmed = bool(re.search(r"\[[xX]\]", confirm_cell))
        rows[row_num] = {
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
        return [t("gate0.sigstore_parse_failed", path=attestation_path, error=exc)]

    if not isinstance(bundle, dict):
        return [t("gate0.sigstore_not_object")]

    if "mediaType" not in bundle or "sigstore" not in str(bundle.get("mediaType", "")):
        errors.append(t("gate0.sigstore_missing_media_type"))
    if "verificationMaterial" not in bundle:
        errors.append(t("gate0.sigstore_missing_verification_material"))

    envelope = bundle.get("dsseEnvelope")
    if isinstance(envelope, dict) and isinstance(envelope.get("payload"), str):
        try:
            payload_bytes = base64.b64decode(envelope["payload"])
            statement = json.loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            errors.append(t("gate0.sigstore_dsse_decode_failed", error=exc))
            return errors
        subjects = statement.get("subject", [])
        if not isinstance(subjects, list) or not subjects:
            errors.append(t("gate0.sigstore_dsse_no_subjects"))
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
                t("gate0.sigstore_subject_mismatch", archive=archive_name, sha256=expected_sha256)
            )
    elif "messageSignature" not in bundle:
        errors.append(t("gate0.sigstore_missing_envelope"))
    return errors


def validate_gate0_report(
    report_path: Path,
    *,
    checksums_path: Path | None = None,
    attestation_path: Path | None = None,
    expected_tag: str = DEFAULT_EXPECTED_TAG,
) -> dict[str, Any]:
    text = report_path.read_text(encoding="utf-8")
    errors: list[str] = []

    checksums = (
        parse_checksums_file(checksums_path)
        if checksums_path is not None
        else dict(KNOWN_RELEASE_CHECKSUMS)
    )

    # Section 1: Auditor identification & clean environment
    auditor = _extract_backtick_field(text, r"Auditor / Organização[^:]*:")
    executed_at = _extract_backtick_field(text, r"Data e hora UTC da execução:")
    os_arch = _extract_backtick_field(text, r"Sistema Operacional e Arquitetura:")

    if _is_placeholder(auditor):
        errors.append(t("gate0.s1_auditor_missing"))
    elif auditor and _is_author_identity(auditor):
        errors.append(t("gate0.s1_author_forbidden", auditor=auditor))

    if _is_placeholder(executed_at) or not (executed_at and _validate_utc_timestamp(executed_at)):
        errors.append(t("gate0.s1_timestamp_invalid", value=executed_at))

    if _is_placeholder(os_arch):
        errors.append(t("gate0.s1_os_arch_missing"))

    if not _checkbox_checked(text, r"Executado fora da máquina e da conta do autor"):
        errors.append(t("gate0.s1_independence_unchecked"))
    if not _checkbox_checked(text, r"Sem `DATABASE_URL` e sem PostgreSQL configurado"):
        errors.append(t("gate0.s1_clean_env_unchecked"))
    if not _checkbox_checked(text, r"Sem acesso a arquivos `arkhe-secret/v1`"):
        errors.append(t("gate0.s1_zero_secrets_unchecked"))

    # Section 2: Pre-execution integrity + Sigstore provenance
    release_tag = _extract_backtick_field(text, r"Release / Tag avaliada:")
    archive_name = _extract_backtick_field(text, r"Arquivo `\.zip` baixado:")
    sha256_value = _extract_backtick_field(text, r"SHA-256 calculado localmente do `\.zip`:")

    if not release_tag or expected_tag not in release_tag:
        errors.append(t("gate0.s2_tag_mismatch", expected=expected_tag, actual=release_tag))

    normalized_sha = sha256_value.lower() if sha256_value else ""
    if _is_placeholder(archive_name):
        errors.append(t("gate0.s2_archive_missing"))
    if _is_placeholder(sha256_value) or not HEX64_RE.match(normalized_sha):
        errors.append(t("gate0.s2_sha256_invalid", value=sha256_value))
    elif archive_name:
        expected_sha = checksums.get(archive_name)
        if expected_sha is None:
            errors.append(t("gate0.s2_archive_not_listed", archive=archive_name))
        elif normalized_sha != expected_sha:
            errors.append(
                t(
                    "gate0.s2_sha256_mismatch",
                    archive=archive_name,
                    expected=expected_sha,
                    actual=normalized_sha,
                )
            )

    sha_yes, sha_no = _inline_option_checked(text, r"Bate com `RELEASE-SHA256SUMS`\?", r"Sim", r"Não")
    if not sha_yes or sha_no:
        errors.append(t("gate0.s2_sums_unchecked"))

    sig_yes, sig_no = _inline_option_checked(
        text, r"gh attestation verify", r"PASS\s*\(exit 0\)", r"Não executado\s*/\s*FAIL"
    )
    if not sig_yes or sig_no:
        errors.append(t("gate0.s2_sigstore_unchecked"))

    vr_yes, vr_no = _inline_option_checked(
        text, r"verify_release\.py --kit \. --run-gate0", r"PASS\s*\(exit 0", r"FAIL"
    )
    if not vr_yes or vr_no:
        errors.append(t("gate0.s2_verify_release_unchecked"))

    if attestation_path is not None and archive_name and HEX64_RE.match(normalized_sha):
        errors.extend(verify_attestation_bundle(attestation_path, archive_name, normalized_sha))

    # Section 3: 9 required verdicts table
    parsed_rows = _parse_verdict_table(text)
    verdicts_passed = 0
    for row_num, want_overall, want_exit in EXPECTED_VERDICTS:
        row = parsed_rows.get(row_num)
        if row is None:
            errors.append(t("gate0.s3_row_missing", row=row_num))
            continue
        row_ok = True
        if row["overall"] != want_overall:
            errors.append(
                t(
                    "gate0.s3_row_overall_mismatch",
                    row=row_num,
                    expected=want_overall,
                    actual=row["overall"],
                )
            )
            row_ok = False
        if row["exit_code"] != want_exit:
            errors.append(
                t(
                    "gate0.s3_row_exit_mismatch",
                    row=row_num,
                    expected=want_exit,
                    actual=row["exit_code"],
                )
            )
            row_ok = False
        if not row["confirmed"]:
            errors.append(t("gate0.s3_row_unchecked", row=row_num))
            row_ok = False
        if row_ok:
            verdicts_passed += 1

    # Section 4: Boundary confirmations
    if not _checkbox_checked(text, r"Confirmado que `PASS` verifica apenas assinatura Ed25519"):
        errors.append(t("gate0.s4_pass_boundary_unchecked"))
    if not _checkbox_checked(text, r"Confirmado que `fixtures/` usa chaves públicas de laboratório"):
        errors.append(t("gate0.s4_fixtures_boundary_unchecked"))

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
        "verdicts_checked": len(EXPECTED_VERDICTS),
        "verdicts_passed": verdicts_passed,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a third-party Gate 0 (M1) audit report against RELEASE-SHA256SUMS, Sigstore metadata, and the 9 required verdicts."
    )
    parser.add_argument("--report", type=Path, required=True, help="Path to filled GATE0-REPORT markdown file.")
    parser.add_argument("--checksums", type=Path, help="Optional path to RELEASE-SHA256SUMS file.")
    parser.add_argument("--attestation", type=Path, help="Optional path to Sigstore attestation.json bundle.")
    parser.add_argument("--expected-tag", default=DEFAULT_EXPECTED_TAG, help="Expected release tag.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    args = parser.parse_args(argv)

    result = validate_gate0_report(
        args.report,
        checksums_path=args.checksums,
        attestation_path=args.attestation,
        expected_tag=args.expected_tag,
    )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if result["eligible_to_close_m1"]:
            print(
                t(
                    "gate0.pass_summary",
                    auditor=result["auditor"],
                    archive=result["archive"],
                    passed=result["verdicts_passed"],
                    checked=result["verdicts_checked"],
                )
            )
        else:
            print(t("gate0.fail_summary", count=len(result["errors"])), file=sys.stderr)
            for err in result["errors"]:
                print(f"  - {err}", file=sys.stderr)

    return 0 if result["eligible_to_close_m1"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
