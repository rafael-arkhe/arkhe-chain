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
import importlib.util
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

_SDK_DIR = str(Path(__file__).resolve().parents[1] / "sdk")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)
from arkhe_l10n import t  # noqa: F401, E402


def _load_governance_contract() -> Any | None:
    try:
        repo_root = Path(__file__).resolve().parents[3]
    except IndexError:
        return None
    contract_path = repo_root / "scripts" / "release_governance_contract.py"
    if not contract_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(
        "_arkhe_release_governance_contract", contract_path
    )
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CONTRACT = _load_governance_contract()
SCHEMA = (
    _CONTRACT.GATE0_REPORT_SCHEMA_V2 if _CONTRACT is not None else "arkhe-gate0-report-check/v2"
)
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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Chave JSON duplicada rejeitada (fail-closed): {key!r}")
        result[key] = value
    return result


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise ValueError(f"Constante JSON não finita rejeitada (fail-closed): {constant!r}")


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Interpreta JSON em modo estrito (fail-closed), rejeitando chaves duplicadas e NaN/Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
    )


def parse_checksums_file(path: Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Linha de checksums malformada em {path}: {line}")
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        if not HEX64_RE.match(digest):
            raise ValueError(f"Digest SHA-256 inválido em {path}: {digest}")
        mapping[name] = digest
    if not mapping:
        raise ValueError(f"Arquivo de checksums está vazio: {path}")
    return mapping


def parse_release_checksums_from_results_md(results_md: Path) -> dict[str, str]:
    """Extract `.zip` `RELEASE-SHA256SUMS` entries from Phase B `RESULTS.md`."""
    if not results_md.is_file():
        raise FileNotFoundError(f"Arquivo RESULTS.md da Fase B ausente: {results_md}")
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
        raise ValueError(f"Nenhuma entrada .zip de RELEASE-SHA256SUMS encontrada em {results_md}")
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
    return (
        dt.tzinfo is not None and dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0
    )


def _checkbox_checked(text: str, line_pattern: str) -> bool:
    pattern = re.compile(
        rf"^\s*-\s*\[[xX]\]\s*.*{line_pattern}",
        re.IGNORECASE | re.MULTILINE,
    )
    return bool(pattern.search(text))


def _inline_option_checked(
    text: str, line_prefix: str, yes_pattern: str, no_pattern: str
) -> tuple[bool, bool]:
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


def _record_error(
    errors: list[str],
    error_details: list[dict[str, Any]],
    code: str,
    message: str,
    *,
    section: int | None = None,
    row: int | None = None,
    field: str | None = None,
    expected: Any = None,
    actual: Any = None,
) -> None:
    errors.append(message)
    detail: dict[str, Any] = {
        "code": code,
        "section": section,
        "row": row,
        "field": field,
        "message": message,
    }
    if expected is not None:
        detail["expected"] = expected
        detail["actual"] = actual
    elif actual is not None:
        detail["actual"] = actual
    error_details.append(detail)


def verify_attestation_bundle(
    attestation_path: Path, archive_name: str, expected_sha256: str
) -> list[str]:
    errors, _ = verify_attestation_bundle_detailed(attestation_path, archive_name, expected_sha256)
    return errors


def verify_attestation_bundle_detailed(
    attestation_path: Path, archive_name: str, expected_sha256: str
) -> tuple[list[str], list[dict[str, Any]]]:
    errors: list[str] = []
    details: list[dict[str, Any]] = []
    try:
        bundle = strict_json_loads(attestation_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _record_error(
            errors,
            details,
            "GATE0_ATTESTATION_PARSE_ERROR",
            f"Falha ao interpretar JSON de atestação Sigstore ({attestation_path}): {exc}",
            section=2,
            field="attestation",
        )
        return errors, details

    if not isinstance(bundle, dict):
        _record_error(
            errors,
            details,
            "GATE0_ATTESTATION_INVALID_TYPE",
            "Pacote de atestação Sigstore deve ser um objeto JSON",
            section=2,
            field="attestation",
        )
        return errors, details

    if "mediaType" not in bundle or "sigstore" not in str(bundle.get("mediaType", "")):
        _record_error(
            errors,
            details,
            "GATE0_ATTESTATION_MEDIA_TYPE_MISSING",
            "Pacote de atestação Sigstore sem mediaType Sigstore",
            section=2,
            field="attestation.mediaType",
        )
    if "verificationMaterial" not in bundle:
        _record_error(
            errors,
            details,
            "GATE0_ATTESTATION_VERIFICATION_MATERIAL_MISSING",
            "Pacote de atestação Sigstore sem verificationMaterial",
            section=2,
            field="attestation.verificationMaterial",
        )

    envelope = bundle.get("dsseEnvelope")
    if isinstance(envelope, dict) and isinstance(envelope.get("payload"), str):
        try:
            payload_bytes = base64.b64decode(envelope["payload"])
            statement = strict_json_loads(payload_bytes.decode("utf-8"))
        except Exception as exc:
            _record_error(
                errors,
                details,
                "GATE0_ATTESTATION_DSSE_DECODE_ERROR",
                f"Falha ao decodificar payload DSSE no pacote de atestação: {exc}",
                section=2,
                field="attestation.dsseEnvelope.payload",
            )
            return errors, details
        subjects = statement.get("subject", [])
        if not isinstance(subjects, list) or not subjects:
            _record_error(
                errors,
                details,
                "GATE0_ATTESTATION_SUBJECTS_MISSING",
                "Declaração DSSE Sigstore sem subjects",
                section=2,
                field="attestation.dsseEnvelope.subject",
            )
            return errors, details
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
            _record_error(
                errors,
                details,
                "GATE0_ATTESTATION_SUBJECT_MISMATCH",
                f"Subjects da atestação Sigstore não contêm {archive_name} com sha256={expected_sha256}",
                section=2,
                field="attestation.dsseEnvelope.subject",
                expected={"name": archive_name, "sha256": expected_sha256},
            )
    elif "messageSignature" not in bundle:
        _record_error(
            errors,
            details,
            "GATE0_ATTESTATION_SIGNATURE_MISSING",
            "Pacote de atestação Sigstore sem dsseEnvelope ou messageSignature",
            section=2,
            field="attestation.dsseEnvelope",
        )
    return errors, details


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
    error_details: list[dict[str, Any]] = []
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
        _record_error(
            errors,
            error_details,
            "GATE0_AUDITOR_MISSING",
            "Seção 1: Auditor / Organização está ausente ou ainda é um placeholder",
            section=1,
            field="auditor",
            actual=auditor,
        )
    elif auditor and _is_author_identity(auditor):
        _record_error(
            errors,
            error_details,
            "GATE0_AUTHOR_SELF_AUDIT",
            f"Seção 1: Autoexecução pelo autor ({auditor!r}) é proibida; o Gate 0 exige um terceiro independente",
            section=1,
            field="auditor",
            actual=auditor,
        )

    if _is_placeholder(executed_at) or not (executed_at and _validate_utc_timestamp(executed_at)):
        _record_error(
            errors,
            error_details,
            "GATE0_TIMESTAMP_INVALID",
            f"Seção 1: Timestamp UTC de execução deve estar em ISO-8601 válido YYYY-MM-DDTHH:MM:SSZ (obtido {executed_at!r})",
            section=1,
            field="executed_at_utc",
            actual=executed_at,
        )

    if _is_placeholder(os_arch):
        _record_error(
            errors,
            error_details,
            "GATE0_OS_ARCH_MISSING",
            "Seção 1: Sistema operacional e arquitetura está ausente ou ainda é um placeholder",
            section=1,
            field="os_arch",
            actual=os_arch,
        )

    if not _checkbox_checked(text, r"Executado fora da máquina e da conta do autor"):
        _record_error(
            errors,
            error_details,
            "GATE0_INDEPENDENCE_UNCHECKED",
            "Seção 1: Caixa de independência (fora da máquina/conta do autor) não está marcada",
            section=1,
            field="independence_checkbox",
        )
    if not _checkbox_checked(text, r"Sem `DATABASE_URL` e sem PostgreSQL configurado"):
        _record_error(
            errors,
            error_details,
            "GATE0_CLEAN_ENV_UNCHECKED",
            "Seção 1: Caixa de ambiente limpo (sem DATABASE_URL / PostgreSQL) não está marcada",
            section=1,
            field="clean_env_checkbox",
        )
    if not _checkbox_checked(text, r"Sem acesso a arquivos `arkhe-secret/v1`"):
        _record_error(
            errors,
            error_details,
            "GATE0_NO_SECRETS_UNCHECKED",
            "Seção 1: Caixa de ausência de segredos privados não está marcada",
            section=1,
            field="no_secrets_checkbox",
        )

    # Section 2: Pre-execution integrity + Sigstore provenance
    release_line = _extract_raw_field(text, r"Release / Tag avaliada:")
    release_tag = _extract_backtick_field(text, r"Release / Tag avaliada:")
    archive_name = _extract_backtick_field(text, r"Arquivo `\.zip` baixado:")
    sha256_value = _extract_backtick_field(text, r"SHA-256 calculado localmente do `\.zip`:")

    if not release_line:
        _record_error(
            errors,
            error_details,
            "GATE0_RELEASE_LINE_MISSING",
            "Seção 2: Linha Release / Tag avaliada está ausente",
            section=2,
            field="release_tag",
        )
    else:
        if expected_tag and expected_tag not in release_line:
            _record_error(
                errors,
                error_details,
                "GATE0_RELEASE_TAG_MISMATCH",
                f"Seção 2: Tag de release esperada {expected_tag!r} (obtida {release_tag!r})",
                section=2,
                field="release_tag",
                expected=expected_tag,
                actual=release_tag,
            )
        if expected_commit and expected_commit not in release_line:
            _record_error(
                errors,
                error_details,
                "GATE0_RELEASE_COMMIT_MISMATCH",
                f"Seção 2: Release / Tag avaliada não contém o commit esperado {expected_commit!r}",
                section=2,
                field="commit_sha",
                expected=expected_commit,
            )
        if expected_run_id and expected_run_id not in release_line:
            _record_error(
                errors,
                error_details,
                "GATE0_RELEASE_RUN_ID_MISMATCH",
                f"Seção 2: Release / Tag avaliada não contém o run de CI esperado {expected_run_id!r}",
                section=2,
                field="ci_run_id",
                expected=expected_run_id,
            )

    normalized_sha = sha256_value.lower() if sha256_value else ""
    if _is_placeholder(archive_name):
        _record_error(
            errors,
            error_details,
            "GATE0_ARCHIVE_MISSING",
            "Seção 2: Nome do arquivo .zip baixado está ausente ou ainda é um placeholder",
            section=2,
            field="archive",
            actual=archive_name,
        )
    if _is_placeholder(sha256_value) or not HEX64_RE.match(normalized_sha):
        _record_error(
            errors,
            error_details,
            "GATE0_SHA256_INVALID",
            f"Seção 2: SHA-256 local deve ter 64 caracteres hexadecimais minúsculos (obtido {sha256_value!r})",
            section=2,
            field="sha256",
            actual=sha256_value,
        )
    elif archive_name:
        expected_sha = checksums.get(archive_name)
        if expected_sha is None:
            _record_error(
                errors,
                error_details,
                "GATE0_ARCHIVE_UNKNOWN",
                f"Seção 2: Arquivo {archive_name!r} não está listado em RELEASE-SHA256SUMS",
                section=2,
                field="archive",
                actual=archive_name,
            )
        elif normalized_sha != expected_sha:
            _record_error(
                errors,
                error_details,
                "GATE0_SHA256_MISMATCH",
                f"Seção 2: Divergência de SHA-256 para {archive_name}: esperado {expected_sha}, obtido {normalized_sha}",
                section=2,
                field="sha256",
                expected=expected_sha,
                actual=normalized_sha,
            )

    sha_yes, sha_no = _inline_option_checked(
        text, r"Bate com `RELEASE-SHA256SUMS`\?", r"Sim", r"N[ãa]o"
    )
    if not sha_yes or sha_no:
        _record_error(
            errors,
            error_details,
            "GATE0_CHECKSUM_CONFIRM_MISSING",
            "Seção 2: Correspondência com RELEASE-SHA256SUMS deve estar marcada como Sim (e não Não)",
            section=2,
            field="checksum_confirm",
        )

    sig_yes, sig_no = _inline_option_checked(
        text, r"gh attestation verify", r"PASS\s*\(exit 0\)", r"N[ãa]o executado\s*/\s*FAIL"
    )
    sigstore_verified = False
    if sig_yes and sig_no:
        _record_error(
            errors,
            error_details,
            "GATE0_SIGSTORE_CONFLICT",
            "Seção 2: `gh attestation verify` do Sigstore tem tanto PASS quanto Não executado / FAIL marcados",
            section=2,
            field="sigstore_verified",
        )
    elif sig_yes:
        sigstore_verified = True
    elif require_sigstore:
        _record_error(
            errors,
            error_details,
            "GATE0_SIGSTORE_REQUIRED",
            "Seção 2: `gh attestation verify` do Sigstore é obrigatório (`--require-sigstore`) e deve estar marcado como PASS (exit 0)",
            section=2,
            field="sigstore_verified",
            expected=True,
            actual=False,
        )
    else:
        warnings.append(
            "Seção 2: Atestação Sigstore (`gh attestation verify`) não foi marcada como PASS"
        )

    vr_yes, vr_no = _inline_option_checked(
        text, r"verify_release\.py --kit \. --run-gate0", r"PASS\s*\(exit 0", r"FAIL"
    )
    if not vr_yes or vr_no:
        _record_error(
            errors,
            error_details,
            "GATE0_VERIFY_RELEASE_UNCHECKED",
            "Seção 2: `verify_release.py --kit . --run-gate0` deve estar marcado como PASS",
            section=2,
            field="verify_release",
        )

    if attestation_path is not None and archive_name and HEX64_RE.match(normalized_sha):
        att_errors, att_details = verify_attestation_bundle_detailed(
            attestation_path, archive_name, normalized_sha
        )
        errors.extend(att_errors)
        error_details.extend(att_details)

    # Section 3: 9 required verdicts table
    parsed_rows = _parse_verdict_table(text)
    verdicts_passed = 0
    for row_num, required_tokens, want_overall, want_exit in EXPECTED_VERDICTS:
        row = parsed_rows.get(row_num)
        if row is None:
            _record_error(
                errors,
                error_details,
                "GATE0_VERDICT_ROW_MISSING",
                f"Seção 3: Linha de veredito #{row_num} ausente",
                section=3,
                row=row_num,
                field="row",
            )
            continue
        row_ok = True
        cmd_lower = row["command"].lower()
        for token in required_tokens:
            if token.lower() not in cmd_lower:
                _record_error(
                    errors,
                    error_details,
                    "GATE0_VERDICT_TOKEN_MISSING",
                    f"Seção 3: Descrição do comando na linha #{row_num} não contém o token esperado {token!r}",
                    section=3,
                    row=row_num,
                    field="command",
                    expected=token,
                    actual=row["command"],
                )
                row_ok = False
        if row["overall"] != want_overall:
            _record_error(
                errors,
                error_details,
                "GATE0_VERDICT_OVERALL_MISMATCH",
                f"Seção 3: Linha #{row_num} esperava overall={want_overall}, obtido {row['overall']!r}",
                section=3,
                row=row_num,
                field="overall",
                expected=want_overall,
                actual=row["overall"],
            )
            row_ok = False
        if row["exit_code"] != want_exit:
            _record_error(
                errors,
                error_details,
                "GATE0_VERDICT_EXIT_CODE_MISMATCH",
                f"Seção 3: Linha #{row_num} esperava exit_code={want_exit}, obtido {row['exit_code']!r}",
                section=3,
                row=row_num,
                field="exit_code",
                expected=want_exit,
                actual=row["exit_code"],
            )
            row_ok = False
        if not row["confirmed"]:
            _record_error(
                errors,
                error_details,
                "GATE0_VERDICT_CONFIRM_UNCHECKED",
                f"Seção 3: Caixa de confirmação da linha #{row_num} não está marcada",
                section=3,
                row=row_num,
                field="confirmed",
                expected=True,
                actual=False,
            )
            row_ok = False
        if row_ok:
            verdicts_passed += 1

    # Section 4: Boundary confirmations
    if not _checkbox_checked(text, r"Confirmado que `PASS` verifica apenas assinatura Ed25519"):
        _record_error(
            errors,
            error_details,
            "GATE0_BOUNDARY_PASS_UNCHECKED",
            "Seção 4: Caixa de fronteira exclusivamente criptográfica de PASS não está marcada",
            section=4,
            field="boundary_pass",
        )
    if not _checkbox_checked(
        text, r"Confirmado que `fixtures/` usa chaves públicas de laboratório"
    ):
        _record_error(
            errors,
            error_details,
            "GATE0_BOUNDARY_LAB_UNCHECKED",
            "Seção 4: Caixa de fronteira de fixtures de laboratório não está marcada",
            section=4,
            field="boundary_lab_fixtures",
        )
    error_codes = list(dict.fromkeys(detail["code"] for detail in error_details))

    payload = {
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
        "error_codes": error_codes,
        "error_details": error_details,
        "errors": errors,
        "warnings": warnings,
    }
    if _CONTRACT is not None:
        schema_errors = _CONTRACT.validate_gate0_payload_v2(payload)
        if schema_errors:
            raise ValueError(f"Gate 0 v2 schema contract violation: {schema_errors}")
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida um relatório de auditoria Gate 0 (M1) de terceiros contra RELEASE-SHA256SUMS, metadados Sigstore e os 9 vereditos obrigatórios."
    )
    parser.add_argument(
        "--report",
        type=Path,
        required=True,
        help="Caminho para o arquivo Markdown GATE0-REPORT preenchido.",
    )
    parser.add_argument(
        "--checksums", type=Path, help="Caminho opcional para o arquivo RELEASE-SHA256SUMS."
    )
    parser.add_argument(
        "--results-md",
        type=Path,
        help="Caminho opcional para o RESULTS.md da Fase B contendo entradas de RELEASE-SHA256SUMS.",
    )
    parser.add_argument(
        "--attestation",
        type=Path,
        help="Caminho opcional para o pacote attestation.json do Sigstore.",
    )
    parser.add_argument(
        "--expected-tag", default=DEFAULT_EXPECTED_TAG, help="Tag de release esperada."
    )
    parser.add_argument(
        "--expected-commit",
        default=DEFAULT_EXPECTED_COMMIT,
        help="SHA de commit de release esperado.",
    )
    parser.add_argument(
        "--expected-run-id", default=DEFAULT_EXPECTED_RUN_ID, help="ID do run de CI esperado."
    )
    parser.add_argument("--json", action="store_true", help="Emite saída JSON legível por máquina.")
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
                f"PASS: relatório Gate 0 verificado (auditor={result['auditor']!r}, "
                f"archive={result['archive']}, verdicts={result['verdicts_passed']}/{result['verdicts_checked']}, "
                f"eligible_to_close_m1=true)"
            )
        else:
            print(
                f"FAIL: relatório Gate 0 rejeitado ({len(result['errors'])} erro(s)):",
                file=sys.stderr,
            )
            for err in result["errors"]:
                print(f"  - {err}", file=sys.stderr)

    return 0 if result["eligible_to_close_m1"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
