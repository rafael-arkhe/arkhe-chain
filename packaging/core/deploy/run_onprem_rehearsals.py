#!/usr/bin/env python3
"""On-prem operational rehearsal harness for `packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md`.

Executes or ingests outputs from all 6 required pre-onboarding operational checks:
1. CI PostgreSQL tests (0 skips)
2. KMS custody (`external-signer`) with zero private seeds
3. Secret rotation dry-run (`POSTGRES_PASSWORD` + `CallerToken` + `/health`)
4. Prometheus alert firing (`prometheus-alerts.yaml` loaded + test alert fired)
5. PostgreSQL backup/restore rehearsal (`pg-backup-restore-rehearsal.sh`, RTO <= 900s, row parity)
6. Meter/DB reconciliation (`arkhe-platform reconcile`, exit_code=0, ok=true)

Emits a schema-valid `arkhe-evidence-onprem-rehearsals/v1` JSON bundle for
`evidence/release-ledger/` (100% Python stdlib, fail-closed on any missing or failed check).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_ONPREM = "arkhe-evidence-onprem-rehearsals/v1"
ONPREM_PROFILE_REF = "packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md"
DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parents[2]
_MULTICLOUD_SCRIPTS_DIR = str(REPO_ROOT / "ops" / "multicloud" / "scripts")
if _MULTICLOUD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _MULTICLOUD_SCRIPTS_DIR)

from strict_io import (  # noqa: E402
    StrictParseError,
    strict_json_load_object,
    strict_json_loads,
)

PG_REHEARSAL_SCRIPT = DEPLOY_DIR / "pg-backup-restore-rehearsal.sh"

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
DIGITS_RE = re.compile(r"^[0-9]+$")

FORBIDDEN_TOKENS = (
    "rafael-arkhe",
    "rafael_arkhe",
    "gate0-lab",
    "draft",
    "synthetic",
    "sintetic",
    "fixture",
    "example",
    "exemplo",
    "placeholder",
    "todo",
    "tbd",
    "n/a",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_canonical_payload_sha256(bundle: dict[str, Any]) -> str:
    payload = {k: v for k, v in bundle.items() if k != "signature"}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_timestamp(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return _utc_now()
    value = raw.strip()
    # Handle compact YYYYMMDDTHHMMSSZ emitted by pg-backup-restore-rehearsal.sh
    compact = re.fullmatch(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z", value)
    if compact:
        y, mo, d, h, mi, s = compact.groups()
        return f"{y}-{mo}-{d}T{h}:{mi}:{s}Z"
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        raise ValueError(f"Timestamp must be UTC ISO-8601: {value!r}")
    return value


def _reject_forbidden(field: str, value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) < 2:
        raise ValueError(f"{field} is required and must be non-empty")
    lowered = cleaned.lower()
    for token in FORBIDDEN_TOKENS:
        if token in lowered:
            raise ValueError(f"Forbidden token {token!r} in {field}: {cleaned!r}")
    return cleaned


def _load_json_evidence(path: Path) -> tuple[dict[str, Any], str]:
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path}")
    try:
        raw = strict_json_load_object(path, source=str(path))
    except StrictParseError as exc:
        raise ValueError(f"Invalid strict JSON evidence in {path}: {exc}") from exc
    return raw, sha256_file(path)


def _run_command_capture_json(cmd: list[str], output_file: Path) -> tuple[dict[str, Any], str, int]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(proc.stdout or proc.stderr, encoding="utf-8")
    digest = sha256_file(output_file)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit={proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    try:
        parsed = strict_json_loads(proc.stdout, source=" ".join(cmd))
    except StrictParseError as exc:
        raise ValueError(f"Command emitted invalid strict JSON ({' '.join(cmd)}): {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Command did not emit a JSON object: {' '.join(cmd)}")
    return parsed, digest, proc.returncode


def build_onprem_rehearsals_bundle(
    *,
    target_commit_sha: str,
    target_host_id: str,
    default_operator: str,
    ci_postgres_path: Path,
    kms_custody_path: Path,
    secret_rotation_path: Path,
    prometheus_alert_path: Path,
    pg_restore_path: Path | None = None,
    pg_restore_project: str | None = None,
    reconcile_path: Path | None = None,
    reconcile_cmd: list[str] | None = None,
    work_dir: Path | None = None,
    signature_envelope: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble and validate a fail-closed `arkhe-evidence-onprem-rehearsals/v1` bundle."""
    if not HEX40_RE.match(target_commit_sha):
        raise ValueError(f"target_commit_sha must be 40-char lowercase hex: {target_commit_sha!r}")
    clean_host = _reject_forbidden("target_host_id", target_host_id)
    if len(clean_host) < 3:
        raise ValueError("target_host_id must be at least 3 characters")
    clean_default_op = _reject_forbidden("operator", default_operator)

    tmp_dir = work_dir or (DEPLOY_DIR / ".rehearsal-artifacts")

    # 1. CI PostgreSQL tests (0 skips)
    ci_pg, ci_pg_sha = _load_json_evidence(ci_postgres_path)
    if ci_pg.get("passed") is not True or ci_pg.get("zero_skips") is not True:
        raise ValueError("ci_postgres_tests requires passed=true and zero_skips=true")
    ci_entry: dict[str, Any] = {
        "passed": True,
        "zero_skips": True,
        "executed_at_utc": _normalize_timestamp(ci_pg.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "ci_postgres_tests.operator", str(ci_pg.get("operator") or clean_default_op)
        ),
        "evidence_sha256": ci_pg_sha,
    }
    ci_run_id = ci_pg.get("ci_run_id")
    if ci_run_id is not None:
        ci_run_str = str(ci_run_id)
        if not DIGITS_RE.match(ci_run_str):
            raise ValueError(f"ci_postgres_tests.ci_run_id must be numeric: {ci_run_str!r}")
        ci_entry["ci_run_id"] = ci_run_str

    # 2. KMS custody (external-signer)
    kms, kms_sha = _load_json_evidence(kms_custody_path)
    if (
        kms.get("passed") is not True
        or kms.get("receipt_overall") != "PASS"
        or kms.get("zero_private_seeds") is not True
    ):
        raise ValueError(
            "kms_custody_external_signer requires passed=true, receipt_overall='PASS', zero_private_seeds=true"
        )
    purpose = _reject_forbidden(
        "kms_custody_external_signer.trust_root_purpose", str(kms.get("trust_root_purpose") or "")
    )
    if len(purpose) < 3:
        raise ValueError("kms_custody_external_signer.trust_root_purpose must be >= 3 chars")
    kms_entry: dict[str, Any] = {
        "passed": True,
        "receipt_overall": "PASS",
        "zero_private_seeds": True,
        "trust_root_purpose": purpose,
        "executed_at_utc": _normalize_timestamp(kms.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "kms_custody_external_signer.operator", str(kms.get("operator") or clean_default_op)
        ),
        "evidence_sha256": kms_sha,
    }

    # 3. Secret rotation dry-run
    rot, rot_sha = _load_json_evidence(secret_rotation_path)
    for req in ("passed", "postgres_password_rotated", "caller_token_rotated", "health_verified"):
        if rot.get(req) is not True:
            raise ValueError(f"secret_rotation_dry_run requires {req}=true")
    rot_entry: dict[str, Any] = {
        "passed": True,
        "postgres_password_rotated": True,
        "caller_token_rotated": True,
        "health_verified": True,
        "executed_at_utc": _normalize_timestamp(rot.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "secret_rotation_dry_run.operator", str(rot.get("operator") or clean_default_op)
        ),
        "evidence_sha256": rot_sha,
    }

    # 4. Prometheus alert firing
    prom, prom_sha = _load_json_evidence(prometheus_alert_path)
    for req in ("passed", "rules_loaded", "test_alert_fired"):
        if prom.get(req) is not True:
            raise ValueError(f"prometheus_alert_firing requires {req}=true")
    prom_entry: dict[str, Any] = {
        "passed": True,
        "rules_loaded": True,
        "test_alert_fired": True,
        "executed_at_utc": _normalize_timestamp(prom.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "prometheus_alert_firing.operator", str(prom.get("operator") or clean_default_op)
        ),
        "evidence_sha256": prom_sha,
    }

    # 5. PostgreSQL backup & restore rehearsal
    if pg_restore_path is not None:
        pg_res, pg_sha = _load_json_evidence(pg_restore_path)
    elif pg_restore_project is not None:
        pg_res, pg_sha, _ = _run_command_capture_json(
            ["bash", str(PG_REHEARSAL_SCRIPT), "--project", pg_restore_project],
            tmp_dir / "pg-backup-restore-rehearsal.json",
        )
    else:
        raise ValueError("Provide either --pg-restore-json or --run-pg-restore-project")

    dur = pg_res.get("duration_seconds")
    src_rows = pg_res.get("source_rows")
    dst_rows = pg_res.get("restored_rows")
    if pg_res.get("ok") is not True:
        raise ValueError("postgres_restore_rehearsal requires ok=true")
    if not isinstance(dur, int) or isinstance(dur, bool) or dur < 0 or dur > 900:
        raise ValueError(
            f"postgres_restore_rehearsal duration_seconds must be 0..900 (<= 15m RTO), got {dur!r}"
        )
    if (
        not isinstance(src_rows, int)
        or isinstance(src_rows, bool)
        or not isinstance(dst_rows, int)
        or isinstance(dst_rows, bool)
        or src_rows < 0
        or src_rows != dst_rows
    ):
        raise ValueError(
            f"postgres_restore_rehearsal row mismatch: source={src_rows!r}, restored={dst_rows!r}"
        )
    pg_entry: dict[str, Any] = {
        "passed": True,
        "ok": True,
        "duration_seconds": dur,
        "source_rows": src_rows,
        "restored_rows": dst_rows,
        "executed_at_utc": _normalize_timestamp(pg_res.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "postgres_restore_rehearsal.operator", str(pg_res.get("operator") or clean_default_op)
        ),
        "evidence_sha256": pg_sha,
    }

    # 6. Meter/DB reconciliation
    if reconcile_path is not None:
        rec, rec_sha = _load_json_evidence(reconcile_path)
        rec_exit = rec.get("exit_code", 0 if rec.get("ok") is True else 1)
    elif reconcile_cmd:
        rec, rec_sha, rec_exit = _run_command_capture_json(
            reconcile_cmd, tmp_dir / "meter-db-reconcile.json"
        )
    else:
        raise ValueError("Provide either --reconcile-json or --run-reconcile-cmd")

    if rec_exit != 0 or rec.get("ok") is not True:
        raise ValueError(
            f"meter_db_reconciliation requires exit_code=0 and ok=true (got exit_code={rec_exit!r}, ok={rec.get('ok')!r})"
        )
    rec_entry: dict[str, Any] = {
        "passed": True,
        "exit_code": 0,
        "ok": True,
        "executed_at_utc": _normalize_timestamp(rec.get("executed_at_utc")),
        "operator": _reject_forbidden(
            "meter_db_reconciliation.operator", str(rec.get("operator") or clean_default_op)
        ),
        "evidence_sha256": rec_sha,
    }

    bundle: dict[str, Any] = {
        "schema": SCHEMA_ONPREM,
        "authority": False,
        "gate": "onprem_production_profile",
        "profile_ref": ONPREM_PROFILE_REF,
        "target_commit_sha": target_commit_sha,
        "target_host_id": clean_host,
        "rehearsals": {
            "ci_postgres_tests": ci_entry,
            "kms_custody_external_signer": kms_entry,
            "secret_rotation_dry_run": rot_entry,
            "prometheus_alert_firing": prom_entry,
            "postgres_restore_rehearsal": pg_entry,
            "meter_db_reconciliation": rec_entry,
        },
    }

    if signature_envelope is not None:
        sig = dict(signature_envelope)
        sig["payload_sha256"] = compute_canonical_payload_sha256(bundle)
        bundle["signature"] = sig

    return bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute or ingest all 6 on-prem operational rehearsals and emit an arkhe-evidence-onprem-rehearsals/v1 bundle."
    )
    parser.add_argument(
        "--commit-sha", required=True, help="Target 40-char lowercase hex commit SHA."
    )
    parser.add_argument(
        "--host-id", required=True, help="Target customer host identifier (no forbidden tokens)."
    )
    parser.add_argument(
        "--operator", required=True, help="Default operator identity for rehearsals."
    )
    parser.add_argument(
        "--ci-postgres-json",
        type=Path,
        required=True,
        help="JSON output for CI PostgreSQL tests (0 skips).",
    )
    parser.add_argument(
        "--kms-custody-json",
        type=Path,
        required=True,
        help="JSON output for KMS external-signer custody check.",
    )
    parser.add_argument(
        "--secret-rotation-json",
        type=Path,
        required=True,
        help="JSON output for secret rotation dry-run.",
    )
    parser.add_argument(
        "--prometheus-alert-json",
        type=Path,
        required=True,
        help="JSON output for Prometheus alert firing check.",
    )
    parser.add_argument(
        "--pg-restore-json",
        type=Path,
        help="Existing JSON output from pg-backup-restore-rehearsal.sh.",
    )
    parser.add_argument(
        "--run-pg-restore-project",
        help="Execute pg-backup-restore-rehearsal.sh live against this compose project.",
    )
    parser.add_argument(
        "--reconcile-json", type=Path, help="Existing JSON output from arkhe-platform reconcile."
    )
    parser.add_argument(
        "--run-reconcile-cmd",
        nargs="+",
        help="Execute arkhe-platform reconcile live with these command tokens.",
    )
    parser.add_argument(
        "--signature-json",
        type=Path,
        help="Optional signature envelope JSON to attach (payload_sha256 filled automatically).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output path for the arkhe-evidence-onprem-rehearsals/v1 JSON bundle.",
    )
    args = parser.parse_args(argv)

    sig_env: dict[str, Any] | None = None
    if args.signature_json:
        sig_path = args.signature_json.resolve()
        try:
            sig_env = strict_json_load_object(sig_path, source=str(sig_path))
        except StrictParseError as exc:
            raise ValueError(
                f"Invalid strict JSON signature envelope in {sig_path}: {exc}"
            ) from exc

    bundle = build_onprem_rehearsals_bundle(
        target_commit_sha=args.commit_sha,
        target_host_id=args.host_id,
        default_operator=args.operator,
        ci_postgres_path=args.ci_postgres_json.resolve(),
        kms_custody_path=args.kms_custody_json.resolve(),
        secret_rotation_path=args.secret_rotation_json.resolve(),
        prometheus_alert_path=args.prometheus_alert_json.resolve(),
        pg_restore_path=args.pg_restore_json.resolve() if args.pg_restore_json else None,
        pg_restore_project=args.run_pg_restore_project,
        reconcile_path=args.reconcile_json.resolve() if args.reconcile_json else None,
        reconcile_cmd=args.run_reconcile_cmd,
        work_dir=args.out.resolve().parent / ".rehearsal-artifacts",
        signature_envelope=sig_env,
    )

    payload_sha = compute_canonical_payload_sha256(bundle)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(bundle, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"PASS: wrote {args.out} (schema={SCHEMA_ONPREM}, payload_sha256={payload_sha}, signed={'signature' in bundle})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
