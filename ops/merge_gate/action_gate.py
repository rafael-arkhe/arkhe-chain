"""Read-only preflight gate for AACA merge artifacts.

This module never calls GitHub, executes subprocesses, writes files, or merges.
It validates document structure and cross-document consistency only. It does not
cryptographically re-verify external attestations; it checks that a reference to
an external verification record is present and reports that limitation.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:  # pragma: no cover - exercised in dependency-free environments
    Draft202012Validator = None  # type: ignore[assignment,misc]
    FormatChecker = None  # type: ignore[assignment,misc]

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas" / "merge-protocol"
SCHEMA_FILES = {
    "manifest": "merge-readiness-manifest.schema.json",
    "impact_matrix": "invariant-impact-matrix.schema.json",
    "authorization": "authorization-record.schema.json",
    "decision": "merge-decision-record.schema.json",
}
ELIGIBLE_DELETE_CATEGORIES = frozenset({"MERGED_AND_RETAINED", "STALE_NO_UNIQUE_COMMITS"})


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _schema_errors(name: str, instance: dict[str, Any]) -> list[str]:
    if Draft202012Validator is None or FormatChecker is None:
        return ["JSONSCHEMA_VALIDATOR_UNAVAILABLE"]
    schema_path = SCHEMA_DIR / SCHEMA_FILES[name]
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        return [
            f"{name}:{error.json_path}:{error.message}" for error in validator.iter_errors(instance)
        ]
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [f"SCHEMA_LOAD_OR_VALIDATION_ERROR:{name}:{type(exc).__name__}"]


def evaluate_documents(
    manifest: dict[str, Any],
    impact_matrix: dict[str, Any],
    authorization: dict[str, Any],
    decision: dict[str, Any],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate supplied documents without mutating any input or external state."""
    errors: list[str] = []
    for name, document in (
        ("manifest", manifest),
        ("impact_matrix", impact_matrix),
        ("authorization", authorization),
        ("decision", decision),
    ):
        if not isinstance(document, dict):
            errors.append(f"{name}:ROOT_MUST_BE_OBJECT")
        else:
            errors.extend(_schema_errors(name, document))

    if errors:
        return _result("BLOCKED", errors, "NOT_RECHECKED_BY_ACTIONGATE")

    repo = manifest["repository"]
    head = manifest["source_head_sha"]
    pr_number = manifest["pull_request"]["number"]

    if impact_matrix["repository"] != repo:
        errors.append("IMPACT_MATRIX_REPOSITORY_MISMATCH")
    if impact_matrix["source_head_sha"] != head:
        errors.append("IMPACT_MATRIX_SHA_MISMATCH")
    if decision["repository"] != repo:
        errors.append("DECISION_REPOSITORY_MISMATCH")
    if decision["pull_request_number"] != pr_number:
        errors.append("DECISION_PR_MISMATCH")
    if decision["source_head_sha"] != head:
        errors.append("DECISION_SHA_MISMATCH")
    if authorization["repository"] != repo:
        errors.append("AUTHORIZATION_REPOSITORY_MISMATCH")
    if authorization["source_head_sha"] != head:
        errors.append("AUTHORIZATION_SHA_MISMATCH")
    if authorization["authorization_type"] != "MERGE_AUTHORIZED":
        errors.append("AUTHORIZATION_TYPE_NOT_MERGE")
    if authorization["revoked"]:
        errors.append("AUTHORIZATION_REVOKED")
    if not authorization["explicit_approval"]:
        errors.append("AUTHORIZATION_NOT_EXPLICIT")
    if authorization["authorized_by"] == manifest["author_identity"]:
        errors.append("AUTHOR_CANNOT_AUTHORIZE_OWN_MERGE")

    current = (now or datetime.now(UTC)).astimezone(UTC)
    authorized_at = _parse_time(authorization["authorized_at"])
    expires_at = _parse_time(authorization["expires_at"])
    if authorized_at is None or expires_at is None:
        errors.append("AUTHORIZATION_TIME_INVALID")
    elif authorized_at > current:
        errors.append("AUTHORIZATION_NOT_YET_VALID")
    elif expires_at <= current:
        errors.append("AUTHORIZATION_EXPIRED")
    elif expires_at <= authorized_at:
        errors.append("AUTHORIZATION_WINDOW_INVALID")

    artifacts = manifest["artifacts"]
    for artifact_name in ("test_report", "security_report", "rollback_plan"):
        if artifacts[artifact_name]["status"] != "PASS":
            errors.append(f"ARTIFACT_{artifact_name.upper()}_NOT_PASS")
    provenance = artifacts["provenance"]
    if provenance["verification_status"] != "EXTERNAL_VERIFICATION_RECORDED":
        errors.append("EXTERNAL_PROVENANCE_VERIFICATION_NOT_RECORDED")
    if not provenance.get("verifier_identity"):
        errors.append("EXTERNAL_VERIFIER_IDENTITY_MISSING")
    elif provenance["verifier_identity"] in (
        manifest["author_identity"],
        authorization["authorized_by"],
    ):
        errors.append("EXTERNAL_VERIFIER_NOT_INDEPENDENT")

    for item in impact_matrix["items"]:
        invariant_id = item["invariant_id"]
        applicability = item["applicability"]
        if applicability == "UNKNOWN":
            errors.append(f"INVARIANT_APPLICABILITY_UNKNOWN:{invariant_id}")
        elif applicability == "AFFECTED":
            if item["verification_status"] != "VERIFIED_IN_SCOPE":
                errors.append(f"AFFECTED_INVARIANT_NOT_VERIFIED:{invariant_id}")
            if not item["evidence_refs"]:
                errors.append(f"AFFECTED_INVARIANT_EVIDENCE_MISSING:{invariant_id}")
        elif applicability in ("NOT_AFFECTED_WITH_RATIONALE", "NOT_APPLICABLE"):
            if not item["rationale"].strip():
                errors.append(f"INVARIANT_RATIONALE_MISSING:{invariant_id}")

    if decision["actiongate"]["decision"] != "PENDING":
        errors.append("DECISION_ACTIONGATE_STATE_NOT_PENDING")
    if (
        decision["merge_result"]["status"] != "NOT_MERGED"
        or decision["merge_result"]["merge_commit_sha"] is not None
    ):
        errors.append("MERGE_RESULT_ALREADY_RECORDED")

    review = decision["independent_review"]
    if review["decision"] == "APPROVE":
        if review["reviewed_sha"] != head:
            errors.append("REVIEW_SHA_MISMATCH")
        if not review["reviewer_identity"]:
            errors.append("REVIEWER_IDENTITY_MISSING")
        elif review["reviewer_identity"] in (
            manifest["author_identity"],
            authorization["authorized_by"],
        ):
            errors.append("REVIEWER_NOT_INDEPENDENT")
    elif review["decision"] in ("REQUEST_CHANGES", "REJECT", "INCONCLUSIVE"):
        errors.append(f"INDEPENDENT_REVIEW_{review['decision']}")

    if errors:
        return _result("BLOCKED", errors, "NOT_RECHECKED_BY_ACTIONGATE")
    if review["decision"] == "PENDING":
        return _result(
            "READY_FOR_INDEPENDENT_REVIEW", [], "REFERENCE_PRESENT_NOT_CRYPTOGRAPHICALLY_REVERIFIED"
        )
    return _result(
        "ELIGIBLE_FOR_HUMAN_MERGE_DECISION",
        [],
        "REFERENCE_PRESENT_NOT_CRYPTOGRAPHICALLY_REVERIFIED",
    )


def evaluate_delete_gate(
    *,
    branch_category: str,
    ahead_by_main: int | None,
    authorization: dict[str, Any] | None,
    repository: str,
    branch_name: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate branch deletion eligibility fail-closed via closed positive allowlist."""
    errors: list[str] = []

    if branch_category not in ELIGIBLE_DELETE_CATEGORIES:
        errors.append("DELETE_CATEGORY_NOT_ELIGIBLE")
    if isinstance(ahead_by_main, bool) or not isinstance(ahead_by_main, int) or ahead_by_main != 0:
        errors.append("DELETE_AHEAD_BY_MAIN_MUST_BE_ZERO")
    if not isinstance(repository, str) or not repository.strip():
        errors.append("DELETE_REPOSITORY_REQUIRED")
    if not isinstance(branch_name, str) or not branch_name.strip():
        errors.append("DELETE_BRANCH_NAME_REQUIRED")

    if not isinstance(authorization, dict):
        errors.append("DELETE_AUTHORIZATION_MISSING")
    else:
        schema_errors = _schema_errors("authorization", authorization)
        errors.extend(schema_errors)
        if not schema_errors:
            if authorization["authorization_type"] != "DELETE_AUTHORIZED":
                errors.append("AUTHORIZATION_TYPE_NOT_DELETE")
            if authorization["revoked"]:
                errors.append("AUTHORIZATION_REVOKED")
            if not authorization["explicit_approval"]:
                errors.append("AUTHORIZATION_NOT_EXPLICIT")

            current = (now or datetime.now(UTC)).astimezone(UTC)
            authorized_at = _parse_time(authorization["authorized_at"])
            expires_at = _parse_time(authorization["expires_at"])
            if authorized_at is None or expires_at is None:
                errors.append("AUTHORIZATION_TIME_INVALID")
            elif authorized_at > current:
                errors.append("AUTHORIZATION_NOT_YET_VALID")
            elif expires_at <= current:
                errors.append("AUTHORIZATION_EXPIRED")
            elif expires_at <= authorized_at:
                errors.append("AUTHORIZATION_WINDOW_INVALID")

            if (
                isinstance(repository, str)
                and repository.strip()
                and authorization["repository"] != repository
            ):
                errors.append("AUTHORIZATION_REPOSITORY_MISMATCH")
            auth_branch = authorization.get("source_branch")
            if not isinstance(auth_branch, str) or not auth_branch.strip():
                errors.append("AUTHORIZATION_SOURCE_BRANCH_MISSING")
            elif (
                isinstance(branch_name, str) and branch_name.strip() and auth_branch != branch_name
            ):
                errors.append("AUTHORIZATION_BRANCH_MISMATCH")

    eligible = not errors
    return {
        "schema": "aaca-actiongate-read-only-delete-result/v1",
        "decision": "ELIGIBLE_FOR_HUMAN_DELETE_DECISION" if eligible else "BLOCKED",
        "eligible_for_human_delete": eligible,
        "blockers": sorted(errors),
        "delete_performed": False,
        "repository_mutated": False,
    }


def _result(decision: str, blockers: list[str], provenance_scope: str) -> dict[str, Any]:
    return {
        "schema": "aaca-actiongate-read-only-result/v1",
        "decision": decision,
        "blockers": sorted(blockers),
        "merge_performed": False,
        "repository_mutated": False,
        "external_attestation_reverified": False,
        "provenance_scope": provenance_scope,
    }


def _read_json(path: str) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"JSON root must be an object: {path}")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only AACA merge preflight gate")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--impact-matrix", required=True)
    parser.add_argument("--authorization", required=True)
    parser.add_argument("--decision", required=True)
    args = parser.parse_args(argv)
    try:
        result = evaluate_documents(
            _read_json(args.manifest),
            _read_json(args.impact_matrix),
            _read_json(args.authorization),
            _read_json(args.decision),
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        result = _result(
            "BLOCKED", [f"INPUT_READ_ERROR:{type(exc).__name__}"], "NOT_RECHECKED_BY_ACTIONGATE"
        )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["decision"] != "BLOCKED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
