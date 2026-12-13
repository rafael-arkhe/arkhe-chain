#!/usr/bin/env python3
"""Shared release governance contract: canonical path constants and Gate 0 v2 schema validator.

All release governance scripts (`scripts/check_release_gates.py`,
`scripts/check_gate0_report.py`, and `packaging/core/scripts/verify_gate0_report.py`)
consume this module as the single source of truth for release paths and
`schemas/release-evidence/gate0-report-check.v2.schema.json` validation.

Uses only the Python 3.12 standard library (zero external dependencies).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

RELEASE_GATES_SCHEMA = "arkhe-release-gates/v1"
GATE0_REPORT_SCHEMA_V2 = "arkhe-gate0-report-check/v2"
GATE0_V2_SCHEMA_REL = "schemas/release-evidence/gate0-report-check.v2.schema.json"

CANONICAL_GATE0_VERIFIER_REL = "packaging/core/scripts/verify_gate0_report.py"
GATE0_TEMPLATE_REL = "docs/evidence/2026-11-25-gate0-handoff/GATE0-REPORT-TEMPLATE.md"
PHASE_B_RESULTS_REL = "docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md"
GATE0_WORKFLOW_REL = ".github/workflows/gate0-report-verify.yml"

PLATFORM_LIB_REL = "packaging/core/crates/arkhe-platform/src/lib.rs"
PLATFORM_BILLING_REL = "packaging/core/crates/arkhe-platform/src/billing.rs"
DESIGN_PARTNERS_REL = "docs/mercado/design-partners.md"

SALESFORCE_ROOT_WORKFLOW_REL = ".github/workflows/salesforce-crm-bridge.yml"
SALESFORCE_NESTED_WORKFLOW_REL = (
    "integration/arkhe-crm-bridge/salesforce/.github/workflows/salesforce-ci.yml"
)
SALESFORCE_OPERATIONS_REL = "integration/arkhe-crm-bridge/salesforce/docs/OPERATIONS.md"
SALESFORCE_IMPLEMENTATION_REL = "docs/SALESFORCE-IMPLEMENTATION-2026-10-25.md"
SALESFORCE_VALIDATION_EVIDENCE_REL = (
    "integration/arkhe-crm-bridge/salesforce/evidence/validation.json"
)

ONPREM_PROFILE_REL = "packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md"
ONPREM_REHEARSAL_SCRIPT_REL = "packaging/core/deploy/pg-backup-restore-rehearsal.sh"
ONPREM_ALERTS_REL = "packaging/core/deploy/prometheus-alerts.yaml"
ONPREM_REQUIRED_FILES = (
    ONPREM_PROFILE_REL,
    ONPREM_REHEARSAL_SCRIPT_REL,
    ONPREM_ALERTS_REL,
)
ONPREM_REQUIRED_SIGNOFF_COUNT = 6

EVIDENCE_LEDGER_REL = "evidence/release-ledger"
EVIDENCE_VERIFIER_REL = "scripts/verify_release_evidence.py"
RELEASE_TRAIN_WORKFLOW_REL = ".github/workflows/release-train-gate.yml"

ARKHE_VERIFY_RELEASE_WORKFLOW_REL = ".github/workflows/arkhe-verify-release.yml"
WINDOWS_RELEASE_WORKFLOW_REL = ".github/workflows/windows-release.yml"
WINDOWS_MSI_WORKFLOW_REL = ".github/workflows/windows-msi.yml"
WINDOWS_ATTESTATION_EVIDENCE_REL = "packaging/windows/evidence/release-attestation.json"

STATUS_MD_REL = "docs/STATUS.md"
STATUS_SUMMARY_START = "<!-- RELEASE_GATES_SUMMARY:START -->"
STATUS_SUMMARY_END = "<!-- RELEASE_GATES_SUMMARY:END -->"
CLOSEOUT_MD_REL = "docs/RELEASE-GATE-CLOSEOUT.md"
MANIFEST_REL = "config/release-gates.json"
RELEASE_POLICY_CONFIG_REL = "config/release-policy.json"

RELEASE_WORKFLOW_RELS = (
    ARKHE_VERIFY_RELEASE_WORKFLOW_REL,
    GATE0_WORKFLOW_REL,
    SALESFORCE_ROOT_WORKFLOW_REL,
    WINDOWS_MSI_WORKFLOW_REL,
    WINDOWS_RELEASE_WORKFLOW_REL,
)

FRESHNESS_WATCHED_PATHS = (MANIFEST_REL,) + RELEASE_WORKFLOW_RELS

CLOSED_SIGNOFF_STATUSES = {
    "PASS",
    "PASSED",
    "CLOSED",
    "COMPLETED",
    "SIGNED OFF",
    "SIGNED_OFF",
    "VERIFIED",
}

FORBIDDEN_EXTERNAL_TOKENS = (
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


def load_gate0_v2_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Load `schemas/release-evidence/gate0-report-check.v2.schema.json`."""
    schema_path = root / GATE0_V2_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Gate 0 v2 schema not found: {schema_path}")
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Gate 0 v2 schema must be a JSON object: {schema_path}")
    return data


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def _validate_value_against_schema(value: Any, schema: dict[str, Any], path: str) -> list[str]:
    """Validate a JSON-compatible value against a JSON Schema (Draft 2020-12 subset)."""
    errors: list[str] = []

    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected constant {schema['const']!r}, got {value!r}")
        return errors

    expected_types = schema.get("type")
    if expected_types is not None:
        type_list = [expected_types] if isinstance(expected_types, str) else list(expected_types)
        if not any(_matches_json_type(value, t) for t in type_list):
            errors.append(f"{path}: expected type {type_list!r}, got {type(value).__name__}")
            return errors

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append(f"{path}: string length {len(value)} < minLength {min_len}")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, value) is None:
            errors.append(f"{path}: value {value!r} does not match pattern {pattern!r}")

    if isinstance(value, int) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(f"{path}: integer {value} < minimum {minimum}")
        maximum = schema.get("maximum")
        if isinstance(maximum, (int, float)) and value > maximum:
            errors.append(f"{path}: integer {value} > maximum {maximum}")

    if isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                errors.extend(_validate_value_against_schema(item, item_schema, f"{path}[{idx}]"))

    if isinstance(value, dict):
        required = schema.get("required", [])
        for req_key in required:
            if req_key not in value:
                errors.append(f"{path}: missing required key {req_key!r}")

        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra_keys = sorted(set(value.keys()) - set(properties.keys()))
            if extra_keys:
                errors.append(f"{path}: unexpected additional properties {extra_keys!r}")

        for key, prop_schema in properties.items():
            if key in value and isinstance(prop_schema, dict):
                errors.extend(
                    _validate_value_against_schema(value[key], prop_schema, f"{path}.{key}")
                )

    return errors


def validate_gate0_payload_v2(
    payload: dict[str, Any],
    *,
    root: Path = DEFAULT_ROOT,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate a Gate 0 report verification payload against `gate0-report-check.v2.schema.json`."""
    resolved_schema = schema if schema is not None else load_gate0_v2_schema(root)
    return _validate_value_against_schema(payload, resolved_schema, "$")
