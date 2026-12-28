#!/usr/bin/env python3
"""Shared release governance contract: canonical path constants and Gate 0 v2 schema validator.

All release governance scripts (`scripts/check_release_gates.py`,
`scripts/check_gate0_report.py`, and `packaging/core/scripts/verify_gate0_report.py`)
consume this module as the single source of truth for release paths and
`schemas/release-evidence/gate0-report-check.v2.schema.json` validation.

Uses only the Python 3.12 standard library (zero external dependencies).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, NamedTuple

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

RELEASE_GATES_SCHEMA = "arkhe-release-gates/v1"
GATE0_REPORT_SCHEMA_V2 = "arkhe-gate0-report-check/v2"
GATE0_V2_SCHEMA_REL = "schemas/release-evidence/gate0-report-check.v2.schema.json"

TRUSTED_BASE_MANIFEST_SCHEMA = "arkhe-trusted-base-manifest/v1"
TRUSTED_BASE_MANIFEST_SCHEMA_REL = "schemas/release-evidence/trusted-base-manifest.v1.schema.json"
TRUSTED_BASE_MANIFEST_KEY = "trusted_base_manifest"
TRUSTED_BASE_MANIFEST_REQUIRED_KEYS: tuple[str, ...] = (
    "schema",
    "gate_id",
    "source_hash",
    "binary_hash",
    "proof_hash",
    "compiler_version",
    "trusted_keys",
    "tau_classification",
)
TRUSTED_BASE_MANIFEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    TRUSTED_BASE_MANIFEST_REQUIRED_KEYS + ("axioms_manifest_hash",)
)
TRUSTED_KEY_ALLOWED_ALGORITHMS: tuple[str, ...] = (
    "ed25519",
    "cosign-oidc-ecdsa-p256",
    "ml-dsa-65",
    "slh-dsa",
)
TRUSTED_KEY_REQUIRED_FIELDS: tuple[str, ...] = ("key_id", "algorithm", "public_key_sha256")

GATE_ID_M1 = "M1/Gate 0"
GATE_ID_M4 = "M4/Gate 1"
GATE_ID_AACA = "aaca_algorithmic_competence"
GATE_ID_POL_G1 = "POL-G1"
POL_G1_GATE_CODE = "pol_g1_power_concentration"
GATE_ID_POL_G2 = "POL-G2"
GATE_POL_G2 = "political_economy_regime"
GATE_ID_POL_G3 = "POL-G3"
GATE_POL_G3 = "POL-G3"
POL_G3_GATE_CODE = GATE_POL_G3
RELEASE_GATE_ID_BY_CODE: dict[str, str] = {
    "M1": GATE_ID_M1,
    "M4": GATE_ID_M4,
    "aaca_algorithmic_competence": GATE_ID_AACA,
    POL_G1_GATE_CODE: GATE_ID_POL_G1,
    GATE_POL_G2: GATE_ID_POL_G2,
    GATE_POL_G3: GATE_ID_POL_G3,
}
ALLOWED_TCB_GATE_IDS: tuple[str, ...] = (
    GATE_ID_M1,
    GATE_ID_M4,
    GATE_ID_AACA,
    GATE_ID_POL_G1,
    GATE_ID_POL_G2,
    GATE_ID_POL_G3,
)

SCHEMA_POL_G1 = "arkhe-evidence-political-economy-concentration/v1"
POL_G1_EVIDENCE_SCHEMA_REL = (
    "schemas/release-evidence/political-economy-concentration.v1.schema.json"
)
POL_G1_BPS_MAX = 10_000
POL_G1_REQUIRED_DIMENSIONS: tuple[str, ...] = (
    "market_share_bps",
    "compute_control_bps",
    "data_control_bps",
    "bargaining_power_index_bps",
)
POL_G1_THRESHOLD_KEYS: tuple[str, ...] = (
    "max_market_share_bps",
    "max_compute_control_bps",
    "max_data_control_bps",
    "max_bargaining_power_index_bps",
    "max_hhi_bps",
)
POL_G1_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "authority",
        "gate",
        "release_tag",
        "commit_sha",
        "ci_run_id",
        "synthetic",
        "auditor_org",
        "measurement_window_utc",
        "thresholds_bps",
        "segments",
        "executed_at_utc",
        "trusted_base_manifest",
        "signature",
    }
)
POL_G1_MEASUREMENT_WINDOW_ALLOWED_KEYS: frozenset[str] = frozenset({"start_utc", "end_utc"})
POL_G1_SEGMENT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "region_code",
        "sector_code",
        "dimensions",
        "participant_shares_bps",
        "hhi_bps",
        "methodology_ref",
    }
)
POL_G1_FORBIDDEN_UNSEGMENTED_CODES: frozenset[str] = frozenset(
    {
        "",
        "001",
        "ALL",
        "ANY",
        "GLOBAL",
        "WORLD",
        "UNSEGMENTED",
        "UNKNOWN",
        "GENERAL",
        "N/A",
        "NA",
        "NONE",
        "TBD",
        "TODO",
        "PLACEHOLDER",
    }
)
POL_G1_REGION_CODE_PATTERN = re.compile(r"^(?:[A-Z]{2}(?:-[A-Z0-9]{2,4})?|[0-9]{3})$")
POL_G1_SECTOR_CODE_PATTERN = re.compile(
    r"^(?:CNAE-[0-9]{2,4}(?:-[0-9A-Z]{1,2})?|ISIC-[A-U](?:[0-9]{2,4})?)$"
)
# Allowlists canônicas compartilhadas com `arkhe-governance` e `arkhe-observability` (Rust):
# exclusivamente códigos segmentados ISO-3166 alpha-2/subdivisão ou UN M49 (exceto 001/World)
# e códigos setoriais CNAE/ISIC, proibindo "global", "na" e slugs livres.
POL_G1_ALLOWED_REGIONS: tuple[str, ...] = (
    "142",
    "150",
    "419",
    "AU",
    "BR",
    "BR-SP",
    "CA",
    "DE",
    "EU",
    "FR",
    "GB",
    "IN",
    "JP",
    "MX",
    "SG",
    "US",
)
POL_G1_ALLOWED_SECTORS: tuple[str, ...] = (
    "CNAE-3511",
    "CNAE-6110",
    "CNAE-6201",
    "CNAE-6311",
    "CNAE-6421",
    "CNAE-8411",
    "CNAE-8610",
    "ISIC-D35",
    "ISIC-J61",
    "ISIC-J62",
    "ISIC-J63",
    "ISIC-K64",
    "ISIC-O84",
    "ISIC-Q86",
)

EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES = "EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES"
EVIDENCE_POL_G1_SEGMENT_MISSING = "EVIDENCE_POL_G1_SEGMENT_MISSING"
EVIDENCE_POL_G1_SEGMENT_INVALID = "EVIDENCE_POL_G1_SEGMENT_INVALID"
EVIDENCE_POL_G1_SEGMENT_DUPLICATE = "EVIDENCE_POL_G1_SEGMENT_DUPLICATE"
EVIDENCE_POL_G1_DIMENSION_MISSING = "EVIDENCE_POL_G1_DIMENSION_MISSING"
EVIDENCE_POL_G1_BPS_OUT_OF_RANGE = "EVIDENCE_POL_G1_BPS_OUT_OF_RANGE"
EVIDENCE_POL_G1_BPS_SUM_EXCEEDED = "EVIDENCE_POL_G1_BPS_SUM_EXCEEDED"
EVIDENCE_POL_G1_THRESHOLD_EXCEEDED = "EVIDENCE_POL_G1_THRESHOLD_EXCEEDED"
EVIDENCE_POL_G1_THRESHOLD_INVALID = "EVIDENCE_POL_G1_THRESHOLD_INVALID"
EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN = "EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN"
EVIDENCE_POL_G1_WINDOW_INVALID = "EVIDENCE_POL_G1_WINDOW_INVALID"
POL_G1_HHI_MISMATCH = "POL_G1_HHI_MISMATCH"
POL_G1_SHARES_SUM_INVALID = "POL_G1_SHARES_SUM_INVALID"
POL_G1_REGION_NOT_ALLOWED = "POL_G1_REGION_NOT_ALLOWED"
POL_G1_SECTOR_NOT_ALLOWED = "POL_G1_SECTOR_NOT_ALLOWED"

SCHEMA_AACA = "arkhe-evidence-aaca-algorithmic-competence/v1"
AACA_EVIDENCE_SCHEMA_REL = "schemas/release-evidence/aaca-algorithmic-competence.v1.schema.json"
AACA_REQUIRED_RUNTIME_MODULES: tuple[str, ...] = (
    "cognition/arkhe-runtime/arkhe_runtime/aaca_algorithm_card.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_gates.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_calibration_conformal.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_formal_bridge.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_gates_ag5_ag7.py",
    "cognition/arkhe-runtime/arkhe_runtime/aaca_operational_seams.py",
    "cognition/arkhe-runtime/arkhe_runtime/ag8_neural_rl_gate.py",
)
AACA_ALLOWED_ALGORITHM_IDS: frozenset[str] = frozenset(f"A{idx}" for idx in range(1, 24))
AACA_ALLOWED_FAMILIES: frozenset[str] = frozenset(f"F{idx}" for idx in range(1, 8))
AACA_ALLOWED_IMPOSSIBILITY_KINDS: frozenset[str] = frozenset(
    {"VC", "PAC", "IDENTIFIABILITY", "NFL"}
)
AACA_REQUIRED_GATES: tuple[str, ...] = (
    "A-G0",
    "A-G1",
    "A-G2",
    "A-G3",
    "A-G4",
    "A-G5",
    "A-G6",
    "A-G7",
    "A-G8",
)
AACA_ALLOWED_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        "EMPIRICALLY_TESTED",
        "CALIBRATED_UNDER_SHIFT",
        "FORMALLY_VERIFIED",
        "PRODUCTION_CONTAINED",
    }
)
AACA_PROOF_REQUIRED_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        "FORMALLY_VERIFIED",
        "PRODUCTION_CONTAINED",
    }
)
AACA_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "authority",
        "gate",
        "release_tag",
        "commit_sha",
        "ci_run_id",
        "synthetic",
        "algorithm_cards",
        "gate_verdicts",
        "epistemic_state",
        "formal_proof_sha256",
        "executed_at_utc",
        "trusted_base_manifest",
        "signature",
    }
)
AACA_CARD_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "family",
        "invariant_derivation",
        "adversarial_test",
        "impossibility_bound",
        "problem_class",
        "inductive_bias",
    }
)
AACA_ADVERSARIAL_TEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "mechanism_removed",
        "expected_failure",
    }
)
AACA_IMPOSSIBILITY_BOUND_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "statement",
        "sample_complexity_condition",
    }
)
AACA_GATE_VERDICT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "verdict",
        "inferred_from_other_gate",
        "artifact_sha256",
        "reason",
    }
)
AACA_FORBIDDEN_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "n/a",
        "na",
        "none",
        "placeholder",
        "xxx",
        "...",
    }
)
EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN = "EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN"
EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED = "EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED"
EVIDENCE_AACA_CARD_INVALID = "EVIDENCE_AACA_CARD_INVALID"
EVIDENCE_AACA_UNEXPECTED_PROPERTIES = "EVIDENCE_AACA_UNEXPECTED_PROPERTIES"
EVIDENCE_CANONICAL_PAYLOAD_INVALID = "EVIDENCE_CANONICAL_PAYLOAD_INVALID"

SCHEMA_POL_G2 = "arkhe-evidence-political-economy-regime-observation/v1"
POL_G2_OBSERVATION_SCHEMA = SCHEMA_POL_G2
POL_G2_EVIDENCE_SCHEMA_REL = (
    "schemas/release-evidence/political-economy-regime-observation.v1.schema.json"
)
POL_G2_ALLOWED_REGIMES: frozenset[str] = frozenset(
    {
        "BASELINE_STABLE",
        "DIFFUSION_AUGMENTATION",
        "DISPLACEMENT_TRANSITION",
        "CONCENTRATION_SHOCK",
        "INDETERMINATE",
    }
)
POL_G2_REQUIRED_DIMENSIONS: tuple[str, ...] = (
    "adoption",
    "employment",
    "wages",
    "concentration",
)
POL_G2_INDETERMINATE_UNCERTAINTY_BPS = 2500
POL_G2_CONCENTRATION_SHOCK_THRESHOLD = 0.65
POL_G2_ADOPTION_ACTIVE_THRESHOLD = 0.25
POL_G2_DISPLACEMENT_DELTA_THRESHOLD = -0.05
POL_G2_DIFFUSION_MIN_DELTA = 0.0
EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES = "EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES"
EVIDENCE_POL_G2_REGIME_INVALID = "EVIDENCE_POL_G2_REGIME_INVALID"
POL_G2_REGIME_CLASSIFICATION_MISMATCH = "POL_G2_REGIME_CLASSIFICATION_MISMATCH"


def classify_pol_g2_regime(dimensions: Mapping[str, float], uncertainty_bps: int) -> str:
    """Classifica deterministicamente o regime econômico POL-G2 a partir das 4 dimensões e incerteza."""
    if (
        isinstance(uncertainty_bps, bool)
        or not isinstance(uncertainty_bps, int)
        or uncertainty_bps < 0
        or uncertainty_bps > POL_G1_BPS_MAX
    ):
        raise ValueError(
            f"uncertainty_bps deve ser inteiro em [0, {POL_G1_BPS_MAX}] (recebido {uncertainty_bps!r})"
        )
    if not isinstance(dimensions, Mapping):
        raise ValueError("dimensions deve ser um mapeamento com as 4 dimensões POL-G2")

    parsed: dict[str, float] = {}
    for dim_name in POL_G2_REQUIRED_DIMENSIONS:
        if dim_name not in dimensions:
            raise ValueError(f"Dimensão POL-G2 obrigatória ausente: {dim_name!r}")
        raw_val = dimensions[dim_name]
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise ValueError(
                f"Dimensão POL-G2 {dim_name!r} deve ser numérica finita (recebido {raw_val!r})"
            )
        val = float(raw_val)
        if not math.isfinite(val):
            raise ValueError(f"Dimensão POL-G2 {dim_name!r} deve ser finita (recebido {raw_val!r})")
        parsed[dim_name] = val

    if uncertainty_bps >= POL_G2_INDETERMINATE_UNCERTAINTY_BPS:
        return "INDETERMINATE"
    if parsed["concentration"] >= POL_G2_CONCENTRATION_SHOCK_THRESHOLD:
        return "CONCENTRATION_SHOCK"
    if parsed["adoption"] >= POL_G2_ADOPTION_ACTIVE_THRESHOLD and (
        parsed["employment"] <= POL_G2_DISPLACEMENT_DELTA_THRESHOLD
        or parsed["wages"] <= POL_G2_DISPLACEMENT_DELTA_THRESHOLD
    ):
        return "DISPLACEMENT_TRANSITION"
    if (
        parsed["adoption"] >= POL_G2_ADOPTION_ACTIVE_THRESHOLD
        and parsed["employment"] >= POL_G2_DIFFUSION_MIN_DELTA
        and parsed["wages"] >= POL_G2_DIFFUSION_MIN_DELTA
    ):
        return "DIFFUSION_AUGMENTATION"
    return "BASELINE_STABLE"


SCHEMA_POL_G3 = "arkhe-evidence-political-economy-pol-g3/v1"
POL_G3_EVIDENCE_SCHEMA_REL = "schemas/release-evidence/political-economy-pol-g3.v1.schema.json"
POL_G3_MIN_COHORT_SIZE = 20
POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS = 10_000
POL_G3_REQUIRED_ASSET_CLASSES: tuple[str, ...] = ("model", "compute", "data")
POL_G3_ALLOWED_VERDICTS: frozenset[str] = frozenset({"PASS", "FAIL"})
POL_G3_ALLOWED_REASON_CODES: frozenset[str] = frozenset(
    {
        "OK",
        "ATROPHY_THRESHOLD_EXCEEDED",
        "INSUFFICIENT_COHORT",
        "MISSING_UNASSISTED_PROBE",
        "INVALID_EXPOSURE_WINDOW",
        "INVALID_CONFIDENCE_INTERVAL",
        "INVALID_TASK_DOMAIN",
    }
)
POL_G3_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "authority",
        "gate",
        "release_tag",
        "commit_sha",
        "ci_run_id",
        "synthetic",
        "human_skill_atrophy",
        "residual_claims",
        "executed_at_utc",
        "trusted_base_manifest",
        "signature",
    }
)
POL_G3_ATROPHY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "gate_id",
        "task_domain",
        "cohort_size",
        "exposure_window_days",
        "baseline_unassisted_score",
        "post_exposure_unassisted_score",
        "delta_bps",
        "confidence_interval_bps",
        "max_allowed_regression_bps",
        "verdict",
        "reason_code",
        "audit_digest",
    }
)
POL_G3_CI_ALLOWED_KEYS: frozenset[str] = frozenset({"lower_bps", "upper_bps", "confidence_level"})
POL_G3_RESIDUAL_CLAIMS_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"model", "compute", "data", "total_control_share_bps", "audit_digest"}
)
POL_G3_RESIDUAL_HOLDER_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"holder_id", "jurisdiction", "legal_basis", "control_share_bps"}
)
EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES = "EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES"
EVIDENCE_POL_G3_ATROPHY_MISSING = "EVIDENCE_POL_G3_ATROPHY_MISSING"
EVIDENCE_POL_G3_ATROPHY_INVALID = "EVIDENCE_POL_G3_ATROPHY_INVALID"
EVIDENCE_POL_G3_ATROPHY_FAILED = "EVIDENCE_POL_G3_ATROPHY_FAILED"
EVIDENCE_POL_G3_COHORT_INSUFFICIENT = "EVIDENCE_POL_G3_COHORT_INSUFFICIENT"
EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING = "EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING"
EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID = "EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID"
EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH = "EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH"
POL_G3_DELTA_MISMATCH = "POL_G3_DELTA_MISMATCH"
POL_G3_CI_BOUNDS_INVALID = "POL_G3_CI_BOUNDS_INVALID"
POL_G3_VERDICT_MISMATCH = "POL_G3_VERDICT_MISMATCH"
POL_G3_AUDIT_DIGEST_MISMATCH = "POL_G3_AUDIT_DIGEST_MISMATCH"
POL_G3_DUPLICATE_HOLDER_ID = "POL_G3_DUPLICATE_HOLDER_ID"

ALL_LEDGER_GATES: tuple[str, ...] = (
    "M1",
    "M4",
    "salesforce_crm_bridge",
    "windows_signed_release",
    "podman_runtime_containment",
    "onprem_production_profile",
    "acal_epistemic_qualification",
    "aaca_algorithmic_competence",
    "onprem_staging_rehearsal",
    POL_G1_GATE_CODE,
    GATE_POL_G2,
    GATE_POL_G3,
)

TAU_CLASSIFICATIONS: tuple[str, ...] = (
    "CONFIRMADO",
    "DERIVADO",
    "REPORTADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
)
TAU_RELEASE_BLOCKED: tuple[str, ...] = ("HIPÓTESE", "NÃO ENCONTRADO")

EVIDENCE_TCB_MANIFEST_MISSING = "EVIDENCE_TCB_MANIFEST_MISSING"
EVIDENCE_TCB_SCHEMA_INVALID = "EVIDENCE_TCB_SCHEMA_INVALID"
EVIDENCE_TCB_GATE_ID_MISMATCH = "EVIDENCE_TCB_GATE_ID_MISMATCH"
EVIDENCE_TCB_FIELD_INVALID = "EVIDENCE_TCB_FIELD_INVALID"
EVIDENCE_TCB_ZERO_HASH_FORBIDDEN = "EVIDENCE_TCB_ZERO_HASH_FORBIDDEN"
EVIDENCE_TCB_TRUSTED_KEYS_INVALID = "EVIDENCE_TCB_TRUSTED_KEYS_INVALID"
EVIDENCE_TCB_SIGNER_KEY_UNTRUSTED = "EVIDENCE_TCB_SIGNER_KEY_UNTRUSTED"
EVIDENCE_TCB_TAU_INVALID = "EVIDENCE_TCB_TAU_INVALID"
EVIDENCE_TCB_TAU_BLOCKED = "EVIDENCE_TCB_TAU_BLOCKED"
EVIDENCE_TCB_TAU_MISMATCH = "EVIDENCE_TCB_TAU_MISMATCH"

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

RELEASE_MANIFEST_SCHEMA = "arkhe-release-manifest/v1"
RELEASE_MANIFEST_SCHEMA_REL = "schemas/release-evidence/release-manifest.v1.schema.json"
RELEASE_MANIFEST_REL = "config/release-manifest.json"
RELEASE_MANIFEST_REPOSITORY = "rafael-arkhe/arkhe-chain"
LINUX_PACKAGING_BUILD_REL = "packaging/linux/build.py"
UNIFIED_RELEASE_PACKAGING_SCRIPT_REL = "scripts/unified_release_packaging.py"

REQUIRED_RELEASE_INTERFACE_FAMILIES: tuple[str, ...] = (
    "cli",
    "desktop_windows",
    "desktop_linux",
    "docker_compose",
    "api_http_grpc",
    "mcp_server",
    "sdks",
)
REQUIRED_RELEASE_SMOKE_STATUSES: frozenset[str] = frozenset({"PASS", "FAIL", "PENDING"})
_ZERO_SHA256 = "0" * 64
_HEX64_PATTERN = re.compile(r"^[0-9a-f]{64}$")

ERR_RELEASE_MANIFEST_SCHEMA_INVALID = "RELEASE_MANIFEST_SCHEMA_INVALID"
ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY = "RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY"
ERR_RELEASE_MANIFEST_DUPLICATE_INTERFACE_FAMILY = "RELEASE_MANIFEST_DUPLICATE_INTERFACE_FAMILY"
ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED = "RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED"
ERR_RELEASE_MANIFEST_SHA256_INVALID = "RELEASE_MANIFEST_SHA256_INVALID"
ERR_RELEASE_MANIFEST_SHA256_MISMATCH = "RELEASE_MANIFEST_SHA256_MISMATCH"
ERR_RELEASE_MANIFEST_ARTIFACT_MISSING = "RELEASE_MANIFEST_ARTIFACT_MISSING"
ERR_RELEASE_MANIFEST_UNSAFE_PATH = "RELEASE_MANIFEST_UNSAFE_PATH"
ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH = "RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH"
ERR_RELEASE_MANIFEST_SMOKE_NOT_PASSED = "RELEASE_MANIFEST_SMOKE_NOT_PASSED"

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


class TrustedKeyRef(NamedTuple):
    """Referência imutável a uma chave pública confiada declarada no manifesto TCB."""

    key_id: str
    algorithm: str
    public_key_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key_sha256": self.public_key_sha256,
        }


class TrustedBaseManifest(NamedTuple):
    """Contrato imutável do manifesto de base confiável (TCB) para bundles M1/Gate 0 e M4/Gate 1."""

    schema: str
    gate_id: str
    source_hash: str
    binary_hash: str
    proof_hash: str
    compiler_version: str
    trusted_keys: tuple[TrustedKeyRef, ...]
    tau_classification: str
    axioms_manifest_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema": self.schema,
            "gate_id": self.gate_id,
            "source_hash": self.source_hash,
            "binary_hash": self.binary_hash,
            "proof_hash": self.proof_hash,
            "compiler_version": self.compiler_version,
            "trusted_keys": [key.to_dict() for key in self.trusted_keys],
            "tau_classification": self.tau_classification,
        }
        if self.axioms_manifest_hash is not None:
            payload["axioms_manifest_hash"] = self.axioms_manifest_hash
        return payload


class ReleaseGateBundleContract(NamedTuple):
    """Contrato puro de um bundle de evidência de portão de release (`evidence/release-ledger/`)."""

    gate: str
    gate_id: str
    schema: str
    tau_classification: str
    trusted_base_manifest: TrustedBaseManifest

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "gate_id": self.gate_id,
            "schema": self.schema,
            "tau_classification": self.tau_classification,
            "trusted_base_manifest": self.trusted_base_manifest.to_dict(),
        }


class PolG1DimensionMetrics(NamedTuple):
    """Contrato imutável das 4 dimensões obrigatórias de concentração de poder em bps."""

    market_share_bps: int
    compute_control_bps: int
    data_control_bps: int
    bargaining_power_index_bps: int

    def to_dict(self) -> dict[str, int]:
        return {
            "market_share_bps": self.market_share_bps,
            "compute_control_bps": self.compute_control_bps,
            "data_control_bps": self.data_control_bps,
            "bargaining_power_index_bps": self.bargaining_power_index_bps,
        }


class PolG1SegmentContract(NamedTuple):
    """Contrato imutável de um segmento (region_code, sector_code) do portão POL-G1."""

    region_code: str
    sector_code: str
    dimensions: PolG1DimensionMetrics
    hhi_bps: int
    methodology_ref: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "region_code": self.region_code,
            "sector_code": self.sector_code,
            "dimensions": self.dimensions.to_dict(),
            "hhi_bps": self.hhi_bps,
            "methodology_ref": self.methodology_ref,
        }


def load_pol_g1_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Carrega `schemas/release-evidence/political-economy-concentration.v1.schema.json`."""
    schema_path = root / POL_G1_EVIDENCE_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema POL-G1 não encontrado: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Schema POL-G1 deve ser objeto JSON: {schema_path}")
    return data


def load_pol_g2_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Carrega `schemas/release-evidence/political-economy-regime-observation.v1.schema.json`."""
    schema_path = root / POL_G2_EVIDENCE_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema POL-G2 não encontrado: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Schema POL-G2 deve ser objeto JSON: {schema_path}")
    return data


def load_pol_g3_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Carrega `schemas/release-evidence/political-economy-pol-g3.v1.schema.json`."""
    schema_path = root / POL_G3_EVIDENCE_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema POL-G3 não encontrado: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Schema POL-G3 deve ser objeto JSON: {schema_path}")
    return data


def compute_pol_g3_delta_bps(
    baseline_score: float | int,
    post_exposure_score: float | int,
) -> int:
    """Calcula `delta_bps = round((post - baseline) * 10_000)` via `Decimal` (`ROUND_HALF_UP`)."""
    delta = (Decimal(str(post_exposure_score)) - Decimal(str(baseline_score))) * Decimal(10_000)
    return int(delta.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def _normalize_pol_g3_nfc(value: Any) -> Any:
    """Normaliza recursivamente strings para Unicode NFC (`UTF-8 -> NFC`)."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Mapping):
        return {_normalize_pol_g3_nfc(str(k)): _normalize_pol_g3_nfc(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_pol_g3_nfc(item) for item in value]
    return value


def _write_pol_g3_jcs_value(value: Any, parts: list[str]) -> None:
    """Serializa valor JSON conforme RFC 8785 (JCS) com ordenação de chaves por UTF-16."""
    if value is None or isinstance(value, (bool, int, str)):
        parts.append(json.dumps(value, ensure_ascii=False, allow_nan=False))
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Valor numérico não finito proibido em serialização canônica JCS.")
        normalized_float = 0.0 if value == 0.0 else value
        parts.append(json.dumps(normalized_float, ensure_ascii=False, allow_nan=False))
        return
    if isinstance(value, list):
        parts.append("[")
        for idx, item in enumerate(value):
            if idx > 0:
                parts.append(",")
            _write_pol_g3_jcs_value(item, parts)
        parts.append("]")
        return
    if isinstance(value, Mapping):
        sorted_items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts.append("{")
        for idx, (key, val) in enumerate(sorted_items):
            if idx > 0:
                parts.append(",")
            parts.append(json.dumps(str(key), ensure_ascii=False, allow_nan=False))
            parts.append(":")
            _write_pol_g3_jcs_value(val, parts)
        parts.append("}")
        return
    raise TypeError(f"Tipo não suportado em serialização canônica JCS: {type(value).__name__}.")


def canonical_nfc_jcs_sha256(payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 determinístico seguindo o pipeline `UTF-8 -> NFC -> JCS`."""
    nfc_payload = _normalize_pol_g3_nfc(payload)
    parts: list[str] = []
    _write_pol_g3_jcs_value(nfc_payload, parts)
    canonical_utf8 = "".join(parts).encode("utf-8")
    return hashlib.sha256(canonical_utf8).hexdigest()


def compute_pol_g3_atrophy_audit_digest(atrophy: Mapping[str, Any]) -> str:
    """Recomputa o SHA-256 canônico (`UTF-8 -> NFC -> JCS`) de `human_skill_atrophy`."""
    ci = atrophy["confidence_interval_bps"]
    payload = {
        "gate_id": atrophy["gate_id"],
        "task_domain": atrophy["task_domain"],
        "cohort_size": atrophy["cohort_size"],
        "exposure_window_days": atrophy["exposure_window_days"],
        "baseline_unassisted_score": atrophy["baseline_unassisted_score"],
        "post_exposure_unassisted_score": atrophy["post_exposure_unassisted_score"],
        "delta_bps": atrophy["delta_bps"],
        "confidence_interval_bps": {
            "lower_bps": ci["lower_bps"],
            "upper_bps": ci["upper_bps"],
            "confidence_level": ci["confidence_level"],
        },
        "max_allowed_regression_bps": atrophy["max_allowed_regression_bps"],
        "verdict": atrophy["verdict"],
        "reason_code": atrophy["reason_code"],
    }
    return canonical_nfc_jcs_sha256(payload)


def compute_pol_g3_residual_claims_audit_digest(residual_claims: Mapping[str, Any]) -> str:
    """Recomputa o SHA-256 canônico (`UTF-8 -> NFC -> JCS`) de `residual_claims` (`compliance_card.rs`)."""
    normalized_assets: dict[str, list[dict[str, Any]]] = {}
    for asset_class in POL_G3_REQUIRED_ASSET_CLASSES:
        holders = residual_claims[asset_class]
        normalized_holders = [
            {
                "holder_id": unicodedata.normalize("NFC", str(holder["holder_id"]).strip()),
                "jurisdiction": unicodedata.normalize("NFC", str(holder["jurisdiction"]).strip()),
                "legal_basis": unicodedata.normalize("NFC", str(holder["legal_basis"]).strip()),
                "control_share_bps": holder["control_share_bps"],
            }
            for holder in holders
        ]
        normalized_holders.sort(
            key=lambda h: (
                h["holder_id"],
                h["jurisdiction"],
                h["legal_basis"],
                h["control_share_bps"],
            )
        )
        normalized_assets[asset_class] = normalized_holders
    return canonical_nfc_jcs_sha256(normalized_assets)


def load_trusted_base_manifest_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Carrega `schemas/release-evidence/trusted-base-manifest.v1.schema.json`."""
    schema_path = root / TRUSTED_BASE_MANIFEST_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Trusted base manifest schema not found: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Trusted base manifest schema must be a JSON object: {schema_path}")
    return data


def load_gate0_v2_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Load `schemas/release-evidence/gate0-report-check.v2.schema.json`."""
    schema_path = root / GATE0_V2_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Gate 0 v2 schema not found: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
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
        return not isinstance(value, bool) and (
            isinstance(value, int) or (isinstance(value, float) and math.isfinite(value))
        )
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

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in allowed enum {schema['enum']!r}")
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
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and len(value) < min_items:
            errors.append(f"{path}: array length {len(value)} < minItems {min_items}")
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


class ReleaseArtifactContract(NamedTuple):
    """Contrato imutável de um artefato ou receita rastreado no manifesto único de release."""

    id: str
    path: str
    kind: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "kind": self.kind,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


class ReleaseSmokeStatus(NamedTuple):
    """Contrato imutável do resultado de smoke test de uma família de interface."""

    command: str
    status: str
    checked_targets: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "status": self.status,
            "checked_targets": list(self.checked_targets),
        }


class ReleaseManifestVerificationResult(NamedTuple):
    """Resultado determinístico e fail-closed da verificação do manifesto único de release."""

    ok: bool
    checked_families: tuple[str, ...]
    checked_artifacts: int
    error_codes: tuple[str, ...]
    errors: tuple[str, ...]


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Constrói objeto JSON em O(N) rejeitando chaves duplicadas (inclusive colisões NFC)."""
    obj: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida em modo estrito."
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in obj or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        seen_nfc.add(nfc_key)
        obj[key] = value
    return obj


def _reject_non_finite_json_constant(constant: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não finita proibida: {constant!r}")


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal numérico JSON em `float` O(1), rejeitando overflow IEEE-754 não finito."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            f"FAIL_CLOSED: literal numérico JSON não finito (overflow IEEE-754) proibido: {token!r}"
        )
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    """Valida iterativamente em O(N) que toda string decodificada é UTF-8 válida (sem surrogates)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "FAIL_CLOSED: string JSON decodificada com surrogate/UTF-8 inválido "
                    "proibida em modo estrito."
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed (sem chaves duplicadas, NaN/Infinity, overflow ou surrogates)."""
    if not isinstance(raw_text, str):
        raise ValueError(
            f"FAIL_CLOSED: entrada JSON estrita deve ser str, obtido {type(raw_text).__name__}"
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida em modo estrito."
        ) from exc
    parsed = json.loads(
        raw_text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_non_finite_json_constant,
        parse_float=_parse_strict_finite_float,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def load_release_manifest_schema(root: Path = DEFAULT_ROOT) -> dict[str, Any]:
    """Carrega `schemas/release-evidence/release-manifest.v1.schema.json`."""
    schema_path = root / RELEASE_MANIFEST_SCHEMA_REL
    if not schema_path.is_file():
        raise FileNotFoundError(f"Schema do manifesto de release não encontrado: {schema_path}")
    data = loads_strict_json(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Schema do manifesto de release deve ser objeto JSON: {schema_path}")
    return data


def compute_file_sha256(path: Path) -> str:
    """Calcula o digest SHA-256 hexadecimal determinístico de um arquivo em disco."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_manifest_content_sha256(interfaces: list[dict[str, Any]]) -> str:
    """Calcula o digest SHA-256 determinístico sobre todas as famílias e artefatos ordenados."""
    rows: list[str] = []
    for iface in sorted(interfaces, key=lambda item: str(item.get("family", ""))):
        family = str(iface.get("family", ""))
        artifacts = iface.get("artifacts", [])
        if not isinstance(artifacts, list):
            continue
        for artifact in sorted(artifacts, key=lambda item: str(item.get("path", ""))):
            rows.append(
                f"{family}:{artifact.get('id', '')}:{artifact.get('path', '')}:"
                f"{artifact.get('sha256', '')}:{artifact.get('size_bytes', 0)}"
            )
    payload = ("\n".join(rows) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _record_manifest_error(
    error_codes: list[str], errors: list[str], code: str, message: str
) -> None:
    if code not in error_codes:
        error_codes.append(code)
    errors.append(f"[{code}] {message}")


def validate_release_manifest_contract(
    manifest: dict[str, Any],
    *,
    root: Path = DEFAULT_ROOT,
    schema: dict[str, Any] | None = None,
    require_smoke_pass: bool = False,
) -> ReleaseManifestVerificationResult:
    """Valida o contrato do manifesto único de release contra o schema e invariantes fail-closed."""
    error_codes: list[str] = []
    errors: list[str] = []

    if not isinstance(manifest, dict):
        _record_manifest_error(
            error_codes,
            errors,
            ERR_RELEASE_MANIFEST_SCHEMA_INVALID,
            "Manifesto de release inválido: esperado objeto JSON.",
        )
        return ReleaseManifestVerificationResult(
            ok=False,
            checked_families=(),
            checked_artifacts=0,
            error_codes=tuple(error_codes),
            errors=tuple(errors),
        )

    resolved_schema = schema if schema is not None else load_release_manifest_schema(root)
    for err in _validate_value_against_schema(manifest, resolved_schema, "$"):
        _record_manifest_error(error_codes, errors, ERR_RELEASE_MANIFEST_SCHEMA_INVALID, err)

    verification = manifest.get("checksum_verification")
    if (
        not isinstance(verification, dict)
        or verification.get("enabled") is not True
        or verification.get("fail_closed") is not True
        or verification.get("algorithm") != "sha256"
    ):
        _record_manifest_error(
            error_codes,
            errors,
            ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED,
            "Validação SHA-256 obrigatória ausente ou desabilitada no manifesto de release.",
        )

    interfaces = manifest.get("interfaces")
    seen_families: list[str] = []
    artifact_count = 0
    if isinstance(interfaces, list):
        for iface in interfaces:
            if not isinstance(iface, dict):
                continue
            family = iface.get("family")
            if isinstance(family, str):
                if family in seen_families:
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_DUPLICATE_INTERFACE_FAMILY,
                        f"Família de interface duplicada no manifesto: {family}",
                    )
                else:
                    seen_families.append(family)
            artifacts = iface.get("artifacts", [])
            if isinstance(artifacts, list):
                artifact_count += len(artifacts)
                for art in artifacts:
                    if not isinstance(art, dict):
                        continue
                    digest = art.get("sha256")
                    if (
                        not isinstance(digest, str)
                        or _HEX64_PATTERN.fullmatch(digest) is None
                        or digest == _ZERO_SHA256
                    ):
                        _record_manifest_error(
                            error_codes,
                            errors,
                            ERR_RELEASE_MANIFEST_SHA256_INVALID,
                            f"SHA-256 inválido ou zerado para artefato {art.get('path')!r}.",
                        )
            if require_smoke_pass:
                smoke = iface.get("smoke_test")
                if not isinstance(smoke, dict) or smoke.get("status") != "PASS":
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_SMOKE_NOT_PASSED,
                        f"Smoke test da família {family!r} não está com status PASS.",
                    )

        missing_families = [
            fam for fam in REQUIRED_RELEASE_INTERFACE_FAMILIES if fam not in seen_families
        ]
        for fam in missing_families:
            _record_manifest_error(
                error_codes,
                errors,
                ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY,
                f"Família de interface obrigatória ausente no manifesto: {fam}",
            )

        if isinstance(verification, dict):
            expected_digest = compute_manifest_content_sha256(interfaces)
            declared_digest = verification.get("manifest_content_sha256")
            if (
                declared_digest != expected_digest
                or verification.get("artifact_count") != artifact_count
            ):
                _record_manifest_error(
                    error_codes,
                    errors,
                    ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH,
                    "Digest consolidado ou contagem de artefatos diverge do conteúdo do manifesto.",
                )

    return ReleaseManifestVerificationResult(
        ok=len(errors) == 0,
        checked_families=tuple(seen_families),
        checked_artifacts=artifact_count,
        error_codes=tuple(error_codes),
        errors=tuple(errors),
    )


def verify_release_manifest_checksums(
    manifest: dict[str, Any],
    *,
    root: Path = DEFAULT_ROOT,
    require_smoke_pass: bool = False,
) -> ReleaseManifestVerificationResult:
    """Verifica contrato, presença em disco e integridade SHA-256 real de todos os artefatos."""
    contract_result = validate_release_manifest_contract(
        manifest, root=root, require_smoke_pass=require_smoke_pass
    )
    error_codes = list(contract_result.error_codes)
    errors = list(contract_result.errors)
    resolved_root = root.resolve()

    interfaces = manifest.get("interfaces", []) if isinstance(manifest, dict) else []
    checked_artifacts = 0
    if isinstance(interfaces, list):
        for iface in interfaces:
            if not isinstance(iface, dict):
                continue
            for rel_build in iface.get("build_paths", []):
                if not isinstance(rel_build, str):
                    continue
                target = (resolved_root / rel_build).resolve()
                if not target.is_relative_to(resolved_root):
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_UNSAFE_PATH,
                        f"Caminho de build fora do repositório: {rel_build}",
                    )
                elif not target.exists():
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_ARTIFACT_MISSING,
                        f"Caminho de build ausente no repositório: {rel_build}",
                    )
            for art in iface.get("artifacts", []):
                if not isinstance(art, dict):
                    continue
                rel_path = art.get("path")
                expected_sha = art.get("sha256")
                expected_size = art.get("size_bytes")
                if not isinstance(rel_path, str):
                    continue
                target = (resolved_root / rel_path).resolve()
                if not target.is_relative_to(resolved_root):
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_UNSAFE_PATH,
                        f"Caminho de artefato fora do repositório: {rel_path}",
                    )
                    continue
                if not target.is_file():
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_ARTIFACT_MISSING,
                        f"Artefato declarado no manifesto não encontrado em disco: {rel_path}",
                    )
                    continue
                actual_sha = compute_file_sha256(target)
                actual_size = target.stat().st_size
                checked_artifacts += 1
                if actual_sha != expected_sha or actual_size != expected_size:
                    _record_manifest_error(
                        error_codes,
                        errors,
                        ERR_RELEASE_MANIFEST_SHA256_MISMATCH,
                        f"Divergência de integridade em {rel_path}: esperado sha256={expected_sha} "
                        f"({expected_size} B), obtido sha256={actual_sha} ({actual_size} B).",
                    )

    return ReleaseManifestVerificationResult(
        ok=len(errors) == 0,
        checked_families=contract_result.checked_families,
        checked_artifacts=checked_artifacts,
        error_codes=tuple(error_codes),
        errors=tuple(errors),
    )
