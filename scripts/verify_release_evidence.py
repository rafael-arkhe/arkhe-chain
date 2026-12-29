#!/usr/bin/env python3
"""Offline verifier for signed release evidence bundles and release-train gates.

Validates versioned JSON evidence bundles against:
- schemas/release-evidence/m1-third-party-audit.v1.schema.json
- schemas/release-evidence/m4-commercial-payment.v1.schema.json
- schemas/release-evidence/salesforce-sandbox-run.v1.schema.json
- schemas/release-evidence/onprem-rehearsals.v1.schema.json
- schemas/release-evidence/windows-signed-release.v1.schema.json
- schemas/release-evidence/podman-containment.v1.schema.json
- schemas/release-evidence/acal-epistemic-qualification.v1.schema.json
- schemas/release-evidence/aaca-algorithmic-competence.v1.schema.json
- schemas/release-evidence/political-economy-regime-observation.v1.schema.json
- schemas/release-evidence/political-economy-pol-g3.v1.schema.json
- schemas/release-evidence/signature-envelope.v1.schema.json

Operates 100% offline using Python standard library only (no DATABASE_URL, no private keys).
Enforces strict independence checks (rejects rafael-arkhe self-audits, gate0-lab fixtures,
draft invoices, synthetic payloads, and placeholders).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import sys
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlparse

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from release_governance_contract import (  # noqa: E402
    AACA_ADVERSARIAL_TEST_ALLOWED_KEYS,
    AACA_ALLOWED_ALGORITHM_IDS,
    AACA_ALLOWED_EPISTEMIC_STATES,
    AACA_ALLOWED_FAMILIES,
    AACA_ALLOWED_IMPOSSIBILITY_KINDS,
    AACA_BUNDLE_ALLOWED_KEYS,
    AACA_CARD_ALLOWED_KEYS,
    AACA_FORBIDDEN_PLACEHOLDERS,
    AACA_GATE_VERDICT_ALLOWED_KEYS,
    AACA_IMPOSSIBILITY_BOUND_ALLOWED_KEYS,
    AACA_PROOF_REQUIRED_EPISTEMIC_STATES,
    AACA_REQUIRED_GATES,
    ALLOWED_TCB_GATE_IDS,
    EVIDENCE_AACA_CARD_INVALID,
    EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED,
    EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN,
    EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
    EVIDENCE_CANONICAL_PAYLOAD_INVALID,
    EVIDENCE_POL_G1_BPS_OUT_OF_RANGE,
    EVIDENCE_POL_G1_BPS_SUM_EXCEEDED,
    EVIDENCE_POL_G1_DIMENSION_MISSING,
    EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN,
    EVIDENCE_POL_G1_SEGMENT_DUPLICATE,
    EVIDENCE_POL_G1_SEGMENT_INVALID,
    EVIDENCE_POL_G1_SEGMENT_MISSING,
    EVIDENCE_POL_G1_THRESHOLD_EXCEEDED,
    EVIDENCE_POL_G1_THRESHOLD_INVALID,
    EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
    EVIDENCE_POL_G1_WINDOW_INVALID,
    EVIDENCE_POL_G2_REGIME_INVALID,
    EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES,
    EVIDENCE_POL_G3_ATROPHY_FAILED,
    EVIDENCE_POL_G3_ATROPHY_INVALID,
    EVIDENCE_POL_G3_ATROPHY_MISSING,
    EVIDENCE_POL_G3_COHORT_INSUFFICIENT,
    EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
    EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING,
    EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH,
    EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
    EVIDENCE_TCB_FIELD_INVALID,
    EVIDENCE_TCB_GATE_ID_MISMATCH,
    EVIDENCE_TCB_MANIFEST_MISSING,
    EVIDENCE_TCB_SCHEMA_INVALID,
    EVIDENCE_TCB_SIGNER_KEY_UNTRUSTED,
    EVIDENCE_TCB_TAU_BLOCKED,
    EVIDENCE_TCB_TAU_INVALID,
    EVIDENCE_TCB_TAU_MISMATCH,
    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
    EVIDENCE_TCB_ZERO_HASH_FORBIDDEN,
    GATE_ID_AACA,
    GATE_ID_M1,
    GATE_ID_M4,
    GATE_ID_POL_G1,
    GATE_ID_POL_G2,
    GATE_ID_POL_G3,
    GATE_POL_G2,
    GATE_POL_G3,
    POL_G1_ALLOWED_REGIONS,
    POL_G1_ALLOWED_SECTORS,
    POL_G1_BPS_MAX,
    POL_G1_BUNDLE_ALLOWED_KEYS,
    POL_G1_FORBIDDEN_UNSEGMENTED_CODES,
    POL_G1_GATE_CODE,
    POL_G1_HHI_MISMATCH,
    POL_G1_MEASUREMENT_WINDOW_ALLOWED_KEYS,
    POL_G1_REGION_CODE_PATTERN,
    POL_G1_REGION_NOT_ALLOWED,
    POL_G1_REQUIRED_DIMENSIONS,
    POL_G1_SECTOR_CODE_PATTERN,
    POL_G1_SECTOR_NOT_ALLOWED,
    POL_G1_SEGMENT_ALLOWED_KEYS,
    POL_G1_SHARES_SUM_INVALID,
    POL_G1_THRESHOLD_KEYS,
    POL_G2_ALLOWED_REGIMES,
    POL_G2_REGIME_CLASSIFICATION_MISMATCH,
    POL_G2_REQUIRED_DIMENSIONS,
    POL_G3_ALLOWED_REASON_CODES,
    POL_G3_ALLOWED_VERDICTS,
    POL_G3_ATROPHY_ALLOWED_KEYS,
    POL_G3_AUDIT_DIGEST_MISMATCH,
    POL_G3_BUNDLE_ALLOWED_KEYS,
    POL_G3_CI_ALLOWED_KEYS,
    POL_G3_CI_BOUNDS_INVALID,
    POL_G3_DELTA_MISMATCH,
    POL_G3_DUPLICATE_HOLDER_ID,
    POL_G3_MIN_COHORT_SIZE,
    POL_G3_REQUIRED_ASSET_CLASSES,
    POL_G3_RESIDUAL_CLAIMS_ALLOWED_KEYS,
    POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS,
    POL_G3_RESIDUAL_HOLDER_ALLOWED_KEYS,
    POL_G3_VERDICT_MISMATCH,
    RELEASE_GATE_ID_BY_CODE,
    SCHEMA_AACA,
    SCHEMA_POL_G1,
    SCHEMA_POL_G2,
    SCHEMA_POL_G3,
    TAU_CLASSIFICATIONS,
    TAU_RELEASE_BLOCKED,
    TRUSTED_BASE_MANIFEST_ALLOWED_KEYS,
    TRUSTED_BASE_MANIFEST_KEY,
    TRUSTED_BASE_MANIFEST_SCHEMA,
    TRUSTED_KEY_ALLOWED_ALGORITHMS,
    TRUSTED_KEY_REQUIRED_FIELDS,
    ReleaseGateBundleContract,
    TrustedBaseManifest,
    TrustedKeyRef,
    classify_pol_g2_regime,
    compute_pol_g3_atrophy_audit_digest,
    compute_pol_g3_delta_bps,
    compute_pol_g3_residual_claims_audit_digest,
)
from verify_federation_contract import (  # noqa: E402
    loads_strict_json,
    loads_strict_json_object,
    sha256_nfc_jcs_json,
)

EVALUATION_SCHEMA = "arkhe-release-train-evaluation/v1"
SIGNATURE_SCHEMA = "arkhe-evidence-signature/v1"

SCHEMA_M1 = "arkhe-evidence-m1-audit/v1"
SCHEMA_M4 = "arkhe-evidence-m4-payment/v1"
SCHEMA_SALESFORCE = "arkhe-evidence-salesforce-sandbox/v1"
SCHEMA_ONPREM = "arkhe-evidence-onprem-rehearsals/v1"
SCHEMA_WINDOWS = "arkhe-evidence-windows-release/v1"
SCHEMA_PODMAN = "arkhe-evidence-podman-containment/v1"
SCHEMA_ACAL = "arkhe-evidence-acal-epistemic-qualification/v1"
SCHEMA_POLITICAL_ECONOMY_REGIME = SCHEMA_POL_G2

PINNED_PODMAN_SECCOMP_SHA256 = "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
ACAL_BENCH_SCHEMA_VERSION = "acal-bench/v1"
ACAL_REQUIRED_PROTOCOLS = ("gwt_hot", "attention_schema")
ACAL_REQUIRED_LESION_HOOKS = (
    "lesion_metacognition",
    "lesion_broadcast",
    "lesion_attention_schema",
    "lesion_process_self_model",
)
ACAL_MIN_BASELINE_SEEDS = 20
ACAL_MAX_WELCH_P_VALUE = 0.05
ACAL_ALLOWED_TAU_LABELS = ("DERIVADO", "CONFIRMADO")

SUPPORTED_SCHEMAS = {
    SCHEMA_M1: "M1",
    SCHEMA_M4: "M4",
    SCHEMA_SALESFORCE: "salesforce_crm_bridge",
    SCHEMA_ONPREM: "onprem_production_profile",
    SCHEMA_WINDOWS: "windows_signed_release",
    SCHEMA_PODMAN: "podman_runtime_containment",
    SCHEMA_ACAL: "acal_epistemic_qualification",
    SCHEMA_AACA: "aaca_algorithmic_competence",
    SCHEMA_POL_G1: POL_G1_GATE_CODE,
    SCHEMA_POL_G2: GATE_POL_G2,
    SCHEMA_POL_G3: GATE_POL_G3,
}

TIER_TECHNICAL_PREVIEW = "technical_preview"
TIER_COMMERCIAL_GA = "commercial_ga"

TECHNICAL_PREVIEW_GATES = ("M1",)

COMMERCIAL_GA_GATES = (
    "M1",
    "M4",
    "salesforce_crm_bridge",
    "windows_signed_release",
    "podman_runtime_containment",
    "onprem_production_profile",
    "acal_epistemic_qualification",
    "aaca_algorithmic_competence",
)

ALL_LEDGER_GATES = COMMERCIAL_GA_GATES + (
    "onprem_staging_rehearsal",
    POL_G1_GATE_CODE,
    GATE_POL_G2,
    GATE_POL_G3,
)

TIER_REQUIRED_GATES: dict[str, tuple[str, ...]] = {
    TIER_TECHNICAL_PREVIEW: (
        "M1",
        "windows_signed_release",
    ),
    TIER_COMMERCIAL_GA: COMMERCIAL_GA_GATES,
}

REQUIRED_RELEASE_GATES = TIER_REQUIRED_GATES[TIER_COMMERCIAL_GA]

PODMAN_CONTRACT_REF = "config/runtime-executor-contract.json"
PODMAN_VECTORS_CATALOG_REF = "config/runtime-containment-vectors.json"
PODMAN_REQUIRED_VECTORS = 22
PODMAN_PINNED_SECCOMP_SHA256 = "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")

REQUIRED_ONPREM_REHEARSALS = (
    "ci_postgres_tests",
    "kms_custody_external_signer",
    "secret_rotation_dry_run",
    "prometheus_alert_firing",
    "postgres_restore_rehearsal",
    "meter_db_reconciliation",
)

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LEDGER_REL = "evidence/release-ledger"
DEFAULT_SLO_RULES_REL = "ops/prometheus/slo-rules.yml"
DEFAULT_RUNBOOKS_REL = "ops/runbooks"
ONPREM_PROFILE_REF = "packaging/core/deploy/ONPREM-PRODUCTION-PROFILE.md"

SLO_RULES_FILE_MISSING = "SLO_RULES_FILE_MISSING"
SLO_RUNBOOKS_ROOT_MISSING = "SLO_RUNBOOKS_ROOT_MISSING"
SLO_RULES_NO_ALERTS_FOUND = "SLO_RULES_NO_ALERTS_FOUND"
SLO_ALERT_RUNBOOK_MISSING = "SLO_ALERT_RUNBOOK_MISSING"
SLO_ALERT_RUNBOOK_INVALID_TARGET = "SLO_ALERT_RUNBOOK_INVALID_TARGET"
SLO_ALERT_RUNBOOK_NOT_FOUND = "SLO_ALERT_RUNBOOK_NOT_FOUND"
SLO_ALERT_RUNBOOK_ANCHOR_MISSING = "SLO_ALERT_RUNBOOK_ANCHOR_MISSING"

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_STRICT_LOWER_HEX: frozenset[str] = frozenset("0123456789abcdef")


def _decode_strict_lower_hex(raw: str) -> bytes:
    """Decodifica string hexadecimal estritamente minúscula, sem espaços e de comprimento par."""
    if (
        not isinstance(raw, str)
        or len(raw) == 0
        or len(raw) % 2 != 0
        or any(ch not in _STRICT_LOWER_HEX for ch in raw)
    ):
        raise ValueError("hexadecimal estrito minúsculo inválido")
    return bytes.fromhex(raw)


DIGITS_RE = re.compile(r"^[0-9]+$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
SF_ORG_ID_RE = re.compile(r"^00D[A-Za-z0-9]{12,15}$")
ARCHIVE_RE = re.compile(r"^arkhe-verify-gate0-.+\.zip$")

FORBIDDEN_INDEPENDENCE_TOKENS = (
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

ACAL_EPISTEMIC_LABELS = (
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
)
ACAL_FORBIDDEN_RELEASE_LABELS = ("HIPÓTESE", "NÃO ENCONTRADO")
FORBIDDEN_PRODUCER_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "arkhe",
    "agi_n1_copilot",
)
ALLOWED_AGI_CORE_MODULES: frozenset[str] = frozenset({"agi_core", "agi_core.receipt_kernel"})
OBSERVATIONAL_TELEMETRY_KINDS: frozenset[str] = frozenset(
    {
        "telemetry",
        "observational_telemetry",
        "observational",
        "metrics",
        "metric",
        "trace",
        "log",
        "logs",
        "self_report",
        "unattested_telemetry",
    }
)
EVIDENCE_TCB_ISOLATION_VIOLATION = "EVIDENCE_TCB_ISOLATION_VIOLATION"
EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN = "EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN"
_TELEMETRY_KIND_FIELDS: tuple[str, ...] = (
    "evidence_kind",
    "record_kind",
    "payload_kind",
    "kind",
    "source",
    "attestation_kind",
    "proof_kind",
)


def find_forbidden_producer_modules(
    loaded_modules: dict[str, Any] | None = None,
) -> tuple[str, ...]:
    """Return loaded modules that violate the independent verifier TCB boundary."""
    modules = sys.modules if loaded_modules is None else loaded_modules
    leaked: list[str] = []
    for mod in sorted(modules.keys()):
        if any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
        ):
            leaked.append(mod)
            continue
        if (mod == "agi_core" or mod.startswith("agi_core.")) and (
            mod not in ALLOWED_AGI_CORE_MODULES
        ):
            leaked.append(mod)
    return tuple(leaked)


def assert_verifier_tcb_isolated(loaded_modules: dict[str, Any] | None = None) -> None:
    """Fail closed if any producer runtime module is loaded in the verifier process."""
    leaked = find_forbidden_producer_modules(loaded_modules)
    if leaked:
        raise AssertionError(
            f"[{EVIDENCE_TCB_ISOLATION_VIOLATION}] Producer runtime modules loaded in verifier: "
            f"{list(leaked)}"
        )


def _validate_not_observational_telemetry(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> None:
    """Fail-closed barrier rejecting observational telemetry payloads masquerading as proof."""
    if bundle.get("telemetry_only") is True or bundle.get("observational_only") is True:
        _add_error(
            errors,
            EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN,
            "telemetry_only",
            "Observational telemetry payload cannot be accepted as cryptographic proof or CONFIRMADO receipt",
        )
    for field in _TELEMETRY_KIND_FIELDS:
        raw_val = bundle.get(field)
        if isinstance(raw_val, str) and raw_val.strip().lower() in OBSERVATIONAL_TELEMETRY_KINDS:
            _add_error(
                errors,
                EVIDENCE_TELEMETRY_AS_PROOF_FORBIDDEN,
                field,
                f"Observational telemetry marker {field}={raw_val!r} is forbidden as release proof",
            )


ACAL_ATTESTATION_ALLOWED_KEYS = frozenset(
    {
        "tau_floor",
        "ablation_verdict",
        "ablation_seed",
        "ablation_report_sha256",
        "epistemic_label",
        "attestation_digest",
    }
)
ACAL_MIN_TAU_FLOOR = 0.05
ZERO_SHA1 = "0" * 40
ZERO_SHA256 = "0" * 64

REQUIRED_ENVELOPE_PROVENANCE_FIELDS: tuple[str, ...] = (
    "git_commit",
    "workload_id",
    "trusted_base_manifest_sha256",
)

EVIDENCE_SIGNATURE_CRYPTO_INVALID = "EVIDENCE_SIGNATURE_CRYPTO_INVALID"
EVIDENCE_ZERO_SHA256_FORBIDDEN = "EVIDENCE_ZERO_SHA256_FORBIDDEN"
EVIDENCE_ACAL_COGNITIVE_FLAG_MISSING = "EVIDENCE_ACAL_COGNITIVE_FLAG_MISSING"
EVIDENCE_ACAL_TAU_FLOOR_INVALID = "EVIDENCE_ACAL_TAU_FLOOR_INVALID"
EVIDENCE_GIT_COMMIT_INVALID = "EVIDENCE_GIT_COMMIT_INVALID"
EVIDENCE_GIT_COMMIT_MISMATCH = "EVIDENCE_GIT_COMMIT_MISMATCH"
EVIDENCE_WORKLOAD_ID_INVALID = "EVIDENCE_WORKLOAD_ID_INVALID"
EVIDENCE_WORKLOAD_ID_MISMATCH = "EVIDENCE_WORKLOAD_ID_MISMATCH"
EVIDENCE_TRUSTED_BASE_MANIFEST_INVALID = "EVIDENCE_TRUSTED_BASE_MANIFEST_INVALID"
EVIDENCE_TRUSTED_BASE_MANIFEST_MISMATCH = "EVIDENCE_TRUSTED_BASE_MANIFEST_MISMATCH"
EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION = "EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION"
EVIDENCE_POL_G2_INSTRUMENT_INVALID = "EVIDENCE_POL_G2_INSTRUMENT_INVALID"
EVIDENCE_POL_G2_DIMENSIONS_INVALID = "EVIDENCE_POL_G2_DIMENSIONS_INVALID"
EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN = "EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN"
EVIDENCE_POL_G2_DIGEST_INVALID = "EVIDENCE_POL_G2_DIGEST_INVALID"

POL_G2_OBS_SCHEMA_VERSION = "arkhe.pol-g2.economic-regime.v1"
POL_G2_OBS_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "authority",
        "gate",
        "gate_code",
        "artifact_kind",
        "counts_as_forecast",
        "release_tag",
        "commit_sha",
        "ci_run_id",
        "synthetic",
        "observation_id",
        "regime_kind",
        "dimensions",
        "measurement_instrument",
        "source_artifact_digests",
        "observation_digest",
        "observed_at_utc",
        "executed_at_utc",
        "trusted_base_manifest",
        "signature",
    }
)
POL_G2_OBS_REQUIRED_DIMENSIONS: tuple[str, ...] = POL_G2_REQUIRED_DIMENSIONS
POL_G2_OBS_DIMENSION_BOUNDS: dict[str, tuple[float, float]] = {
    "adoption": (0.0, 1.0),
    "employment": (-1.0, 1.0),
    "wages": (-1.0, 1.0),
    "concentration": (0.0, 1.0),
}
POL_G2_OBS_INSTRUMENT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "instrument_id",
        "source_uri",
        "methodology",
        "cadence_days",
        "unit",
        "uncertainty_bps",
        "collection_window_utc",
    }
)
POL_G2_OBS_ALLOWED_REGIME_KINDS: frozenset[str] = POL_G2_ALLOWED_REGIMES
POL_G2_OBS_ALLOWED_URI_SCHEMES: frozenset[str] = frozenset({"https", "doi", "urn"})
POL_G2_OBS_FORBIDDEN_HOSTS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "127.0.0.1", "0.0.0.0"}
)
POL_G2_OBS_FORBIDDEN_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "placeholder",
        "fixture",
        "synthetic",
        "sintetic",
        "example",
        "exemplo",
        "mock",
        "dummy",
        "fake",
        "n/a",
        "none",
        "null",
        "unknown",
    }
)

HUMAN_PARITY_FLOOR_FIELDS: tuple[str, ...] = (
    "human_baseline_score",
    "candidate_score_under_rule_shift",
    "min_parity_floor",
    "jagged_frontier_worst_slice_score",
)


class SignedEnvelopeProvenance:
    """Contrato imutável de proveniência obrigatória do envelope assinado."""

    __slots__ = ("git_commit", "workload_id", "trusted_base_manifest_sha256")

    def __init__(
        self,
        *,
        git_commit: str,
        workload_id: str,
        trusted_base_manifest_sha256: str,
    ) -> None:
        object.__setattr__(self, "git_commit", git_commit)
        object.__setattr__(self, "workload_id", workload_id)
        object.__setattr__(self, "trusted_base_manifest_sha256", trusted_base_manifest_sha256)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"SignedEnvelopeProvenance is immutable (cannot set {name!r})")

    def validate(self) -> None:
        if (
            not isinstance(self.git_commit, str)
            or not HEX40_RE.match(self.git_commit)
            or self.git_commit == ZERO_SHA1
        ):
            raise ValueError(
                "git_commit deve ser um SHA-1 hexadecimal minúsculo não-nulo de 40 caracteres"
            )
        if (
            not isinstance(self.workload_id, str)
            or not HEX64_RE.match(self.workload_id)
            or self.workload_id == ZERO_SHA256
        ):
            raise ValueError(
                "workload_id deve ser um digest SHA-256 hexadecimal minúsculo não-nulo de 64 caracteres"
            )
        if (
            not isinstance(self.trusted_base_manifest_sha256, str)
            or not HEX64_RE.match(self.trusted_base_manifest_sha256)
            or self.trusted_base_manifest_sha256 == ZERO_SHA256
        ):
            raise ValueError(
                "trusted_base_manifest_sha256 deve ser um digest SHA-256 hexadecimal minúsculo não-nulo de 64 caracteres"
            )

    def to_envelope_fields(self) -> dict[str, str]:
        self.validate()
        return {
            "git_commit": self.git_commit,
            "workload_id": self.workload_id,
            "trusted_base_manifest_sha256": self.trusted_base_manifest_sha256,
        }


def validate_envelope_provenance(
    bundle: dict[str, Any],
    signature: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    expected_git_commit: str | None = None,
    expected_workload_id: str | None = None,
    expected_trusted_base_manifest_sha256: str | None = None,
) -> None:
    """Valida fail-closed o vínculo de git_commit, workload_id e trusted_base_manifest_sha256."""
    git_commit = signature.get("git_commit")
    git_commit_valid = (
        isinstance(git_commit, str) and bool(HEX40_RE.match(git_commit)) and git_commit != ZERO_SHA1
    )
    if not git_commit_valid:
        _add_error(
            errors,
            EVIDENCE_GIT_COMMIT_INVALID,
            "signature.git_commit",
            "signature.git_commit must be a non-zero 40-char lowercase hex SHA-1 digest",
        )
    else:
        for payload_field in ("commit_sha", "target_commit_sha", "git_commit"):
            payload_commit = bundle.get(payload_field)
            if isinstance(payload_commit, str) and payload_commit and payload_commit != git_commit:
                _add_error(
                    errors,
                    EVIDENCE_GIT_COMMIT_MISMATCH,
                    "signature.git_commit",
                    f"signature.git_commit ({git_commit}) does not match {payload_field} ({payload_commit})",
                )
        if expected_git_commit is not None and git_commit != expected_git_commit:
            _add_error(
                errors,
                EVIDENCE_GIT_COMMIT_MISMATCH,
                "signature.git_commit",
                f"signature.git_commit ({git_commit}) does not match expected_git_commit ({expected_git_commit})",
            )

    workload_id = signature.get("workload_id")
    if workload_id == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "signature.workload_id",
            "signature.workload_id must not be all-zero SHA-256",
        )
    workload_valid = (
        isinstance(workload_id, str)
        and bool(HEX64_RE.match(workload_id))
        and workload_id != ZERO_SHA256
    )
    if not workload_valid:
        _add_error(
            errors,
            EVIDENCE_WORKLOAD_ID_INVALID,
            "signature.workload_id",
            "signature.workload_id must be a non-zero 64-char lowercase hex SHA-256 digest",
        )
    else:
        payload_workload = bundle.get("workload_id")
        if (
            isinstance(payload_workload, str)
            and payload_workload
            and payload_workload != workload_id
        ):
            _add_error(
                errors,
                EVIDENCE_WORKLOAD_ID_MISMATCH,
                "signature.workload_id",
                f"signature.workload_id ({workload_id}) does not match payload workload_id ({payload_workload})",
            )
        if expected_workload_id is not None and workload_id != expected_workload_id:
            _add_error(
                errors,
                EVIDENCE_WORKLOAD_ID_MISMATCH,
                "signature.workload_id",
                f"signature.workload_id ({workload_id}) does not match expected_workload_id ({expected_workload_id})",
            )

    manifest_sha = signature.get("trusted_base_manifest_sha256")
    if manifest_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "signature.trusted_base_manifest_sha256",
            "signature.trusted_base_manifest_sha256 must not be all-zero SHA-256",
        )
    manifest_valid = (
        isinstance(manifest_sha, str)
        and bool(HEX64_RE.match(manifest_sha))
        and manifest_sha != ZERO_SHA256
    )
    if not manifest_valid:
        _add_error(
            errors,
            EVIDENCE_TRUSTED_BASE_MANIFEST_INVALID,
            "signature.trusted_base_manifest_sha256",
            "signature.trusted_base_manifest_sha256 must be a non-zero 64-char lowercase hex SHA-256 digest",
        )
    else:
        payload_manifest = bundle.get("trusted_base_manifest_sha256")
        if (
            isinstance(payload_manifest, str)
            and payload_manifest
            and payload_manifest != manifest_sha
        ):
            _add_error(
                errors,
                EVIDENCE_TRUSTED_BASE_MANIFEST_MISMATCH,
                "signature.trusted_base_manifest_sha256",
                f"signature.trusted_base_manifest_sha256 ({manifest_sha}) does not match payload trusted_base_manifest_sha256 ({payload_manifest})",
            )
        if (
            expected_trusted_base_manifest_sha256 is not None
            and manifest_sha != expected_trusted_base_manifest_sha256
        ):
            _add_error(
                errors,
                EVIDENCE_TRUSTED_BASE_MANIFEST_MISMATCH,
                "signature.trusted_base_manifest_sha256",
                f"signature.trusted_base_manifest_sha256 ({manifest_sha}) does not match expected_trusted_base_manifest_sha256 ({expected_trusted_base_manifest_sha256})",
            )


class ReleaseHumanParityFloor(NamedTuple):
    """Contrato de piso de paridade humana sob mudança de regra para liberação."""

    human_baseline_score: float
    candidate_score_under_rule_shift: float
    min_parity_floor: float
    jagged_frontier_worst_slice_score: float

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> ReleaseHumanParityFloor:
        """Constrói o contrato a partir de um dicionário validando a presença das chaves."""
        if not isinstance(raw, dict):
            raise TypeError("human_parity_floor deve ser um objeto JSON")
        missing = [field for field in HUMAN_PARITY_FLOOR_FIELDS if field not in raw]
        if missing:
            raise ValueError(f"Campos obrigatórios ausentes em human_parity_floor: {missing!r}")
        return cls(
            human_baseline_score=raw["human_baseline_score"],
            candidate_score_under_rule_shift=raw["candidate_score_under_rule_shift"],
            min_parity_floor=raw["min_parity_floor"],
            jagged_frontier_worst_slice_score=raw["jagged_frontier_worst_slice_score"],
        )

    def required_score(self) -> float:
        """Retorna a pontuação mínima absoluta exigida para cumprir o piso de paridade."""
        return self.human_baseline_score * self.min_parity_floor

    def rule_shift_parity_ratio(self) -> float:
        """Retorna a razão de paridade humana do candidato sob mudança de regra."""
        return self.candidate_score_under_rule_shift / self.human_baseline_score

    def worst_slice_parity_ratio(self) -> float:
        """Retorna a razão de paridade humana na pior fatia da fronteira irregular."""
        return self.jagged_frontier_worst_slice_score / self.human_baseline_score

    def to_dict(self) -> dict[str, float]:
        """Serializa o contrato em dicionário canônico."""
        return {
            "human_baseline_score": self.human_baseline_score,
            "candidate_score_under_rule_shift": self.candidate_score_under_rule_shift,
            "min_parity_floor": self.min_parity_floor,
            "jagged_frontier_worst_slice_score": self.jagged_frontier_worst_slice_score,
        }


_PARITY_FLOAT_EPSILON = 1e-12


def _is_valid_parity_number(value: Any, *, allow_zero: bool) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if not math.isfinite(value):
        return False
    if allow_zero:
        return 0.0 <= float(value) <= 1.0
    return 0.0 < float(value) <= 1.0


def _validate_human_parity_floor(
    raw_floor: ReleaseHumanParityFloor | dict[str, Any] | None,
    errors: list[dict[str, Any]],
    *,
    field_prefix: str = "human_parity_floor",
) -> dict[str, Any]:
    """Valida em modo fail-closed o piso de paridade humana sob mudança de regra."""
    initial_error_count = len(errors)
    if isinstance(raw_floor, ReleaseHumanParityFloor):
        floor_map: dict[str, Any] = raw_floor.to_dict()
    elif isinstance(raw_floor, dict):
        floor_map = raw_floor
    else:
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            field_prefix,
            "human_parity_floor ausente ou inválido; aprovação agregada isolada é bloqueada",
        )
        return {
            "ok": False,
            "status": "BLOCKED",
            "human_baseline_score": None,
            "candidate_score_under_rule_shift": None,
            "min_parity_floor": None,
            "jagged_frontier_worst_slice_score": None,
            "required_score": None,
            "rule_shift_parity_ratio": None,
            "worst_slice_parity_ratio": None,
        }

    for field in HUMAN_PARITY_FLOOR_FIELDS:
        if field not in floor_map:
            _add_error(
                errors,
                EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
                f"{field_prefix}.{field}",
                f"Campo obrigatório ausente em human_parity_floor: {field}",
            )

    baseline = floor_map.get("human_baseline_score")
    rule_shift = floor_map.get("candidate_score_under_rule_shift")
    min_floor = floor_map.get("min_parity_floor")
    worst_slice = floor_map.get("jagged_frontier_worst_slice_score")

    if "human_baseline_score" in floor_map and not _is_valid_parity_number(
        baseline, allow_zero=False
    ):
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.human_baseline_score",
            "human_baseline_score deve ser número finito em (0.0, 1.0]",
        )
    if "min_parity_floor" in floor_map and not _is_valid_parity_number(min_floor, allow_zero=False):
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.min_parity_floor",
            "min_parity_floor deve ser número finito em (0.0, 1.0]",
        )
    if "candidate_score_under_rule_shift" in floor_map and not _is_valid_parity_number(
        rule_shift, allow_zero=True
    ):
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.candidate_score_under_rule_shift",
            "candidate_score_under_rule_shift deve ser número finito em [0.0, 1.0]",
        )
    if "jagged_frontier_worst_slice_score" in floor_map and not _is_valid_parity_number(
        worst_slice, allow_zero=True
    ):
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.jagged_frontier_worst_slice_score",
            "jagged_frontier_worst_slice_score deve ser número finito em [0.0, 1.0]",
        )

    if len(errors) > initial_error_count:
        return {
            "ok": False,
            "status": "BLOCKED",
            "human_baseline_score": None,
            "candidate_score_under_rule_shift": None,
            "min_parity_floor": None,
            "jagged_frontier_worst_slice_score": None,
            "required_score": None,
            "rule_shift_parity_ratio": None,
            "worst_slice_parity_ratio": None,
        }

    floor = ReleaseHumanParityFloor(
        human_baseline_score=float(baseline),
        candidate_score_under_rule_shift=float(rule_shift),
        min_parity_floor=float(min_floor),
        jagged_frontier_worst_slice_score=float(worst_slice),
    )
    required_score = floor.required_score()
    rule_shift_ratio = floor.rule_shift_parity_ratio()
    worst_slice_ratio = floor.worst_slice_parity_ratio()

    if rule_shift_ratio + _PARITY_FLOAT_EPSILON < floor.min_parity_floor:
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.candidate_score_under_rule_shift",
            (
                "Regressão de paridade humana sob mudança de regra: "
                f"razão={rule_shift_ratio:.4f} < min_parity_floor={floor.min_parity_floor:.4f} "
                f"(candidato={floor.candidate_score_under_rule_shift:.4f}, "
                f"exigido={required_score:.4f})"
            ),
        )

    if worst_slice_ratio + _PARITY_FLOAT_EPSILON < floor.min_parity_floor:
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            f"{field_prefix}.jagged_frontier_worst_slice_score",
            (
                "Regressão na pior fatia da fronteira irregular (jagged frontier): "
                f"razão={worst_slice_ratio:.4f} < min_parity_floor={floor.min_parity_floor:.4f} "
                f"(pior_fatia={floor.jagged_frontier_worst_slice_score:.4f}, "
                f"exigido={required_score:.4f})"
            ),
        )

    ok = len(errors) == initial_error_count
    return {
        "ok": ok,
        "status": "PASS" if ok else "BLOCKED",
        "human_baseline_score": floor.human_baseline_score,
        "candidate_score_under_rule_shift": floor.candidate_score_under_rule_shift,
        "min_parity_floor": floor.min_parity_floor,
        "jagged_frontier_worst_slice_score": floor.jagged_frontier_worst_slice_score,
        "required_score": required_score,
        "rule_shift_parity_ratio": rule_shift_ratio,
        "worst_slice_parity_ratio": worst_slice_ratio,
    }


def evaluate_human_parity_floor(
    parity_floor: ReleaseHumanParityFloor | dict[str, Any] | None,
) -> dict[str, Any]:
    """Avalia isoladamente o portão ReleaseHumanParityFloor em modo fail-closed."""
    errors: list[dict[str, Any]] = []
    summary = _validate_human_parity_floor(parity_floor, errors)
    summary["error_codes"] = list(dict.fromkeys(err["code"] for err in errors))
    summary["errors"] = errors
    return summary


PREREG_MANIFEST_REF_KEY = "prereg_manifest_ref"
PREREG_MANIFEST_REF_REQUIRED_KEYS: tuple[str, ...] = (
    "manifest_path",
    "manifest_sha256",
    "signed_at_utc",
    "signature_scheme",
)
PREREG_MANIFEST_REF_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "manifest_path",
        "manifest_sha256",
        "signed_at_utc",
        "signature_scheme",
        "signature_hex",
        "cosign_bundle_path",
        "signature_ref",
        "signer_identity",
        "public_key_id",
    }
)
SUPPORTED_PREREG_SIGNATURE_SCHEMES: tuple[str, ...] = (
    "cosign-oidc-bundle-v0.3",
    "ed25519-detached-v1",
)

EVIDENCE_PREREG_MANIFEST_MISSING = "EVIDENCE_PREREG_MANIFEST_MISSING"
EVIDENCE_PREREG_MANIFEST_PATH_INVALID = "EVIDENCE_PREREG_MANIFEST_PATH_INVALID"
EVIDENCE_PREREG_MANIFEST_SHA256_INVALID = "EVIDENCE_PREREG_MANIFEST_SHA256_INVALID"
EVIDENCE_PREREG_SIGNED_AT_INVALID = "EVIDENCE_PREREG_SIGNED_AT_INVALID"
EVIDENCE_PREREG_TIMESTAMP_ORDER = "EVIDENCE_PREREG_TIMESTAMP_ORDER"
EVIDENCE_PREREG_SIGNATURE_MISSING = "EVIDENCE_PREREG_SIGNATURE_MISSING"
EVIDENCE_PREREG_SIGNATURE_SCHEME_INVALID = "EVIDENCE_PREREG_SIGNATURE_SCHEME_INVALID"


class PreregManifestRef(NamedTuple):
    """Contrato imutável de referência criptográfica a manifesto pré-registrado assinado (M1/M4)."""

    manifest_path: str
    manifest_sha256: str
    signed_at_utc: str
    signature_scheme: str
    signature_hex: str | None = None
    cosign_bundle_path: str | None = None
    signature_ref: str | None = None
    signer_identity: str | None = None
    public_key_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest_path": self.manifest_path,
            "manifest_sha256": self.manifest_sha256,
            "signed_at_utc": self.signed_at_utc,
            "signature_scheme": self.signature_scheme,
        }
        for optional_field in (
            "signature_hex",
            "cosign_bundle_path",
            "signature_ref",
            "signer_identity",
            "public_key_id",
        ):
            val = getattr(self, optional_field)
            if val is not None:
                payload[optional_field] = val
        return payload


TARGET_SANDBOX_OOD_EVIDENCE_KEY = "target_sandbox_ood_evidence"
OOD_SANDBOX_ALLOWED_BACKENDS: tuple[str, ...] = (
    "landlock-lsm",
    "firecracker-microvm",
    "podman-rootless",
)
OOD_SANDBOX_MIN_FAULT_SCENARIOS = 1
TARGET_SANDBOX_OOD_EVIDENCE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "sandbox_backend",
        "ood_fault_scenarios_passed",
        "autonomous_recovery_verified",
        "fallback_disabled",
        "evidence_sha256",
    }
)
OOD_WAIVER_FLAGS: tuple[str, ...] = (
    "skip_ood_evidence",
    "waive_ood_evidence",
    "allow_missing_ood_evidence",
    "ood_evidence_waived",
    "bypass_ood_sandbox_check",
)

EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING = "EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING"
EVIDENCE_OOD_SANDBOX_BACKEND_INVALID = "EVIDENCE_OOD_SANDBOX_BACKEND_INVALID"
EVIDENCE_OOD_SANDBOX_SCENARIOS_INSUFFICIENT = "EVIDENCE_OOD_SANDBOX_SCENARIOS_INSUFFICIENT"
EVIDENCE_OOD_SANDBOX_RECOVERY_UNVERIFIED = "EVIDENCE_OOD_SANDBOX_RECOVERY_UNVERIFIED"
EVIDENCE_OOD_SANDBOX_FALLBACK_ENABLED = "EVIDENCE_OOD_SANDBOX_FALLBACK_ENABLED"
EVIDENCE_OOD_SANDBOX_WAIVER_FORBIDDEN = "EVIDENCE_OOD_SANDBOX_WAIVER_FORBIDDEN"


class TargetSandboxOodEvidence(NamedTuple):
    """Contrato de evidência OOD e recuperação autônoma no sandbox alvo para release."""

    sandbox_backend: str
    ood_fault_scenarios_passed: int
    autonomous_recovery_verified: bool
    fallback_disabled: bool
    evidence_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa a evidência OOD no sandbox alvo para dicionário JSON."""
        return {
            "sandbox_backend": self.sandbox_backend,
            "ood_fault_scenarios_passed": self.ood_fault_scenarios_passed,
            "autonomous_recovery_verified": self.autonomous_recovery_verified,
            "fallback_disabled": self.fallback_disabled,
            "evidence_sha256": self.evidence_sha256,
        }


REPLICATION_BUNDLE_FIELD = "independent_replication_bundle"
REPLICATION_COI_NO_CONFLICT = "NO_CONFLICT"
REPLICATION_ALLOWED_KEYS = frozenset(
    {
        "replicator_org",
        "coi_declaration_status",
        "no_coi_attestation",
        "replicated_artifact_sha256",
        "reproduction_report_sha256",
        "signature",
    }
)
EVIDENCE_REPLICATION_BUNDLE_MISSING = "EVIDENCE_REPLICATION_BUNDLE_MISSING"
EVIDENCE_REPLICATION_COI_CONFLICT = "EVIDENCE_REPLICATION_COI_CONFLICT"
EVIDENCE_REPLICATION_HASH_INVALID = "EVIDENCE_REPLICATION_HASH_INVALID"
EVIDENCE_REPLICATION_SIGNATURE_INVALID = "EVIDENCE_REPLICATION_SIGNATURE_INVALID"
EVIDENCE_REPLICATION_ORG_INVALID = "EVIDENCE_REPLICATION_ORG_INVALID"


@dataclass(frozen=True)
class ReleaseReplicationRequirement:
    """Contrato imutável de replicação independente por terceiros sem conflito de interesse (COI)."""

    replicator_org: str
    coi_declaration_status: str
    replicated_artifact_sha256: str
    reproduction_report_sha256: str
    signature: dict[str, Any]
    no_coi_attestation: bool = True


def validate_independent_replication_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> ReleaseReplicationRequirement | None:
    """Validar `independent_replication_bundle` em modo fail-closed conforme `ReleaseReplicationRequirement`."""
    repl = bundle.get(REPLICATION_BUNDLE_FIELD)
    if not isinstance(repl, dict) or not repl:
        _add_error(
            errors,
            EVIDENCE_REPLICATION_BUNDLE_MISSING,
            REPLICATION_BUNDLE_FIELD,
            "Qualificação empírica de release exige `independent_replication_bundle` não vazio",
        )
        return None

    initial_error_count = len(errors)
    _validate_not_observational_telemetry(repl, errors)

    extra_keys = sorted(set(repl.keys()) - REPLICATION_ALLOWED_KEYS)
    if extra_keys:
        _add_error(
            errors,
            EVIDENCE_REPLICATION_BUNDLE_MISSING,
            REPLICATION_BUNDLE_FIELD,
            f"Propriedades inesperadas em independent_replication_bundle: {extra_keys!r}",
        )

    replicator_org = repl.get("replicator_org")
    if not isinstance(replicator_org, str) or len(replicator_org.strip()) < 3:
        _add_error(
            errors,
            EVIDENCE_REPLICATION_ORG_INVALID,
            f"{REPLICATION_BUNDLE_FIELD}.replicator_org",
            "replicator_org deve ser uma organização terceira não vazia (>= 3 caracteres)",
        )
        replicator_org_clean = ""
    else:
        replicator_org_clean = replicator_org.strip()
        tok = _contains_forbidden_token(replicator_org_clean)
        if tok is not None:
            _add_error(
                errors,
                "EVIDENCE_INDEPENDENCE_VIOLATION",
                f"{REPLICATION_BUNDLE_FIELD}.replicator_org",
                f"Token proibido {tok!r} em replicator_org",
            )
            _add_error(
                errors,
                EVIDENCE_REPLICATION_COI_CONFLICT,
                f"{REPLICATION_BUNDLE_FIELD}.replicator_org",
                f"Auto-replicação ou organização não independente ({tok!r}) viola ausência de COI",
            )

    coi_status = repl.get("coi_declaration_status")
    if not isinstance(coi_status, str) or coi_status != REPLICATION_COI_NO_CONFLICT:
        _add_error(
            errors,
            EVIDENCE_REPLICATION_COI_CONFLICT,
            f"{REPLICATION_BUNDLE_FIELD}.coi_declaration_status",
            f"coi_declaration_status deve ser {REPLICATION_COI_NO_CONFLICT!r} (recebido {coi_status!r})",
        )

    no_coi_attestation = repl.get("no_coi_attestation", True)
    if "no_coi_attestation" in repl and repl.get("no_coi_attestation") is not True:
        _add_error(
            errors,
            EVIDENCE_REPLICATION_COI_CONFLICT,
            f"{REPLICATION_BUNDLE_FIELD}.no_coi_attestation",
            "no_coi_attestation deve ser true para confirmar ausência de conflito de interesse",
        )
        no_coi_attestation = False

    artifact_sha = repl.get("replicated_artifact_sha256")
    if artifact_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            f"{REPLICATION_BUNDLE_FIELD}.replicated_artifact_sha256",
            "replicated_artifact_sha256 não pode ser SHA-256 zerado",
        )
    if (
        not isinstance(artifact_sha, str)
        or not HEX64_RE.match(artifact_sha)
        or artifact_sha == ZERO_SHA256
    ):
        _add_error(
            errors,
            EVIDENCE_REPLICATION_HASH_INVALID,
            f"{REPLICATION_BUNDLE_FIELD}.replicated_artifact_sha256",
            "replicated_artifact_sha256 deve ser um SHA-256 hex minúsculo de 64 caracteres não zerado",
        )

    report_sha = repl.get("reproduction_report_sha256")
    if report_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            f"{REPLICATION_BUNDLE_FIELD}.reproduction_report_sha256",
            "reproduction_report_sha256 não pode ser SHA-256 zerado",
        )
    if (
        not isinstance(report_sha, str)
        or not HEX64_RE.match(report_sha)
        or report_sha == ZERO_SHA256
    ):
        _add_error(
            errors,
            EVIDENCE_REPLICATION_HASH_INVALID,
            f"{REPLICATION_BUNDLE_FIELD}.reproduction_report_sha256",
            "reproduction_report_sha256 deve ser um SHA-256 hex minúsculo de 64 caracteres não zerado",
        )

    sig_errors: list[dict[str, Any]] = []
    _verify_signature_envelope(
        repl,
        bundle_dir=bundle_dir,
        require_independent_signer=True,
        trusted_pubkeys=trusted_pubkeys,
        errors=sig_errors,
    )
    if sig_errors:
        for err in sig_errors:
            _add_error(
                errors,
                err["code"],
                f"{REPLICATION_BUNDLE_FIELD}.{err['field']}",
                err["message"],
            )
        _add_error(
            errors,
            EVIDENCE_REPLICATION_SIGNATURE_INVALID,
            f"{REPLICATION_BUNDLE_FIELD}.signature",
            "Assinatura independente de independent_replication_bundle ausente ou inválida",
        )

    if len(errors) > initial_error_count:
        return None

    return ReleaseReplicationRequirement(
        replicator_org=replicator_org_clean,
        coi_declaration_status=str(coi_status),
        replicated_artifact_sha256=str(artifact_sha),
        reproduction_report_sha256=str(report_sha),
        signature=dict(repl["signature"]),
        no_coi_attestation=bool(no_coi_attestation),
    )


def _canonicalize_json_value(value: Any) -> Any:
    """Recursively normalize strings/keys to NFC and reject non-finite floats or non-JSON types."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float value is forbidden in canonical JSON: {value!r}")
        return value
    if isinstance(value, list):
        return [_canonicalize_json_value(item) for item in value]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON object keys must be str, got {type(k).__name__}")
            nk = unicodedata.normalize("NFC", k)
            if nk in normalized:
                raise ValueError(f"Duplicate JSON object key after NFC normalization: {nk!r}")
            normalized[nk] = _canonicalize_json_value(v)
        return normalized
    raise TypeError(f"Unsupported non-JSON type in canonical payload: {type(value).__name__}")


def compute_canonical_payload_sha256(bundle: dict[str, Any]) -> str:
    """Compute deterministic UTF-8 -> NFC -> JCS SHA-256 over all bundle fields excluding `signature`."""
    if not isinstance(bundle, dict):
        raise TypeError(f"Canonical payload root must be a dict, got {type(bundle).__name__}")
    payload = _canonicalize_json_value({k: v for k, v in bundle.items() if k != "signature"})
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_utc_iso8601(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        return None
    return dt


def _is_valid_utc_iso8601(value: Any) -> bool:
    return _parse_utc_iso8601(value) is not None


def _contains_forbidden_token(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    lowered = value.lower()
    for token in FORBIDDEN_INDEPENDENCE_TOKENS:
        if token in lowered:
            return token
    return None


def _add_error(
    errors: list[dict[str, Any]],
    code: str,
    field: str,
    message: str,
) -> None:
    errors.append({"code": code, "field": field, "message": message})


_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed25519_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    x2 = ((y * y - 1) * pow((_ED25519_D * y * y + 1) % _ED25519_P, -1, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed25519_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % _ED25519_P
    c = (2 * t1 * t2 * _ED25519_D) % _ED25519_P
    dd = (2 * z1 * z2) % _ED25519_P
    e = (b - a) % _ED25519_P
    f = (dd - c) % _ED25519_P
    g = (dd + c) % _ED25519_P
    h = (b + a) % _ED25519_P
    return (
        (e * f) % _ED25519_P,
        (g * h) % _ED25519_P,
        (f * g) % _ED25519_P,
        (e * h) % _ED25519_P,
    )


def _ed25519_scalar_mult(s: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    while s > 0:
        if s & 1:
            result = _ed25519_point_add(result, addend)
        addend = _ed25519_point_add(addend, addend)
        s >>= 1
    return result


def _ed25519_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _ED25519_P == 0 and (
        p1[1] * p2[2] - p2[1] * p1[2]
    ) % _ED25519_P == 0


def _ed25519_point_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed25519_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


_ED25519_BY = (4 * pow(5, -1, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed25519_recover_x(_ED25519_BY, 0)
assert _ED25519_BX is not None
_ED25519_B: tuple[int, int, int, int] = (
    _ED25519_BX,
    _ED25519_BY,
    1,
    (_ED25519_BX * _ED25519_BY) % _ED25519_P,
)


def _ed25519_verify_raw(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    if len(pubkey) != 32 or len(signature) != 64:
        return False
    if pubkey == b"\x00" * 32 or signature == b"\x00" * 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    point_a = _ed25519_point_decompress(pubkey)
    point_r = _ed25519_point_decompress(r_bytes)
    if point_a is None or point_r is None:
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little") % _ED25519_L
    lhs = _ed25519_scalar_mult(s, _ED25519_B)
    rhs = _ed25519_point_add(point_r, _ed25519_scalar_mult(h, point_a))
    return _ed25519_point_equal(lhs, rhs)


def verify_ed25519_envelope(
    signature: dict[str, Any],
    payload_sha256: str,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> tuple[bool, str | None]:
    """Cryptographically verify an `ed25519-detached-v1` signature envelope over `payload_sha256`.

    Contract:
    - `signature`: signature envelope dict containing `public_key_id` and `signature_hex`.
    - `payload_sha256`: canonical 64-char lowercase hex SHA-256 digest of the unsigned bundle.
    - `trusted_pubkeys`: mapping from `public_key_id` to 32-byte raw Ed25519 public key
      (`bytes` or 64-char hex `str`).
    - Returns `(True, None)` when the RFC 8032 Ed25519 signature verifies against a trusted key;
      otherwise `(False, reason)` (fail-closed).
    """
    if not isinstance(signature, dict):
        return False, "Signature envelope must be a JSON object"
    if (
        not isinstance(payload_sha256, str)
        or not HEX64_RE.match(payload_sha256)
        or payload_sha256 == ZERO_SHA256
    ):
        return False, "payload_sha256 must be a non-zero 64-char lowercase hex SHA-256 digest"

    key_id = signature.get("public_key_id")
    if not isinstance(key_id, str) or len(key_id.strip()) < 3:
        return False, "ed25519-detached-v1 requires public_key_id"

    sig_hex = signature.get("signature_hex")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128 or sig_hex != sig_hex.lower():
        return False, "ed25519-detached-v1 requires 128-char lowercase hex signature_hex"
    try:
        sig_bytes = _decode_strict_lower_hex(sig_hex)
    except ValueError:
        return False, "ed25519-detached-v1 signature_hex is not valid hexadecimal"
    if sig_bytes == b"\x00" * 64:
        return False, "All-zero Ed25519 signature_hex is forbidden"

    if not isinstance(trusted_pubkeys, dict) or key_id not in trusted_pubkeys:
        return False, f"No trusted Ed25519 public key registered for public_key_id={key_id!r}"

    raw_pubkey = trusted_pubkeys[key_id]
    if isinstance(raw_pubkey, bytes):
        pub_bytes = raw_pubkey
    elif isinstance(raw_pubkey, str):
        try:
            pub_bytes = _decode_strict_lower_hex(raw_pubkey)
        except ValueError:
            return False, f"Trusted Ed25519 public key for {key_id!r} is not valid hexadecimal"
    else:
        return False, f"Trusted Ed25519 public key for {key_id!r} must be bytes or hex string"

    if len(pub_bytes) != 32 or pub_bytes == b"\x00" * 32:
        return False, f"Trusted Ed25519 public key for {key_id!r} must be a non-zero 32-byte key"

    if not _ed25519_verify_raw(pub_bytes, payload_sha256.encode("ascii"), sig_bytes):
        return (
            False,
            f"Ed25519 cryptographic signature verification failed for public_key_id={key_id!r}",
        )
    return True, None


def _verify_cosign_bundle_offline(
    cosign_bundle_path: Path,
    expected_payload_sha256: str,
    errors: list[dict[str, Any]],
) -> None:
    if not cosign_bundle_path.is_file():
        _add_error(
            errors,
            "EVIDENCE_COSIGN_BUNDLE_MISSING",
            "signature.cosign_bundle_path",
            f"Cosign bundle file not found: {cosign_bundle_path}",
        )
        return
    try:
        raw = loads_strict_json(cosign_bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add_error(
            errors,
            "EVIDENCE_COSIGN_BUNDLE_PARSE_ERROR",
            "signature.cosign_bundle_path",
            f"Failed to parse Cosign bundle JSON: {exc}",
        )
        return
    if not isinstance(raw, dict):
        _add_error(
            errors,
            "EVIDENCE_COSIGN_BUNDLE_INVALID",
            "signature.cosign_bundle_path",
            "Cosign bundle must be a JSON object",
        )
        return
    if "sigstore" not in str(raw.get("mediaType", "")):
        _add_error(
            errors,
            "EVIDENCE_COSIGN_MEDIA_TYPE_INVALID",
            "signature.cosign_bundle_path",
            "Cosign bundle missing Sigstore mediaType",
        )
    if "verificationMaterial" not in raw:
        _add_error(
            errors,
            "EVIDENCE_COSIGN_MATERIAL_MISSING",
            "signature.cosign_bundle_path",
            "Cosign bundle missing verificationMaterial",
        )
    envelope = raw.get("dsseEnvelope")
    if isinstance(envelope, dict) and isinstance(envelope.get("payload"), str):
        try:
            statement = loads_strict_json_object(
                base64.b64decode(envelope["payload"]).decode("utf-8"),
                context="DSSE payload",
            )
        except Exception as exc:
            _add_error(
                errors,
                "EVIDENCE_COSIGN_DSSE_INVALID",
                "signature.cosign_bundle_path",
                f"Failed to decode DSSE payload: {exc}",
            )
            return
        subjects = statement.get("subject", [])
        matched = False
        if isinstance(subjects, list):
            for subj in subjects:
                if not isinstance(subj, dict):
                    continue
                digest = subj.get("digest", {})
                if (
                    isinstance(digest, dict)
                    and str(digest.get("sha256", "")).lower() == expected_payload_sha256
                ):
                    matched = True
                    break
        if not matched:
            _add_error(
                errors,
                "EVIDENCE_COSIGN_SUBJECT_MISMATCH",
                "signature.cosign_bundle_path",
                f"Cosign DSSE subject digest does not match payload_sha256={expected_payload_sha256}",
            )
    elif not isinstance(raw.get("messageSignature"), dict):
        _add_error(
            errors,
            "EVIDENCE_COSIGN_SIGNATURE_MISSING",
            "signature.cosign_bundle_path",
            "Cosign bundle missing dsseEnvelope or messageSignature",
        )


def _verify_signature_envelope(
    bundle: dict[str, Any],
    *,
    bundle_dir: Path | None,
    require_independent_signer: bool,
    trusted_pubkeys: dict[str, str | bytes] | None,
    errors: list[dict[str, Any]],
    expected_git_commit: str | None = None,
    expected_workload_id: str | None = None,
    expected_trusted_base_manifest_sha256: str | None = None,
) -> None:
    sig = bundle.get("signature")
    if not isinstance(sig, dict):
        _add_error(
            errors, "EVIDENCE_SIGNATURE_MISSING", "signature", "Missing required `signature` object"
        )
        return

    if sig.get("schema") != SIGNATURE_SCHEMA:
        _add_error(
            errors,
            "EVIDENCE_SIGNATURE_SCHEMA_INVALID",
            "signature.schema",
            f"Expected signature schema {SIGNATURE_SCHEMA!r}",
        )

    scheme = sig.get("signature_scheme")
    if scheme not in ("cosign-oidc-bundle-v0.3", "ed25519-detached-v1"):
        _add_error(
            errors,
            "EVIDENCE_SIGNATURE_SCHEME_INVALID",
            "signature.signature_scheme",
            f"Unsupported signature_scheme: {scheme!r}",
        )

    try:
        expected_sha: str | None = compute_canonical_payload_sha256(bundle)
    except (ValueError, TypeError) as exc:
        expected_sha = None
        _add_error(
            errors,
            EVIDENCE_CANONICAL_PAYLOAD_INVALID,
            "$",
            f"Canonical payload serialization failed closed: {exc}",
        )
    payload_sha = sig.get("payload_sha256")
    if not isinstance(payload_sha, str) or not HEX64_RE.match(payload_sha):
        _add_error(
            errors,
            "EVIDENCE_PAYLOAD_SHA256_INVALID",
            "signature.payload_sha256",
            "signature.payload_sha256 must be a 64-char lowercase hex SHA-256 digest",
        )
    elif expected_sha is not None and payload_sha != expected_sha:
        _add_error(
            errors,
            "EVIDENCE_PAYLOAD_SHA256_MISMATCH",
            "signature.payload_sha256",
            f"Payload digest mismatch: expected {expected_sha}, got {payload_sha}",
        )

    signer = sig.get("signer_identity")
    if not isinstance(signer, str) or len(signer.strip()) < 3:
        _add_error(
            errors,
            "EVIDENCE_SIGNER_MISSING",
            "signature.signer_identity",
            "signature.signer_identity must be a non-empty string",
        )
    elif require_independent_signer:
        tok = _contains_forbidden_token(signer)
        if tok is not None:
            _add_error(
                errors,
                "EVIDENCE_INDEPENDENCE_VIOLATION",
                "signature.signer_identity",
                f"Forbidden token {tok!r} in signer_identity",
            )

    if not _is_valid_utc_iso8601(sig.get("signed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_SIGNED_AT_INVALID",
            "signature.signed_at_utc",
            "signature.signed_at_utc must be a valid UTC ISO-8601 timestamp",
        )

    validate_envelope_provenance(
        bundle,
        sig,
        errors,
        expected_git_commit=expected_git_commit,
        expected_workload_id=expected_workload_id,
        expected_trusted_base_manifest_sha256=expected_trusted_base_manifest_sha256,
    )

    if scheme == "cosign-oidc-bundle-v0.3":
        if not isinstance(sig.get("oidc_issuer"), str) or not sig["oidc_issuer"].startswith(
            "https://"
        ):
            _add_error(
                errors,
                "EVIDENCE_OIDC_ISSUER_INVALID",
                "signature.oidc_issuer",
                "cosign-oidc-bundle-v0.3 requires an https:// oidc_issuer",
            )
        if (
            not isinstance(sig.get("certificate_identity"), str)
            or len(sig["certificate_identity"].strip()) < 3
        ):
            _add_error(
                errors,
                "EVIDENCE_CERT_IDENTITY_MISSING",
                "signature.certificate_identity",
                "cosign-oidc-bundle-v0.3 requires certificate_identity",
            )
        bundle_rel = sig.get("cosign_bundle_path")
        if not isinstance(bundle_rel, str) or not bundle_rel.strip():
            _add_error(
                errors,
                "EVIDENCE_COSIGN_BUNDLE_PATH_INVALID",
                "signature.cosign_bundle_path",
                "cosign-oidc-bundle-v0.3 requires a non-empty cosign_bundle_path",
            )
        elif bundle_dir is not None:
            resolved = (bundle_dir / bundle_rel).resolve()
            _verify_cosign_bundle_offline(resolved, expected_sha, errors)
    elif scheme == "ed25519-detached-v1":
        if not isinstance(sig.get("public_key_id"), str) or len(sig["public_key_id"].strip()) < 3:
            _add_error(
                errors,
                "EVIDENCE_PUBLIC_KEY_ID_MISSING",
                "signature.public_key_id",
                "ed25519-detached-v1 requires public_key_id",
            )
        crypto_ok, crypto_err = verify_ed25519_envelope(sig, expected_sha, trusted_pubkeys)
        if not crypto_ok:
            _add_error(
                errors,
                EVIDENCE_SIGNATURE_CRYPTO_INVALID,
                "signature.signature_hex",
                crypto_err or "Ed25519 signature cryptographic verification failed",
            )


def _validate_acal_epistemic_attestation(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    require_cognitive_flag: bool = False,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> None:
    """Fail-closed ACAL epistemic attestation validator for M1/M4 release bundles.

    Required whenever `packages_cognitive_modules` is true or `epistemic_label` is
    `CONFIRMADO`, and validated whenever `acal_epistemic_attestation` is present.
    When `require_cognitive_flag` is True (M1 gate), `packages_cognitive_modules`
    must be explicitly declared as a boolean.
    """
    has_cognitive_flag = "packages_cognitive_modules" in bundle
    if not has_cognitive_flag:
        if require_cognitive_flag:
            _add_error(
                errors,
                EVIDENCE_ACAL_COGNITIVE_FLAG_MISSING,
                "packages_cognitive_modules",
                "packages_cognitive_modules must be explicitly declared as a boolean",
            )
        packages_cognitive = False
    else:
        packages_cognitive = bundle.get("packages_cognitive_modules")
        if not isinstance(packages_cognitive, bool):
            _add_error(
                errors,
                "EVIDENCE_ACAL_COGNITIVE_FLAG_INVALID",
                "packages_cognitive_modules",
                "packages_cognitive_modules must be a boolean",
            )
            packages_cognitive = True

    top_label_present = "epistemic_label" in bundle
    top_label = bundle.get("epistemic_label")
    if top_label_present:
        if not isinstance(top_label, str) or top_label not in ACAL_EPISTEMIC_LABELS:
            _add_error(
                errors,
                "EVIDENCE_ACAL_EPISTEMIC_LABEL_INVALID",
                "epistemic_label",
                f"epistemic_label must be one of {ACAL_EPISTEMIC_LABELS!r}",
            )
        elif top_label in ACAL_FORBIDDEN_RELEASE_LABELS:
            _add_error(
                errors,
                "EVIDENCE_ACAL_EPISTEMIC_LABEL_FORBIDDEN",
                "epistemic_label",
                f"epistemic_label={top_label!r} is forbidden for release gate closure",
            )

    has_attestation = "acal_epistemic_attestation" in bundle
    attestation = bundle.get("acal_epistemic_attestation")
    requires_attestation = (packages_cognitive is True) or (top_label == "CONFIRMADO")

    if requires_attestation:
        validate_independent_replication_bundle(
            bundle,
            errors,
            bundle_dir=bundle_dir,
            trusted_pubkeys=trusted_pubkeys,
        )

    if not has_attestation:
        if top_label == "CONFIRMADO":
            _add_error(
                errors,
                "EVIDENCE_ACAL_CONFIRMADO_UNATTESTED",
                "acal_epistemic_attestation",
                "epistemic_label='CONFIRMADO' requires a valid acal_epistemic_attestation with proof",
            )
        if packages_cognitive is True:
            _add_error(
                errors,
                "EVIDENCE_ACAL_ATTESTATION_MISSING",
                "acal_epistemic_attestation",
                "packages_cognitive_modules=true requires acal_epistemic_attestation",
            )
        return

    if not isinstance(attestation, dict):
        if top_label == "CONFIRMADO":
            _add_error(
                errors,
                "EVIDENCE_ACAL_CONFIRMADO_UNATTESTED",
                "acal_epistemic_attestation",
                "epistemic_label='CONFIRMADO' requires a valid acal_epistemic_attestation object",
            )
        _add_error(
            errors,
            "EVIDENCE_ACAL_ATTESTATION_INVALID",
            "acal_epistemic_attestation",
            "acal_epistemic_attestation must be a JSON object",
        )
        return

    if not requires_attestation and not attestation:
        _add_error(
            errors,
            "EVIDENCE_ACAL_ATTESTATION_INVALID",
            "acal_epistemic_attestation",
            "acal_epistemic_attestation must not be empty when provided",
        )
        return

    extra_keys = sorted(set(attestation.keys()) - ACAL_ATTESTATION_ALLOWED_KEYS)
    _validate_not_observational_telemetry(attestation, errors)
    if extra_keys:
        _add_error(
            errors,
            "EVIDENCE_ACAL_ATTESTATION_INVALID",
            "acal_epistemic_attestation",
            f"Unexpected properties in acal_epistemic_attestation: {extra_keys!r}",
        )

    tau_floor = attestation.get("tau_floor")
    if (
        not isinstance(tau_floor, (int, float))
        or isinstance(tau_floor, bool)
        or not math.isfinite(tau_floor)
        or tau_floor < ACAL_MIN_TAU_FLOOR
        or tau_floor > 1.0
    ):
        _add_error(
            errors,
            EVIDENCE_ACAL_TAU_FLOOR_INVALID,
            "acal_epistemic_attestation.tau_floor",
            f"tau_floor must be a finite number in [{ACAL_MIN_TAU_FLOOR}, 1.0]",
        )

    if attestation.get("ablation_verdict") != "PASS":
        _add_error(
            errors,
            "EVIDENCE_ACAL_ABLATION_VERDICT_INVALID",
            "acal_epistemic_attestation.ablation_verdict",
            "ablation_verdict must be 'PASS'",
        )

    ablation_seed = attestation.get("ablation_seed")
    if not isinstance(ablation_seed, int) or isinstance(ablation_seed, bool) or ablation_seed < 0:
        _add_error(
            errors,
            "EVIDENCE_ACAL_ABLATION_SEED_INVALID",
            "acal_epistemic_attestation.ablation_seed",
            "ablation_seed must be a non-negative integer",
        )

    ablation_sha = attestation.get("ablation_report_sha256")
    if ablation_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "acal_epistemic_attestation.ablation_report_sha256",
            "ablation_report_sha256 must not be all-zero SHA-256",
        )
    if (
        not isinstance(ablation_sha, str)
        or not HEX64_RE.match(ablation_sha)
        or ablation_sha == ZERO_SHA256
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_ABLATION_SHA256_INVALID",
            "acal_epistemic_attestation.ablation_report_sha256",
            "ablation_report_sha256 must be a non-zero 64-char lowercase hex SHA-256 digest",
        )

    att_label = attestation.get("epistemic_label")
    if not isinstance(att_label, str) or att_label not in ACAL_EPISTEMIC_LABELS:
        _add_error(
            errors,
            "EVIDENCE_ACAL_EPISTEMIC_LABEL_INVALID",
            "acal_epistemic_attestation.epistemic_label",
            f"epistemic_label must be one of {ACAL_EPISTEMIC_LABELS!r}",
        )
    elif att_label in ACAL_FORBIDDEN_RELEASE_LABELS:
        _add_error(
            errors,
            "EVIDENCE_ACAL_EPISTEMIC_LABEL_FORBIDDEN",
            "acal_epistemic_attestation.epistemic_label",
            f"epistemic_label={att_label!r} is forbidden for release gate closure",
        )
    elif top_label_present and isinstance(top_label, str) and top_label != att_label:
        _add_error(
            errors,
            "EVIDENCE_ACAL_EPISTEMIC_LABEL_MISMATCH",
            "acal_epistemic_attestation.epistemic_label",
            f"Top-level epistemic_label ({top_label!r}) does not match attestation ({att_label!r})",
        )

    attestation_digest = attestation.get("attestation_digest")
    has_valid_digest = (
        isinstance(attestation_digest, str)
        and bool(HEX64_RE.match(attestation_digest))
        and attestation_digest != ZERO_SHA256
    )
    if att_label == "CONFIRMADO" or top_label == "CONFIRMADO":
        if not has_valid_digest:
            _add_error(
                errors,
                "EVIDENCE_ACAL_CONFIRMADO_UNATTESTED",
                "acal_epistemic_attestation.attestation_digest",
                "epistemic_label='CONFIRMADO' requires a non-zero 64-char lowercase hex attestation_digest",
            )
    elif "attestation_digest" in attestation and not has_valid_digest:
        _add_error(
            errors,
            "EVIDENCE_ACAL_ATTESTATION_DIGEST_INVALID",
            "acal_epistemic_attestation.attestation_digest",
            "attestation_digest must be a non-zero 64-char lowercase hex SHA-256 digest",
        )


def validate_prereg_manifest_ref(
    bundle: dict[str, Any],
    *,
    execution_timestamp_field: str,
    errors: list[dict[str, Any]],
) -> PreregManifestRef | None:
    """Fail-closed validator requiring a signed `prereg_manifest_ref` on M1/M4 bundles."""
    before_count = len(errors)
    ref = bundle.get(PREREG_MANIFEST_REF_KEY)
    if not isinstance(ref, dict) or not ref:
        _add_error(
            errors,
            EVIDENCE_PREREG_MANIFEST_MISSING,
            PREREG_MANIFEST_REF_KEY,
            "M1/M4 release evidence requires a non-empty signed `prereg_manifest_ref` object",
        )
        return None

    _validate_not_observational_telemetry(ref, errors)

    extra_keys = sorted(set(ref.keys()) - PREREG_MANIFEST_REF_ALLOWED_KEYS)
    if extra_keys:
        _add_error(
            errors,
            EVIDENCE_PREREG_MANIFEST_MISSING,
            PREREG_MANIFEST_REF_KEY,
            f"Unexpected properties in prereg_manifest_ref: {extra_keys!r}",
        )

    manifest_path = ref.get("manifest_path")
    if (
        not isinstance(manifest_path, str)
        or not manifest_path.strip()
        or ".." in Path(manifest_path).parts
    ):
        _add_error(
            errors,
            EVIDENCE_PREREG_MANIFEST_PATH_INVALID,
            f"{PREREG_MANIFEST_REF_KEY}.manifest_path",
            "prereg_manifest_ref.manifest_path must be a non-empty relative path without '..'",
        )

    manifest_sha = ref.get("manifest_sha256")
    if manifest_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            f"{PREREG_MANIFEST_REF_KEY}.manifest_sha256",
            "prereg_manifest_ref.manifest_sha256 must not be all-zero SHA-256",
        )
        _add_error(
            errors,
            EVIDENCE_PREREG_MANIFEST_SHA256_INVALID,
            f"{PREREG_MANIFEST_REF_KEY}.manifest_sha256",
            "prereg_manifest_ref.manifest_sha256 must be a non-zero 64-char lowercase hex SHA-256 digest",
        )
    elif not isinstance(manifest_sha, str) or not HEX64_RE.match(manifest_sha):
        _add_error(
            errors,
            EVIDENCE_PREREG_MANIFEST_SHA256_INVALID,
            f"{PREREG_MANIFEST_REF_KEY}.manifest_sha256",
            "prereg_manifest_ref.manifest_sha256 must be a 64-char lowercase hex SHA-256 digest",
        )

    signed_at_raw = ref.get("signed_at_utc")
    signed_dt = _parse_utc_iso8601(signed_at_raw)
    if signed_dt is None:
        _add_error(
            errors,
            EVIDENCE_PREREG_SIGNED_AT_INVALID,
            f"{PREREG_MANIFEST_REF_KEY}.signed_at_utc",
            "prereg_manifest_ref.signed_at_utc must be a valid UTC ISO-8601 timestamp",
        )
    else:
        exec_raw = bundle.get(execution_timestamp_field)
        exec_dt = _parse_utc_iso8601(exec_raw)
        if exec_dt is not None and signed_dt > exec_dt:
            _add_error(
                errors,
                EVIDENCE_PREREG_TIMESTAMP_ORDER,
                f"{PREREG_MANIFEST_REF_KEY}.signed_at_utc",
                (
                    f"prereg_manifest_ref.signed_at_utc ({signed_at_raw}) must be <= "
                    f"{execution_timestamp_field} ({exec_raw})"
                ),
            )

    scheme = ref.get("signature_scheme")
    if (
        not isinstance(scheme, str)
        or not scheme.strip()
        or scheme.strip().lower() in ("none", "unsigned", "null")
    ):
        _add_error(
            errors,
            EVIDENCE_PREREG_SIGNATURE_MISSING,
            f"{PREREG_MANIFEST_REF_KEY}.signature_scheme",
            "prereg_manifest_ref.signature_scheme is required and must indicate a signed manifest",
        )
    elif scheme not in SUPPORTED_PREREG_SIGNATURE_SCHEMES:
        _add_error(
            errors,
            EVIDENCE_PREREG_SIGNATURE_SCHEME_INVALID,
            f"{PREREG_MANIFEST_REF_KEY}.signature_scheme",
            f"Unsupported prereg_manifest_ref.signature_scheme: {scheme!r}",
        )

    if "signature_hex" in ref:
        sig_hex = ref.get("signature_hex")
        if (
            not isinstance(sig_hex, str)
            or len(sig_hex) != 128
            or sig_hex != sig_hex.lower()
            or sig_hex == "0" * 128
        ):
            _add_error(
                errors,
                EVIDENCE_PREREG_SIGNATURE_MISSING,
                f"{PREREG_MANIFEST_REF_KEY}.signature_hex",
                "prereg_manifest_ref.signature_hex must be a non-zero 128-char lowercase hex signature",
            )
        else:
            try:
                _decode_strict_lower_hex(sig_hex)
            except ValueError:
                _add_error(
                    errors,
                    EVIDENCE_PREREG_SIGNATURE_MISSING,
                    f"{PREREG_MANIFEST_REF_KEY}.signature_hex",
                    "prereg_manifest_ref.signature_hex is not valid hexadecimal",
                )

    if "cosign_bundle_path" in ref:
        cosign_path = ref.get("cosign_bundle_path")
        if not isinstance(cosign_path, str) or not cosign_path.strip():
            _add_error(
                errors,
                EVIDENCE_PREREG_SIGNATURE_MISSING,
                f"{PREREG_MANIFEST_REF_KEY}.cosign_bundle_path",
                "prereg_manifest_ref.cosign_bundle_path must be a non-empty string when provided",
            )

    if "signature_ref" in ref:
        sig_ref = ref.get("signature_ref")
        if not isinstance(sig_ref, str) or not sig_ref.strip():
            _add_error(
                errors,
                EVIDENCE_PREREG_SIGNATURE_MISSING,
                f"{PREREG_MANIFEST_REF_KEY}.signature_ref",
                "prereg_manifest_ref.signature_ref must be a non-empty string when provided",
            )

    if "signer_identity" in ref:
        signer = ref.get("signer_identity")
        if not isinstance(signer, str) or len(signer.strip()) < 3:
            _add_error(
                errors,
                EVIDENCE_PREREG_SIGNATURE_MISSING,
                f"{PREREG_MANIFEST_REF_KEY}.signer_identity",
                "prereg_manifest_ref.signer_identity must be a non-empty string when provided",
            )
        else:
            tok = _contains_forbidden_token(signer)
            if tok is not None:
                _add_error(
                    errors,
                    "EVIDENCE_INDEPENDENCE_VIOLATION",
                    f"{PREREG_MANIFEST_REF_KEY}.signer_identity",
                    f"Forbidden token {tok!r} in prereg_manifest_ref.signer_identity",
                )

    if "public_key_id" in ref:
        key_id = ref.get("public_key_id")
        if not isinstance(key_id, str) or len(key_id.strip()) < 3:
            _add_error(
                errors,
                EVIDENCE_PREREG_SIGNATURE_MISSING,
                f"{PREREG_MANIFEST_REF_KEY}.public_key_id",
                "prereg_manifest_ref.public_key_id must be a non-empty string when provided",
            )

    if len(errors) != before_count:
        return None

    return PreregManifestRef(
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        signed_at_utc=signed_at_raw,
        signature_scheme=scheme,
        signature_hex=ref.get("signature_hex"),
        cosign_bundle_path=ref.get("cosign_bundle_path"),
        signature_ref=ref.get("signature_ref"),
        signer_identity=ref.get("signer_identity"),
        public_key_id=ref.get("public_key_id"),
    )


def validate_trusted_base_manifest(
    bundle: dict[str, Any],
    *,
    expected_gate_id: str,
    errors: list[dict[str, Any]],
) -> TrustedBaseManifest | None:
    """Valida em modo fail-closed o manifesto TCB (`trusted_base_manifest`) em bundles M1/M4."""
    before_count = len(errors)
    raw = bundle.get(TRUSTED_BASE_MANIFEST_KEY)
    if not isinstance(raw, dict) or not raw:
        _add_error(
            errors,
            EVIDENCE_TCB_MANIFEST_MISSING,
            TRUSTED_BASE_MANIFEST_KEY,
            "Bundles M1/Gate 0 e M4/Gate 1 exigem objeto `trusted_base_manifest` completo",
        )
        return None

    _validate_not_observational_telemetry(raw, errors)

    extra_keys = sorted(set(raw.keys()) - TRUSTED_BASE_MANIFEST_ALLOWED_KEYS)
    if extra_keys:
        _add_error(
            errors,
            EVIDENCE_TCB_FIELD_INVALID,
            TRUSTED_BASE_MANIFEST_KEY,
            f"Propriedades inesperadas em trusted_base_manifest: {extra_keys!r}",
        )

    schema = raw.get("schema")
    if schema != TRUSTED_BASE_MANIFEST_SCHEMA:
        _add_error(
            errors,
            EVIDENCE_TCB_SCHEMA_INVALID,
            f"{TRUSTED_BASE_MANIFEST_KEY}.schema",
            f"Schema TCB inválido: esperado {TRUSTED_BASE_MANIFEST_SCHEMA!r}, obtido {schema!r}",
        )

    gate_id = raw.get("gate_id")
    if (
        not isinstance(gate_id, str)
        or gate_id not in ALLOWED_TCB_GATE_IDS
        or gate_id != expected_gate_id
    ):
        _add_error(
            errors,
            EVIDENCE_TCB_GATE_ID_MISMATCH,
            f"{TRUSTED_BASE_MANIFEST_KEY}.gate_id",
            f"gate_id do manifesto TCB deve ser {expected_gate_id!r}, obtido {gate_id!r}",
        )

    for hash_field in ("source_hash", "binary_hash", "proof_hash"):
        val = raw.get(hash_field)
        if val == ZERO_SHA256:
            _add_error(
                errors,
                EVIDENCE_TCB_ZERO_HASH_FORBIDDEN,
                f"{TRUSTED_BASE_MANIFEST_KEY}.{hash_field}",
                f"{hash_field} não pode ser SHA-256 zerado",
            )
            _add_error(
                errors,
                EVIDENCE_TCB_FIELD_INVALID,
                f"{TRUSTED_BASE_MANIFEST_KEY}.{hash_field}",
                f"{hash_field} deve ser SHA-256 hexadecimal minúsculo não zerado",
            )
        elif not isinstance(val, str) or not HEX64_RE.match(val):
            _add_error(
                errors,
                EVIDENCE_TCB_FIELD_INVALID,
                f"{TRUSTED_BASE_MANIFEST_KEY}.{hash_field}",
                f"{hash_field} deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres",
            )

    axioms_hash = raw.get("axioms_manifest_hash")
    if axioms_hash is not None:
        if axioms_hash == ZERO_SHA256:
            _add_error(
                errors,
                EVIDENCE_TCB_ZERO_HASH_FORBIDDEN,
                f"{TRUSTED_BASE_MANIFEST_KEY}.axioms_manifest_hash",
                "axioms_manifest_hash não pode ser SHA-256 zerado",
            )
        elif not isinstance(axioms_hash, str) or not HEX64_RE.match(axioms_hash):
            _add_error(
                errors,
                EVIDENCE_TCB_FIELD_INVALID,
                f"{TRUSTED_BASE_MANIFEST_KEY}.axioms_manifest_hash",
                "axioms_manifest_hash deve ser SHA-256 hexadecimal minúsculo de 64 caracteres",
            )

    compiler_version = raw.get("compiler_version")
    if not isinstance(compiler_version, str) or len(compiler_version.strip()) < 3:
        _add_error(
            errors,
            EVIDENCE_TCB_FIELD_INVALID,
            f"{TRUSTED_BASE_MANIFEST_KEY}.compiler_version",
            "compiler_version é obrigatório (mínimo 3 caracteres)",
        )
    else:
        tok = _contains_forbidden_token(compiler_version)
        if tok is not None:
            _add_error(
                errors,
                EVIDENCE_TCB_FIELD_INVALID,
                f"{TRUSTED_BASE_MANIFEST_KEY}.compiler_version",
                f"Token proibido {tok!r} em compiler_version",
            )

    raw_keys = raw.get("trusted_keys")
    parsed_keys: list[TrustedKeyRef] = []
    seen_key_ids: set[str] = set()
    if not isinstance(raw_keys, list) or len(raw_keys) == 0:
        _add_error(
            errors,
            EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
            f"{TRUSTED_BASE_MANIFEST_KEY}.trusted_keys",
            "trusted_keys deve ser lista não vazia de chaves públicas confiadas",
        )
    else:
        allowed_key_fields = set(TRUSTED_KEY_REQUIRED_FIELDS)
        for idx, item in enumerate(raw_keys):
            item_prefix = f"{TRUSTED_BASE_MANIFEST_KEY}.trusted_keys[{idx}]"
            if not isinstance(item, dict):
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    item_prefix,
                    "Cada entrada de trusted_keys deve ser um objeto JSON",
                )
                continue
            extra_item_keys = sorted(set(item.keys()) - allowed_key_fields)
            if extra_item_keys:
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    item_prefix,
                    f"Propriedades inesperadas em trusted_keys[{idx}]: {extra_item_keys!r}",
                )
            key_id = item.get("key_id")
            if not isinstance(key_id, str) or len(key_id.strip()) < 3:
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.key_id",
                    "key_id deve ser string não vazia (mínimo 3 caracteres)",
                )
            elif _contains_forbidden_token(key_id) is not None:
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.key_id",
                    f"Token proibido em trusted_keys[{idx}].key_id",
                )
            elif key_id in seen_key_ids:
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.key_id",
                    f"key_id duplicado em trusted_keys: {key_id!r}",
                )
            else:
                seen_key_ids.add(key_id)

            alg = item.get("algorithm")
            if not isinstance(alg, str) or alg not in TRUSTED_KEY_ALLOWED_ALGORITHMS:
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.algorithm",
                    f"algorithm inválido em trusted_keys[{idx}]: esperado um de {TRUSTED_KEY_ALLOWED_ALGORITHMS!r}",
                )

            pub_sha = item.get("public_key_sha256")
            if pub_sha == ZERO_SHA256:
                _add_error(
                    errors,
                    EVIDENCE_TCB_ZERO_HASH_FORBIDDEN,
                    f"{item_prefix}.public_key_sha256",
                    "public_key_sha256 não pode ser SHA-256 zerado",
                )
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.public_key_sha256",
                    "public_key_sha256 deve ser SHA-256 não zerado",
                )
            elif not isinstance(pub_sha, str) or not HEX64_RE.match(pub_sha):
                _add_error(
                    errors,
                    EVIDENCE_TCB_TRUSTED_KEYS_INVALID,
                    f"{item_prefix}.public_key_sha256",
                    "public_key_sha256 deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres",
                )

            if (
                isinstance(key_id, str)
                and len(key_id.strip()) >= 3
                and isinstance(alg, str)
                and alg in TRUSTED_KEY_ALLOWED_ALGORITHMS
                and isinstance(pub_sha, str)
                and HEX64_RE.match(pub_sha)
                and pub_sha != ZERO_SHA256
            ):
                parsed_keys.append(
                    TrustedKeyRef(
                        key_id=key_id,
                        algorithm=alg,
                        public_key_sha256=pub_sha,
                    )
                )

        sig = bundle.get("signature")
        if (
            isinstance(sig, dict)
            and sig.get("signature_scheme") == "ed25519-detached-v1"
            and isinstance(sig.get("public_key_id"), str)
            and sig["public_key_id"] not in seen_key_ids
        ):
            _add_error(
                errors,
                EVIDENCE_TCB_SIGNER_KEY_UNTRUSTED,
                f"{TRUSTED_BASE_MANIFEST_KEY}.trusted_keys",
                (
                    f"Chave assinante Ed25519 {sig['public_key_id']!r} não está declarada "
                    "em trusted_base_manifest.trusted_keys"
                ),
            )

    tau_cls = raw.get("tau_classification")
    if not isinstance(tau_cls, str) or tau_cls not in TAU_CLASSIFICATIONS:
        _add_error(
            errors,
            EVIDENCE_TCB_TAU_INVALID,
            f"{TRUSTED_BASE_MANIFEST_KEY}.tau_classification",
            f"tau_classification deve ser um de {TAU_CLASSIFICATIONS!r}",
        )
    elif tau_cls in TAU_RELEASE_BLOCKED:
        _add_error(
            errors,
            EVIDENCE_TCB_TAU_BLOCKED,
            f"{TRUSTED_BASE_MANIFEST_KEY}.tau_classification",
            f"tau_classification={tau_cls!r} bloqueia fechamento de portão de release (fail-closed)",
        )
    else:
        top_label = bundle.get("epistemic_label")
        if isinstance(top_label, str) and top_label in TAU_CLASSIFICATIONS and top_label != tau_cls:
            _add_error(
                errors,
                EVIDENCE_TCB_TAU_MISMATCH,
                f"{TRUSTED_BASE_MANIFEST_KEY}.tau_classification",
                f"tau_classification ({tau_cls!r}) diverge de epistemic_label ({top_label!r})",
            )
        if tau_cls == "CONFIRMADO":
            att = bundle.get("acal_epistemic_attestation")
            att_digest = att.get("attestation_digest") if isinstance(att, dict) else None
            has_valid_att = (
                isinstance(att_digest, str)
                and bool(HEX64_RE.match(att_digest))
                and att_digest != ZERO_SHA256
            )
            if not has_valid_att:
                _add_error(
                    errors,
                    "EVIDENCE_ACAL_CONFIRMADO_UNATTESTED",
                    f"{TRUSTED_BASE_MANIFEST_KEY}.tau_classification",
                    "tau_classification='CONFIRMADO' exige acal_epistemic_attestation com attestation_digest não zerado",
                )

    if len(errors) != before_count:
        return None

    return TrustedBaseManifest(
        schema=schema,
        gate_id=gate_id,
        source_hash=raw["source_hash"],
        binary_hash=raw["binary_hash"],
        proof_hash=raw["proof_hash"],
        compiler_version=compiler_version,
        trusted_keys=tuple(parsed_keys),
        tau_classification=tau_cls,
        axioms_manifest_hash=axioms_hash,
    )


def _validate_m1_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> None:
    if bundle.get("gate") != "M1":
        _add_error(errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='M1'")
    if not isinstance(bundle.get("release_tag"), str) or not bundle["release_tag"].strip():
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )

    auditor = bundle.get("auditor")
    if not isinstance(auditor, str) or len(auditor.strip()) < 3:
        _add_error(errors, "EVIDENCE_AUDITOR_MISSING", "auditor", "auditor is required")
    else:
        tok = _contains_forbidden_token(auditor)
        if tok is not None:
            _add_error(
                errors,
                "EVIDENCE_INDEPENDENCE_VIOLATION",
                "auditor",
                f"Forbidden token {tok!r} in M1 auditor identity",
            )

    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )
    if not isinstance(bundle.get("os_arch"), str) or len(bundle["os_arch"].strip()) < 3:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "os_arch", "os_arch is required")
    if not isinstance(bundle.get("archive"), str) or not ARCHIVE_RE.match(bundle["archive"]):
        _add_error(errors, "EVIDENCE_ARCHIVE_INVALID", "archive", "Invalid Gate 0 archive filename")
    if not isinstance(bundle.get("archive_sha256"), str) or not HEX64_RE.match(
        bundle["archive_sha256"]
    ):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "archive_sha256",
            "archive_sha256 must be 64-char lowercase hex",
        )
    if not isinstance(bundle.get("report_path"), str) or not bundle["report_path"].strip():
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "report_path", "report_path is required")
    if not isinstance(bundle.get("report_sha256"), str) or not HEX64_RE.match(
        bundle["report_sha256"]
    ):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "report_sha256",
            "report_sha256 must be 64-char lowercase hex",
        )
    if bundle.get("verdicts_checked") != 9 or bundle.get("verdicts_passed") != 9:
        _add_error(
            errors,
            "EVIDENCE_VERDICTS_INCOMPLETE",
            "verdicts_passed",
            "M1 requires verdicts_checked=9 and verdicts_passed=9",
        )
    for flag in (
        "sigstore_verified",
        "independence_confirmed",
        "clean_environment_confirmed",
        "no_private_secrets_confirmed",
    ):
        if bundle.get(flag) is not True:
            _add_error(errors, "EVIDENCE_BOOLEAN_REQUIRED", flag, f"{flag} must be true")

    _validate_acal_epistemic_attestation(
        bundle,
        errors,
        require_cognitive_flag=True,
        bundle_dir=bundle_dir,
        trusted_pubkeys=trusted_pubkeys,
    )
    validate_prereg_manifest_ref(bundle, execution_timestamp_field="executed_at_utc", errors=errors)
    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_M1, errors=errors)


def _validate_m4_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> None:
    if bundle.get("gate") != "M4":
        _add_error(errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='M4'")
    if bundle.get("invoice_status") != "issued":
        _add_error(
            errors,
            "EVIDENCE_DRAFT_INVOICE_FORBIDDEN",
            "invoice_status",
            f"M4 requires invoice_status='issued' (draft invoices forbidden; got {bundle.get('invoice_status')!r})",
        )
    if bundle.get("collects_payment") is not True:
        _add_error(
            errors,
            "EVIDENCE_COLLECTS_PAYMENT_REQUIRED",
            "collects_payment",
            "collects_payment must be true",
        )
    if bundle.get("production_receipt_overall") != "PASS":
        _add_error(
            errors,
            "EVIDENCE_RECEIPT_NOT_PASS",
            "production_receipt_overall",
            "production_receipt_overall must be 'PASS'",
        )
    if bundle.get("reconcile_ok") is not True:
        _add_error(
            errors, "EVIDENCE_RECONCILE_REQUIRED", "reconcile_ok", "reconcile_ok must be true"
        )
    if not _is_valid_utc_iso8601(bundle.get("settled_at_utc")):
        _add_error(
            errors, "EVIDENCE_TIMESTAMP_INVALID", "settled_at_utc", "Invalid UTC ISO-8601 timestamp"
        )

    for field in (
        "invoice_id",
        "payer_organization",
        "payment_reference",
        "settlement_adapter",
        "production_receipt_id",
        "trust_root_purpose",
        "witness",
    ):
        val = bundle.get(field)
        if not isinstance(val, str) or len(val.strip()) < 2:
            _add_error(errors, "EVIDENCE_FIELD_MISSING", field, f"{field} is required")
            continue
        tok = _contains_forbidden_token(val)
        if tok is not None:
            _add_error(
                errors,
                "EVIDENCE_INDEPENDENCE_VIOLATION",
                field,
                f"Forbidden token {tok!r} in M4 field {field}",
            )

    _validate_acal_epistemic_attestation(
        bundle,
        errors,
        bundle_dir=bundle_dir,
        trusted_pubkeys=trusted_pubkeys,
    )
    m4_exec_field = "executed_at_utc" if "executed_at_utc" in bundle else "settled_at_utc"
    validate_prereg_manifest_ref(bundle, execution_timestamp_field=m4_exec_field, errors=errors)
    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_M4, errors=errors)


def _validate_salesforce_bundle(bundle: dict[str, Any], errors: list[dict[str, Any]]) -> None:
    if bundle.get("gate") != "salesforce_crm_bridge":
        _add_error(
            errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='salesforce_crm_bridge'"
        )
    org_id = bundle.get("sandbox_org_id")
    if not isinstance(org_id, str) or not SF_ORG_ID_RE.match(org_id):
        _add_error(
            errors,
            "EVIDENCE_SF_ORG_ID_INVALID",
            "sandbox_org_id",
            "sandbox_org_id must be a valid Salesforce Organization ID (00D...)",
        )
    if bundle.get("is_sandbox") is not True:
        _add_error(errors, "EVIDENCE_SF_NOT_SANDBOX", "is_sandbox", "is_sandbox must be true")
    if bundle.get("salesforce_compilation_verified") is not True:
        _add_error(
            errors,
            "EVIDENCE_SF_COMPILATION_UNVERIFIED",
            "salesforce_compilation_verified",
            "salesforce_compilation_verified must be true",
        )
    if bundle.get("passed") is not True:
        _add_error(errors, "EVIDENCE_SF_FAILED", "passed", "passed must be true")
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for live Salesforce sandbox evidence",
        )
    if bundle.get("check_only") is not True:
        _add_error(
            errors, "EVIDENCE_SF_CHECK_ONLY_REQUIRED", "check_only", "check_only must be true"
        )
    if bundle.get("test_level") not in ("RunLocalTests", "RunSpecifiedTests"):
        _add_error(
            errors, "EVIDENCE_SF_TEST_LEVEL_INVALID", "test_level", "Invalid Salesforce test_level"
        )
    coverage = bundle.get("apex_coverage_percent")
    if (
        not isinstance(coverage, (int, float))
        or isinstance(coverage, bool)
        or coverage < 75
        or coverage > 100
    ):
        _add_error(
            errors,
            "EVIDENCE_SF_COVERAGE_INSUFFICIENT",
            "apex_coverage_percent",
            "apex_coverage_percent must be >= 75 and <= 100",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )
    if not isinstance(bundle.get("validation_artifact_sha256"), str) or not HEX64_RE.match(
        bundle["validation_artifact_sha256"]
    ):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "validation_artifact_sha256",
            "validation_artifact_sha256 must be 64-char lowercase hex",
        )


def _validate_onprem_rehearsals_bundle(
    bundle: dict[str, Any], errors: list[dict[str, Any]]
) -> None:
    if bundle.get("gate") != "onprem_production_profile":
        _add_error(
            errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='onprem_production_profile'"
        )
    if bundle.get("profile_ref") != ONPREM_PROFILE_REF:
        _add_error(
            errors,
            "EVIDENCE_PROFILE_REF_INVALID",
            "profile_ref",
            f"profile_ref must be {ONPREM_PROFILE_REF!r}",
        )
    if not isinstance(bundle.get("target_commit_sha"), str) or not HEX40_RE.match(
        bundle["target_commit_sha"]
    ):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "target_commit_sha",
            "target_commit_sha must be 40-char lowercase hex",
        )
    env_tier = bundle.get("environment_tier", "customer_production")
    if env_tier not in ("customer_production", "ephemeral_staging"):
        _add_error(
            errors,
            "EVIDENCE_ENVIRONMENT_TIER_INVALID",
            "environment_tier",
            f"environment_tier must be 'customer_production' or 'ephemeral_staging' (got {env_tier!r})",
        )

    host_id = bundle.get("target_host_id")
    if not isinstance(host_id, str) or len(host_id.strip()) < 3:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "target_host_id", "target_host_id is required")
    else:
        tok = _contains_forbidden_token(host_id)
        if tok is not None:
            _add_error(
                errors,
                "EVIDENCE_INDEPENDENCE_VIOLATION",
                "target_host_id",
                f"Forbidden token {tok!r} in target_host_id",
            )
        elif env_tier == "customer_production" and any(
            marker in host_id.lower() for marker in ("staging", "ephemeral", "github-hosted")
        ):
            _add_error(
                errors,
                "EVIDENCE_STAGING_HOST_FORBIDDEN_FOR_PRODUCTION",
                "target_host_id",
                "Staging or ephemeral CI hosts cannot satisfy customer_production on-prem sign-off",
            )

    rehearsals = bundle.get("rehearsals")
    if not isinstance(rehearsals, dict):
        _add_error(errors, "EVIDENCE_REHEARSALS_MISSING", "rehearsals", "Missing rehearsals object")
        return

    for key in REQUIRED_ONPREM_REHEARSALS:
        entry = rehearsals.get(key)
        prefix = f"rehearsals.{key}"
        if not isinstance(entry, dict):
            _add_error(
                errors,
                "EVIDENCE_REHEARSAL_MISSING",
                prefix,
                f"Missing required on-prem operational rehearsal: {key}",
            )
            continue
        if entry.get("passed") is not True:
            _add_error(
                errors,
                "EVIDENCE_REHEARSAL_NOT_PASSED",
                f"{prefix}.passed",
                f"{key} must have passed=true",
            )
        if not _is_valid_utc_iso8601(entry.get("executed_at_utc")):
            _add_error(
                errors,
                "EVIDENCE_TIMESTAMP_INVALID",
                f"{prefix}.executed_at_utc",
                f"{key} requires valid UTC ISO-8601 executed_at_utc",
            )
        op = entry.get("operator")
        if not isinstance(op, str) or len(op.strip()) < 2:
            _add_error(
                errors, "EVIDENCE_FIELD_MISSING", f"{prefix}.operator", f"{key} requires operator"
            )
        else:
            tok = _contains_forbidden_token(op)
            if tok is not None:
                _add_error(
                    errors,
                    "EVIDENCE_INDEPENDENCE_VIOLATION",
                    f"{prefix}.operator",
                    f"Forbidden token {tok!r} in {prefix}.operator",
                )
        ev_sha = entry.get("evidence_sha256")
        if not isinstance(ev_sha, str) or not HEX64_RE.match(ev_sha):
            _add_error(
                errors,
                "EVIDENCE_SHA256_INVALID",
                f"{prefix}.evidence_sha256",
                f"{key} requires 64-char lowercase hex evidence_sha256",
            )

        if key == "ci_postgres_tests":
            if entry.get("zero_skips") is not True:
                _add_error(
                    errors,
                    "EVIDENCE_REHEARSAL_CHECK_FAILED",
                    f"{prefix}.zero_skips",
                    "zero_skips must be true",
                )
        elif key == "kms_custody_external_signer":
            if entry.get("receipt_overall") != "PASS":
                _add_error(
                    errors,
                    "EVIDENCE_REHEARSAL_CHECK_FAILED",
                    f"{prefix}.receipt_overall",
                    "receipt_overall must be 'PASS'",
                )
            if entry.get("zero_private_seeds") is not True:
                _add_error(
                    errors,
                    "EVIDENCE_REHEARSAL_CHECK_FAILED",
                    f"{prefix}.zero_private_seeds",
                    "zero_private_seeds must be true",
                )
            purpose = entry.get("trust_root_purpose")
            if not isinstance(purpose, str) or len(purpose.strip()) < 3:
                _add_error(
                    errors,
                    "EVIDENCE_FIELD_MISSING",
                    f"{prefix}.trust_root_purpose",
                    "trust_root_purpose is required",
                )
            else:
                tok = _contains_forbidden_token(purpose)
                if tok is not None:
                    _add_error(
                        errors,
                        "EVIDENCE_INDEPENDENCE_VIOLATION",
                        f"{prefix}.trust_root_purpose",
                        f"Forbidden token {tok!r} in trust_root_purpose",
                    )
        elif key == "secret_rotation_dry_run":
            for req in ("postgres_password_rotated", "caller_token_rotated", "health_verified"):
                if entry.get(req) is not True:
                    _add_error(
                        errors,
                        "EVIDENCE_REHEARSAL_CHECK_FAILED",
                        f"{prefix}.{req}",
                        f"{req} must be true",
                    )
        elif key == "prometheus_alert_firing":
            for req in ("rules_loaded", "test_alert_fired"):
                if entry.get(req) is not True:
                    _add_error(
                        errors,
                        "EVIDENCE_REHEARSAL_CHECK_FAILED",
                        f"{prefix}.{req}",
                        f"{req} must be true",
                    )
        elif key == "postgres_restore_rehearsal":
            if entry.get("ok") is not True:
                _add_error(
                    errors, "EVIDENCE_REHEARSAL_CHECK_FAILED", f"{prefix}.ok", "ok must be true"
                )
            dur = entry.get("duration_seconds")
            if not isinstance(dur, int) or isinstance(dur, bool) or dur < 0 or dur > 900:
                _add_error(
                    errors,
                    "EVIDENCE_RESTORE_RTO_EXCEEDED",
                    f"{prefix}.duration_seconds",
                    "duration_seconds must be an integer between 0 and 900 (<= 15 minutes RTO)",
                )
            src_rows = entry.get("source_rows")
            dst_rows = entry.get("restored_rows")
            if (
                not isinstance(src_rows, int)
                or isinstance(src_rows, bool)
                or not isinstance(dst_rows, int)
                or isinstance(dst_rows, bool)
                or src_rows < 0
                or src_rows != dst_rows
            ):
                _add_error(
                    errors,
                    "EVIDENCE_RESTORE_ROW_MISMATCH",
                    f"{prefix}.restored_rows",
                    "restored_rows must equal source_rows (>= 0)",
                )
        elif key == "meter_db_reconciliation":
            if entry.get("exit_code") != 0 or entry.get("ok") is not True:
                _add_error(
                    errors,
                    "EVIDENCE_REHEARSAL_CHECK_FAILED",
                    f"{prefix}.exit_code",
                    "meter_db_reconciliation requires exit_code=0 and ok=true",
                )


def _validate_windows_bundle(bundle: dict[str, Any], errors: list[dict[str, Any]]) -> None:
    if bundle.get("gate") != "windows_signed_release":
        _add_error(
            errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='windows_signed_release'"
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    version = bundle.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        _add_error(
            errors,
            "EVIDENCE_VERSION_INVALID",
            "version",
            "version must be semantic version (e.g. 0.2.0)",
        )
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )
    if bundle.get("signing_provider") not in ("azure-trusted-signing", "digicert-keylocker"):
        _add_error(
            errors,
            "EVIDENCE_WINDOWS_PROVIDER_INVALID",
            "signing_provider",
            "signing_provider must be 'azure-trusted-signing' or 'digicert-keylocker'",
        )
    if bundle.get("authenticode_verified") is not True:
        _add_error(
            errors,
            "EVIDENCE_WINDOWS_AUTHENTICODE_UNVERIFIED",
            "authenticode_verified",
            "authenticode_verified must be true",
        )
    if bundle.get("cosign_attestation_verified") is not True:
        _add_error(
            errors,
            "EVIDENCE_WINDOWS_COSIGN_UNVERIFIED",
            "cosign_attestation_verified",
            "cosign_attestation_verified must be true",
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for signed Windows release evidence",
        )
    if not isinstance(bundle.get("sha256sums_sha256"), str) or not HEX64_RE.match(
        bundle["sha256sums_sha256"]
    ):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "sha256sums_sha256",
            "sha256sums_sha256 must be 64-char lowercase hex",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )


def validate_target_sandbox_ood_evidence(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> TargetSandboxOodEvidence | None:
    """Valida fail-closed a evidência OOD e recuperação autônoma no sandbox alvo.

    Remove qualquer dispensa de evidência OOD em modo release, exigindo
    `target_sandbox_ood_evidence` com backend de sandbox alvo aprovado, cenários de
    falha OOD aprovados, recuperação autônoma verificada, fallback desabilitado e
    digest SHA-256 não-zero.
    """
    initial_error_count = len(errors)

    for waiver_flag in OOD_WAIVER_FLAGS:
        if bundle.get(waiver_flag) is True:
            _add_error(
                errors,
                EVIDENCE_OOD_SANDBOX_WAIVER_FORBIDDEN,
                waiver_flag,
                f"OOD sandbox recovery waiver flag {waiver_flag!r} is forbidden in release mode",
            )
            _add_error(
                errors,
                EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
                TARGET_SANDBOX_OOD_EVIDENCE_KEY,
                "Release mode forbids waiving TargetSandboxOodEvidence",
            )

    raw = bundle.get(TARGET_SANDBOX_OOD_EVIDENCE_KEY)
    if not isinstance(raw, dict) or not raw:
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            TARGET_SANDBOX_OOD_EVIDENCE_KEY,
            "Missing required target_sandbox_ood_evidence proving autonomous OOD recovery in target sandbox",
        )
        return None

    for waiver_flag in OOD_WAIVER_FLAGS:
        if raw.get(waiver_flag) is True:
            _add_error(
                errors,
                EVIDENCE_OOD_SANDBOX_WAIVER_FORBIDDEN,
                f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.{waiver_flag}",
                f"OOD sandbox recovery waiver flag {waiver_flag!r} is forbidden in release mode",
            )
            _add_error(
                errors,
                EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
                TARGET_SANDBOX_OOD_EVIDENCE_KEY,
                "Release mode forbids waiving TargetSandboxOodEvidence",
            )

    pre_telemetry_errors = len(errors)
    _validate_not_observational_telemetry(raw, errors)
    if len(errors) > pre_telemetry_errors:
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            TARGET_SANDBOX_OOD_EVIDENCE_KEY,
            "Observational telemetry cannot substitute TargetSandboxOodEvidence",
        )

    extra_keys = sorted(set(raw.keys()) - TARGET_SANDBOX_OOD_EVIDENCE_ALLOWED_KEYS)
    if extra_keys:
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            TARGET_SANDBOX_OOD_EVIDENCE_KEY,
            f"Unexpected properties in target_sandbox_ood_evidence: {extra_keys!r}",
        )

    backend = raw.get("sandbox_backend")
    if (
        not isinstance(backend, str)
        or backend not in OOD_SANDBOX_ALLOWED_BACKENDS
        or _contains_forbidden_token(backend) is not None
    ):
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_BACKEND_INVALID,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.sandbox_backend",
            f"sandbox_backend must be one of {OOD_SANDBOX_ALLOWED_BACKENDS!r} (got {backend!r})",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.sandbox_backend",
            "Target sandbox backend is missing or invalid for OOD recovery evidence",
        )

    scenarios_passed = raw.get("ood_fault_scenarios_passed")
    if (
        not isinstance(scenarios_passed, int)
        or isinstance(scenarios_passed, bool)
        or scenarios_passed < OOD_SANDBOX_MIN_FAULT_SCENARIOS
    ):
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_SCENARIOS_INSUFFICIENT,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.ood_fault_scenarios_passed",
            f"ood_fault_scenarios_passed must be an integer >= {OOD_SANDBOX_MIN_FAULT_SCENARIOS}",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.ood_fault_scenarios_passed",
            "Target sandbox OOD fault scenarios are missing or insufficient",
        )

    recovery_verified = raw.get("autonomous_recovery_verified")
    if recovery_verified is not True:
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_UNVERIFIED,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.autonomous_recovery_verified",
            "autonomous_recovery_verified must be true",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.autonomous_recovery_verified",
            "Autonomous OOD recovery in target sandbox is not verified",
        )

    fallback_disabled = raw.get("fallback_disabled")
    if fallback_disabled is not True:
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_FALLBACK_ENABLED,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.fallback_disabled",
            "fallback_disabled must be true (permissive fallback forbidden in release mode)",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.fallback_disabled",
            "Target sandbox OOD evidence requires fallback_disabled=true",
        )

    ev_sha = raw.get("evidence_sha256")
    if ev_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.evidence_sha256",
            "evidence_sha256 must not be all-zero SHA-256",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.evidence_sha256",
            "Target sandbox OOD evidence_sha256 cannot be all-zero placeholder",
        )
    elif not isinstance(ev_sha, str) or not HEX64_RE.match(ev_sha):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.evidence_sha256",
            "evidence_sha256 must be a non-zero 64-char lowercase hex SHA-256 digest",
        )
        _add_error(
            errors,
            EVIDENCE_OOD_SANDBOX_RECOVERY_MISSING,
            f"{TARGET_SANDBOX_OOD_EVIDENCE_KEY}.evidence_sha256",
            "Target sandbox OOD evidence_sha256 is missing or invalid",
        )

    if len(errors) > initial_error_count:
        return None

    assert isinstance(backend, str)
    assert isinstance(scenarios_passed, int)
    assert isinstance(ev_sha, str)
    return TargetSandboxOodEvidence(
        sandbox_backend=backend,
        ood_fault_scenarios_passed=scenarios_passed,
        autonomous_recovery_verified=True,
        fallback_disabled=True,
        evidence_sha256=ev_sha,
    )


def _validate_podman_bundle(bundle: dict[str, Any], errors: list[dict[str, Any]]) -> None:
    if bundle.get("gate") != "podman_runtime_containment":
        _add_error(
            errors, "EVIDENCE_GATE_MISMATCH", "gate", "Expected gate='podman_runtime_containment'"
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )
    if not isinstance(bundle.get("runner_os"), str) or len(bundle["runner_os"].strip()) < 3:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "runner_os", "runner_os is required")
    if not isinstance(bundle.get("podman_version"), str) or not bundle["podman_version"].strip():
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "podman_version", "podman_version is required")
    if bundle.get("oci_runtime") != "crun":
        _add_error(
            errors, "EVIDENCE_PODMAN_RUNTIME_INVALID", "oci_runtime", "oci_runtime must be 'crun'"
        )
    if bundle.get("rootless") is not True:
        _add_error(errors, "EVIDENCE_PODMAN_ROOTLESS_REQUIRED", "rootless", "rootless must be true")
    if bundle.get("seccomp_profile_sha256") != PINNED_PODMAN_SECCOMP_SHA256:
        _add_error(
            errors,
            "EVIDENCE_PODMAN_SECCOMP_MISMATCH",
            "seccomp_profile_sha256",
            f"seccomp_profile_sha256 must match pinned digest {PINNED_PODMAN_SECCOMP_SHA256}",
        )
    if bundle.get("vectors_total") != 22 or bundle.get("vectors_passed") != 22:
        _add_error(
            errors,
            "EVIDENCE_PODMAN_VECTORS_INCOMPLETE",
            "vectors_passed",
            "Podman containment requires vectors_total=22 and vectors_passed=22",
        )
    if bundle.get("cleanup_confirmed") is not True:
        _add_error(
            errors,
            "EVIDENCE_PODMAN_CLEANUP_UNCONFIRMED",
            "cleanup_confirmed",
            "cleanup_confirmed must be true",
        )
    if bundle.get("runtime_verified") is not True:
        _add_error(
            errors,
            "EVIDENCE_PODMAN_RUNTIME_UNVERIFIED",
            "runtime_verified",
            "runtime_verified must be true",
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for Podman containment evidence",
        )
    if not isinstance(bundle.get("verification_report_sha256"), str) or not HEX64_RE.match(
        bundle["verification_report_sha256"]
    ):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "verification_report_sha256",
            "verification_report_sha256 must be 64-char lowercase hex",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )
    validate_target_sandbox_ood_evidence(bundle, errors)


def _validate_acal_tau_label(
    bundle: dict[str, Any],
    field: str,
    errors: list[dict[str, Any]],
) -> str | None:
    label = bundle.get(field)
    if not isinstance(label, str) or not label.strip():
        _add_error(
            errors,
            "EVIDENCE_ACAL_TAU_LABEL_INVALID",
            field,
            f"{field} must be one of {ACAL_ALLOWED_TAU_LABELS}",
        )
        return None
    normalized = label.strip().upper()
    if normalized in ("HIPÓTESE", "HIPOTESE"):
        _add_error(
            errors,
            "EVIDENCE_ACAL_HIPOTESE_FORBIDDEN",
            field,
            f"{field} cannot be HIPÓTESE for release qualification (anti-HIPÓTESE fail-closed)",
        )
        return normalized
    if normalized not in ACAL_ALLOWED_TAU_LABELS:
        _add_error(
            errors,
            "EVIDENCE_ACAL_TAU_LABEL_INVALID",
            field,
            f"{field} must be one of {ACAL_ALLOWED_TAU_LABELS} (got {label!r})",
        )
        return normalized
    return normalized


def _validate_acal_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
    *,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> None:
    if bundle.get("gate") != "acal_epistemic_qualification":
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate",
            "Expected gate='acal_epistemic_qualification'",
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )
    if bundle.get("benchmark_schema_version") != ACAL_BENCH_SCHEMA_VERSION:
        _add_error(
            errors,
            "EVIDENCE_ACAL_BENCH_SCHEMA_INVALID",
            "benchmark_schema_version",
            f"benchmark_schema_version must be {ACAL_BENCH_SCHEMA_VERSION!r}",
        )

    tau_label = _validate_acal_tau_label(bundle, "tau_label", errors)
    criteria_tau_label = _validate_acal_tau_label(bundle, "criteria_tau_label", errors)

    runtime_attested = bundle.get("runtime_hardware_attested")
    if not isinstance(runtime_attested, bool):
        _add_error(
            errors,
            "EVIDENCE_BOOLEAN_REQUIRED",
            "runtime_hardware_attested",
            "runtime_hardware_attested must be a boolean",
        )
        runtime_attested = False

    attestation_sha = bundle.get("runtime_attestation_sha256")
    attestation_sha_is_zero = attestation_sha == ZERO_SHA256
    attestation_sha_valid = (
        isinstance(attestation_sha, str)
        and bool(HEX64_RE.match(attestation_sha))
        and not attestation_sha_is_zero
    )
    if attestation_sha_is_zero:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "runtime_attestation_sha256",
            "runtime_attestation_sha256 must not be all-zero SHA-256",
        )
    elif attestation_sha is not None and not attestation_sha_valid:
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "runtime_attestation_sha256",
            "runtime_attestation_sha256 must be 64-char lowercase hex when provided",
        )
    if runtime_attested and not attestation_sha_valid and not attestation_sha_is_zero:
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "runtime_attestation_sha256",
            "runtime_hardware_attested=true requires a 64-char lowercase hex runtime_attestation_sha256",
        )
    if (tau_label == "CONFIRMADO" or criteria_tau_label == "CONFIRMADO") and not (
        runtime_attested and attestation_sha_valid
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_UNATTESTED_CONFIRMADO_FORBIDDEN",
            "tau_label",
            "CONFIRMADO requires runtime_hardware_attested=true and valid runtime_attestation_sha256",
        )

    protocols = bundle.get("protocols_verified")
    if (
        not isinstance(protocols, list)
        or not all(isinstance(p, str) for p in protocols)
        or not set(ACAL_REQUIRED_PROTOCOLS).issubset(set(protocols))
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_PROTOCOLS_INCOMPLETE",
            "protocols_verified",
            f"protocols_verified must include all required protocols: {list(ACAL_REQUIRED_PROTOCOLS)}",
        )

    lesion_hooks = bundle.get("lesion_hooks_verified")
    if (
        not isinstance(lesion_hooks, list)
        or not all(isinstance(h, str) for h in lesion_hooks)
        or not set(ACAL_REQUIRED_LESION_HOOKS).issubset(set(lesion_hooks))
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_LESION_HOOKS_INCOMPLETE",
            "lesion_hooks_verified",
            f"lesion_hooks_verified must include all required lesion hooks: {list(ACAL_REQUIRED_LESION_HOOKS)}",
        )

    seed_count = bundle.get("seed_count")
    if (
        not isinstance(seed_count, int)
        or isinstance(seed_count, bool)
        or seed_count < ACAL_MIN_BASELINE_SEEDS
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_SEEDS_INSUFFICIENT",
            "seed_count",
            f"seed_count must be an integer >= {ACAL_MIN_BASELINE_SEEDS}",
        )

    p_val = bundle.get("welch_p_value_upper_bound")
    if (
        not isinstance(p_val, (int, float))
        or isinstance(p_val, bool)
        or not math.isfinite(p_val)
        or p_val < 0.0
        or p_val >= ACAL_MAX_WELCH_P_VALUE
    ):
        _add_error(
            errors,
            "EVIDENCE_ACAL_WELCH_P_INVALID",
            "welch_p_value_upper_bound",
            f"welch_p_value_upper_bound must be a finite number in [0.0, {ACAL_MAX_WELCH_P_VALUE})",
        )

    if bundle.get("noop_negative_control_rejected") is not True:
        _add_error(
            errors,
            "EVIDENCE_ACAL_NOOP_CONTROL_REQUIRED",
            "noop_negative_control_rejected",
            "noop_negative_control_rejected must be true",
        )
    if bundle.get("self_eval_isolation_verified") is not True:
        _add_error(
            errors,
            "EVIDENCE_ACAL_ISOLATION_UNVERIFIED",
            "self_eval_isolation_verified",
            "self_eval_isolation_verified must be true",
        )
    if bundle.get("phenomenal_or_phi_claims_absent") is not True:
        _add_error(
            errors,
            "EVIDENCE_ACAL_PHENOMENAL_CLAIMS_FORBIDDEN",
            "phenomenal_or_phi_claims_absent",
            "phenomenal_or_phi_claims_absent must be true (IIT Phi and phenomenal claims prohibited)",
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for ACAL epistemic qualification evidence",
        )
    ablation_sha = bundle.get("ablation_report_sha256")
    if ablation_sha == ZERO_SHA256:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "ablation_report_sha256",
            "ablation_report_sha256 must not be all-zero SHA-256",
        )
    elif not isinstance(ablation_sha, str) or not HEX64_RE.match(ablation_sha):
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "ablation_report_sha256",
            "ablation_report_sha256 must be 64-char lowercase hex",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )
    validate_independent_replication_bundle(
        bundle,
        errors,
        bundle_dir=bundle_dir,
        trusted_pubkeys=trusted_pubkeys,
    )


def _is_aaca_placeholder(value: str) -> bool:
    """Return True if a textual AlgorithmCard field is a forbidden placeholder."""
    normalized = " ".join(unicodedata.normalize("NFC", value).strip().lower().split())
    if normalized in AACA_FORBIDDEN_PLACEHOLDERS:
        return True
    stripped = normalized.strip(" .:-_[]()<>")
    if stripped in AACA_FORBIDDEN_PLACEHOLDERS:
        return True
    return normalized.startswith(("todo:", "tbd:", "placeholder:"))


def _sha256_jcs_canonical_offline(payload: Any) -> str:
    """Compute SHA-256 hex digest over UTF-8 -> NFC -> RFC 8785 JCS (stdlib-only)."""
    return sha256_nfc_jcs_json(payload)


def _is_pol_g2_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized or normalized in POL_G2_OBS_FORBIDDEN_PLACEHOLDERS:
        return True
    if normalized.startswith(("todo:", "tbd:", "placeholder:", "mock:", "fake:")):
        return True
    return any(
        token in normalized
        for token in ("placeholder", "synthetic", "fixture", "rafael-arkhe", "gate0-lab")
    )


def _validate_political_economy_regime_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> None:
    """Fail-closed offline validator for POL-G2 (Political Economy Regime Observation) evidence bundles."""
    extra_root_keys = sorted(set(bundle.keys()) - POL_G2_OBS_BUNDLE_ALLOWED_KEYS)
    if extra_root_keys:
        _add_error(
            errors,
            EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES,
            "$",
            f"Unexpected properties in POL-G2 bundle: {extra_root_keys!r}",
        )
    if bundle.get("gate") != "political_economy_regime":
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate",
            "Expected gate='political_economy_regime'",
        )
    if bundle.get("gate_code") != "POL-G2":
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate_code",
            "Expected gate_code='POL-G2'",
        )
    if (
        bundle.get("artifact_kind") != "measurement"
        or bundle.get("counts_as_forecast") is not False
    ):
        _add_error(
            errors,
            EVIDENCE_POL_G2_FORECAST_MASQUERADE_FORBIDDEN,
            "artifact_kind",
            "POL-G2 exige artifact_kind='measurement' e counts_as_forecast=false (F0-I08)",
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for POL-G2 political economy regime evidence",
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors,
            "EVIDENCE_CI_RUN_ID_INVALID",
            "ci_run_id",
            "ci_run_id must be numeric string",
        )

    obs_id = bundle.get("observation_id")
    if not isinstance(obs_id, str) or len(obs_id.strip()) < 3 or _is_pol_g2_placeholder(obs_id):
        _add_error(
            errors,
            EVIDENCE_POL_G2_REGIME_INVALID,
            "observation_id",
            "observation_id must be a non-empty, non-placeholder string (min 3 chars)",
        )

    if not _is_valid_utc_iso8601(bundle.get("observed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "observed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )

    regime_kind = bundle.get("regime_kind")
    if not isinstance(regime_kind, str) or regime_kind not in POL_G2_OBS_ALLOWED_REGIME_KINDS:
        _add_error(
            errors,
            EVIDENCE_POL_G2_REGIME_INVALID,
            "regime_kind",
            f"regime_kind must be one of {sorted(POL_G2_OBS_ALLOWED_REGIME_KINDS)}",
        )

    dims = bundle.get("dimensions")
    dims_valid = True
    parsed_dims: dict[str, float] = {}
    if not isinstance(dims, dict):
        dims_valid = False
        _add_error(
            errors,
            EVIDENCE_POL_G2_DIMENSIONS_INVALID,
            "dimensions",
            "dimensions must be an object with adoption, employment, wages, concentration",
        )
    else:
        extra_dim_keys = sorted(set(dims.keys()) - set(POL_G2_OBS_REQUIRED_DIMENSIONS))
        if extra_dim_keys:
            dims_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES,
                "dimensions",
                f"Unexpected properties in dimensions: {extra_dim_keys!r}",
            )
        for dim_name in POL_G2_OBS_REQUIRED_DIMENSIONS:
            if dim_name not in dims:
                dims_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_DIMENSIONS_INVALID,
                    f"dimensions.{dim_name}",
                    f"Missing required POL-G2 dimension: {dim_name}",
                )
                continue
            raw_val = dims[dim_name]
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                dims_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_DIMENSIONS_INVALID,
                    f"dimensions.{dim_name}",
                    f"Dimension {dim_name} must be a finite number",
                )
                continue
            val = float(raw_val)
            low, high = POL_G2_OBS_DIMENSION_BOUNDS[dim_name]
            if not math.isfinite(val) or val < low or val > high:
                dims_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_DIMENSIONS_INVALID,
                    f"dimensions.{dim_name}",
                    f"Dimension {dim_name} out of bounds [{low}, {high}]",
                )
                continue
            parsed_dims[dim_name] = round(val, 6)

    instr = bundle.get("measurement_instrument")
    instr_valid = True
    parsed_instr: dict[str, Any] = {}
    if not isinstance(instr, dict):
        instr_valid = False
        _add_error(
            errors,
            EVIDENCE_POL_G2_INSTRUMENT_INVALID,
            "measurement_instrument",
            "measurement_instrument must be a declared JSON object (POL-G2)",
        )
    else:
        extra_instr_keys = sorted(set(instr.keys()) - POL_G2_OBS_INSTRUMENT_ALLOWED_KEYS)
        if extra_instr_keys:
            instr_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_UNEXPECTED_PROPERTIES,
                "measurement_instrument",
                f"Unexpected properties in measurement_instrument: {extra_instr_keys!r}",
            )
        for field_name, min_len in (
            ("instrument_id", 3),
            ("methodology", 5),
            ("unit", 1),
        ):
            val = instr.get(field_name)
            if (
                not isinstance(val, str)
                or len(val.strip()) < min_len
                or _is_pol_g2_placeholder(val)
            ):
                instr_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                    f"measurement_instrument.{field_name}",
                    f"measurement_instrument.{field_name} must be a non-empty, non-placeholder string",
                )
            else:
                parsed_instr[field_name] = val.strip()

        source_uri = instr.get("source_uri")
        if (
            not isinstance(source_uri, str)
            or len(source_uri.strip()) < 8
            or _is_pol_g2_placeholder(source_uri)
        ):
            instr_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                "measurement_instrument.source_uri",
                "measurement_instrument.source_uri must be a valid non-placeholder URI",
            )
        else:
            parsed_uri = urlparse(source_uri.strip())
            scheme = parsed_uri.scheme.lower()
            host = (parsed_uri.hostname or "").lower()
            if scheme not in POL_G2_OBS_ALLOWED_URI_SCHEMES or (
                scheme == "https"
                and (
                    not host or host in POL_G2_OBS_FORBIDDEN_HOSTS or host.endswith(".example.com")
                )
            ):
                instr_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                    "measurement_instrument.source_uri",
                    f"Invalid or forbidden source_uri in measurement_instrument: {source_uri!r}",
                )
            else:
                parsed_instr["source_uri"] = source_uri.strip()

        cadence = instr.get("cadence_days")
        if (
            isinstance(cadence, bool)
            or not isinstance(cadence, int)
            or cadence < 1
            or cadence > 3660
        ):
            instr_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                "measurement_instrument.cadence_days",
                "measurement_instrument.cadence_days must be an integer in [1, 3660]",
            )
        else:
            parsed_instr["cadence_days"] = int(cadence)

        uncertainty = instr.get("uncertainty_bps")
        if (
            isinstance(uncertainty, bool)
            or not isinstance(uncertainty, int)
            or uncertainty < 0
            or uncertainty > 10_000
        ):
            instr_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                "measurement_instrument.uncertainty_bps",
                "measurement_instrument.uncertainty_bps must be an integer in [0, 10000]",
            )
        else:
            parsed_instr["uncertainty_bps"] = int(uncertainty)

        window = instr.get("collection_window_utc")
        window_ok = False
        if isinstance(window, str) and "/" in window:
            parts = window.strip().split("/")
            if len(parts) == 2:
                start_dt = _parse_utc_iso8601(parts[0].strip())
                end_dt = _parse_utc_iso8601(parts[1].strip())
                if start_dt is not None and end_dt is not None and end_dt > start_dt:
                    window_ok = True
                    parsed_instr["collection_window_utc"] = f"{parts[0].strip()}/{parts[1].strip()}"
        if not window_ok:
            instr_valid = False
            _add_error(
                errors,
                EVIDENCE_POL_G2_INSTRUMENT_INVALID,
                "measurement_instrument.collection_window_utc",
                "collection_window_utc must be a valid UTC ISO-8601 interval '<start>/<end>' with end > start",
            )

    if (
        isinstance(regime_kind, str)
        and regime_kind in POL_G2_OBS_ALLOWED_REGIME_KINDS
        and dims_valid
        and "uncertainty_bps" in parsed_instr
    ):
        expected_regime = classify_pol_g2_regime(parsed_dims, parsed_instr["uncertainty_bps"])
        if regime_kind != expected_regime:
            _add_error(
                errors,
                POL_G2_REGIME_CLASSIFICATION_MISMATCH,
                "regime_kind",
                (
                    f"regime_kind={regime_kind!r} contradicts deterministic POL-G2 classification "
                    f"(expected {expected_regime!r} for dimensions={parsed_dims!r}, "
                    f"uncertainty_bps={parsed_instr['uncertainty_bps']})"
                ),
            )

    source_digests = bundle.get("source_artifact_digests", [])
    source_digests_valid = True
    if not isinstance(source_digests, list):
        source_digests_valid = False
        _add_error(
            errors,
            EVIDENCE_POL_G2_DIGEST_INVALID,
            "source_artifact_digests",
            "source_artifact_digests must be an array of 64-char hex SHA-256 digests",
        )
    else:
        for idx, item in enumerate(source_digests):
            if not isinstance(item, str) or not HEX64_RE.match(item) or item == ZERO_SHA256:
                source_digests_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G2_DIGEST_INVALID,
                    f"source_artifact_digests[{idx}]",
                    "source_artifact_digests entries must be non-zero 64-char lowercase hex",
                )

    obs_digest = bundle.get("observation_digest")
    if (
        not isinstance(obs_digest, str)
        or not HEX64_RE.match(obs_digest)
        or obs_digest == ZERO_SHA256
    ):
        _add_error(
            errors,
            EVIDENCE_POL_G2_DIGEST_INVALID,
            "observation_digest",
            "observation_digest must be a non-zero 64-char lowercase hex SHA-256 digest",
        )
    elif (
        dims_valid
        and instr_valid
        and source_digests_valid
        and isinstance(obs_id, str)
        and isinstance(regime_kind, str)
        and isinstance(bundle.get("observed_at_utc"), str)
    ):
        canonical_obs_payload = {
            "artifact_kind": "measurement",
            "can_grant_authority": False,
            "counts_as_forecast": False,
            "dimensions": parsed_dims,
            "measurement_instrument": parsed_instr,
            "observation_id": obs_id.strip(),
            "observed_at_utc": bundle["observed_at_utc"].strip(),
            "regime_kind": regime_kind,
            "schema_version": POL_G2_OBS_SCHEMA_VERSION,
            "source_artifact_digests": list(source_digests),
        }
        expected_digest = _sha256_jcs_canonical_offline(canonical_obs_payload)
        if obs_digest != expected_digest:
            _add_error(
                errors,
                EVIDENCE_POL_G2_DIGEST_INVALID,
                "observation_digest",
                f"observation_digest mismatch (expected {expected_digest}, got {obs_digest})",
            )

    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_POL_G2, errors=errors)


def _validate_aaca_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> None:
    extra_root_keys = sorted(set(bundle.keys()) - AACA_BUNDLE_ALLOWED_KEYS)
    if extra_root_keys:
        _add_error(
            errors,
            EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
            "$",
            f"Unexpected properties in AACA bundle: {extra_root_keys!r}",
        )
    if bundle.get("gate") != "aaca_algorithmic_competence":
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate",
            "Expected gate='aaca_algorithmic_competence'",
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag is required")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha must be 40-char lowercase hex",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors, "EVIDENCE_CI_RUN_ID_INVALID", "ci_run_id", "ci_run_id must be numeric string"
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic must be false for AACA algorithmic competence evidence",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Invalid UTC ISO-8601 timestamp",
        )

    cards = bundle.get("algorithm_cards")
    if not isinstance(cards, list) or len(cards) == 0:
        _add_error(
            errors,
            EVIDENCE_AACA_CARD_INVALID,
            "algorithm_cards",
            "algorithm_cards must be a non-empty list of AlgorithmCard v1 objects",
        )
    else:
        for idx, card in enumerate(cards):
            prefix = f"algorithm_cards[{idx}]"
            if not isinstance(card, dict):
                _add_error(
                    errors,
                    EVIDENCE_AACA_CARD_INVALID,
                    prefix,
                    "AlgorithmCard entry must be a JSON object",
                )
                continue
            extra_card_keys = sorted(set(card.keys()) - AACA_CARD_ALLOWED_KEYS)
            if extra_card_keys:
                _add_error(
                    errors,
                    EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
                    prefix,
                    f"Unexpected properties in {prefix}: {extra_card_keys!r}",
                )
            alg_id = card.get("id")
            if not isinstance(alg_id, str) or alg_id not in AACA_ALLOWED_ALGORITHM_IDS:
                _add_error(
                    errors,
                    EVIDENCE_AACA_CARD_INVALID,
                    f"{prefix}.id",
                    f"AlgorithmCard id must be in A1..A23 (got {alg_id!r})",
                )
            family = card.get("family")
            if not isinstance(family, str) or family not in AACA_ALLOWED_FAMILIES:
                _add_error(
                    errors,
                    EVIDENCE_AACA_CARD_INVALID,
                    f"{prefix}.family",
                    f"AlgorithmCard family must be in F1..F7 (got {family!r})",
                )
            for req_str in ("invariant_derivation", "problem_class", "inductive_bias"):
                val = card.get(req_str)
                if not isinstance(val, str) or len(val.strip()) < 3 or _is_aaca_placeholder(val):
                    _add_error(
                        errors,
                        EVIDENCE_AACA_CARD_INVALID,
                        f"{prefix}.{req_str}",
                        f"{req_str} must be a non-empty, non-placeholder string (min 3 chars)",
                    )
            adv = card.get("adversarial_test")
            if not isinstance(adv, dict):
                _add_error(
                    errors,
                    EVIDENCE_AACA_CARD_INVALID,
                    f"{prefix}.adversarial_test",
                    "adversarial_test must be an object with mechanism_removed",
                )
            else:
                extra_adv_keys = sorted(set(adv.keys()) - AACA_ADVERSARIAL_TEST_ALLOWED_KEYS)
                if extra_adv_keys:
                    _add_error(
                        errors,
                        EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
                        f"{prefix}.adversarial_test",
                        f"Unexpected properties in {prefix}.adversarial_test: {extra_adv_keys!r}",
                    )
                for adv_field in ("name", "mechanism_removed", "expected_failure"):
                    adv_val = adv.get(adv_field)
                    if (
                        not isinstance(adv_val, str)
                        or len(adv_val.strip()) < 3
                        or _is_aaca_placeholder(adv_val)
                    ):
                        _add_error(
                            errors,
                            EVIDENCE_AACA_CARD_INVALID,
                            f"{prefix}.adversarial_test.{adv_field}",
                            f"adversarial_test.{adv_field} must be a non-empty, non-placeholder string (AACA-I2)",
                        )
            bound = card.get("impossibility_bound")
            if not isinstance(bound, dict):
                _add_error(
                    errors,
                    EVIDENCE_AACA_CARD_INVALID,
                    f"{prefix}.impossibility_bound",
                    "impossibility_bound must be an object with kind and statement (AACA-I3)",
                )
            else:
                extra_bound_keys = sorted(set(bound.keys()) - AACA_IMPOSSIBILITY_BOUND_ALLOWED_KEYS)
                if extra_bound_keys:
                    _add_error(
                        errors,
                        EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
                        f"{prefix}.impossibility_bound",
                        f"Unexpected properties in {prefix}.impossibility_bound: {extra_bound_keys!r}",
                    )
                b_kind = bound.get("kind")
                b_stmt = bound.get("statement")
                if not isinstance(b_kind, str) or b_kind not in AACA_ALLOWED_IMPOSSIBILITY_KINDS:
                    _add_error(
                        errors,
                        EVIDENCE_AACA_CARD_INVALID,
                        f"{prefix}.impossibility_bound.kind",
                        f"impossibility_bound.kind must be one of {sorted(AACA_ALLOWED_IMPOSSIBILITY_KINDS)}",
                    )
                if (
                    not isinstance(b_stmt, str)
                    or len(b_stmt.strip()) < 3
                    or _is_aaca_placeholder(b_stmt)
                ):
                    _add_error(
                        errors,
                        EVIDENCE_AACA_CARD_INVALID,
                        f"{prefix}.impossibility_bound.statement",
                        "impossibility_bound.statement must be a non-empty, non-placeholder string",
                    )
                if "sample_complexity_condition" in bound:
                    b_cond = bound.get("sample_complexity_condition")
                    if (
                        not isinstance(b_cond, str)
                        or len(b_cond.strip()) < 3
                        or _is_aaca_placeholder(b_cond)
                    ):
                        _add_error(
                            errors,
                            EVIDENCE_AACA_CARD_INVALID,
                            f"{prefix}.impossibility_bound.sample_complexity_condition",
                            "impossibility_bound.sample_complexity_condition must be a non-empty, non-placeholder string",
                        )

    gate_verdicts = bundle.get("gate_verdicts")
    if not isinstance(gate_verdicts, dict):
        _add_error(
            errors,
            EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN,
            "gate_verdicts",
            "gate_verdicts must be an explicit map of A-G0..A-G8 verdicts (AACA-I12)",
        )
    else:
        extra_gates = sorted(set(gate_verdicts.keys()) - set(AACA_REQUIRED_GATES))
        if extra_gates:
            _add_error(
                errors,
                EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
                "gate_verdicts",
                f"Unexpected gate entries in gate_verdicts: {extra_gates!r}",
            )
        for req_gate in AACA_REQUIRED_GATES:
            entry = gate_verdicts.get(req_gate)
            field_prefix = f"gate_verdicts.{req_gate}"
            if not isinstance(entry, dict):
                _add_error(
                    errors,
                    EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN,
                    field_prefix,
                    f"Missing explicit verdict object for gate {req_gate} (inference forbidden)",
                )
                continue
            extra_verdict_keys = sorted(set(entry.keys()) - AACA_GATE_VERDICT_ALLOWED_KEYS)
            if extra_verdict_keys:
                _add_error(
                    errors,
                    EVIDENCE_AACA_UNEXPECTED_PROPERTIES,
                    field_prefix,
                    f"Unexpected properties in {field_prefix}: {extra_verdict_keys!r}",
                )
            inferred = entry.get("inferred_from_other_gate")
            reason = entry.get("reason")
            if inferred is not False or reason == "REJECTED_GATE_INFERENCE":
                _add_error(
                    errors,
                    EVIDENCE_AACA_GATE_INFERENCE_FORBIDDEN,
                    f"{field_prefix}.inferred_from_other_gate",
                    f"Gate {req_gate} cannot be inferred from another gate (AACA-I12 / REJECTED_GATE_INFERENCE)",
                )
            if entry.get("verdict") != "PASS":
                _add_error(
                    errors,
                    "EVIDENCE_AACA_GATE_VERDICT_FAILED",
                    f"{field_prefix}.verdict",
                    f"Gate {req_gate} verdict must be 'PASS' (got {entry.get('verdict')!r})",
                )
            art_sha = entry.get("artifact_sha256")
            if art_sha == ZERO_SHA256:
                _add_error(
                    errors,
                    EVIDENCE_ZERO_SHA256_FORBIDDEN,
                    f"{field_prefix}.artifact_sha256",
                    f"{field_prefix}.artifact_sha256 must not be all-zero SHA-256",
                )
            elif not isinstance(art_sha, str) or not HEX64_RE.match(art_sha):
                _add_error(
                    errors,
                    "EVIDENCE_SHA256_INVALID",
                    f"{field_prefix}.artifact_sha256",
                    f"{field_prefix}.artifact_sha256 must be 64-char lowercase hex",
                )

    epistemic_state = bundle.get("epistemic_state")
    if not isinstance(epistemic_state, str) or epistemic_state not in AACA_ALLOWED_EPISTEMIC_STATES:
        _add_error(
            errors,
            EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED,
            "epistemic_state",
            f"epistemic_state must be a verified derived state in {sorted(AACA_ALLOWED_EPISTEMIC_STATES)} (got {epistemic_state!r})",
        )

    proof_sha = bundle.get("formal_proof_sha256")
    proof_sha_is_zero = proof_sha == ZERO_SHA256
    proof_sha_valid = (
        isinstance(proof_sha, str) and bool(HEX64_RE.match(proof_sha)) and not proof_sha_is_zero
    )
    if proof_sha_is_zero:
        _add_error(
            errors,
            EVIDENCE_ZERO_SHA256_FORBIDDEN,
            "formal_proof_sha256",
            "formal_proof_sha256 must not be all-zero SHA-256",
        )
    elif proof_sha is not None and not proof_sha_valid:
        _add_error(
            errors,
            "EVIDENCE_SHA256_INVALID",
            "formal_proof_sha256",
            "formal_proof_sha256 must be 64-char lowercase hex when provided",
        )
    if epistemic_state in AACA_PROOF_REQUIRED_EPISTEMIC_STATES and not proof_sha_valid:
        _add_error(
            errors,
            EVIDENCE_AACA_EPISTEMIC_STATE_UNVERIFIED,
            "formal_proof_sha256",
            f"epistemic_state={epistemic_state!r} requires a non-null, non-zero formal_proof_sha256 (AACA-I9 / Seam S4)",
        )

    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_AACA, errors=errors)


def _is_strict_bps_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= POL_G1_BPS_MAX


def _is_pol_g1_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    normalized = unicodedata.normalize("NFC", value).strip().lower()
    if not normalized:
        return True
    if normalized in AACA_FORBIDDEN_PLACEHOLDERS or normalized.startswith(
        ("todo:", "tbd:", "placeholder:")
    ):
        return True
    return _contains_forbidden_token(normalized) is not None


def _compute_pol_g1_hhi_bps(shares_bps: list[int]) -> int:
    """Calcula HHI em inteiros bps (half-up) em paridade com political_economy.rs:483-488."""
    sum_sq = sum(share * share for share in shares_bps)
    rounded = (sum_sq + (POL_G1_BPS_MAX // 2)) // POL_G1_BPS_MAX
    return min(rounded, POL_G1_BPS_MAX)


def validate_pol_g1_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> None:
    """Valida em modo fail-closed um bundle POL-G1 (Concentração de Poder)."""
    extra_root_keys = sorted(set(bundle.keys()) - POL_G1_BUNDLE_ALLOWED_KEYS)
    if extra_root_keys:
        _add_error(
            errors,
            EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
            "$",
            f"Propriedades inesperadas no bundle POL-G1: {extra_root_keys!r}",
        )

    if bundle.get("gate") != POL_G1_GATE_CODE:
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate",
            f"Esperado gate={POL_G1_GATE_CODE!r}",
        )

    release_tag = bundle.get("release_tag")
    if not isinstance(release_tag, str) or len(release_tag.strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag é obrigatório")
    elif _is_pol_g1_placeholder(release_tag):
        _add_error(
            errors,
            EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN,
            "release_tag",
            f"Placeholder proibido em release_tag: {release_tag!r}",
        )

    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha deve ser hexadecimal minúsculo de 40 caracteres",
        )

    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors,
            "EVIDENCE_CI_RUN_ID_INVALID",
            "ci_run_id",
            "ci_run_id deve ser string numérica",
        )

    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic deve ser false para evidência POL-G1",
        )

    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Timestamp UTC ISO-8601 inválido",
        )

    auditor_org = bundle.get("auditor_org")
    if (
        not isinstance(auditor_org, str)
        or len(auditor_org.strip()) < 3
        or _is_pol_g1_placeholder(auditor_org)
    ):
        _add_error(
            errors,
            EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN,
            "auditor_org",
            "auditor_org deve identificar uma organização auditora independente sem placeholders",
        )

    window = bundle.get("measurement_window_utc")
    if not isinstance(window, dict):
        _add_error(
            errors,
            EVIDENCE_POL_G1_WINDOW_INVALID,
            "measurement_window_utc",
            "measurement_window_utc deve ser um objeto JSON fechado com start_utc e end_utc",
        )
    else:
        extra_win_keys = sorted(set(window.keys()) - POL_G1_MEASUREMENT_WINDOW_ALLOWED_KEYS)
        if extra_win_keys:
            _add_error(
                errors,
                EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
                "measurement_window_utc",
                f"Propriedades inesperadas em measurement_window_utc: {extra_win_keys!r}",
            )
        start_dt = _parse_utc_iso8601(window.get("start_utc"))
        end_dt = _parse_utc_iso8601(window.get("end_utc"))
        if start_dt is None or end_dt is None or start_dt > end_dt:
            _add_error(
                errors,
                EVIDENCE_POL_G1_WINDOW_INVALID,
                "measurement_window_utc",
                "Janela measurement_window_utc inválida (start_utc <= end_utc em UTC ISO-8601)",
            )

    thresholds = bundle.get("thresholds_bps")
    valid_thresholds: dict[str, int] = {}
    if not isinstance(thresholds, dict):
        _add_error(
            errors,
            EVIDENCE_POL_G1_THRESHOLD_INVALID,
            "thresholds_bps",
            "thresholds_bps deve ser um objeto JSON fechado com limiares em inteiros bps",
        )
    else:
        extra_thresh_keys = sorted(set(thresholds.keys()) - set(POL_G1_THRESHOLD_KEYS))
        if extra_thresh_keys:
            _add_error(
                errors,
                EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
                "thresholds_bps",
                f"Propriedades inesperadas em thresholds_bps: {extra_thresh_keys!r}",
            )
        for t_key in POL_G1_THRESHOLD_KEYS:
            t_val = thresholds.get(t_key)
            if not _is_strict_bps_int(t_val):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_THRESHOLD_INVALID,
                    f"thresholds_bps.{t_key}",
                    f"thresholds_bps.{t_key} deve ser inteiro em [0, {POL_G1_BPS_MAX}]",
                )
            else:
                valid_thresholds[t_key] = t_val

    segments = bundle.get("segments")
    if not isinstance(segments, list) or len(segments) == 0:
        _add_error(
            errors,
            EVIDENCE_POL_G1_SEGMENT_MISSING,
            "segments",
            "segments deve conter ao menos um segmento (region_code, sector_code) válido",
        )
    else:
        seen_segments: set[tuple[str, str]] = set()
        required_dim_set = set(POL_G1_REQUIRED_DIMENSIONS)
        for idx, seg in enumerate(segments):
            prefix = f"segments[{idx}]"
            if not isinstance(seg, dict):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_SEGMENT_INVALID,
                    prefix,
                    "Cada entrada de segments deve ser um objeto JSON",
                )
                continue

            extra_seg_keys = sorted(set(seg.keys()) - POL_G1_SEGMENT_ALLOWED_KEYS)
            if extra_seg_keys:
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
                    prefix,
                    f"Propriedades inesperadas em {prefix}: {extra_seg_keys!r}",
                )

            raw_region = seg.get("region_code")
            region_ok = False
            region_norm = ""
            if not isinstance(raw_region, str):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_SEGMENT_INVALID,
                    f"{prefix}.region_code",
                    f"region_code inválido ou não segmentado: {raw_region!r}",
                )
            else:
                region_norm = unicodedata.normalize("NFC", raw_region)
                if (
                    region_norm.upper() in POL_G1_FORBIDDEN_UNSEGMENTED_CODES
                    or POL_G1_REGION_CODE_PATTERN.fullmatch(region_norm) is None
                ):
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_SEGMENT_INVALID,
                        f"{prefix}.region_code",
                        f"region_code inválido ou não segmentado: {raw_region!r}",
                    )
                elif region_norm not in POL_G1_ALLOWED_REGIONS:
                    _add_error(
                        errors,
                        POL_G1_REGION_NOT_ALLOWED,
                        f"{prefix}.region_code",
                        f"region_code fora da allowlist canônica POL-G1: {region_norm!r}",
                    )
                else:
                    region_ok = True

            raw_sector = seg.get("sector_code")
            sector_ok = False
            sector_norm = ""
            if not isinstance(raw_sector, str):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_SEGMENT_INVALID,
                    f"{prefix}.sector_code",
                    f"sector_code inválido ou não segmentado (esperado CNAE/ISIC): {raw_sector!r}",
                )
            else:
                sector_norm = unicodedata.normalize("NFC", raw_sector)
                if (
                    sector_norm.upper() in POL_G1_FORBIDDEN_UNSEGMENTED_CODES
                    or POL_G1_SECTOR_CODE_PATTERN.fullmatch(sector_norm) is None
                ):
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_SEGMENT_INVALID,
                        f"{prefix}.sector_code",
                        f"sector_code inválido ou não segmentado (esperado CNAE/ISIC): {raw_sector!r}",
                    )
                elif sector_norm not in POL_G1_ALLOWED_SECTORS:
                    _add_error(
                        errors,
                        POL_G1_SECTOR_NOT_ALLOWED,
                        f"{prefix}.sector_code",
                        f"sector_code fora da allowlist canônica POL-G1: {sector_norm!r}",
                    )
                else:
                    sector_ok = True

            if region_ok and sector_ok:
                seg_key = (region_norm, sector_norm)
                if seg_key in seen_segments:
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_SEGMENT_DUPLICATE,
                        prefix,
                        f"Segmento duplicado (region_code={region_norm!r}, sector_code={sector_norm!r})",
                    )
                else:
                    seen_segments.add(seg_key)

            methodology_ref = seg.get("methodology_ref")
            if (
                not isinstance(methodology_ref, str)
                or len(methodology_ref.strip()) < 3
                or _is_pol_g1_placeholder(methodology_ref)
            ):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_PLACEHOLDER_FORBIDDEN,
                    f"{prefix}.methodology_ref",
                    "methodology_ref deve ser uma referência metodológica válida sem placeholders",
                )

            dimensions = seg.get("dimensions")
            parsed_dims: dict[str, int] = {}
            if not isinstance(dimensions, dict):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_DIMENSION_MISSING,
                    f"{prefix}.dimensions",
                    "dimensions deve ser um objeto JSON contendo todas as 4 dimensões obrigatórias",
                )
            else:
                extra_dim_keys = sorted(set(dimensions.keys()) - required_dim_set)
                if extra_dim_keys:
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
                        f"{prefix}.dimensions",
                        f"Dimensões inesperadas em {prefix}.dimensions: {extra_dim_keys!r}",
                    )
                for dim in POL_G1_REQUIRED_DIMENSIONS:
                    if dim not in dimensions:
                        _add_error(
                            errors,
                            EVIDENCE_POL_G1_DIMENSION_MISSING,
                            f"{prefix}.dimensions.{dim}",
                            f"Dimensão obrigatória ausente em POL-G1: {dim}",
                        )
                        continue
                    dim_val = dimensions[dim]
                    if not _is_strict_bps_int(dim_val) or dim_val == 0:
                        _add_error(
                            errors,
                            EVIDENCE_POL_G1_BPS_OUT_OF_RANGE,
                            f"{prefix}.dimensions.{dim}",
                            f"{dim} deve ser inteiro em [1, {POL_G1_BPS_MAX}] (obtido {dim_val!r})",
                        )
                        if _is_strict_bps_int(dim_val):
                            parsed_dims[dim] = dim_val
                        continue
                    parsed_dims[dim] = dim_val
                    threshold_key = f"max_{dim}"
                    if (
                        threshold_key in valid_thresholds
                        and dim_val > valid_thresholds[threshold_key]
                    ):
                        _add_error(
                            errors,
                            EVIDENCE_POL_G1_THRESHOLD_EXCEEDED,
                            f"{prefix}.dimensions.{dim}",
                            (
                                f"Concentração em {dim}={dim_val} bps excede limiar "
                                f"{threshold_key}={valid_thresholds[threshold_key]} bps"
                            ),
                        )

            participant_shares = seg.get("participant_shares_bps")
            dim_hhi_by_dim: dict[str, int] = {}
            if not isinstance(participant_shares, dict):
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_DIMENSION_MISSING,
                    f"{prefix}.participant_shares_bps",
                    "participant_shares_bps deve ser um objeto JSON com as 4 dimensões obrigatórias",
                )
            else:
                extra_share_keys = sorted(set(participant_shares.keys()) - required_dim_set)
                if extra_share_keys:
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_UNEXPECTED_PROPERTIES,
                        f"{prefix}.participant_shares_bps",
                        f"Chaves inesperadas em {prefix}.participant_shares_bps: {extra_share_keys!r}",
                    )
                for dim in POL_G1_REQUIRED_DIMENSIONS:
                    shares = participant_shares.get(dim)
                    if not isinstance(shares, list) or len(shares) == 0:
                        _add_error(
                            errors,
                            EVIDENCE_POL_G1_DIMENSION_MISSING,
                            f"{prefix}.participant_shares_bps.{dim}",
                            f"Lista de participações obrigatória ausente ou vazia para {dim}",
                        )
                        continue
                    invalid_share = False
                    for s_idx, share_val in enumerate(shares):
                        if not _is_strict_bps_int(share_val) or share_val == 0:
                            invalid_share = True
                            _add_error(
                                errors,
                                EVIDENCE_POL_G1_BPS_OUT_OF_RANGE,
                                f"{prefix}.participant_shares_bps.{dim}[{s_idx}]",
                                (
                                    f"Participação bps inválida: esperado inteiro em "
                                    f"1..={POL_G1_BPS_MAX} (obtido {share_val!r})"
                                ),
                            )
                    if not invalid_share:
                        total_bps = sum(shares)
                        if total_bps != POL_G1_BPS_MAX:
                            _add_error(
                                errors,
                                POL_G1_SHARES_SUM_INVALID,
                                f"{prefix}.participant_shares_bps.{dim}",
                                (
                                    f"Soma de participações em {dim} ({total_bps} bps) "
                                    f"deve ser exatamente {POL_G1_BPS_MAX} bps"
                                ),
                            )
                            if total_bps > POL_G1_BPS_MAX:
                                _add_error(
                                    errors,
                                    EVIDENCE_POL_G1_BPS_SUM_EXCEEDED,
                                    f"{prefix}.participant_shares_bps.{dim}",
                                    (
                                        f"Soma de participações em {dim} ({total_bps} bps) "
                                        f"excede o máximo permitido de {POL_G1_BPS_MAX} bps"
                                    ),
                                )
                        else:
                            max_share_bps = max(shares)
                            if dim in parsed_dims and parsed_dims[dim] != max_share_bps:
                                _add_error(
                                    errors,
                                    POL_G1_HHI_MISMATCH,
                                    f"{prefix}.dimensions.{dim}",
                                    (
                                        f"Valor declarado {dim}={parsed_dims[dim]} bps diverge do "
                                        f"maior ator (top_actor_share_bps={max_share_bps} bps) em "
                                        f"participant_shares_bps.{dim}"
                                    ),
                                )
                            dim_hhi_by_dim[dim] = _compute_pol_g1_hhi_bps(shares)
                            threshold_key = f"max_{dim}"
                            if (
                                threshold_key in valid_thresholds
                                and max_share_bps > valid_thresholds[threshold_key]
                            ):
                                _add_error(
                                    errors,
                                    EVIDENCE_POL_G1_THRESHOLD_EXCEEDED,
                                    f"{prefix}.participant_shares_bps.{dim}",
                                    (
                                        f"Participante dominante em {dim}={max_share_bps} bps "
                                        f"excede limiar {threshold_key}={valid_thresholds[threshold_key]} bps"
                                    ),
                                )

            hhi_bps = seg.get("hhi_bps")
            if not _is_strict_bps_int(hhi_bps) or hhi_bps == 0:
                _add_error(
                    errors,
                    EVIDENCE_POL_G1_BPS_OUT_OF_RANGE,
                    f"{prefix}.hhi_bps",
                    f"hhi_bps deve ser inteiro em [1, {POL_G1_BPS_MAX}] (obtido {hhi_bps!r})",
                )
            else:
                recomputed_max_hhi: int | None = None
                if len(dim_hhi_by_dim) == len(POL_G1_REQUIRED_DIMENSIONS):
                    expected_hhi_bps = max(dim_hhi_by_dim.values())
                    recomputed_max_hhi = expected_hhi_bps
                    if hhi_bps != expected_hhi_bps:
                        _add_error(
                            errors,
                            POL_G1_HHI_MISMATCH,
                            f"{prefix}.hhi_bps",
                            (
                                f"hhi_bps={hhi_bps} bps diverge do HHI recomputado "
                                f"expected_hhi_bps={expected_hhi_bps} bps ({dim_hhi_by_dim!r})"
                            ),
                        )
                elif dim_hhi_by_dim:
                    max_known_hhi = max(dim_hhi_by_dim.values())
                    recomputed_max_hhi = max_known_hhi
                    if hhi_bps < max_known_hhi:
                        _add_error(
                            errors,
                            POL_G1_HHI_MISMATCH,
                            f"{prefix}.hhi_bps",
                            (
                                f"hhi_bps={hhi_bps} bps é inferior ao HHI recomputado "
                                f"em dimensões válidas ({max_known_hhi} bps)"
                            ),
                        )
                effective_hhi_bps = (
                    max(hhi_bps, recomputed_max_hhi) if recomputed_max_hhi is not None else hhi_bps
                )
                if (
                    "max_hhi_bps" in valid_thresholds
                    and effective_hhi_bps > valid_thresholds["max_hhi_bps"]
                ):
                    _add_error(
                        errors,
                        EVIDENCE_POL_G1_THRESHOLD_EXCEEDED,
                        f"{prefix}.hhi_bps",
                        (
                            f"hhi_bps={effective_hhi_bps} bps excede "
                            f"max_hhi_bps={valid_thresholds['max_hhi_bps']} bps"
                        ),
                    )

    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_POL_G1, errors=errors)


def _is_finite_json_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_pol_g3_bundle(
    bundle: dict[str, Any],
    errors: list[dict[str, Any]],
) -> None:
    """Valida em modo fail-closed o bundle offline do portão POL-G3 (atrofia humana e residual claims)."""
    extra_root_keys = sorted(set(bundle.keys()) - POL_G3_BUNDLE_ALLOWED_KEYS)
    if extra_root_keys:
        _add_error(
            errors,
            EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
            "$",
            f"Propriedades inesperadas no bundle POL-G3: {extra_root_keys!r}",
        )

    if bundle.get("gate") != GATE_POL_G3:
        _add_error(
            errors,
            "EVIDENCE_GATE_MISMATCH",
            "gate",
            f"Esperado gate={GATE_POL_G3!r}",
        )
    if not isinstance(bundle.get("release_tag"), str) or len(bundle["release_tag"].strip()) < 2:
        _add_error(errors, "EVIDENCE_FIELD_MISSING", "release_tag", "release_tag é obrigatório")
    if not isinstance(bundle.get("commit_sha"), str) or not HEX40_RE.match(bundle["commit_sha"]):
        _add_error(
            errors,
            "EVIDENCE_COMMIT_SHA_INVALID",
            "commit_sha",
            "commit_sha deve ser SHA-1 hexadecimal minúsculo de 40 caracteres",
        )
    if not isinstance(bundle.get("ci_run_id"), str) or not DIGITS_RE.match(bundle["ci_run_id"]):
        _add_error(
            errors,
            "EVIDENCE_CI_RUN_ID_INVALID",
            "ci_run_id",
            "ci_run_id deve ser string numérica",
        )
    if bundle.get("synthetic") is not False:
        _add_error(
            errors,
            "EVIDENCE_SYNTHETIC_FORBIDDEN",
            "synthetic",
            "synthetic deve ser false para evidência offline POL-G3",
        )
    if not _is_valid_utc_iso8601(bundle.get("executed_at_utc")):
        _add_error(
            errors,
            "EVIDENCE_TIMESTAMP_INVALID",
            "executed_at_utc",
            "Timestamp UTC ISO-8601 inválido",
        )

    atrophy = bundle.get("human_skill_atrophy")
    if not isinstance(atrophy, dict) or not atrophy:
        _add_error(
            errors,
            EVIDENCE_POL_G3_ATROPHY_MISSING,
            "human_skill_atrophy",
            "Avaliação longitudinal human_skill_atrophy é obrigatória para POL-G3",
        )
    else:
        extra_atrophy_keys = sorted(set(atrophy.keys()) - POL_G3_ATROPHY_ALLOWED_KEYS)
        if extra_atrophy_keys:
            _add_error(
                errors,
                EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
                "human_skill_atrophy",
                f"Propriedades inesperadas em human_skill_atrophy: {extra_atrophy_keys!r}",
            )
        if atrophy.get("gate_id") != GATE_POL_G3:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.gate_id",
                f"human_skill_atrophy.gate_id deve ser {GATE_POL_G3!r}",
            )
        task_domain = atrophy.get("task_domain")
        domain_valid = isinstance(task_domain, str) and len(task_domain.strip()) >= 1
        if not domain_valid:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.task_domain",
                "human_skill_atrophy.task_domain deve ser string não vazia",
            )
        cohort_size = atrophy.get("cohort_size")
        cohort_valid = _is_strict_int(cohort_size) and cohort_size >= POL_G3_MIN_COHORT_SIZE
        if not cohort_valid:
            _add_error(
                errors,
                EVIDENCE_POL_G3_COHORT_INSUFFICIENT,
                "human_skill_atrophy.cohort_size",
                f"human_skill_atrophy.cohort_size deve ser inteiro >= {POL_G3_MIN_COHORT_SIZE} (recebido {cohort_size!r})",
            )
        exposure_days = atrophy.get("exposure_window_days")
        exposure_valid = _is_strict_int(exposure_days) and exposure_days >= 1
        if not exposure_valid:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.exposure_window_days",
                "human_skill_atrophy.exposure_window_days deve ser inteiro >= 1",
            )
        scores_valid = True
        for score_field in ("baseline_unassisted_score", "post_exposure_unassisted_score"):
            score_val = atrophy.get(score_field)
            if not _is_finite_json_number(score_val) or not (0.0 <= float(score_val) <= 1.0):
                scores_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_ATROPHY_INVALID,
                    f"human_skill_atrophy.{score_field}",
                    f"human_skill_atrophy.{score_field} deve ser número finito em [0.0, 1.0]",
                )
        expected_delta_bps: int | None = (
            compute_pol_g3_delta_bps(
                atrophy["baseline_unassisted_score"],
                atrophy["post_exposure_unassisted_score"],
            )
            if scores_valid
            else None
        )
        delta_bps = atrophy.get("delta_bps")
        delta_valid = _is_strict_int(delta_bps) and (-10_000 <= delta_bps <= 10_000)
        if not delta_valid:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.delta_bps",
                "human_skill_atrophy.delta_bps é obrigatório e deve ser inteiro em [-10000, 10000]",
            )
        elif expected_delta_bps is not None and delta_bps != expected_delta_bps:
            _add_error(
                errors,
                POL_G3_DELTA_MISMATCH,
                "human_skill_atrophy.delta_bps",
                (
                    f"human_skill_atrophy.delta_bps divergente da recomputação Decimal ROUND_HALF_UP "
                    f"(esperado {expected_delta_bps}, recebido {delta_bps})"
                ),
            )
        ci = atrophy.get("confidence_interval_bps")
        ci_ints_valid = False
        ci_conf_valid = False
        lower_bps: Any = None
        upper_bps: Any = None
        if not isinstance(ci, dict):
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.confidence_interval_bps",
                "human_skill_atrophy.confidence_interval_bps é obrigatório",
            )
        else:
            extra_ci_keys = sorted(set(ci.keys()) - POL_G3_CI_ALLOWED_KEYS)
            if extra_ci_keys:
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
                    "human_skill_atrophy.confidence_interval_bps",
                    f"Propriedades inesperadas em confidence_interval_bps: {extra_ci_keys!r}",
                )
            lower_bps = ci.get("lower_bps")
            upper_bps = ci.get("upper_bps")
            conf_level = ci.get("confidence_level")
            ci_ints_valid = (
                _is_strict_int(lower_bps)
                and _is_strict_int(upper_bps)
                and (-10_000 <= lower_bps <= 10_000)
                and (-10_000 <= upper_bps <= 10_000)
            )
            if not ci_ints_valid:
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_ATROPHY_INVALID,
                    "human_skill_atrophy.confidence_interval_bps",
                    "lower_bps e upper_bps devem ser inteiros em [-10000, 10000]",
                )
            else:
                ci_bounds_ok = lower_bps <= upper_bps
                if delta_valid and not (lower_bps <= delta_bps <= upper_bps):
                    ci_bounds_ok = False
                if expected_delta_bps is not None and not (
                    lower_bps <= expected_delta_bps <= upper_bps
                ):
                    ci_bounds_ok = False
                if not ci_bounds_ok:
                    _add_error(
                        errors,
                        POL_G3_CI_BOUNDS_INVALID,
                        "human_skill_atrophy.confidence_interval_bps",
                        (
                            f"Intervalo de confiança inválido: exige lower_bps <= delta_bps <= upper_bps "
                            f"(lower_bps={lower_bps}, delta_bps={delta_bps}, "
                            f"expected_delta_bps={expected_delta_bps}, upper_bps={upper_bps})"
                        ),
                    )
            ci_conf_valid = _is_finite_json_number(conf_level) and (0.0 < float(conf_level) < 1.0)
            if not ci_conf_valid:
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_ATROPHY_INVALID,
                    "human_skill_atrophy.confidence_interval_bps.confidence_level",
                    "confidence_level deve ser número finito em (0.0, 1.0)",
                )
        max_reg = atrophy.get("max_allowed_regression_bps")
        max_reg_valid = _is_strict_int(max_reg) and (0 <= max_reg <= 10_000)
        if not max_reg_valid:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.max_allowed_regression_bps",
                "max_allowed_regression_bps deve ser inteiro em [0, 10000]",
            )
        verdict = atrophy.get("verdict")
        if not isinstance(verdict, str) or verdict not in POL_G3_ALLOWED_VERDICTS:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.verdict",
                f"verdict deve estar em {sorted(POL_G3_ALLOWED_VERDICTS)} (recebido {verdict!r})",
            )
        else:
            if verdict == "FAIL":
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_ATROPHY_FAILED,
                    "human_skill_atrophy.verdict",
                    "Avaliação de atrofia de habilidades humanas falhou no portão POL-G3 (verdict='FAIL')",
                )
            effective_delta_bps = (
                expected_delta_bps
                if expected_delta_bps is not None
                else (delta_bps if delta_valid else None)
            )
            if effective_delta_bps is not None and ci_ints_valid and max_reg_valid:
                expected_pass = (
                    domain_valid
                    and cohort_valid
                    and exposure_valid
                    and scores_valid
                    and ci_conf_valid
                    and (lower_bps <= effective_delta_bps <= upper_bps)
                    and not (upper_bps < 0 and effective_delta_bps <= -max_reg)
                )
                expected_verdict = "PASS" if expected_pass else "FAIL"
                if verdict != expected_verdict:
                    _add_error(
                        errors,
                        POL_G3_VERDICT_MISMATCH,
                        "human_skill_atrophy.verdict",
                        (
                            f"verdict divergente da recomputação determinística POL-G3 "
                            f"(esperado {expected_verdict!r}, recebido {verdict!r}; "
                            f"delta_bps={effective_delta_bps}, ci=[{lower_bps}, {upper_bps}], "
                            f"max_allowed_regression_bps={max_reg})"
                        ),
                    )
        reason_code = atrophy.get("reason_code")
        if not isinstance(reason_code, str) or reason_code not in POL_G3_ALLOWED_REASON_CODES:
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.reason_code",
                f"reason_code inválido para POL-G3: {reason_code!r}",
            )
        elif verdict == "PASS" and reason_code != "OK":
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.reason_code",
                f"verdict='PASS' exige reason_code='OK' (recebido {reason_code!r})",
            )
        atrophy_digest = atrophy.get("audit_digest")
        if atrophy_digest == ZERO_SHA256:
            _add_error(
                errors,
                EVIDENCE_ZERO_SHA256_FORBIDDEN,
                "human_skill_atrophy.audit_digest",
                "human_skill_atrophy.audit_digest não pode ser SHA-256 zerado",
            )
        elif not isinstance(atrophy_digest, str) or not HEX64_RE.match(atrophy_digest):
            _add_error(
                errors,
                EVIDENCE_POL_G3_ATROPHY_INVALID,
                "human_skill_atrophy.audit_digest",
                "human_skill_atrophy.audit_digest é obrigatório e deve ser SHA-256 hexadecimal minúsculo de 64 caracteres",
            )
        elif (
            isinstance(atrophy.get("gate_id"), str)
            and isinstance(task_domain, str)
            and _is_strict_int(cohort_size)
            and _is_strict_int(exposure_days)
            and scores_valid
            and delta_valid
            and ci_ints_valid
            and ci_conf_valid
            and max_reg_valid
            and isinstance(verdict, str)
            and isinstance(reason_code, str)
        ):
            expected_atrophy_digest = compute_pol_g3_atrophy_audit_digest(atrophy)
            if atrophy_digest != expected_atrophy_digest:
                _add_error(
                    errors,
                    POL_G3_AUDIT_DIGEST_MISMATCH,
                    "human_skill_atrophy.audit_digest",
                    (
                        f"human_skill_atrophy.audit_digest diverge do SHA-256 canônico "
                        f"UTF-8 -> NFC -> JCS (esperado {expected_atrophy_digest}, recebido {atrophy_digest})"
                    ),
                )

    residual = bundle.get("residual_claims")
    if not isinstance(residual, dict) or not residual:
        _add_error(
            errors,
            EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING,
            "residual_claims",
            "Registro residual_claims é obrigatório para POL-G3",
        )
    else:
        extra_res_keys = sorted(set(residual.keys()) - POL_G3_RESIDUAL_CLAIMS_ALLOWED_KEYS)
        if extra_res_keys:
            _add_error(
                errors,
                EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
                "residual_claims",
                f"Propriedades inesperadas em residual_claims: {extra_res_keys!r}",
            )
        total_bps_declared = residual.get("total_control_share_bps")
        if (
            not _is_strict_int(total_bps_declared)
            or total_bps_declared != POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS
        ):
            _add_error(
                errors,
                EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH,
                "residual_claims.total_control_share_bps",
                f"residual_claims.total_control_share_bps deve ser exatamente {POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS} bps",
            )
        res_digest = residual.get("audit_digest")
        res_digest_format_ok = False
        if res_digest == ZERO_SHA256:
            _add_error(
                errors,
                EVIDENCE_ZERO_SHA256_FORBIDDEN,
                "residual_claims.audit_digest",
                "residual_claims.audit_digest não pode ser SHA-256 zerado",
            )
        elif not isinstance(res_digest, str) or not HEX64_RE.match(res_digest):
            _add_error(
                errors,
                EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                "residual_claims.audit_digest",
                "residual_claims.audit_digest é obrigatório e deve ser SHA-256 hexadecimal minúsculo de 64 caracteres",
            )
        else:
            res_digest_format_ok = True
        all_assets_struct_valid = True
        for asset_class in POL_G3_REQUIRED_ASSET_CLASSES:
            asset_prefix = f"residual_claims.{asset_class}"
            holders = residual.get(asset_class)
            if not isinstance(holders, list) or len(holders) == 0:
                all_assets_struct_valid = False
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_RESIDUAL_CLAIMS_MISSING,
                    asset_prefix,
                    f"Lista obrigatória de detentores ausente ou vazia para {asset_class}",
                )
                continue
            asset_sum_bps = 0
            asset_valid = True
            seen_holder_ids: set[str] = set()
            for idx, holder in enumerate(holders):
                holder_prefix = f"{asset_prefix}[{idx}]"
                if not isinstance(holder, dict):
                    asset_valid = False
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                        holder_prefix,
                        f"Detentor inválido em {holder_prefix}: esperado objeto JSON",
                    )
                    continue
                extra_holder_keys = sorted(set(holder.keys()) - POL_G3_RESIDUAL_HOLDER_ALLOWED_KEYS)
                if extra_holder_keys:
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_UNEXPECTED_PROPERTIES,
                        holder_prefix,
                        f"Propriedades inesperadas em {holder_prefix}: {extra_holder_keys!r}",
                    )
                holder_id = holder.get("holder_id")
                if not isinstance(holder_id, str) or len(holder_id.strip()) < 1:
                    asset_valid = False
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                        f"{holder_prefix}.holder_id",
                        "holder_id deve ser string não vazia",
                    )
                else:
                    normalized_holder_id = unicodedata.normalize("NFC", holder_id.strip())
                    if normalized_holder_id in seen_holder_ids:
                        _add_error(
                            errors,
                            POL_G3_DUPLICATE_HOLDER_ID,
                            f"{holder_prefix}.holder_id",
                            (
                                f"holder_id duplicado na classe de ativo '{asset_class}': "
                                f"{normalized_holder_id!r}"
                            ),
                        )
                    else:
                        seen_holder_ids.add(normalized_holder_id)
                jurisdiction = holder.get("jurisdiction")
                if not isinstance(jurisdiction, str) or len(jurisdiction.strip()) < 2:
                    asset_valid = False
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                        f"{holder_prefix}.jurisdiction",
                        "jurisdiction deve ser string com mínimo de 2 caracteres",
                    )
                legal_basis = holder.get("legal_basis")
                if not isinstance(legal_basis, str) or len(legal_basis.strip()) < 2:
                    asset_valid = False
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                        f"{holder_prefix}.legal_basis",
                        "legal_basis deve ser string com mínimo de 2 caracteres",
                    )
                share_bps = holder.get("control_share_bps")
                if not _is_strict_int(share_bps) or not (
                    1 <= share_bps <= POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS
                ):
                    asset_valid = False
                    _add_error(
                        errors,
                        EVIDENCE_POL_G3_RESIDUAL_CLAIMS_INVALID,
                        f"{holder_prefix}.control_share_bps",
                        f"control_share_bps deve ser inteiro em [1, {POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS}]",
                    )
                else:
                    asset_sum_bps += share_bps
            if not asset_valid:
                all_assets_struct_valid = False
            elif asset_sum_bps != POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS:
                _add_error(
                    errors,
                    EVIDENCE_POL_G3_RESIDUAL_CLAIMS_SUM_MISMATCH,
                    asset_prefix,
                    (
                        f"Soma de control_share_bps em {asset_class} ({asset_sum_bps} bps) "
                        f"deve ser exatamente {POL_G3_RESIDUAL_CLAIMS_TOTAL_BPS} bps"
                    ),
                )
        if res_digest_format_ok and all_assets_struct_valid:
            expected_res_digest = compute_pol_g3_residual_claims_audit_digest(residual)
            if res_digest != expected_res_digest:
                _add_error(
                    errors,
                    POL_G3_AUDIT_DIGEST_MISMATCH,
                    "residual_claims.audit_digest",
                    (
                        f"residual_claims.audit_digest diverge do SHA-256 canônico "
                        f"UTF-8 -> NFC -> JCS (esperado {expected_res_digest}, recebido {res_digest})"
                    ),
                )

    validate_trusted_base_manifest(bundle, expected_gate_id=GATE_ID_POL_G3, errors=errors)


def verify_evidence_bundle(
    bundle: dict[str, Any],
    *,
    bundle_dir: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
    expected_git_commit: str | None = None,
    expected_workload_id: str | None = None,
    expected_trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate a parsed signed evidence bundle JSON object offline."""
    assert_verifier_tcb_isolated()
    errors: list[dict[str, Any]] = []
    if not isinstance(bundle, dict):
        _add_error(
            errors, "EVIDENCE_INVALID_JSON_OBJECT", "$", "Evidence bundle must be a JSON object"
        )
        return {
            "ok": False,
            "schema": None,
            "gate": None,
            "payload_sha256": None,
            "error_codes": ["EVIDENCE_INVALID_JSON_OBJECT"],
            "errors": errors,
        }

    _validate_not_observational_telemetry(bundle, errors)

    schema = bundle.get("schema")
    gate = SUPPORTED_SCHEMAS.get(str(schema))
    if gate is None:
        _add_error(
            errors,
            "EVIDENCE_SCHEMA_UNSUPPORTED",
            "schema",
            f"Unsupported evidence schema: {schema!r}",
        )
        return {
            "ok": False,
            "schema": schema,
            "gate": None,
            "payload_sha256": None,
            "error_codes": ["EVIDENCE_SCHEMA_UNSUPPORTED"],
            "errors": errors,
        }

    if bundle.get("authority") is not False:
        _add_error(
            errors, "EVIDENCE_AUTHORITY_MUST_BE_FALSE", "authority", "authority must be false"
        )

    require_independent_signer = gate in (
        "M1",
        "M4",
        "acal_epistemic_qualification",
        "aaca_algorithmic_competence",
        POL_G1_GATE_CODE,
        GATE_POL_G2,
        GATE_POL_G3,
    )
    _verify_signature_envelope(
        bundle,
        bundle_dir=bundle_dir,
        require_independent_signer=require_independent_signer,
        trusted_pubkeys=trusted_pubkeys,
        errors=errors,
        expected_git_commit=expected_git_commit,
        expected_workload_id=expected_workload_id,
        expected_trusted_base_manifest_sha256=expected_trusted_base_manifest_sha256,
    )

    if schema == SCHEMA_M1:
        _validate_m1_bundle(bundle, errors, bundle_dir=bundle_dir, trusted_pubkeys=trusted_pubkeys)
    elif schema == SCHEMA_M4:
        _validate_m4_bundle(bundle, errors, bundle_dir=bundle_dir, trusted_pubkeys=trusted_pubkeys)
    elif schema == SCHEMA_SALESFORCE:
        _validate_salesforce_bundle(bundle, errors)
    elif schema == SCHEMA_ONPREM:
        _validate_onprem_rehearsals_bundle(bundle, errors)
        if bundle.get("environment_tier") == "ephemeral_staging":
            gate = "onprem_staging_rehearsal"
    elif schema == SCHEMA_WINDOWS:
        _validate_windows_bundle(bundle, errors)
    elif schema == SCHEMA_PODMAN:
        _validate_podman_bundle(bundle, errors)
    elif schema == SCHEMA_ACAL:
        _validate_acal_bundle(
            bundle, errors, bundle_dir=bundle_dir, trusted_pubkeys=trusted_pubkeys
        )
    elif schema == SCHEMA_AACA:
        _validate_aaca_bundle(bundle, errors)
    elif schema == SCHEMA_POL_G1:
        validate_pol_g1_bundle(bundle, errors)
    elif schema == SCHEMA_POL_G2:
        _validate_political_economy_regime_bundle(bundle, errors)
    elif schema == SCHEMA_POL_G3:
        _validate_pol_g3_bundle(bundle, errors)

    already_validated_replication = schema == SCHEMA_ACAL or (
        schema in (SCHEMA_M1, SCHEMA_M4)
        and (
            bundle.get("packages_cognitive_modules") is True
            or bundle.get("epistemic_label") == "CONFIRMADO"
        )
    )
    if REPLICATION_BUNDLE_FIELD in bundle and not already_validated_replication:
        validate_independent_replication_bundle(
            bundle,
            errors,
            bundle_dir=bundle_dir,
            trusted_pubkeys=trusted_pubkeys,
        )

    if "human_parity_floor" in bundle:
        _validate_human_parity_floor(bundle.get("human_parity_floor"), errors)
    elif "aggregate_pass_rate" in bundle:
        _add_error(
            errors,
            EVIDENCE_HUMAN_PARITY_FLOOR_REGRESSION,
            "human_parity_floor",
            "aggregate_pass_rate isolado não substitui o portão ReleaseHumanParityFloor",
        )

    error_codes = list(dict.fromkeys(err["code"] for err in errors))
    tcb_raw = bundle.get(TRUSTED_BASE_MANIFEST_KEY)
    tcb_tau = (
        tcb_raw.get("tau_classification")
        if isinstance(tcb_raw, dict) and isinstance(tcb_raw.get("tau_classification"), str)
        else bundle.get("epistemic_label")
    )
    gate_id = RELEASE_GATE_ID_BY_CODE.get(gate)
    tcb_verified = (
        len(errors) == 0
        and gate in RELEASE_GATE_ID_BY_CODE
        and isinstance(tcb_raw, dict)
        and tcb_raw.get("gate_id") == gate_id
    )
    contract_summary: dict[str, Any] | None = None
    if tcb_verified and isinstance(tcb_raw, dict) and isinstance(tcb_tau, str) and gate_id:
        tcb_keys = tuple(
            TrustedKeyRef(
                key_id=k["key_id"],
                algorithm=k["algorithm"],
                public_key_sha256=k["public_key_sha256"],
            )
            for k in tcb_raw["trusted_keys"]
        )
        tcb_obj = TrustedBaseManifest(
            schema=tcb_raw["schema"],
            gate_id=tcb_raw["gate_id"],
            source_hash=tcb_raw["source_hash"],
            binary_hash=tcb_raw["binary_hash"],
            proof_hash=tcb_raw["proof_hash"],
            compiler_version=tcb_raw["compiler_version"],
            trusted_keys=tcb_keys,
            tau_classification=tcb_tau,
            axioms_manifest_hash=tcb_raw.get("axioms_manifest_hash"),
        )
        contract_summary = ReleaseGateBundleContract(
            gate=gate,
            gate_id=gate_id,
            schema=str(schema),
            tau_classification=tcb_tau,
            trusted_base_manifest=tcb_obj,
        ).to_dict()

    try:
        computed_payload_sha256: str | None = compute_canonical_payload_sha256(bundle)
    except (ValueError, TypeError) as exc:
        computed_payload_sha256 = None
        if not any(err["code"] == EVIDENCE_CANONICAL_PAYLOAD_INVALID for err in errors):
            _add_error(
                errors,
                EVIDENCE_CANONICAL_PAYLOAD_INVALID,
                "$",
                f"Canonical payload serialization failed closed: {exc}",
            )
            error_codes = sorted({e["code"] for e in errors})

    return {
        "ok": len(errors) == 0,
        "schema": schema,
        "gate": gate,
        "gate_id": gate_id,
        "tau_classification": tcb_tau,
        "trusted_base_manifest_verified": tcb_verified,
        "bundle_contract": contract_summary,
        "environment_tier": bundle.get("environment_tier") if schema == SCHEMA_ONPREM else None,
        "payload_sha256": computed_payload_sha256,
        "error_codes": error_codes,
        "errors": errors,
    }


def verify_evidence_file(
    path: Path,
    *,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
    expected_git_commit: str | None = None,
    expected_workload_id: str | None = None,
    expected_trusted_base_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Read and verify a signed evidence bundle JSON file offline."""
    try:
        parsed = loads_strict_json(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "path": str(path),
            "schema": None,
            "gate": None,
            "payload_sha256": None,
            "error_codes": ["EVIDENCE_PARSE_ERROR"],
            "errors": [{"code": "EVIDENCE_PARSE_ERROR", "field": "$", "message": str(exc)}],
        }
    res = verify_evidence_bundle(
        parsed,
        bundle_dir=path.parent,
        trusted_pubkeys=trusted_pubkeys,
        expected_git_commit=expected_git_commit,
        expected_workload_id=expected_workload_id,
        expected_trusted_base_manifest_sha256=expected_trusted_base_manifest_sha256,
    )
    res["path"] = str(path)
    return res


def scan_evidence_ledger(
    ledger_dir: Path,
    *,
    root: Path | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
) -> dict[str, Any]:
    """Scan a ledger directory for signed evidence JSON bundles grouped by gate."""
    by_gate: dict[str, list[dict[str, Any]]] = {gate: [] for gate in ALL_LEDGER_GATES}
    invalid_bundles: list[dict[str, Any]] = []

    if ledger_dir.is_dir():
        for json_file in sorted(ledger_dir.rglob("*.json")):
            if json_file.name.endswith(".sigstore.json"):
                continue
            result = verify_evidence_file(json_file, trusted_pubkeys=trusted_pubkeys)
            rel_path = (
                json_file.resolve().relative_to(root.resolve()).as_posix()
                if root is not None and json_file.resolve().is_relative_to(root.resolve())
                else json_file.as_posix()
            )
            result["relative_path"] = rel_path
            if result["ok"] and result["gate"] in by_gate:
                by_gate[result["gate"]].append(result)
            else:
                invalid_bundles.append(result)

    return {
        "ledger_dir": str(ledger_dir),
        "valid_by_gate": by_gate,
        "invalid_bundles": invalid_bundles,
    }


def _evaluate_gate_set(
    required_gates: tuple[str, ...],
    valid_by_gate: dict[str, list[dict[str, Any]]],
    invalid_bundles: list[dict[str, Any]],
    *,
    parity_eval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    gate_results: dict[str, dict[str, Any]] = {}
    missing_gates: list[str] = []
    error_codes: list[str] = []

    for gate in required_gates:
        valid = valid_by_gate.get(gate, [])
        verified = len(valid) > 0
        if not verified:
            missing_gates.append(gate)
            error_codes.append(f"RELEASE_GATE_MISSING_{gate.upper()}")
        gate_results[gate] = {
            "status": "VERIFIED" if verified else "BLOCKED",
            "verified_bundle_count": len(valid),
            "verified_bundles": [item["relative_path"] for item in valid],
        }

    for inv in invalid_bundles:
        for code in inv.get("error_codes", []):
            if code not in error_codes:
                error_codes.append(code)

    parity_ok = True
    if parity_eval is not None:
        parity_ok = bool(parity_eval["ok"])
        for code in parity_eval.get("error_codes", []):
            if code not in error_codes:
                error_codes.append(code)

    return {
        "eligible": len(missing_gates) == 0 and len(invalid_bundles) == 0 and parity_ok,
        "gates": gate_results,
        "missing_gates": missing_gates,
        "human_parity_floor": parity_eval,
        "error_codes": error_codes,
    }


_GITHUB_REPO_BLOB_RE = re.compile(r"^/rafael-arkhe/arkhe-chain/blob/[^/]+/(?P<path>.+)$")
_ALERT_ITEM_RE = re.compile(r"^(\s*)-\s+alert\s*:\s*(.+?)\s*$")
_YAML_KEY_RE = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$")
_MD_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")
_HTML_ANCHOR_RE = re.compile(r"""<a\b[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def _strip_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1].strip()
    # Em YAML sem aspas, '#' inicia comentário apenas quando precedido por espaço.
    comment_match = re.search(r"\s+#", value)
    if comment_match:
        value = value[: comment_match.start()].rstrip()
    return value


def _parse_slo_alert_rules(text: str) -> list[dict[str, Any]]:
    """Extrai regras `- alert:` e suas `annotations:` usando apenas a stdlib Python."""
    lines = text.splitlines()
    alerts: list[dict[str, Any]] = []
    idx = 0
    total = len(lines)

    while idx < total:
        match = _ALERT_ITEM_RE.match(lines[idx])
        if not match:
            idx += 1
            continue

        alert_indent = len(match.group(1))
        alert_name = _strip_yaml_scalar(match.group(2))
        annotations: dict[str, str] = {}
        idx += 1

        in_annotations = False
        annotations_indent = -1
        annotation_child_indent: int | None = None

        while idx < total:
            line = lines[idx]
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                idx += 1
                continue

            indent = len(line) - len(line.lstrip(" "))
            if indent <= alert_indent:
                break

            if in_annotations:
                if indent <= annotations_indent:
                    in_annotations = False
                    annotation_child_indent = None
                else:
                    if annotation_child_indent is None:
                        annotation_child_indent = indent
                    if indent == annotation_child_indent:
                        key_match = _YAML_KEY_RE.match(line)
                        if key_match:
                            annotations[key_match.group(2)] = _strip_yaml_scalar(key_match.group(3))
                    idx += 1
                    continue

            key_match = _YAML_KEY_RE.match(line)
            if key_match and key_match.group(2) == "annotations" and not key_match.group(3).strip():
                in_annotations = True
                annotations_indent = indent
                annotation_child_indent = None

            idx += 1

        alerts.append({"alert": alert_name, "annotations": annotations})

    return alerts


def _slugify_markdown_heading(heading: str) -> str:
    cleaned = heading.replace("`", "").strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    return cleaned.replace(" ", "-")


def _extract_markdown_anchors(markdown_text: str) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False

    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue

        for html_match in _HTML_ANCHOR_RE.finditer(line):
            anchors.add(html_match.group(1).strip().lower())

        heading_match = _MD_HEADING_RE.match(stripped)
        if heading_match:
            base = _slugify_markdown_heading(heading_match.group(1))
            if not base:
                continue
            seen = counts.get(base, 0)
            slug = base if seen == 0 else f"{base}-{seen}"
            counts[base] = seen + 1
            anchors.add(slug)

    return anchors


def _resolve_runbook_target(
    raw_target: str,
    runbooks_root: Path,
) -> tuple[Path | None, str | None, str | None]:
    target = raw_target.strip()
    if not target:
        return None, None, "Destino de runbook vazio"

    anchor: str | None = None
    rel_path_str: str

    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
            return (
                None,
                None,
                f"URL externa não versionada no repositório não é permitida: {target!r}",
            )
        blob_match = _GITHUB_REPO_BLOB_RE.match(parsed.path)
        if not blob_match:
            return (
                None,
                None,
                f"URL GitHub deve apontar para um blob versionado de rafael-arkhe/arkhe-chain: {target!r}",
            )
        rel_path_str = blob_match.group("path")
        anchor = parsed.fragment.strip() or None
    else:
        if "#" in target:
            rel_path_str, raw_anchor = target.split("#", 1)
            anchor = raw_anchor.strip() or None
        else:
            rel_path_str = target

    rel_path_str = rel_path_str.strip()
    if not rel_path_str or rel_path_str.startswith("/"):
        return None, None, f"Caminho de runbook inválido (vazio ou absoluto): {target!r}"

    rel_parts = Path(rel_path_str).parts
    if any(part in ("..", "") for part in rel_parts):
        return None, None, f"Path traversal proibido em destino de runbook: {target!r}"

    resolved_root = runbooks_root.resolve()
    candidates: list[Path] = []

    stripped_prefixes = (f"{DEFAULT_RUNBOOKS_REL}/", f"{runbooks_root.name}/")
    for prefix in stripped_prefixes:
        if rel_path_str.startswith(prefix):
            sub_rel = rel_path_str[len(prefix) :]
            if sub_rel:
                candidates.append((resolved_root / sub_rel).resolve())

    candidates.append((resolved_root / rel_path_str).resolve())

    safe_candidates = [cand for cand in candidates if cand.is_relative_to(resolved_root)]
    if not safe_candidates:
        return None, None, f"Destino de runbook escapa de {runbooks_root}: {target!r}"

    for cand in safe_candidates:
        if cand.is_file():
            return cand, anchor, None

    return safe_candidates[0], anchor, None


def validate_alert_runbook_parity(
    slo_rules_path: Path,
    runbooks_root: Path,
    errors: list[dict[str, Any]],
) -> None:
    """Valida em modo fail-closed a paridade entre alertas SLO e runbooks versionados.

    Contrato:
    - Extrai todos os alertas (`alert:`) definidos em `slo_rules_path`.
    - Verifica se cada alerta declara `annotations.runbook_url` ou `annotations.runbook_id`.
    - Resolve o arquivo de runbook dentro de `runbooks_root` (bloqueando path traversal e
      URLs externas fora do repositório) e valida a existência do arquivo e da âncora `#...`.
    - Registra violações determinísticas em `errors` via `_add_error(...)`.
    """
    if not slo_rules_path.is_file():
        _add_error(
            errors,
            SLO_RULES_FILE_MISSING,
            "slo_rules_path",
            f"Arquivo de regras SLO não encontrado: {slo_rules_path}",
        )
        return

    if not runbooks_root.is_dir():
        _add_error(
            errors,
            SLO_RUNBOOKS_ROOT_MISSING,
            "runbooks_root",
            f"Diretório raiz de runbooks não encontrado: {runbooks_root}",
        )
        return

    alerts = _parse_slo_alert_rules(slo_rules_path.read_text(encoding="utf-8"))
    if not alerts:
        _add_error(
            errors,
            SLO_RULES_NO_ALERTS_FOUND,
            "slo_rules_path",
            f"Nenhuma regra `alert:` encontrada em {slo_rules_path}",
        )
        return

    anchors_cache: dict[Path, set[str]] = {}

    def _anchors_for(path: Path) -> set[str]:
        if path not in anchors_cache:
            anchors_cache[path] = _extract_markdown_anchors(path.read_text(encoding="utf-8"))
        return anchors_cache[path]

    resolved_root = runbooks_root.resolve()

    for item in alerts:
        alert_name = item["alert"] or "<unnamed>"
        annotations: dict[str, str] = item["annotations"]
        runbook_url = annotations.get("runbook_url", "").strip()
        runbook_id = annotations.get("runbook_id", "").strip()

        if not runbook_url and not runbook_id:
            _add_error(
                errors,
                SLO_ALERT_RUNBOOK_MISSING,
                f"alerts.{alert_name}.annotations",
                f"Alerta SLO {alert_name!r} sem anotação obrigatória `runbook_url` ou `runbook_id`",
            )
            continue

        if runbook_url:
            target_path, anchor, invalid_reason = _resolve_runbook_target(
                runbook_url, runbooks_root
            )
            if invalid_reason is not None or target_path is None:
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_INVALID_TARGET,
                    f"alerts.{alert_name}.annotations.runbook_url",
                    invalid_reason or f"Destino de runbook inválido para {alert_name!r}",
                )
                continue
            if not target_path.is_file():
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_NOT_FOUND,
                    f"alerts.{alert_name}.annotations.runbook_url",
                    f"Runbook não encontrado para alerta {alert_name!r}: {runbook_url!r}",
                )
                continue
            if anchor is not None and anchor.lower() not in _anchors_for(target_path):
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_ANCHOR_MISSING,
                    f"alerts.{alert_name}.annotations.runbook_url",
                    f"Âncora #{anchor} não encontrada em {target_path.name} para alerta {alert_name!r}",
                )
            continue

        # Validação quando apenas `runbook_id` é declarado.
        if "#" in runbook_id:
            file_part, anchor_part = runbook_id.split("#", 1)
            file_candidate = file_part.strip()
            if file_candidate and not file_candidate.endswith(".md"):
                file_candidate = f"{file_candidate}.md"
            target_path, anchor, invalid_reason = _resolve_runbook_target(
                f"{file_candidate}#{anchor_part.strip()}", runbooks_root
            )
            if invalid_reason is not None or target_path is None:
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_INVALID_TARGET,
                    f"alerts.{alert_name}.annotations.runbook_id",
                    invalid_reason or f"runbook_id inválido para {alert_name!r}: {runbook_id!r}",
                )
                continue
            if not target_path.is_file():
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_NOT_FOUND,
                    f"alerts.{alert_name}.annotations.runbook_id",
                    f"Runbook não encontrado para runbook_id={runbook_id!r} (alerta {alert_name!r})",
                )
                continue
            if anchor is not None and anchor.lower() not in _anchors_for(target_path):
                _add_error(
                    errors,
                    SLO_ALERT_RUNBOOK_ANCHOR_MISSING,
                    f"alerts.{alert_name}.annotations.runbook_id",
                    f"Âncora #{anchor} não encontrada em {target_path.name} para alerta {alert_name!r}",
                )
            continue

        if any(part in ("..", "") for part in Path(runbook_id).parts) or runbook_id.startswith("/"):
            _add_error(
                errors,
                SLO_ALERT_RUNBOOK_INVALID_TARGET,
                f"alerts.{alert_name}.annotations.runbook_id",
                f"runbook_id inválido para {alert_name!r}: {runbook_id!r}",
            )
            continue

        direct_md = (
            resolved_root / (runbook_id if runbook_id.endswith(".md") else f"{runbook_id}.md")
        ).resolve()
        if direct_md.is_relative_to(resolved_root) and direct_md.is_file():
            continue

        expected_slug = _slugify_markdown_heading(runbook_id)
        md_files = sorted(resolved_root.rglob("*.md"))
        if any(expected_slug in _anchors_for(md_file) for md_file in md_files):
            continue

        _add_error(
            errors,
            SLO_ALERT_RUNBOOK_NOT_FOUND,
            f"alerts.{alert_name}.annotations.runbook_id",
            f"Nenhum runbook ou âncora correspondente encontrado para runbook_id={runbook_id!r} (alerta {alert_name!r})",
        )


def evaluate_release_train(
    root: Path = DEFAULT_ROOT,
    *,
    release_tag: str = "untagged",
    ledger_dir: Path | None = None,
    tier: str | None = None,
    trusted_pubkeys: dict[str, str | bytes] | None = None,
    human_parity_floor: ReleaseHumanParityFloor | dict[str, Any] | None = None,
    require_human_parity_floor: bool = False,
    slo_rules_path: Path | None = None,
    runbooks_root: Path | None = None,
) -> dict[str, Any]:
    """Evaluate required release-train gates offline; fail closed on any missing/invalid gate.

    When `tier` is:
    - "technical_preview": requires M1 only.
    - "commercial_ga": requires M1, M4, Salesforce, Windows, Podman, and customer-host On-Prem.
    - None: evaluates legacy REQUIRED_RELEASE_GATES while also reporting both tier verdicts under `tiers`.
    """
    if tier is not None and tier not in ("technical_preview", "commercial_ga"):
        raise ValueError(f"Unsupported release tier: {tier!r}")

    resolved_ledger = ledger_dir if ledger_dir is not None else (root / DEFAULT_LEDGER_REL)
    scan = scan_evidence_ledger(resolved_ledger, root=root, trusted_pubkeys=trusted_pubkeys)
    valid_by_gate = scan["valid_by_gate"]
    invalid_bundles = scan["invalid_bundles"]

    parity_eval = (
        evaluate_human_parity_floor(human_parity_floor)
        if (human_parity_floor is not None or require_human_parity_floor)
        else None
    )

    if tier == "technical_preview":
        active_gates = TECHNICAL_PREVIEW_GATES
    elif tier == "commercial_ga":
        active_gates = COMMERCIAL_GA_GATES
    else:
        active_gates = REQUIRED_RELEASE_GATES

    active_eval = _evaluate_gate_set(
        active_gates, valid_by_gate, invalid_bundles, parity_eval=parity_eval
    )
    tp_eval = _evaluate_gate_set(
        TECHNICAL_PREVIEW_GATES, valid_by_gate, invalid_bundles, parity_eval=parity_eval
    )
    ga_eval = _evaluate_gate_set(
        COMMERCIAL_GA_GATES, valid_by_gate, invalid_bundles, parity_eval=parity_eval
    )

    resolved_slo_rules = (
        slo_rules_path if slo_rules_path is not None else (root / DEFAULT_SLO_RULES_REL)
    )
    resolved_runbooks_root = (
        runbooks_root if runbooks_root is not None else (root / DEFAULT_RUNBOOKS_REL)
    )
    should_check_parity = (
        slo_rules_path is not None
        or runbooks_root is not None
        or resolved_slo_rules.exists()
        or root.resolve() == DEFAULT_ROOT.resolve()
    )
    parity_errors: list[dict[str, Any]] = []
    if should_check_parity:
        validate_alert_runbook_parity(resolved_slo_rules, resolved_runbooks_root, parity_errors)

    parity_error_codes = list(dict.fromkeys(err["code"] for err in parity_errors))
    if parity_errors:
        for eval_block in (active_eval, tp_eval, ga_eval):
            eval_block["eligible"] = False
            for code in parity_error_codes:
                if code not in eval_block["error_codes"]:
                    eval_block["error_codes"].append(code)

    return {
        "schema": EVALUATION_SCHEMA,
        "authority": False,
        "required_gates": list(active_gates),
        "release_tag": release_tag,
        "tier": tier or "default",
        "ledger_dir": str(resolved_ledger),
        "eligible_for_release": active_eval["eligible"],
        "gates": active_eval["gates"],
        "missing_gates": active_eval["missing_gates"],
        "human_parity_floor": parity_eval,
        "tiers": {
            "technical_preview": tp_eval,
            "commercial_ga": ga_eval,
        },
        "alert_runbook_parity": {
            "checked": should_check_parity,
            "ok": len(parity_errors) == 0,
            "slo_rules_path": str(resolved_slo_rules),
            "runbooks_root": str(resolved_runbooks_root),
            "error_codes": parity_error_codes,
            "errors": parity_errors,
        },
        "staging_rehearsals": [
            item["relative_path"] for item in valid_by_gate.get("onprem_staging_rehearsal", [])
        ],
        "invalid_bundle_count": len(invalid_bundles),
        "invalid_bundles": invalid_bundles,
        "error_codes": active_eval["error_codes"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify signed Arkhe release evidence bundles and evaluate release-train gates offline."
    )
    parser.add_argument(
        "--bundle", type=Path, help="Verify a single signed evidence bundle JSON file."
    )
    parser.add_argument(
        "--evaluate-release-train",
        action="store_true",
        help="Evaluate required release-train evidence bundles (optionally scoped by --tier).",
    )
    parser.add_argument(
        "--check-alert-runbook-parity",
        action="store_true",
        help="Validate alert-to-runbook parity between ops/prometheus/slo-rules.yml and ops/runbooks.",
    )
    parser.add_argument(
        "--tier",
        choices=("technical_preview", "commercial_ga"),
        default=None,
        help="Optional release tier to evaluate independently (technical_preview or commercial_ga).",
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="Repository root path.")
    parser.add_argument("--ledger-dir", type=Path, help="Override evidence ledger directory.")
    parser.add_argument("--slo-rules", type=Path, help="Override Prometheus SLO rules YAML path.")
    parser.add_argument("--runbooks-root", type=Path, help="Override versioned runbooks root dir.")
    parser.add_argument("--tag", default="untagged", help="Candidate release tag being evaluated.")
    parser.add_argument(
        "--report-out", type=Path, help="Optional path to write JSON evaluation report."
    )
    parser.add_argument(
        "--trusted-pubkeys",
        type=Path,
        help="Optional JSON file mapping Ed25519 public_key_id to 64-char hex public key.",
    )
    parser.add_argument(
        "--expected-git-commit",
        default=None,
        help="Optional expected 40-char lowercase hex SHA-1 git_commit for strict envelope matching.",
    )
    parser.add_argument(
        "--expected-workload-id",
        default=None,
        help="Optional expected 64-char lowercase hex SHA-256 workload_id for strict envelope matching.",
    )
    parser.add_argument(
        "--expected-trusted-base-manifest-sha256",
        default=None,
        help="Optional expected 64-char lowercase hex SHA-256 trusted_base_manifest_sha256.",
    )
    parser.add_argument(
        "--human-parity-floor",
        type=Path,
        help="Optional JSON file containing ReleaseHumanParityFloor metrics.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout.")
    args = parser.parse_args(argv)

    trusted_pubkeys: dict[str, str | bytes] | None = None
    if args.trusted_pubkeys:
        try:
            loaded_keys = loads_strict_json_object(
                args.trusted_pubkeys.read_text(encoding="utf-8"),
                context="--trusted-pubkeys",
            )
        except ValueError as exc:
            parser.error(f"--trusted-pubkeys invalid JSON: {exc}")
            return 2
        trusted_pubkeys = loaded_keys

    human_parity_floor: dict[str, Any] | None = None
    if args.human_parity_floor:
        try:
            loaded_floor = loads_strict_json_object(
                args.human_parity_floor.read_text(encoding="utf-8"),
                context="--human-parity-floor",
            )
        except ValueError as exc:
            parser.error(f"--human-parity-floor invalid JSON: {exc}")
            return 2
        human_parity_floor = loaded_floor

    resolved_root = args.root.resolve()
    resolved_slo_rules = args.slo_rules.resolve() if args.slo_rules else None
    resolved_runbooks_root = args.runbooks_root.resolve() if args.runbooks_root else None

    if args.bundle:
        result = verify_evidence_file(
            args.bundle.resolve(),
            trusted_pubkeys=trusted_pubkeys,
            expected_git_commit=args.expected_git_commit,
            expected_workload_id=args.expected_workload_id,
            expected_trusted_base_manifest_sha256=args.expected_trusted_base_manifest_sha256,
        )
        ok = bool(result["ok"])
    elif args.evaluate_release_train:
        result = evaluate_release_train(
            resolved_root,
            release_tag=args.tag,
            ledger_dir=args.ledger_dir.resolve() if args.ledger_dir else None,
            tier=args.tier,
            trusted_pubkeys=trusted_pubkeys,
            human_parity_floor=human_parity_floor,
            slo_rules_path=resolved_slo_rules,
            runbooks_root=resolved_runbooks_root,
        )
        ok = bool(result["eligible_for_release"])
    else:
        slo_path = resolved_slo_rules or (resolved_root / DEFAULT_SLO_RULES_REL)
        runbooks_dir = resolved_runbooks_root or (resolved_root / DEFAULT_RUNBOOKS_REL)
        parity_errors: list[dict[str, Any]] = []
        validate_alert_runbook_parity(slo_path, runbooks_dir, parity_errors)
        parity_error_codes = list(dict.fromkeys(err["code"] for err in parity_errors))
        ok = len(parity_errors) == 0
        result = {
            "ok": ok,
            "slo_rules_path": str(slo_path),
            "runbooks_root": str(runbooks_dir),
            "error_codes": parity_error_codes,
            "errors": parity_errors,
        }

    serialized = json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if args.report_out:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(serialized, encoding="utf-8")

    if args.json:
        sys.stdout.write(serialized)
    else:
        if ok:
            print(f"PASS: Release evidence verification succeeded (tag={args.tag})")
        else:
            print(
                f"FAIL: Release evidence verification blocked (codes={', '.join(result.get('error_codes', []))})",
                file=sys.stderr,
            )

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
