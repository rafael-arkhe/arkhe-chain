#!/usr/bin/env python3
"""Contrato e validador fail-closed de conformidade EU AI Act (GPAI — Art. 53 e Art. 55).

Define o schema canônico (`EU_AI_ACT_GPAI_SCHEMA`), os códigos de erro determinísticos
e a interface de validação para o pacote formal de conformidade GPAI em
`docs/compliance/eu-ai-act-gpai-package.json`.

Usa apenas a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import re
import sys
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import (  # noqa: E402
    STRICT_JSON_REASON_DUPLICATE_KEY,
    STRICT_JSON_REASON_NFC_KEY_COLLISION,
    STRICT_JSON_REASON_NON_FINITE,
    StrictJsonF01Error,
    loads_strict_json,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PACKAGE_REL = "docs/compliance/eu-ai-act-gpai-package.json"
EU_AI_ACT_GPAI_SCHEMA_VERSION = "arkhe.eu-ai-act.gpai-compliance.v1"

ALLOWED_EPISTEMIC_STATUSES: frozenset[str] = frozenset(
    {
        "TECHNICAL_EVIDENCE_ONLY",
        "PENDING_LEGAL_REVIEW",
    }
)

ALLOWED_CONSENT_STATUSES: frozenset[str] = frozenset(
    {
        "EXPLICIT_OPT_IN",
        "PUBLIC_DOMAIN",
        "OPEN_LICENSE_VERIFIED",
        "CONTRACTUAL_LICENSE",
        "EXPLICIT_CONSENT_VERIFIED",
        "PUBLIC_LICENSE_NO_PII",
        "LEGITIMATE_INTEREST_ASSESSED",
        "SYNTHETIC_INTERNAL_NO_PERSONAL_DATA",
    }
)

ALLOWED_COPYRIGHT_LEGAL_BASES: frozenset[str] = frozenset(
    {
        "EU_CDSM_ART_4_TDM_NO_OPTOUT",
        "EXPLICIT_LICENSE_GRANT",
        "PUBLIC_DOMAIN",
        "STATUTORY_RESEARCH_EXCEPTION",
    }
)

ALLOWED_BENCHMARK_OVERLAP_IMPACTS: frozenset[str] = frozenset(
    {
        "NONE",
        "MITIGATED_ZERO_OVERLAP",
        "DECONTAMINATED_VERIFIED",
    }
)

FORBIDDEN_PROVENANCE_LICENSES: frozenset[str] = frozenset(
    {
        "UNKNOWN",
        "UNLICENSED",
        "PROPRIETARY_UNLICENSED",
        "NONE",
        "N/A",
    }
)

SHA256_HEX_JSON_SCHEMA_PATTERN = r"^[0-9a-f]{64}$"
SEMVER_JSON_SCHEMA_PATTERN = r"^\d+\.\d+\.\d+$"

_SEMVER_DATA_CARD_RE = re.compile(r"\Av?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\Z")
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
SEMVER_RE = re.compile(r"\A\d+\.\d+\.\d+\Z")

REQUIRED_PROVENANCE_RECORD_FIELDS: tuple[str, ...] = (
    "source",
    "license",
    "consent_status",
    "copyright_legal_basis",
    "contamination_flags",
    "benchmark_overlap_impact",
)

REQUIRED_VERSIONED_DATA_CARD_SUMMARY_FIELDS: tuple[str, ...] = (
    "version",
    "hash",
    "changelog",
)

REQUIRED_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "schema_version",
    "package_id",
    "regulation",
    "epistemic_scope",
    "art_53_1_a_b_technical_dossier",
    "art_53_1_c_d_training_data_and_copyright",
    "art_55_systemic_risk_mitigation",
    "governance_integration",
)

REQUIRED_ART_53_1_A_B_FIELDS: tuple[str, ...] = (
    "architecture",
    "parameter_scale_ladder",
    "pretraining_isoflop",
    "compute_budget_flops",
    "usage_limits",
    "empirical_evaluation",
    "provider_deployer_boundary",
    "downstream_information_package",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_DOWNSTREAM_INFORMATION_PACKAGE_FIELDS: tuple[str, ...] = (
    "downstream_handoff_artifacts",
    "update_notification_channel",
)

REQUIRED_ART_53_1_C_D_FIELDS: tuple[str, ...] = (
    "public_training_data_summary",
    "copyright_tdm_compliance",
    "tdm_opt_out_policy",
    "f1_sha256_manifests",
    "lgpd_m6_retention",
    "training_data_provenance_records",
    "versioned_data_card",
    "versioned_data_cards",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_ART_55_FIELDS: tuple[str, ...] = (
    "systemic_risk_classification",
    "trace_l0_l5",
    "action_gate_g0_g6",
    "ring_0_6",
    "mitre_atlas_redteam",
    "incident_response",
    "serious_incident_notification",
    "artifacts",
    "scripts",
    "tests",
)

REQUIRED_PROVIDER_DEPLOYER_BOUNDARY_FIELDS: tuple[str, ...] = (
    "provider_responsibilities",
    "deployer_responsibilities",
    "downstream_handoff_boundary",
    "reference_docs",
)

REQUIRED_SERIOUS_INCIDENT_NOTIFICATION_FIELDS: tuple[str, ...] = (
    "severity_criteria",
    "authority_targets",
    "notification_sla_hours",
    "authority_channel",
    "downstream_notification_procedure",
    "runbook_path",
    "runbook_section",
    "last_verified_drill_ref",
    "drill_test_paths",
    "evidence_preservation_requirements",
)

MAX_SERIOUS_INCIDENT_NOTIFICATION_SLA_HOURS: int = 72
REQUIRED_GOVERNANCE_INTEGRATION_FIELDS: tuple[str, ...] = (
    "compliance_model_card",
    "regulatory_alignment",
    "artifacts",
    "tests",
)

REQUIRED_TRAINING_DATA_PROVENANCE_FIELDS: tuple[str, ...] = (
    "record_id",
    "dataset_id",
    "source_origin",
    "license_spdx",
    "consent_status",
    "tdm_opt_out_checked",
    "sha256",
    "manifest_path",
)

REQUIRED_VERSIONED_DATA_CARD_FIELDS: tuple[str, ...] = (
    "card_id",
    "dataset_id",
    "version",
    "summary",
    "languages",
    "provenance_record_ids",
    "pii_redaction_applied",
    "known_limitations",
)

ERR_PACKAGE_MISSING = "EU_AI_ACT_PACKAGE_MISSING"
ERR_INVALID_JSON = "EU_AI_ACT_INVALID_JSON"
ERR_JSON_DUPLICATE_KEY = "EU_AI_ACT_JSON_DUPLICATE_KEY"
ERR_JSON_NFC_KEY_COLLISION = "EU_AI_ACT_JSON_NFC_KEY_COLLISION"
ERR_JSON_NON_FINITE_CONSTANT = "EU_AI_ACT_JSON_NON_FINITE_CONSTANT"
ERR_SCHEMA_VERSION_MISMATCH = "EU_AI_ACT_SCHEMA_VERSION_MISMATCH"
ERR_MISSING_REQUIRED_FIELD = "EU_AI_ACT_MISSING_REQUIRED_FIELD"
ERR_INVALID_FIELD_VALUE = "EU_AI_ACT_INVALID_FIELD_VALUE"
ERR_EMPTY_REFERENCE_LIST = "EU_AI_ACT_EMPTY_REFERENCE_LIST"
ERR_PATH_TRAVERSAL = "EU_AI_ACT_PATH_TRAVERSAL"
ERR_REFERENCED_PATH_MISSING = "EU_AI_ACT_REFERENCED_PATH_MISSING"
ERR_REFERENCED_PATH_EMPTY = "EU_AI_ACT_REFERENCED_PATH_EMPTY"
ERR_VALIDATOR_NOT_IMPLEMENTED = "EU_AI_ACT_VALIDATOR_NOT_IMPLEMENTED"
ERR_MISSING_TRAINING_DATA_PROVENANCE = "EU_AI_ACT_MISSING_TRAINING_DATA_PROVENANCE"
ERR_MISSING_CONSENT_STATUS = "EU_AI_ACT_MISSING_CONSENT_STATUS"
ERR_INVALID_CONSENT_STATUS = "EU_AI_ACT_INVALID_CONSENT_STATUS"
ERR_INVALID_COPYRIGHT_LEGAL_BASIS = "EU_AI_ACT_INVALID_COPYRIGHT_LEGAL_BASIS"
ERR_CONTAMINATION_FLAGGED = "EU_AI_ACT_CONTAMINATION_FLAGGED"
ERR_INVALID_BENCHMARK_OVERLAP_IMPACT = "EU_AI_ACT_INVALID_BENCHMARK_OVERLAP_IMPACT"
ERR_MISSING_VERSIONED_DATA_CARD = "EU_AI_ACT_MISSING_VERSIONED_DATA_CARD"
ERR_INVALID_VERSIONED_DATA_CARD = "EU_AI_ACT_INVALID_VERSIONED_DATA_CARD"
ERR_MISSING_DATA_CARD = "EU_AI_ACT_MISSING_DATA_CARD"
ERR_PROVENANCE_DATA_CARD_MISMATCH = "EU_AI_ACT_PROVENANCE_DATA_CARD_MISMATCH"
ERR_MISSING_PROVIDER_DEPLOYER_BOUNDARY = "EU_AI_ACT_MISSING_PROVIDER_DEPLOYER_BOUNDARY"
ERR_INVALID_PROVIDER_DEPLOYER_BOUNDARY = "EU_AI_ACT_INVALID_PROVIDER_DEPLOYER_BOUNDARY"
ERR_MISSING_SERIOUS_INCIDENT_NOTIFICATION = "EU_AI_ACT_MISSING_SERIOUS_INCIDENT_NOTIFICATION"
ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION = "EU_AI_ACT_INVALID_SERIOUS_INCIDENT_NOTIFICATION"
ERR_RUNBOOK_SECTION_MISSING = "EU_AI_ACT_RUNBOOK_SECTION_MISSING"
ERR_PB_IR_08_EXECUTABLE_EVIDENCE_MISSING = "EU_AI_ACT_PB_IR_08_EXECUTABLE_EVIDENCE_MISSING"

PROVIDER_DEPLOYER_BOUNDARY_SCHEMA: dict[str, Any] = {
    "title": "ProviderDeployerBoundary",
    "description": (
        "Fronteira verificável de responsabilidades entre provider GPAI e deployer "
        "(EU AI Act Art. 53(1)(b) / G-03), ancorada em documentação do repositório."
    ),
    "type": "object",
    "required": list(REQUIRED_PROVIDER_DEPLOYER_BOUNDARY_FIELDS),
    "properties": {
        "provider_responsibilities": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "deployer_responsibilities": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "downstream_handoff_boundary": {"type": "string", "minLength": 1},
        "reference_docs": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
    },
}

SERIOUS_INCIDENT_NOTIFICATION_SCHEMA: dict[str, Any] = {
    "title": "SeriousIncidentNotification",
    "description": (
        "Procedimento testado e fail-closed de notificação de incidentes graves "
        "(EU AI Act Art. 55(1)(c) / G-06), ancorado em runbook canônico e ensaios executáveis."
    ),
    "type": "object",
    "required": list(REQUIRED_SERIOUS_INCIDENT_NOTIFICATION_FIELDS),
    "properties": {
        "severity_criteria": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "authority_targets": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "notification_sla_hours": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_SERIOUS_INCIDENT_NOTIFICATION_SLA_HOURS,
        },
        "authority_channel": {"type": "string", "minLength": 1},
        "downstream_notification_procedure": {"type": "string", "minLength": 1},
        "runbook_path": {"type": "string", "minLength": 1},
        "runbook_section": {"type": "string", "minLength": 1},
        "last_verified_drill_ref": {"type": "string", "minLength": 1},
        "drill_test_paths": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "evidence_preservation_requirements": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
    },
}

TRAINING_DATA_PROVENANCE_RECORD_SCHEMA: dict[str, Any] = {
    "title": "TrainingDataProvenanceRecord",
    "description": (
        "Registro verificável de proveniência de dados de treinamento com status de "
        "consentimento explícito, base legal de copyright/TDM, flags de contaminação, "
        "checagem de opt-out TDM e vínculo SHA-256."
    ),
    "type": "object",
    "required": list(
        dict.fromkeys(
            (*REQUIRED_TRAINING_DATA_PROVENANCE_FIELDS, *REQUIRED_PROVENANCE_RECORD_FIELDS)
        )
    ),
    "properties": {
        "record_id": {"type": "string", "minLength": 1},
        "dataset_id": {"type": "string", "minLength": 1},
        "source": {"type": "string", "minLength": 1},
        "source_origin": {"type": "string", "minLength": 1},
        "license": {"type": "string", "minLength": 1},
        "license_spdx": {"type": "string", "minLength": 1},
        "consent_status": {
            "type": "string",
            "enum": sorted(ALLOWED_CONSENT_STATUSES),
        },
        "copyright_legal_basis": {
            "type": "string",
            "enum": sorted(ALLOWED_COPYRIGHT_LEGAL_BASES),
        },
        "contamination_flags": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "benchmark_overlap_impact": {
            "type": "string",
            "enum": sorted(ALLOWED_BENCHMARK_OVERLAP_IMPACTS),
        },
        "tdm_opt_out_checked": {"type": "boolean", "const": True},
        "sha256": {"type": "string", "pattern": SHA256_HEX_JSON_SCHEMA_PATTERN},
        "manifest_path": {"type": "string", "minLength": 1},
    },
}

VERSIONED_DATA_CARD_SCHEMA: dict[str, Any] = {
    "title": "VersionedDataCard",
    "description": (
        "Data card versionado por SemVer vinculando resumo público, idiomas, redação de PII, "
        "limitações conhecidas, hash SHA-256, changelog e registros de proveniência de treinamento."
    ),
    "type": "object",
    "required": list(REQUIRED_VERSIONED_DATA_CARD_FIELDS),
    "properties": {
        "card_id": {"type": "string", "minLength": 1},
        "dataset_id": {"type": "string", "minLength": 1},
        "version": {"type": "string", "pattern": SEMVER_JSON_SCHEMA_PATTERN},
        "hash": {"type": "string", "pattern": SHA256_HEX_JSON_SCHEMA_PATTERN},
        "changelog": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "summary": {"type": "string", "minLength": 1},
        "languages": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "provenance_record_ids": {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "pii_redaction_applied": {"type": "boolean", "const": True},
        "known_limitations": {"type": "string", "minLength": 1},
    },
}

EU_AI_ACT_GPAI_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.dev/schemas/eu-ai-act-gpai-compliance-v1.json",
    "title": "Pacote de Conformidade EU AI Act (GPAI — Art. 53 e Art. 55)",
    "description": (
        "Contrato fail-closed para o dossiê técnico GPAI (Art. 53(1)(a)/(b)), resumo público "
        "de dados de treinamento e copyright/TDM (Art. 53(1)(c)/(d)) e mitigação de risco "
        "sistêmico (Art. 55) ancorados em artefatos verificáveis do repositório."
    ),
    "type": "object",
    "required": list(REQUIRED_TOP_LEVEL_FIELDS),
    "properties": {
        "schema_version": {"type": "string", "const": EU_AI_ACT_GPAI_SCHEMA_VERSION},
        "package_id": {"type": "string", "minLength": 1},
        "regulation": {"type": "string", "minLength": 1},
        "epistemic_scope": {
            "type": "object",
            "required": ["status", "legal_certification_claimed", "statement"],
        },
        "art_53_1_a_b_technical_dossier": {
            "type": "object",
            "required": list(REQUIRED_ART_53_1_A_B_FIELDS),
            "properties": {
                "provider_deployer_boundary": PROVIDER_DEPLOYER_BOUNDARY_SCHEMA,
                "downstream_information_package": {
                    "type": "object",
                    "required": list(REQUIRED_DOWNSTREAM_INFORMATION_PACKAGE_FIELDS),
                    "properties": {
                        "downstream_handoff_artifacts": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string", "minLength": 1},
                        },
                        "update_notification_channel": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
        "art_53_1_c_d_training_data_and_copyright": {
            "type": "object",
            "required": list(REQUIRED_ART_53_1_C_D_FIELDS),
            "properties": {
                "training_data_provenance_records": {
                    "type": "array",
                    "minItems": 1,
                    "items": TRAINING_DATA_PROVENANCE_RECORD_SCHEMA,
                },
                "versioned_data_card": {
                    "type": "object",
                    "required": list(REQUIRED_VERSIONED_DATA_CARD_SUMMARY_FIELDS),
                },
                "versioned_data_cards": {
                    "type": "array",
                    "minItems": 1,
                    "items": VERSIONED_DATA_CARD_SCHEMA,
                },
            },
        },
        "art_55_systemic_risk_mitigation": {
            "type": "object",
            "required": list(REQUIRED_ART_55_FIELDS),
            "properties": {
                "serious_incident_notification": SERIOUS_INCIDENT_NOTIFICATION_SCHEMA,
            },
        },
        "governance_integration": {
            "type": "object",
            "required": list(REQUIRED_GOVERNANCE_INTEGRATION_FIELDS),
        },
    },
}


@dataclass(frozen=True)
class TrainingDataProvenanceRecord:
    """Registro tipado de proveniência de dados de treinamento (EU AI Act Art. 53(1)(c)/(d))."""

    record_id: str
    dataset_id: str
    source_origin: str
    license_spdx: str
    consent_status: str
    tdm_opt_out_checked: bool
    sha256: str
    manifest_path: str
    source: str = ""
    license: str = ""
    copyright_legal_basis: str = ""
    contamination_flags: tuple[str, ...] = ()
    benchmark_overlap_impact: str = "NONE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "dataset_id": self.dataset_id,
            "source": self.source or self.source_origin,
            "source_origin": self.source_origin,
            "license": self.license or self.license_spdx,
            "license_spdx": self.license_spdx,
            "consent_status": self.consent_status,
            "copyright_legal_basis": self.copyright_legal_basis,
            "contamination_flags": list(self.contamination_flags),
            "benchmark_overlap_impact": self.benchmark_overlap_impact,
            "tdm_opt_out_checked": self.tdm_opt_out_checked,
            "sha256": self.sha256,
            "manifest_path": self.manifest_path,
        }


@dataclass(frozen=True)
class VersionedDataCard:
    """Data card versionado exigido no check EU AI Act GPAI (Art. 53(1)(c)/(d))."""

    card_id: str
    dataset_id: str
    version: str
    summary: str
    languages: tuple[str, ...]
    provenance_record_ids: tuple[str, ...]
    pii_redaction_applied: bool
    known_limitations: str
    hash: str = ""
    changelog: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "card_id": self.card_id,
            "dataset_id": self.dataset_id,
            "version": self.version,
            "hash": self.hash,
            "changelog": list(self.changelog),
            "summary": self.summary,
            "languages": list(self.languages),
            "provenance_record_ids": list(self.provenance_record_ids),
            "pii_redaction_applied": self.pii_redaction_applied,
            "known_limitations": self.known_limitations,
        }


@dataclass(frozen=True)
class ComplianceViolation:
    """Violação determinística emitida pelo validador fail-closed do EU AI Act GPAI."""

    code: str
    field: str
    message: str
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }
        if self.path is not None:
            payload["path"] = self.path
        return payload


def _is_non_empty_str(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())


def _is_positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def _is_non_empty_str_list(value: Any) -> bool:
    return (
        isinstance(value, list) and bool(value) and all(_is_non_empty_str(item) for item in value)
    )


def _is_positive_finite_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _github_heading_slug(heading: str) -> str:
    """Converte um título Markdown em âncora compatível com GitHub."""
    cleaned = heading.strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    return re.sub(r"\s+", "-", cleaned)


def _ascii_folded_slug(slug: str) -> str:
    decomposed = unicodedata.normalize("NFKD", slug)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _validate_non_empty_str_list(
    section: Mapping[str, Any],
    *,
    section_name: str,
    key: str,
    violations: list[ComplianceViolation],
) -> None:
    field = f"{section_name}.{key}"
    if key not in section:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_REQUIRED_FIELD,
                field=field,
                message=f"Campo obrigatório ausente: {field}",
            )
        )
        return
    raw_list = section.get(key)
    if not isinstance(raw_list, list):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                message=f"Campo '{field}' deve ser uma lista não vazia de strings.",
            )
        )
        return
    if not raw_list:
        violations.append(
            ComplianceViolation(
                code=ERR_EMPTY_REFERENCE_LIST,
                field=field,
                message=f"Lista obrigatória '{field}' não pode estar vazia.",
            )
        )
        return
    for idx, item in enumerate(raw_list):
        if not _is_non_empty_str(item):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{field}[{idx}]",
                    message=f"Item de '{field}' deve ser uma string não vazia.",
                )
            )


def _validate_repo_relative_ref_with_anchor(
    raw_ref: Any,
    *,
    field: str,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    """Valida caminho relativo ao repositório com âncora Markdown '#secao' opcional."""
    if not _is_non_empty_str(raw_ref):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                message="Referência de evidência/runbook deve ser uma string não vazia.",
            )
        )
        return

    ref = raw_ref.strip()
    if "#" in ref:
        rel_path, anchor = ref.split("#", 1)
        anchor = anchor.strip()
        if not anchor:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=field,
                    path=ref,
                    message="Âncora '#' em referência de seção não pode estar vazia.",
                )
            )
            return
    else:
        rel_path, anchor = ref, ""

    before_count = len(violations)
    _validate_repo_relative_path(
        rel_path,
        field=field,
        repo_root=repo_root,
        violations=violations,
        checked_paths=checked_paths,
    )
    if len(violations) != before_count or not anchor:
        return

    target_file = (repo_root.resolve() / rel_path.strip()).resolve()
    content = target_file.read_text(encoding="utf-8", errors="replace")
    heading_slugs: set[str] = set()
    for line in content.splitlines():
        match = re.fullmatch(r"\A\s{0,3}#{1,6}\s+(.+?)\s*#*\s*\Z", line)
        if not match:
            continue
        slug = _github_heading_slug(match.group(1))
        heading_slugs.add(slug)
        heading_slugs.add(_ascii_folded_slug(slug))

    normalized_anchor = anchor.lower()
    if (
        normalized_anchor not in heading_slugs
        and _ascii_folded_slug(normalized_anchor) not in heading_slugs
    ):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                path=ref,
                message=(f"Âncora de seção '#{anchor}' não encontrada em '{rel_path.strip()}'."),
            )
        )


def _validate_provider_deployer_and_downstream(
    art53_ab: Mapping[str, Any],
    *,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    """Valida fail-closed o controle G-03 / Art. 53(1)(b) (Anexo XII)."""
    section_prefix = "art_53_1_a_b_technical_dossier"

    boundary = art53_ab.get("provider_deployer_boundary")
    boundary_prefix = f"{section_prefix}.provider_deployer_boundary"
    if "provider_deployer_boundary" not in art53_ab or boundary is None:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_PROVIDER_DEPLOYER_BOUNDARY,
                field=boundary_prefix,
                message=(
                    "Campo obrigatório 'provider_deployer_boundary' (G-03 / Art. 53(1)(b)) "
                    "ausente em art_53_1_a_b_technical_dossier."
                ),
            )
        )
    elif isinstance(boundary, Mapping) and boundary:
        for req_list_key in ("provider_responsibilities", "deployer_responsibilities"):
            if req_list_key not in boundary:
                violations.append(
                    ComplianceViolation(
                        code=ERR_MISSING_REQUIRED_FIELD,
                        field=f"{boundary_prefix}.{req_list_key}",
                        message=f"Campo obrigatório ausente: {boundary_prefix}.{req_list_key}",
                    )
                )
            elif not _is_non_empty_str_list(boundary.get(req_list_key)):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_PROVIDER_DEPLOYER_BOUNDARY,
                        field=f"{boundary_prefix}.{req_list_key}",
                        message=(
                            f"Campo '{boundary_prefix}.{req_list_key}' deve ser uma lista não vazia "
                            "de responsabilidades verificáveis."
                        ),
                    )
                )
        if not _is_non_empty_str(boundary.get("downstream_handoff_boundary")):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_PROVIDER_DEPLOYER_BOUNDARY,
                    field=f"{boundary_prefix}.downstream_handoff_boundary",
                    message=(
                        f"Campo '{boundary_prefix}.downstream_handoff_boundary' deve ser uma string "
                        "não vazia descrevendo a fronteira de transferência ao deployer."
                    ),
                )
            )
        _validate_path_list(
            boundary,
            section_name=boundary_prefix,
            key="reference_docs",
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )
        for opt_str_key in ("provider_role", "deployer_role"):
            if opt_str_key in boundary and not _is_non_empty_str(boundary.get(opt_str_key)):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{boundary_prefix}.{opt_str_key}",
                        message=f"Campo '{boundary_prefix}.{opt_str_key}' deve ser uma string não vazia.",
                    )
                )
        if "boundary_references" in boundary:
            _validate_path_list(
                boundary,
                section_name=boundary_prefix,
                key="boundary_references",
                repo_root=repo_root,
                violations=violations,
                checked_paths=checked_paths,
            )
    else:
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_PROVIDER_DEPLOYER_BOUNDARY,
                field=boundary_prefix,
                message=f"Seção '{boundary_prefix}' deve ser um objeto JSON não vazio.",
            )
        )

    downstream = art53_ab.get("downstream_information_package")
    downstream_prefix = f"{section_prefix}.downstream_information_package"
    if isinstance(downstream, Mapping) and downstream:
        if "downstream_handoff_artifacts" not in downstream:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{downstream_prefix}.downstream_handoff_artifacts",
                    message=(
                        "Campo obrigatório ausente: "
                        f"{downstream_prefix}.downstream_handoff_artifacts"
                    ),
                )
            )
        else:
            _validate_path_list(
                downstream,
                section_name=downstream_prefix,
                key="downstream_handoff_artifacts",
                repo_root=repo_root,
                violations=violations,
                checked_paths=checked_paths,
            )

        if "update_notification_channel" not in downstream:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{downstream_prefix}.update_notification_channel",
                    message=(
                        "Campo obrigatório ausente: "
                        f"{downstream_prefix}.update_notification_channel"
                    ),
                )
            )
        elif not _is_non_empty_str(downstream.get("update_notification_channel")):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{downstream_prefix}.update_notification_channel",
                    message=(
                        f"Campo '{downstream_prefix}.update_notification_channel' "
                        "deve ser uma string não vazia."
                    ),
                )
            )

        for opt_str_key in ("known_limitations", "retention_and_audit_window"):
            if opt_str_key in downstream and not _is_non_empty_str(downstream.get(opt_str_key)):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{downstream_prefix}.{opt_str_key}",
                        message=(
                            f"Campo '{downstream_prefix}.{opt_str_key}' "
                            "deve ser uma string não vazia."
                        ),
                    )
                )
        if "integration_requirements" in downstream:
            _validate_non_empty_str_list(
                downstream,
                section_name=downstream_prefix,
                key="integration_requirements",
                violations=violations,
            )
    elif "downstream_information_package" in art53_ab and not isinstance(downstream, Mapping):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=downstream_prefix,
                message=f"Seção '{downstream_prefix}' deve ser um objeto JSON.",
            )
        )


def _file_has_executable_pb_ir_08_coverage(file_path: Path) -> bool:
    """Verifica via AST se o arquivo Python define símbolo executável de PB-IR-08 e referencia serious_incident_notification."""
    if file_path.suffix != ".py" or not file_path.is_file():
        return False
    try:
        source = file_path.read_text(encoding="utf-8")
    except OSError:
        return False
    if "serious_incident_notification" not in source.lower():
        return False
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if "pb_ir_08" in node.name.lower():
                return True
    return False


def _validate_pb_ir_08_drill_paths(
    section: Mapping[str, Any],
    *,
    section_name: str,
    key: str,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    """Valida caminhos de drill/teste e exige cobertura executável real de PB-IR-08 (fail-closed)."""
    before_count = len(violations)
    _validate_path_list(
        section,
        section_name=section_name,
        key=key,
        repo_root=repo_root,
        violations=violations,
        checked_paths=checked_paths,
    )
    if len(violations) != before_count:
        return
    raw_list = section.get(key)
    if not isinstance(raw_list, list) or not raw_list:
        return

    resolved_root = repo_root.resolve()
    has_executable_pb_ir_08 = False
    for rel_item in raw_list:
        if not isinstance(rel_item, str):
            continue
        candidate = (resolved_root / rel_item.strip()).resolve()
        if candidate.is_relative_to(resolved_root) and _file_has_executable_pb_ir_08_coverage(
            candidate
        ):
            has_executable_pb_ir_08 = True
            break

    if not has_executable_pb_ir_08:
        violations.append(
            ComplianceViolation(
                code=ERR_PB_IR_08_EXECUTABLE_EVIDENCE_MISSING,
                field=f"{section_name}.{key}",
                message=(
                    f"Nenhum arquivo em '{section_name}.{key}' define símbolo executável "
                    "'pb_ir_08' cobrindo 'serious_incident_notification' (PB-IR-08 / Art. 55(1)(c))."
                ),
            )
        )


def _validate_serious_incident_notification(
    art55: Mapping[str, Any],
    *,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    """Valida fail-closed o controle G-06 / Art. 55(1)(c) (Notificação de Incidentes Graves)."""
    notif_prefix = "art_55_systemic_risk_mitigation.serious_incident_notification"
    notif = art55.get("serious_incident_notification")
    if "serious_incident_notification" not in art55 or notif is None:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_SERIOUS_INCIDENT_NOTIFICATION,
                field=notif_prefix,
                message=(
                    "Campo obrigatório 'serious_incident_notification' (G-06 / Art. 55(1)(c)) "
                    "ausente em art_55_systemic_risk_mitigation."
                ),
            )
        )
        return

    if not isinstance(notif, Mapping) or not notif:
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION,
                field=notif_prefix,
                message=f"Seção '{notif_prefix}' deve ser um objeto JSON não vazio.",
            )
        )
        return

    _validate_non_empty_str_list(
        notif,
        section_name=notif_prefix,
        key="severity_criteria",
        violations=violations,
    )

    for list_key in ("authority_targets", "evidence_preservation_requirements"):
        if not _is_non_empty_str_list(notif.get(list_key)):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION,
                    field=f"{notif_prefix}.{list_key}",
                    message=(
                        f"Campo '{notif_prefix}.{list_key}' deve ser uma lista não vazia de strings."
                    ),
                )
            )

    if "notification_sla_hours" not in notif:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_REQUIRED_FIELD,
                field=f"{notif_prefix}.notification_sla_hours",
                message=f"Campo obrigatório ausente: {notif_prefix}.notification_sla_hours",
            )
        )
    else:
        sla_hours = notif.get("notification_sla_hours")
        if not isinstance(sla_hours, int) or not _is_positive_finite_int(sla_hours):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{notif_prefix}.notification_sla_hours",
                    message=(
                        f"Campo '{notif_prefix}.notification_sla_hours' deve ser um "
                        "inteiro positivo finito (> 0)."
                    ),
                )
            )
        elif sla_hours > MAX_SERIOUS_INCIDENT_NOTIFICATION_SLA_HOURS:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION,
                    field=f"{notif_prefix}.notification_sla_hours",
                    message=(
                        f"notification_sla_hours deve ser <= "
                        f"{MAX_SERIOUS_INCIDENT_NOTIFICATION_SLA_HOURS} horas: obtido {sla_hours!r}."
                    ),
                )
            )

    for str_key in ("authority_channel", "downstream_notification_procedure"):
        if str_key not in notif:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{notif_prefix}.{str_key}",
                    message=f"Campo obrigatório ausente: {notif_prefix}.{str_key}",
                )
            )
        elif not _is_non_empty_str(notif.get(str_key)):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{notif_prefix}.{str_key}",
                    message=f"Campo '{notif_prefix}.{str_key}' deve ser uma string não vazia.",
                )
            )

    before_runbook = len(violations)
    runbook_rel = notif.get("runbook_path")
    _validate_repo_relative_path(
        runbook_rel,
        field=f"{notif_prefix}.runbook_path",
        repo_root=repo_root,
        violations=violations,
        checked_paths=checked_paths,
    )
    runbook_path_valid = len(violations) == before_runbook and isinstance(runbook_rel, str)

    runbook_section = notif.get("runbook_section")
    if (
        not isinstance(runbook_section, str)
        or not _is_non_empty_str(runbook_section)
        or runbook_section != runbook_section.strip()
        or any(ch in runbook_section for ch in ("\n", "\r"))
    ):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION,
                field=f"{notif_prefix}.runbook_section",
                message=(
                    f"Campo '{notif_prefix}.runbook_section' deve indicar o título da seção "
                    "canônica no runbook de incidentes sem espaços nas extremidades ou quebras de linha."
                ),
            )
        )
    elif runbook_path_valid and isinstance(runbook_rel, str):
        runbook_file = (repo_root.resolve() / runbook_rel).resolve()
        runbook_text = runbook_file.read_text(encoding="utf-8")
        heading_pattern = re.compile(rf"(?m)^#{{1,6}}\s+{re.escape(runbook_section)}\s*$")
        if not heading_pattern.search(runbook_text):
            violations.append(
                ComplianceViolation(
                    code=ERR_RUNBOOK_SECTION_MISSING,
                    field=f"{notif_prefix}.runbook_section",
                    path=runbook_rel,
                    message=(
                        f"Seção canônica '{runbook_section}' não encontrada como "
                        f"título Markdown em '{runbook_rel}'."
                    ),
                )
            )

    if runbook_path_valid and isinstance(runbook_rel, str):
        inc_resp = art55.get("incident_response")
        runbooks_list = (
            inc_resp.get("runbooks_and_controls") if isinstance(inc_resp, Mapping) else None
        )
        if isinstance(runbooks_list, list) and runbook_rel not in runbooks_list:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_SERIOUS_INCIDENT_NOTIFICATION,
                    field=f"{notif_prefix}.runbook_path",
                    path=runbook_rel,
                    message=(
                        f"runbook_path '{runbook_rel}' deve constar em "
                        "art_55_systemic_risk_mitigation.incident_response.runbooks_and_controls."
                    ),
                )
            )

    if "last_verified_drill_ref" not in notif:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_REQUIRED_FIELD,
                field=f"{notif_prefix}.last_verified_drill_ref",
                message=f"Campo obrigatório ausente: {notif_prefix}.last_verified_drill_ref",
            )
        )
    else:
        _validate_repo_relative_ref_with_anchor(
            notif.get("last_verified_drill_ref"),
            field=f"{notif_prefix}.last_verified_drill_ref",
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )

    _validate_pb_ir_08_drill_paths(
        notif,
        section_name=notif_prefix,
        key="drill_test_paths",
        repo_root=repo_root,
        violations=violations,
        checked_paths=checked_paths,
    )

    if "human_escalation_roles" in notif:
        _validate_non_empty_str_list(
            notif,
            section_name=notif_prefix,
            key="human_escalation_roles",
            violations=violations,
        )

    if "executable_drill_refs" in notif:
        _validate_pb_ir_08_drill_paths(
            notif,
            section_name=notif_prefix,
            key="executable_drill_refs",
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )


_STRICT_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")


def _is_non_zero_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or SHA256_HEX_RE.fullmatch(value) is None:
        return False
    return len(set(value)) > 1


def _validate_training_data_provenance_and_datacard(
    art53_cd: Mapping[str, Any],
    *,
    violations: list[ComplianceViolation],
) -> None:
    section_prefix = "art_53_1_c_d_training_data_and_copyright"

    # 1. training_data_provenance_records
    prov_field = f"{section_prefix}.training_data_provenance_records"
    raw_records = art53_cd.get("training_data_provenance_records")
    if "training_data_provenance_records" not in art53_cd:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_TRAINING_DATA_PROVENANCE,
                field=prov_field,
                message=(
                    "Campo obrigatório 'training_data_provenance_records' ausente em "
                    "art_53_1_c_d_training_data_and_copyright."
                ),
            )
        )
    elif not isinstance(raw_records, list) or not raw_records:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_TRAINING_DATA_PROVENANCE,
                field=prov_field,
                message=(
                    "training_data_provenance_records deve ser lista não vazia de registros "
                    "TrainingDataProvenanceRecord."
                ),
            )
        )
    else:
        for idx, raw_rec in enumerate(raw_records):
            rec_prefix = f"{prov_field}[{idx}]"
            if not isinstance(raw_rec, Mapping):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=rec_prefix,
                        message="Registro de proveniência deve ser um objeto JSON.",
                    )
                )
                continue

            source = raw_rec.get("source")
            if not _is_non_empty_str(source):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{rec_prefix}.source",
                        message="Campo obrigatório 'source' ausente ou vazio no registro de proveniência.",
                    )
                )

            license_val = raw_rec.get("license")
            if (
                not isinstance(license_val, str)
                or not _is_non_empty_str(license_val)
                or license_val.strip().upper() in FORBIDDEN_PROVENANCE_LICENSES
            ):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{rec_prefix}.license",
                        message=f"Licença de dados de treinamento inválida ou não declarada: {license_val!r}.",
                    )
                )

            consent = raw_rec.get("consent_status")
            if (
                not isinstance(consent, str)
                or not _is_non_empty_str(consent)
                or consent.strip().upper() not in ALLOWED_CONSENT_STATUSES
            ):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_CONSENT_STATUS,
                        field=f"{rec_prefix}.consent_status",
                        message=(
                            f"consent_status inválido ou bloqueado para promoção GPAI: {consent!r}. "
                            f"Permitidos: {sorted(ALLOWED_CONSENT_STATUSES)}."
                        ),
                    )
                )

            legal_basis = raw_rec.get("copyright_legal_basis")
            if (
                not isinstance(legal_basis, str)
                or not _is_non_empty_str(legal_basis)
                or legal_basis.strip().upper() not in ALLOWED_COPYRIGHT_LEGAL_BASES
            ):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_COPYRIGHT_LEGAL_BASIS,
                        field=f"{rec_prefix}.copyright_legal_basis",
                        message=(
                            f"copyright_legal_basis inválida para promoção GPAI: {legal_basis!r}. "
                            f"Permitidas: {sorted(ALLOWED_COPYRIGHT_LEGAL_BASES)}."
                        ),
                    )
                )

            flags = raw_rec.get("contamination_flags")
            if not isinstance(flags, list) or any(not _is_non_empty_str(f) for f in flags):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{rec_prefix}.contamination_flags",
                        message="contamination_flags deve ser lista de strings não vazias (vazia se limpo).",
                    )
                )
            elif flags:
                violations.append(
                    ComplianceViolation(
                        code=ERR_CONTAMINATION_FLAGGED,
                        field=f"{rec_prefix}.contamination_flags",
                        message=(
                            "Contaminação sinalizada em TrainingDataProvenanceRecord; "
                            f"promoção GPAI bloqueada em modo fail-closed: {flags}."
                        ),
                    )
                )

            overlap_impact = raw_rec.get("benchmark_overlap_impact")
            if (
                not isinstance(overlap_impact, str)
                or not _is_non_empty_str(overlap_impact)
                or overlap_impact.strip().upper() not in ALLOWED_BENCHMARK_OVERLAP_IMPACTS
            ):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_BENCHMARK_OVERLAP_IMPACT,
                        field=f"{rec_prefix}.benchmark_overlap_impact",
                        message=(
                            f"benchmark_overlap_impact inválido ou não mitigado: {overlap_impact!r}. "
                            f"Permitidos: {sorted(ALLOWED_BENCHMARK_OVERLAP_IMPACTS)}."
                        ),
                    )
                )

    # 2. versioned_data_card
    card_field = f"{section_prefix}.versioned_data_card"
    raw_card = art53_cd.get("versioned_data_card")
    if "versioned_data_card" not in art53_cd or raw_card is None:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_VERSIONED_DATA_CARD,
                field=card_field,
                message=(
                    "Campo obrigatório 'versioned_data_card' ausente em "
                    "art_53_1_c_d_training_data_and_copyright."
                ),
            )
        )
    elif not isinstance(raw_card, Mapping):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_VERSIONED_DATA_CARD,
                field=card_field,
                message="versioned_data_card deve ser um objeto JSON com version, hash e changelog.",
            )
        )
    else:
        version = raw_card.get("version")
        if (
            not isinstance(version, str)
            or not _is_non_empty_str(version)
            or not _SEMVER_DATA_CARD_RE.fullmatch(version)
        ):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_VERSIONED_DATA_CARD,
                    field=f"{card_field}.version",
                    message=f"Versão de versioned_data_card inválida (esperado SemVer): {version!r}.",
                )
            )
        card_hash = raw_card.get("hash")
        if not _is_non_zero_sha256_hex(card_hash):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_VERSIONED_DATA_CARD,
                    field=f"{card_field}.hash",
                    message=(
                        "hash de versioned_data_card deve ser SHA-256 hexadecimal minúsculo "
                        "de 64 caracteres não nulo."
                    ),
                )
            )
        changelog = raw_card.get("changelog")
        if (
            not isinstance(changelog, list)
            or not changelog
            or any(not _is_non_empty_str(item) for item in changelog)
        ):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_VERSIONED_DATA_CARD,
                    field=f"{card_field}.changelog",
                    message="changelog de versioned_data_card deve ser lista não vazia de strings.",
                )
            )


def _validate_repo_relative_path(
    raw_path: Any,
    *,
    field: str,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    if not _is_non_empty_str(raw_path):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                message="Caminho referenciado deve ser uma string não vazia.",
            )
        )
        return

    if raw_path != raw_path.strip() or any(ch in raw_path for ch in ("\n", "\r")):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                path=raw_path,
                message=(
                    "Caminho referenciado não pode conter espaços nas extremidades "
                    "ou quebras de linha ('\\n'/'\\r')."
                ),
            )
        )
        return

    rel = raw_path
    if rel.startswith("/") or "\\" in rel:
        violations.append(
            ComplianceViolation(
                code=ERR_PATH_TRAVERSAL,
                field=field,
                path=rel,
                message="Caminho referenciado deve ser relativo ao repositório e usar separador '/'.",
            )
        )
        return

    parts = Path(rel).parts
    if ".." in parts:
        violations.append(
            ComplianceViolation(
                code=ERR_PATH_TRAVERSAL,
                field=field,
                path=rel,
                message="Path traversal ('..') proibido em caminhos referenciados.",
            )
        )
        return

    resolved_root = repo_root.resolve()
    candidate = (resolved_root / rel).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError:
        violations.append(
            ComplianceViolation(
                code=ERR_PATH_TRAVERSAL,
                field=field,
                path=rel,
                message="Caminho referenciado escapa da raiz do repositório.",
            )
        )
        return

    if not candidate.is_file():
        violations.append(
            ComplianceViolation(
                code=ERR_REFERENCED_PATH_MISSING,
                field=field,
                path=rel,
                message=f"Arquivo referenciado não existe no repositório: {rel}",
            )
        )
        return

    if candidate.stat().st_size == 0:
        violations.append(
            ComplianceViolation(
                code=ERR_REFERENCED_PATH_EMPTY,
                field=field,
                path=rel,
                message=f"Arquivo referenciado está vazio (0 bytes): {rel}",
            )
        )
        return

    checked_paths.add(rel)


def _validate_path_list(
    section: Mapping[str, Any],
    *,
    section_name: str,
    key: str,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> None:
    field = f"{section_name}.{key}"
    raw_list = section.get(key)
    if not isinstance(raw_list, list):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=field,
                message=f"Campo '{field}' deve ser uma lista de caminhos relativos.",
            )
        )
        return

    if not raw_list:
        violations.append(
            ComplianceViolation(
                code=ERR_EMPTY_REFERENCE_LIST,
                field=field,
                message=f"Lista obrigatória '{field}' não pode estar vazia.",
            )
        )
        return

    for idx, item in enumerate(raw_list):
        _validate_repo_relative_path(
            item,
            field=f"{field}[{idx}]",
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )


def _validate_required_section_fields(
    section: Any,
    *,
    section_name: str,
    required_fields: tuple[str, ...],
    violations: list[ComplianceViolation],
) -> Mapping[str, Any] | None:
    if not isinstance(section, Mapping):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=section_name,
                message=f"Seção '{section_name}' deve ser um objeto JSON.",
            )
        )
        return None

    for key in required_fields:
        if key not in section:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{section_name}.{key}",
                    message=f"Campo obrigatório ausente: {section_name}.{key}",
                )
            )
            continue
        value = section[key]
        if value is None or (isinstance(value, str) and not value.strip()):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{section_name}.{key}",
                    message=f"Campo obrigatório '{section_name}.{key}' não pode ser nulo ou vazio.",
                )
            )
        elif isinstance(value, Mapping) and not value:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{section_name}.{key}",
                    message=f"Objeto obrigatório '{section_name}.{key}' não pode estar vazio.",
                )
            )
    return section


def validate_training_data_provenance_records(
    section: Mapping[str, Any],
    *,
    repo_root: Path,
    violations: list[ComplianceViolation],
    checked_paths: set[str],
) -> dict[str, TrainingDataProvenanceRecord]:
    """Valida fail-closed os registros `TrainingDataProvenanceRecord` do Art. 53(1)(c)/(d)."""
    base_field = "art_53_1_c_d_training_data_and_copyright.training_data_provenance_records"
    raw_records = section.get("training_data_provenance_records")
    if "training_data_provenance_records" not in section or raw_records is None:
        if not any(
            v.field == base_field
            and v.code in (ERR_MISSING_REQUIRED_FIELD, ERR_INVALID_FIELD_VALUE)
            for v in violations
        ):
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=base_field,
                    message=f"Campo obrigatório ausente: {base_field}",
                )
            )
        return {}

    if not isinstance(raw_records, list):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=base_field,
                message=(
                    f"Campo '{base_field}' deve ser uma lista de objetos "
                    "TrainingDataProvenanceRecord."
                ),
            )
        )
        return {}

    if not raw_records:
        violations.append(
            ComplianceViolation(
                code=ERR_EMPTY_REFERENCE_LIST,
                field=base_field,
                message=f"Lista obrigatória '{base_field}' não pode estar vazia.",
            )
        )
        return {}

    records: dict[str, TrainingDataProvenanceRecord] = {}
    for idx, raw_item in enumerate(raw_records):
        prefix = f"{base_field}[{idx}]"
        if not isinstance(raw_item, Mapping):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=prefix,
                    message=f"Item '{prefix}' deve ser um objeto TrainingDataProvenanceRecord.",
                )
            )
            continue

        before_count = len(violations)

        # Validação explícita e fail-closed de consent_status
        if "consent_status" not in raw_item or raw_item.get("consent_status") is None:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_CONSENT_STATUS,
                    field=f"{prefix}.consent_status",
                    message=(
                        "Campo obrigatório 'consent_status' ausente em "
                        "TrainingDataProvenanceRecord."
                    ),
                )
            )
        else:
            raw_consent = raw_item.get("consent_status")
            if (
                not isinstance(raw_consent, str)
                or not _is_non_empty_str(raw_consent)
                or raw_consent.strip() not in ALLOWED_CONSENT_STATUSES
            ):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_CONSENT_STATUS,
                        field=f"{prefix}.consent_status",
                        message=(
                            f"consent_status inválido em TrainingDataProvenanceRecord: "
                            f"'{raw_consent}'. Permitidos: {sorted(ALLOWED_CONSENT_STATUSES)}."
                        ),
                    )
                )

        for str_key in ("record_id", "dataset_id", "source_origin", "license_spdx"):
            if str_key not in raw_item:
                violations.append(
                    ComplianceViolation(
                        code=ERR_MISSING_REQUIRED_FIELD,
                        field=f"{prefix}.{str_key}",
                        message=f"Campo obrigatório ausente em TrainingDataProvenanceRecord: {str_key}",
                    )
                )
            elif not _is_non_empty_str(raw_item.get(str_key)):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.{str_key}",
                        message=(f"Campo '{prefix}.{str_key}' deve ser uma string não vazia."),
                    )
                )

        if "tdm_opt_out_checked" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.tdm_opt_out_checked",
                    message=(
                        "Campo obrigatório ausente em TrainingDataProvenanceRecord: "
                        "tdm_opt_out_checked"
                    ),
                )
            )
        elif raw_item.get("tdm_opt_out_checked") is not True:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{prefix}.tdm_opt_out_checked",
                    message=(
                        "Campo 'tdm_opt_out_checked' deve ser true em TrainingDataProvenanceRecord."
                    ),
                )
            )

        if "sha256" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.sha256",
                    message="Campo obrigatório ausente em TrainingDataProvenanceRecord: sha256",
                )
            )
        else:
            raw_sha = raw_item.get("sha256")
            if not _is_non_zero_sha256_hex(raw_sha):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.sha256",
                        message=(
                            f"Campo '{prefix}.sha256' deve ser um digest SHA-256 hexadecimal "
                            "de 64 caracteres em minúsculas e não nulo."
                        ),
                    )
                )

        if "manifest_path" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.manifest_path",
                    message=(
                        "Campo obrigatório ausente em TrainingDataProvenanceRecord: manifest_path"
                    ),
                )
            )
        else:
            _validate_repo_relative_path(
                raw_item.get("manifest_path"),
                field=f"{prefix}.manifest_path",
                repo_root=repo_root,
                violations=violations,
                checked_paths=checked_paths,
            )

        raw_record_id = raw_item.get("record_id")
        if isinstance(raw_record_id, str) and _is_non_empty_str(raw_record_id):
            rec_id = raw_record_id.strip()
            if rec_id in records:
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.record_id",
                        message=f"record_id duplicado em TrainingDataProvenanceRecord: '{rec_id}'.",
                    )
                )
            elif len(violations) == before_count:
                records[rec_id] = TrainingDataProvenanceRecord(
                    record_id=rec_id,
                    dataset_id=raw_item["dataset_id"].strip(),
                    source_origin=raw_item["source_origin"].strip(),
                    license_spdx=raw_item["license_spdx"].strip(),
                    consent_status=raw_item["consent_status"].strip(),
                    tdm_opt_out_checked=True,
                    sha256=raw_item["sha256"],
                    manifest_path=raw_item["manifest_path"].strip(),
                )

    return records


def validate_versioned_data_cards(
    section: Mapping[str, Any],
    *,
    provenance_records: Mapping[str, TrainingDataProvenanceRecord],
    violations: list[ComplianceViolation],
) -> list[VersionedDataCard]:
    """Valida fail-closed os `VersionedDataCard` e o vínculo com `TrainingDataProvenanceRecord`."""
    base_field = "art_53_1_c_d_training_data_and_copyright.versioned_data_cards"
    raw_cards = section.get("versioned_data_cards")
    if "versioned_data_cards" not in section or raw_cards is None:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_DATA_CARD,
                field=base_field,
                message=(
                    "VersionedDataCard obrigatório ausente em "
                    "art_53_1_c_d_training_data_and_copyright.versioned_data_cards."
                ),
            )
        )
        return []

    if not isinstance(raw_cards, list):
        violations.append(
            ComplianceViolation(
                code=ERR_INVALID_FIELD_VALUE,
                field=base_field,
                message=f"Campo '{base_field}' deve ser uma lista de objetos VersionedDataCard.",
            )
        )
        return []

    if not raw_cards:
        violations.append(
            ComplianceViolation(
                code=ERR_MISSING_DATA_CARD,
                field=base_field,
                message="Ao menos um VersionedDataCard é obrigatório em 'versioned_data_cards'.",
            )
        )
        return []

    cards: list[VersionedDataCard] = []
    seen_card_ids: set[str] = set()
    covered_record_ids: set[str] = set()

    for idx, raw_item in enumerate(raw_cards):
        prefix = f"{base_field}[{idx}]"
        if not isinstance(raw_item, Mapping):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=prefix,
                    message=f"Item '{prefix}' deve ser um objeto VersionedDataCard.",
                )
            )
            continue

        before_count = len(violations)

        for str_key in ("card_id", "dataset_id", "summary", "known_limitations"):
            if str_key not in raw_item:
                violations.append(
                    ComplianceViolation(
                        code=ERR_MISSING_REQUIRED_FIELD,
                        field=f"{prefix}.{str_key}",
                        message=f"Campo obrigatório ausente em VersionedDataCard: {str_key}",
                    )
                )
            elif not _is_non_empty_str(raw_item.get(str_key)):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.{str_key}",
                        message=f"Campo '{prefix}.{str_key}' deve ser uma string não vazia.",
                    )
                )

        if "version" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.version",
                    message="Campo obrigatório ausente em VersionedDataCard: version",
                )
            )
        else:
            raw_version = raw_item.get("version")
            if not isinstance(raw_version, str) or not SEMVER_RE.fullmatch(raw_version):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.version",
                        message=(
                            f"Versão inválida em VersionedDataCard ('{raw_version}'): "
                            "esperado SemVer estrito X.Y.Z."
                        ),
                    )
                )

        if "hash" in raw_item and not _is_non_zero_sha256_hex(raw_item.get("hash")):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_VERSIONED_DATA_CARD,
                    field=f"{prefix}.hash",
                    message=(
                        "hash de VersionedDataCard deve ser SHA-256 hexadecimal minúsculo "
                        "de 64 caracteres não degenerado."
                    ),
                )
            )

        if "pii_redaction_applied" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.pii_redaction_applied",
                    message=(
                        "Campo obrigatório ausente em VersionedDataCard: pii_redaction_applied"
                    ),
                )
            )
        elif raw_item.get("pii_redaction_applied") is not True:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=f"{prefix}.pii_redaction_applied",
                    message="Campo 'pii_redaction_applied' deve ser true em VersionedDataCard.",
                )
            )

        valid_languages: list[str] = []
        if "languages" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.languages",
                    message="Campo obrigatório ausente em VersionedDataCard: languages",
                )
            )
        else:
            raw_langs = raw_item.get("languages")
            if not isinstance(raw_langs, list):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.languages",
                        message=f"Campo '{prefix}.languages' deve ser uma lista de idiomas.",
                    )
                )
            elif not raw_langs:
                violations.append(
                    ComplianceViolation(
                        code=ERR_EMPTY_REFERENCE_LIST,
                        field=f"{prefix}.languages",
                        message=f"Lista obrigatória '{prefix}.languages' não pode estar vazia.",
                    )
                )
            else:
                for lang_idx, lang in enumerate(raw_langs):
                    if not _is_non_empty_str(lang):
                        violations.append(
                            ComplianceViolation(
                                code=ERR_INVALID_FIELD_VALUE,
                                field=f"{prefix}.languages[{lang_idx}]",
                                message="Idioma em VersionedDataCard deve ser string não vazia.",
                            )
                        )
                    else:
                        valid_languages.append(lang.strip())

        valid_prov_ids: list[str] = []
        card_dataset_id = (
            raw_item["dataset_id"].strip() if _is_non_empty_str(raw_item.get("dataset_id")) else ""
        )
        if "provenance_record_ids" not in raw_item:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=f"{prefix}.provenance_record_ids",
                    message=(
                        "Campo obrigatório ausente em VersionedDataCard: provenance_record_ids"
                    ),
                )
            )
        else:
            raw_prov_ids = raw_item.get("provenance_record_ids")
            if not isinstance(raw_prov_ids, list):
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.provenance_record_ids",
                        message=(
                            f"Campo '{prefix}.provenance_record_ids' deve ser uma lista de "
                            "identificadores de TrainingDataProvenanceRecord."
                        ),
                    )
                )
            elif not raw_prov_ids:
                violations.append(
                    ComplianceViolation(
                        code=ERR_EMPTY_REFERENCE_LIST,
                        field=f"{prefix}.provenance_record_ids",
                        message=(
                            f"Lista obrigatória '{prefix}.provenance_record_ids' não pode "
                            "estar vazia."
                        ),
                    )
                )
            else:
                for rec_idx, rec_id in enumerate(raw_prov_ids):
                    if not _is_non_empty_str(rec_id):
                        violations.append(
                            ComplianceViolation(
                                code=ERR_INVALID_FIELD_VALUE,
                                field=f"{prefix}.provenance_record_ids[{rec_idx}]",
                                message=(
                                    "Identificador em provenance_record_ids deve ser "
                                    "string não vazia."
                                ),
                            )
                        )
                        continue
                    normalized_rec_id = rec_id.strip()
                    if normalized_rec_id not in provenance_records:
                        violations.append(
                            ComplianceViolation(
                                code=ERR_PROVENANCE_DATA_CARD_MISMATCH,
                                field=f"{prefix}.provenance_record_ids[{rec_idx}]",
                                message=(
                                    f"VersionedDataCard referencia provenance_record_id "
                                    f"inexistente: '{normalized_rec_id}'."
                                ),
                            )
                        )
                    elif (
                        card_dataset_id
                        and provenance_records[normalized_rec_id].dataset_id != card_dataset_id
                    ):
                        violations.append(
                            ComplianceViolation(
                                code=ERR_PROVENANCE_DATA_CARD_MISMATCH,
                                field=f"{prefix}.provenance_record_ids[{rec_idx}]",
                                message=(
                                    f"dataset_id divergente entre VersionedDataCard "
                                    f"('{card_dataset_id}') e TrainingDataProvenanceRecord "
                                    f"'{normalized_rec_id}' "
                                    f"('{provenance_records[normalized_rec_id].dataset_id}')."
                                ),
                            )
                        )
                    else:
                        valid_prov_ids.append(normalized_rec_id)
                        covered_record_ids.add(normalized_rec_id)

        raw_card_id = raw_item.get("card_id")
        if isinstance(raw_card_id, str) and _is_non_empty_str(raw_card_id):
            card_id = raw_card_id.strip()
            if card_id in seen_card_ids:
                violations.append(
                    ComplianceViolation(
                        code=ERR_INVALID_FIELD_VALUE,
                        field=f"{prefix}.card_id",
                        message=f"card_id duplicado em VersionedDataCard: '{card_id}'.",
                    )
                )
            else:
                seen_card_ids.add(card_id)
                if len(violations) == before_count:
                    cards.append(
                        VersionedDataCard(
                            card_id=card_id,
                            dataset_id=card_dataset_id,
                            version=raw_item["version"].strip(),
                            summary=raw_item["summary"].strip(),
                            languages=tuple(valid_languages),
                            provenance_record_ids=tuple(valid_prov_ids),
                            pii_redaction_applied=True,
                            known_limitations=raw_item["known_limitations"].strip(),
                        )
                    )

    for orphan_id in sorted(set(provenance_records) - covered_record_ids):
        violations.append(
            ComplianceViolation(
                code=ERR_PROVENANCE_DATA_CARD_MISMATCH,
                field=base_field,
                message=(
                    f"TrainingDataProvenanceRecord '{orphan_id}' não está coberto por "
                    "nenhum VersionedDataCard."
                ),
            )
        )

    return cards


def _validate_package_internal(
    payload: Mapping[str, Any],
    *,
    repo_root: Path = ROOT,
) -> tuple[list[ComplianceViolation], set[str]]:
    violations: list[ComplianceViolation] = []
    checked_paths: set[str] = set()

    for key in REQUIRED_TOP_LEVEL_FIELDS:
        if key not in payload:
            violations.append(
                ComplianceViolation(
                    code=ERR_MISSING_REQUIRED_FIELD,
                    field=key,
                    message=f"Campo de topo obrigatório ausente: {key}",
                )
            )

    schema_version = payload.get("schema_version")
    if schema_version != EU_AI_ACT_GPAI_SCHEMA_VERSION:
        violations.append(
            ComplianceViolation(
                code=ERR_SCHEMA_VERSION_MISMATCH,
                field="schema_version",
                message=(
                    f"schema_version inválido: esperado '{EU_AI_ACT_GPAI_SCHEMA_VERSION}', "
                    f"obtido '{schema_version}'."
                ),
            )
        )

    for text_key in ("package_id", "regulation"):
        if text_key in payload and not _is_non_empty_str(payload.get(text_key)):
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field=text_key,
                    message=f"Campo '{text_key}' deve ser uma string não vazia.",
                )
            )

    epistemic = _validate_required_section_fields(
        payload.get("epistemic_scope"),
        section_name="epistemic_scope",
        required_fields=("status", "legal_certification_claimed", "statement"),
        violations=violations,
    )
    if epistemic is not None:
        if epistemic.get("status") not in ALLOWED_EPISTEMIC_STATUSES:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field="epistemic_scope.status",
                    message=(
                        f"Status epistêmico inválido: '{epistemic.get('status')}'. "
                        f"Permitidos: {sorted(ALLOWED_EPISTEMIC_STATUSES)}."
                    ),
                )
            )
        if epistemic.get("legal_certification_claimed") is not False:
            violations.append(
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field="epistemic_scope.legal_certification_claimed",
                    message=(
                        "epistemic_scope.legal_certification_claimed deve ser false "
                        "(evidência técnica não equivale a certificação jurídica)."
                    ),
                )
            )

    # Art. 53(1)(a)/(b): Dossiê técnico GPAI
    art53_ab = _validate_required_section_fields(
        payload.get("art_53_1_a_b_technical_dossier"),
        section_name="art_53_1_a_b_technical_dossier",
        required_fields=REQUIRED_ART_53_1_A_B_FIELDS,
        violations=violations,
    )
    if art53_ab is not None:
        compute = art53_ab.get("compute_budget_flops")
        if isinstance(compute, Mapping):
            for num_key in (
                "eu_art_51_systemic_risk_threshold_flops",
                "declared_local_ladder_ceiling_flops",
            ):
                if not _is_positive_number(compute.get(num_key)):
                    violations.append(
                        ComplianceViolation(
                            code=ERR_INVALID_FIELD_VALUE,
                            field=f"art_53_1_a_b_technical_dossier.compute_budget_flops.{num_key}",
                            message=f"Campo '{num_key}' deve ser um número estritamente positivo.",
                        )
                    )
        pretraining = art53_ab.get("pretraining_isoflop")
        if isinstance(pretraining, Mapping) and "scaling_modules" in pretraining:
            _validate_path_list(
                pretraining,
                section_name="art_53_1_a_b_technical_dossier.pretraining_isoflop",
                key="scaling_modules",
                repo_root=repo_root,
                violations=violations,
                checked_paths=checked_paths,
            )
        empirical = art53_ab.get("empirical_evaluation")
        if isinstance(empirical, Mapping) and "verification_entrypoint" in empirical:
            _validate_repo_relative_path(
                empirical.get("verification_entrypoint"),
                field="art_53_1_a_b_technical_dossier.empirical_evaluation.verification_entrypoint",
                repo_root=repo_root,
                violations=violations,
                checked_paths=checked_paths,
            )
        _validate_provider_deployer_and_downstream(
            art53_ab,
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )
        for ref_key in ("artifacts", "scripts", "tests"):
            if ref_key in art53_ab:
                _validate_path_list(
                    art53_ab,
                    section_name="art_53_1_a_b_technical_dossier",
                    key=ref_key,
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )

    # Art. 53(1)(c)/(d): Resumo público de dados de treinamento e copyright/TDM
    art53_cd = _validate_required_section_fields(
        payload.get("art_53_1_c_d_training_data_and_copyright"),
        section_name="art_53_1_c_d_training_data_and_copyright",
        required_fields=REQUIRED_ART_53_1_C_D_FIELDS,
        violations=violations,
    )
    if art53_cd is not None:
        _validate_training_data_provenance_and_datacard(art53_cd, violations=violations)
        f1 = art53_cd.get("f1_sha256_manifests")
        if isinstance(f1, Mapping):
            for path_key in (
                "root_manifest",
                "manifest_generator",
                "f1_contract_module",
                "artifact_pinning_module",
            ):
                if path_key not in f1:
                    violations.append(
                        ComplianceViolation(
                            code=ERR_MISSING_REQUIRED_FIELD,
                            field=f"art_53_1_c_d_training_data_and_copyright.f1_sha256_manifests.{path_key}",
                            message=f"Campo obrigatório ausente em f1_sha256_manifests: {path_key}",
                        )
                    )
                else:
                    _validate_repo_relative_path(
                        f1.get(path_key),
                        field=f"art_53_1_c_d_training_data_and_copyright.f1_sha256_manifests.{path_key}",
                        repo_root=repo_root,
                        violations=violations,
                        checked_paths=checked_paths,
                    )
        lgpd = art53_cd.get("lgpd_m6_retention")
        if isinstance(lgpd, Mapping):
            for path_key in (
                "rag_retention_and_tombstones",
                "wormgraph_retention_policy",
                "regulatory_alignment_doc",
            ):
                if path_key not in lgpd:
                    violations.append(
                        ComplianceViolation(
                            code=ERR_MISSING_REQUIRED_FIELD,
                            field=f"art_53_1_c_d_training_data_and_copyright.lgpd_m6_retention.{path_key}",
                            message=f"Campo obrigatório ausente em lgpd_m6_retention: {path_key}",
                        )
                    )
                else:
                    _validate_repo_relative_path(
                        lgpd.get(path_key),
                        field=f"art_53_1_c_d_training_data_and_copyright.lgpd_m6_retention.{path_key}",
                        repo_root=repo_root,
                        violations=violations,
                        checked_paths=checked_paths,
                    )
        provenance_records = validate_training_data_provenance_records(
            art53_cd,
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )
        validate_versioned_data_cards(
            art53_cd,
            provenance_records=provenance_records,
            violations=violations,
        )
        for ref_key in ("artifacts", "scripts", "tests"):
            if ref_key in art53_cd:
                _validate_path_list(
                    art53_cd,
                    section_name="art_53_1_c_d_training_data_and_copyright",
                    key=ref_key,
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )

    # Art. 55: Mitigação de risco sistêmico
    art55 = _validate_required_section_fields(
        payload.get("art_55_systemic_risk_mitigation"),
        section_name="art_55_systemic_risk_mitigation",
        required_fields=REQUIRED_ART_55_FIELDS,
        violations=violations,
    )
    if art55 is not None:
        nested_path_lists = (
            ("trace_l0_l5", "modules"),
            ("action_gate_g0_g6", "contracts_and_clients"),
            ("ring_0_6", "references"),
            ("mitre_atlas_redteam", "runners_and_corpora"),
            ("incident_response", "runbooks_and_controls"),
        )
        for sub_key, list_key in nested_path_lists:
            sub_obj = art55.get(sub_key)
            if isinstance(sub_obj, Mapping):
                _validate_path_list(
                    sub_obj,
                    section_name=f"art_55_systemic_risk_mitigation.{sub_key}",
                    key=list_key,
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )
        _validate_serious_incident_notification(
            art55,
            repo_root=repo_root,
            violations=violations,
            checked_paths=checked_paths,
        )
        for ref_key in ("artifacts", "scripts", "tests"):
            if ref_key in art55:
                _validate_path_list(
                    art55,
                    section_name="art_55_systemic_risk_mitigation",
                    key=ref_key,
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )

    # Integração com arkhe-governance e alinhamento regulatório
    gov = _validate_required_section_fields(
        payload.get("governance_integration"),
        section_name="governance_integration",
        required_fields=REQUIRED_GOVERNANCE_INTEGRATION_FIELDS,
        violations=violations,
    )
    if gov is not None:
        for path_key in ("compliance_model_card", "regulatory_alignment"):
            if path_key in gov:
                _validate_repo_relative_path(
                    gov.get(path_key),
                    field=f"governance_integration.{path_key}",
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )
        for ref_key in ("artifacts", "tests"):
            if ref_key in gov:
                _validate_path_list(
                    gov,
                    section_name="governance_integration",
                    key=ref_key,
                    repo_root=repo_root,
                    violations=violations,
                    checked_paths=checked_paths,
                )

    return violations, checked_paths


def validate_package_structure(
    payload: Mapping[str, Any],
    *,
    repo_root: Path = ROOT,
) -> list[ComplianceViolation]:
    """Valida o contrato estrutural e a existência real dos caminhos referenciados."""
    violations, _ = _validate_package_internal(payload, repo_root=repo_root)
    return violations


class _StrictJsonGpaiError(ValueError):
    """Erro determinístico de violação JSON estrita F0.1 no validador EU AI Act GPAI."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


_GPAI_STRICT_JSON_ERROR_CODES: dict[str, str] = {
    STRICT_JSON_REASON_DUPLICATE_KEY: ERR_JSON_DUPLICATE_KEY,
    STRICT_JSON_REASON_NFC_KEY_COLLISION: ERR_JSON_NFC_KEY_COLLISION,
    STRICT_JSON_REASON_NON_FINITE: ERR_JSON_NON_FINITE_CONSTANT,
}


def _strict_json_loads_gpai(raw: str) -> Any:
    """Desserializa JSON estritamente via helper compartilhado F0.1 de `verify_federation_contract`.

    Delega rejeição fail-closed de chaves duplicadas, colisões Unicode NFC vs NFD,
    constantes/literais numéricos não finitos (`NaN`, `Infinity`, `1e309`) e surrogates
    decodificados ao helper canônico, mapeando `StrictJsonF01Error` para `_StrictJsonGpaiError`.
    """
    try:
        return loads_strict_json(raw)
    except StrictJsonF01Error as exc:
        code = _GPAI_STRICT_JSON_ERROR_CODES.get(exc.reason, ERR_INVALID_JSON)
        raise _StrictJsonGpaiError(str(exc), code=code) from exc


def validate_package_file(
    package_path: Path,
    *,
    repo_root: Path = ROOT,
) -> tuple[list[ComplianceViolation], dict[str, Any]]:
    """Carrega e valida o arquivo de pacote EU AI Act GPAI em modo fail-closed."""
    resolved_package = package_path if package_path.is_absolute() else repo_root / package_path
    if not resolved_package.is_file():
        return (
            [
                ComplianceViolation(
                    code=ERR_PACKAGE_MISSING,
                    field="$",
                    path=str(package_path),
                    message=f"Pacote EU AI Act GPAI ausente: {package_path}",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    try:
        raw = _strict_json_loads_gpai(resolved_package.read_text(encoding="utf-8"))
    except _StrictJsonGpaiError as exc:
        return (
            [
                ComplianceViolation(
                    code=exc.code,
                    field="$",
                    path=str(package_path),
                    message=f"Violação JSON estrita F0.1 no pacote EU AI Act GPAI: {exc}",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )
    except json.JSONDecodeError as exc:
        return (
            [
                ComplianceViolation(
                    code=ERR_INVALID_JSON,
                    field="$",
                    path=str(package_path),
                    message=f"JSON inválido no pacote EU AI Act GPAI: {exc}",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    if not isinstance(raw, Mapping):
        return (
            [
                ComplianceViolation(
                    code=ERR_INVALID_FIELD_VALUE,
                    field="$",
                    path=str(package_path),
                    message="Raiz do pacote EU AI Act GPAI deve ser um objeto JSON.",
                )
            ],
            {"checked_paths": 0, "package_path": str(package_path)},
        )

    violations, checked_paths = _validate_package_internal(raw, repo_root=repo_root)
    return violations, {"checked_paths": len(checked_paths), "package_path": str(package_path)}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validador determinístico fail-closed do pacote de conformidade "
            "EU AI Act (GPAI — Art. 53 e Art. 55)."
        )
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="Diretório raiz do repositório (padrão: raiz atual do repositório).",
    )
    parser.add_argument(
        "--package",
        default=DEFAULT_PACKAGE_REL,
        help=f"Caminho do pacote EU AI Act GPAI (padrão: {DEFAULT_PACKAGE_REL}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Executa a validação fail-closed (comportamento padrão).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório determinístico em formato JSON no stdout.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path(args.root).resolve()
    violations, summary = validate_package_file(Path(args.package), repo_root=repo_root)
    report = {
        "schema_version": EU_AI_ACT_GPAI_SCHEMA_VERSION,
        "status": "PASS" if not violations else "FAIL",
        "package_path": summary["package_path"],
        "checked_paths": summary["checked_paths"],
        "violation_count": len(violations),
        "violations": [v.to_dict() for v in violations],
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    elif violations:
        for violation in violations:
            loc = f" ({violation.path})" if violation.path else ""
            print(
                f"FAIL_CLOSED [{violation.code}] {violation.field}{loc}: {violation.message}",
                file=sys.stderr,
            )
    else:
        print(
            f"OK: pacote EU AI Act GPAI validado ({summary['checked_paths']} "
            f"caminhos verificados em {summary['package_path']})."
        )
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
